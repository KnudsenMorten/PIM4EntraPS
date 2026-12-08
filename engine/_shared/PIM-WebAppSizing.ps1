#Requires -Version 5.1
<#
.SYNOPSIS
  WEBAPP-ONDEMAND-1 point 4 (framework; owner 2026-12-04 via Invardia: "make sure all solutions report it daily") -- the
  heartbeat's Sizing block: whether the Manager web app runs around the clock or on demand, and what it reserves.
  REPORTING ONLY: nothing here changes the web app, and no new right is used.

.DESCRIPTION
  Two halves, because the heartbeat reads no ARM:
    1. THE UPDATER (tools/pim-engine/update-job-entry.ps1) already reads the Manager container app through ARM on every run
       ($app, Get-PimAcaApp). ConvertTo-PimWebAppSizingFact turns that SAME object into a small fact, and
       Save-PimWebAppSizingFact records it in pim.Settings 'WebAppSizingFact' when it changed, or when the recorded read is
       older than -MaxAgeMinutes (so the heartbeat's countedUtc stays fresh). No extra ARM call. Never throws, never prints
       on the 15-minute check (it stays ONE line), never fails the update.
         { readUtc; name; minReplicas; maxReplicas; cpu; memoryGi; alwaysOnTag }
       alwaysOnTag = the value of tag invardia-webapp-alwayson ('' when absent). A value ARM did not give is $null -- never a
       default filled in.
    2. THE HEARTBEAT (engine/_shared/PIM-Uplink.ps1) sends New-PimUplinkSizingField of that fact as Sizing -- the shared
       shape Invardia validates (packages/core/src/heartbeatstate.ts SIZING, TELEMETRY-SAME-1):
         { countedUtc; webAppAlwaysOn; items: [ { name; kind = 'app'; reservedCpu; reservedMemGi; minReplicas } ] }
       webAppAlwaysOn = the stored setting 'WebAppAlwaysOn' when it says true / false (3.1.84, framework point 4: the setting);
       else the tag when it says true / false; else minReplicas >= 1; unknown = left out. No fact = no Sizing.
       Only fields the validator accepts, within its limits (name ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$, cpu <= 64,
       memory <= 512 GiB, minReplicas int 0..30); a value outside them is left out, never sent.
  PURE except Save-PimWebAppSizingFact, whose store calls are seams. ASCII; PS 5.1 + 7; no modules.
#>
Set-StrictMode -Off

function Get-PimWebAppSizingSettingName { <# PURE. LITERAL. The pim.Settings row the updater records the fact in. #> return 'WebAppSizingFact' }
function Get-PimWebAppAlwaysOnTagName { <# PURE. LITERAL. The tag that records the WebAppAlwaysOn setting (WEBAPP-ONDEMAND-1). #> return 'invardia-webapp-alwayson' }
function Get-PimWebAppSizingMaxAgeMinutes { <# PURE. LITERAL. An unchanged fact is written again after this long (countedUtc fresh). #> return 360 }

function Get-PimWebAppSizingProp {
    <# PURE. One key of an ARM object (pscustomobject or dictionary), $null when absent. #>
    param([AllowNull()][object]$Object, [Parameter(Mandatory)][string]$Key)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Key)) { return $Object[$Key] }; return $null }
    $p = $Object.PSObject.Properties[$Key]
    if ($p) { return $p.Value }
    return $null
}

function ConvertTo-PimWebAppSizingNumber {
    <# PURE. A finite number >= 0 as [double], or $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [bool] -or $Value -is [System.DBNull]) { return $null }
    $d = 0.0
    if (-not [double]::TryParse("$Value".Trim(), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $null }
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d) -or $d -lt 0) { return $null }
    return $d
}

function ConvertTo-PimWebAppSizingInt {
    <# PURE. A whole number >= 0 as [int], or $null. #>
    param([AllowNull()][object]$Value)
    $d = ConvertTo-PimWebAppSizingNumber $Value
    if ($null -eq $d -or $d -ne [math]::Floor($d) -or $d -gt [int]::MaxValue) { return $null }
    return [int]$d
}

function ConvertTo-PimWebAppMemoryGi {
    <# PURE. An ACA memory text ("2Gi", "0.5Gi", "512Mi", "1G") as GiB [double], or $null when it cannot be read. #>
    param([AllowNull()][object]$Value)
    $t = "$Value".Trim()
    if ($t -notmatch '^(\d+(\.\d+)?)\s*(Gi|G|Mi|M)?$') { return $null }
    $num = "$($Matches[1])"; $unit = "$($Matches[3])"
    $n = ConvertTo-PimWebAppSizingNumber $num
    if ($null -eq $n) { return $null }
    if ($unit -eq 'Mi' -or $unit -eq 'M') { return [math]::Round($n / 1024, 3) }
    return $n
}

function ConvertTo-PimWebAppSizingFact {
    <#
      PURE. The Manager container app as ARM returns it (GET .../containerApps/<name>) -> the fact
      [ordered]@{ readUtc; name; minReplicas; maxReplicas; cpu; memoryGi; alwaysOnTag }, or $null when -App is not an app.
      cpu / memoryGi = the sum over the app's containers (what the app reserves); a container without a readable value makes
      that sum $null (never a partial number). minReplicas / maxReplicas = template.scale as ARM gives them ($null when absent).
    #>
    param([AllowNull()][object]$App, [datetime]$NowUtc = [datetime]::UtcNow, [string]$Name = '')
    if ($null -eq $App) { return $null }
    $props = Get-PimWebAppSizingProp $App 'properties'
    $tpl = Get-PimWebAppSizingProp $props 'template'
    if ($null -eq $tpl) { return $null }
    $n = "$Name".Trim(); if (-not $n) { $n = "$(Get-PimWebAppSizingProp $App 'name')".Trim() }
    $scale = Get-PimWebAppSizingProp $tpl 'scale'
    $cpu = 0.0; $mem = 0.0; $cpuOk = $true; $memOk = $true; $nC = 0
    foreach ($c in @(Get-PimWebAppSizingProp $tpl 'containers')) {
        if ($null -eq $c) { continue }
        $nC++
        $res = Get-PimWebAppSizingProp $c 'resources'
        $cv = ConvertTo-PimWebAppSizingNumber (Get-PimWebAppSizingProp $res 'cpu'); if ($null -eq $cv) { $cpuOk = $false } else { $cpu += $cv }
        $mv = ConvertTo-PimWebAppMemoryGi (Get-PimWebAppSizingProp $res 'memory'); if ($null -eq $mv) { $memOk = $false } else { $mem += $mv }
    }
    if ($nC -eq 0) { $cpuOk = $false; $memOk = $false }
    $tag = ''
    $tags = Get-PimWebAppSizingProp $App 'tags'
    if ($null -ne $tags) {
        $tn = Get-PimWebAppAlwaysOnTagName
        if ($tags -is [System.Collections.IDictionary]) { foreach ($k in @($tags.Keys)) { if ("$k" -ieq $tn) { $tag = "$($tags[$k])".Trim() } } }
        else { foreach ($p in @($tags.PSObject.Properties)) { if ("$($p.Name)" -ieq $tn) { $tag = "$($p.Value)".Trim() } } }
    }
    return [ordered]@{
        readUtc     = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        name        = $n
        minReplicas = (ConvertTo-PimWebAppSizingInt (Get-PimWebAppSizingProp $scale 'minReplicas'))
        maxReplicas = (ConvertTo-PimWebAppSizingInt (Get-PimWebAppSizingProp $scale 'maxReplicas'))
        cpu         = $(if ($cpuOk) { [math]::Round($cpu, 3) } else { $null })
        memoryGi    = $(if ($memOk) { [math]::Round($mem, 3) } else { $null })
        alwaysOnTag = $tag
    }
}

function Test-PimWebAppSizingFactSame {
    <# PURE. The two facts say the same (readUtc not compared). Either missing = $false. #>
    param([AllowNull()][object]$A, [AllowNull()][object]$B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    foreach ($k in @('name', 'minReplicas', 'maxReplicas', 'cpu', 'memoryGi', 'alwaysOnTag')) {
        if ("$(Get-PimWebAppSizingProp $A $k)" -cne "$(Get-PimWebAppSizingProp $B $k)") { return $false }
    }
    return $true
}

function ConvertFrom-PimWebAppSizingStored {
    <# PURE. A stored value (JSON text or an object) -> an object, or $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [string]) {
        $t = $Value.Trim(); if (-not $t) { return $null }
        try { $o = $t | ConvertFrom-Json; if ($o -is [string]) { $o = $o | ConvertFrom-Json }; return $o } catch { return $null }
    }
    return $Value
}

function Get-PimWebAppSizingUtc {
    <# PURE. An ISO time (text or [datetime]) as UTC [datetime], or $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        # a stored "...Z" read back by ConvertFrom-Json: Utc or Local kind converts correctly; Unspecified is taken as UTC
        if ($Value.Kind -eq [System.DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [System.DateTimeKind]::Utc) }
        return $Value.ToUniversalTime()
    }
    $o = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse("$Value".Trim(), [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $o.UtcDateTime }
    return $null
}

function Save-PimWebAppSizingFact {
    <#
      The updater's half. -App = the Manager app object this run ALREADY read through ARM ($null = not read: nothing is written,
      the last fact stays). -GetSetting { param($Name) } / -SetSetting { param($Name, $Json) } are the store seams. Writes when
      the fact changed or the recorded one is older than -MaxAgeMinutes. NEVER throws, never prints: returns
      @{ written = <bool>; reason = <short text> } for the caller's log.
    #>
    param([AllowNull()][object]$App, [scriptblock]$GetSetting, [scriptblock]$SetSetting, [string]$Name = '',
          [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeMinutes = (Get-PimWebAppSizingMaxAgeMinutes))
    try {
        if ($null -eq $App) { return @{ written = $false; reason = 'the Manager app was not read this run' } }
        if (-not $SetSetting) { return @{ written = $false; reason = 'no store' } }
        $fact = ConvertTo-PimWebAppSizingFact -App $App -NowUtc $NowUtc -Name $Name
        if ($null -eq $fact) { return @{ written = $false; reason = 'the Manager app carries no template' } }
        $prev = $null
        if ($GetSetting) { try { $prev = ConvertFrom-PimWebAppSizingStored (& $GetSetting (Get-PimWebAppSizingSettingName)) } catch { $prev = $null } }
        if ($null -ne $prev -and (Test-PimWebAppSizingFactSame -A $prev -B $fact)) {
            $pt = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $prev 'readUtc')
            if ($pt -and ($NowUtc.ToUniversalTime() - $pt).TotalMinutes -lt $MaxAgeMinutes -and ($NowUtc.ToUniversalTime() - $pt).TotalMinutes -ge 0) { return @{ written = $false; reason = 'unchanged' } }
        }
        & $SetSetting (Get-PimWebAppSizingSettingName) ([pscustomobject]$fact | ConvertTo-Json -Depth 3 -Compress)
        return @{ written = $true; reason = 'recorded' }
    } catch {
        return @{ written = $false; reason = "not recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
}

function Test-PimUplinkSizingOn {
    <# PURE. PIM_UPLINK_SIZING: ON by default; 0 / false / off / no = off (the field's own switch, like the others). #>
    param([AllowNull()][string]$Value = $env:PIM_UPLINK_SIZING)
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Get-PimWebAppAlwaysOn {
    <# PURE. The tag when it says true / false (also 1/0, yes/no, on/off); else minReplicas >= 1; neither known = $null. #>
    param([AllowNull()][string]$Tag, [AllowNull()][object]$MinReplicas)
    $t = "$Tag".Trim()
    if ($t -match '^(?i)(true|1|yes|on)$') { return $true }
    if ($t -match '^(?i)(false|0|no|off)$') { return $false }
    $m = ConvertTo-PimWebAppSizingInt $MinReplicas
    if ($null -ne $m) { return [bool]($m -ge 1) }
    return $null
}

function New-PimUplinkSizingField {
    <#
      PURE. The recorded fact (pim.Settings 'WebAppSizingFact', text or object) -> the heartbeat's Sizing value, or $null
      (no fact / unreadable = no Sizing; nothing is ever invented). Only the validator's fields, within its limits.
    #>
    # -Setting (3.1.84): pim.Settings 'WebAppAlwaysOn' as stored. Framework WEBAPP-ONDEMAND-1 point 4 reports THE SETTING as
    # Sizing.webAppAlwaysOn, so a stored true / false wins (Invardia's webapp-ondemand-mismatch then compares the choice with
    # the running minReplicas); not set / unusable = the tag, else minReplicas (an install that never chose: what it runs).
    param([AllowNull()][object]$Fact, [AllowNull()][object]$Setting = $null)
    $f = ConvertFrom-PimWebAppSizingStored $Fact
    if ($null -eq $f) { return $null }
    $name = "$(Get-PimWebAppSizingProp $f 'name')".Trim()
    $minR = ConvertTo-PimWebAppSizingInt (Get-PimWebAppSizingProp $f 'minReplicas')
    $on = Get-PimWebAppAlwaysOn -Tag "$(Get-PimWebAppSizingProp $f 'alwaysOnTag')" -MinReplicas $minR
    if ($Setting -is [bool]) { $on = [bool]$Setting }
    elseif ($null -ne $Setting -and -not ($Setting -is [System.DBNull])) {
        $sv = "$Setting".Trim().Trim('"').Trim()
        if ($sv -match '^(?i)(true|1|yes|on)$') { $on = $true } elseif ($sv -match '^(?i)(false|0|no|off)$') { $on = $false }
    }
    $item = $null
    if ($name -cmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') {
        $item = [ordered]@{ name = $name; kind = 'app' }
        $cpu = ConvertTo-PimWebAppSizingNumber (Get-PimWebAppSizingProp $f 'cpu'); if ($null -ne $cpu -and $cpu -le 64) { $item['reservedCpu'] = [double]$cpu }
        $mem = ConvertTo-PimWebAppSizingNumber (Get-PimWebAppSizingProp $f 'memoryGi'); if ($null -ne $mem -and $mem -le 512) { $item['reservedMemGi'] = [double]$mem }
        if ($null -ne $minR -and $minR -le 30) { $item['minReplicas'] = [int]$minR }
    }
    if ($null -eq $on -and $null -eq $item) { return $null }
    $out = [ordered]@{}
    $t = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $f 'readUtc')
    if ($t) { $out['countedUtc'] = $t.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    if ($null -ne $on) { $out['webAppAlwaysOn'] = [bool]$on }
    if ($null -ne $item) { $out['items'] = [object[]]@([pscustomobject]$item) }
    return [pscustomobject]$out
}
