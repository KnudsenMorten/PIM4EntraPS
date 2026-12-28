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
         { countedUtc; webAppAlwaysOn; items: [ { name; kind = 'app'; reservedCpu; reservedMemGi; minReplicas },
                                                { name; kind = 'job'; reservedCpu; reservedMemGi; overridePinned; autoRaises } ] }
       The second item is the engine job (ENGINE-SIZE-1), from pim.Settings 'EngineSizingFact' (Save-PimEngineSizingFact, the updater).
       webAppAlwaysOn = the stored setting 'WebAppAlwaysOn' when it says true / false (3.1.84, framework point 4: the setting);
       else the tag when it says true / false; else minReplicas >= 1; unknown = left out. No fact = no Sizing.
       Only fields the validator accepts, within its limits (name ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$, cpu <= 64,
       memory <= 512 GiB, minReplicas int 0..30); a value outside them is left out, never sent.
  PURE except Save-PimWebAppSizingFact, whose store calls are seams. ASCII; PS 5.1 + 7; no modules.
#>
#Requires -Version 5.1
Set-StrictMode -Off
if (-not (Get-Command Get-PimUplinkSwitchText -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-GovernedSettings.ps1') }   # DATA-PIM-011: the report switches live in pim.Setting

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

# ---- ENGINE-SIZE-1 (owner 2026-12-17): the ENGINE job beside the web app -- what it reserves, whether the size is pinned, each raise ----
function Get-PimEngineSizingSettingName { <# PURE. LITERAL. The pim.Settings row the updater records the engine's size in. #> return 'EngineSizingFact' }
function Get-PimEngineSizingSendHours { <# PURE. LITERAL. A fact older than this is not sent: the updater reads the engine every 15 minutes and writes at least every 6 h. #> return 48 }

function ConvertTo-PimEngineSizingFact {
    <#
      PURE. The engine job as ARM returns it -> { readUtc; name; cpu; memoryGi; pinned; raises [ { atUtc; from; to; reason } ] }, $null when -Job
      is no job. -Size = the size this run just wrote (else the job's own); -Raised 'memory' | 'timeout' + -From '2.0 CPU / 4.0Gi' add one
      raise to those of -Previous (the newest 3). cpu / memoryGi that cannot be read = $null, never a default.
    #>
    param([AllowNull()][object]$Job, [AllowNull()][object]$Size = $null, [string]$Raised = '', [string]$From = '', [AllowNull()][object]$Previous = $null,
          [bool]$Pinned = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Job) { return $null }
    $c0 = @(Get-PimWebAppSizingProp (Get-PimWebAppSizingProp (Get-PimWebAppSizingProp $Job 'properties') 'template') 'containers')[0]
    if ($null -eq $c0) { return $null }
    $res = Get-PimWebAppSizingProp $c0 'resources'
    $cpu = ConvertTo-PimWebAppSizingNumber $(if ($Size) { $Size.Cpu } else { Get-PimWebAppSizingProp $res 'cpu' })
    $mem = ConvertTo-PimWebAppMemoryGi $(if ($Size) { $Size.Memory } else { Get-PimWebAppSizingProp $res 'memory' })
    $iso = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $raises = @(@(Get-PimWebAppSizingProp (ConvertFrom-PimWebAppSizingStored $Previous) 'raises') | Where-Object { $_ })
    if ($Raised -and $null -ne $cpu -and $null -ne $mem -and $From -match '^\s*([\d.]+) CPU / ([\d.]+)\s*Gi') {
        $fc = ConvertTo-PimWebAppSizingNumber $Matches[1]; $fm = ConvertTo-PimWebAppSizingNumber $Matches[2]
        $raises = @([pscustomobject]@{ atUtc = $iso; from = ('{0}/{1}' -f $fc.ToString('0.###', $inv), $fm.ToString('0.###', $inv)); to = ('{0}/{1}' -f $cpu.ToString('0.###', $inv), $mem.ToString('0.###', $inv)); reason = $(if ($Raised -eq 'memory') { 'oom-restart' } else { 'other' }) }) + $raises
    }
    return [ordered]@{ readUtc = $iso; name = "$(Get-PimWebAppSizingProp $Job 'name')".Trim(); cpu = $cpu; memoryGi = $mem; pinned = $Pinned; raises = [object[]]@($raises | Select-Object -First 3) }
}

function Save-PimEngineSizingFact {
    <# The updater's half: records the fact when it changed or the recorded one is 6 h old. Same seams, same answer as Save-PimWebAppSizingFact.
       NEVER throws. #>
    param([AllowNull()][object]$Job, [AllowNull()][object]$Size = $null, [string]$Raised = '', [string]$From = '', [bool]$Pinned = $false,
          [scriptblock]$GetSetting, [scriptblock]$SetSetting, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeMinutes = (Get-PimWebAppSizingMaxAgeMinutes))
    try {
        if ($null -eq $Job) { return @{ written = $false; reason = 'the engine job was not read this run' } }
        if (-not $SetSetting) { return @{ written = $false; reason = 'no store' } }
        $prev = $null; if ($GetSetting) { $prev = ConvertFrom-PimWebAppSizingStored (& $GetSetting (Get-PimEngineSizingSettingName)) }
        $fact = ConvertTo-PimEngineSizingFact -Job $Job -Size $Size -Raised $Raised -From $From -Previous $prev -Pinned $Pinned -NowUtc $NowUtc
        if ($null -eq $fact) { return @{ written = $false; reason = 'the engine job carries no template' } }
        if (-not $Raised -and $null -ne $prev) {
            $same = $true; foreach ($k in 'name', 'cpu', 'memoryGi', 'pinned') { if ("$(Get-PimWebAppSizingProp $prev $k)" -ne "$($fact[$k])") { $same = $false } }
            $pt = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $prev 'readUtc'); $age = $(if ($pt) { ($NowUtc.ToUniversalTime() - $pt).TotalMinutes } else { -1 })
            if ($same -and $age -ge 0 -and $age -lt $MaxAgeMinutes) { return @{ written = $false; reason = 'unchanged' } }
        }
        & $SetSetting (Get-PimEngineSizingSettingName) (ConvertTo-Json -InputObject ([pscustomobject]$fact) -Depth 4 -Compress)
        return @{ written = $true; reason = 'recorded' }
    } catch { return @{ written = $false; reason = "not recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

function ConvertTo-PimEngineSizingItem {
    <# PURE. The recorded fact -> the heartbeat's Sizing item of kind 'job' (Invardia heartbeatstate.ts sizingItem), $null = not sent: no fact, a name
       the validator refuses, older than 48 h. A number that is not known is left out, never 0. #>
    param([AllowNull()][object]$Fact, [datetime]$NowUtc = [datetime]::UtcNow)
    $f = ConvertFrom-PimWebAppSizingStored $Fact; if ($null -eq $f) { return $null }
    $name = "$(Get-PimWebAppSizingProp $f 'name')".Trim(); $t = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $f 'readUtc')
    if ($name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$' -or -not $t -or $t -gt $NowUtc.ToUniversalTime().AddMinutes(5) -or ($NowUtc.ToUniversalTime() - $t).TotalHours -ge (Get-PimEngineSizingSendHours)) { return $null }
    $i = [ordered]@{ name = $name; kind = 'job' }
    $cpu = ConvertTo-PimWebAppSizingNumber (Get-PimWebAppSizingProp $f 'cpu'); if ($null -ne $cpu -and $cpu -gt 0 -and $cpu -le 64) { $i['reservedCpu'] = [double]$cpu }
    $mem = ConvertTo-PimWebAppSizingNumber (Get-PimWebAppSizingProp $f 'memoryGi'); if ($null -ne $mem -and $mem -gt 0 -and $mem -le 512) { $i['reservedMemGi'] = [double]$mem }
    $pin = Get-PimWebAppSizingProp $f 'pinned'; if ($pin -is [bool]) { $i['overridePinned'] = $pin }
    $sz = '^\d{1,2}(\.\d{1,3})?/\d{1,3}(\.\d{1,3})?$'
    $r = @(foreach ($x in @(Get-PimWebAppSizingProp $f 'raises' | Where-Object { $_ })) {
        $at = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $x 'atUtc'); $a = "$(Get-PimWebAppSizingProp $x 'from')"; $b = "$(Get-PimWebAppSizingProp $x 'to')"; $w = "$(Get-PimWebAppSizingProp $x 'reason')"
        if ($at -and $a -match $sz -and $b -match $sz -and $w -cin 'oom-restart', 'cpu-sustained', 'other') { [pscustomobject][ordered]@{ atUtc = $at.ToString('yyyy-MM-ddTHH:mm:ssZ'); from = $a; to = $b; reason = $w } } })
    if ($r.Count) { $i['autoRaises'] = [object[]]@($r | Select-Object -First 3) }
    return [pscustomobject]$i
}

function Test-PimUplinkSizingOn {
    <# PURE. PIM_UPLINK_SIZING: ON by default; 0 / false / off / no = off (the field's own switch, like the others). #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'SIZING'))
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

# ---- WEBAPP-IDLE-PROOF-1 (framework WEBAPP-ONDEMAND-1 v3 point 9 / HEARTBEAT-FIELDS v9, live on Invardia 1.0.1831) ----------
# Two optional SOFT Sizing keys:
#   webAppAlwaysOnSource  default | install | settings (support is never sent by PIM: no Support-app path sets the choice) --
#                         where the 24x7 / on-demand choice came from: the stored setting 'WebAppAlwaysOn' -> settings; else
#                         the app's tag invardia-webapp-alwayson (the install parameter -WebAppAlwaysOn) -> install; else the
#                         product default -> default. The same order as Resolve-PimWebAppAlwaysOn. With webAppAlwaysOn only.
#   webAppIdleHours24h    0..24 -- the updater's DAILY read of the Manager's ARM metric Replicas (PT1H, Minimum, the 24 h before
#                         the read): the hours whose minimum was 0. Recorded in pim.Settings 'WebAppIdleFact' (its own row:
#                         the sizing fact is rewritten from ARM on every change and would drop it). Repeated on every Sizing
#                         heartbeat while the reading is under 26 h old; LEFT OUT (never 0) when the read failed / was refused
#                         (a failed read replaces the reading, so the repeat stops), within 24 h after the install, and within
#                         24 h after a change of webAppAlwaysOn (a reading taken before change + 24 h is never sent).
# The read uses the Contributor the updater already holds on the PIM resource group (it covers Microsoft.Insights/metrics/read
# on the app) -- no new right. The ARM call is the caller's seam (-ReadMetrics); this library makes none of its own.
function Get-PimWebAppIdleSettingName { <# PURE. LITERAL. The pim.Settings row of the idle reading. #> return 'WebAppIdleFact' }
function Get-PimWebAppIdleMaxAgeHours { <# PURE. LITERAL. A reading is repeated while it is younger than this (framework: 26 h). #> return 26 }
function Get-PimWebAppIdleQuietHours { <# PURE. LITERAL. No reading for this long after an install / a change of webAppAlwaysOn. #> return 24 }
function Get-PimWebAppIdleReadEveryHours { <# PURE. LITERAL. The daily read: due again after this long (24 h less one 15-minute slot). #> return 23.75 }
function Get-PimWebAppAlwaysOnSources { <# PURE. LITERAL. Invardia's closed list (HEARTBEAT-FIELDS v9). #> return @('default', 'install', 'settings', 'support') }

function ConvertTo-PimWebAppSizingFlag {
    <# PURE. true / false (1/0, yes/no, on/off, a JSON-quoted word, a [bool]) -> $true / $false; anything else -> $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $t = "$Value".Trim().Trim('"').Trim()
    if ($t -match '^(?i)(true|1|yes|on)$') { return $true }
    if ($t -match '^(?i)(false|0|no|off)$') { return $false }
    return $null
}

function Get-PimWebAppAlwaysOnSource {
    <# PURE. The setting (raw) + the app's tag -> settings | install | default (Resolve-PimWebAppAlwaysOn's order). #>
    param([AllowNull()][object]$Setting, [AllowNull()][string]$Tag = '')
    if ($null -ne (ConvertTo-PimWebAppSizingFlag $Setting)) { return 'settings' }
    if ($null -ne (ConvertTo-PimWebAppSizingFlag $Tag)) { return 'install' }
    return 'default'
}

function Get-PimWebAppIdleMetricsPath {
    <# PURE. The ARM metrics read for the app: Replicas, PT1H, Minimum, the 24 h ending at -ToUtc. '' without an app id. #>
    param([AllowNull()][string]$AppId, [Parameter(Mandatory)][datetime]$ToUtc)
    $id = "$AppId".Trim().TrimEnd('/')
    if ($id -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.App/containerApps/[^/?]+$') { return '' }
    $to = $ToUtc.ToUniversalTime(); $from = $to.AddHours(-24)
    $ts = '{0}/{1}' -f $from.ToString('yyyy-MM-ddTHH:mm:ssZ'), $to.ToString('yyyy-MM-ddTHH:mm:ssZ')
    return "$id/providers/Microsoft.Insights/metrics?api-version=2023-10-01&metricnames=Replicas&interval=PT1H&aggregation=Minimum&timespan=$ts"
}

function ConvertFrom-PimWebAppIdleMetrics {
    <#
      PURE. ARM's metrics answer -> @{ ok; idleHours (0..24 or $null); reason }. Per hour (timeStamp) the minimum of Replicas;
      with more than one series the hour counts as idle only when EVERY series' minimum is 0. An hour without a minimum is not
      counted. No data point with a minimum at all = not ok (never a 0).
    #>
    param([AllowNull()][object]$Answer)
    $a = ConvertFrom-PimWebAppSizingStored $Answer
    if ($null -eq $a) { return @{ ok = $false; idleHours = $null; reason = 'no metrics answer' } }
    $byHour = @{}
    foreach ($m in @(Get-PimWebAppSizingProp $a 'value')) {
        if ($null -eq $m) { continue }
        foreach ($s in @(Get-PimWebAppSizingProp $m 'timeseries')) {
            if ($null -eq $s) { continue }
            foreach ($d in @(Get-PimWebAppSizingProp $s 'data')) {
                if ($null -eq $d) { continue }
                $mn = ConvertTo-PimWebAppSizingNumber (Get-PimWebAppSizingProp $d 'minimum')
                $tt = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $d 'timeStamp')
                if ($null -eq $mn -or $null -eq $tt) { continue }
                $k = $tt.ToString('yyyy-MM-ddTHH:mm:ssZ')
                if (-not $byHour.ContainsKey($k) -or $mn -gt $byHour[$k]) { $byHour[$k] = $mn }
            }
        }
    }
    if ($byHour.Count -eq 0) { return @{ ok = $false; idleHours = $null; reason = 'the metric Replicas returned no data' } }
    $keys = @($byHour.Keys | Sort-Object | Select-Object -Last 24)
    $n = @($keys | Where-Object { $byHour[$_] -eq 0 }).Count
    return @{ ok = $true; idleHours = [int]$n; reason = '' }
}

function Test-PimWebAppIdleReadDue {
    <#
      PURE. Is the daily read due? Never within 24 h after the install (-InstalledUtc) or after a change of webAppAlwaysOn
      (-ChangedUtc). Else due when there is no reading, the last read (ok or not) is a day old, or the last reading was taken
      before change + 24 h (the first new reading comes on the first read at least 24 h after the change).
    #>
    param([AllowNull()][object]$Previous, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][object]$InstalledUtc = $null, [AllowNull()][object]$ChangedUtc = $null)
    $now = $NowUtc.ToUniversalTime(); $q = Get-PimWebAppIdleQuietHours
    $inst = Get-PimWebAppSizingUtc $InstalledUtc; $chg = Get-PimWebAppSizingUtc $ChangedUtc
    if ($inst -and $now -lt $inst.AddHours($q)) { return @{ due = $false; reason = 'less than 24 h since the install' } }
    if ($chg -and $now -lt $chg.AddHours($q)) { return @{ due = $false; reason = 'less than 24 h since webAppAlwaysOn changed' } }
    $p = ConvertFrom-PimWebAppSizingStored $Previous
    $last = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $p 'readUtc')
    if ($null -eq $last) { return @{ due = $true; reason = 'no reading yet' } }
    if ($chg -and $last -lt $chg.AddHours($q)) { return @{ due = $true; reason = 'the last reading is from before the change' } }
    if ($last -gt $now -or ($now - $last).TotalHours -ge (Get-PimWebAppIdleReadEveryHours)) { return @{ due = $true; reason = 'daily' } }
    return @{ due = $false; reason = 'read today' }
}

function Invoke-PimWebAppIdleRead {
    <#
      THE UPDATER'S DAILY STEP (WEBAPP-IDLE-PROOF-1). -App = the Manager app this run already read (and applied); -ReadMetrics
      { param($Path) } = the ARM read (GET; throws on an error); -GetSetting / -SetSetting = the store seams. Records
      pim.Settings 'WebAppIdleFact' { readUtc; ok; idleHours; reason; alwaysOn; changedUtc; installedUtc }:
        alwaysOn    what the app runs now (minReplicas >= 1); a different value than the recorded one = a CHANGE: changedUtc = now
        installedUtc the app's systemData.createdAt
      A failed / refused read is recorded as ok = false WITH the time, so the repeat stops (never a 0). NEVER throws, never
      prints: returns @{ ran; ok; idleHours; reason; written }.
    #>
    param([AllowNull()][object]$App, [scriptblock]$ReadMetrics, [scriptblock]$GetSetting, [scriptblock]$SetSetting, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{ ran = $false; ok = $false; idleHours = $null; reason = ''; written = $false }
    try {
        $now = $NowUtc.ToUniversalTime()
        if ($null -eq $App) { $out.reason = 'the Manager app was not read this run'; return $out }
        if (-not $SetSetting) { $out.reason = 'no store'; return $out }
        $prev = $null
        if ($GetSetting) { try { $prev = ConvertFrom-PimWebAppSizingStored (& $GetSetting (Get-PimWebAppIdleSettingName)) } catch { $prev = $null } }
        $props = Get-PimWebAppSizingProp $App 'properties'
        $minR = ConvertTo-PimWebAppSizingInt (Get-PimWebAppSizingProp (Get-PimWebAppSizingProp (Get-PimWebAppSizingProp $props 'template') 'scale') 'minReplicas')
        if ($null -eq $minR -and $null -ne (Get-PimWebAppSizingProp $props 'template')) { $minR = 0 }   # no minReplicas on a template = 0 (what Container Apps uses)
        $curOn = $(if ($null -eq $minR) { $null } else { [bool]($minR -ge 1) })
        $prevOn = ConvertTo-PimWebAppSizingFlag (Get-PimWebAppSizingProp $prev 'alwaysOn')
        $chg = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $prev 'changedUtc')
        $changedNow = ($null -ne $curOn -and $null -ne $prevOn -and $curOn -ne $prevOn)
        if ($changedNow) { $chg = $now }
        $inst = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp (Get-PimWebAppSizingProp $App 'systemData') 'createdAt')
        $iso = { param($t) if ($t) { $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null } }
        $rec = [ordered]@{ readUtc = (Get-PimWebAppSizingProp $prev 'readUtc'); ok = [bool](ConvertTo-PimWebAppSizingFlag (Get-PimWebAppSizingProp $prev 'ok'))
                           idleHours = (ConvertTo-PimWebAppSizingInt (Get-PimWebAppSizingProp $prev 'idleHours')); reason = "$(Get-PimWebAppSizingProp $prev 'reason')"
                           alwaysOn = $(if ($null -ne $curOn) { $curOn } else { $prevOn }); changedUtc = (& $iso $chg); installedUtc = (& $iso $inst) }
        $rt = Get-PimWebAppSizingUtc $rec.readUtc; $rec.readUtc = (& $iso $rt)
        $due = Test-PimWebAppIdleReadDue -Previous $prev -NowUtc $now -InstalledUtc $inst -ChangedUtc $chg
        if ($due.due) {
            $out.ran = $true
            $path = Get-PimWebAppIdleMetricsPath -AppId "$(Get-PimWebAppSizingProp $App 'id')" -ToUtc $now
            $res = $null
            if (-not $path) { $res = @{ ok = $false; idleHours = $null; reason = 'the Manager app carries no resource id' } }
            elseif (-not $ReadMetrics) { $res = @{ ok = $false; idleHours = $null; reason = 'no metrics reader' } }
            else {
                try { $res = ConvertFrom-PimWebAppIdleMetrics (& $ReadMetrics $path) }
                catch {
                    $m = ((("$($_.Exception.Message)") -split "`n")[0]).Trim()
                    if ($m.Length -gt 180) { $m = $m.Substring(0, 180) }
                    $why = $(if ($m -match '(?i)\b403\b|AuthorizationFailed|Forbidden') { "refused (403) -- the updater's existing rights do not cover the metrics read: $m" } else { "the metrics read failed: $m" })
                    $res = @{ ok = $false; idleHours = $null; reason = $why }
                }
            }
            $rec.readUtc = $now.ToString('yyyy-MM-ddTHH:mm:ssZ'); $rec.ok = [bool]$res.ok
            $rec.idleHours = $(if ($res.ok) { [int]$res.idleHours } else { $null }); $rec.reason = "$($res.reason)"
            $out.ok = [bool]$res.ok; $out.idleHours = $rec.idleHours; $out.reason = $rec.reason
        } else { $out.reason = "$($due.reason)" }
        $instPrev = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $prev 'installedUtc')
        if ($due.due -or $changedNow -or $null -eq $prev -or "$(& $iso $instPrev)" -ne "$($rec.installedUtc)" -or ($null -eq $prevOn -and $null -ne $curOn)) {
            & $SetSetting (Get-PimWebAppIdleSettingName) ([pscustomobject]$rec | ConvertTo-Json -Depth 3 -Compress)
            $out.written = $true
        }
        return $out
    } catch {
        $out.reason = "not recorded ($((("$($_.Exception.Message)") -split "`n")[0]))"
        return $out
    }
}

function Get-PimWebAppIdleHeartbeatValue {
    <#
      PURE. The recorded reading -> webAppIdleHours24h as [int] 0..24, or $null = LEFT OUT (never 0 on doubt): no fact, a
      failed / refused read, a reading 26 h old or older (or from the future), within 24 h after the install or a change of
      webAppAlwaysOn (now or the reading), or a reading taken before change + 24 h. A value outside 0..24 / not whole = $null.
    #>
    param([AllowNull()][object]$IdleFact, [datetime]$NowUtc = [datetime]::UtcNow)
    $f = ConvertFrom-PimWebAppSizingStored $IdleFact
    if ($null -eq $f) { return $null }
    if ((ConvertTo-PimWebAppSizingFlag (Get-PimWebAppSizingProp $f 'ok')) -ne $true) { return $null }
    $now = $NowUtc.ToUniversalTime(); $q = Get-PimWebAppIdleQuietHours
    $rt = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $f 'readUtc')
    if ($null -eq $rt -or $rt -gt $now.AddMinutes(5) -or ($now - $rt).TotalHours -ge (Get-PimWebAppIdleMaxAgeHours)) { return $null }
    foreach ($k in 'installedUtc', 'changedUtc') {
        $t = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $f $k)
        if ($t -and ($now -lt $t.AddHours($q) -or $rt -lt $t.AddHours($q))) { return $null }
    }
    $raw = Get-PimWebAppSizingProp $f 'idleHours'
    if ($raw -is [bool]) { return $null }
    $n = ConvertTo-PimWebAppSizingInt $raw
    if ($null -eq $n -or $n -lt 0 -or $n -gt 24) { return $null }
    return [int]$n
}

function New-PimUplinkSizingField {
    <#
      PURE. The recorded fact (pim.Settings 'WebAppSizingFact', text or object) -> the heartbeat's Sizing value, or $null
      (no fact / unreadable = no Sizing; nothing is ever invented). Only the validator's fields, within its limits.
    #>
    # -Setting (3.1.84): pim.Settings 'WebAppAlwaysOn' as stored. Framework WEBAPP-ONDEMAND-1 point 4 reports THE SETTING as
    # Sizing.webAppAlwaysOn, so a stored true / false wins (Invardia's webapp-ondemand-mismatch then compares the choice with
    # the running minReplicas); not set / unusable = the tag, else minReplicas (an install that never chose: what it runs).
    # -IdleFact / -NowUtc (WEBAPP-IDLE-PROOF-1, 3.1.93): pim.Settings 'WebAppIdleFact' -> webAppIdleHours24h (soft: left out on
    # any doubt, Get-PimWebAppIdleHeartbeatValue); webAppAlwaysOnSource goes with webAppAlwaysOn. -IdleFields $false = neither.
    param([AllowNull()][object]$Fact, [AllowNull()][object]$Setting = $null, [AllowNull()][object]$IdleFact = $null, [datetime]$NowUtc = [datetime]::UtcNow,
          [bool]$IdleFields = $true, [AllowNull()][object]$EngineFact = $null)
    # ENGINE-SIZE-1: the engine job is an item of its own; without the web app's fact it is sent alone
    $eng = $null; try { $eng = ConvertTo-PimEngineSizingItem -Fact $EngineFact -NowUtc $NowUtc } catch { $eng = $null }
    $f = ConvertFrom-PimWebAppSizingStored $Fact
    if ($null -eq $f) {
        if ($null -eq $eng) { return $null }
        $et = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp (ConvertFrom-PimWebAppSizingStored $EngineFact) 'readUtc')
        return [pscustomobject][ordered]@{ countedUtc = $et.ToString('yyyy-MM-ddTHH:mm:ssZ'); items = [object[]]@($eng) }
    }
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
    if ($null -eq $on -and $null -eq $item -and $null -eq $eng) { return $null }
    $out = [ordered]@{}
    $t = Get-PimWebAppSizingUtc (Get-PimWebAppSizingProp $f 'readUtc')
    if ($t) { $out['countedUtc'] = $t.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    if ($null -ne $on) { $out['webAppAlwaysOn'] = [bool]$on }
    if ($IdleFields) {
        # SOFT, each on its own: a value outside the closed list / 0..24 is left out ALONE, never the block (and never thrown)
        if ($null -ne $on) {
            try {
                $src = Get-PimWebAppAlwaysOnSource -Setting $Setting -Tag "$(Get-PimWebAppSizingProp $f 'alwaysOnTag')"
                if ((Get-PimWebAppAlwaysOnSources) -ccontains $src -and $src -cne 'support') { $out['webAppAlwaysOnSource'] = $src }
            } catch { }
        }
        try { $idle = Get-PimWebAppIdleHeartbeatValue -IdleFact $IdleFact -NowUtc $NowUtc; if ($null -ne $idle) { $out['webAppIdleHours24h'] = [int]$idle } } catch { }
    }
    $all = @(@($(if ($null -ne $item) { [pscustomobject]$item }), $eng) | Where-Object { $null -ne $_ })
    if ($all.Count) { $out['items'] = [object[]]$all }
    return [pscustomobject]$out
}
