#Requires -Version 5.1
<#
.SYNOPSIS
  WEBAPP-ONDEMAND-1 points 2 + 5 and WEBAPP-ALWAYSON-APPLY-1 (framework; owner 2026-11-29 / 2026-12-04) -- the Manager web
  app runs ON DEMAND (min replicas 0) by default, or 24x7 (min replicas 1) when the customer chose it. The UPDATER applies
  the choice; the web identity only stores it.

.DESCRIPTION
  THE CHOICE  pim.Settings 'WebAppAlwaysOn' (JSON true / false; written by the Manager's Settings page, PUT
              /api/settings/webapp-alwayson) and the app's tag 'invardia-webapp-alwayson' (written by the install parameter
              -WebAppAlwaysOn, and by the updater when the setting decided). Resolve-PimWebAppAlwaysOn: the SETTING when it is
              set, else the TAG, else the product default (on demand) -- the same order as SecurityInsight
              (Resolve-SIWebAppAlwaysOn). A value that is not true / false is ignored, and said.
  THE APPLY   Invoke-PimWebAppAlwaysOnApply (the updater, every run incl. the 15-minute check; framework WEBAPP-ALWAYSON-APPLY-1):
              GET the app FRESH -> Get-PimWebAppAlwaysOnPlan -> when min replicas or the tag differ: ONE PATCH of the whole
              template as read (every container, probe and scale rule kept; scale.minReplicas set; revisionSuffix dropped)
              plus the app's tags (+ the choice's tag when the setting / tag decided -- the product default writes no tag,
              so a later default change still moves it, as SI), a busy app waited out (Invoke-PimArmBusyRetry, read AGAIN
              after a wait), then READ BACK. An app still provisioning (a roll in flight) is left for the next run -- a
              template read before a roll finished must never be written back over it. Uses the Contributor the updater
              already holds on the PIM resource group (PIM-RightsList.ps1) -- no new right.
  EXISTING    (WEBAPP-ONDEMAND-1 point 5, owner 2026-11-29) an install that never chose (no setting, no tag) moves to the
              product default, on demand, on its next update (rings 0/1 first, a normal release; 3.1.84). One with a stored
              setting or the tag keeps what it says; a chosen 24x7 never lowers a minimum raised above 1. The move is gated by
              the literal Get-PimWebAppAlwaysOnMoveUnchosen ($true; $false would keep what each install runs with). Point 3
              (nothing but serving pages runs in the web app) is proven first and guarded by Test-PimWebAppAlwaysOn section I.
              A NEW install is created on demand (min 0) unless -WebAppAlwaysOn.
  Never throws from the apply; ASCII; PS 5.1 + 7; no modules.
#>
Set-StrictMode -Off

function Get-PimWebAppAlwaysOnSettingName { <# PURE. LITERAL. The pim.Settings row the Manager's Settings page writes. #> return 'WebAppAlwaysOn' }
function Get-PimWebAppAlwaysOnDefault { <# PURE. LITERAL. WEBAPP-ONDEMAND-1 point 1: on demand by default. #> return $false }
function Get-PimWebAppAlwaysOnMoveUnchosen {
    <# PURE. LITERAL. WEBAPP-ONDEMAND-1 point 5 (owner 2026-11-29: "each product moves its fleet to the new default in a normal
       release (rings 0/1 first). An install whose customer or owner chose 24x7 keeps it."): $true = an install with NO choice
       (no setting 'WebAppAlwaysOn', no tag invardia-webapp-alwayson) moves to the product default, on demand, on its next
       update. $false would keep the min replicas it runs with (the switch, kept for a hold). #>
    return $true
}
function Get-PimWebAppAlwaysOnTag {
    <# PURE. LITERAL. The tag (same name in every product). PIM-WebAppSizing.ps1 reports it; the name is defined once there when loaded. #>
    if (Get-Command Get-PimWebAppAlwaysOnTagName -ErrorAction SilentlyContinue) { return (Get-PimWebAppAlwaysOnTagName) }
    return 'invardia-webapp-alwayson'
}

function ConvertTo-PimWebAppAlwaysOnFlag {
    <# PURE. true / false (also 1/0, yes/no, on/off, a JSON-quoted word, a [bool]) -> $true / $false; anything else -> $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $t = "$Value".Trim().Trim('"').Trim().ToLowerInvariant()
    if ($t -in @('true', '1', 'yes', 'on', '$true')) { return $true }
    if ($t -in @('false', '0', 'no', 'off', '$false')) { return $false }
    return $null
}

function Resolve-PimWebAppAlwaysOn {
    <#
      PURE. Does the web app run 24x7? -Setting = pim.Settings 'WebAppAlwaysOn' (raw text / value; $null or '' = not set),
      -Tag = the app's tag invardia-webapp-alwayson ('' = none). The setting when set, else the tag, else the default.
      Returns @{ on; minReplicas; source = setting | tag | default; note }.
    #>
    param([AllowNull()][object]$Setting, [AllowNull()][string]$Tag = '')
    $note = ''
    $s = ConvertTo-PimWebAppAlwaysOnFlag $Setting
    if ($null -ne $s) { return [pscustomobject]@{ on = [bool]$s; minReplicas = $(if ($s) { 1 } else { 0 }); source = 'setting'; note = '' } }
    $st = "$Setting".Trim().Trim('"').Trim()
    if ($st -and $st -ne 'null') { $note = ("WebAppAlwaysOn = '{0}' is not true / false -- ignored" -f $st) }
    $t = ConvertTo-PimWebAppAlwaysOnFlag $Tag
    if ($null -ne $t) { return [pscustomobject]@{ on = [bool]$t; minReplicas = $(if ($t) { 1 } else { 0 }); source = 'tag'; note = $note } }
    if ("$Tag".Trim()) {
        $tn = "the tag {0} = '{1}' is not true / false -- ignored" -f (Get-PimWebAppAlwaysOnTag), "$Tag".Trim()
        $note = $(if ($note) { "$note; $tn" } else { $tn })
    }
    $d = [bool](Get-PimWebAppAlwaysOnDefault)
    return [pscustomobject]@{ on = $d; minReplicas = $(if ($d) { 1 } else { 0 }); source = 'default'; note = $note }
}

function Get-PimWebAppAlwaysOnAppTag {
    <# PURE. The app's tag invardia-webapp-alwayson (name compared case-insensitively), '' when absent. #>
    param([AllowNull()][object]$App)
    if ($null -eq $App) { return '' }
    $tags = $null
    if ($App -is [System.Collections.IDictionary]) { if ($App.Contains('tags')) { $tags = $App['tags'] } } elseif ($App.PSObject.Properties['tags']) { $tags = $App.tags }
    if ($null -eq $tags) { return '' }
    $tn = Get-PimWebAppAlwaysOnTag
    if ($tags -is [System.Collections.IDictionary]) { foreach ($k in @($tags.Keys)) { if ("$k" -ieq $tn) { return "$($tags[$k])".Trim() } }; return '' }
    foreach ($p in @($tags.PSObject.Properties)) { if ("$($p.Name)" -ieq $tn) { return "$($p.Value)".Trim() } }
    return ''
}

function Get-PimWebAppAlwaysOnAppMinReplicas {
    <# PURE. template.scale.minReplicas of the app as [int]; absent = 0 (what Container Apps uses), unreadable = $null. #>
    param([AllowNull()][object]$App)
    if ($null -eq $App -or $null -eq $App.properties -or $null -eq $App.properties.template) { return $null }
    $sc = $App.properties.template.scale
    if ($null -eq $sc -or $null -eq $sc.minReplicas -or "$($sc.minReplicas)".Trim() -eq '') { return 0 }
    $n = 0
    if ([int]::TryParse("$($sc.minReplicas)".Trim(), [ref]$n)) { return $n }
    return $null
}

function Get-PimWebAppAlwaysOnPlan {
    <#
      PURE. The app as ARM returns it + the stored setting -> @{ ok; change; on; source; note; curMin; wantMin; tag; wantTag;
      writeTag; detail }. writeTag = the choice was SET (setting or tag) and the app's tag does not already say it; the product
      default writes no tag (WEBAPP-ONDEMAND-1 point 5, the same as SI). ok = $false when the app carries no template.
    #>
    param([AllowNull()][object]$App, [AllowNull()][object]$Setting, [string]$AppName = 'ca-pim-manager')
    $tag = Get-PimWebAppAlwaysOnAppTag -App $App
    $r = Resolve-PimWebAppAlwaysOn -Setting $Setting -Tag $tag
    $cur = Get-PimWebAppAlwaysOnAppMinReplicas -App $App
    if ($null -eq $cur) {
        return [pscustomobject]@{ ok = $false; change = $false; on = $r.on; source = $r.source; note = $r.note; curMin = $null; wantMin = $r.minReplicas; tag = $tag; wantTag = ''; writeTag = $false
            detail = "the web app $AppName carries no readable template -- 24x7 / on demand not applied" }
    }
    if ($r.source -eq 'default' -and -not (Get-PimWebAppAlwaysOnMoveUnchosen)) {
        # point 5 on HOLD (only when the literal says $false): no choice stored -> the app keeps what it runs with now; no write
        $kOn = ([int]$cur -ge 1)
        $kWhat = $(if ($kOn) { '24x7 (one replica always)' } else { 'on demand (no replica while idle; a request starts one)' })
        return [pscustomobject]@{ ok = $true; change = $false; minChange = $false; on = [bool]$kOn; source = 'current'; note = $r.note
            curMin = $cur; wantMin = $cur; tag = $tag; wantTag = ''; writeTag = $false
            detail = "web app $AppName runs $kWhat (no choice stored: kept as it runs now) -- unchanged" }
    }
    $want = [int]$r.minReplicas
    $wantTag = $(if ($r.on) { 'true' } else { 'false' })
    $writeTag = ($r.source -ne 'default' -and "$tag" -cne $wantTag)
    # a choice of 24x7 never LOWERS a minimum the customer raised above 1 (only 0 <-> 1 is ours); on demand is always 0
    $minChange = $(if ($r.on) { $cur -lt 1 } else { $cur -ne 0 })
    $what = $(if ($r.on) { '24x7 (one replica always)' } else { 'on demand (no replica while idle; a request starts one)' })
    $why = switch ($r.source) { 'setting' { 'chosen in Settings' } 'tag' { "the app's tag $(Get-PimWebAppAlwaysOnTag)" } default { 'the product default' } }
    $detail = $(if ($minChange -or $writeTag) {
        "web app $AppName -> $what ($why): min replicas $cur -> $(if ($minChange) { $want } else { $cur })$(if ($writeTag) { "; tag $(Get-PimWebAppAlwaysOnTag) = $wantTag" })"
    } else { "web app $AppName runs $what ($why) -- unchanged" })
    return [pscustomobject]@{ ok = $true; change = [bool]($minChange -or $writeTag); minChange = [bool]$minChange; on = [bool]$r.on; source = $r.source; note = $r.note
        curMin = $cur; wantMin = $(if ($minChange) { $want } else { $cur }); tag = $tag; wantTag = $wantTag; writeTag = [bool]$writeTag; detail = $detail }
}

function New-PimWebAppAlwaysOnPatchBody {
    <#
      PURE. The ONE PATCH body: the app's WHOLE template as read (a template PATCH replaces the container list) with
      scale.minReplicas = -MinReplicas and revisionSuffix left out (a reused suffix is refused), plus -- when -WriteTag -- every
      tag the app has and the choice's tag. Never the configuration (ARM returns secrets without values).
    #>
    param([Parameter(Mandatory)][object]$App, [Parameter(Mandatory)][int]$MinReplicas, [switch]$WriteTag, [string]$TagValue = '')
    $tpl = ($App.properties.template | ConvertTo-Json -Depth 40 -Compress) | ConvertFrom-Json
    if ($tpl.PSObject.Properties['revisionSuffix']) { $tpl.PSObject.Properties.Remove('revisionSuffix') }
    if ($null -eq $tpl.scale) { $tpl | Add-Member -NotePropertyName scale -NotePropertyValue ([pscustomobject]@{}) -Force }
    $tpl.scale | Add-Member -NotePropertyName minReplicas -NotePropertyValue ([int]$MinReplicas) -Force
    # 24x7 with a max below the min is refused by ARM: max is at least the min
    $mx = 0; if ($null -ne $tpl.scale.maxReplicas -and [int]::TryParse("$($tpl.scale.maxReplicas)", [ref]$mx) -and $mx -lt $MinReplicas) { $tpl.scale.maxReplicas = [int]$MinReplicas }
    $body = [ordered]@{ properties = [ordered]@{ template = $tpl } }
    if ($WriteTag) {
        $tg = [ordered]@{}
        $tags = $App.tags
        if ($null -ne $tags) {
            if ($tags -is [System.Collections.IDictionary]) { foreach ($k in @($tags.Keys)) { $tg["$k"] = "$($tags[$k])" } }
            else { foreach ($p in @($tags.PSObject.Properties)) { $tg["$($p.Name)"] = "$($p.Value)" } }
        }
        foreach ($k in @($tg.Keys)) { if ("$k" -ieq (Get-PimWebAppAlwaysOnTag) -and "$k" -cne (Get-PimWebAppAlwaysOnTag)) { $tg.Remove($k) } }
        $tg[(Get-PimWebAppAlwaysOnTag)] = "$TagValue"
        $body['tags'] = $tg
    }
    return $body
}

function Invoke-PimWebAppAlwaysOnApply {
    <#
      THE UPDATER'S STEP (WEBAPP-ALWAYSON-APPLY-1). -Arm { param($Method, $Path, $Body) } (the updater's ARM seam; $Path carries
      ?api-version), -Setting = the stored 'WebAppAlwaysOn' (raw). Never throws. Returns
      @{ ok; changed; busy; on; source; detail; note; app (the app as read back, $null when not read) }.
      ok = nothing to do, or done AND read back. A read-back that does not show the choice = ok $false (the next run tries again).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$AppName = 'ca-pim-manager',
          [Parameter(Mandatory)][scriptblock]$Arm, [AllowNull()][object]$Setting, [int[]]$BusyWaits = @(20, 20, 20), [scriptblock]$Sleep,
          [int]$ReadBackAttempts = 6, [int]$ReadBackDelaySec = 10, [string]$ApiVersion = '2025-01-01')   # ACA-WRITE-API-1: a Container Apps write and its GET use 2025-01-01 or newer
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$AppName`?api-version=$ApiVersion"
    $res = { param($ok, $ch, $d, $p, $a, $busy) [pscustomobject]@{ ok = [bool]$ok; changed = [bool]$ch; busy = [bool]$busy; on = $(if ($p) { $p.on } else { $null }); source = $(if ($p) { "$($p.source)" } else { '' }); note = $(if ($p) { "$($p.note)" } else { '' }); detail = "$d"; app = $a } }
    try {
        $app = & $Arm 'GET' $path $null
        if (-not $app) { return (& $res $false $false "the web app $AppName was not found -- 24x7 / on demand not applied" $null $null $false) }
        $plan = Get-PimWebAppAlwaysOnPlan -App $app -Setting $Setting -AppName $AppName
        if (-not $plan.ok) { return (& $res $false $false $plan.detail $plan $app $false) }
        if (-not $plan.change) { return (& $res $true $false $plan.detail $plan $app $false) }
        $ps = "$($app.properties.provisioningState)".Trim()
        if ($ps -and $ps -notin @('Succeeded', 'Failed', 'Canceled')) {
            return (& $res $false $false "web app $AppName is $ps (an update is in flight) -- 24x7 / on demand is applied by the next run" $plan $app $true)
        }
        $try = @{ n = 0 }
        [void](Invoke-PimArmBusyRetry -Waits $BusyWaits -Sleep $Sleep -Write {
            $try.n++
            $aw = $app
            if ($try.n -gt 1) { $fresh = & $Arm 'GET' $path $null; if ($fresh) { $aw = $fresh } }
            $pw = Get-PimWebAppAlwaysOnPlan -App $aw -Setting $Setting -AppName $AppName
            if (-not $pw.ok -or -not $pw.change) { return $null }   # someone else set it while this run waited
            & $Arm 'PATCH' $path (New-PimWebAppAlwaysOnPatchBody -App $aw -MinReplicas ([int]$pw.wantMin) -WriteTag:([bool]$pw.writeTag) -TagValue $pw.wantTag) })
        # READ BACK: min replicas and (when written) the tag, as the app declares them now
        $back = $null; $okBack = $false
        for ($ra = 1; $ra -le [Math]::Max(1, $ReadBackAttempts); $ra++) {
            try {
                $back = & $Arm 'GET' $path $null
                $bMin = Get-PimWebAppAlwaysOnAppMinReplicas -App $back
                $bTag = Get-PimWebAppAlwaysOnAppTag -App $back
                $okBack = ($null -ne $bMin -and [int]$bMin -eq [int]$plan.wantMin -and (-not $plan.writeTag -or "$bTag" -ceq $plan.wantTag))
                if ($okBack) { break }
            } catch { }
            if ($ra -lt $ReadBackAttempts -and $ReadBackDelaySec -gt 0) { Start-Sleep -Seconds $ReadBackDelaySec }
        }
        $d = "$($plan.detail)$(if ($okBack) { ' -- read back' } else { ' -- did NOT read back; the next run tries again' })"
        return (& $res $okBack $true $d $plan $back $false)
    } catch {
        $m = (("$($_.Exception.Message)") -split "`n")[0]
        if ($m -match '(?i)OperationInProgress|active provisioning operation') { return (& $res $false $false "web app $AppName was busy -- 24x7 / on demand is applied by the next run" $null $null $true) }
        return (& $res $false $false "24x7 / on demand not applied to $AppName`: $m" $null $null $false)
    }
}

function Get-PimWebAppAlwaysOnState {
    <#
      PURE. What the Manager's Settings card shows. -SettingRaw = the stored 'WebAppAlwaysOn' text ($null = no row);
      -Fact = the updater's last read of the app (pim.Settings 'WebAppSizingFact': minReplicas, alwaysOnTag, readUtc).
      Returns @{ stored = on | off | unset | invalid; chosen (bool, what applies by the setting -> tag -> default order);
      source; applied = on | off | unknown (the app as the updater last read it); appliedUtc; pending (the updater has not
      applied the choice yet); note }.
    #>
    param([AllowNull()][object]$SettingRaw, [AllowNull()][object]$Fact)
    $sv = $SettingRaw
    if ($sv -is [string] -and $sv.Trim()) { try { $sv = $sv | ConvertFrom-Json } catch { } }
    $f = ConvertTo-PimWebAppAlwaysOnFlag $sv
    $stored = $(if ($null -eq $SettingRaw -or "$SettingRaw".Trim() -eq '' -or "$SettingRaw".Trim() -eq 'null') { 'unset' } elseif ($null -eq $f) { 'invalid' } elseif ($f) { 'on' } else { 'off' })
    $fo = $Fact
    if ($fo -is [string]) { if ($fo.Trim()) { try { $fo = $fo | ConvertFrom-Json } catch { $fo = $null } } else { $fo = $null } }
    $tag = ''; $min = $null; $at = ''
    if ($null -ne $fo) {
        $tag = "$($fo.alwaysOnTag)".Trim()
        $n = 0; if ($null -ne $fo.minReplicas -and [int]::TryParse("$($fo.minReplicas)", [ref]$n)) { $min = $n }
        # pwsh 7's ConvertFrom-Json turns the stored "...Z" into a [datetime]: back to ISO UTC text (Unspecified = UTC)
        $ru = $fo.readUtc
        if ($ru -is [datetime]) { if ($ru.Kind -eq [System.DateTimeKind]::Unspecified) { $ru = [datetime]::SpecifyKind($ru, [System.DateTimeKind]::Utc) }; $at = $ru.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
        else { $at = "$ru" }
    }
    $r = Resolve-PimWebAppAlwaysOn -Setting $sv -Tag $tag
    $applied = $(if ($null -eq $min) { 'unknown' } elseif ($min -ge 1) { 'on' } else { 'off' })
    $chosen = [bool]$r.on; $src = "$($r.source)"
    # point 5 on HOLD only (Get-PimWebAppAlwaysOnMoveUnchosen = $false): with no choice stored the app keeps what it runs with --
    # the card then shows that, not a pending move the updater would never make
    if ($src -eq 'default' -and -not (Get-PimWebAppAlwaysOnMoveUnchosen) -and $applied -ne 'unknown') { $chosen = ($applied -eq 'on'); $src = 'current' }
    $pending = ($applied -eq 'unknown' -or ($applied -eq 'on') -ne $chosen)
    return [ordered]@{ setting = (Get-PimWebAppAlwaysOnSettingName); tag = (Get-PimWebAppAlwaysOnTag); stored = $stored; chosen = $chosen; source = $src
        default = [bool](Get-PimWebAppAlwaysOnDefault); applied = $applied; appliedMinReplicas = $min; appliedUtc = $at; pending = [bool]$pending; note = "$($r.note)" }
}
