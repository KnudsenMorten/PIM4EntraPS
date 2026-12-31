<#
.SYNOPSIS
  WEBAPP-ONDEMAND-1 (framework point 3; PIM's PROOF 2026-12-04, "steps F/E/I") -- the three steps a
  hosted PIM Manager used to run at its START, moved into the UPDATER, so a cold start of a web app scaled to zero only
  serves pages:
    (E) the settings seed  -- Import-PimSettingsSeed: keys of the seed not yet in pim.Settings are added, nothing is ever
                              overwritten (OPM Initialize-PimManagerStore). Hosted, the Manager's seed is the process's
                              $global:PIM_NamingConventions; the updater passes the same (none = nothing added, said).
    (F) the policy templates -- Initialize-PimPolicyTemplateStore: a fresh store is seeded, UNMODIFIED templates follow the
                              shipped ones, customised ones are kept and flagged (BUG-55). The engine applies the STORED
                              templates, so this has to run once per release on an existing install.
    (I) the web app's identity record -- pim.Settings 'ManagerRuntimeIdentity' (WEB-GRAPH-MIN-1), read by the engine's
                              tenant-cache job: the web identity's app id / object id / resource id / name, the product app
                              ids, the SQL admin group, the PIM Activator app names and the break-glass accounts. The
                              Manager built it from its own token; the updater builds it from the Manager app as ARM
                              returns it (the identity the app signs in as -- AZURE_CLIENT_ID -> userAssignedIdentities) --
                              no Graph call, no new right. A field the updater cannot read keeps the recorded value.
  Each step is run and READ BACK; the result is recorded as pim.Settings 'ManagerStartSteps' { version; utc; steps }.
  WHEN: every updater run checks; the steps run when the recorded version is not this updater's VERSION, or the record is
  older than 6 h. NEVER from an updater OLDER than the Manager it serves (a roll run on the old updater would hand an
  upgraded store the old templates) -- the follow-up run on the new updater does it (update-job-entry step 4).
  Never throws; ASCII; PS 5.1 + 7; no modules.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimManagerStartStepsSettingName { <# PURE. LITERAL. #> return 'ManagerStartSteps' }
function Get-PimManagerStartStepsMaxAgeMinutes { <# PURE. LITERAL. #> return 360 }
function Get-PimManagerRuntimeIdentityName {
    <# PURE. LITERAL. The record the engine reads (engine/_shared/PIM-EngineDirectoryFacts.ps1 defines the same name). #>
    if (Get-Command Get-PimManagerRuntimeIdentitySettingName -ErrorAction SilentlyContinue) { return (Get-PimManagerRuntimeIdentitySettingName) }
    return 'ManagerRuntimeIdentity'
}

function ConvertTo-PimStartStepsVersion {
    <# PURE. '3.1.82' / '3.1.82.1' / 'v3.1.82' -> [version] of its first three parts, or $null. #>
    param([AllowNull()][string]$Text)
    $t = "$Text".Trim().TrimStart('v', 'V')
    if ($t -notmatch '^(\d+)\.(\d+)\.(\d+)') { return $null }
    return [version]("{0}.{1}.{2}" -f $Matches[1], $Matches[2], $Matches[3])
}

function Test-PimManagerStartStepsDue {
    <#
      PURE. Should the moved start steps run on THIS updater run? -Own = this updater's VERSION, -Running = the Manager's
      running version (its image tag), -Marker = the stored 'ManagerStartSteps' (text or object). Returns @{ due; reason }.
      An updater OLDER than the Manager never runs them; an unreadable own version never runs them.
    #>
    param([AllowNull()][string]$Own, [AllowNull()][string]$Running, [AllowNull()][object]$Marker, [datetime]$NowUtc = [datetime]::UtcNow,
          [int]$MaxAgeMinutes = (Get-PimManagerStartStepsMaxAgeMinutes))
    $ov = ConvertTo-PimStartStepsVersion $Own
    if ($null -eq $ov) { return @{ due = $false; reason = "this updater's version ('$Own') could not be read" } }
    $rv = ConvertTo-PimStartStepsVersion $Running
    if ($null -ne $rv -and $ov -lt $rv) { return @{ due = $false; reason = "this updater ($ov) is older than the Manager ($rv) -- the updater of $rv runs them" } }
    $m = $Marker
    if ($m -is [string]) { if ($m.Trim()) { try { $m = $m | ConvertFrom-Json } catch { $m = $null } } else { $m = $null } }
    if ($null -eq $m) { return @{ due = $true; reason = 'not recorded yet' } }
    $mv = ConvertTo-PimStartStepsVersion "$($m.version)"
    if ($null -eq $mv -or $mv -ne $ov) { return @{ due = $true; reason = "recorded for $($m.version), this updater is $ov" } }
    if (-not [bool]$m.ok) { return @{ due = $true; reason = 'the last run did not complete them' } }
    # pwsh 7's ConvertFrom-Json turns the stored "...Z" into a [datetime] (Utc or Local kind both convert right; Unspecified = UTC)
    $atUtc = $null
    if ($m.utc -is [datetime]) { $atUtc = $(if ($m.utc.Kind -eq [System.DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($m.utc, [System.DateTimeKind]::Utc) } else { $m.utc.ToUniversalTime() }) }
    else {
        $at = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse("$($m.utc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at)) { $atUtc = $at.UtcDateTime }
    }
    if ($null -eq $atUtc) { return @{ due = $true; reason = 'the record carries no time' } }
    $age = ($NowUtc.ToUniversalTime() - $atUtc).TotalMinutes
    if ($age -ge $MaxAgeMinutes -or $age -lt 0) { return @{ due = $true; reason = "recorded $([int]$age) min ago" } }
    return @{ due = $false; reason = 'done for this version' }
}

function Get-PimManagerAppEnvValue {
    <# PURE. One environment value of the Manager app's containers (plain value only, never a secretRef), '' when absent. #>
    param([AllowNull()][object]$App, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $App -or $null -eq $App.properties -or $null -eq $App.properties.template) { return '' }
    foreach ($c in @($App.properties.template.containers)) { foreach ($e in @($c.env)) { if ($e -and "$($e.name)" -eq $Name -and "$($e.value)".Trim()) { return "$($e.value)".Trim() } } }
    return ''
}

function Get-PimManagerAppSignInIdentity {
    <#
      PURE. The identity the Manager app signs in as, from the app as ARM returns it: the user-assigned identity whose client id
      is the app's AZURE_CLIENT_ID (else its only user-assigned one), else the system-assigned one. @{ appId; objectId;
      resourceId; name; kind = user | system | '' }. Ids lower case.
    #>
    param([AllowNull()][object]$App)
    $o = [ordered]@{ appId = ''; objectId = ''; resourceId = ''; name = ''; kind = '' }
    if ($null -eq $App -or $null -eq $App.identity) { return [pscustomobject]$o }
    $cid = (Get-PimManagerAppEnvValue -App $App -Name 'AZURE_CLIENT_ID').ToLowerInvariant()
    $ua = @()
    $uai = $App.identity.userAssignedIdentities
    if ($null -ne $uai) {
        if ($uai -is [System.Collections.IDictionary]) { foreach ($k in @($uai.Keys)) { $ua += [pscustomobject]@{ id = "$k"; v = $uai[$k] } } }
        else { foreach ($p in @($uai.PSObject.Properties)) { $ua += [pscustomobject]@{ id = "$($p.Name)"; v = $p.Value } } }
    }
    $pick = $null
    if ($cid) { $pick = @($ua | Where-Object { "$($_.v.clientId)".Trim().ToLowerInvariant() -eq $cid }) | Select-Object -First 1 }
    if (-not $pick -and -not $cid -and $ua.Count -eq 1) { $pick = $ua[0] }
    if ($pick) {
        $o.kind = 'user'; $o.resourceId = "$($pick.id)"; $o.name = @("$($pick.id)" -split '/')[-1]
        $o.appId = "$($pick.v.clientId)".Trim().ToLowerInvariant(); $o.objectId = "$($pick.v.principalId)".Trim().ToLowerInvariant()
    } elseif ("$($App.identity.principalId)".Trim() -and -not $cid) {
        $o.kind = 'system'; $o.objectId = "$($App.identity.principalId)".Trim().ToLowerInvariant(); $o.name = "$($App.name)"
        $o.resourceId = "$($App.id)"
    }
    return [pscustomobject]$o
}

function Get-PimActivatorAppNamesFromSource {
    <# PURE. The PIM Activator app names as the shipped builder declares them (tools/pim-activator/_PimActivatorBuild.ps1 text). #>
    param([AllowNull()][string]$Text)
    return @([regex]::Matches("$Text", "appName\s*=\s*'([^']+)'") | ForEach-Object { $_.Groups[1].Value.Trim() } | Where-Object { $_ } | Select-Object -Unique)
}

function New-PimManagerRuntimeIdentityRecord {
    <#
      PURE. The 'ManagerRuntimeIdentity' record from the Manager app (ARM) + what the updater read; -Previous = the stored record.
      Every field the updater could not read ('' / $null / -BreakGlassRead:$false) keeps the PREVIOUS value -- the record never
      loses an answer because one read failed. Shape = the Manager's (Save-PimManagerRuntimeIdentityRecord, 3.0.69).
    #>
    param([AllowNull()][object]$App, [AllowNull()][object]$Previous, [string[]]$ActivatorAppNames = @(), [string[]]$BreakGlassAccounts = @(),
          [bool]$BreakGlassRead = $true, [string]$SqlAdminGroupName = '', [string]$SqlAdminGroupId = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $prev = $Previous
    if ($prev -is [string]) { if ($prev.Trim()) { try { $prev = $prev | ConvertFrom-Json } catch { $prev = $null } } else { $prev = $null } }
    $pv = { param($n) if ($null -ne $prev -and $prev.PSObject.Properties[$n]) { $prev.$n } else { $null } }
    $keep = { param($new, $n) if ("$new".Trim()) { "$new" } else { "$(& $pv $n)" } }
    $me = Get-PimManagerAppSignInIdentity -App $App
    $prod = @(@('PIM_ClientId', 'PIM_EngineClientId', 'PIM_ManagedIdentityClientId', 'PIM_ManagerMiAppId', 'PIM_SqlClientId', 'PIM_SqlAdminIdentityClientId', 'AZURE_CLIENT_ID') |
        ForEach-Object { Get-PimManagerAppEnvValue -App $App -Name $_ } | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $prod.Count) { $prod = @(@(& $pv 'productAppIds') | Where-Object { "$_".Trim() }) }
    $act = @(@($ActivatorAppNames) | Where-Object { "$_".Trim() } | Select-Object -Unique)
    if (-not $act.Count) { $act = @(@(& $pv 'activatorAppNames') | Where-Object { "$_".Trim() }) }
    $bg = $(if ($BreakGlassRead) { @(@($BreakGlassAccounts) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ -match '@' -and $_ -notmatch '^<' } | Select-Object -Unique | Select-Object -First 25) } else { @(@(& $pv 'breakGlassAccounts') | Where-Object { "$_".Trim() }) })
    $grpId = if ("$SqlAdminGroupId".Trim()) { "$SqlAdminGroupId".Trim().ToLowerInvariant() } else { Get-PimManagerAppEnvValue -App $App -Name 'PIM_SQL_ADMIN_GROUP_ID' }
    return [ordered]@{
        appId = (& $keep $me.appId 'appId'); objectId = (& $keep $me.objectId 'objectId'); resourceId = (& $keep $me.resourceId 'resourceId'); name = (& $keep $me.name 'name')
        containerAppName = (& $keep "$(if ($App) { $App.name })" 'containerAppName'); productAppIds = @($prod)
        sqlAdminGroupName = (& $keep $SqlAdminGroupName 'sqlAdminGroupName'); sqlAdminGroupId = (& $keep $grpId 'sqlAdminGroupId')
        activatorAppNames = @($act); breakGlassAccounts = @($bg); recordedUtc = $NowUtc.ToUniversalTime().ToString('o'); recordedBy = 'updater'
    }
}

function Invoke-PimManagerStartSteps {
    <#
      THE UPDATER'S STEP. Runs (E) (F) (I) when Test-PimManagerStartStepsDue says so, each READ BACK, then records the marker.
      Seams (all scriptblocks): -GetSetting { param($Name) } (the stored value; THROWS on a store error), -SetSetting
      { param($Name, $Json) }, -SeedSettings { -> added count } (E), -PolicyTemplates { -> Initialize-PimPolicyTemplateStore's
      result } (F), -ReadBreakGlass { -> string[] } (THROWS when unreadable), -ReadSqlAdminGroup { -> the object id of the group
      that is the administrator of the database server; '' = not known }. Never throws. Returns @{ ran; ok; reason; lines[] }.
    #>
    param([AllowNull()][object]$App, [string]$OwnVersion, [string]$RunningVersion, [hashtable]$Seed,
          [Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting,
          [scriptblock]$SeedSettings, [scriptblock]$PolicyTemplates, [scriptblock]$ReadBreakGlass, [scriptblock]$ReadSqlAdminGroup,
          [string[]]$ActivatorAppNames = @(), [string]$SqlAdminGroupName = '', [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Force)
    $lines = New-Object System.Collections.Generic.List[string]
    try {
        $marker = $null; try { $marker = & $GetSetting (Get-PimManagerStartStepsSettingName) } catch { $marker = $null }
        $due = Test-PimManagerStartStepsDue -Own $OwnVersion -Running $RunningVersion -Marker $marker -NowUtc $NowUtc
        if (-not $Force -and -not $due.due) { return [pscustomobject]@{ ran = $false; ok = $true; reason = "$($due.reason)"; lines = @() } }
        $steps = [ordered]@{}
        # (E) the settings seed: only keys not yet stored; read back = every seed key is now in the store
        try {
            $sd = $(if ($Seed -is [hashtable]) { $Seed } else { @{} })
            if (-not $sd.Count) { $steps['settingsSeed'] = 'nothing to seed (this process carries no seed; hosted, the Manager carried none either)' }
            elseif (-not $SeedSettings) { $steps['settingsSeed'] = 'FAILED: no seed runner' }
            else {
                $added = [int](& $SeedSettings)
                $miss = @(@($sd.Keys) | Where-Object { $null -eq (& $GetSetting "$_") })
                $steps['settingsSeed'] = $(if ($miss.Count) { "FAILED: $($miss.Count) key(s) not in the store after the seed ($(@($miss | Select-Object -First 5) -join ', '))" } else { "$added added; every seed key read back" })
            }
        } catch { $steps['settingsSeed'] = "FAILED: $((("$($_.Exception.Message)") -split "`n")[0])" }
        # (F) the policy templates; read back = the store holds the templates the step reported
        try {
            if (-not $PolicyTemplates) { $steps['policyTemplates'] = 'FAILED: the template store is not loaded in the updater' }
            else {
                $pt = & $PolicyTemplates
                $stored = & $GetSetting 'PolicyTemplates'
                if ($stored -is [string] -and $stored.Trim()) { try { $stored = $stored | ConvertFrom-Json } catch { } }
                # the store keeps templates = { <id> = <template> } (PIM-PolicyTemplateStore.ps1): one entry per id
                $tp = $(if ($null -ne $stored) { $stored.templates } else { $null })
                $n = $(if ($null -eq $tp) { 0 } elseif ($tp -is [System.Collections.IDictionary]) { $tp.Count } elseif ($tp -is [array]) { @($tp | Where-Object { $_ }).Count } else { @($tp.PSObject.Properties).Count })
                $steps['policyTemplates'] = $(if ($null -eq $stored -or $n -lt 1 -or ($null -ne $pt.count -and $n -ne [int]$pt.count)) { "FAILED: the store holds $n template(s) after the step (it reported $($pt.count))" } else { "$n in the store ($($pt.reason)); read back" })
            }
        } catch { $steps['policyTemplates'] = "FAILED: $((("$($_.Exception.Message)") -split "`n")[0])" }
        # (I) the web app's identity record; read back = the stored record names the same web identity
        try {
            if ($null -eq $App) { $steps['runtimeIdentity'] = 'FAILED: the Manager app was not read this run' }
            else {
                $prev = $null; try { $prev = & $GetSetting (Get-PimManagerRuntimeIdentityName) } catch { $prev = $null }
                $bg = @(); $bgOk = $true
                if ($ReadBreakGlass) { try { $bg = @(& $ReadBreakGlass) } catch { $bgOk = $false } } else { $bgOk = $false }
                # which group owns the database, by its id: it is known again when it gets another name (Get-PimQueueProtectedSqlAdminGroupIds)
                $dbOwner = ''; if ($ReadSqlAdminGroup) { try { $dbOwner = "$(& $ReadSqlAdminGroup)".Trim() } catch { $dbOwner = '' } }
                $rec = New-PimManagerRuntimeIdentityRecord -SqlAdminGroupId $dbOwner -App $App -Previous $prev -ActivatorAppNames $ActivatorAppNames -BreakGlassAccounts $bg -BreakGlassRead $bgOk -SqlAdminGroupName $SqlAdminGroupName -NowUtc $NowUtc
                & $SetSetting (Get-PimManagerRuntimeIdentityName) ([pscustomobject]$rec | ConvertTo-Json -Depth 4 -Compress)
                $back = & $GetSetting (Get-PimManagerRuntimeIdentityName)
                if ($back -is [string] -and $back.Trim()) { try { $back = $back | ConvertFrom-Json } catch { } }
                # recordedUtc is not compared as text: pwsh 7 reads it back as a [datetime]
                $okI = ($null -ne $back -and "$($back.objectId)" -eq "$($rec.objectId)" -and "$($back.appId)" -eq "$($rec.appId)" -and "$($back.recordedBy)" -eq 'updater' -and
                        "$($back.containerAppName)" -eq "$($rec.containerAppName)" -and "$($back.sqlAdminGroupId)" -eq "$($rec.sqlAdminGroupId)")
                $steps['runtimeIdentity'] = $(if (-not $okI) { 'FAILED: the record did not read back as written' } elseif (-not "$($rec.objectId)") { 'recorded, but the web identity could not be read from the app (kept as recorded before)' } else { "recorded for $($rec.name) ($($rec.objectId)); read back" })
                if ($ReadSqlAdminGroup -and -not $dbOwner) { $steps['runtimeIdentity'] += "; which group owns the database could not be read$(if ("$($rec.sqlAdminGroupId)") { ' (kept as recorded before)' })" }
            }
        } catch { $steps['runtimeIdentity'] = "FAILED: $((("$($_.Exception.Message)") -split "`n")[0])" }
        $allOk = -not @($steps.Values | Where-Object { "$_" -match '^FAILED' }).Count
        foreach ($k in @($steps.Keys)) { $lines.Add("$k`: $($steps[$k])") }
        try {
            & $SetSetting (Get-PimManagerStartStepsSettingName) ([pscustomobject][ordered]@{ version = "$OwnVersion"; utc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); ok = [bool]$allOk; steps = [pscustomobject]$steps } | ConvertTo-Json -Depth 4 -Compress)
        } catch { $allOk = $false; $lines.Add("the record of this run was not written: $((("$($_.Exception.Message)") -split "`n")[0])") }
        return [pscustomobject]@{ ran = $true; ok = [bool]$allOk; reason = "$($due.reason)"; lines = @($lines.ToArray()) }
    } catch {
        return [pscustomobject]@{ ran = $false; ok = $false; reason = "not run: $((("$($_.Exception.Message)") -split "`n")[0])"; lines = @($lines.ToArray()) }
    }
}
