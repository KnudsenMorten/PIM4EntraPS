<#
.SYNOPSIS
    The rules of Import-PimEnvironmentBackup.ps1 -- PURE (no SQL, no network), so they are tested offline
    (tests/Test-PimEnvironmentImport.ps1).
.DESCRIPTION
    An environment's PIM store, restored from its backup (a BACPAC), is copied into ANOTHER environment that already
    runs: its definitions (pim.Rows), its settings (pim.Settings), its audit trail (pim.AuditEvents) and its commit undo
    snapshots (pim.Backups). Operator 2026-10-04, after the internal environment was deleted without an export: "everything
    into the internal environment, keep the audit trail too".

    SETTINGS -- one action per name (Get-PimImportSettingAction):
      skip    the TARGET environment's own identity or runtime state; copying it would make the target pose as the source
              (licence, mail sender, URLs, update/scheduler state, run history, uplink / install keys, RFA store, caches,
              stale mass-change holds) -- Test-PimImportSettingNeverCopy names them.
      union   people lists: ManagerAccess.managerAccess and PortalAdmins.portalAdmins, joined on `identity`. Nobody loses
              access; on a clash the TARGET's entry (role) wins -- importing never raises or lowers a current admin.
      copy    the target has none.
      merge   both are JSON objects: the source's keys win, keys only the target has are KEPT, nested objects merged the
              same way (FeatureGates.gates, NamingConventions, AdminTapIssuance ...). AdminTapIssuance matters: without it the
              engine would treat every imported admin as never having had a TAP.
      replace both exist and are arrays / plain values: the source wins.
      same    identical: nothing to do.
    ROWS: a (Entity, Key) the target lacks is inserted; one it has is LEFT ALONE and reported (never overwritten).
    AUDIT: every source row is APPENDED (append-only: nothing in the target is changed) with its original time and actor;
           one more row records the import itself. A re-run appends nothing twice (the import marker carries the source
           range and is checked first).
    BACKUPS: a snapshot id the target lacks is inserted.
    CHANGE QUEUE: never imported -- an old environment's queued work must not run again (reported by status).
#>
#Requires -Version 5.1

$script:PimImportNeverCopyExact = @(
    'License', 'MailSender', 'ManagerUrl', 'UpdateState', 'SchedulerTriggers', 'SchedulerTickJobId', 'JobRunHistory',
    'ConvergenceState', 'EngineItemFailures', 'HybridWorkerHeartbeat', 'HybridAdSyncLive', 'HybridAdSyncLiveWatch',
    'RecalcSignature', 'RecalcEntitySignatures', 'CommitWatch', 'CommitOutcomes', 'AlertFeed', 'AlertReceipts', 'DriftAlertState', 'DatabaseJobCheck', 'ApiKeys',
    'UplinkState', 'TelemetryInstallId', 'InvardiaInstallKey', 'InvardiaInstallKeySource', 'InstallKeyClaimState', 'LicenceRequestState', 'LicenceRequestAsked',
    'LicenceRequestToken', 'InstallId', 'InstallEdition', 'EditionUpgrade', 'RfaSettings', 'UnmanagedAdmins', 'AzResPolicyMassHold',
    'AzResPolicyMassChangeApproval', 'GroupsPolicyMassHold', 'RemoveRowAbsentSeen', 'TenantCacheState', 'RingOrder',
    'GroupsPolicyMassChangeApproval', 'EntraRolePolicyMassHold', 'EntraRolePolicyMassChangeApproval',   # CODE REVIEW 2 (2026-10-13)
    'EnvironmentName',  # this environment's own display name ("Contoso (test)") -- never carried to another one
    'DemoMode', 'DemoGuestGroup',   # s98: a live demo's own switch -- an import never turns another environment into a demo
    'SignedRequests', 'SignedRequestStats', 'SignedRequestJudged', 'SupportChangeHeld', 'SignedProofAlertState', 'SignedRequestsRecorded', 'SignedRequestsTrail', 'SignedRequestsTrailIndex',   # ENFORCE-SAFE-WAY-1 (3.1.97): the target's own observe days and mode
    'DownlinkIntentsApplied', 'TakenBackHere' <# comes along within one company: Join-PimImportTakenBack #>, 'SharedNamesNotTaken', 'SharedPeopleNotGiven', 'SharedPackageRefused',   # what the managing company decided and what was done with it HERE
    'UpdateBegun', 'UpdateRunOpen', 'UpdateNowState', 'UpdateNowAudited',   # 3.1.97: which update began, stands open or was ordered HERE
    'SignedReleasesKept', 'UpdateBrokenHere', 'UpdateFirstStart', 'ImagesThatWorked',   # UPDATE-WAY-BACK-1: what Invardia signed for THIS installation, and which version stopped working HERE
    'SecurityReleaseTaken',   # UPDATE-1.6 (g) (3.1.102): which versions THIS installation took as security releases
    'AccessGrantMigration',   # ACCESS-ROLLBACK-1: how far THIS environment's access table is, and what its old list held
    'UpdateSwitchMarks',   # UPDATES-SWITCH-SECURITY-1 (3.1.97): which person set the updates switches HERE, under which text
    'LogRepeatSeen',    # §100.46: which repeating log lines THIS environment already printed (runtime state)
    'AdminDeletePins', 'AdminAccountKnown', 'AdminAccountKnownAd', 'EmergencyAccountsForWorker', 'GuardHoldsWorker', 'GuardReleasesUsed', 'DatabaseLook', 'ServerGroupsWritten',   # which account belongs to a name there says nothing here; review 1 fixes 2026-10-13 (decision 54): another environment's pinned account deletes are never this one's
    'EmergencyListLooked', 'EmergencyUnnamedGuard', 'EmergencyListUnknownSince', 'StandingGlobalAdmins',   # EMERGENCY-UNNAMED-1: what is on record about the emergency list in THIS database, what waits here, and who is Global Administrator here
    'OwnerIdentities', 'GuardApprovals', 'GuardReleases', 'GuardHolds', 'AdminCheckMail', 'LeaverHoldMail', 'LeaverOpen', 'AdminTapHeld', 'PassReceivers', 'OwnerOtherAccount', 'OwnerAccountGone', 'SupportProposalMailState', 'SupportGroupReport', 'GuardLimits', 'HybridAdCleanupApproval', 'HybridAdServerAutoGroupsApproval', 'AdServerAutoGroups', 'AdServerAutoGroupsWaiting', 'AdServerAutoGroupsProgress', 'AdCleanupResult', 'AdCleanupLocalAdmin',   # PIM 100.119 B1: another environment's approvals / releases / holds are not this one's, and a guard's limit is set here by a SuperAdmin (audited), never carried in
    'SecondPersonApproval', 'SecondPersonApprovalChange', 'ApprovalSelfApprove',   # SECOND-PERSON-OPTIONAL-1: whether a second person must approve is decided HERE
    'GuardReleaseSecondPerson',   # GUARD-CHANGE-SECOND-1: an import must not switch the second person off past the second SuperAdmin HERE
    'GuardLeaverFirstTime',   # LEAVER-FIRST-TIME-AUTO-1: whether accounts go off without a yes is decided HERE, on Guards
    'ReconcileRemovalMode', 'EnableAutomaticOffboarding',   # REVIEW FIXES 2026-10-13: the TARGET's own protection switches -- an import never changes whether THIS environment removes leftovers or offboards on its own; they are set on its Settings page (confirmation + the count shown)
    'WorkloadPrereqs',   # checks made against the SOURCE's engine identity (2026-10-04: the new internal environment showed the old one's green checks)
    # DENY-ENDS-ACCESS-1 (3.1.98, as in the configuration backup's never-copy list): the engine's own record of denied ends, the people's
    # extension decisions (merged into that record at every read: a source's later "approve" would lift a Deny made HERE) and the last
    # list of upcoming ends (a source end date past a Deny HERE would count that Deny as used up) belong to THIS install
    'AccessEndState', 'AutoExtendDecisions', 'AutoExtendOutlook'
)
$script:PimImportNeverCopyPrefix = @('JobRunOutput:', 'SchedulerState', 'SchedulerLease', 'JobScope', 'HybridAdSyncMemory', 'DeltaSkipState:')   # 100.122 F1: the AD sync's memory belongs to one tenant; 70.17: a job's skip state is this store's own
$script:PimImportUnion = @{ ManagerAccess = 'managerAccess'; PortalAdmins = 'portalAdmins' }

function Remove-PimImportAccessObjectIds {
    <# PURE. SEC-90: the ManagerAccess JSON ({"managerAccess":[...]} or a bare list) with every entry's 'objectId' removed.
       Text that does not parse, or holds no objectId, is returned unchanged. #>
    param([AllowNull()][AllowEmptyString()][string]$Json)
    if (-not "$Json".Trim() -or "$Json" -notmatch '"objectId"') { return $Json }
    $v = $null; try { $v = "$Json" | ConvertFrom-Json } catch { return $Json }
    $strip = { param($list) @(foreach ($e in @($list)) { if ($null -eq $e) { continue }; $o = [ordered]@{}; foreach ($p in $e.PSObject.Properties) { if ($p.Name -ne 'objectId') { $o[$p.Name] = $p.Value } }; [pscustomobject]$o }) }
    if ("$Json".TrimStart().StartsWith('{') -and $v.PSObject.Properties['managerAccess']) {
        $o = [ordered]@{}; foreach ($p in $v.PSObject.Properties) { $o[$p.Name] = $p.Value }
        $o['managerAccess'] = @(& $strip $v.managerAccess)
        return ([pscustomobject]$o | ConvertTo-Json -Depth 20 -Compress)
    }
    if ("$Json".TrimStart().StartsWith('[')) { return (ConvertTo-Json -InputObject @(& $strip $v) -Depth 20 -Compress) }
    return $Json
}

function Test-PimImportSettingNeverCopy {
    <# PURE. True for a setting that is the TARGET environment's own identity / runtime state. #>
    param([Parameter(Mandatory)][string]$Name)
    if ($script:PimImportNeverCopyExact -contains $Name) { return $true }
    foreach ($p in $script:PimImportNeverCopyPrefix) { if ($Name.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

function ConvertFrom-PimImportJson {
    param([AllowNull()][AllowEmptyString()][string]$Json)
    if (-not "$Json".Trim()) { return $null }
    try { return ($Json | ConvertFrom-Json) } catch { return "$Json" }
}

function Merge-PimImportObject {
    <# PURE. Deep merge: the source's keys win, keys only the target has are kept; nested objects merged the same way. #>
    param([AllowNull()][object]$Target, [AllowNull()][object]$Source)
    $isObj = { param($v) $null -ne $v -and $v -is [System.Management.Automation.PSCustomObject] }
    if (-not (& $isObj $Target) -or -not (& $isObj $Source)) { return $Source }
    $out = [ordered]@{}
    foreach ($p in $Target.PSObject.Properties) { $out[$p.Name] = $p.Value }
    foreach ($p in $Source.PSObject.Properties) {
        if ($out.Contains($p.Name) -and (& $isObj $out[$p.Name]) -and (& $isObj $p.Value)) { $out[$p.Name] = Merge-PimImportObject -Target $out[$p.Name] -Source $p.Value }
        else { $out[$p.Name] = $p.Value }
    }
    return [pscustomobject]$out
}

function Join-PimImportPeople {
    <# PURE. Union of two people lists on `identity` (case-insensitive); the TARGET's entry wins a clash. Returns @{ list; added }. #>
    param([object[]]$Target = @(), [object[]]$Source = @())
    $seen = @{}; $list = New-Object System.Collections.Generic.List[object]; $added = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($Target)) { if ($null -eq $e) { continue }; $k = "$($e.identity)".Trim().ToLowerInvariant(); if ($k) { $seen[$k] = $true }; $list.Add($e) }
    foreach ($e in @($Source)) { if ($null -eq $e) { continue }; $k = "$($e.identity)".Trim().ToLowerInvariant(); if (-not $k -or $seen.ContainsKey($k)) { continue }; $seen[$k] = $true; $list.Add($e); $added.Add("$($e.identity)") }
    return @{ list = $list.ToArray(); added = $added.ToArray() }
}

function Join-PimImportTakenBack {
    <#
      PURE. TAKEN-BACK-HERE-1. The rights of the managing company that this company took back itself. In a backup of the SAME company they come along: else the next
      package gives those rights again. Both lists together; of one right the later note. A list that can't be read = action 'stop': the shared rights then stay out.
    #>
    param([AllowNull()][AllowEmptyString()][string]$SourceJson, [AllowNull()][AllowEmptyString()][string]$TargetJson)
    $r = @{ name = 'TakenBackHere'; action = 'same'; valueJson = ''; note = '' }; $all = @{}
    try {
        foreach ($text in "$SourceJson".Trim(), "$TargetJson".Trim()) {
            if (-not $text) { continue }
            if (-not $text.StartsWith('{')) { throw 'it is no list of rights' }
            foreach ($p in @(($text | ConvertFrom-Json -ErrorAction Stop).PSObject.Properties)) {
                $at = $(if ($p.Value.utc -is [datetime]) { $p.Value.utc.ToUniversalTime() } else { [datetimeoffset]::Parse("$($p.Value.utc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime })
                if (-not $all.ContainsKey($p.Name) -or $at -gt $all[$p.Name].at) { $all[$p.Name] = @{ at = $at; right = "$($p.Value.right)" } }
            }
        }
    } catch { $r.action = 'stop'; $r.note = "the list of rights that were taken back can't be read: $(("$($_.Exception.Message)" -split "`n")[0])"; return $r }
    if (-not "$SourceJson".Trim() -or -not $all.Count) { return $r }
    $o = [ordered]@{}; foreach ($k in @($all.Keys | Sort-Object)) { $o[$k] = [ordered]@{ right = $all[$k].right; utc = $all[$k].at.ToString('o') } }
    $r.action = 'union'; $r.valueJson = ConvertTo-Json -InputObject $o -Depth 4 -Compress; $r.note = "$($all.Count) right(s) that stay taken back"
    return $r
}

function Get-PimImportSettingAction {
    <#
      PURE. One setting -> @{ name; action = skip|union|copy|merge|replace|same; valueJson (what to write, '' for skip/same);
      note }. -SourceJson / -TargetJson are the stored ValueJson ('' / $null = absent).
    #>
    param([Parameter(Mandatory)][string]$Name, [AllowNull()][AllowEmptyString()][string]$SourceJson, [AllowNull()][AllowEmptyString()][string]$TargetJson, [switch]$SameCompany)
    $r = @{ name = $Name; action = 'same'; valueJson = ''; note = '' }
    if ($Name -eq 'TakenBackHere' -and $SameCompany) { return (Join-PimImportTakenBack -SourceJson $SourceJson -TargetJson $TargetJson) }
    if (Test-PimImportSettingNeverCopy -Name $Name) { $r.action = 'skip'; $r.note = 'the target environment''s own identity / runtime state'; return $r }
    if (-not "$SourceJson".Trim()) { $r.note = 'absent in the source'; return $r }
    # SEC-90: an Entra object id in the SOURCE's Manager access names a user of the source's directory (another tenant can
    # hold a different person -- or nobody -- under it). Imported entries arrive WITHOUT it; the target's Manager binds its
    # own from its directory.
    if ($Name -eq 'ManagerAccess') { $SourceJson = Remove-PimImportAccessObjectIds -Json $SourceJson }
    if (-not "$TargetJson".Trim()) { $r.action = 'copy'; $r.valueJson = $SourceJson; return $r }
    if ("$SourceJson" -ceq "$TargetJson") { return $r }
    $s = ConvertFrom-PimImportJson $SourceJson; $t = ConvertFrom-PimImportJson $TargetJson
    if ($script:PimImportUnion.ContainsKey($Name)) {
        $prop = $script:PimImportUnion[$Name]
        $j = Join-PimImportPeople -Target @($t.$prop) -Source @($s.$prop)
        if (-not $j.added.Count) { return $r }
        $o = [ordered]@{}; foreach ($p in $t.PSObject.Properties) { $o[$p.Name] = $p.Value }; $o[$prop] = @($j.list)
        $r.action = 'union'; $r.valueJson = ([pscustomobject]$o | ConvertTo-Json -Depth 20 -Compress); $r.note = "+$($j.added.Count): $($j.added -join ', ')"
        return $r
    }
    # The JSON TEXT decides "object": ConvertFrom-Json unrolls a one-element array '[{...}]' into a bare object, which
    # would then be merged instead of replaced (caught by Test-PimEnvironmentImport).
    $bothObjects = ("$SourceJson".TrimStart().StartsWith('{') -and "$TargetJson".TrimStart().StartsWith('{'))
    if ($bothObjects -and $s -is [System.Management.Automation.PSCustomObject] -and $t -is [System.Management.Automation.PSCustomObject]) {
        $m = Merge-PimImportObject -Target $t -Source $s
        $mj = $m | ConvertTo-Json -Depth 20 -Compress
        if ($mj -ceq ($t | ConvertTo-Json -Depth 20 -Compress)) { return $r }
        $r.action = 'merge'; $r.valueJson = $mj; return $r
    }
    $r.action = 'replace'; $r.valueJson = $SourceJson; return $r
}

function Get-PimImportSettingPeople {
    <# PURE. The people a setting of who may open PIM Manager would add to the target. @() for every other setting. #>
    param([Parameter(Mandatory)][string]$Name, [AllowNull()][AllowEmptyString()][string]$SourceJson, [AllowNull()][AllowEmptyString()][string]$TargetJson)
    if (-not $script:PimImportUnion.ContainsKey($Name) -or -not "$SourceJson".Trim()) { return @() }
    $prop = $script:PimImportUnion[$Name]; $s = ConvertFrom-PimImportJson $SourceJson; $t = $(if ("$TargetJson".Trim()) { ConvertFrom-PimImportJson $TargetJson })
    return @((Join-PimImportPeople -Target @($t.$prop) -Source @($s.$prop)).added)
}

function Get-PimImportCompanyCheck {
    <#
      PURE. IMPORT-COMPANY-1: whose backup is this? -Found = the companies (tenant ids) of the people who may open PIM Manager in the
      backup; -Said = the company the person says it is (-FromTenantId). Returns @{ ok; from; other; text }. Only a backup in which
      everybody is of the target company goes on by itself. Another company, more than one, or not known: only when the person names it.
    #>
    param([AllowNull()][AllowEmptyCollection()][string[]]$Found = @(), [Parameter(Mandatory)][string]$Target, [AllowEmptyString()][string]$Said = '', [AllowEmptyString()][string]$Unread = '')
    $f = @(@($Found) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
    $t = "$Target".Trim().ToLowerInvariant(); $s = "$Said".Trim().ToLowerInvariant()
    $what = if (-not $f.Count) { "it is not known which company this backup is from ($(if ($Unread) { $Unread } else { 'nobody in it may open PIM Manager' }))" }
            elseif ($f.Count -gt 1) { "the people in this backup are of more than one company: $($f -join ', ')" }
            elseif ($f[0] -ne $t) { "this is a backup of another company: $($f[0])" }
            else { "this is a backup of this company: $t" }
    if ($s -and $f.Count -and $s -notin $f) { return @{ ok = $false; from = ''; other = $true; text = "$what. -FromTenantId says $s, and that is not in it" } }
    if ($s) { return @{ ok = $true; from = $s; other = ($s -ne $t); text = "$what. You said that it is from $s" } }
    if ($f.Count -eq 1 -and $f[0] -eq $t) { return @{ ok = $true; from = $t; other = $false; text = $what } }
    return @{ ok = $false; from = ''; other = $true; text = "$what. This installation is of $t. If you really want it here, say which company it is from: -FromTenantId <tenant id>" }
}

function Split-PimImportRemovedHere {
    <#
      PURE. IMPORT-NAMES-1. -Rows = the lines the target does not have. -Removed = @{ '<entity>|<key>' lower = @{ by; when } }: the lines whose newest
      change in the TARGET is that they were removed. $null = that history could not be read. -NotKnown = it does not reach back to the date of the copy.
      In both cases every other person and right may have been removed here before, and is held back too.
      Held back: a line that was removed here, and a right of a person who was removed here. -LiveKeys = the lines the target has now ('<entity>|<key>' lower).
      Returns @{ come = @(rows); held = @( @{ row; label; why } ) }.
    #>
    param([object[]]$Rows = @(), [AllowNull()][hashtable]$Removed, [hashtable]$LiveKeys = @{}, [switch]$NotKnown)
    $local = { param($n) ("$n".Trim() -split '@')[0].ToLowerInvariant() }
    $isPerson = { param($e) "$e" -like 'Account-Definitions-*' }
    $here = @{}; foreach ($k in $LiveKeys.Keys) { $e, $key = "$k" -split '\|', 2; if (& $isPerson $e) { $here[(& $local $key)] = $true } }
    $gone = @{}; if ($null -eq $Removed) { $Removed = @{}; $NotKnown = $true }
    if ($Removed.Count) { foreach ($k in $Removed.Keys) { $e, $key = "$k" -split '\|', 2; $n = & $local $key; if ((& $isPerson $e) -and -not $here.ContainsKey($n)) { $gone[$n] = $Removed[$k] } } }
    $come = New-Object System.Collections.Generic.List[object]; $held = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) {
        $label = "$($r.Entity)|$($r.Key)"; $why = ''
        $right = "$($r.Entity)" -like 'PIM-Assignments-*'
        if ($Removed.ContainsKey($label.ToLowerInvariant())) { $x = $Removed[$label.ToLowerInvariant()]; $why = "removed here $($x.when) by $($x.by)" }
        elseif ("$($r.Entity)" -eq 'PIM-Assignments-Admins') {
            $u = ''; try { $u = & $local (ConvertFrom-PimImportJson "$($r.DataJson)").Username } catch { $u = '' }
            if (-not $u) { $u = & $local ("$($r.Key)" -split '\|')[0] }
            if ($gone.ContainsKey($u)) { $why = "the person was removed here $($gone[$u].when) by $($gone[$u].by)" }
        }
        if (-not $why -and $NotKnown -and ($right -or (& $isPerson $r.Entity))) { $why = 'not here now; it is not known if it was removed here before' }
        if ($why) { $held.Add(@{ row = $r; label = $label; why = $why }) } else { $come.Add($r) }
    }
    return @{ come = $come.ToArray(); held = $held.ToArray() }
}

function Get-PimImportBringBackCode {
    <# PURE. Eight signs that stand for exactly this list of names, in any order. The yes to bring them back carries it, so a list that changed since needs a new yes. #>
    param([string[]]$Labels = @())
    $h = [System.Security.Cryptography.SHA256]::Create()
    try {
        $sorted = [string[]]@($Labels | ForEach-Object { "$_".ToLowerInvariant() }); [Array]::Sort($sorted, [StringComparer]::Ordinal)
        return ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($sorted -join "`n"))) -replace '-', '').Substring(0, 8).ToLowerInvariant()
    } finally { $h.Dispose() }
}

function Get-PimImportRowPlan {
    <# PURE. -Source / -Target: @( @{ Entity; Key } ). Returns @{ insert = @(source rows); conflict = @('Entity|Key'); perEntity = @{ entity = @{ insert; conflict } } }. #>
    param([object[]]$Source = @(), [object[]]$Target = @())
    $have = @{}; foreach ($t in @($Target)) { $have["$($t.Entity)|$($t.Key)".ToLowerInvariant()] = $true }
    $ins = New-Object System.Collections.Generic.List[object]; $con = New-Object System.Collections.Generic.List[string]; $per = @{}
    foreach ($s in @($Source)) {
        $k = "$($s.Entity)|$($s.Key)"
        if (-not $per.ContainsKey("$($s.Entity)")) { $per["$($s.Entity)"] = @{ insert = 0; conflict = 0 } }
        if ($have.ContainsKey($k.ToLowerInvariant())) { $con.Add($k); $per["$($s.Entity)"].conflict++ } else { $ins.Add($s); $per["$($s.Entity)"].insert++ }
    }
    return @{ insert = $ins.ToArray(); conflict = $con.ToArray(); perEntity = $per }
}
