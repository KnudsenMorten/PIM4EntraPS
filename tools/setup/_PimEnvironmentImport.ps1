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
    'RecalcSignature', 'RecalcEntitySignatures', 'CommitWatch', 'CommitOutcomes', 'AlertFeed', 'DriftAlertState', 'DatabaseJobCheck', 'ApiKeys',
    'UplinkState', 'TelemetryInstallId', 'InvardiaInstallKey', 'InvardiaInstallKeySource', 'InstallKeyClaimState', 'LicenceRequestState',
    'LicenceRequestToken', 'InstallId', 'InstallEdition', 'EditionUpgrade', 'RfaSettings', 'UnmanagedAdmins', 'AzResPolicyMassHold',
    'AzResPolicyMassChangeApproval', 'GroupsPolicyMassHold', 'RemoveRowAbsentSeen', 'TenantCacheState', 'RingOrder',
    'GroupsPolicyMassChangeApproval', 'EntraRolePolicyMassHold', 'EntraRolePolicyMassChangeApproval',   # CODE REVIEW 2 (2026-10-13)
    'EnvironmentName',  # this environment's own display name ("Contoso (test)") -- never carried to another one
    'DemoMode', 'DemoGuestGroup',   # s98: a live demo's own switch -- an import never turns another environment into a demo
    'SignedRequests', 'SignedRequestStats', 'SignedRequestJudged', 'SupportChangeHeld', 'SignedProofAlertState', 'SignedRequestsRecorded', 'SignedRequestsTrail', 'SignedRequestsTrailIndex',   # ENFORCE-SAFE-WAY-1 (3.1.97): the target's own observe days and mode
    'UpdateBegun', 'UpdateNowState', 'UpdateNowAudited',   # 3.1.97: which update began or was ordered HERE
    'SecurityReleaseTaken',   # UPDATE-1.6 (g) (3.1.102): which versions THIS installation took as security releases
    'AccessGrantMigration',   # ACCESS-ROLLBACK-1: how far THIS environment's access table is, and what its old list held
    'UpdateSwitchMarks',   # UPDATES-SWITCH-SECURITY-1 (3.1.97): which person set the updates switches HERE, under which text
    'LogRepeatSeen',    # §100.46: which repeating log lines THIS environment already printed (runtime state)
    'AdminDeletePins',   # review 1 fixes 2026-10-13 (decision 54): another environment's pinned account deletes are never this one's
    'GuardApprovals', 'GuardReleases', 'GuardHolds', 'AdminCheckMail', 'LeaverHoldMail', 'SupportProposalMailState', 'GuardLimits', 'HybridAdCleanupApproval', 'HybridAdServerAutoGroupsApproval', 'AdServerAutoGroups', 'AdServerAutoGroupsWaiting', 'AdServerAutoGroupsProgress', 'AdCleanupResult', 'AdCleanupLocalAdmin',   # PIM 100.119 B1: another environment's approvals / releases / holds are not this one's, and a guard's limit is set here by a SuperAdmin (audited), never carried in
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

function Get-PimImportSettingAction {
    <#
      PURE. One setting -> @{ name; action = skip|union|copy|merge|replace|same; valueJson (what to write, '' for skip/same);
      note }. -SourceJson / -TargetJson are the stored ValueJson ('' / $null = absent).
    #>
    param([Parameter(Mandatory)][string]$Name, [AllowNull()][AllowEmptyString()][string]$SourceJson, [AllowNull()][AllowEmptyString()][string]$TargetJson)
    $r = @{ name = $Name; action = 'same'; valueJson = ''; note = '' }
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
