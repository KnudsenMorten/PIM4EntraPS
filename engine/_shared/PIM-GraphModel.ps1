<#
.SYNOPSIS
  Who can reach what, as ONE model: the nodes and edges the Delegation Map draws and the reports walk.

.DESCRIPTION
  Moved here from the Manager (TIER-REPORT-TRUE-1, 3.1.116), so that the Manager's pages and the scheduled reports use the same
  model and the same calculation.
    Build-PimGraphData        the map's model
    Get-PimReportGraphData    the reports' model: the map's, plus the ways the map does not draw, plus what could not be read
    Get-PimTenantRoleHolders  the Entra roles held in the tenant, from the STORED read (nothing is read from the tenant)
  -Reader { param($Entity) } gives the rows of one entity. The Manager passes none: its own Read-PimRows is used, so a
  delegated administrator sees the own part only. A reader that cannot read throws.
#>
#Requires -Version 5.1

if (-not (Get-Command Get-PimMapNodeField -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-MapRisk.ps1') }

function Test-PimGraphRowLive {
    # PURE. ACCESS-MAP-STALE: is this row still a grant the map should draw? A deleted admin (AccountStatus=Deleted), a
    # retired definition (Lifecycle=Retire...) and a removed assignment (Action=Remove) are history, not access.
    param([AllowNull()][object]$Row)
    if ($null -eq $Row) { return $false }
    # asked twice for every line of a large company: no script block for each field (PAGE-NEVER-WAITS-1)
    if ($Row -is [System.Collections.IDictionary]) { $status = $Row['AccountStatus']; $life = $Row['Lifecycle']; $action = $Row['Action'] }
    else {
        $p = $Row.PSObject.Properties
        $status = $(if ($p['AccountStatus']) { $p['AccountStatus'].Value }); $life = $(if ($p['Lifecycle']) { $p['Lifecycle'].Value }); $action = $(if ($p['Action']) { $p['Action'].Value })
    }
    if ("$status".Trim() -ieq 'Deleted') { return $false }
    if ("$life".Trim() -match '(?i)^retire') { return $false }
    if ("$action".Trim() -ieq 'Remove') { return $false }
    return $true
}

function Select-PimGraphLiveRows {
    param([AllowNull()][object[]]$Rows)
    foreach ($r in @($Rows)) { if (Test-PimGraphRowLive -Row $r) { $r } }
}

function Get-PimGraphRemovedIds {
    # PURE. REMOVED-HIDDEN-EVERYWHERE (owner 2026-10-27: "if people removed delegations or groups or admins, it should not
    # show in the gui in any views"): the node ids of the objects whose rows are history by Test-PimGraphRowLive -- a
    # deleted admin, a retired group or AU -- that no live row still defines. An assignment row that names one is no grant
    # either, even with Action=Assign: the reports (who can / who has / tier impact), the search and the Home counts walk
    # the EDGES, and a walk through a node the map leaves out still reached the targets behind it. Keys are lower case:
    # an admin's UPN, login name and UPN local part (the memberships name an admin by either), 'group:<tag>', 'au:<tag>'.
    param([AllowNull()][object[]]$Admins, [AllowNull()][object[]]$Groups, [AllowNull()][object[]]$AUs)
    $f = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { "$($r[$n])".Trim() } elseif ($r.PSObject.Properties[$n]) { "$($r.$n)".Trim() } else { '' } }
    $live = @{}; $gone = @{}
    $note = { param($r, [string[]]$Keys) $to = if (Test-PimGraphRowLive -Row $r) { $live } else { $gone }; foreach ($k in $Keys) { if ("$k".Trim()) { $to["$k".Trim().ToLowerInvariant()] = $true } } }
    foreach ($a in @($Admins)) { if ($null -eq $a) { continue }; $u = & $f $a 'UserPrincipalName'; & $note $a @($u, (& $f $a 'UserName'), $(if ($u) { ($u -split '@')[0] } else { '' })) }
    foreach ($g in @($Groups)) { if ($null -eq $g) { continue }; $t = & $f $g 'GroupTag'; if ($t) { & $note $g @("group:$t") } }
    foreach ($au in @($AUs)) {
        if ($null -eq $au) { continue }
        $t = & $f $au 'AdministrativeUnitTag'; if (-not $t) { $t = & $f $au 'AUTag' }; if (-not $t) { $t = & $f $au 'Tag' }
        if ($t) { & $note $au @("au:$t") }
    }
    foreach ($k in @($live.Keys)) { if ($gone.ContainsKey($k)) { $gone.Remove($k) } }   # a live row of the same object wins
    return $gone
}

function Build-PimGraphData {
    param([scriptblock]$Reader)
    $rowsOf = $(if ($Reader) { $Reader } else { { param($e) (Read-PimRows $e).rows } })
    $admins        = @(& $rowsOf 'Account-Definitions-Admins')

    $defRoles      = @(& $rowsOf 'PIM-Definitions-Roles')
    $defTasks      = @(& $rowsOf 'PIM-Definitions-Tasks')
    $defServices   = @(& $rowsOf 'PIM-Definitions-Services')
    $defProcesses  = @(& $rowsOf 'PIM-Definitions-Processes')
    $defResources  = @(& $rowsOf 'PIM-Definitions-Resources')
    $defDepts      = @(& $rowsOf 'PIM-Definitions-Departments')
    $defAUs        = @(& $rowsOf 'PIM-Definitions-AU')
    $defOrg        = @(& $rowsOf 'PIM-Definitions-Organization')
    $defProjects   = @(& $rowsOf 'PIM-Definitions-Projects')
    $defCrossOrg   = @(& $rowsOf 'PIM-Definitions-CrossOrg')

    $asgnAdmins    = @(& $rowsOf 'PIM-Assignments-Admins')
    $asgnGroups    = @(& $rowsOf 'PIM-Assignments-Groups')
    $asgnRolesGrp  = @(& $rowsOf 'PIM-Assignments-Roles-Groups')
    $asgnRolesAU   = @(& $rowsOf 'PIM-Assignments-Roles-AUs')
    $asgnAzRes     = @(& $rowsOf 'PIM-Assignments-Azure-Resources')
    $asgnWorkloads = @(& $rowsOf 'PIM-Assignments-Workloads')

    # ACCESS-MAP-STALE (owner 2026-10-27, internal: "i have deleted delegations and admins but it still shows in the access
    # mapper"): a delete keeps its row as history -- an admin as AccountStatus=Deleted, a definition as Lifecycle=Retire, an
    # assignment as Action=Remove -- and the map drew every row. The map shows what IS granted, so those rows are left out,
    # with the engine's own tests (PIM-EngineProviders: AccountStatus Deleted, Action Remove; Lifecycle ^retire). An edge to
    # a node that is left out is dropped by the board itself (colOf -> -1).
    # REMOVED-HIDDEN-EVERYWHERE: the reports, the search and the Home counts walk the edges, not the board -- so an edge to
    # a removed admin / group / AU is not emitted at all (Get-PimGraphRemovedIds, from the rows BEFORE they are filtered),
    # and a target only a removed group reached is no node. A removed group still in Entra ID (deletion off, a guard holds
    # it) keeps its own surfaces -- the guard holds, the group-deletion warning -- which read their own sources, not this.
    $centralRaw = @()
    # the engine's reader has merged the managing tenant's admins into the local ones: taken apart again, they get their login names below
    if ($Reader) { $admins = @($admins | Where-Object { "$($_.AdminSource)".Trim() -ine 'central' }); try { $centralRaw = @(& $rowsOf 'Account-Definitions-Admins-Central') } catch { $centralRaw = @() } }
    elseif (Get-Command Get-PimManagerCentralAdminRows -ErrorAction SilentlyContinue) { try { $centralRaw = @(Get-PimManagerCentralAdminRows) } catch { $centralRaw = @() } }
    $removedIds = Get-PimGraphRemovedIds -Admins @(@($admins) + @($centralRaw)) -AUs @($defAUs) `
        -Groups @(@($defRoles) + @($defTasks) + @($defServices) + @($defProcesses) + @($defResources) + @($defDepts) + @($defOrg) + @($defProjects) + @($defCrossOrg))
    $isRemoved = { param([string[]]$Ids) foreach ($i in $Ids) { if ("$i".Trim() -and $removedIds.ContainsKey("$i".Trim().ToLowerInvariant())) { return $true } }; return $false }
    $admins        = @(Select-PimGraphLiveRows -Rows $admins)
    $defRoles      = @(Select-PimGraphLiveRows -Rows $defRoles)
    $defTasks      = @(Select-PimGraphLiveRows -Rows $defTasks)
    $defServices   = @(Select-PimGraphLiveRows -Rows $defServices)
    $defProcesses  = @(Select-PimGraphLiveRows -Rows $defProcesses)
    $defResources  = @(Select-PimGraphLiveRows -Rows $defResources)
    $defDepts      = @(Select-PimGraphLiveRows -Rows $defDepts)
    $defAUs        = @(Select-PimGraphLiveRows -Rows $defAUs)
    $defOrg        = @(Select-PimGraphLiveRows -Rows $defOrg)
    $defProjects   = @(Select-PimGraphLiveRows -Rows $defProjects)
    $defCrossOrg   = @(Select-PimGraphLiveRows -Rows $defCrossOrg)
    $asgnAdmins    = @(Select-PimGraphLiveRows -Rows $asgnAdmins)
    $asgnGroups    = @(Select-PimGraphLiveRows -Rows $asgnGroups)
    $asgnRolesGrp  = @(Select-PimGraphLiveRows -Rows $asgnRolesGrp)
    $asgnRolesAU   = @(Select-PimGraphLiveRows -Rows $asgnRolesAU)
    $asgnAzRes     = @(Select-PimGraphLiveRows -Rows $asgnAzRes)
    $asgnWorkloads = @(Select-PimGraphLiveRows -Rows $asgnWorkloads)

    # Friendly workload names come from the connector catalog (id -> name), so the
    # map shows "Microsoft Defender XDR" not the bare "defender-xdr" connector id.
    # Built once per build; missing dir / parse error => empty map (id used as-is).
    $workloadNames = @{}
    try {
        $connDir = Join-Path $solutionRoot 'workloads\connectors'
        if (Get-Command Read-PimWorkloadConnectors -ErrorAction SilentlyContinue) {
            foreach ($c in @(Read-PimWorkloadConnectors -ConnectorsDir $connDir)) {
                if ("$($c.id)".Trim()) { $workloadNames["$($c.id)".Trim().ToLowerInvariant()] = "$($c.name)" }
            }
        }
    } catch { $workloadNames = @{} }

    # Live-crawl reconciliation map (written by the workload-crawl sweep into the
    # instance cache dir). GUI reads it to badge each desired workload-target as
    # mapped / missing / exempted. Best-effort: absent/parse-error => no badges.
    $workloadCrawl = $null
    try {
        if (Get-Command Read-PimWorkloadCrawlMap -ErrorAction SilentlyContinue) {
            $workloadCrawl = Read-PimWorkloadCrawlMap
        }
    } catch { $workloadCrawl = $null }
    $workloadExempt = $null
    try {
        if (Get-Command Read-PimWorkloadExemptions -ErrorAction SilentlyContinue) {
            $workloadExempt = Read-PimWorkloadExemptions -ConfigRoot $configRoot
        }
    } catch { $workloadExempt = $null }

    $nodes = New-Object System.Collections.ArrayList
    $edges = New-Object System.Collections.ArrayList

    foreach ($a in $admins) {
        if (-not $a.UserPrincipalName) { continue }
        # v2.4.171: Purpose (Day2Day | HighPriv) replaces the per-admin
        # TierLevel column. Explicit Purpose wins; blank falls back to the
        # UserName -L0-T0- marker check; legacy TierLevel kept as last resort
        # for the map's tier coloring on not-yet-upgraded CSVs.
        $purposeVal = if ($a.PSObject.Properties.Name -contains 'Purpose' -and "$($a.Purpose)".Trim()) { "$($a.Purpose)".Trim() }
                      elseif ("$($a.UserName)" -match '(?i)(^|[-_.])(L0|T0)([-_.]|$)') { 'HighPriv' }
                      else { 'Day2Day' }
        [void]$nodes.Add([ordered]@{
            id       = $a.UserPrincipalName
            label    = $a.DisplayName
            kind     = 'admin'
            purpose  = $purposeVal
            tier     = $(if ($a.PSObject.Properties.Name -contains 'TierLevel') { $a.TierLevel } else { '' })
            platform = $a.TargetPlatform
            source   = 'Account-Definitions-Admins'
        })
    }
    # §91.4 (operator 2026-10-02, a test tenant: "the central admins dont show up ... in access map. Remember that it must combine
    # central synced admins with slave/local accounts"). On a managed tenant the downlink keeps the managing tenant's admins
    # in their OWN entity (Account-Definitions-Admins-Central); the engine merges them (Get-PimDesiredRows), the map did not.
    # A local row with the same UPN wins, as in the engine.
    $adminAlias = @{}   # login name / UPN local part (lower) -> UPN: the synced memberships name a central admin by login name
    $haveUpn = @{}; foreach ($n in $nodes) { if ($n.kind -eq 'admin') { $haveUpn["$($n.id)".ToLowerInvariant()] = $true } }
    $centralAdmins = @(Select-PimGraphLiveRows -Rows $centralRaw)
    foreach ($a in $centralAdmins) {
        $u = "$($a.UserPrincipalName)".Trim(); if (-not $u -or $haveUpn.ContainsKey($u.ToLowerInvariant())) { continue }
        $haveUpn[$u.ToLowerInvariant()] = $true
        $purposeVal = if ("$($a.Purpose)".Trim()) { "$($a.Purpose)".Trim() } elseif ("$($a.UserName)" -match '(?i)(^|[-_.])(L0|T0)([-_.]|$)') { 'HighPriv' } else { 'Day2Day' }
        [void]$nodes.Add([ordered]@{
            id = $u; label = "$(if ("$($a.DisplayName)".Trim()) { $a.DisplayName } else { $u })"; kind = 'admin'; purpose = $purposeVal; tier = ''
            platform = $a.TargetPlatform; source = 'Account-Definitions-Admins-Central'; central = $true
        })
    }
    foreach ($a in @(@($admins) + @($centralAdmins))) {
        $u = "$($a.UserPrincipalName)".Trim(); if (-not $u) { continue }
        foreach ($al in @("$($a.UserName)".Trim(), ($u -split '@')[0])) {
            $k = "$al".ToLowerInvariant(); if (-not $k -or $k -eq $u.ToLowerInvariant()) { continue }
            if ($adminAlias.ContainsKey($k) -and $adminAlias[$k] -ne $u) { $adminAlias[$k] = $null } else { $adminAlias[$k] = $u }   # ambiguous -> never guessed
        }
    }

    $groupSources = @(
        # 🔴 §70.22 (operator 2026-09-14: "dept and organization are direct groups and not permission delegations"):
        # Departments / Organization / Projects / Cross-org are DIRECT groups (§66: admins are assigned to them; they are
        # nested INTO permission groups), exactly like Roles -- column 2 of the Access map ("job roles, departments, org
        # -- assigned directly"). They were emitted as permission groups, so the map put them in the bundle column where
        # their nestings into bundles were same-column hops and were dropped: a selected department showed nothing.
        @{ list = $defRoles;     kind = 'role-group';       source = 'PIM-Definitions-Roles' },
        @{ list = $defDepts;     kind = 'role-group';       source = 'PIM-Definitions-Departments' },
        @{ list = $defOrg;       kind = 'role-group';       source = 'PIM-Definitions-Organization' },
        @{ list = $defProjects;  kind = 'role-group';       source = 'PIM-Definitions-Projects' },
        @{ list = $defCrossOrg;  kind = 'role-group';       source = 'PIM-Definitions-CrossOrg' },
        @{ list = $defTasks;     kind = 'permission-group'; source = 'PIM-Definitions-Tasks' },
        @{ list = $defServices;  kind = 'permission-group'; source = 'PIM-Definitions-Services' },
        @{ list = $defProcesses; kind = 'permission-group'; source = 'PIM-Definitions-Processes' },
        @{ list = $defResources; kind = 'permission-group'; source = 'PIM-Definitions-Resources' }
    )
    foreach ($src in $groupSources) {
        foreach ($g in $src.list) {
            if (-not $g.GroupTag) { continue }
            [void]$nodes.Add([ordered]@{
                id          = "group:$($g.GroupTag)"
                label       = $g.GroupName
                kind        = $src.kind
                tier        = $g.TierLevel
                level       = $g.Level
                description = $g.GroupDescription
                source      = $src.source
                central     = [bool]("$($g.Owner)".Trim() -ieq 'msp')   # §91.23
                groupTag    = $g.GroupTag
                # §70.19: the wizards need it -- Entra refuses an ACTIVE group nesting into a role-assignable group.
                roleAssignable = ("$($g.IsRoleAssignable)".Trim() -ieq 'TRUE')
                # ACCESS PACKAGES (owner 2026-11-12): a group created for a package is LOCKED to it -- the board links nothing to it.
                accessPackage = "$($g.AccessPackage)".Trim()
                apLocked      = [bool]"$($g.AccessPackage)".Trim()   # the column decides; an existing group that ends with -AP is ordinary
            })
        }
    }
    # ACCESS PACKAGES (owner 2026-11-12): each package is its OWN node type ('access-package', the people column: a package
    # decides who gets onto its groups), with one edge to each NEW group created for it. Retired / returned rows are not drawn.
    $apRowsG = @(); try { $apRowsG = @(& $rowsOf 'AccessPackage') } catch { $apRowsG = @() }
    foreach ($ap in $apRowsG) {
        $apn = "$($ap.AccessPackageName)".Trim(); if (-not $apn) { continue }
        if ("$($ap.Action)".Trim() -match '^(?i)(remove|returntoengine)$') { continue }
        [void]$nodes.Add([ordered]@{ id = "accesspackage:$apn"; label = $apn; kind = 'access-package'; description = "$($ap.Notes)"; source = 'AccessPackage'
            paused = ("$($ap.State)".Trim() -ieq 'Paused') })
        foreach ($apt in @("$($ap.DirectGroupTags)" -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            if (& $isRemoved @("group:$apt")) { continue }
            [void]$edges.Add([ordered]@{ source = "accesspackage:$apn"; target = "group:$apt"; type = 'Eligible'; kind = 'package-to-group'; source_csv = 'AccessPackage'
                match = [ordered]@{ AccessPackageName = $apn; GroupTag = $apt } })
        }
    }

    foreach ($au in $defAUs) {
        $tag = $null
        if ($au.AdministrativeUnitTag) { $tag = $au.AdministrativeUnitTag }
        elseif ($au.AUTag) { $tag = $au.AUTag }
        elseif ($au.Tag)   { $tag = $au.Tag }
        if (-not $tag) { continue }
        [void]$nodes.Add([ordered]@{
            id          = "au:$tag"
            label       = if ($au.AUDisplayName) { $au.AUDisplayName } else { $tag }
            kind        = 'au'
            description = $au.AUDescription
            source      = 'PIM-Definitions-AU'
            central     = [bool]("$($au.Owner)".Trim() -ieq 'msp')   # §91.23
            auTag       = $tag
        })
    }

    $syntheticTargets = @{}
    # $Extra carries the structured fields the Delegation Map's PERMISSIONS &
    # TARGETS column needs to show a short label + a full tooltip / expand:
    #   entra-role      -> roleName
    #   au-role         -> roleName, auTag
    #   az-resource     -> roleName, scopePath (FULL ARM/path), scopeType, scopeShort
    #   workload-target -> workloadId, workloadName, roleName, scopePath, scopeType,
    #                      scopeShort  (+ recon: status mapped|missing|exempted)
    $addSyn = {
        param($Id, $Label, $Kind, $Source, $Extra)
        if ($syntheticTargets.ContainsKey($Id)) { return }
        $node = [ordered]@{ id = $Id; label = $Label; kind = $Kind; source = $Source }
        if ($Extra) { foreach ($k in $Extra.Keys) { $node[$k] = $Extra[$k] } }
        $syntheticTargets[$Id] = $node
    }
    # Humanise an Azure scope path into a (type, short-name) pair so the map can
    # show "Owner @ mg-platform" with the full "/providers/.../mg-platform" in a
    # tooltip. Also recognises non-ARM workload scopes (Power BI workspaces,
    # Azure DevOps projects) that customers store in the AzScope column.
    $azScopeMeta = {
        param($Scope)
        $s = "$Scope".Trim()
        if (-not $s) { return @{ scopeType = 'scope'; scopeShort = '' } }
        if ($s -match '/managementGroups/([^/]+)')        { return @{ scopeType = 'Management group'; scopeShort = $Matches[1] } }
        if ($s -match '/resourceGroups/([^/]+)')          { return @{ scopeType = 'Resource group';   scopeShort = $Matches[1] } }
        if ($s -match '/subscriptions/([^/]+)/?$')         { return @{ scopeType = 'Subscription';      scopeShort = $Matches[1] } }
        if ($s -match '/subscriptions/[^/]+/.*/([^/]+)$')  { return @{ scopeType = 'Resource';          scopeShort = $Matches[1] } }
        if ($s -match '(?i)app\.powerbi\.com|powerbi|/groups/([0-9a-f-]{36})') { return @{ scopeType = 'Power BI workspace'; scopeShort = (($s -split '/') | Where-Object { $_ } | Select-Object -Last 1) } }
        if ($s -match '(?i)dev\.azure\.com|visualstudio\.com|/_project|/project/') { return @{ scopeType = 'Azure DevOps project'; scopeShort = (($s -split '/') | Where-Object { $_ } | Select-Object -Last 1) } }
        return @{ scopeType = 'scope'; scopeShort = (($s -split '/') | Where-Object { $_ } | Select-Object -Last 1) }
    }

    # Humanise a workload scope value. Workload scopes are heterogeneous (ARM
    # paths, Power BI workspace/env ids, BC tenant/environment, DevOps org, or a
    # tenant-wide "/"). Reuse the ARM humaniser where it applies; otherwise label
    # by connector kind and show the trailing segment. No live lookup (cheap):
    # the id is shown as-is when nothing better is known.
    $workloadScopeMeta = {
        param($Scope, $WorkloadId)
        $s = "$Scope".Trim()
        if (-not $s -or $s -eq '/') { return @{ scopeType = 'Tenant-wide'; scopeShort = 'tenant' } }
        $arm = & $azScopeMeta $s
        if ($arm.scopeType -ne 'scope') { return $arm }
        $wid = "$WorkloadId".Trim().ToLowerInvariant()
        $kind = switch -Wildcard ($wid) {
            'power*bi*'          { 'Power BI workspace' }
            'power-platform'     { 'Power Platform environment' }
            'business-central'   { 'Business Central environment' }
            'azure-devops'       { 'Azure DevOps scope' }
            'dataverse'          { 'Dataverse environment' }
            'intune'             { 'Intune scope' }
            'defender*'          { 'Defender scope' }
            default              { 'Workload scope' }
        }
        return @{ scopeType = $kind; scopeShort = (($s -split '/') | Where-Object { $_ } | Select-Object -Last 1) }
    }

    # §91.23: a row the MSP downlink put here (Owner=MSP) is the managing tenant's -- the map shows it read-only.
    $upOwned = { param($r) ("$($r.Owner)".Trim() -ieq 'msp') }
    foreach ($r in $asgnAdmins) {
        if (-not $r.Username -or -not $r.GroupTag) { continue }
        if (& $isRemoved @("$($r.Username)", "group:$($r.GroupTag)")) { continue }   # REMOVED-HIDDEN-EVERYWHERE (above)
        [void]$edges.Add([ordered]@{
            source = $r.Username
            target = "group:$($r.GroupTag)"
            type   = $r.AssignmentType
            kind   = 'admin-to-group'
            rowTier = $(if ($r.PSObject.Properties.Name -contains 'TierLevel') { "$($r.TierLevel)" } else { '' })   # TIER-REPORT-TRUE-2: the membership's own tier
            source_csv = 'PIM-Assignments-Admins'
            central = [bool](& $upOwned $r)   # §91.23: sent by the managing tenant -> read-only here
            match = [ordered]@{ Username = $r.Username; GroupTag = $r.GroupTag; AssignmentType = $r.AssignmentType }
        })
    }
    foreach ($r in $asgnGroups) {
        if (-not $r.SourceGroupTag -or -not $r.TargetGroupTag) { continue }
        if (& $isRemoved @("group:$($r.SourceGroupTag)", "group:$($r.TargetGroupTag)")) { continue }
        [void]$edges.Add([ordered]@{
            source = "group:$($r.TargetGroupTag)"
            target = "group:$($r.SourceGroupTag)"
            type   = $r.AssignmentType
            kind   = 'group-to-group'
            source_csv = 'PIM-Assignments-Groups'
            central = [bool](& $upOwned $r)   # §91.23: sent by the managing tenant -> read-only here
            match = [ordered]@{ TargetGroupTag = $r.TargetGroupTag; SourceGroupTag = $r.SourceGroupTag; AssignmentType = $r.AssignmentType }
        })
    }
    foreach ($r in $asgnRolesGrp) {
        if (-not $r.GroupTag -or -not $r.RoleDefinitionName) { continue }
        if (& $isRemoved @("group:$($r.GroupTag)")) { continue }
        $targetId = "entra-role:$($r.RoleDefinitionName)"
        & $addSyn $targetId $r.RoleDefinitionName 'entra-role' 'PIM-Assignments-Roles-Groups' @{ roleName = "$($r.RoleDefinitionName)" }
        [void]$edges.Add([ordered]@{
            source = "group:$($r.GroupTag)"
            target = $targetId
            type   = $r.AssignmentType
            kind   = 'group-to-entra-role'
            source_csv = 'PIM-Assignments-Roles-Groups'
            central = [bool](& $upOwned $r)   # §91.23: sent by the managing tenant -> read-only here
            match = [ordered]@{ GroupTag = $r.GroupTag; RoleDefinitionName = $r.RoleDefinitionName; AssignmentType = $r.AssignmentType }
        })
    }
    foreach ($r in $asgnRolesAU) {
        if (-not $r.GroupTag -or -not $r.RoleDefinitionName -or -not $r.AdministrativeUnitTag) { continue }
        if (& $isRemoved @("group:$($r.GroupTag)", "au:$($r.AdministrativeUnitTag)")) { continue }
        $targetId = "au-role:$($r.AdministrativeUnitTag):$($r.RoleDefinitionName)"
        $label    = "$($r.RoleDefinitionName) @ AU:$($r.AdministrativeUnitTag)"
        & $addSyn $targetId $label 'au-role' 'PIM-Assignments-Roles-AUs' @{ roleName = "$($r.RoleDefinitionName)"; auTag = "$($r.AdministrativeUnitTag)" }
        [void]$edges.Add([ordered]@{
            source = "group:$($r.GroupTag)"
            target = $targetId
            type   = $r.AssignmentType
            kind   = 'group-to-au-role'
            source_csv = 'PIM-Assignments-Roles-AUs'
            central = [bool](& $upOwned $r)   # §91.23: sent by the managing tenant -> read-only here
            match = [ordered]@{ GroupTag = $r.GroupTag; AdministrativeUnitTag = $r.AdministrativeUnitTag; RoleDefinitionName = $r.RoleDefinitionName; AssignmentType = $r.AssignmentType }
        })
        [void]$edges.Add([ordered]@{
            source = "au:$($r.AdministrativeUnitTag)"
            target = $targetId
            type   = ''
            kind   = 'au-to-au-role'
            source_csv = 'PIM-Assignments-Roles-AUs'
            central = [bool](& $upOwned $r)   # §91.23: sent by the managing tenant -> read-only here
            match = [ordered]@{ GroupTag = $r.GroupTag; AdministrativeUnitTag = $r.AdministrativeUnitTag; RoleDefinitionName = $r.RoleDefinitionName }
            cosmetic = $true
        })
    }
    foreach ($r in $asgnAzRes) {
        if (-not $r.GroupTag -or -not $r.AzScope -or -not $r.AzScopePermission) { continue }
        if (& $isRemoved @("group:$($r.GroupTag)")) { continue }
        $targetId = "az-res:$($r.AzScope):$($r.AzScopePermission)"
        $meta = & $azScopeMeta $r.AzScope
        $shortScope = if ("$($meta.scopeShort)".Trim()) { $meta.scopeShort } else { ($r.AzScope -split '/') | Select-Object -Last 1 }
        $label    = "$($r.AzScopePermission) @ $shortScope"
        & $addSyn $targetId $label 'az-resource' 'PIM-Assignments-Azure-Resources' @{ roleName = "$($r.AzScopePermission)"; scopePath = "$($r.AzScope)"; scopeType = "$($meta.scopeType)"; scopeShort = "$shortScope" }
        [void]$edges.Add([ordered]@{
            source = "group:$($r.GroupTag)"
            target = $targetId
            type   = $r.AssignmentType
            kind   = 'group-to-az-resource'
            source_csv = 'PIM-Assignments-Azure-Resources'
            central = [bool](& $upOwned $r)   # §91.23: sent by the managing tenant -> read-only here
            match = [ordered]@{ GroupTag = $r.GroupTag; AzScope = $r.AzScope; AzScopePermission = $r.AzScopePermission; AssignmentType = $r.AssignmentType }
        })
    }

    # --- Workload roles & scopes (PIM-Assignments-Workloads) -----------------
    # The 4th target kind on the Delegation Map: a PIM group bound to a workload
    # RBAC role at a scope (Defender XDR / Intune / Power BI / Power Platform /
    # Business Central / Azure DevOps / Dataverse / app-roles). Sourced ONLY from
    # the desired CSV (never from group names). Edge: capability bundle ->
    # workload-target, mirroring the az-resource pattern. When a live-crawl map is
    # present, each target is reconciled (mapped | missing | exempted) for a badge.
    foreach ($r in $asgnWorkloads) {
        if (-not $r.Workload -or -not $r.RoleName -or -not $r.GroupTag) { continue }
        if (& $isRemoved @("group:$($r.GroupTag)")) { continue }
        $wid       = "$($r.Workload)".Trim()
        $widLc     = $wid.ToLowerInvariant()
        $wName     = if ($workloadNames.ContainsKey($widLc)) { $workloadNames[$widLc] } else { $wid }
        $wScope    = "$($r.Scope)".Trim()
        $meta      = & $workloadScopeMeta $wScope $wid
        $shortScope= if ("$($meta.scopeShort)".Trim()) { "$($meta.scopeShort)" } else { 'tenant' }
        $targetId  = "workload:$widLc`:$($r.RoleName):$wScope"
        $label     = "$($r.RoleName) @ $wName"
        $extra     = @{
            workloadId   = $wid
            workloadName = "$wName"
            roleName     = "$($r.RoleName)"
            scopePath    = $wScope
            scopeType    = "$($meta.scopeType)"
            scopeShort   = "$shortScope"
        }
        # Reconciliation status from the live-crawl map + exemptions, per group.
        if (Get-Command Get-PimWorkloadReconStatus -ErrorAction SilentlyContinue) {
            try {
                $recon = Get-PimWorkloadReconStatus -Row $r -CrawlMap $workloadCrawl -Exemptions $workloadExempt
                if ($recon) {
                    $extra.reconStatus = "$($recon.status)"
                    if ("$($recon.reason)".Trim())  { $extra.reconReason  = "$($recon.reason)" }
                    if ("$($recon.crawledUtc)".Trim()) { $extra.reconCrawledUtc = "$($recon.crawledUtc)" }
                }
            } catch { }
        }
        & $addSyn $targetId $label 'workload-target' 'PIM-Assignments-Workloads' $extra
        [void]$edges.Add([ordered]@{
            source = "group:$($r.GroupTag)"
            target = $targetId
            type   = $r.Action
            kind   = 'group-to-workload'
            source_csv = 'PIM-Assignments-Workloads'
            central = [bool](& $upOwned $r)   # §91.23: sent by the managing tenant -> read-only here
            match = [ordered]@{ GroupTag = $r.GroupTag; Workload = $wid; RoleName = $r.RoleName; Scope = $wScope; Action = $r.Action }
        })
    }

    foreach ($t in $syntheticTargets.Values) { [void]$nodes.Add($t) }

    # ─────────────────────────────────────────────────────────────────────────
    # 🔴 CANONICALISE EVERY EDGE ENDPOINT TO ITS NODE'S EXACT ID (case-insensitively).
    #
    # A node's id is the value from the DEFINITION csv -- an admin's
    # `UserPrincipalName`, a group's `GroupTag`. An edge's endpoint is the value from the
    # ASSIGNMENT csv -- `Username`, `GroupTag`. The browser resolves an edge with `byId[e.source]`,
    # which is an exact, CASE-SENSITIVE object-key lookup, so the two only meet when the operator
    # happened to type the same case in two different files.
    #
    # 🪤 AND WHEN THEY DO NOT, NOTHING SAYS SO. `colOf(undefined)` returns -1 and the reach edge is
    # dropped in silence: the Access board renders the person with EVERY column empty, which looks
    # exactly like "this admin has no permissions" rather than "these two rows did not join".
    # Measured at a live customer 2026-09-10:
    #     Account-Definitions-Admins.UserPrincipalName : Admin-Brian-L0-T0-ID@<domain>
    #     PIM-Assignments-Admins.Username              : admin-brian-l0-t0-id@<domain>
    # -- the same account, written in two cases, in two files. Same defect on GroupTags in the same
    # data: `ROLE-ITSupport-EXT-FellowMind` defined, `ROLE-ITSUPPORT-EXT-FELLOWMIND` assigned.
    #
    # 🔒 UPNs and group names are CASE-INSENSITIVE identifiers -- Entra treats them so, and this
    # repo's own validator has always compared them with ToLowerInvariant (PIM-FK-001/002), which
    # is why the validator reported these rows as FINE while the board showed nothing. Two parts of
    # the same product disagreeing on whether a name is case-sensitive is the actual bug.
    #
    # Done ONCE over every edge rather than at each of the seven places an edge is built: a rule
    # applied at named call sites protects those call sites, not the next one added.
    $idByLower = @{}
    foreach ($n in $nodes) {
        $k = "$($n.id)".ToLowerInvariant()
        if (-not $idByLower.ContainsKey($k)) { $idByLower[$k] = $n.id }
    }
    # §91.4: an admin is also found by its login name / UPN local part (central memberships carry the login name). Only an
    # UNAMBIGUOUS alias, and never one that is itself a node id.
    if ($adminAlias) { foreach ($k in @($adminAlias.Keys)) { if ($adminAlias[$k] -and -not $idByLower.ContainsKey($k)) { $idByLower[$k] = $adminAlias[$k] } } }
    $edgeCaseFixed = 0
    $danglingEdges = New-Object System.Collections.Generic.List[string]
    foreach ($e in $edges) {
        foreach ($end in @('source','target')) {
            $v = "$($e[$end])"
            if (-not $v) { continue }
            $k = $v.ToLowerInvariant()
            if ($idByLower.ContainsKey($k)) {
                # -cne: a CASE-SENSITIVE comparison, deliberately. -ne would call these equal and
                # rewrite nothing, which is the very assumption that produced the defect.
                if ($idByLower[$k] -cne $v) { $e[$end] = $idByLower[$k]; $edgeCaseFixed++ }
            } else {
                [void]$danglingEdges.Add($v)
            }
        }
    }
    if ($edgeCaseFixed) {
        Write-Host "  [map] matched $edgeCaseFixed edge endpoint(s) to their node by name, ignoring case" -ForegroundColor DarkGray
    }
    if ($danglingEdges.Count) {
        # NOT silently dropped. These are the genuinely-undefined principals and tags (the
        # PIM-FK-002 / PIM-FK-001 class) -- an assignment naming something no definition csv
        # declares. The validator reports them properly; saying how many here means an empty
        # column is never mistaken for an empty answer.
        $uniq = @($danglingEdges | Sort-Object -Unique)
        Write-Host ("  [map] {0} edge endpoint(s) name something no definition declares: {1}" -f `
                    $uniq.Count, (($uniq | Select-Object -First 8) -join ', ')) -ForegroundColor DarkYellow
    }

    $summary = [ordered]@{
        nodes  = $nodes.Count
        edges  = $edges.Count
        admins = @($nodes | Where-Object { $_.kind -eq 'admin' }).Count
        roleGroups       = @($nodes | Where-Object { $_.kind -eq 'role-group' }).Count
        permissionGroups = @($nodes | Where-Object { $_.kind -eq 'permission-group' }).Count
        targets          = @($nodes | Where-Object { $_.kind -in @('entra-role','au-role','az-resource','workload-target') }).Count
        workloadTargets  = @($nodes | Where-Object { $_.kind -eq 'workload-target' }).Count
    }

    # Report the ACTUAL source the rows came from. In SQL mode the model is
    # read from the SQL store (pim.* via Get-PimSqlRows in Read-PimRows), NOT
    # from the on-disk config files, so the banner must say SQL -- not the
    # config path. CSV/local mode keeps reporting $configRoot.
    $sourceRoot = if ($script:PimStorageMode -eq 'sql') {
        $db = if ($global:PIM_SqlDatabase) { $global:PIM_SqlDatabase } else { 'pim' }
        "SQL: $db"
    } else { $configRoot }

    # Connected-tenant context for the header banner (name + GUID, REAL data).
    $tenantCtx = $(if ($Reader) { @{ tenantId = "$($global:PIM_TenantId)"; tenantName = "$($global:PIM_TenantLabel)" } } else { Get-PimManagerTenantContext })

    return [ordered]@{
        generatedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        sourceRoot   = $sourceRoot
        storageMode  = 'sql'
        tenantId     = $tenantCtx.tenantId
        tenantName   = $tenantCtx.tenantName
        nodes        = $nodes.ToArray()
        edges        = $edges.ToArray()
        summary      = $summary
        csvBases     = @($script:PimCsvBases | ForEach-Object { @{ base = $_.base; group = $_.group } })
    }
}

function Get-PimReportGraphData {
    <#
      REPORTS-TRUE-1 (3.1.116): the model the REPORTS walk = the map's model (Build-PimGraphData) plus the ways the map does not
      draw: a role given directly to a person, and a person named only by a membership (no account row). notRead = the sources
      that could not be read, in plain words; the map shows such a source as empty, a report must not.
    #>
    [CmdletBinding()] param([scriptblock]$Reader)
    $rowsOf = $(if ($Reader) { $Reader } else { { param($e) (Read-PimRows $e).rows } })
    $g = Build-PimGraphData -Reader $Reader
    $nodes = New-Object System.Collections.ArrayList; foreach ($n in @($g.nodes)) { if ($n) { [void]$nodes.Add($n) } }
    $edges = New-Object System.Collections.ArrayList; foreach ($e in @($g.edges)) { if ($e) { [void]$edges.Add($e) } }
    $notRead = New-Object System.Collections.Generic.List[string]
    # a scheduled report (-Reader) reads the whole store; on the page the caller's own view decides
    if (-not $Reader) { try { if ("$((Get-PimManagerRole).role)" -eq 'Delegated') { $notRead.Add('You see your own groups only. Access through other groups is not in this report.') } } catch { $notRead.Add('Your own role could not be read, so this report may show only a part.') } }
    $live = { param($entity, $words)
        try { return @(Select-PimGraphLiveRows -Rows @(& $rowsOf $entity)) } catch { $notRead.Add($words); return @() } }
    # the map takes a failed read of these two for "none"
    [void]@(& $live 'Account-Definitions-Admins-Central' 'The admins from the managing tenant could not be read.')
    [void]@(& $live 'AccessPackage' 'The access packages could not be read.')
    $direct = @(& $live 'PIM-Assignments-Roles-Direct' 'The roles given directly to people could not be read.')
    $gone = @{}
    if ($direct.Count) { try { $gone = Get-PimGraphRemovedIds -Admins @(& $rowsOf 'Account-Definitions-Admins') } catch { $gone = @{} } }
    $idOf = @{}; foreach ($n in $nodes) { $k = "$(Get-PimMapNodeField -Node $n -Name 'id')".ToLowerInvariant(); if ($k -and -not $idOf.ContainsKey($k)) { $idOf[$k] = "$(Get-PimMapNodeField -Node $n -Name 'id')" } }
    $person = { param($who)
        $k = "$who".Trim().ToLowerInvariant()
        if (-not $idOf.ContainsKey($k)) { $idOf[$k] = "$who".Trim(); [void]$nodes.Add([ordered]@{ id = "$who".Trim(); label = "$who".Trim(); kind = 'admin'; purpose = ''; tier = ''; noAccountRow = $true }) }
        return $idOf[$k] }
    for ($i = 0; $i -lt $edges.Count; $i++) {
        $e = $edges[$i]; if ("$($e.kind)" -ne 'admin-to-group') { continue }
        $id = & $person "$($e.source)"
        if ($id -cne "$($e.source)") { $c = [ordered]@{}; if ($e -is [System.Collections.IDictionary]) { foreach ($k in $e.Keys) { $c[$k] = $e[$k] } } else { foreach ($p in $e.PSObject.Properties) { $c[$p.Name] = $p.Value } }; $c['source'] = $id; $edges[$i] = $c }
    }
    foreach ($r in $direct) {
        $who = ''; foreach ($f in 'UserPrincipalName', 'Username', 'UPN') { if (-not $who) { $who = "$($r.$f)".Trim() } }
        $role = "$($r.RoleDefinitionName)".Trim(); if (-not $role) { $role = "$($r.RoleName)".Trim() }
        if (-not $who -or -not $role -or $gone.ContainsKey($who.ToLowerInvariant())) { continue }
        $rk = "entra-role:$role".ToLowerInvariant()
        if (-not $idOf.ContainsKey($rk)) { $idOf[$rk] = "entra-role:$role"; [void]$nodes.Add([ordered]@{ id = "entra-role:$role"; label = $role; kind = 'entra-role'; roleName = $role; source = 'PIM-Assignments-Roles-Direct' }) }
        [void]$edges.Add([ordered]@{ source = (& $person $who); target = $idOf[$rk]; type = "$($r.AssignmentType)"; kind = 'admin-to-entra-role'; source_csv = 'PIM-Assignments-Roles-Direct' })
    }
    return [ordered]@{
        generatedUtc = $g.generatedUtc; sourceRoot = $g.sourceRoot; storageMode = $g.storageMode; tenantId = $g.tenantId; tenantName = $g.tenantName
        nodes = $nodes.ToArray(); edges = $edges.ToArray(); notRead = [string[]]$notRead.ToArray()
    }
}

function Get-PimTenantRoleHolders {
    <#
      REPORTS-TRUE-1 (3.1.116): who holds an Entra role in the tenant NOW, from the STORED read of the active assignments (the
      scheduler's job). Never reads the tenant and never asks for a new read. WHO may see the names is the caller's decision.
      Returns { known; note; rows = [{ principal; role; person; state; scope }] }; known = $false carries the plain reason.
    #>
    [CmdletBinding()] param([datetime]$NowUtc = [datetime]::UtcNow)
    $answer = { param($k, $n, $r) [pscustomobject]@{ known = [bool]$k; note = "$n"; rows = @($r) } }
    if (-not (Get-Command Get-PimTenantCacheEntry -ErrorAction SilentlyContinue)) { return (& $answer $false 'The roles people hold in the tenant outside PIM could not be read.' @()) }
    $h = Get-PimTenantCacheEntry -Kind 'active-assignments' -HeaderOnly
    if ($null -eq $h) {
        $why = ''; if (Get-Command Get-PimTenantCacheReadError -ErrorAction SilentlyContinue) { $why = "$(Get-PimTenantCacheReadError -Kind 'active-assignments')".Trim() }
        if ($why) { return (& $answer $false 'The roles people hold in the tenant outside PIM could not be read.' @()) }
        return (& $answer $false 'The roles people hold in the tenant outside PIM have not been read yet.' @())
    }
    $raw = @()
    try {
        if ("$($h.rowStore)" -eq 'table') {
            $parsed = ConvertFrom-Json -InputObject (Get-PimSqlActiveAssignmentRowsJson -ConnectionString (Get-PimTenantCacheStoreCs) -SnapshotId ([long]"$($h.snapshotId)") -Kind 'entra-role')
            $raw = @(@($parsed) | Where-Object { $_ })
        } else { $raw = @(@($h.rows) | Where-Object { $_ -and "$($_.type)" -eq 'entra-role' }) }
    } catch { return (& $answer $false 'The roles people hold in the tenant outside PIM could not be read.' @()) }
    $rows = @($raw | Where-Object { $_ -and "$($_.role)".Trim() -and "$($_.principalKind)" -ne 'servicePrincipal' } | ForEach-Object {
        [pscustomobject]@{ principal = "$($_.principal)".Trim(); role = "$($_.role)".Trim(); person = ("$($_.principal)" -match '@' -or "$($_.principalKind)" -eq 'user')
                           state = $(if ("$($_.state)" -eq 'eligible') { 'Eligible' } else { 'Active' }); scope = "$($_.scope)" } })
    # not complete: a part that failed, fewer rows than the read counted, or a read older than two rounds
    $counted = 0; if ($null -ne $h.counts) { [void][int]::TryParse("$($h.counts.'entra-role')", [ref]$counted) }
    if (@(@($h.surfaceErrors) | Where-Object { $_ -and "$($_.surface)" -eq 'entra-role' }).Count -or $raw.Count -lt $counted) {
        return (& $answer $false 'The last read of the Entra roles in the tenant was not complete.' $rows)
    }
    $at = $null; try { $at = Get-PimUtcStamp $h.refreshedUtc } catch { $at = $null }
    $every = 120; if (Get-Command Get-PimActiveAssignmentsSnapshotCadenceMinutes -ErrorAction SilentlyContinue) { try { $every = [int](Get-PimActiveAssignmentsSnapshotCadenceMinutes) } catch { $every = 120 } }
    if ($null -eq $at -or ($NowUtc.ToUniversalTime() - $at).TotalMinutes -gt (2 * $every)) {
        return (& $answer $false 'The last read of the Entra roles in the tenant is old, so newer roles are missing.' $rows)
    }
    return (& $answer $true '' $rows)
}
