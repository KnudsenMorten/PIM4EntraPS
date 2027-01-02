<#
  PIM4EntraPS -- NEW engine core (REST + SQL, no modules). Replaces the legacy
  PIM-Baseline-Management-CSV chain.

  Model: each SCOPE is a PROVIDER that knows how to read DESIRED (from SQL), read LIVE
  (from the tenant via PIM-Rest), key + compare rows, and apply Create/Update/Remove
  (via PIM-Rest). The core is a PURE diff (Compare-PimDesiredVsLive, fully testable) +
  an orchestrator (Invoke-PimEngineScope) that turns the diff into change-queue records
  and either previews (WhatIf / dry-run) or applies them.

    desired (SQL)  ─┐
                     ├─►  Compare-PimDesiredVsLive  ─►  {create, update, remove, nochange}
    live (REST)    ─┘                                     │
                                                          ├─ WhatIf -> change-queue PLAN (no writes)
                                                          └─ commit -> provider.Apply* via REST

  Mode: Delta = create/update only (fast, no removals); Full = also prune live items not
  in desired (whole-scope reconcile). Providers register via Register-PimEngineProvider.
#>

Set-StrictMode -Off

$script:PimEngineProviders = @{}   # scope(lower) -> provider hashtable
# §88 commit watcher: the engine records what it did with every WATCHED key (free; loaded with the core).
if (-not (Get-Command Update-PimCommitOutcomes -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-CommitWatch.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-CommitWatch.ps1') }
# SEC-80: a prune removes only what PIM manages (the managed-key ledger). Loaded with the core so no run prunes without it.
if (-not (Get-Command Split-PimPruneByLedger -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-ManagedKeys.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-ManagedKeys.ps1') }
# §96.6 / GUARD-1.6: releasing a guard (one guard, one scope, one run or until <= 24 h, bound to the plan hash). Loaded with
# the core so a held plan is always recorded for the Guards page and a release is always honoured.
if (-not (Get-Command Invoke-PimGuardHoldOrRelease -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-GuardRelease.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-GuardRelease.ps1') }
# PIM 100.72 (7): the last-Global-Administrator guard (BLOCK + release) -- loaded with the core so no run removes the last one.
if (-not (Get-Command Invoke-PimLastGlobalAdminGuard -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-LastPrivileged.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-LastPrivileged.ps1') }
# EMERGENCY-EVERY-ROAD-1: an emergency account keeps its access on every road -- loaded with the core so no run removes without that check.
if (-not (Get-Command Split-PimEmergencyRemovals -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-BreakGlassAccounts.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-BreakGlassAccounts.ps1') }
# Ledger confirmations (D2) need the newer ledger functions even where an older copy was loaded first.
if (-not (Get-Command Set-PimManagedKeyConfirmations -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-ManagedKeys.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-ManagedKeys.ps1') }
# CONFIG-1.1 / 96.1: the applied outcome per row + the per-key commit resolution (BUG-294) read the change journal.
if (-not (Get-Command Resolve-PimJournalCommitForKey -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-CommitJournal.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-CommitJournal.ps1') }
# Framework §12.11f item 2 / PIM 100.144a: the signed-request check before each change (inert while the mode is off).
if (-not (Get-Command Test-PimEngineSignedRequest -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-SignedRequests.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-SignedRequests.ps1') }
# SUPPORT-CHANGE-SIGNED-1 point 6: the engine's own check of what Invardia support saved, before it is carried out (in every mode).
if (-not (Get-Command Test-PimEngineSupportChange -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-SupportChangeEngine.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-SupportChangeEngine.ps1') }
# 96.5: the daily reconcile's removal of PIM-managed leftovers (ENFORCE by default since 2.4.517; report-only when the setting says report) is planned inside the scope pass.
if (-not (Get-Command Get-PimReconcileRemovalPlan -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-ReconcileRemoval.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-ReconcileRemoval.ps1') }

# ---- pure diff core (testable, no I/O) ------------------------------------
function Get-PimChangeFieldDiff {
    <#
      §79.3 (operator 2026-09-25: mails must carry "detailed information like configuration drift"). A drift
      'changed' item used to say only WHICH object differs. This names HOW: every scalar field present on both
      sides whose value differs, as "Field: live -> desired". Pure; a provider's shapes may be hashtables or
      objects. Collections and nested objects are skipped (their text form is not a readable difference), and the
      list is capped so one exotic row cannot bloat the stored drift document.
    #>
    param([AllowNull()][object]$Live, [AllowNull()][object]$Desired, [int]$Max = 6)
    if ($null -eq $Live -or $null -eq $Desired) { return '' }
    $props = {
        param($o)
        $h = [ordered]@{}
        if ($o -is [System.Collections.IDictionary]) { foreach ($k in $o.Keys) { $h["$k"] = $o[$k] } }
        else { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
        $h
    }
    $l = & $props $Live; $d = & $props $Desired
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($k in $d.Keys) {
        if (-not $l.Contains($k)) { continue }
        $dv = $d[$k]; $lv = $l[$k]
        $scalar = { param($v) $null -eq $v -or $v -is [string] -or $v -is [ValueType] }
        if (-not ((& $scalar $dv) -and (& $scalar $lv))) { continue }
        if ("$lv" -ceq "$dv") { continue }
        $show = { param($v) $s = "$v"; if (-not $s.Trim()) { '(empty)' } elseif ($s.Length -gt 60) { $s.Substring(0, 57) + '...' } else { $s } }
        $out.Add(("{0}: {1} -> {2}" -f $k, (& $show $lv), (& $show $dv)))
        if ($out.Count -ge $Max) { break }
    }
    return ($out -join '; ')
}

function Compare-PimDesiredVsLive {
    param(
        [object[]]$Desired = @(),
        [object[]]$Live    = @(),
        [Parameter(Mandatory)][scriptblock]$KeyOf,   # row -> natural key string
        [Parameter(Mandatory)][scriptblock]$Equal,   # (desired,live) -> bool
        [switch]$Prune,                              # remove live not in desired (Full)
        # v1 parity (PIM 68.6 rows 24-25). Both are OPTIONAL and additive: a caller that
        # passes neither gets exactly the old diff.
        #   -RemoveRows : rows explicitly marked Action=Remove. Each one removes EXACTLY the live
        #                 item whose key it produces -- a TARGETED removal, not a prune -- in every
        #                 mode, because the row itself names what to remove (v1 did the same).
        #   -TypeKeyOf  : row -> key WITHOUT the assignment type. When given, a live item of the
        #                 OTHER type for a principal/target/role the desired set names with a
        #                 different type is superseded: a create becomes a TYPE CHANGE (update
        #                 item with typeChange=$true, removal-first in the orchestrator).
        #   -RemoveTypeLeftovers : ALSO remove a live item of the other type when the desired type is
        #                 already present (both types live, one desired). OFF by default: no row asks
        #                 for that removal and v1 kept both, so it waits for the operator (68.6 row 25).
        [object[]]$RemoveRows = @(),
        [scriptblock]$TypeKeyOf,
        [switch]$RemoveTypeLeftovers
    )
    $liveMap = @{}
    foreach ($l in @($Live)) { if ($null -eq $l) { continue }; $k = "$(& $KeyOf $l)".Trim().ToLowerInvariant(); if ($k) { $liveMap[$k] = $l } }
    $create = New-Object System.Collections.Generic.List[object]
    $update = New-Object System.Collections.Generic.List[object]
    $nochange = New-Object System.Collections.Generic.List[object]
    $desKeys = @{}
    foreach ($d in @($Desired)) {
        if ($null -eq $d) { continue }
        $k = "$(& $KeyOf $d)".Trim(); $lk = $k.ToLowerInvariant(); if (-not $lk) { continue }
        $desKeys[$lk] = $true
        if (-not $liveMap.ContainsKey($lk)) { $create.Add([pscustomobject]@{ key=$k; desired=$d }) }
        else {
            $l = $liveMap[$lk]
            if (& $Equal $d $l) { $nochange.Add([pscustomobject]@{ key=$k; desired=$d; live=$l }) }
            else                { $update.Add([pscustomobject]@{ key=$k; desired=$d; live=$l }) }
        }
    }
    $remove = New-Object System.Collections.Generic.List[object]
    $claimed = @{}   # live keys already consumed by a type change or a targeted removal

    # ---- THE OTHER ASSIGNMENT TYPE IS A SEPARATE DELEGATION, NOT A REPLACEMENT ------------
    # 🔴 OPERATOR, 2026-09-20 -- THE TYPE-CHANGE RULE IS WITHDRAWN. It used to work like this:
    # a desired row with no live match of its OWN type, but whose group+role existed live with the
    # OTHER type, was not a create -- it was paired with that live item as a "type change", and the
    # orchestrator DELETED the live assignment before creating the new one (68.6 row 25).
    #
    # That made the engine decide, by itself, to destroy live privileged access. Two things are wrong
    # with it, and the operator named both:
    #   1. "we must support the same delegation in both active and eligible types, that is very common,
    #      not a mistake, so dont replace that" -- e.g. Active at the AU (L2) and Eligible at L1 for the
    #      same delegation. Both types coexisting is a SUPPORTED design, so the other type is never
    #      evidence that this row supersedes it.
    #   2. "engine can newer make such a judgement automatic. it can only be done from operator."
    #      Nobody wrote "remove". The row carries a TYPE; the deletion was inferred from a mismatch --
    #      and a mismatch has causes that are not a decision at all: an incomplete live read (MEASURED
    #      on internal 2026-09-19 23:33, where a short preload turned 9 correct Eligible assignments
    #      into 9 planned deletions), a wizard default, a v1 import, or Entra refusing Active on a
    #      role-assignable group -- which mismatches FOREVER, so it retried the delete on every run.
    #
    # So a desired row whose own type is not live is simply a CREATE. The live item of the other type
    # is left exactly as it is. The ONLY way a live assignment is removed is an explicit Action=Remove
    # row the operator staged and committed (the -RemoveRows path below), which is unchanged.
    # 🪤 -RemoveTypeLeftovers went with it: its whole job was to delete "the other type", which is the
    # very thing that is now supported. It is accepted and IGNORED so an environment that still carries
    # the setting keeps starting; tests/Test-PimAssignmentParity.ps1 pins that it removes nothing.
    if ($TypeKeyOf -and $RemoveTypeLeftovers) {
        Write-Host '  [engine] RemoveTypeLeftovers is set but is NO LONGER HONOURED: both assignment types for one delegation are supported, and only an Action=Remove row removes an assignment.' -ForegroundColor DarkYellow
    }

    # ---- TARGETED REMOVALS (68.6 row 24) ------------------------------------------------
    $absent = New-Object System.Collections.Generic.List[object]
    $conflicts = New-Object System.Collections.Generic.List[object]
    # Operator 2026-09-13: a Remove row REVOKES the delegation, like the Manager's revoke -- BOTH types.
    # For an assignment scope (TypeKeyOf given; every key ends in "|<type>") the row matches the live
    # eligible AND active item for the same principal/target/role, whatever AssignmentType it carries.
    $neutral = { param($key) ("$key".Trim().ToLowerInvariant() -replace '\|[^|]*$', '') }
    $liveByNeutral = @{}
    $desNeutral = @{}
    if ($TypeKeyOf) {
        foreach ($lk0 in @($liveMap.Keys)) { $nk0 = & $neutral $lk0; if (-not $liveByNeutral.ContainsKey($nk0)) { $liveByNeutral[$nk0] = New-Object System.Collections.Generic.List[string] }; $liveByNeutral[$nk0].Add($lk0) }
        foreach ($dk0 in @($desKeys.Keys)) { $desNeutral[(& $neutral $dk0)] = $true }
    }
    foreach ($r in @($RemoveRows)) {
        if ($null -eq $r) { continue }
        $k = "$(& $KeyOf $r)".Trim(); $lk = $k.ToLowerInvariant(); if (-not $lk) { continue }
        if ($TypeKeyOf) {
            $nk = & $neutral $lk
            # Another row ASSIGNS the same delegation (either type): removing it would flap against the
            # create every run, so neither wins silently -- report it, remove nothing, keep the row.
            if ($desNeutral.ContainsKey($nk)) { $conflicts.Add([pscustomobject]@{ key=$k; row=$r }); continue }
            $hits = if ($liveByNeutral.ContainsKey($nk)) { @($liveByNeutral[$nk] | Where-Object { -not $claimed.ContainsKey($_) -and ($_ -eq $lk -or -not $r.PSObject.Properties['onlyThisKind']) }) } else { @() }   # onlyThisKind: the other kind is somebody else's (LEAVER-EVERY-KIND-1)
            if ($hits.Count) {
                foreach ($h in $hits) {
                    $claimed[$h] = $true
                    $remove.Add([pscustomobject]@{ key=$h; live=$liveMap[$h]; targeted=$true; row=$r; rowKey=$lk })
                }
            } elseif (-not @(@($liveByNeutral[$nk]) | Where-Object { $_ }).Count) {
                $absent.Add([pscustomobject]@{ key=$k; row=$r })        # nothing of either type live = done
            }
            continue
        }
        # Non-assignment scope: exact key, as before.
        if ($desKeys.ContainsKey($lk)) { $conflicts.Add([pscustomobject]@{ key=$k; row=$r }); continue }
        if ($claimed.ContainsKey($lk)) { continue }                    # already being removed
        if ($liveMap.ContainsKey($lk)) {
            $claimed[$lk] = $true
            $remove.Add([pscustomobject]@{ key=$k; live=$liveMap[$lk]; targeted=$true; row=$r; rowKey=$lk })
        } else {
            $absent.Add([pscustomobject]@{ key=$k; row=$r })            # already gone = success
        }
    }

    if ($Prune) {
        foreach ($l in @($Live)) {
            if ($null -eq $l) { continue }
            $k = "$(& $KeyOf $l)".Trim(); $lk = $k.ToLowerInvariant()
            if ($lk -and -not $desKeys.ContainsKey($lk) -and -not $claimed.ContainsKey($lk)) { $remove.Add([pscustomobject]@{ key=$k; live=$l }) }
        }
    }
    return [pscustomobject]@{ create=$create.ToArray(); update=$update.ToArray(); remove=$remove.ToArray(); nochange=$nochange.ToArray()
                              absent=$absent.ToArray(); conflicts=$conflicts.ToArray() }
}

# ---- provider registry ----------------------------------------------------
function Register-PimEngineProvider {
    # Provider = @{ scope; entity?; GetDesired(ctx); GetLive(ctx); KeyOf(row); Equal(d,l);
    #               ApplyCreate(item,ctx); ApplyUpdate(item,ctx); ApplyRemove(item,ctx) }
    param([Parameter(Mandatory)][hashtable]$Provider)
    if (-not $Provider.scope) { throw "provider needs a 'scope'" }
    $script:PimEngineProviders["$($Provider.scope)".ToLowerInvariant()] = $Provider
}
function Get-PimEngineProvider { param([string]$Scope) $script:PimEngineProviders["$Scope".ToLowerInvariant()] }
function Get-PimEngineScopes {
    # Ordered by provider.order (default 100) so an 'All' run honours dependencies:
    # AdministrativeUnits -> Groups -> (role/resource/membership) assignments. Ties
    # break by scope name for determinism.
    @($script:PimEngineProviders.Values |
        Sort-Object @{ e = { if ($_.order) { [int]$_.order } else { 100 } } }, @{ e = { "$($_.scope)" } } |
        ForEach-Object { $_.scope })
}

# ---- legacy scope aliases (v1 CSV engine name -> REST provider scopes) -----
function Get-PimEngineScopeAliasMap {
    <#
      🔴 BUG-134 -- THREE SCHEDULED JOBS HAVE BEEN PERMANENT, SILENT NO-OPS SINCE THE REST ENGINE
      REPLACED THE CSV ENGINE, AND THE WORST OF THEM IS THE ONE THAT APPLIES A DELEGATION.

      The v1 CSV engine took -Scope names like 'GroupsAssignment' (PIM-Baseline-Management-CSV-
      PIM4GroupsAssignmentOnly). The REST engine registers providers under DIFFERENT names --
      the one that nests a PIM-ROLE group into its permission groups is 'GroupMembers'. The
      shipped job schedule was never retranslated, so:

        delta-groups-assign   -> 'GroupsAssignment'          -> NO PROVIDER  (nesting never ran)
        delta-groups-deploy   -> 'GroupsCreateModifyPolicy'  -> NO PROVIDER  (group create/owners/AU-members never ran)
        delta-workloads       -> 'Workloads'                 -> NO PROVIDER  (Defender/Intune/app-role never ran)

      Invoke-PimEngineScope answers an unknown scope with { ok=$false; detail='no provider...' }
      and no counts; the scheduler formatted the missing counts and recorded the tick SUCCEEDED.
      Measured on the internal environment 2026-09-12: `delta-groups-assign  engine Delta
      [GroupsAssignment] GroupsAssignment:c/u/r` -- blank where every working sibling printed
      `AdministrativeUnits:c16/u0/r0`. An operator's delegation was authored, committed, shown
      correctly on the Access map, and NEVER APPLIED to Entra.

      🪤 FIXING THE SHIPPED DEFAULT IS NOT ENOUGH -- the same trap as
      Disable-PimUnconfiguredIntegrationJobs. Get-PimJobSchedule returns the STORED JobSchedule
      when there is one, so every environment whose cadences were ever touched in the GUI carries
      its own copy of the broken scope names, and a new default never reaches it. The translation
      therefore lives where the scope is RESOLVED, so an existing deployment is repaired by
      rolling the image -- no per-customer database surgery.

      🔑 Two of these three are genuine SCOPE GROUPS and stay: one job that drives several
      providers (the group + its owners + its AU membership; the three workload-RBAC providers).
      'GroupsAssignment' was a pure misnomer, so the shipped default now names 'GroupMembers'
      directly and the alias remains only to repair environments carrying a stored schedule.
      Every expansion is logged when it fires, and the release gate
      (tests/Test-PimJobScopeBinding.ps1) asserts that every scope in the shipped schedule -- and
      every target named here -- resolves to a registered provider, so this cannot rot again.
    #>
    [ordered]@{
        # the v1 "assignments" pass == nesting role groups into permission groups
        'groupsassignment'         = @('GroupMembers')
        # the v1 "create/modify" pass == deploy the group itself, its owners, its AU membership.
        # Policy is NOT included: 'GroupsPolicies' has its own working job (delta-policies), and
        # duplicating it here would re-read every group's member policy twice an hour for nothing.
        'groupscreatemodifypolicy' = @('Groups','AdministrativeUnitMembers','GroupOwners')
        # the v1 umbrella name for workload RBAC: the three dedicated providers PLUS the v1 connector
        # dispatcher over PIM-Assignments-Workloads (the entity v1 itself applied, and the one the
        # migration imports -- without it here, migrated workload rows only ran once a day).
        'workloads'                = @('DefenderXdrRoles','IntuneRoles','EntraAppRole','WorkloadConnectors')

        # --- scope groups closing the sub-daily coverage gap (BUG-137) ------------------
        # 🔴 Found by the coverage report in tests/Test-PimJobScopeBinding.ps1 while fixing
        # BUG-134: SEVEN registered providers were reached by NOTHING except the daily
        # `full-reconcile`. Four of them carry desired state an operator authors in the Manager,
        # so the user-visible symptom is identical to the delegation bug -- "I saved it and
        # nothing happened" -- just with a 24-hour ceiling instead of forever:
        #   AdminMembers      (PIM-Assignments-Admins)      -- which admins hold which PIM group
        #   RolesAUs          (PIM-Assignments-Roles-AUs)   -- role assignments scoped to an AU
        #   EntraRolesDirect  (v1-style direct assignments)
        #   EntraRolePolicies (PIM-Assignments-Roles-Groups) -- policy on an Entra role
        # Grouped onto the EXISTING jobs rather than added as new rows: these are not
        # independently interesting to an operator (they are part of "admins", "PIM for Entra
        # roles" and "policies" respectively), and a Jobs list padded with rows nobody asked for
        # is its own complaint (BUG-92). Targets are listed in provider order.
        # The three left daily are deliberate: AccessReviews (attestation cadence is daily by
        # nature), AdminOffboarding (destructive; -Prune + Enforce gated) and
        # HybridAdProvisioning (plan-only -- the write is the hybrid worker's).
        'adminaccounts'            = @('Admins','AdminMembers')
        'entraroleassignments'     = @('EntraRoles','RolesAUs','EntraRolesDirect')
        'pimpolicies'              = @('GroupsPolicies','EntraRolePolicies')
    }
}

function Resolve-PimEngineScope {
    <#
      Resolve a job's -Scope token to the REST scopes that will actually run.
      Returns @{ ok; scopes; alias; requested; missing; detail }.
      PURE (no Graph, no SQL) so the release gate can assert the whole job schedule offline.
    #>
    param([Parameter(Mandatory)][string]$Scope)
    $req = "$Scope".Trim()
    $key = $req.ToLowerInvariant()
    # SCOPE LIST ("Groups,GroupOwners,AzRes"): the SQL change detector arms ONE trigger per change carrying
    # exactly the scopes the changed entities feed, instead of 'All' (a trigger:All run took 13-26 minutes
    # on internal where the scopes a single delegation needs take seconds). Each part resolves through the
    # single-token logic below (aliases included), the union is de-duplicated and run in PROVIDER ORDER --
    # the same rule the alias branch uses -- and ONE unresolvable part fails the whole list (BUG-134: a
    # partly-bound list must not read as success). 'All' anywhere in the list means all scopes.
    if ($req.Contains(',')) {
        $parts = @(@($req -split ',') | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        if ($parts.Count -eq 1) { return (Resolve-PimEngineScope -Scope $parts[0]) }
        if ($parts.Count -eq 0) {
            return [pscustomobject]@{ ok=$false; scopes=@(); alias=$false; requested=$req; missing=@($req)
                detail="scope list '$req' names no scope" }
        }
        $seen = @{}; $union = New-Object System.Collections.Generic.List[string]
        $missingL = New-Object System.Collections.Generic.List[string]
        $wantAll = $false
        foreach ($p in $parts) {
            if ($p.ToLowerInvariant() -eq 'all') { $wantAll = $true; continue }
            $pr = Resolve-PimEngineScope -Scope $p
            if (-not $pr.ok) { foreach ($m in @($pr.missing)) { if ("$m".Trim()) { $missingL.Add("$m") } }; continue }
            foreach ($s in @($pr.scopes)) {
                $prov = Get-PimEngineProvider -Scope $s
                $canon = if ($prov -and "$($prov.scope)".Trim()) { "$($prov.scope)" } else { "$s" }
                $k = $canon.ToLowerInvariant()
                if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $union.Add($canon) }
            }
        }
        if ($missingL.Count) {
            return [pscustomobject]@{ ok=$false; scopes=@(); alias=$true; requested=$req; missing=@($missingL.ToArray())
                detail="scope list '$req' has no provider for [$(@($missingL.ToArray()) -join ', ')]" }
        }
        if ($wantAll) {
            $allS = @(Get-PimEngineScopes)
            return [pscustomobject]@{ ok=$true; scopes=$allS; alias=$true; requested=$req; missing=@()
                detail="scope list '$req' includes All -> all registered scopes" }
        }
        $targets = @($union.ToArray() | Sort-Object @{ e = { $pv = Get-PimEngineProvider -Scope $_; if ($pv -and $pv.order) { [int]$pv.order } else { 100 } } }, @{ e = { "$_" } })
        return [pscustomobject]@{ ok=$true; scopes=$targets; alias=$true; requested=$req; missing=@()
            detail="scope list '$req' -> [$($targets -join ', ')]" }
    }
    if ($key -eq 'all') {
        return [pscustomobject]@{ ok=$true; scopes=@(Get-PimEngineScopes); alias=$false; requested=$req; missing=@(); detail='all registered scopes' }
    }
    if (Get-PimEngineProvider -Scope $req) {
        return [pscustomobject]@{ ok=$true; scopes=@($req); alias=$false; requested=$req; missing=@(); detail='registered provider' }
    }
    $map = Get-PimEngineScopeAliasMap
    if ($map.Contains($key)) {
        $targets = @($map[$key])
        # An alias whose TARGET is also unregistered must not read as a success -- that would
        # simply move the silent no-op one level down.
        $missing = @($targets | Where-Object { -not (Get-PimEngineProvider -Scope $_) })
        if ($missing.Count) {
            return [pscustomobject]@{ ok=$false; scopes=@(); alias=$true; requested=$req; missing=$missing
                detail="legacy scope '$req' maps to [$($targets -join ', ')] but no provider is registered for [$($missing -join ', ')]" }
        }
        # Run a group in PROVIDER ORDER, not map order: a group that deploys a group and then
        # nests into it must not depend on someone keeping the literal list sorted by hand.
        $targets = @($targets | Sort-Object @{ e = { $p = Get-PimEngineProvider -Scope $_; if ($p -and $p.order) { [int]$p.order } else { 100 } } })
        return [pscustomobject]@{ ok=$true; scopes=$targets; alias=$true; requested=$req; missing=@()
            detail="scope group '$req' -> [$($targets -join ', ')]" }
    }
    [pscustomobject]@{ ok=$false; scopes=@(); alias=$false; requested=$req; missing=@($req)
        detail="no provider for scope '$req' (registered: $((Get-PimEngineScopes) -join ', '))" }
}

# ---- default desired/live helpers -----------------------------------------
function Get-PimCentralAdminEntityName {
    # PIM 68.6 row 35: central admins imported from a managing tenant live in their OWN entity,
    # separate from the managed tenant's Account-Definitions-Admins. Identical literal in PIM-Downlink.ps1
    # Invoke-PimDownlinkAdminApply (tests/Test-PimDownlink.ps1 asserts they match).
    'Account-Definitions-Admins-Central'
}

function Test-PimAdminRowIsCentral {
    # PURE. A central (MSP-master-governed) admin row, as the engine and Manager see it.
    param([object]$Row)
    if ($null -eq $Row) { return $false }
    $src = $null
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains('AdminSource')) { $src = $Row['AdminSource'] } }
    elseif ($Row.PSObject.Properties['AdminSource']) { $src = $Row.AdminSource }
    return ("$src".Trim() -ieq 'central')
}

function Get-PimDesiredRows {
    # 68.6 row 35 -- the admin definitions a managed tenant governs are ITS OWN rows plus the central admins
    # the downlink imported into a separate entity. They are returned together so no provider can
    # treat a central admin as unmanaged (and prune it); each central row is stamped
    # AdminSource=central so governance follows its source. A local row always wins a name clash:
    # the bare name means the customer's own admin. The central row comes along next to it, under its
    # whole address (SAME-NAME-1), so its account can still be switched off, ended and removed; the clash is reported.
    param([Parameter(Mandatory)][string]$Entity)
    if ($Entity -ne 'Account-Definitions-Admins') { return @(Get-PimDesiredRowsFromStore -Entity $Entity) }
    $local = @(Get-PimDesiredRowsFromStore -Entity $Entity)
    $localResolved = $true
    if ($global:PIM_DesiredResolved -is [hashtable] -and $global:PIM_DesiredResolved.ContainsKey($Entity)) { $localResolved = [bool]$global:PIM_DesiredResolved[$Entity] }
    $centralEntity = Get-PimCentralAdminEntityName
    $central = @(Get-PimDesiredRowsFromStore -Entity $centralEntity -AbsentIsResolved)
    $centralResolved = [bool]$global:PIM_DesiredResolved[$centralEntity]
    # Fail CLOSED: if either half could not be read, the combined set is not authoritative.
    $global:PIM_DesiredResolved[$Entity] = ($localResolved -and $centralResolved)
    $global:PIM_SharedAdminAddress = @{}   # SAME-NAME-1: name -> the one address of a shared administrator here (Resolve-PimPrincipalId)
    # For Get-PimAdminRowKey: every address of a shared administrator, the address of one whose line has only a name, and what this company's own
    # administrators are called (user name, first part of the address, address).
    $global:PIM_SharedAdminUpns = @{}; $global:PIM_SharedAdminBare = @{}; $global:PIM_OwnAdminNames = @{}; $bare = @{}
    $global:PIM_SharedAdminClash = @{}   # name -> the address of a shared administrator whose UserName is also an own one (Get-PimAdminRightName)
    foreach ($l in $local) {
        if ($null -eq $l) { continue }
        $n = "$($l.UserName)".Trim().ToLowerInvariant(); $u = "$($l.UserPrincipalName)".Trim().ToLowerInvariant(); if (-not $u) { $u = $n }
        if (Test-PimAdminRowIsCentral -Row $l) { if ($u -match '@') { $global:PIM_SharedAdminUpns[$u] = $true }; continue }
        foreach ($x in $n, $u, ($u -split '@')[0]) { if ($x) { $global:PIM_OwnAdminNames[$x] = $true } }
        if ($u -and $u -notmatch '@') { $bare[$u] = $true }
    }
    if (-not $central.Count) { return $local }
    $ask = @{}   # the domain is only looked up when a line has no address
    $at = { param($name) if (-not $ask.ContainsKey('dom')) { $ask['dom'] = ''; if (Get-Command Get-PimAdminUpnDomain -ErrorAction SilentlyContinue) { try { $ask['dom'] = "$(Get-PimAdminUpnDomain)".Trim().ToLowerInvariant() } catch { $ask['dom'] = '' } } }; if ($ask['dom']) { "$name@$($ask['dom'])" } else { '' } }
    $names = @{}
    foreach ($l in $local) { if ($null -ne $l) { $n = "$($l.UserName)".Trim().ToLowerInvariant(); if ($n) { $names[$n] = $true }; $names["=$("$($l.UserPrincipalName)".Trim().ToLowerInvariant())"] = $true } }   # =address: of every line that is here already
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($l in $local) { $out.Add($l) }
    foreach ($c in $central) {
        if ($null -eq $c) { continue }
        $n = "$($c.UserName)".Trim().ToLowerInvariant()
        # also of a line that is ignored below: that account is still not this company's own person. Only when an own line without an address
        # means the very same address, it stays what it was.
        $cu = "$($c.UserPrincipalName)".Trim().ToLowerInvariant(); $cn = ($cu -split '@')[0]
        # The same UserName and the same address as an own line: that is this company's own person, the own line wins.
        if ($cu -match '@' -and -not ($names.ContainsKey($n) -and $global:PIM_OwnAdminNames[$cu]) -and -not ($bare.ContainsKey($cn) -and (& $at $cn) -in '', $cu)) { $global:PIM_SharedAdminUpns[$cu] = $true }
        $clash = $n -and $names.ContainsKey($n)
        if ($clash) {
            # without an address of its own there is nothing to tell the two apart by, and on-premises only the UserName counts
            if (-not $global:PIM_SharedAdminUpns[$cu] -or $names.ContainsKey("=$cu") -or $global:PIM_OwnAdminNames[$cu] -or "$($c.TargetPlatform)".Trim() -ieq 'AD') {
                Write-Warning "  [engine] central admin '$($c.UserName)' has the same UserName as one of this tenant's own admins -- the local row wins; the import is ignored (rename one of them)."
                continue
            }
            Write-Warning "  [engine] central admin '$($c.UserName)' has the same UserName as one of this tenant's own admins -- only its account is kept, as $cu; the name means the local row, and a right from the managing company is given to neither (rename one of them)."
            $global:PIM_SharedAdminClash[$n] = $cu
        }
        $copy = [pscustomobject]@{}
        foreach ($p in $c.PSObject.Properties) { $copy | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force }
        $copy | Add-Member -NotePropertyName AdminSource -NotePropertyValue 'central' -Force
        if ($clash) { }   # the name is not this one's
        elseif ($n -and "$($c.UserPrincipalName)" -match '@') { $global:PIM_SharedAdminAddress[$n] = "$($c.UserPrincipalName)".Trim() }
        elseif ($n -and $cu -notmatch '@') { $x = & $at $(if ($cu) { $cu } else { $n }); if ($x) { $global:PIM_SharedAdminUpns[$x] = $true; $global:PIM_SharedAdminBare[$(if ($cu) { $cu } else { $n })] = $x } }
        $out.Add($copy)
    }
    return $out.ToArray()
}

# ---- DRIFT-PIM-NAMED (owner 2026-11-10, wizard pick "Only PIM-named") ------------------------------------------------
# In an area with NO definitions, the drift page and the drift mail list as 'extra' ONLY objects carrying the tenant's
# PIM naming prefix (old PIM groups, so they can be imported) -- never anything else in the tenant (administrative units,
# groups and assignments PIM does not name). The prefix is the TENANT's (Get-PimManagedGroupPrefixes: the GroupPrefix
# setting, else the literal head of its PimGroupPattern); none known = nothing is listed (fail closed).
function Get-PimDriftNamePrefixes {
    <# @{ prefixes = string[]; reason = '' }. reason says why no prefix is known (empty when there is one). Never throws. #>
    $pf = @(); $why = ''
    if (Get-Command Get-PimManagedGroupPrefixes -ErrorAction SilentlyContinue) {
        try { $pf = @(@(Get-PimManagedGroupPrefixes) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
        catch { $pf = @(); $why = "the naming prefix could not be read: $($_.Exception.Message)" }
    } else { $why = 'the naming prefix reader is not loaded' }
    if (-not $pf.Count -and -not $why) { $why = 'the naming pattern has no fixed prefix' }
    return [pscustomobject]@{ prefixes = @($pf); reason = $why }
}

function Get-PimDriftLiveItemName {
    <#
      The NAME of the object a live item is about, for the prefix test. Generic over every scope's live shape:
        1. a name the row carries: GroupName, GroupDisplayName, AUDisplayName, displayName;
        2. else the group the row names by id (groupId, else principalId), from -IdNames (id -> display name);
           an id that is not in the map = no name (a user, a service principal, a group PIM does not know);
        3. else the item's key when it is a single part (a scope keyed by the object's name).
      '' when none -- such an item is not listed.
    #>
    param([AllowNull()][object]$Item, [string]$Key = '', [hashtable]$IdNames = @{})
    if ($null -ne $Item) {
        $g = { param($n) $v = if ($Item -is [System.Collections.IDictionary]) { $Item[$n] } else { $pp = $Item.PSObject.Properties[$n]; if ($pp) { $pp.Value } else { $null } }; "$v".Trim() }
        foreach ($n in @('GroupName', 'GroupDisplayName', 'AUDisplayName', 'displayName')) { $v = & $g $n; if ($v) { return $v } }
        foreach ($n in @('groupId', 'principalId')) {
            $id = (& $g $n).ToLowerInvariant()
            if ($id) { if ($IdNames.ContainsKey($id)) { return "$($IdNames[$id])" }; return '' }   # named by id, id unknown = no name
        }
    }
    $k = "$Key".Trim()
    if ($k -and $k -notmatch '\|') { return $k }
    return ''
}

function Get-PimDriftGroupIdNames {
    <# id (lower-case) -> display name, from the groups PIM defines (Get-PimSolutionOwnedGroups) and the directory cache. Never throws. #>
    $m = @{}
    try { foreach ($gr in @($Global:Groups_All_ID | Where-Object { $_ })) { $i = "$($gr.id)".Trim().ToLowerInvariant(); if ($i -and "$($gr.displayName)".Trim()) { $m[$i] = "$($gr.displayName)".Trim() } } } catch { }
    if (Get-Command Get-PimSolutionOwnedGroups -ErrorAction SilentlyContinue) {
        try { $o = Get-PimSolutionOwnedGroups; if ($o -and $o.byId) { foreach ($i in @($o.byId.Keys)) { $nm = "$($o.byId[$i].name)".Trim(); if ($nm) { $m["$i".ToLowerInvariant()] = $nm } } } } catch { }
    }
    return $m
}

function Select-PimDriftPrefixedRemovals {
    <#
      The remove items of a drift read in a scope with NO definitions, cut to the PIM-named ones. A targeted removal (an
      Action=Remove row -- a definition) always stays. Every other item stays only when its name (Get-PimDriftLiveItemName)
      starts with one of -Prefixes (case-insensitive). No prefix = none of them stays.
      Returns @{ keep; listed; leftOut }.
    #>
    param([object[]]$Remove = @(), [string[]]$Prefixes = @(), [hashtable]$IdNames = $null)
    $pf = @(@($Prefixes) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $keep = New-Object System.Collections.Generic.List[object]
    $listed = 0; $out = 0
    foreach ($x in @($Remove)) {
        if ($null -eq $x) { continue }
        if ($x.PSObject.Properties['targeted'] -and $x.targeted) { $keep.Add($x); continue }
        $hit = $false
        if ($pf.Count) {
            $lv = if ($x.PSObject.Properties['live']) { $x.live } else { $null }
            $nm = Get-PimDriftLiveItemName -Item $lv -Key "$($x.key)" -IdNames $(if ($null -ne $IdNames) { $IdNames } else { @{} })
            if (-not $nm -and $null -eq $IdNames -and $null -ne $lv) {
                # only an item that names its group by id needs the id -> name map (read once, on first need)
                $IdNames = Get-PimDriftGroupIdNames
                $nm = Get-PimDriftLiveItemName -Item $lv -Key "$($x.key)" -IdNames $IdNames
            }
            if ($nm) { foreach ($p0 in $pf) { if ($nm.StartsWith($p0, [StringComparison]::OrdinalIgnoreCase)) { $hit = $true; break } } }
        }
        if ($hit) { $keep.Add($x); $listed++ } else { $out++ }
    }
    return [pscustomobject]@{ keep = $keep.ToArray(); listed = $listed; leftOut = $out }
}

function Get-PimWholeSaves {
    <#
      ONE-SAVE-1. The saves of more than one list that the history holds, as @{ floor; ids = @{ commit id = $true } }. An area of the engine
      reads several lists, one after the other: when a new one of these came in while it was reading, it may have read one list from
      before the save and another one from after it (Invoke-PimEngineScope then reads again). -Floor = the value of the first call.
      $null = there is no database or no history to ask.
    #>
    param([AllowNull()][object]$Floor = $null)
    if (-not (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) { return $null }
    $cs = if ($global:PIM_EngineSqlCs) { $global:PIM_EngineSqlCs } elseif ($global:PIM_SqlConnectionString) { $global:PIM_SqlConnectionString }
          elseif ((Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue) -and ($global:PIM_SqlServer -or $global:PIM_SqlConnStringVault)) { Get-PimSqlConnectionString } else { $null }
    if (-not $cs) { return $null }
    try {
        # a save that takes long has lower numbers than one that was quicker: look back a good way
        if ($null -eq $Floor) { $Floor = [long](@(Invoke-PimSqlQuery -ConnectionString $cs -Sql "IF OBJECT_ID('pim.CommitJournal') IS NOT NULL SELECT ISNULL(MAX(Id), 0) AS N FROM pim.CommitJournal ELSE SELECT CAST(-1 AS BIGINT) AS N")[0].N) - 5000 }
        $ids = @{}
        foreach ($r in @(Invoke-PimSqlQuery -ConnectionString $cs -Parameters @{ f = [long]$Floor } -Sql "IF OBJECT_ID('pim.CommitJournal') IS NOT NULL SELECT CommitId FROM pim.CommitJournal WHERE Id > @f GROUP BY CommitId HAVING COUNT(DISTINCT Entity) > 1")) { if ($null -ne $r) { $ids["$($r.CommitId)"] = $true } }
        return @{ floor = [long]$Floor; ids = $ids }
    } catch { Write-Verbose "  [engine] the history could not be asked for saves of several lists: $($_.Exception.Message)"; return $null }
}

function Get-PimDesiredRowsFromStore {
    # DESIRED comes from SQL (pim.Rows) when the SQL store is active, else in-memory
    # ($global:PIM_DesiredRows[$entity]) for tests/offline.
    # NB: Get-PimSqlRows REQUIRES -ConnectionString. It was called without one, so it
    # errored silently -> 0 desired (the engine appeared to do nothing). Resolve the CS
    # from the engine CS / in-memory CS / build from $global:PIM_SqlServer+Database.
    param([Parameter(Mandatory)][string]$Entity,
          # The central-admin entity is legitimately absent everywhere except on a managed tenant, so
          # "no in-memory rows for it" is a resolved empty set there, not an unknown one.
          [switch]$AbsentIsResolved)
    # Resolution tracking: a disable pass must distinguish "desired set is genuinely
    # empty (resolved, 0 rows)" from "the read FAILED, so we don't actually know the
    # desired set" -- the latter must never be treated as authoritative. We stamp the
    # outcome into $global:PIM_DesiredResolved[$Entity] so PIM-DisableGuard can refuse a
    # disable when the read for an account-disable scope was not positively resolved.
    if ($null -eq $global:PIM_DesiredResolved -or -not ($global:PIM_DesiredResolved -is [hashtable])) { $global:PIM_DesiredResolved = @{} }
    if (Get-Command Get-PimSqlRows -ErrorAction SilentlyContinue) {
        $cs = if ($global:PIM_EngineSqlCs) { $global:PIM_EngineSqlCs }
              elseif ($global:PIM_SqlConnectionString) { $global:PIM_SqlConnectionString }
              elseif ((Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue) -and ($global:PIM_SqlServer -or $global:PIM_SqlConnStringVault)) { Get-PimSqlConnectionString }
              else { $null }
        if ($cs) {
            # DRIFT-PIM-NAMED (owner 2026-11-10): a read that FAILED is also recorded in $global:PIM_DesiredReadErrors[<entity>]
            # -- a signal only a failed store read sets ($false in PIM_DesiredResolved also means "no store / no rows in memory").
            # Invoke-PimEngineScope reads it after GetDesired: the scope is NOT CHECKED, never "no definitions" with extras.
            try {
                $rows = @(Get-PimSqlRows -ConnectionString $cs -Entity $Entity); $global:PIM_DesiredResolved[$Entity] = $true
                return $rows   # an earlier failed read in this scope stays noted: rows may have been resolved with it
            }
            catch {
                Write-Warning "  [engine] SQL desired read failed for '$Entity': $($_.Exception.Message)"; $global:PIM_DesiredResolved[$Entity] = $false
                if (-not ($global:PIM_DesiredReadErrors -is [hashtable])) { $global:PIM_DesiredReadErrors = @{} }
                $global:PIM_DesiredReadErrors[$Entity] = "$($_.Exception.Message)"
                return @()
            }
        }
    }
    if ($global:PIM_DesiredRows -and $global:PIM_DesiredRows.ContainsKey($Entity)) { $global:PIM_DesiredResolved[$Entity] = $true; return @($global:PIM_DesiredRows[$Entity]) }
    # No SQL store AND no in-memory rows for this entity -> we did not positively resolve it.
    $global:PIM_DesiredResolved[$Entity] = [bool]$AbsentIsResolved
    return @()
}

# ---- engine change audit (§70.15 LOG-01 / LOG-04, 2026-09-13) ---------------
# Operator: "audit trail is lacking vital information. this must be detailed and relevant for ciso and
# compliance team and security team and show real roles, real groups, real resources, real people".
# The Manager recorded who ASKED; the engine -- which MAKES the directory change -- printed `[+] <guid|key>`
# to a container log and recorded nothing. Every applied or failed item now writes ONE pim.AuditEvents row:
#   Action  engine.<scope>.<create|update|remove>   Actor engine   Result ok|error
#   Target  the readable sentence (Get-PimFailureItemLabel: group/user, role, scope, type)
#   After   key, entity, the desired/live row, the error when it failed, and the job that ran it
#   CorrelationId = the scheduler job run (Invoke-PimScheduledJob), so a request -> run -> change joins up.
# Best-effort by design: the directory change already happened, and an audit sink failure never fails the
# run -- but it is reported (Write-PimAuditEvent / the warning below), never swallowed silently.
function Write-PimEngineChangeAudit {
    param([string]$Scope, [string]$Entity, [string]$Op, [object]$Item, [string]$Result = 'ok', [string]$ErrorMessage = '', [string]$DoneUtc = '')
    if ($global:WhatIfMode) { return }
    try {
        $row = $null
        if ($Item) {
            if ("$Op" -eq 'Remove') { $row = if ($Item.PSObject.Properties['row'] -and $null -ne $Item.row) { $Item.row } elseif ($Item.PSObject.Properties['live']) { $Item.live } else { $null } }
            elseif ($Item.PSObject.Properties['desired']) { $row = $Item.desired }
        }
        $key = if ($Item -and $Item.PSObject.Properties['key']) { "$($Item.key)" } else { '' }
        $label = ''
        if (Get-Command Get-PimFailureItemLabel -ErrorAction SilentlyContinue) { try { $label = Get-PimFailureItemLabel -Key $key -Row $row -Scope "$Scope" } catch { $label = '' } }
        $snap = if (Get-Command ConvertTo-PimFailureRowSnapshot -ErrorAction SilentlyContinue) { ConvertTo-PimFailureRowSnapshot -Row $row } else { $row }
        $verb = switch ("$Op") { 'Create' { 'create' } 'Update' { 'update' } 'Remove' { 'remove' } default { "$Op".ToLowerInvariant() } }
        $after = [ordered]@{
            summary = $(if ($label) { $label } else { $key })
            scope = $Scope; entity = $Entity; op = $Op; key = $key
            row = $snap
            job = "$($global:PIM_JobName)"
        }
        if ($ErrorMessage) { $after['error'] = $ErrorMessage }
        if ($DoneUtc) { $after['doneUtc'] = $DoneUtc }   # AUDIT-1: a row written later than the change says when the change was made
        # framework §12.11f item 2 / PIM 100.144a: a change whose signed request did not verify says so on its own audit row.
        if ($Item -and $Item.PSObject.Properties['pimSignedRequest'] -and $null -ne $Item.pimSignedRequest) { $after['signedRequest'] = $Item.pimSignedRequest }
        # LOG-02: a provider that knows the exact before/after (policy rules) attaches it to the item.
        if ($Item -and $Item.PSObject.Properties['pimAuditDetail'] -and $null -ne $Item.pimAuditDetail) {
            $after['detail'] = $Item.pimAuditDetail
            if ($Item.pimAuditDetail.policy) {
                $n = @($Item.pimAuditDetail.rules).Count
                $label = "PIM policy of $($Item.pimAuditDetail.policy): $n rule(s) changed" + $(if ($Item.pimAuditDetail.approvedPlan) { ' (approved mass-change plan)' } else { '' })
                $after['summary'] = $label
            }
        }
        $action = "engine.$("$Scope".ToLowerInvariant()).$verb"
        $target = if ($label) { $label } else { "$Entity $key" }
        $corr = "$($global:PIM_JobCorrelationId)"
        # AUDIT-1 actor (operator 2026-10-05: "actor must be the person who a) triggered it and b) approved it if enabled"):
        # the commit that asked for this change names the person; the engine is only the one that carried it out. The
        # attribution index is read once per run. No commit names it (a reconcile, an expiry): the actor stays 'engine'.
        $actor = 'engine'
        $after['jobRun'] = $corr
        # BUG-294 (96.1): the commit is resolved per key AND per operation from the change journal (a create credits the
        # commit that added the row); the latest-wins attribution answers only where the journal does not.
        try {
            $att = Resolve-PimEngineChangeCommit -Entity $Entity -Op $Op -Row $row
            if ($att) {
                $actor = "$($att.InitiatedBy)"
                $after['initiatedBy'] = "$($att.InitiatedBy)"
                if ("$($att.ApprovedBy)".Trim()) { $after['approvedBy'] = "$($att.ApprovedBy)" }
                $after['commitId'] = "$($att.CommitId)"
                $after['appliedBy'] = 'engine'
                $after['commitFrom'] = "$($att.via)"
                $corr = "$($att.CommitId)"
            } else { $after['initiatedBy'] = 'engine (no commit names this change: a scheduled reconcile or an automatic step)' }
        } catch { $actor = 'engine' }
        if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) {
            Write-PimAuditEvent -Action $action -Target $target -After $after -Result $Result -Actor $actor -CorrelationId $corr | Out-Null
            return
        }
        $cs = $null
        if ("$($global:PIM_EngineSqlCs)".Trim()) { $cs = "$($global:PIM_EngineSqlCs)" }
        elseif ("$($global:PIM_SqlConnectionString)".Trim()) { $cs = "$($global:PIM_SqlConnectionString)" }
        $global:PIM_AuditLastWrite = @{ ok = $false; why = 'no SQL store is configured' }
        if ($cs -and (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue)) {
            Write-PimSqlAuditEvent -ConnectionString $cs -Actor $actor -ActorSource 'engine' -Action $action -Target $target -After $after -Result $Result -CorrelationId $corr
            $global:PIM_AuditLastWrite = @{ ok = $true; why = '' }
        }
    } catch { $global:PIM_AuditLastWrite = @{ ok = $false; why = "$($_.Exception.Message)" }; Write-Warning ("    [audit] engine change {0} {1} was NOT recorded: {2}" -f $Op, $(if ($Item) { $Item.key } else { '' }), $_.Exception.Message) }
}

function Test-PimAuditRowWritten {
    <# Is the audit row that was just asked for in the database? -> @{ ok; why }. Only a real run asks for it (the entry points set
       $global:PIM_AuditRequired): there a row that is not written counts, also when no store is configured. #>
    if (-not $global:PIM_AuditRequired) { return @{ ok = $true; why = '' } }
    $w = $global:PIM_AuditLastWrite
    if ($null -eq $w) { return @{ ok = $false; why = 'the audit row was not written' } }
    return @{ ok = [bool]$w.ok; why = "$($w.why)" }
}

function Test-PimAuditReadOnlyPost {
    <# PURE. A POST that only reads: Microsoft's lookups that take their question in the body. Everything else that is not a GET changes something. #>
    param([AllowEmptyString()][string]$Url)
    return ("$Url" -match '(?i)/(getByIds|getMemberGroups|getMemberObjects|checkMemberGroups|checkMemberObjects|microsoft\.graph\.getMemberGroups|runHuntingQuery)([?/]|$)|/providers/Microsoft\.ResourceGraph/resources([?]|$)')
}

function Test-PimAuditTakesAccessAway {
    <# PURE. Does this call take access AWAY? A delete, a removal request (Entra roles, groups, access packages, Azure), a switched-off account,
       ended sign-in sessions. Such a call is never stopped by a missing audit row: the person must lose the access. #>
    param([string]$Method = '', [AllowEmptyString()][string]$Url = '', [AllowNull()][object]$Body)
    if ("$Method" -eq 'DELETE') { return $true }
    if ("$Url" -match '(?i)/revokeSignInSessions([?]|$)') { return $true }
    $f = { param($o, $n) if ($null -eq $o -or $o -is [string]) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$n] } elseif ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    $b = $Body; if ($b -is [string]) { try { $b = $b | ConvertFrom-Json } catch { return $false } }
    foreach ($v in @((& $f $b 'action'), (& $f $b 'requestType'), (& $f (& $f $b 'properties') 'requestType'))) { if ("$v" -match '^(?i)adminRemove$') { return $true } }
    $on = & $f $b 'accountEnabled'
    return ("$Method" -eq 'PATCH' -and $on -is [bool] -and -not $on)
}

function Assert-PimAuditBeforeWrite {
    <# AUDIT-1: called by the transport (Invoke-PimRest, the on-premises directory) right before a write call of the item in
       $global:PIM_AuditBeforeWrite. The first one writes the row 'started'; no row = it throws, and the call is not made. An item that is
       only reported (a hold) makes no write call, so it leaves no row.
       A call that takes access away is made also without the row; its closing row is then owed (Add-PimAuditOwed).
       The database is asked once per item, and after three refusals in a row not again in this scope: the rest fails at once. #>
    param([AllowEmptyString()][string]$Url = '', [string]$Method = '', [AllowNull()][object]$Body)
    $b = $global:PIM_AuditBeforeWrite
    if ($null -eq $b -or $b.written -or (Test-PimAuditReadOnlyPost -Url $Url)) { return }
    $away = "$($b.op)" -eq 'Remove' -or (Test-PimAuditTakesAccessAway -Method $Method -Url $Url -Body $Body)
    if (-not $b.asked) {
        $b.asked = $true
        if ([int]$global:PIM_AuditRefusedInRow -ge 3) { $b.why = "the database refused the last $([int]$global:PIM_AuditRefusedInRow) records of this run" }
        else {
            $global:PIM_AuditLastWrite = $null
            Write-PimEngineChangeAudit -Scope $b.scope -Entity $b.entity -Op $b.op -Item $b.item -Result 'started'
            $w = Test-PimAuditRowWritten
            if ($w.ok) { $b.written = $true; $global:PIM_AuditRefusedInRow = 0; return }
            $global:PIM_AuditRefusedInRow = 1 + [int]$global:PIM_AuditRefusedInRow; $b.why = "$($w.why)"
        }
    }
    if ($away) { $b.away = $true; return }   # made without its row: owed, also when a later step of the item fails
    $b.refused = "AUDIT-NOT-RECORDED: not done, because the audit record could not be written first: $($b.why)"
    throw $b.refused
}

function Get-PimAuditOwedLine {
    <# PURE. The one fixed line of an owed audit row in the run's log, so that a row that was never written can be found and entered later:
       AUDIT-OWED code=pim-eng-0119 state=owed|written op=... scope=... entity=... target="..." result=... doneUtc=... run=...
       Every value stays on the line and inside its quotes, whatever the name of the group or person holds. #>
    param([Parameter(Mandatory)]$Owed, [ValidateSet('owed', 'written')][string]$State = 'owed')
    $q = { param($v) ("$v" -replace '[\r\n\t\u0085\u2028\u2029]+', ' ' -replace '"', "'").Trim() }
    return ('AUDIT-OWED code=pim-eng-0119 state={0} op={1} scope="{2}" entity="{3}" target="{4}" result={5} doneUtc={6} run="{7}"' -f $State, (& $q $Owed.op), (& $q $Owed.scope), (& $q $Owed.entity), (& $q $Owed.target), (& $q $Owed.result), $Owed.doneUtc, (& $q $Owed.run))
}

function Add-PimAuditOwed {
    <# AUDIT-1: a change that is made and whose closing row could not be written. Kept in this process and tried again at the end of every scope. #>
    param([string]$Scope, [string]$Entity, [string]$Op, [object]$Item, [string]$Result = 'ok')
    if ($null -eq $global:PIM_AuditOwed) { $global:PIM_AuditOwed = [System.Collections.Generic.List[object]]::new() }
    $row = if ($Op -eq 'Remove') { if ($null -ne $Item.row) { $Item.row } else { $Item.live } } else { $Item.desired }
    $label = ''; if (Get-Command Get-PimFailureItemLabel -ErrorAction SilentlyContinue) { try { $label = Get-PimFailureItemLabel -Key "$($Item.key)" -Row $row -Scope "$Scope" } catch { $label = '' } }
    $run = if ("$($global:PIM_JobCorrelationId)".Trim()) { "$($global:PIM_JobCorrelationId)" } else { "$($global:PIM_AuditRunId)" }
    $o = @{ scope = $Scope; entity = $Entity; op = $Op; item = $Item; result = $Result; doneUtc = [datetime]::UtcNow.ToString('o'); run = $run; target = $(if ($label) { "$label ($($Item.key))" } else { "$($Item.key)" }) }
    $global:PIM_AuditOwed.Add($o)
    Write-Host (Get-PimAuditOwedLine -Owed $o)
}

function Complete-PimAuditOwed {
    <# Writes the owed rows now, each with the time the change was made. -> the ones that are written; the rest stays owed. Stops at the first
       refusal: the database is still down, and one question is enough to know it. #>
    if ($null -eq $global:PIM_AuditOwed -or -not $global:PIM_AuditOwed.Count) { return @() }
    $done = [System.Collections.Generic.List[object]]::new()
    foreach ($o in $global:PIM_AuditOwed.ToArray()) {
        $global:PIM_AuditLastWrite = $null
        Write-PimEngineChangeAudit -Scope $o.scope -Entity $o.entity -Op $o.op -Item $o.item -Result $o.result -DoneUtc $o.doneUtc
        if (-not (Test-PimAuditRowWritten).ok) { break }
        $done.Add($o); [void]$global:PIM_AuditOwed.Remove($o)
        Write-Host (Get-PimAuditOwedLine -Owed $o -State written)
    }
    return $done.ToArray()
}

function Get-PimEngineItemStoreRefs {
    <#
      The stored row(s) an engine item may have come from, as @(@{ entity; key }): the row's SourceEntity, then the item's
      entity, each with Get-PimStoreRowKey of the row (the same mapping the attribution uses). Empty when nothing maps.
    #>
    param([string]$Entity, [AllowNull()][object]$Row)
    if ($null -eq $Row -or -not (Get-Command Get-PimStoreRowKey -ErrorAction SilentlyContinue)) { return @() }
    $f = { param($o, $n) if ($o -is [System.Collections.IDictionary]) { "$($o[$n])" } elseif ($o.PSObject.Properties[$n]) { "$($o.$n)" } else { '' } }
    $bases = New-Object System.Collections.Generic.List[string]
    $se = (& $f $Row 'SourceEntity').Trim(); if ($se) { $bases.Add($se) }
    if ("$Entity".Trim() -and -not ($bases -contains "$Entity".Trim())) { $bases.Add("$Entity".Trim()) }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($b in $bases) {
        $k = ''; try { $k = "$(Get-PimStoreRowKey -Base $b -Row $Row)".Trim() } catch { $k = '' }
        if ($k) { $out.Add(@{ entity = $b; key = $k }) }
    }
    return @($out.ToArray())
}

function New-PimEngineDerivedOrigin {
    <#
      SIGNED-REQ-DERIVED-1. One stored row a DERIVED change comes from, as @{ entity; key } (the pim.Rows entity + store key),
      or $null when no key can be made. -Row: the definition row (its SourceEntity names the entity unless -Entity is given).
      A provider puts these on its desired item as pimDerivedFrom = @(...); the signed-request check judges the change by them.
    #>
    param([string]$Entity = '', [AllowNull()][object]$Row = $null, [string]$Key = '')
    $f = { param($o, $n) if ($null -eq $o) { '' } elseif ($o -is [System.Collections.IDictionary]) { "$($o[$n])" } elseif ($o.PSObject.Properties[$n]) { "$($o.$n)" } else { '' } }
    $e = "$Entity".Trim(); if (-not $e) { $e = (& $f $Row 'SourceEntity').Trim() }
    if (-not $e) { return $null }
    $k = "$Key".Trim()
    if (-not $k -and $null -ne $Row -and (Get-Command Get-PimStoreRowKey -ErrorAction SilentlyContinue)) { try { $k = "$(Get-PimStoreRowKey -Base $e -Row $Row)".Trim() } catch { $k = '' } }
    if (-not $k) { return $null }
    return @{ entity = $e; key = $k }
}

function Get-PimEngineItemDerivedOrigins {
    # SIGNED-REQ-DERIVED-1. The origins a provider put on an item's row (pimDerivedFrom), or @().
    param([AllowNull()][object]$Row)
    if ($null -eq $Row) { return @() }
    $v = $null
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains('pimDerivedFrom')) { $v = $Row['pimDerivedFrom'] } }
    elseif ($Row.PSObject.Properties['pimDerivedFrom']) { $v = $Row.pimDerivedFrom }
    return @(@($v) | Where-Object { $null -ne $_ })
}

function ConvertTo-PimJournalRowArray {
    # pwsh 7 throws "Argument types do not match" on @() over a List[object] taken from a hashtable -- .ToArray() it.
    param([AllowNull()][object]$Rows)
    if ($null -eq $Rows) { return ,@() }
    if ($Rows -is [System.Collections.Generic.List[object]]) { return ,$Rows.ToArray() }
    return ,@($Rows)
}

function Resolve-PimEngineChangeCommit {
    <#
      Which commit asked for this change? (96.1 / BUG-294). Reads the change journal (recent window) and the attribution once
      per engine run (the job's correlation id), then:
        1. the JOURNAL, per store row the item maps to (Get-PimEngineItemStoreRefs) and per operation
           (Resolve-PimJournalCommitForKey: a create credits the commit that ADDED the row); for the definitions family
           also by group tag across every PIM-Definitions-* entity;
        2. else the latest-wins ATTRIBUTION (pim.ChangeAttribution, incl. the 'name:<GroupName>' alias).
      Returns { CommitId; InitiatedBy; ApprovedBy; CommittedUtc; Entity; Key; via = journal | attribution } or $null.
    #>
    param([string]$Entity, [string]$Op = '', [AllowNull()][object]$Row)
    if ($null -eq $Row) { return $null }
    $corr = "$($global:PIM_JobCorrelationId)"
    $acs = if ("$($global:PIM_EngineSqlCs)".Trim()) { "$($global:PIM_EngineSqlCs)" } elseif ("$($global:PIM_SqlConnectionString)".Trim()) { "$($global:PIM_SqlConnectionString)" } else { '' }
    if (Get-Command Get-PimCommitJournalKeyIndex -ErrorAction SilentlyContinue) {
        if ("$($global:PIM_CommitJournalKeyIndexRun)" -ne $corr -or $null -eq $global:PIM_CommitJournalKeyIndex) {
            $global:PIM_CommitJournalKeyIndex = if ($acs) { Get-PimCommitJournalKeyIndex -ConnectionString $acs } else { @{} }
            $global:PIM_CommitJournalKeyIndexRun = $corr
        }
    }
    $jix = $global:PIM_CommitJournalKeyIndex
    if ($jix -is [hashtable] -and $jix.Count -and (Get-Command Resolve-PimJournalCommitForKey -ErrorAction SilentlyContinue)) {
        $refs = @(Get-PimEngineItemStoreRefs -Entity $Entity -Row $Row)
        foreach ($ref in $refs) {
            $h = $jix[("{0}|{1}" -f $ref.entity, $ref.key).ToLowerInvariant()]
            if ($h) {
                $j = Resolve-PimJournalCommitForKey -History (ConvertTo-PimJournalRowArray $h) -Op $Op
                if ($j) { return [pscustomobject]@{ CommitId = "$($j.CommitId)"; InitiatedBy = "$($j.InitiatedBy)"; ApprovedBy = $j.ApprovedBy; CommittedUtc = $j.CommittedUtc; Entity = "$($j.Entity)"; Key = "$($j.Key)"; via = 'journal' } }
            }
        }
        # The definitions family: a policy / owner / AU change names the group, not the definitions entity it is stored in.
        $rf = { param($n) if ($Row -is [System.Collections.IDictionary]) { "$($Row[$n])" } elseif ($Row.PSObject.Properties[$n]) { "$($Row.$n)" } else { '' } }
        $fam = @(@((& $rf 'SourceEntity'), "$Entity") | Where-Object { $_ -match '^(?i)PIM-Definitions' })
        $tag = & $rf 'GroupTag'
        if ($fam.Count -and "$tag".Trim()) {
            $best = $null
            foreach ($ik in @($jix.Keys)) {
                $parts = $ik.Split('|', 2)
                if ($parts.Count -eq 2 -and $parts[0] -like 'pim-definitions-*' -and $parts[1] -eq "$tag".Trim().ToLowerInvariant()) {
                    $j = Resolve-PimJournalCommitForKey -History (ConvertTo-PimJournalRowArray $jix[$ik]) -Op $Op
                    if ($j -and (-not $best -or [long]$j.Id -gt [long]$best.Id)) { $best = $j }
                }
            }
            if ($best) { return [pscustomobject]@{ CommitId = "$($best.CommitId)"; InitiatedBy = "$($best.InitiatedBy)"; ApprovedBy = $best.ApprovedBy; CommittedUtc = $best.CommittedUtc; Entity = "$($best.Entity)"; Key = "$($best.Key)"; via = 'journal' } }
        }
    }
    if (Get-Command Resolve-PimChangeAttribution -ErrorAction SilentlyContinue) {
        if ("$($global:PIM_ChangeAttributionRun)" -ne $corr -or $null -eq $global:PIM_ChangeAttributionIndex) {
            $global:PIM_ChangeAttributionIndex = if ($acs -and (Get-Command Get-PimChangeAttributionIndex -ErrorAction SilentlyContinue)) { Get-PimChangeAttributionIndex -ConnectionString $acs } else { @{} }
            $global:PIM_ChangeAttributionRun = $corr
        }
        $att = Resolve-PimChangeAttribution -Index $global:PIM_ChangeAttributionIndex -Entity $Entity -Row $Row
        if ($att) { return [pscustomobject]@{ CommitId = "$($att.CommitId)"; InitiatedBy = "$($att.InitiatedBy)"; ApprovedBy = $att.ApprovedBy; CommittedUtc = $att.CommittedUtc; Entity = "$($att.Entity)"; Key = "$($att.Key)"; via = 'attribution' } }
    }
    return $null
}

# ---- 100.125: a step that uses an object THIS RUN just created ---------------------------------------------------------
# Measured 2026-10-13 at a customer (2.4.615): the run created a group; 20 seconds later the add of that group to its
# administrative unit answered "HTTP 404 : Request_ResourceNotFound -- Resource '<the new group id>' does not exist";
# the item was reported "Unrecognised failure [UNCLASSIFIED]", the run FAILED, a fix request was filed -- and the next
# run added it. Microsoft Entra serves a new object to its other endpoints only after a short while.
#
# THE RULE (one place, for every provider: owners, memberships, administrative units, role assignments, policies):
#   * the orchestrator remembers the id of every object a Create handler returned (Register-PimNewObjectsFromResult);
#   * a Create or Update handler that fails with a "not found" answer NAMING such an id is run again after a short wait
#     -- a few times, within a wait budget per object and per scope (Get-PimNewObjectRetryPolicy);
#   * what still does not go through is tagged [NEW-OBJECT-NOT-VISIBLE-YET]: a WAITING item of the failure catalog
#     (transient, applied by the next run, no alert), never UNCLASSIFIED.
# !! PROVENANCE, NOT THE STATUS CODE, IS THE GATE (the TEST-16 lesson, PIM-EngineProviders.ps1): a "not found" that names
#    no object this run created is a REAL missing object -- it is never retried and never tagged. A Remove is never
#    retried. An id the failing handler created ITSELF during the same call is never a reason to run that handler again
#    (it would create the object twice); it is only tagged.
# The registry is process-wide (a job run is one process) with an age window, so it also holds between the scopes of a
# run that do not share one Context.
function Get-PimNewObjectRetryPolicy {
    <# PURE. Literals (never a $script: default: the BUG-79-6b trap). delaysSeconds = the wait before attempt 2, 3, 4. #>
    return [pscustomobject]@{ delaysSeconds = @(5, 10, 15); windowMinutes = 15; perObjectSeconds = 60; perScopeSeconds = 120 }
}

function Get-PimNewObjectRegistry {
    <# id (lower case) -> @{ kind; createdUtc; waitedSeconds } for the objects this process created. #>
    if (-not ($global:PimNewObjectsThisRun -is [hashtable])) { $global:PimNewObjectsThisRun = @{} }
    return $global:PimNewObjectsThisRun
}

function Register-PimNewObjectThisRun {
    <# Remember that THIS run created the object -Id (a GUID; anything else is ignored). The first registration wins. #>
    param([string]$Id, [string]$Kind = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $k = "$Id".Trim().ToLowerInvariant()
    if ($k -notmatch '^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$' -or $k -eq '00000000-0000-0000-0000-000000000000') { return }
    $reg = Get-PimNewObjectRegistry
    if (-not $reg.ContainsKey($k)) { $reg[$k] = @{ kind = "$Kind"; createdUtc = $NowUtc.ToUniversalTime(); waitedSeconds = 0 } }
}

function Set-PimCreatedThisRunMark {
    <#
      REVIEW FIXES 2026-10-13. A Create handler says "THIS call created this object" by marking what it returns:
      pimCreated = $true (a table gets the key, an object the property). Only the branch that really POSTed the new object
      calls this -- never the "already exists" branch, never a rename in place. Returns nothing; never throws.
    #>
    param([AllowNull()][object]$Object)
    if ($null -eq $Object -or $Object -is [string] -or $Object -is [ValueType]) { return }
    try {
        if ($Object -is [System.Collections.IDictionary]) { $Object['pimCreated'] = $true }
        else { Add-Member -InputObject $Object -NotePropertyName 'pimCreated' -NotePropertyValue $true -Force }
    } catch { }
}

function Register-PimNewObjectsFromResult {
    <#
      What a Create handler returned: an object that carries an 'id' GUID AND the mark pimCreated = $true (a real boolean;
      Set-PimCreatedThisRunMark) is an object this run created.
      REVIEW FIXES 2026-10-13: the mark is required. Every 'id' GUID used to be registered -- but the Create handlers of
      Groups and AdministrativeUnits also return an object that was ALREADY THERE (the "already exists -- validated,
      skipped" branch, and a rename in place). A real "not found" for such an object within the window was then shown
      as waiting (NEW-OBJECT-NOT-VISIBLE-YET) instead of as a failure. No mark = not registered = a "not found" that
      names it is a real failure (the strict reading).
    #>
    param([AllowNull()][object]$Result, [string]$Kind = '', [datetime]$NowUtc = [datetime]::UtcNow)
    foreach ($o in @($Result)) {
        if ($null -eq $o -or $o -is [string] -or $o -is [ValueType]) { continue }
        $id = ''; $made = $false
        try {
            if ($o -is [System.Collections.IDictionary]) {
                if ($o.Contains('id')) { $id = "$($o['id'])" }
                if ($o.Contains('pimCreated')) { $made = ($o['pimCreated'] -is [bool]) -and [bool]$o['pimCreated'] }
            } else {
                $pp = $o.PSObject.Properties['id']; if ($pp) { $id = "$($pp.Value)" }
                $pc = $o.PSObject.Properties['pimCreated']; if ($pc) { $made = ($pc.Value -is [bool]) -and [bool]$pc.Value }
            }
        } catch { $id = ''; $made = $false }
        if ($id -and $made) { Register-PimNewObjectThisRun -Id $id -Kind $Kind -NowUtc $NowUtc }
    }
}

function Test-PimNotFoundAnswer {
    <# PURE. TRUE for a "not found" answer (HTTP 404 / Request_ResourceNotFound / ResourceNotFound / NotFound). A 401, 403,
       429 or 5xx in the same text is never "not found". Decided by the HTTP status and by the error code that stands right
       after it, never by the address (ids and names are in it) or by a sentence. #>
    param([string]$Message)
    $m = "$Message"
    if (-not $m.Trim()) { return $false }
    if ($m -match '(?i)HTTP\s*(401|403|429|5\d\d)\b') { return $false }
    if ($m -match '(?i)HTTP\s*404\b') { return $true }
    if ($m -match '(?i)HTTP\s*[1-9]\d\d\b') { return [bool]($m -match '(?i)HTTP\s*[1-9]\d\d\s*:?\s*(Request_ResourceNotFound|ResourceNotFound|NotFound)\b') }
    return [bool]($m -match '(?i)\bRequest_ResourceNotFound\b|\bResourceNotFound\b|(^|:)\s*NotFound\b')
}

function Get-PimNewObjectIdInMessage {
    <#
      The first id in -Message that THIS run created within the window (Get-PimNewObjectRetryPolicy.windowMinutes), else ''.
      -KnownIds, when passed, limits the answer to those ids (the ids that existed BEFORE the failing handler was called).
    #>
    param([string]$Message, [string[]]$KnownIds, [datetime]$NowUtc = [datetime]::UtcNow)
    $reg = Get-PimNewObjectRegistry
    if (-not $reg.Count) { return '' }
    $limit = $PSBoundParameters.ContainsKey('KnownIds')
    $known = @(@($KnownIds) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $win = [int](Get-PimNewObjectRetryPolicy).windowMinutes
    foreach ($mm in [regex]::Matches("$Message", '(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}')) {
        $k = $mm.Value.ToLowerInvariant()
        if (-not $reg.ContainsKey($k)) { continue }
        if ($limit -and ($known -notcontains $k)) { continue }
        $age = ($NowUtc.ToUniversalTime() - ([datetime]$reg[$k].createdUtc).ToUniversalTime()).TotalMinutes
        if ($age -lt 0 -or $age -gt $win) { continue }
        return $k
    }
    return ''
}

function Get-PimNewObjectRetryDecision {
    <#
      Should the handler that just failed be run again? @{ retry; id; delaySeconds; budgetSeconds; reason }.
        -Attempt   the attempt that just failed (1 = the first call)
        -KnownIds  the ids registered BEFORE the handler was called (an id it created itself never counts)
      retry only when: the op is Create or Update; the answer is "not found"; it names an object this run created (and
      knew before the call) within the window; an attempt is left; and the wait fits the budget of that object and of the
      scope. budgetSeconds is what the wait costs the budgets (the policy's delay); delaySeconds is what is slept -- the
      same, unless the Context carries '__pimNewObjectRetryDelaySeconds' (the offline tests pass 0).
    #>
    param([string]$Message, [string]$Op, [int]$Attempt = 1, [string[]]$KnownIds = @(), [hashtable]$Context, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [ordered]@{ retry = $false; id = ''; delaySeconds = 0; budgetSeconds = 0; reason = '' }
    if ("$Op" -notin @('Create', 'Update')) { $out.reason = 'only a create or an update is tried again'; return [pscustomobject]$out }
    if (-not (Test-PimNotFoundAnswer -Message $Message)) { $out.reason = 'the answer is not "not found"'; return [pscustomobject]$out }
    $id = Get-PimNewObjectIdInMessage -Message $Message -KnownIds $KnownIds -NowUtc $NowUtc
    if (-not $id) { $out.reason = 'the answer names no object this run created before this step'; return [pscustomobject]$out }
    $out.id = $id
    $pol = Get-PimNewObjectRetryPolicy
    $delays = @($pol.delaysSeconds)
    if ($Attempt -lt 1) { $Attempt = 1 }
    if ($Attempt -gt $delays.Count) { $out.reason = 'every attempt is used'; return [pscustomobject]$out }
    $nominal = [int]$delays[$Attempt - 1]
    $entry = (Get-PimNewObjectRegistry)[$id]
    $usedObject = 0; if ($entry) { $usedObject = [int]$entry.waitedSeconds }
    $usedScope = 0; if ($null -ne $Context -and $Context.ContainsKey('__pimNewObjectWaitedSeconds')) { $usedScope = [int]$Context['__pimNewObjectWaitedSeconds'] }
    if (($usedObject + $nominal) -gt [int]$pol.perObjectSeconds) { $out.reason = 'the wait budget of this object is used'; return [pscustomobject]$out }
    if (($usedScope + $nominal) -gt [int]$pol.perScopeSeconds) { $out.reason = 'the wait budget of this scope is used'; return [pscustomobject]$out }
    $sleep = $nominal
    if ($null -ne $Context -and $Context.ContainsKey('__pimNewObjectRetryDelaySeconds')) { $sleep = [Math]::Max(0, [int]$Context['__pimNewObjectRetryDelaySeconds']) }
    $out.retry = $true; $out.delaySeconds = $sleep; $out.budgetSeconds = $nominal
    $out.reason = 'the object was created by this run and is not visible to this request yet'
    return [pscustomobject]$out
}

function Add-PimNewObjectWait {
    <# Count a wait against the budget of the object and of the scope (the Context is per run, the key is reset per scope). #>
    param([string]$Id, [int]$Seconds, [hashtable]$Context)
    $k = "$Id".Trim().ToLowerInvariant()
    $reg = Get-PimNewObjectRegistry
    if ($k -and $reg.ContainsKey($k)) { $reg[$k].waitedSeconds = [int]$reg[$k].waitedSeconds + [int]$Seconds }
    if ($null -ne $Context) { $Context['__pimNewObjectWaitedSeconds'] = [int]$Context['__pimNewObjectWaitedSeconds'] + [int]$Seconds }
}

function Get-PimNewObjectWaitingMessage {
    <# PURE. The failure text of an item that still waits for an object this run created -- the tag is what the failure
       catalog matches (NEW-OBJECT-NOT-VISIBLE-YET); the raw answer stays in the text. #>
    param([string]$Scope, [string]$Id, [string]$Message)
    return ("[NEW-OBJECT-NOT-VISIBLE-YET] {0}: the object {1} was created by this run and Microsoft Entra does not serve it to this request yet, so this item WAITS and is applied on the next run. Raw answer: {2}" -f $Scope, $Id, $Message)
}

# ---- orchestrator ---------------------------------------------------------
function Invoke-PimEngineScope {
    # -Changes feeds a COMMIT-QUEUE-FED delta: when supplied, the scope still diffs
    # desired-vs-live, but only create/update/remove rows whose (entity,key) is present
    # in $Changes are acted on. This is how a commit trigger applies just what changed
    # (vs. -Mode Full = whole-scope reconcile, or -Mode Delta with no -Changes = create/
    # update everything that differs). Each $Changes item = @{ Entity; Key }.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Scope,
        [ValidateSet('Full','Delta')][string]$Mode = 'Delta',
        [switch]$WhatIf,
        [switch]$Prune,                              # destructive: actually remove live-not-in-desired (Full only)
        [hashtable]$Context = @{},
        [object[]]$Changes,
        # 96.5 purpose 2 -- only the daily reconcile passes it: 'report' plans + reports which PIM-managed leftovers it WOULD
        # remove (nothing is removed); 'enforce' also removes the ones every rule allows. Empty = not a reconcile.
        [string]$ReconcileRemoval = ''
    )
    $__rrMode = "$ReconcileRemoval".Trim().ToLowerInvariant()
    if ($__rrMode -and $__rrMode -ne 'enforce') { $__rrMode = 'report' }
    $p = Get-PimEngineProvider -Scope $Scope
    if (-not $p) { return [pscustomobject]@{ scope=$Scope; ok=$false; detail="no provider for scope '$Scope'" } }

    # --- FEATURE GATE (PIM s29/s30) ----------------------------------
    # A provider that maps to a CUSTOMIZABLE capability carries a `feature` key (a
    # PIM-FeatureCatalog key). When that feature is disabled (kill switch off) or
    # unlicensed for the active edition, the scope NO-OPs: no diff, no writes, no
    # sends -- regardless of trigger (Full/Delta/queue). Core scopes carry no
    # `feature` key and are never gated. The gate is fail-safe (unknown key => off).
    if ($p.feature -and (Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue)) {
        if (-not (Test-PimFeatureAvailable -Key "$($p.feature)")) {
            # REQ-U (2026-09-19): the skip carries its REASON (skippedReason) so the drift snapshot can say
            # "not checked -- <reason>" instead of counting a gated area as checked and clean.
            return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@(); ok=$true
                skippedFeature="$($p.feature)"; skippedReason=(Get-PimFeatureSkipReason -Key "$($p.feature)"); notChecked=$true }
        }
    }
    # REQ-U: per-scope warnings a provider raises (e.g. the Groups provider keeping a workload group whose binding
    # provider is gated off) travel back in the scope result, so the run's job log / alerting can name them.
    $Context['__pimScopeWarnings'] = New-Object System.Collections.Generic.List[string]
    $Context['__pimLiveReadError'] = $null; $Context['__pimUnreadGroups'] = $null; $global:PIM_SettingsWait = $false; $global:PIM_LookupsRefused = @{}; $global:PIM_DefinitionsUnread = $false
    if (Get-Command Start-PimLastGaScope -ErrorAction SilentlyContinue) { Start-PimLastGaScope -Context $Context -Scope $Scope }   # the administrator check holds nothing of THIS pass yet
    if ($Context['guardPending'] -is [hashtable]) { $Context['guardPending'].Remove($Scope) }   # ...and it goes by no release yet
    # Per-scope read-quality flags (the Context is shared by every scope of a run): a partial read in one scope must not
    # be taken for one in the next. SEC-80: __pimLiveNarrowed = the provider read only the principals the rows name.
    $Context['__pimLiveIncomplete'] = $null; $Context['__pimLiveNarrowed'] = $false; $Context['__pimRowsNotJudged'] = $null; $Context['__pimPolicyFault'] = $null; $Context['__pimPolicyUnread'] = $null; $Context['__pimOnlySwitchOff'] = $null
    $Context['__pimNewObjectWaitedSeconds'] = 0   # 100.125: the wait budget for objects this run created is per scope
    # REQ-U wave 2: structured live FINDINGS a provider raises from its own live read (the workload providers' orphan
    # group / unmanaged binding / wrong permissions warnings). They travel back as the scope result's `findings`; the
    # drift snapshot lists and counts them (PIM-DriftSnapshot.ps1).
    $Context['__pimLiveFindings'] = New-Object System.Collections.Generic.List[object]
    # REQ-WHATIF (77.1): a policy provider prints its current -> new impact report on EVERY WhatIf run that would
    # change something, not only when the breaker holds -- so a WhatIf (drift snapshot, -WhatIf run) previews it.
    $Context['__pimWhatIf'] = [bool]$WhatIf; $global:PIM_EngineWhatIf = [bool]$WhatIf
    # EMERGENCY-UNNAMED-1: once per run, before the list is used: is it on record in this database whether an emergency account is named?
    if (-not $Context['__pimEmergencyLooked'] -and (Get-Command Confirm-PimEmergencyListRecord -ErrorAction SilentlyContinue)) { $Context['__pimEmergencyLooked'] = $true; Confirm-PimEmergencyListRecord -NoWrite:([bool]$WhatIf) }
    # EMERGENCY-EVERY-ROAD-1: who the emergency accounts are now, and their account ids remembered, before anything is read or
    # changed -- also in a run with nothing to remove, so that another name at Microsoft later on changes nothing.
    if (Get-Command Update-PimBreakGlassAccountIds -ErrorAction SilentlyContinue) { try { [void](Update-PimBreakGlassAccountIds -NoWrite:([bool]$WhatIf)) } catch { Write-Warning "  [engine] ${Scope}: the emergency accounts were not looked up ($($_.Exception.Message)); it is done again before a removal" } }

    # Assignment scopes depend on groups/AUs/admins an earlier scope may have just created.
    # INCREMENTAL refresh: those creates are appended to the directory cache by
    # Add-PimContextObject as they happen, so we only need the cache LOADED here -- never a
    # full Build-PimContext -Refresh (which re-fetched the whole tenant before every scope).
    # refreshBefore now just guarantees the cache exists.
    if ($p.refreshBefore -and (Get-Command Build-PimContext -ErrorAction SilentlyContinue) -and -not $Global:PimContextBuiltAt) {
        try { Build-PimContext | Out-Null } catch { Write-Warning "  [engine] context load before '$Scope' failed: $($_.Exception.Message)" }
    }

    # PERFORMANCE (2026-09-13): when this call CANNOT prune, every removal the diff can produce (type change,
    # type leftover, targeted Remove row) names a principal that a desired or Remove row names -- so a provider
    # may read live state for those principals only instead of its whole BUG-17 universe (AdminMembers and
    # GroupMembers do: Get-PimLiveGroupMembershipsByPrincipal). Full + -Prune always reads everything.
    # Kill switch: NarrowDeltaMembershipReads = false.
    $__narrow = -not (($Mode -eq 'Full') -and $Prune)
    # 96.5: the reconcile's removal plan looks for leftovers whose rows are GONE, i.e. principals no row names any more -- a
    # narrowed read would never see them. The daily reconcile reads the whole scope.
    if ($__rrMode -and $Mode -eq 'Full') { $__narrow = $false }
    if ($__narrow -and (Get-Command Test-PimNarrowDeltaMembershipReadsEnabled -ErrorAction SilentlyContinue) -and -not (Test-PimNarrowDeltaMembershipReadsEnabled)) { $__narrow = $false }
    $Context['__pimLiveNarrow'] = $__narrow
    $Context['__pimLiveNarrowReason'] = "$Mode, no prune"

    # DRIFT-PIM-NAMED (owner 2026-11-10): a definitions read that FAILED is not "no definitions". Get-PimDesiredRowsFromStore
    # records each failed store read in $global:PIM_DesiredReadErrors; reset for this scope, read after GetDesired. Any entry
    # = the scope is NOT CHECKED and applies nothing -- before, an empty desired set from a failed read made the drift read
    # list every live item as an extra (and a writing run take an unreadable store for an empty one). Every scope, every run.
    $global:PIM_DesiredReadErrors = @{}
    # ADOPT-RECORD-UNREAD-1: a scope that finds groups through the record of their ids waits when that record is not read.
    $__grw = if (Get-Command Get-PimGroupRecordWait -ErrorAction SilentlyContinue) { "$(Get-PimGroupRecordWait -Scope $Scope)" } else { '' }
    if ($__grw) {
        Write-Warning ("[engine] {0}: {1} -- nothing was compared and nothing applied (NOT CHECKED); the next run tries again." -f $Scope, $__grw)
        return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
            ok=$false; notChecked=$true; error=$__grw; detail="${Scope}: $__grw -- not checked, nothing applied"
            warnings=@($Context['__pimScopeWarnings']) }
    }
    # ONE-SAVE-1: the lists of one save belong together. When such a save came in while the lists were read, they are read again.
    $__half = $false; $__saves = Get-PimWholeSaves
    for ($__turn = 1; ; $__turn++) {
    $desired = @(& $p.GetDesired $Context)
        if (-not $__saves) { break }
        $__now = Get-PimWholeSaves -Floor $__saves.floor
        if ($__now -and -not @($__now.ids.Keys | Where-Object { -not $__saves.ids.ContainsKey($_) }).Count) { break }
        if ($__turn -ge 3) { $__half = $true; break }
        if ($__now) { $__saves = $__now }
        $global:PIM_DesiredReadErrors = @{}
    }
    if ($__half) {
        $__hw = 'somebody was saving while the lists were read'
        Write-Warning ("[engine] {0}: {1} -- nothing was compared and nothing applied (NOT CHECKED); the next run does it." -f $Scope, $__hw)
        return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
            ok=$false; notChecked=$true; error=$__hw; detail="${Scope}: $__hw -- not checked, nothing applied"
            warnings=@($Context['__pimScopeWarnings']) }
    }
    $__dre = @(@($global:PIM_DesiredReadErrors.Keys) | Sort-Object)
    # ADMINS-GO-ON-1: this tenant's own admins were read, only the managing tenant's list was not
    if ($__dre.Count -and $Scope -eq 'Admins' -and -not @($__dre | Where-Object { $_ -ne (Get-PimCentralAdminEntityName) }).Count) { $Context['__pimOnlySwitchOff'] = "the definitions could not be read ($($__dre -join ', '))" }
    elseif ($__dre.Count) {
        $__dreErr = "the definitions could not be read ($($__dre -join ', '))"
        Write-Warning ("[engine] {0}: {1} -- nothing was compared and nothing applied (NOT CHECKED)." -f $Scope, $__dreErr)
        return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
            ok=$false; notChecked=$true; error=$__dreErr; detail="${Scope}: $__dreErr -- not checked, nothing applied"
            warnings=@($Context['__pimScopeWarnings']) }
    }
    if (Get-Command Start-PimKnownEnds -ErrorAction SilentlyContinue) { Start-PimKnownEnds -Scope $Scope }   # P2-LICENCE-1
    $live    = @(& $p.GetLive    $Context)
    # REQ-U (2026-09-19): a provider whose LIVE read failed (a 403, a missing permission, an API that answered an
    # error) says so in $Context['__pimLiveReadError'] instead of handing back an empty live set. An empty live set
    # is NOT "nothing there": diffed, it reads as "everything missing" (and a create would duplicate what exists),
    # and in a drift check it reads as checked. The scope is therefore NOT CHECKED and applies nothing.
    # UNREAD-IS-NOT-ABSENT-1: in the scopes that take Remove rows, definitions that failed to read at any moment (also in GetLive) leave rows that could
    # not be resolved, and an unresolved Remove row reads as "already absent".
    $__lkOn = $Scope -in @('EntraRoles', 'RolesAUs', 'EntraRolesDirect', 'AdminMembers', 'GroupMembers', 'AzRes', 'DefenderXdrRoles', 'IntuneRoles', 'EntraAppRole') -and [bool](Get-Command Get-PimRowLookupRefused -ErrorAction SilentlyContinue)
    if ($__lkOn -and -not $Context['__pimLiveReadError'] -and $global:PIM_DesiredReadErrors.Count) { $Context['__pimLiveReadError'] = "the definitions could not be read ($(@($global:PIM_DesiredReadErrors.Keys | Sort-Object) -join ', '))" }
    $__lre = "$($Context['__pimLiveReadError'])".Trim()
    if ($__lre) {
        # P2-LICENCE-1: the missing licence, or the missing right by its name, before Microsoft's own answer
        if (-not $WhatIf -and (Get-Command Save-PimLicenceGap -ErrorAction SilentlyContinue) -and (Test-PimP2LicenceMissing -Message $__lre)) { Save-PimLicenceGap -Scope $Scope }
        if (Get-Command Add-PimRefusalText -ErrorAction SilentlyContinue) { $__lre = Add-PimRefusalText -Message $__lre }
        Write-Warning ("[engine] {0}: the live state could NOT be read -- nothing was compared and nothing applied (NOT CHECKED): {1}" -f $Scope, $__lre)
        return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
            ok=$false; notChecked=$true; error="the live state could not be read: $__lre"; detail="${Scope}: the live state could not be read -- not checked, nothing applied: $__lre"
            warnings=@($Context['__pimScopeWarnings']) }
    }
    # --- 100.122 F6 (owner 2026-10-13): ONE NAME, TWO LIVE OBJECTS = A DOUBT -- NOTHING REMOVED, NOTHING WRITTEN -----------
    # The ONE place, for EVERY provider: after GetDesired / GetLive, before anything below sees the two sets (the diff, the
    # prune, the reconcile removal plan, the budget). A live item that belongs to EITHER object of a duplicated defined
    # name leaves the live set (it can be neither a removal nor an update); a desired row naming the duplicate leaves the
    # desired set (no create attempt) and is reported below as a failure item DUPLICATE-GROUP-NAME / DUPLICATE-AU-NAME.
    # Without this a second object of the same name -- which anybody in the tenant can create -- made the row
    # unresolvable, and the live assignment it used to match was planned as a REMOVAL. The filter cannot run:
    # the scope is NOT CHECKED and applies nothing (fail closed).
    $__dupHeld = New-Object System.Collections.Generic.List[object]
    if (Get-Command Split-PimDuplicateNameItems -ErrorAction SilentlyContinue) {
        try {
            $__dn = Split-PimDuplicateNameItems -Desired $desired -Live $live
            if ($__dn.active) {
                $desired = @($__dn.desired); $live = @($__dn.live)
                foreach ($__dh in @($__dn.held)) { $__dupHeld.Add([pscustomobject]@{ held = $__dh; op = 'Create' }) }
                # Fix round 1 (gate 2026-10-13, F6.24 / F6.28): the live items set aside are still LIVE. Without this the
                # ledger update at the end of the pass read them as "no longer live" and erased their managed-key record,
                # so after the duplicate went away a removal that should happen was never made again. The live read of
                # this pass is therefore not complete for the ledger (the ledger then only learns, never forgets).
                if ([int]$__dn.droppedLive -gt 0) { $Context['__pimLiveIncomplete'] = ("{0} live item(s) set aside: a defined name is carried by two live objects, or by a group PIM Manager has not adopted" -f [int]$__dn.droppedLive) }
                if ($__dupHeld.Count -or [int]$__dn.droppedLive) {
                    # ADOPT-BY-NAME-SQUAT: the same filter also holds a group of a defined name that is not adopted (GROUP-ADOPT-HELD).
                    Write-Warning ("[engine] {0}: a defined name is carried by TWO live objects, or by a group PIM Manager has not adopted -- {1} row(s) not applied and {2} live item(s) left exactly as they are (never removed, never changed)." -f $Scope, $__dupHeld.Count, [int]$__dn.droppedLive)
                }
            }
        } catch {
            $__dnErr = "the duplicate-name check could not be made: $($_.Exception.Message)"
            # An offboarding row names a person, never a group, and the scope looks at every group name itself: a definition it cannot read or a name in
            # doubt keeps the offboarding open. So it goes on: the account of somebody who left is switched off, and the access that is certain is removed.
            if ($Scope -eq 'AdminOffboarding') { Write-Warning ("[engine] {0}: {1} -- the offboarding goes on with what it can read." -f $Scope, $__dnErr) }
            elseif ($Scope -eq 'Admins') { $Context['__pimOnlySwitchOff'] = $__dnErr }
            else {
            Write-Warning ("[engine] {0}: {1} -- nothing was compared and nothing applied (NOT CHECKED)." -f $Scope, $__dnErr)
            return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
                ok=$false; notChecked=$true; error=$__dnErr; detail="${Scope}: $__dnErr -- not checked, nothing applied"
                warnings=@($Context['__pimScopeWarnings']) }
            }
        }
    }
    # ADMINS-GO-ON-1: an administrator who switched an account off does not wait for a definition that has nothing to do with it. The accounts whose
    # own row was read and says so are switched off; everything else (creating, changing, what a missing row would mean) is NOT CHECKED.
    $__onlyOff = "$($Context['__pimOnlySwitchOff'])".Trim()
    if ($__onlyOff) {
        $__so = Select-PimAdminsToSwitchOff -Desired $desired -Live $live
        if (-not @($__so.desired).Count) {
            Write-Warning ("[engine] {0}: {1} -- nothing was compared and nothing applied (NOT CHECKED)." -f $Scope, $__onlyOff)
            return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
                ok=$false; notChecked=$true; error=$__onlyOff; detail="${Scope}: $__onlyOff -- not checked, nothing applied"
                warnings=@($Context['__pimScopeWarnings']) }
        }
        $desired = @($__so.desired); $live = @($__so.live); $__dupHeld.Clear()
        $Context['__pimLiveIncomplete'] = 'only the accounts to switch off were looked at'
        $Context['adminsSwitchedOff'] = 0; $Context['adminsSessionsEnded'] = 0   # counted by the step that does it
        $__soMsg = "$($__onlyOff): only the $($desired.Count) account(s) whose own row says that they are switched off are handled in this run; nothing else was compared, and it is tried again at the next run"
        Write-Warning "[engine] ${Scope}: $__soMsg"; [void]$Context['__pimScopeWarnings'].Add($__soMsg)
    }
    # UNREAD-IS-NOT-ABSENT-1: a Remove row whose person, group, Azure role or application could not be LOOKED UP (refused or failed, not "not found") waits,
    # alone: it is not "already absent" and it stays. A wanted row fails with that reason when it is applied, and what is live beside it is left alone.
    $__lkHeld = [System.Collections.Generic.List[object]]::new(); $__lkAll = @($desired)
    $__lkSplit = { param($Rows) foreach ($__r in @($Rows)) { $__y = Get-PimRowLookupRefused -Row $__r; if ($__y) { $__lkHeld.Add([pscustomobject]@{ row = $__r; why = $__y }) } elseif ($null -ne $__r) { $__r } } }
    # ROW-WORD-UNKNOWN-1: a row with a word this version does not know (action, kind of right, place) gives nothing and takes nothing: nobody guesses
    # what it means. It is a failure item that names the word, and what is live beside it is left alone until somebody corrects the row.
    $__wordRows = [System.Collections.Generic.List[object]]::new()
    $__wordSplit = { param($Rows, [string]$Op) foreach ($__r in @($Rows | Where-Object { $null -ne $_ })) {
            $__y = Get-PimRowUnknownWord -Scope $Scope -Row $__r
            if ($__y) { $__wordRows.Add($__r); $__dupHeld.Add([pscustomobject]@{ held = [pscustomobject]@{ row = $__r; code = 'ROW-WORD-UNKNOWN'; name = ''; message = $__y }; op = $Op }) } else { $__r } } }
    if ($__lkOn) { $desired = @(& $__wordSplit $desired 'Create') }
    # --- ENTRA ACCESS PACKAGES (owner 2026-11-09): A GROUP BOUND TO A DEFINED PACKAGE GETS ITS MEMBERS FROM THE PACKAGE ----------
    # A group is set aside if and only if it has a DURABLE BINDING in the store (Split-PimAccessPackageOwnedMembers): written after
    # a package delivering it was read back, cleared only when that package's retirement was read back. Not the licence, the
    # switch or the definition rows. No binding = this block changes nothing. An UNREADABLE binding record = the scope is NOT
    # CHECKED and applies nothing, the one option that can neither grant nor remove anything for a group that may be bound.
    # Before the diff, so the diff, the prune, the reconcile removal plan and the budget all see the same sets. Items set aside
    # are named exactly ($__pkgHeldKeys) so the ledger keeps them, without marking the rest of the scope's read incomplete.
    $__pkg = $null; $__pkgHeldKeys = @(); $__pkgDesiredDropped = 0
    if ($Scope -in @('AdminMembers', 'GroupMembers') -and (Get-Command Split-PimAccessPackageOwnedMembers -ErrorAction SilentlyContinue)) {
        $__pkg = Split-PimAccessPackageOwnedMembers -Scope $Scope -Desired $desired -Live $live -KeyOf $p.KeyOf
        if ($__pkg.failed) {
            $__pkgErr = "the access package bindings could not be read: $($__pkg.reason)"
            Write-Warning ("[engine] {0}: {1} -- nothing was compared and nothing applied (NOT CHECKED)." -f $Scope, $__pkgErr)
            # A transient read failure with no binding known must not turn a customer's job red: the pass is skipped, nothing is applied, and it says so.
            if ($__pkg.soft) {
                return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@(); ok=$true
                    notChecked=$true; skippedReason="$__pkgErr (skipped this pass, nothing applied)"; warnings=@(@($Context['__pimScopeWarnings']) + @("$__pkgErr; this pass was skipped and nothing was applied [ACCESS-PACKAGE-BINDING-UNREADABLE]")) }
            }
            return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
                ok=$false; notChecked=$true; error=$__pkgErr; detail="${Scope}: $__pkgErr -- not checked, nothing applied"
                warnings=@($Context['__pimScopeWarnings']) }
        }
        if ($__pkg.active) {
            $desired = @($__pkg.desired); $live = @($__pkg.live); $__pkgDesiredDropped = [int]$__pkg.droppedDesired
            try { $__pkgHeldKeys = @(@($__pkg.heldLive) | ForEach-Object { "$(& $p.KeyOf $_)" } | Where-Object { $_ }) } catch { $__pkgHeldKeys = @() }
            if ([int]$__pkg.droppedDesired -gt 0 -or [int]$__pkg.droppedLive -gt 0) {
                try { [void]$Context['__pimScopeWarnings'].Add(("{0} row(s) and {1} live member(s) of package-delivered group(s) {2} left to the access package; the engine does not manage these members [ACCESS-PACKAGE-OWNED]" -f (@($__pkg.heldDesired).Count), [int]$__pkg.droppedLive, (@($__pkg.groups) -join ', '))) } catch { }
            }
            if ([int]$__pkg.unresolved -gt 0) {
                try { [void]$Context['__pimScopeWarnings'].Add(("{0} row(s) name a group that cannot be resolved ({1}); it could be a package-delivered or released group, so they are not created. Fix the row or the group definition. [ACCESS-PACKAGE-ROW-UNRESOLVED]" -f [int]$__pkg.unresolved, (@($__pkg.unresolvedTags) -join ', '))) } catch { }
            }
            if ([int]$__pkg.suppressed -gt 0) {
                try { [void]$Context['__pimScopeWarnings'].Add(("{0} row(s) would create a member of group(s) {1}, released from an access package; not created until the rows are reviewed. Delete those rows, or add an AccessPackage row with Action=ReturnToEngine naming the group. [ACCESS-PACKAGE-RELEASED]" -f [int]$__pkg.suppressed, (@($__pkg.suppressedGroups) -join ', '))) } catch { }
            }
        }
    }
    $__pkgDesiredDropped += $__wordRows.Count   # still definitions: a list of which every row has an odd word is not an empty list
    # NO-LIST-IS-NOT-READ-1: a group that could not be read (Test-PimGroupScheduleReadFailed) stops only its own rows: they are neither
    # given nor removed, a Remove row stays, the ledger keeps what it holds, the run is a WARNING that names the group. Every other group goes on.
    $__ur = $Context['__pimUnreadGroups']; $__urHeld = [System.Collections.Generic.List[object]]::new(); $__urTags = @()
    $__urSplit = { param($Rows, [string]$Op) foreach ($__r in @($Rows)) { if ($null -ne $__r -and $__ur.ContainsKey("$(& $p.GroupIdOf $__r $Context)")) { if ($Op) { $__urHeld.Add(@{ row = $__r; op = $Op; why = $__urWhy }) } } else { $__r } } }
    $__urAt = "$($p.UnreadPlace)".Trim(); $__urWhy = if ($__urAt) { "waits: $__urAt this place could not be read; it is tried again at the next run" } else { '' }   # another thing than a group, e.g. 'the Azure rights at'
    if ($__ur -is [hashtable] -and $__ur.Count -and $p.GroupIdOf) {
        $desired = @(& $__urSplit $desired 'Create'); $live = @(& $__urSplit $live '')
        $__pkgDesiredDropped += $__urHeld.Count   # still definitions: "desired = 0" because every row waits is not "the definitions are gone"
        $__urTags = @($__ur.Values | ForEach-Object { ("$_" -split ': ', 2)[0] } | Sort-Object)
        $__urMsg = "$(if ($__urAt) { "$__urAt $($__ur.Count) place(s)" } else { "the members of $($__ur.Count) group(s)" }) could not be read, so nothing is given or removed there in this run and the $(if ($__urAt) { 'others' } else { 'other groups' }) go on; it is tried again at the next run: $(@($__ur.Values | Sort-Object | Select-Object -First 5) -join ' | ')$(if ($__ur.Count -gt 5) { " | and $($__ur.Count - 5) more" }) [GROUP-NOT-READ]"
        Write-Warning "[engine] ${Scope}: $__urMsg"; [void]$Context['__pimScopeWarnings'].Add($__urMsg)
        foreach ($__t in $__urTags) { $Context['__pimLiveFindings'].Add([pscustomobject]@{ kind = 'group-not-read'; scope = $Scope; key = "group-not-read|$__t"; group = $__t; label = "$(if ($__urAt) { $__urAt } else { 'group' }) '$__t' could not be read: not compared in this run"; message = "$(if ($__urAt) { $__urAt } else { 'group' }) '$__t' could not be read: not compared in this run" }) }
    }
    # Destructive prune (remove live items not in desired) is gated TWICE:
    #   1. -Mode Full AND -Prune must BOTH be set (Full alone reconciles create/update only).
    #      A partial/non-authoritative desired set must never silently disable real admins.
    #   2. Never prune a scope whose desired set is EMPTY -- an empty desired is almost always
    #      "this scope wasn't seeded / wasn't loaded", not "delete everything live".
    #      EXCEPTION: a provider may set allowEmptyDesiredPrune=$true when an EMPTY desired
    #      is intentional + authoritative AND its GetLive already restricts the live set to
    #      exactly the items that should be removed (e.g. the AdminOffboarding scope, whose
    #      live = only the memberships held by explicitly-offboarded admins). Such a scope is
    #      a remove-only diff by construction, so the "0 desired = wrong store" heuristic
    #      doesn't apply.
    $doPrune = ($Mode -eq 'Full') -and $Prune -and -not $__onlyOff
    # §96.6: what kind of run this is -- a hold is cleared only by the same kind of run that recorded it, and the releases
    # this run used are returned with the scope result.
    $__runKind = "$Mode$(if ($Prune) { '+Prune' })$(if ($PSBoundParameters.ContainsKey('Changes') -and $null -ne $Changes) { '+Queue' })"
    $Context['__pimRunKind'] = $__runKind   # 95.2l: a provider that holds its own removals under G4 records the hold for this kind of run
    $__guardReleases = New-Object System.Collections.Generic.List[object]
    $__guardApprovals = New-Object System.Collections.Generic.List[object]   # PIM 100.119: approvals given at commit that this run used
    $__canRelease =[bool](Get-Command Invoke-PimGuardHoldOrRelease -ErrorAction SilentlyContinue)
    # GUARD-1 'engine.empty-desired' (2026-10-05): a FULL prune run remembers each scope's desired count, and alerts ONCE
    # when a scope that had definitions now has none while live items remain (gate 2 below then refuses the prune). Plans
    # (-WhatIf) and the remove-only scopes (allowEmptyDesiredPrune) are not counted. Never throws.
    $__edT = $null
    if ($doPrune -and -not $WhatIf -and -not $p.allowEmptyDesiredPrune -and (Get-Command Invoke-PimEmptyDesiredGuard -ErrorAction SilentlyContinue)) {
        # Rows set aside for an access package are still definitions: "desired = 0" because every row is package-bound is not "the definitions are gone".
        $__edT = Invoke-PimEmptyDesiredGuard -Scope $Scope -DesiredCount (@($desired).Count + $__pkgDesiredDropped) -LiveCount @($live).Count
    }
    if ($doPrune -and -not $WhatIf -and $__canRelease -and (@($desired).Count + $__pkgDesiredDropped) -gt 0) { [void](Clear-PimGuardHold -GuardId 'engine.empty-desired' -Scope $Scope -RunKind $__runKind) }
    $__emptyDesiredRead = $false
    if ($doPrune -and (@($desired).Count + $__pkgDesiredDropped) -eq 0 -and -not $p.allowEmptyDesiredPrune) {
        # REQ-AU-DRIFT-1 (operator 2026-09-30: "List extras, read-only"): the DRIFT SNAPSHOT may still LIST what is live in a
        # scope that has no rows -- hand-made AU-scoped roles were invisible until the first Roles-AUs row existed. Only a
        # plan (-WhatIf) that the drift snapshot asked for ($global:PIM_DriftReadPlan); every other run -- above all
        # every run that WRITES -- still never prunes an empty scope.
        if ($WhatIf -and $global:PIM_DriftReadPlan) {
            # DRIFT-PIM-NAMED (owner 2026-11-10, "Only PIM-named"): only live items carrying the tenant's PIM naming prefix are
            # listed (old PIM groups, so they can be imported) -- never objects PIM does not name. Filtered after the diff
            # below (Select-PimDriftPrefixedRemovals), where the log line with the counts is written.
            $__emptyDesiredRead = $true
        } else {
            # §96.6: the empty-desired gate is releasable for ONE run, bound to the plan (the live keys it would prune). A hold
            # is recorded only once the gate has tripped for this scope (the transition), so a scope nobody defines stays
            # silent. Released, the prune still removes only ledger keys (SEC-80) and the removal budget still caps it.
            $__edRel = $null
            if (-not $WhatIf -and $__canRelease -and @($live).Count -gt 0) {
                $__edKeys = @(@($live) | ForEach-Object { try { "$(& $p.KeyOf $_)" } catch { '' } } | Where-Object { $_ })
                $__edHad = [bool](Get-PimGuardHold -Holds @(Get-PimGuardHolds) -GuardId 'engine.empty-desired' -Scope $Scope)
                # EVERY-RIGHT-GOES-1: also when no earlier run remembered a count: what PIM Manager gave here is still there, so the
                # list lost its lines. Held where a person sees it, and mailed once.
                $__edOurs = @()
                if (Get-Command Get-PimEmptyDesiredOurs -ErrorAction SilentlyContinue) {
                    $__edLedger = $null
                    try { $__edLedger = Get-PimManagedKeys -ConnectionString $(if (-not ($global:PIM_ManagedKeysStore -is [hashtable])) { Get-PimSqlSettingsConnectionString }) -Scope $Scope } catch { $__edLedger = $null }   # unread = nothing is pruned at all, said below
                    $__edAsk = @(if ($p.GetRemoveRows) { @(& $p.GetRemoveRows $Context) | Where-Object { $null -ne $_ } | ForEach-Object { "$(& $p.KeyOf $_)" } })
                    $__edOurs = @(Get-PimEmptyDesiredOurs -LiveKeys $__edKeys -Ledger $__edLedger -RemoveKeys $__edAsk)
                }
                $__edHolding = [bool]($__edT -and $__edT.trip) -or $__edHad -or $__edOurs.Count -gt 0
                $__edRel = Invoke-PimGuardHoldOrRelease -GuardId 'engine.empty-desired' -Scope $Scope -Keys $__edKeys -Count @($live).Count -RunKind $__runKind `
                    -Measured @{ desired = 0; live = @($live).Count } -NoHold:(-not $__edHolding)
                if ($__edOurs.Count -and -not $__edRel.released) {
                    [void]$Context['__pimScopeWarnings'].Add("the list is empty, so nothing was taken away: $($__edOurs.Count) right(s) that PIM Manager gave stay. Put the lines back, or a SuperAdmin releases it on the Guards page [EMPTY-LIST-HELD]")
                    if (-not ($__edT -and $__edT.trip)) { Send-PimEmptyDesiredTrip -Scope $Scope -Ours $__edOurs.Count -Live @($live).Count -Known:$__edHad }
                }
            }
            if ($__edRel -and $__edRel.released) {
                $__guardReleases.Add([pscustomobject]@{ guardId = 'engine.empty-desired'; releaseId = "$($__edRel.release.id)"; planHash = $__edRel.planHash })
                Write-Host ("[engine] {0,-20} desired set is empty -- prune RELEASED for this run (managed items only, the removal budget still applies)" -f $Scope) -ForegroundColor Magenta
            } else {
                Write-Host ("[engine] {0,-20} prune SKIPPED -- desired set is empty (refusing to remove {1} live items; not authoritative)" -f $Scope, @($live).Count) -ForegroundColor Yellow
                $doPrune = $false
            }
        }
    }
    # v1 parity (68.6 rows 24-25): a provider may name explicit Remove rows (GetRemoveRows) and a
    # type-neutral key (TypeKeyOf). Both are optional; a provider with neither diffs exactly as before.
    # Targeted removals run in EVERY mode (no -Prune): the row itself says what to remove, as in v1.
    $removeRows = @()
    if ($p.GetRemoveRows) { $removeRows = @(& $p.GetRemoveRows $Context | Where-Object { $null -ne $_ }) }
    if ($__lkOn) { [void]@(& $__wordSplit $Context["removeRows:$Scope"] 'Remove') }   # ROW-WORD-UNKNOWN-1: GetRemoveRows left these out; here they are named
    # 100.122 F6: an explicit Remove row that names a duplicated object is not applied either (which of the two would it mean?).
    if ($removeRows.Count -and (Get-Command Split-PimDuplicateNameItems -ErrorAction SilentlyContinue)) {
        $__dnR = Split-PimDuplicateNameItems -Desired $removeRows -Live @() -NoRefresh
        if ($__dnR.active -and @($__dnR.held).Count) {
            $removeRows = @($__dnR.desired)
            foreach ($__dh in @($__dnR.held)) { $__dupHeld.Add([pscustomobject]@{ held = $__dh; op = 'Remove' }) }
        }
    }
    # ENTRA ACCESS PACKAGES: an explicit Remove row for a package-delivered group is not carried out here, and never disappears
    # unseen: it stays in the store and is recorded as a failure item that says to do it through the package.
    if ($__pkg -and $__pkg.active -and $removeRows.Count) {
        $__pkgR = Split-PimAccessPackageOwnedMembers -Scope $Scope -Desired $removeRows -Live @()
        if ($__pkgR.failed) {
            $__pkgErr = "the access package bindings could not be read: $($__pkgR.reason)"
            return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
                ok=$false; notChecked=$true; error=$__pkgErr; detail="${Scope}: $__pkgErr -- not checked, nothing applied"; warnings=@($Context['__pimScopeWarnings']) }
        }
        if ($__pkgR.active) {
            $removeRows = @($__pkgR.desired)
            foreach ($__h in @($__pkgR.heldDesired)) { $__dupHeld.Add([pscustomobject]@{ held = (New-PimAccessPackageRemoveHeld -Scope $Scope -Row $__h); op = 'Remove' }) }
        }
    }
    if ($__urTags.Count) { $removeRows = @(& $__urSplit $removeRows 'Remove') }
    # HELD-STAYS-HELD-1: what is live beside a row that waits stays, whatever the row asks: also the right that a waiting removal is about. Otherwise a run
    # that cleans up, or the daily reconcile, takes away the very thing the removal waits for.
    $__lkWanted = @()
    if ($__lkOn) {
        $removeRows = @(& $__lkSplit $removeRows)
        $__lkWanted = @($__lkAll | Where-Object { Get-PimRowLookupRefused -Row $_ }) + @($__wordRows)
        $__lkWanted += @($__lkHeld | ForEach-Object { $_.row })
    }
    $cmp = @{ Desired = $desired; Live = $live; KeyOf = $p.KeyOf; Equal = $p.Equal; Prune = $doPrune }
    if ($removeRows.Count) { $cmp['RemoveRows'] = $removeRows }
    if ($p.TypeKeyOf -and -not $p.removesOnlyAsked) {   # its keys have no kind at the end
        $cmp['TypeKeyOf'] = $p.TypeKeyOf
        $__lo = $null
        if (Get-Command Get-PimPolicySetting -ErrorAction SilentlyContinue) { $__lo = Get-PimPolicySetting -Name 'RemoveTypeLeftovers' -Default $null }
        elseif ($null -ne $global:PIM_RemoveTypeLeftovers) { $__lo = $global:PIM_RemoveTypeLeftovers }
        if ("$__lo".Trim() -match '^(?i)(true|1|yes|on)$') { $cmp['RemoveTypeLeftovers'] = $true }
    }
    $diff = Compare-PimDesiredVsLive @cmp
    # LEAVER-NOT-OURS-1: rows of people of whom only the end date passed, while PIM Manager does not offboard by itself. What they have stays, with
    # -Prune and in the daily reconcile; the offboarding says what stands open. A Remove row still takes: a person made it.
    $__stay = @{}
    foreach ($__r in @($Context["datePassed:$Scope"] | Where-Object { $null -ne $_ })) {
        $__stay["$(& $p.TypeKeyOf $__r)"] = $true
        if ($__lkOn -and (Get-PimRowLookupRefused -Row $__r)) { $__lkWanted = @($__lkWanted) + $__r }   # who it is could not be looked up: it waits
    }
    if ($__stay.Count) { $diff.remove = @($diff.remove | Where-Object { $_.PSObject.Properties['targeted'] -or -not $__stay.ContainsKey("$(& $p.TypeKeyOf $_.live)") }) }
    if ($__lkWanted.Count) { $diff.remove = @($diff.remove | Where-Object { $_.PSObject.Properties['targeted'] -or -not (Test-PimLiveBesideWaitingRow -Live $_.live -Rows $__lkWanted) }) }
    $__noDefsLeftOut = 0
    if ($__emptyDesiredRead) {
        # DRIFT-PIM-NAMED: a scope with no definitions lists ONLY live items whose name carries the tenant's PIM naming prefix.
        # No prefix known = nothing listed (fail closed). Targeted Remove rows are definitions and pass unchanged.
        $__pfx = Get-PimDriftNamePrefixes
        $__sel = Select-PimDriftPrefixedRemovals -Remove @($diff.remove) -Prefixes @($__pfx.prefixes)
        $__noDefsLeftOut = [int]$__sel.leftOut
        $diff = [pscustomobject]@{ create = @($diff.create); update = @($diff.update); remove = @($__sel.keep); nochange = @($diff.nochange)
                                   absent = @($diff.absent); conflicts = @($diff.conflicts) }
        if (@($__pfx.prefixes).Count) {
            Write-Host ("[engine] {0,-20} no definitions -- drift read lists {1} live item(s) named with the PIM prefix ({2}) as extras, {3} left out (not PIM-named) (plan only, nothing is removed)" -f `
                $Scope, [int]$__sel.listed, (@($__pfx.prefixes) -join ', '), $__noDefsLeftOut) -ForegroundColor DarkYellow
        } else {
            Write-Host ("[engine] {0,-20} no definitions -- the PIM naming prefix is not known ({1}): drift read lists NOTHING, {2} live item(s) left out (plan only, nothing is removed)" -f `
                $Scope, "$($__pfx.reason)", $__noDefsLeftOut) -ForegroundColor DarkYellow
        }
    }
    # How many live items each Remove row revokes (both types). Its row is deleted only when ALL applied.
    $__rowTotal = @{}
    foreach ($__x in @($diff.remove)) { if ($__x -and $__x.PSObject.Properties['rowKey'] -and $__x.rowKey) { $__rowTotal[$__x.rowKey] = 1 + [int]$__rowTotal[$__x.rowKey] } }
    $__absent = @($diff.absent); $__conflicts = @($diff.conflicts)
    # UNREAD-IS-NOT-ABSENT-1, the last gate, whichever read it was: "already absent" is believed only when every definition read and every lookup since the
    # start of this scope answered. Otherwise the row waits like one whose own lookup was refused. Asked again when the rows are finished, below.
    $__unproven = { if ($__lkOn) {
            if ($global:PIM_DefinitionsUnread -or ($global:PIM_DesiredReadErrors -is [hashtable] -and $global:PIM_DesiredReadErrors.Count)) { 'the definitions of the groups' }
            elseif ($global:PIM_LookupsRefused -is [hashtable]) { @($global:PIM_LookupsRefused.Keys | Where-Object { $_ -ne '|tags' } | Sort-Object | ForEach-Object { "$($global:PIM_LookupsRefused[$_])" })[0] } } }
    $__upWhy = "$(& $__unproven)"
    if ($__upWhy -and $__absent.Count) {
        foreach ($__a in $__absent) { $__lkHeld.Add([pscustomobject]@{ row = $__a.row; why = $__upWhy }) }
        $__lkWanted = @($__lkWanted) + @($__absent | ForEach-Object { $_.row }); $__absent = @()   # HELD-STAYS-HELD-1
        $diff.remove = @($diff.remove | Where-Object { $_.PSObject.Properties['targeted'] -or -not (Test-PimLiveBesideWaitingRow -Live $_.live -Rows $__lkWanted) })
    }
    if ($__lkHeld.Count) {
        $__lkWhy = @($__lkHeld | ForEach-Object { $_.why } | Sort-Object -Unique); $__urTags = @($__urTags + $__lkWhy)
        $__lkMsg = "$($__lkHeld.Count) removal(s) wait, because what their row names could not be looked up: $(@($__lkWhy | Select-Object -First 5) -join ' | ')$(if ($__lkWhy.Count -gt 5) { " | and $($__lkWhy.Count - 5) more" }). These rows stay and nothing is removed for them in this run, the other rows go on; it is tried again at the next run [LOOKUP-REFUSED]"
        Write-Warning "[engine] ${Scope}: $__lkMsg"; [void]$Context['__pimScopeWarnings'].Add($__lkMsg)
        foreach ($__t in $__lkWhy) { $Context['__pimLiveFindings'].Add([pscustomobject]@{ kind = 'group-not-read'; scope = $Scope; key = "lookup-refused|$__t"; label = "$__t could not be looked up: not compared in this run"; message = "$__t could not be looked up: not compared in this run" }) }
    }
    if ($__absent.Count) {
        Write-Host ("[engine] {0}: {1} Remove row(s) name an assignment that is already absent -- nothing to remove (idempotent): {2}" -f `
            $Scope, $__absent.Count, ((@($__absent | Select-Object -First 5 | ForEach-Object { $_.key })) -join ', ')) -ForegroundColor DarkGray
    }
    foreach ($__c in $__conflicts) {
        Write-Warning ("[engine] {0}: Remove row '{1}' names an assignment that another row ASSIGNS -- nothing removed. Delete one of the two rows." -f $Scope, $__c.key)
    }

    # --- SEC-80 (§33.38): A PRUNE REMOVES ONLY WHAT PIM MANAGES ------------------------------------------------------
    # Operator 2026-10-06: "it must only impact defined perm per pim manager def, not things like delegations or admins
    # that exist outside pim manager". A prune item is a live item no desired row has -- and a provider's live read is wider
    # than PIM's definitions (every member of a PIM group, every grant a PIM group holds). The managed-key ledger
    # (PIM-ManagedKeys.ps1) holds what PIM has matched to a row or created from one; a prune takes only what PIM itself GAVE of
    # those (OURS-WHEN-GIVEN-1), and every other item is reported, never removed. Targeted Action=Remove rows pass (the row is the definition).
    # Fail closed: no ledger (unreadable, no store, module missing) = nothing is pruned. The DRIFT READ (a plan that can
    # never write) still lists every extra -- listing them is its job (BUG-269).
    $__driftReadPlan = [bool]($WhatIf -and $global:PIM_DriftReadPlan)
    $__ledger = $null; $__ledgerCs = $null; $__ledgerErr = ''; $__ledgerUnreadable = $false
    # removesOnlyAsked: a provider that takes away only what its GetRemoveRows names. What no line names stays there in every run, as with a provider that cannot remove.
    $__cleansUp = [bool]($p.ApplyRemove -and -not $p.removesOnlyAsked)
    if ($__cleansUp -and (Get-Command Get-PimManagedKeys -ErrorAction SilentlyContinue)) {
        if (-not ($global:PIM_ManagedKeysStore -is [hashtable]) -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) {
            try { $__ledgerCs = Get-PimSqlSettingsConnectionString } catch { $__ledgerCs = $null }
        }
        if (($global:PIM_ManagedKeysStore -is [hashtable]) -or $__ledgerCs) {
            try { $__ledger = Get-PimManagedKeys -ConnectionString $__ledgerCs -Scope $Scope }
            catch { $__ledger = $null; $__ledgerErr = "$($_.Exception.Message)" }
        } else { $__ledgerErr = 'no SQL store' }
    } elseif (-not $__cleansUp) { $__ledger = @{} }   # a provider that cannot remove manages nothing removable
    $__unmanaged = @()
    if ($doPrune -and -not $__driftReadPlan) {
        if (Get-Command Split-PimPruneByLedger -ErrorAction SilentlyContinue) {
            # OURS-WHEN-GIVEN-1: a right that was there before, or that somebody else gave, is recognised but not ours: it stays when its row goes.
            # When the row is still there and somebody said that its PERSON is out, the right goes, whoever gave it: that is what was asked. A row
            # with onlyThisKind means its own kind only (eligible or active), not the other one.
            $__given = $__ledger; $__outKeys = @{}
            foreach ($__r in @($Context["personOut:$Scope"] | Where-Object { $null -ne $_ })) { $__outKeys[$(if ($__r.PSObject.Properties['onlyThisKind']) { "=$(Get-PimManagedKeyNorm "$(& $p.KeyOf $__r)")" } else { "$(& $p.TypeKeyOf $__r)" })] = $true }
            $__ask = @($diff.remove | Where-Object { $_ -and -not ($_.PSObject.Properties['targeted'] -and $_.targeted) -and $null -ne $__ledger -and $__ledger.ContainsKey((Get-PimManagedKeyNorm "$($_.key)")) } | ForEach-Object { "$($_.key)" })
            if ($__ask.Count) {
                try {
                    $__given = Select-PimKeysGivenByUs -ConnectionString "$__ledgerCs" -Scope $Scope -Keys $__ask
                    if ($__outKeys.Count) { foreach ($__i in @($diff.remove)) { $__k = Get-PimManagedKeyNorm "$($__i.key)"; if ($__ledger.ContainsKey($__k) -and ($__outKeys.ContainsKey("=$__k") -or $__outKeys.ContainsKey("$(& $p.TypeKeyOf $__i.live)"))) { $__given[$__k] = $true } } }
                    $__notOurs = @($__ask | Where-Object { -not $__given.ContainsKey((Get-PimManagedKeyNorm $_)) })
                    if ($__notOurs.Count) { Write-Host ("[engine] {0,-20} {1} live item(s) were there before PIM Manager gave them, or somebody else gave them -- left alone: {2}{3}" -f $Scope, $__notOurs.Count, (@($__notOurs | Select-Object -First 5) -join ', '), $(if ($__notOurs.Count -gt 5) { ', ...' } else { '' })) -ForegroundColor DarkYellow }
                } catch {
                    $__given = @{}
                    $__gMsg = "it could not be read which rights PIM Manager gave itself ($($_.Exception.Message)), so $($__ask.Count) right(s) that no row names any more stay in this run"
                    Write-Warning "[engine] ${Scope}: $__gMsg"
                    if (-not $WhatIf) { $__ledgerUnreadable = $true; [void]$Context['__pimScopeWarnings'].Add("$__gMsg [LEDGER-UNREADABLE]") }
                }
            }
            $__sp = Split-PimPruneByLedger -Remove @($diff.remove) -Ledger $__given
            $__keepRm = @($__sp.remove); $__unmanaged = @($__sp.unmanaged)
        } else {
            $__keepRm = @(@($diff.remove) | Where-Object { $_ -and $_.PSObject.Properties['targeted'] -and $_.targeted })
            $__unmanaged = @(@($diff.remove) | Where-Object { $_ -and -not ($_.PSObject.Properties['targeted'] -and $_.targeted) })
            $__ledgerErr = 'the managed-key ledger module is not loaded'
        }
        # PIM 100.72 (4) (owner 2026-10-11, framework 12.21: "database and license can never be a guard, that is telemetry
        # alerts"): an UNREADABLE ledger is a platform failure, not a guard. The behaviour stays FAIL-CLOSED -- the prune removes
        # nothing this run (it heals: the next run reads the ledger again) -- but it no longer trips GUARD-1, holds a plan on
        # the Guards page or offers a release. It is telemetry: the scope result says ledgerUnreadable, the tick marks the run
        # 'warning' (amber on the Jobs page, a Kind 'run' warning to Invardia), and the run's warnings name it.
        if ($__unmanaged.Count -and $null -eq $__ledger -and $__ledgerErr -and -not $WhatIf) {
            $__ledgerUnreadable = $true
            if (-not ($Context['__pimScopeWarnings'] -is [System.Collections.IList])) { $Context['__pimScopeWarnings'] = New-Object System.Collections.Generic.List[string] }
            try { [void]$Context['__pimScopeWarnings'].Add(("the managed-key ledger could not be read ({0}) -- the prune removed nothing ({1} item(s) left alone) [LEDGER-UNREADABLE]" -f $__ledgerErr, $__unmanaged.Count)) } catch { }
        }
        # an old hold of the retired guard is cleared once the ledger reads again (nothing shows it any more)
        if ($doPrune -and -not $WhatIf -and $__canRelease -and $null -ne $__ledger) { [void](Clear-PimGuardHold -GuardId 'engine.ledger-unreadable' -Scope $Scope -RunKind $__runKind) }
        if ($__unmanaged.Count) {
            if ($null -eq $__ledger -and $__ledgerErr) {
                Write-Warning ("[engine] {0}: the managed-key ledger could not be read ({1}) -- the prune removes NOTHING this run ({2} item(s) left alone)." -f $Scope, $__ledgerErr, $__unmanaged.Count)
            }
            $__um = ("[engine] {0,-20} {1} live item(s) are not defined in PIM Manager -- left alone, never pruned (report only): {2}{3}" -f `
                $Scope, $__unmanaged.Count, ((@($__unmanaged | Select-Object -First 5 | ForEach-Object { $_.key })) -join ', '), $(if ($__unmanaged.Count -gt 5) { ', ...' } else { '' }))
            # §100.46: the same report every run -- on change + daily
            if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key "engine.unmanaged|$Scope" -Message $__um -ForegroundColor DarkYellow } else { Write-Host $__um -ForegroundColor DarkYellow }
        }
        $diff = [pscustomobject]@{ create = @($diff.create); update = @($diff.update); remove = @($__keepRm); nochange = @($diff.nochange)
                                   absent = @($diff.absent); conflicts = @($diff.conflicts) }
    }

    # --- 96.5 PURPOSE 2: THE DAILY RECONCILE'S REMOVAL OF PIM-MANAGED LEFTOVERS ------------------------------------------
    # Operator 2026-10-06: remove pending removals "only the ones that has been part of pim (not just recognized in the
    # platform, but have been active in the platform) ... except if a similar has been configured"; admins never. Every live
    # item no row has is checked against rules 1-5 (PIM-ReconcileRemoval.ps1). REPORT (the default) only plans and reports;
    # ENFORCE hands the qualifying items to the normal remove path below (break-glass, budget, audit, applied outcome).
    # A real prune (-Prune) has its own path above and is not planned twice. Never fails the pass.
    $__rrPlan = $null
    if ($__rrMode -and $Mode -eq 'Full' -and -not $__onlyOff -and -not $doPrune -and -not $__driftReadPlan -and $__cleansUp -and (Get-Command Get-PimReconcileRemovalPlan -ErrorAction SilentlyContinue)) {
        try {
            $__rrBudget = -1; if (Get-Command Get-PimRemoveBudget -ErrorAction SilentlyContinue) { try { $__rrBudget = [int](Get-PimRemoveBudget) } catch { $__rrBudget = -1 } }
            $__rrCs = $__ledgerCs
            if (-not $__rrCs -and -not ($global:PIM_ManagedKeysStore -is [hashtable]) -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { try { $__rrCs = Get-PimSqlSettingsConnectionString } catch { $__rrCs = $null } }
            $__rrLabel = $null
            if (Get-Command Get-PimFailureItemLabel -ErrorAction SilentlyContinue) { $__rrScope = "$Scope"; $__rrLabel = { param($c) Get-PimFailureItemLabel -Key "$($c.key)" -Row $c.live -Scope $__rrScope } }
            $__rrPlan = Get-PimReconcileRemovalPlan -Scope $Scope -Provider $p -Desired @($desired) -SetAsideDesiredCount $__pkgDesiredDropped -Live @($live | Where-Object { (-not $__stay.Count -or -not $__stay.ContainsKey("$(& $p.TypeKeyOf $_)")) -and (-not $__lkWanted.Count -or -not (Test-PimLiveBesideWaitingRow -Live $_ -Rows $__lkWanted)) }) -KeyOf $p.KeyOf -HasTypes:([bool]$p.TypeKeyOf) `
                -ClaimedKeys @(@($diff.remove) | Where-Object { $_ } | ForEach-Object { "$($_.key)" }) -LedgerConnectionString "$__rrCs" -Mode $__rrMode `
                -Budget $__rrBudget -AlreadyRemoving @($diff.remove).Count -LabelOf $__rrLabel
            $__rrHeld = @($__rrPlan.items | Where-Object { -not $_.eligible }).Count
            # EVERY-RIGHT-GOES-1: the daily run would have taken these away, and the list is empty: said and mailed, never carried out
            $__rrEmpty = @($__rrPlan.items | Where-Object { "$($_.rule)" -eq '5' }).Count
            if ($__rrMode -eq 'enforce' -and -not $WhatIf -and $__rrEmpty -and (@($desired).Count + $__pkgDesiredDropped) -eq 0 -and (Get-Command Send-PimEmptyDesiredTrip -ErrorAction SilentlyContinue)) {
                [void]$Context['__pimScopeWarnings'].Add("the list is empty, so nothing was taken away: $__rrEmpty right(s) that PIM Manager gave stay. Put the lines back if they are gone by mistake [EMPTY-LIST-HELD]")
                Send-PimEmptyDesiredTrip -Scope $Scope -Ours $__rrEmpty -Live @($live).Count
            }
            if ([int]$__rrPlan.candidates -gt 0) {
                Write-Host ("[engine] {0,-20} reconcile ({1}): {2} live item(s) not in the configuration -- would remove {3}, {4} held by a rule{5}" -f `
                    $Scope, $__rrMode, $__rrPlan.candidates, $__rrPlan.wouldRemove, $__rrHeld, $(if ($__rrMode -eq 'report') { ' (REPORT ONLY: nothing is removed)' } else { '' })) -ForegroundColor DarkYellow
            }
            if ($__rrMode -eq 'enforce' -and @($__rrPlan.eligible).Count) {
                $__rrAdd = @(foreach ($__e in @($__rrPlan.eligible)) { [pscustomobject]@{ key = "$($__e.key)"; live = $__e.live; reconcileRemoval = $true } })
                $diff = [pscustomobject]@{ create = @($diff.create); update = @($diff.update); remove = @(@($diff.remove) + $__rrAdd); nochange = @($diff.nochange)
                                           absent = @($diff.absent); conflicts = @($diff.conflicts) }
            }
            $__rrPlan.eligible = @()   # the live objects are not carried in the result; the verdicts are
        } catch {
            Write-Warning ("[engine] {0}: the reconcile removal plan could not be made (nothing is removed by it this run): {1}" -f $Scope, $_.Exception.Message)
            $__rrPlan = [pscustomobject]@{ scope = $Scope; class = ''; mode = $__rrMode; candidates = 0; wouldRemove = 0; eligible = @(); items = @(); heldBy = @{}; error = "$($_.Exception.Message)" }
        }
    }

    # Commit-queue-fed delta: restrict the diff to only the queued (entity,key) pairs.
    if ($PSBoundParameters.ContainsKey('Changes') -and $null -ne $Changes) {
        $ent = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
        $allow = @{}; $allowRow = @{}
        foreach ($c in @($Changes)) {
            if ($null -eq $c) { continue }   # nothing to do is not an error
            $ce = "$(if ($c.Entity) { $c.Entity } else { $c.entity })"
            $ck = "$(if ($c.Key) { $c.Key } else { $c.key })"
            # §100.12 (i): a Drift "Apply now" selection names the engine SCOPE (the Drift page's area) instead of the entity.
            $cScope = "$(if ($c.PSObject.Properties['scope']) { $c.scope } elseif ($c -is [System.Collections.IDictionary] -and $c.Contains('scope')) { $c['scope'] })"
            if ($ck -and (($ce -and $ce.ToLowerInvariant() -eq $ent.ToLowerInvariant()) -or ($cScope -and $cScope.Trim().ToLowerInvariant() -eq "$Scope".ToLowerInvariant()))) { $allow[$ck.Trim().ToLowerInvariant()] = $true }
        }
        # a change of the waiting list names its line in the store, not the key the engine reads with
        foreach ($c in @($Changes)) { if ($null -ne $c -and $c.PSObject.Properties['row'] -and $c.row) { $allowRow["$($c.Entity)|$($c.Key)".ToLowerInvariant()] = $true } }
        $sel = { param($arr, $op) @($arr | Where-Object {
            if ($allow.ContainsKey("$($_.key)".Trim().ToLowerInvariant())) { return $true }
            if (-not $allowRow.Count) { return $false }
            $rf = Get-PimCommitWatchItemRef -Entity $ent -Item $_ -Op $op
            [bool]($rf -and $allowRow.ContainsKey("$($rf.entity)|$($rf.key)".ToLowerInvariant())) }) }
        # NB: re-wrap each result in @() at the call site -- `& $sel` unwraps a single-element
        # array back to a scalar, and `.Count` on a lone PSCustomObject is $null under StrictMode -Off.
        $diff = [pscustomobject]@{ create = @(& $sel $diff.create 'Create'); update = @(& $sel $diff.update 'Update'); remove = @(& $sel $diff.remove 'Remove'); nochange = @($diff.nochange) }
    }

    # ENTRA ACCESS PACKAGES: a provider whose one removal really ends many people's access says so here, BEFORE the budget, the last
    # Global Administrator guard and the audit, so each person's access counts, can be held and is audited on its own. A plan
    # that cannot be made applies nothing.
    if ($p.ExpandRemovals -and (@($diff.remove).Count -gt 0 -or @($diff.update).Count -gt 0)) {
        try { $diff = & $p.ExpandRemovals $diff $Context }
        catch {
            $__xpErr = "the removal plan could not be made: $($_.Exception.Message)"
            Write-Warning ("[engine] {0}: {1} -- nothing was compared and nothing applied (NOT CHECKED)." -f $Scope, $__xpErr)
            return [pscustomobject]@{ scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; nochange=0; applied=0; skipped=0; errors=0; plan=@()
                ok=$false; notChecked=$true; error=$__xpErr; detail="${Scope}: $__xpErr -- not checked, nothing applied"; warnings=@($Context['__pimScopeWarnings']) }
        }
    }

    # --- ACCOUNT-DISABLE CIRCUIT BREAKER (incident 2026-06-15) -----------------------
    # A provider that disables ACCOUNTS via its remove path (accountEnabled=$false) is
    # the highest-blast-radius operation in the engine: its GetLive is the whole tenant
    # user population, so a wrong/empty desired set turns every scanned user into a
    # "remove" -> mass account disable. Such a provider sets isAccountDisable=$true; we
    # then gate its removals through PIM-DisableGuard (feature opt-in + positively-
    # resolved desired set + blast-radius cap). On a trip we DROP every remove for this
    # scope (disable NOTHING -- never a partial mass-disable), log loudly and alert.
    # This runs for BOTH plan (WhatIf) and apply so a plan shows the abort too.
    $script:__disableAborted = $null

    # --- BUG-14 (break-glass) + BUG-13 (multi-domain / unmanaged) --------------------
    # Runs BEFORE the circuit breaker on purpose: an account that must never be disabled
    # should not even count toward the blast radius it is measured against. Otherwise a
    # handful of break-glass and other-domain accounts could trip the breaker and mask a
    # real problem -- or, worse, be counted as "acceptable" collateral under the cap.
    if ($p.isAccountDisable -and @($diff.remove).Count -gt 0 -and (Get-Command Select-PimDisableRemovals -ErrorAction SilentlyContinue)) {
        $sel = Select-PimDisableRemovals -Remove @($diff.remove) -Desired @($desired)
        if (@($sel.breakGlass).Count -gt 0) {
            Write-Host ("[engine] {0}: {1} BREAK-GLASS account(s) excluded from the disable set -- never removable: {2}" -f `
                $Scope, @($sel.breakGlass).Count, (($sel.breakGlass) -join ', ')) -ForegroundColor Yellow
        }
        if (@($sel.unmanaged).Count -gt 0) {
            # 🔴 71.22 -- A REPORT, AND ONLY A REPORT (operator, 2026-09-16: "i dont like flow 3
            # and that should be removed"). These are live admin accounts the desired set does not
            # contain. Seeing them is useful; acting on them is not, because "absent from the
            # desired set" and "half the desired set failed to load" look exactly the same here.
            $__ua = ("[engine] {0}: {1} UNMANAGED admin account(s) are NOT in the desired set: {2}" -f $Scope, @($sel.unmanaged).Count, (($sel.unmanaged) -join ', '))
            $__ub = ("[engine] {0}: REPORT ONLY -- PIM never disables an account because it is absent from the desired set. To disable one of these, say so on its row (AccountStatus=Disabled, or an AutoDisableDate in the past); to stop seeing it, add it to the definitions." -f $Scope)
            # §100.46: the same report every run -- on change + daily (the Manager shows the list)
            if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) {
                Write-PimLogOnce -Key "engine.unmanaged-admins|$Scope" -Message $__ua -ForegroundColor Yellow
                Write-PimLogOnce -Key "engine.unmanaged-admins-note|$Scope" -Message $__ub -ForegroundColor Yellow
            }
            else { Write-Host $__ua -ForegroundColor Yellow; Write-Host $__ub -ForegroundColor Yellow }
        }
        $diff = [pscustomobject]@{ create = @($diff.create); update = @($diff.update); remove = @($sel.remove); nochange = @($diff.nochange) }
    }

    # --- 🔴 IMP-33 (2026-09-18): THE UNMANAGED-ADMIN REPORT RUNS ON EVERY PASS, AND IS STORED ---------
    # The block above only runs when the diff proposes removals, which a Delta pass never does -- so on a test tenant
    # `Admins desired=5 live=14` ran every 5 minutes and nothing ever named the nine accounts in between (six
    # of them real admins with no TAP healing, no reminders, no review). Classify the WHOLE live set with the
    # same pure classifier (desired identities fall out as attributable, break-glass is excluded) and store
    # the result for the Manager. REPORT ONLY -- this touches no account. Logged only when the set CHANGES.
    if ($p.isAccountDisable -and -not $__onlyOff -and (Get-Command Save-PimUnmanagedAdminReport -ErrorAction SilentlyContinue)) {
        try {
            $__ent = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
            $__res = $null
            if ($global:PIM_DesiredResolved -is [hashtable] -and $global:PIM_DesiredResolved.ContainsKey($__ent)) { $__res = [bool]$global:PIM_DesiredResolved[$__ent] }
            $__all = Select-PimDisableRemovals -Remove @($live) -Desired @($desired)
            $__cs = if ($global:PIM_EngineSqlCs) { $global:PIM_EngineSqlCs }
                    elseif ($global:PIM_SqlConnectionString) { $global:PIM_SqlConnectionString }
                    elseif ((Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue) -and ($global:PIM_SqlServer -or $global:PIM_SqlConnStringVault)) { Get-PimSqlConnectionString }
                    else { $null }
            $__sv = Save-PimUnmanagedAdminReport -Scope $Scope -Unmanaged @($__all.unmanaged) -BreakGlass @($__all.breakGlass) -DesiredResolved $__res -ConnectionString $__cs
            if ($__sv.ok -and $__sv.changed) {
                Write-Host ("[engine] {0}: unmanaged admin accounts now {1} (REPORT ONLY, shown in the Manager): {2}" -f `
                    $Scope, @($__sv.accounts).Count, ((@($__sv.accounts)) -join ', ')) -ForegroundColor Yellow
            }
        } catch { }   # a report can never fail the pass
    }

    # PIM 100.72: the INFERRED account-disable breaker that stood here ("G2b": Test-PimDisablePassAllowed over the remove
    # bucket, releasable as engine.disable-guard) is REMOVED -- it was dead code. Since 71.22 Select-PimDisableRemovals
    # returns an EMPTY remove set for every account-disable scope, so it could never trip. What replaces it is the
    # invariant itself, with no library probe: an account-disable scope NEVER carries a removal past this point (absence
    # from the desired set is never a disable instruction). Row-driven disables keep their breaker (G1/G2/G3 in
    # Update-PimAdminsDisableDecision, releasable as engine.disable-guard) -- unchanged.
    if ($p.isAccountDisable -and @($diff.remove).Count -gt 0) {
        Write-Host ("[engine] {0}: {1} removal(s) proposed for an account-disable scope -- DROPPED, PIM never disables an account because it is absent from the desired set (71.22)" -f $Scope, @($diff.remove).Count) -ForegroundColor Yellow
        $diff = [pscustomobject]@{ create = @($diff.create); update = @($diff.update); remove = @(); nochange = @($diff.nochange) }
    }

    # --- EMERGENCY-EVERY-ROAD-1: AN EMERGENCY ACCOUNT KEEPS ITS ACCESS (never releasable) --------------------------------------
    # One check for every scope, before all the others: what it holds is no removal of this run. It covers the account itself, a
    # group that carries it, and the case that the list or the group could not be read. The drift read lists, it never writes.
    # -> $__emWas: the list this plan is made with. Right before each write it is read again (Test-PimEmergencyBeforeWrite).
    $__emHeld = @(); $__emWas = if (-not $WhatIf -and (@($diff.remove).Count -or @($diff.update).Count) -and (Get-Command Get-PimEmergencyListMark -ErrorAction SilentlyContinue)) { Get-PimEmergencyListMark } else { $null }
    if (@($diff.remove).Count -and -not ($WhatIf -and $global:PIM_DriftReadPlan)) {
        if (Get-Command Split-PimEmergencyRemovals -ErrorAction SilentlyContinue) { $__em = Split-PimEmergencyRemovals -Scope $Scope -Remove @($diff.remove) -Context $Context -NoWrite:([bool]$WhatIf) }
        else { $__em = @{ remove = @(); held = @(@($diff.remove) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ item = $_; accounts = @(); why = 'the list of emergency accounts could not be used in this run (PIM-BreakGlassAccounts.ps1 is not loaded)'; unread = $true } }) } }
        $__emHeld = @($__em.held)
        $diff = [pscustomobject]@{ create = @($diff.create); update = @($diff.update); remove = @($__em.remove); nochange = @($diff.nochange) }
    }

    # --- PIM 100.72 (7): THE LAST GLOBAL ADMINISTRATOR (BLOCK + release) --------------------------------------------------
    # A removal that would leave the tenant with NO Global Administrator is damage that does not heal (nobody could repair
    # it). Asked BEFORE the removal budget and for the whole list: both holds then stand beside each other on Operations > Guards, each
    # with its own release, in any order. The held items are taken out below, after the budget; the rest goes ahead.
    # GroupMembers: a group taken out of a group is one link of the chain from a person to the role, like any other.
    # Asked with nothing to remove too: then a hold of an earlier run leaves the Guards page. The check not loaded = no removal in these
    # scopes. The drift read lists, it never writes: skipped.
    # A right that now gets an end, or an earlier one, is asked about like a removal (Get-PimLastGaEndDates).
    $__lga = $null; $__lgaAll = @($diff.remove); $__lgaEnd = @{}
    if (-not ($WhatIf -and $global:PIM_DriftReadPlan) -and $Scope -in @('EntraRoles', 'EntraRolesDirect', 'AdminMembers', 'GroupMembers', 'AccessPackages')) {
        if (Get-Command Invoke-PimLastGlobalAdminGuard -ErrorAction SilentlyContinue) {
            if ($Scope -ne 'AccessPackages') { foreach ($__x in @(Get-PimLastGaEndDates -Update @($diff.update))) { $__lgaEnd["$($__x.key)".Trim().ToLowerInvariant()] = $true; $__lgaAll += $__x } }
            $__lga = Invoke-PimLastGlobalAdminGuard -Scope $Scope -Remove $__lgaAll -Context $Context -RunKind $__runKind -WhatIf:([bool]$WhatIf) -CanRelease $__canRelease
        } elseif ($__lgaAll.Count) {
            $__lga = [pscustomobject]@{ blocked = $true; heldKeys = @($__lgaAll | ForEach-Object { "$($_.key)".Trim().ToLowerInvariant() }) }
            Write-Warning "  [engine] ${Scope}: the administrator check (PIM-LastPrivileged.ps1) is not loaded -- $($__lgaAll.Count) removal(s) NOT made in this run"
            # said on the page too (Operations > Guards); the first run that has the check again takes it away
            if (-not $WhatIf -and (Get-Command Invoke-PimGuardHoldOrRelease -ErrorAction SilentlyContinue)) {
                $__lgaWhy = "A part of PIM Manager is missing in this installation (PIM-LastPrivileged.ps1), so it could not check who would be left as Global Administrator. $($__lgaAll.Count) removal(s) in $Scope wait: $(@($__lga.heldKeys | Select-Object -First 25) -join ', ')."
                [void](Invoke-PimGuardHoldOrRelease -HoldOnly -GuardId 'engine.last-global-admin' -Scope $Scope -Keys @($__lga.heldKeys) -Count $__lgaAll.Count -RunKind $__runKind -Basis 'check-missing' -Measured @{ held = $__lgaAll.Count })
                if (Get-Command Invoke-PimGuardTrip -ErrorAction SilentlyContinue) {
                    try { [void](Invoke-PimGuardTrip -GuardId 'engine.last-global-admin' -Outcome 'refused' -Area $Scope -Job 'engine' -HeldCount $__lgaAll.Count -Title 'PIM Manager could not check who is Global Administrator: a part of it is missing' -Detail $__lgaWhy -ActionText 'Update PIM Manager to the newest version, or contact Invardia support with this mail.' -Measured @{ held = $__lgaAll.Count }) }
                    catch { Write-Warning "  [engine] ${Scope}: the guard's history was not written ($($_.Exception.Message))" }
                }
            }
        }
    }

    # EMERGENCY-UNNAMED-1: what waits because no emergency account is named leaves this run here, before the budget: it never counts there and never holds the others back
    if ($__lga -and $__lga.why -is [hashtable] -and $__lga.why.Count) {
        $__unKeep = { param($x) -not $__lga.why.ContainsKey("$($x.key)".Trim().ToLowerInvariant()) }
        $__lgaAll = @($__lgaAll | Where-Object { $_ -and (& $__unKeep $_) })
        $diff = [pscustomobject]@{ create = @($diff.create); update = @(@($diff.update) | Where-Object { $_ -and (-not $__lgaEnd["$($_.key)".Trim().ToLowerInvariant()] -or (& $__unKeep $_)) }); remove = @(@($diff.remove) | Where-Object { $_ -and (& $__unKeep $_) }); nochange = @($diff.nochange) }
    }

    # --- G4: UNIVERSAL REMOVAL BUDGET (operator directive 2026-08-06) -----------------
    # The breaker above guards ONE provider class (isAccountDisable = Admins). This caps
    # removals in EVERY scope, so a -Prune on RolesAUs / GroupMembers / AzRes cannot wipe
    # the live set (BUG-11) and no scope can quietly remove more than the budget.
    # ALWAYS ON -- not opt-in, not environment-aware, hard ceiling of 5. A trip drops the
    # WHOLE remove set for the scope (never a partial mass-removal) and EMAILS the operator.
    # Runs for plan AND apply, so a -WhatIf plan shows the abort too.
    # A TYPE CHANGE removes the old type, so it counts against the same budget as any removal, and
    # a trip holds it whole (never "create the new type but keep the old one" -- that is the widening
    # 68.6 row 25 exists to stop). Targeted removals and type changes that are held are REPORTED as
    # failed items (they are explicit desired state that did not apply); a held PRUNE keeps its
    # original behaviour (alert only).
    $__held = New-Object System.Collections.Generic.List[object]; $__swHeld = @()
    $__retype = @(@($diff.update) | Where-Object { $_ -and $_.PSObject.Properties['typeChange'] -and $_.typeChange })
    $__rmTotal = @($diff.remove).Count + $__retype.Count
    # PIM 100.119 (4) (owner 2026-10-13: "approve at commit ... that EXACT list once; the run applies it without holding,
    # any size; anything not in the approved list is still held"): the removals a SuperAdmin approved when they were
    # committed are taken OUT of the count -- each approved item once -- and applied whatever the budget says. Everything
    # else ($__rmRest: a row nobody approved, a prune item, a reconcile removal) is judged against the budget as always.
    # Only a run that WRITES uses an approval; a plan (-WhatIf) and the drift read never do. The approved items still pass
    # every later protection (the last Global Administrator, the provider's own refusals).
    $__rmApproved = @(); $__rmRest = @($diff.remove)
    $__driftRead0 = [bool]($WhatIf -and $global:PIM_DriftReadPlan)
    if (@($diff.remove).Count -gt 0 -and -not $WhatIf -and -not $__driftRead0 -and (Get-Command Resolve-PimRemoveBudgetApproval -ErrorAction SilentlyContinue)) {
        $__ap = Resolve-PimRemoveBudgetApproval -Scope $Scope -Entity $(if ($p.entity) { "$($p.entity)" } else { '' }) -Remove @($diff.remove) -RunKind $__runKind
        if (@($__ap.approved).Count) {
            $__rmApproved = @($__ap.approved); $__rmRest = @($__ap.rest)
            foreach ($__a in @($__ap.approvals)) { $__guardApprovals.Add([pscustomobject]@{ guardId = 'engine.remove-budget'; approvalId = "$($__a.id)"; approvedBy = "$($__a.approvedBy)"; items = @($__a.items).Count }) }
        }
    }
    $__rmBudgeted = @($__rmRest).Count + $__retype.Count
    $__heldCand = @(@(@($__rmRest) + $__retype) | Where-Object { $_ -and (($_.PSObject.Properties['targeted'] -and $_.targeted) -or ($_.PSObject.Properties['typeChange'] -and $_.typeChange)) })
    $__keepUpdate = @(@($diff.update) | Where-Object { -not ($_.PSObject.Properties['typeChange'] -and $_.typeChange) })
    # BUG-269 (operator 2026-10-01: "fix"): the DRIFT READ is a plan that can never write, and its job is to LIST what is
    # there -- a budget trip dropped the whole list, so a scope with 6+ extras showed 0 extras and "in sync". On the drift
    # read the list is KEPT and the scope is marked over the budget (an apply would hold it). The budget still guards
    # every other plan and every run that writes.
    $__overBudget = $null
    $__driftRead = [bool]($WhatIf -and $global:PIM_DriftReadPlan)
    if ($__rmTotal -gt 0 -and $__driftRead -and (Get-Command Test-PimRemoveBudgetAllowed -ErrorAction SilentlyContinue)) {
        $rbd = Test-PimRemoveBudgetAllowed -ToRemove $__rmTotal -Scope $Scope -Scanned (@($live).Count) -Operation 'remove'
        if (-not $rbd.allowed) {
            $__overBudget = [pscustomobject]@{ toRemove = $__rmTotal; budget = $rbd.budget }
            # The GUARD-1 trip 'drift.over-remove-budget' (2026-10-05) is TURNED OFF (operator 2026-10-07: "this particular guard
            # should be turned off, as nothing happens automatically"): the drift read is a plan that never writes, and nothing
            # acts on an extra until an operator chooses on the Drift page -- the warning protected against nothing. The items
            # are still listed; the real removal budget ('engine.remove-budget') still guards every run that writes.
            Write-Host ("[engine] {0,-20} drift read: {1} removal(s) are over the removal budget ({2}) -- LISTED; an apply would hold them" -f $Scope, $__rmTotal, $rbd.budget) -ForegroundColor DarkYellow
        }
    }
    if ($__rmTotal -gt 0 -and -not $__driftRead -and (Get-Command Test-PimRemoveBudgetAllowed -ErrorAction SilentlyContinue)) {
        # The BREAKDOWN goes with the count: the alert must be able to say whether these are assignment
        # type changes (which delete the old type first) or rows the operator marked Action=Remove.
        # Without it the mail read as "the engine decided to delete 9 things" (operator, 2026-09-20).
        # PIM 100.119: the count is what was NOT approved at commit ($__rmBudgeted); 0 = allowed.
        $rb = Test-PimRemoveBudgetAllowed -ToRemove $__rmBudgeted -Scope $Scope -Scanned (@($live).Count) -Operation 'remove' `
                -TypeChanges (@($__retype).Count + @(@($__rmRest) | Where-Object { $_ -and $_.PSObject.Properties['typeChange'] -and $_.typeChange }).Count) `
                -RemoveRows  (@(@($__rmRest) | Where-Object { $_ -and $_.PSObject.Properties['targeted'] -and $_.targeted }).Count)
        # §96.6 / BUG-291: G4 is releasable for EXACTLY this set (plan hash), one run (PIM-GuardRelease.ps1). PIM 100.119:
        # no ceiling of 50 -- and the plan that is hashed, held and released is what was not approved at commit.
        if (-not $WhatIf -and $__canRelease) {
            $__g4 = Resolve-PimRemoveBudgetRelease -Decision $rb -Scope $Scope -Remove @($__rmRest) -Retype @($__retype) -Scanned @($live).Count -RunKind $__runKind -Context $Context
            if ($__g4) { $rb = $__g4.decision }
        }
        if (-not $rb.allowed) {
            # A -WhatIf (plan / verify) run removes nothing: it is logged, never mailed as an engine failure.
            if (Get-Command Write-PimRemoveBudgetAlert -ErrorAction SilentlyContinue) { Write-PimRemoveBudgetAlert -Decision $rb -PlanOnly:([bool]$WhatIf) }
            else { Write-Host ("[engine] {0}: REMOVAL BUDGET exceeded -- {1}" -f $Scope, $rb.reason) -ForegroundColor Red }
            # the approved items go ahead; everything else in this scope is held whole (never a partial pick of the rest)
            $diff = [pscustomobject]@{ create = @($diff.create); update = $__keepUpdate; remove = @($__rmApproved); nochange = @($diff.nochange) }
            if ($rb.PSObject.Properties['settingsUnread']) { $__swHeld = @($__heldCand) }   # they wait, they are not held: no failed item, nothing to release
            else { foreach ($__x in $__heldCand) { $__held.Add([pscustomobject]@{ item = $__x; budget = $rb.budget; toRemove = $__rmBudgeted }) } }
            if (-not $script:__disableAborted) { $script:__disableAborted = 'remove-budget' }
        }
    } elseif ($__rmBudgeted -gt 0 -and -not $__driftRead) {
        # The limit is not loaded: nobody can say whether this set is within it, so it is held whole. What was approved at commit goes ahead.
        $__rmWhy = "The limit for removals could not be checked in this run (PIM-DisableGuard.ps1 is not loaded), so none of these $__rmBudgeted removal(s) in scope '$Scope' was done. The next run tries again."
        Write-Warning "  [engine] ${Scope}: $__rmBudgeted removal(s) held. $__rmWhy"
        $diff = [pscustomobject]@{ create = @($diff.create); update = $__keepUpdate; remove = @($__rmApproved); nochange = @($diff.nochange) }
        foreach ($__x in $__heldCand) { $__held.Add([pscustomobject]@{ item = $__x; budget = 0; toRemove = $__rmBudgeted; reason = $__rmWhy }) }
        if (-not $script:__disableAborted) { $script:__disableAborted = 'remove-budget' }
    }
    # Customer case 2026-10-12 (SUP-2026-00045): a held plan whose removals are GONE (the operator undid the commit) stayed
    # "holding" on the Guards page, because the hold was only cleared inside the block above -- which needs something to
    # remove. A run that WRITES and has nothing to remove in this scope clears the scope's hold (same kind of run); a plan
    # (-WhatIf) and the drift read never do.
    if ($__rmTotal -eq 0 -and -not $__onlyOff -and -not $WhatIf -and -not $__driftRead -and $__canRelease -and (Get-Command Clear-PimGuardHold -ErrorAction SilentlyContinue)) {
        [void](Clear-PimGuardHold -GuardId 'engine.remove-budget' -Scope $Scope -RunKind $__runKind)
    }

    # What the administrator check holds (asked above, before the budget) is taken out of this run. What the budget held is not removed after
    # all: it counts as still there for the later scopes.
    if ($__lga) {
        $__lgaKeys = @{}; if ($__lga.blocked) { foreach ($__k in @($__lga.heldKeys)) { $__lgaKeys["$__k"] = $true } }
        $diff = [pscustomobject]@{ create = @($diff.create); update = @(@($diff.update) | Where-Object { $_ -and -not ($__lgaEnd.Count -and $__lgaEnd["$($_.key)".Trim().ToLowerInvariant()] -and $__lgaKeys.ContainsKey("$($_.key)".Trim().ToLowerInvariant())) }); remove = @(@($diff.remove) | Where-Object { $_ -and -not $__lgaKeys.ContainsKey("$($_.key)".Trim().ToLowerInvariant()) }); nochange = @($diff.nochange) }
        $__lgaNot = @($__lgaAll | Where-Object { $_ -and @($diff.remove) -notcontains $_ -and -not ($__lgaEnd["$($_.key)".Trim().ToLowerInvariant()] -and -not $__lgaKeys.ContainsKey("$($_.key)".Trim().ToLowerInvariant())) } | ForEach-Object { "$($_.key)" })
        if ($__lgaNot.Count -and (Get-Command Remove-PimLastGaPlanned -ErrorAction SilentlyContinue)) { Remove-PimLastGaPlanned -Context $Context -Scope $Scope -Keys $__lgaNot }
    }

    # ENTRA ACCESS PACKAGES: what the budget and the last-GA guard above cannot express (all-or-nothing group removals; a chain reaching Global Administrator is always held for release).
    if ($p.ExpandRemovals -and @($diff.remove).Count -gt 0 -and (Get-Command Select-PimAccessPackageHeldRemovals -ErrorAction SilentlyContinue)) {
        $__apHr = Select-PimAccessPackageHeldRemovals -Remove @($diff.remove) -Scope $Scope -RunKind $__runKind -WhatIf:([bool]$WhatIf) -DriftRead:([bool]$__driftRead) -CanRelease $__canRelease
        $__apWas = @(@($diff.remove) | Where-Object { $_ -and @($__apHr.remove) -notcontains $_ } | ForEach-Object { "$($_.key)" })
        if ($__apWas.Count -and (Get-Command Remove-PimLastGaPlanned -ErrorAction SilentlyContinue)) { Remove-PimLastGaPlanned -Context $Context -Scope $Scope -Keys $__apWas }   # held here: still there for the later scopes
        $diff = [pscustomobject]@{ create = @($diff.create); update = @($diff.update); remove = @($__apHr.remove); nochange = @($diff.nochange) }
        if ($__apHr.used) { $__guardReleases.Add($__apHr.used) }
        foreach ($__w in @($__apHr.warnings)) { try { [void]$Context['__pimScopeWarnings'].Add("$__w") } catch { } }
    }

    # DENY-ENDS-ACCESS-1: access whose extension a person denied is not given again (PIM-AccessEnd.ps1). In a plan too, so it is no drift.
    $__accessEnd = @{ held = @(); unreadable = '' }
    if (Get-Command Split-PimAccessEndCreates -ErrorAction SilentlyContinue) {
        $__accessEnd = Split-PimAccessEndCreates -Scope $Scope -Entity "$($p.entity)" -Create @($diff.create) -Update @($diff.update) -WhatIf:$WhatIf -Partial:("$__runKind" -match '\+Queue')
        if ($__accessEnd.licenceBack) { Write-Host "[engine] ${Scope}: $($__accessEnd.licenceBack)" -ForegroundColor Green }
        $diff = [pscustomobject]@{ create = @($__accessEnd.create); update = @($__accessEnd.update); remove = @($diff.remove); nochange = @($diff.nochange) }
        foreach ($__h in @($__accessEnd.held)) {
            $__hm = ("    [ended] {0} NOT given again: {1}" -f $__h.item.key, $__h.reason)
            if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key "engine.ended|$Scope|$($__h.item.key)" -Message $__hm -ForegroundColor DarkYellow } else { Write-Host $__hm -ForegroundColor DarkYellow }
        }
        if ($__accessEnd.unreadable) {
            $__um = "[engine] ${Scope}: the decisions about ended access could not be read after three tries ($($__accessEnd.unreadable)) -- $(@($__accessEnd.held).Count) time-limited access(es) were NOT given in this run; the next run tries again."
            Write-Warning $__um; try { [void]$Context['__pimScopeWarnings'].Add($__um) } catch { }
        }
    }

    # POLICY-UNREAD-1: a policy this run could not read is no create, no update and no "no change": it is counted and named on its own.
    $__polUnread = [System.Collections.Generic.List[object]]::new(); $__pu = $Context['__pimPolicyUnread']
    if ($__pu -is [hashtable] -and $__pu.Count) {
        $__puSplit = { param($Items, [string]$Handler) foreach ($__i in @($Items)) { if ($null -eq $__i) { continue }; $__u = $__pu["$($__i.key)".Trim().ToLowerInvariant()]
                if ($__u) { $__i | Add-Member -NotePropertyName pimNotRead -NotePropertyValue "$($__u.why)" -Force; $__polUnread.Add([pscustomobject]@{ item = $__i; handler = $Handler; name = "$($__u.name)"; why = "$($__u.why)" }) } else { $__i } } }
        $diff = [pscustomobject]@{ create = @(& $__puSplit $diff.create 'ApplyCreate'); update = @(& $__puSplit $diff.update 'ApplyUpdate'); remove = @($diff.remove); nochange = @(& $__puSplit $diff.nochange '') }
    }
    $__puFailed = [System.Collections.Generic.List[string]]::new(); $__puSaid = ''
    $__puText = { "$($__polUnread.Count) policy(ies) could not be read, so nothing was compared or written for them: $(@($__polUnread | Select-Object -First 5 | ForEach-Object { "$($_.name) ($($_.why))" }) -join ' | ')$(if ($__polUnread.Count -gt 5) { " | and $($__polUnread.Count - 5) more" }). $(if ($__puFailed.Count) { "$($__puFailed.Count) of them counted as failed in this run: $(@($__puFailed | Select-Object -First 5) -join ', ')$(if ($__puFailed.Count -gt 5) { " and $($__puFailed.Count - 5) more" }). " })They are read again at the next run [POLICY-NOT-READ]" }
    if ($__polUnread.Count) {
        $__urTags = @($__urTags) + @($__polUnread | ForEach-Object { "the policy of $($_.name)" })
        $__puSaid = "$(& $__puText)"; [void]$Context['__pimScopeWarnings'].Add($__puSaid)
    }

    # Progress logging (the old engine logged every step; customers expect to see it).
    $tag = if ($WhatIf) { 'PLAN' } else { 'APPLY' }
    $__sum = ("[engine] {0,-20} {1} {2}  desired={3} live={4}  create={5} update={6} remove={7} nochange={8}" -f `
        $Scope, $Mode, $tag, @($desired).Count, @($live).Count, $diff.create.Count, $diff.update.Count, $diff.remove.Count, $diff.nochange.Count) + $(if ($__polUnread.Count) { " not read=$($__polUnread.Count)" })
    # §100.46: a run with work to do always prints; an unchanged no-op line (same counts as last time) prints on change + daily.
    $__hasWork = ($diff.create.Count + $diff.update.Count + $diff.remove.Count + $__polUnread.Count) -gt 0
    if ($__hasWork -or -not (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue)) { Write-Host $__sum -ForegroundColor Cyan }
    else { Write-PimLogOnce -Key "engine.scope|$Scope|$Mode|$tag" -Message $__sum -ForegroundColor Cyan }

    $plan = New-Object System.Collections.Generic.List[object]
    # §88 commit watcher: what this run did with each item, by its pim.Rows entity + key (Get-PimCommitWatchItemRef).
    # Collected always, written once at the end of a real (not WhatIf) run, and only for keys a commit waits for.
    $script:__watch = New-Object System.Collections.Generic.List[object]
    $watchAdd = {
        param($wOp, $wItem, $wResult, $wReason)
        if ($WhatIf -or -not (Get-Command Get-PimCommitWatchItemRef -ErrorAction SilentlyContinue)) { return }
        try {
            $wEnt = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
            $ref = Get-PimCommitWatchItemRef -Entity $wEnt -Item $wItem -Op $wOp
            if ($ref) { $script:__watch.Add([pscustomobject]@{ entity = $ref.entity; key = $ref.key; action = "$wOp"; result = "$wResult"; reason = "$wReason" }) }
        } catch { }
    }
    # CONFIG-1.1 / 96.1: the APPLIED OUTCOME per row -- what this pass did in the tenant for each item a commit names
    # (created / updated / removed / already present / failed + error), written once at the end of a real run. D2: an item
    # PIM CREATED is CONFIRMED in the ledger with the commit + store row it came from. Never fails the pass.
    # AUDIT-1: the change is made, and its closing audit row could not be written: a failed item of its own, so the admin sees it (the row
    # 'started' stands). The change itself is counted as applied and is not repeated.
    $__audClosed = { param($AudOp, $AudItem, $AudEntity, $AudResult = 'ok')
        $__aw = Test-PimAuditRowWritten
        if ($__aw.ok) { return }
        Add-PimAuditOwed -Scope $Scope -Entity $AudEntity -Op $AudOp -Item $AudItem -Result $AudResult
        $__am = "AUDIT-END-NOT-RECORDED: $(if ($AudResult -eq 'ok') { 'the change was made' } else { 'the item was handled' }), but its audit record could not be closed: $($__aw.why)"
        $script:__errors++; Write-Host ("    [x] {0} {1}: {2}" -f $AudOp, $AudItem.key, $__am) -ForegroundColor Red
        if (Get-Command New-PimEngineItemFailure -ErrorAction SilentlyContinue) {
            $__ar = if ($AudOp -eq 'Remove') { if ($null -ne $AudItem.row) { $AudItem.row } else { $AudItem.live } } else { $AudItem.desired }
            try { $script:__failures.Add((New-PimEngineItemFailure -Scope $Scope -Entity $AudEntity -Op $AudOp -Key "$($AudItem.key)" -Message $__am -Row $__ar)) } catch { Write-Warning "    [engine] could not classify the failure of $($AudItem.key): $($_.Exception.Message)" }
        }
    }
    $outcomeAdd = {
        param($oOp, $oItem, $oOutcome, $oErr)
        if ($WhatIf) { return }
        try {
            $oEnt = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
            $oRow = if ("$oOp" -eq 'Remove') { if ($oItem.PSObject.Properties['row'] -and $null -ne $oItem.row) { $oItem.row } elseif ($oItem.PSObject.Properties['live']) { $oItem.live } else { $null } } elseif ($oItem.PSObject.Properties['desired']) { $oItem.desired } else { $null }
            $oCommit = $null
            if (Get-Command Resolve-PimEngineChangeCommit -ErrorAction SilentlyContinue) { $oCommit = Resolve-PimEngineChangeCommit -Entity $oEnt -Op "$oOp" -Row $oRow }
            if ($oCommit -and (Get-Command New-PimCommitAppliedRecord -ErrorAction SilentlyContinue)) {
                $oRec = New-PimCommitAppliedRecord -Commit $oCommit -Scope "$Scope" -LiveKey "$($oItem.key)" -Op "$oOp" -Outcome $oOutcome -ErrorMessage "$oErr" -JobRun "$($global:PIM_JobCorrelationId)"
                if ($oRec) { $script:__outcomes.Add($oRec) }
            }
            if ("$oOp" -eq 'Create' -and $oOutcome -eq 'ok') {
                $oRef = $null
                if ($oCommit -and "$($oCommit.Entity)" -and "$($oCommit.Key)") { $oRef = @{ entity = "$($oCommit.Entity)"; key = "$($oCommit.Key)" } }
                else { $oRefs = @(Get-PimEngineItemStoreRefs -Entity $oEnt -Row $oRow); if ($oRefs.Count) { $oRef = $oRefs[0] } }
                $script:__confirm.Add(@{ key = "$($oItem.key)"; commitId = $(if ($oCommit) { "$($oCommit.CommitId)" } else { '' })
                                         sourceEntity = $(if ($oRef) { "$($oRef.entity)" } else { '' }); sourceKey = $(if ($oRef) { "$($oRef.key)" } else { '' }) })
            }
        } catch { Write-Verbose ("applied outcome of {0} not recorded: {1}" -f $oItem.key, $_.Exception.Message) }
    }
    # SUPPORT-CHANGE-SIGNED-1 point 6: a verified support change was carried out -- recorded under ITS stored row, also when the item
    # was derived from it (the outcome above then names another row, or none). Without it the change counts as never applied.
    $supportDone = {
        param($sOp, $sItem, $sOutcome, $sVerdict)
        if ($WhatIf -or -not $sVerdict -or -not (Get-Command New-PimCommitAppliedRecord -ErrorAction SilentlyContinue)) { return }
        foreach ($sRef in @($sVerdict['refs'])) {
            if (-not $sRef -or @($script:__outcomes | Where-Object { $_.commitId -eq $sRef.CommitId -and $_.entity -eq $sRef.Entity -and $_.key -eq $sRef.Key -and $_.result -ne 'failed' }).Count) { continue }
            $sRec = New-PimCommitAppliedRecord -Commit $sRef -Scope "$Scope" -LiveKey "$($sItem.key)" -Op "$sOp" -Outcome $sOutcome -JobRun "$($global:PIM_JobCorrelationId)"
            if ($sRec) { $script:__outcomes.Add($sRec) }
        }
    }
    $global:PIM_SupportChangeRun = $null   # what Invardia support saved is read once, after this scope's rows (Test-PimEngineSupportChange)
    $do = {
        param($op,$item,$handlerName)
        $__audB = $null   # AUDIT-1: this item's audit state, never the previous item's
        $entity = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
        # POLICY-UNREAD-1: not a planned change and nothing to sign for; its handler only says why it could not be read
        $__notRead = [bool]$item.PSObject.Properties['pimNotRead']
        if ($__notRead) { if ($WhatIf) { Write-Host ("    [?] {0} (not read: {1})" -f $item.key, $item.pimNotRead) -ForegroundColor DarkYellow; return } }
        elseif (Get-Command New-PimChange -ErrorAction SilentlyContinue) {
            $payload = if ($op -eq 'Remove') { $item.live } else { $item.desired }
            $__chg = New-PimChange -Entity $entity -Key "$($item.key)" -Op $op -By 'engine' -Payload $payload
            # §79.3: an Update says WHAT differs (live -> desired), so drift and its mail can name it.
            if ($op -eq 'Update' -and $__chg) { $__chg | Add-Member -NotePropertyName diff -NotePropertyValue (Get-PimChangeFieldDiff -Live $item.live -Desired $item.desired) -Force }
            $plan.Add($__chg)
        } else { $plan.Add([pscustomobject]@{ entity=$entity; key="$($item.key)"; op=$op }) }
        $sym = switch ($op) { 'Create' { '+' } 'Update' { '~' } 'Remove' { '-' } default { '?' } }
        $__isRetype = ($op -eq 'Update' -and $item.PSObject.Properties['typeChange'] -and $item.typeChange)
        # Keep the scheduler lease alive through a long scope, and stop writing if another runner
        # has taken it (PIM-Scheduler.ps1 Invoke-PimSchedulerLeaseHeartbeat; no-op outside a tick).
        if (-not $WhatIf -and (Get-Command Invoke-PimSchedulerLeaseHeartbeat -ErrorAction SilentlyContinue) -and -not (Invoke-PimSchedulerLeaseHeartbeat)) {
            $script:__skipped++
            Write-Host ("    [s] {0} (skipped -- the scheduler lease was lost to another runner; that run applies it)" -f $item.key) -ForegroundColor DarkYellow
            return
        }
        # PROGRESS-TICK-1: item n of the scope's changes -- every 3 minutes on the run's locks (the heartbeat) and in its log
        if (-not $WhatIf -and (Get-Command Set-PimRunProgress -ErrorAction SilentlyContinue)) { $__prg.done++; [void](Set-PimRunProgress -Done $__prg.done -Total $__prg.total) }

        # SUPPORT-CHANGE-SIGNED-1 point 6 -- a change that comes from a row the Invardia Support app saved itself: the engine verifies
        # Invardia's signature over it first, in EVERY signed-request mode. Not verified = this change waits, the rest goes on.
        $__scV = $null
        if (-not $WhatIf -and -not $__notRead -and (Get-Command Get-PimSupportChangeRun -ErrorAction SilentlyContinue)) {
            try {
                $__scSt = Get-PimSupportChangeRun
                if ($__scSt.rows.Count -or $__scSt.error) {
                    $__scRow = if ($op -eq 'Remove') { if ($item.PSObject.Properties['row'] -and $null -ne $item.row) { $item.row } elseif ($item.PSObject.Properties['live']) { $item.live } else { $null } } elseif ($item.PSObject.Properties['desired']) { $item.desired } else { $null }
                    $__scV = Test-PimEngineSupportChange -Commit (Resolve-PimEngineChangeCommit -Entity $entity -Op $op -Row $__scRow) -Refs @(@(Get-PimEngineItemStoreRefs -Entity $entity -Row $__scRow) + @(Get-PimEngineItemDerivedOrigins -Row $__scRow))
                }
            } catch { $__scV = @{ ok = $false; reason = "the check could not run ($((("$($_.Exception.Message)") -split "`n")[0]))"; commitId = ''; new = $false; unread = $true } }
            if ($__scV -and -not $__scV.ok) {
                $script:__skipped++
                Write-Host ("    [support-change] {0} {1}: waits, {2}" -f $op, $item.key, $__scV.reason) -ForegroundColor Red
                & $watchAdd $op $item 'waiting' $(if ($__scV.unread) { "held: $($__scV.reason). The next run tries again; you have to do nothing." } else { "held: Invardia support saved this change, but PIM could not confirm it ($($__scV.reason)). Save it again in PIM Manager, or ask Invardia support to send it again." })
                if ($__scV.new) { Write-PimEngineChangeAudit -Scope $Scope -Entity $entity -Op $op -Item $item -Result 'refused' -ErrorMessage ("support change not confirmed (commit $($__scV.commitId)): $($__scV.reason)") }
                return
            }
        }
        # framework §12.11f item 2 / PIM 100.144a -- SIGNED REQUESTS, right before the handler acts. Mode off (the default):
        # nothing is resolved, read or checked. OBSERVE: the change is applied as today; a commit that does not verify is
        # logged "would have refused: <reason>", carried on the change's audit row and counted. ENFORCE (only when set):
        # that change is held -- not applied -- with the reason. Plans (-WhatIf) are never checked.
        if (-not $WhatIf -and -not $__notRead -and (Get-Command Test-PimEngineSignedRequest -ErrorAction SilentlyContinue)) {
            $__srState = Initialize-PimSignedRequestRun
            # ENFORCE-SAFE-WAY-1 (3.1.97): the mode could not be read -- this change waits, the run goes on, nothing is judged
            if ("$($__srState.mode)" -eq 'unreadable') {
                $script:__skipped++; $__srState.held = 1 + [int]$__srState.held
                Write-Host ("    [signed-request] {0} {1}: waits, {2}" -f $op, $item.key, (Get-PimSignedModeHeldText)) -ForegroundColor DarkYellow
                & $watchAdd $op $item 'waiting' (Get-PimSignedModeHeldText)
                return
            }
            if ("$($__srState.mode)" -ne 'off') {
                $__srRow = if ($op -eq 'Remove') { if ($item.PSObject.Properties['row'] -and $null -ne $item.row) { $item.row } elseif ($item.PSObject.Properties['live']) { $item.live } else { $null } } elseif ($item.PSObject.Properties['desired']) { $item.desired } else { $null }
                $__srCommit = $null; try { $__srCommit = Resolve-PimEngineChangeCommit -Entity $entity -Op $op -Row $__srRow } catch { $__srCommit = $null }
                $__srRefs = @(); try { $__srRefs = @(Get-PimEngineItemStoreRefs -Entity $entity -Row $__srRow) } catch { $__srRefs = @() }
                # SIGNED-REQ-DERIVED-1: a change the provider DERIVES from stored rows names them (pimDerivedFrom) -- judged by them
                $__srOrig = @(); try { $__srOrig = @(Get-PimEngineItemDerivedOrigins -Row $__srRow) } catch { $__srOrig = @() }
                $__srV = Test-PimEngineSignedRequest -Commit $__srCommit -Refs $__srRefs -Op $op -State $__srState -Scope "$Scope" -Key "$($item.key)" -Origins $__srOrig
                $__srLine = Add-PimSignedRequestObservation -Verdict $__srV -Scope $Scope -Op $op -Key "$($item.key)" -State $__srState
                if ($__srLine) {
                    Write-Host ("    [signed-request] {0}" -f $__srLine) -ForegroundColor $(if ($__srV.refuse) { 'Red' } elseif ($__srV.ok) { 'DarkGray' } else { 'DarkYellow' })
                    $__srRes = if ($__srV.refuse) { 'refused' } elseif ($__srV.ok) { 'verified through the row it comes from' } else { 'would have refused' }
                    $__srAud = [ordered]@{ mode = "$($__srV.mode)"; verified = [bool]$__srV.ok; result = $__srRes; reason = "$($__srV.reason)"; commitId = "$($__srV.commitId)" }
                    if (@($__srV.derivedFrom).Count) { $__srAud['derivedFrom'] = @($__srV.derivedFrom) }
                    # ONE-TOKEN-ONE-ROW (Invardia 2026-12-12): the earlier commit that already used this sign-in -- its own field
                    if ($__srV -is [hashtable] -and "$($__srV['reusedFrom'])".Trim()) { $__srAud['reusedFromCommitId'] = "$($__srV['reusedFrom'])".Trim() }
                    try { $item | Add-Member -NotePropertyName pimSignedRequest -NotePropertyValue $__srAud -Force } catch { }
                }
                if ($__srV.refuse) {
                    $script:__skipped++
                    # SIGNED-REQ-STUCK-1: judged on an earlier run = still held, but no new line / audit row (it had its one)
                    if ($__srV.remembered) {
                        & $watchAdd $op $item 'waiting' ("held: the signed request did not verify when it was judged ($($__srV.judgedUtc)) -- $($__srV.reason); a new signed commit is judged afresh")
                    } else {
                        & $watchAdd $op $item 'waiting' ("held: the signed request does not verify -- $($__srV.reason)")
                        Write-PimEngineChangeAudit -Scope $Scope -Entity $entity -Op $op -Item $item -Result 'refused' -ErrorMessage ("signed request refused: $($__srV.reason)")
                    }
                    return
                }
            }
        }
        # A change that takes Global Administrator from somebody is looked at once more right before the writes (marked by the guard; no mark = no
        # read): one read and one lock for all of this scope's, kept until they are made (the finally around the writes below).
        if (-not $WhatIf -and $op -ne 'Create' -and (Get-Command Test-PimLastGaBeforeWrite -ErrorAction SilentlyContinue)) {
            $__gaNow = Test-PimLastGaBeforeWrite -Context $Context -Scope $Scope -Item "$($item.key)"
            if (-not $__gaNow.ok) {
                Write-Host ("    [h] {0} HELD: {1}" -f $item.key, $__gaNow.reason) -ForegroundColor Red
                & $watchAdd $op $item 'waiting' "held: $($__gaNow.reason)"
                $script:__skipped++
                return
            }
        }
        # EMERGENCY-UNNAMED-1: somebody who is named as an emergency account while this run works is protected in this run
        if (-not $WhatIf -and ($op -eq 'Remove' -or ($op -eq 'Update' -and $__lgaEnd["$($item.key)".Trim().ToLowerInvariant()])) -and (Get-Command Test-PimEmergencyBeforeWrite -ErrorAction SilentlyContinue)) {
            $__emSame = @(if ($item.PSObject.Properties['atomicGroup'] -and "$($item.atomicGroup)") { @($diff.remove) | Where-Object { $_ -and "$($_.atomicGroup)" -eq "$($item.atomicGroup)" } } else { $item })
            $__emNo = try { Test-PimEmergencyBeforeWrite -Scope $Scope -Items $__emSame -Context $Context -Was $__emWas } catch { "the emergency accounts could not be checked right before this change ($((("$($_.Exception.Message)") -split "`n")[0])); the next run looks again" }
            if ($__emNo) {
                Write-Host ("    [h] {0} HELD: {1}" -f $item.key, $__emNo) -ForegroundColor Red
                & $watchAdd $op $item 'waiting' "held: $__emNo"
                $script:__skipped++
                return
            }
        }
        # The first removal that is really made spends the releases this pass goes by (a provider that removes in its own update does the same).
        if (-not $WhatIf -and ($op -eq 'Remove' -or ($op -eq 'Update' -and $__lgaEnd["$($item.key)".Trim().ToLowerInvariant()])) -and (Get-Command Complete-PimGuardRelease -ErrorAction SilentlyContinue) -and -not (Complete-PimGuardRelease -Context $Context -Scope $Scope)) {
            & $watchAdd $op $item 'waiting' 'held: a release this plan needs is no longer there'
            $script:__skipped++
            return
        }
        if (-not $WhatIf -and ($p.$handlerName -or ($__isRetype -and $p.ApplyRemove -and $p.ApplyCreate))) {
            try {
                # BUG-35a: a handler that RETURNS WITHOUT ACTING must not be counted as applied.
                # AdminOffboarding's ApplyRemove does exactly that in the default Report mode --
                # it prints "would offboard" and returns -- yet the run still summarised
                # `remove=1 applied=1`, making a dry run indistinguishable from a real change in
                # the one number an operator reads. A handler now signals this by returning an
                # object carrying `pimApplied = $false`; anything else (including the API
                # responses every other handler returns) still counts as applied, so this is
                # additive and cannot change existing behaviour.
                #
                # 🔒 DO NOT "FIX" THIS BY TREATING A BARE $null AS NOT-APPLIED. That looks like the
                # obvious repair (a handler that returns nothing surely did nothing), and it is wrong.
                # SURVEYED, all 30 Apply* handlers in PIM-EngineProviders.ps1, 2026-08-27 -- TWO of
                # them ACT and legitimately return nothing, so the flip would report real changes as
                # un-applied, which is the same defect pointing the other way:
                #   * GroupOwners.ApplyCreate      -- POSTs owners/$ref, pipes it to Out-Null, and its
                #                                     success path ends on `if (-not $ok) { throw }`.
                #   * GroupsPolicies.ApplyUpdate   -- every rule goes through Invoke-PimPolicyRulePatch,
                #     (and its ApplyCreate,           which itself is `... | Out-Null; return`. This is
                #      which delegates to it)         the hottest handler there is: u112 in one run.
                # 🪤 The survey also killed the assumption that sent it looking. A Graph 204 (every
                # PATCH / DELETE / $ref POST -- Admins.ApplyUpdate+ApplyRemove, AuMembers.ApplyCreate,
                # Defender/Intune/AppRole.ApplyRemove) does NOT come back as $null: Invoke-RestMethod
                # yields the EMPTY STRING, which is non-null, so those handlers are unaffected either
                # way. Measured on pwsh 7.6.3 AND Windows PowerShell 5.1 -- both hosts agree.
                # The correct repair is the one already in use: a handler that does not act SAYS SO
                # with `pimApplied = $false`. Fixed that way in Admins.ApplyRemove (both guards) and
                # HybridAdProvisioning.ApplyCreate; AdminOffboarding + AdminTap already did.
                # 🔴 THE REMOVAL-FIRST TYPE CHANGE IS GONE (operator, 2026-09-20). It used to call
                # ApplyRemove on the live assignment of the other type and only then ApplyCreate --
                # i.e. it DELETED live privileged access that no row had asked to remove. Both types of
                # one delegation are supported, so there is nothing to replace: see the diff above.
                # $__isRetype can no longer be true (Get-PimEngineDiff emits no typeChange item); the
                # guard stays as a tripwire so a re-introduction fails loudly instead of deleting again.
                if ($__isRetype) {
                    throw ("REFUSED: a 'type change' reached the orchestrator for '{0}'. The engine does not replace one assignment type with the other -- both are supported, and only an Action=Remove row removes an assignment. This item was NOT applied." -f $item.key)
                }
                # 100.125: a "not found" that names an object THIS RUN created before this call is replication, not a
                # fault -- the handler is run again after a short wait, a few times, within the wait budget
                # (Get-PimNewObjectRetryDecision). Anything else is thrown on at once, exactly as before.
                $__nvKnown = @((Get-PimNewObjectRegistry).Keys)
                $__nvAttempt = 0
                $__audB = @{ scope = $Scope; entity = $entity; op = $op; item = $item; written = $false; asked = $false; away = $false; why = ''; refused = '' }
                $global:PIM_AuditBeforeWrite = $__audB   # AUDIT-1: the transport writes 'started' before the first write call
                try { while ($true) {
                    $__nvAttempt++
                    # EMERGENCY-EVERY-ROAD-1: the group this access goes from carries an emergency account, which gets its own place first.
                    if ($op -eq 'Remove' -and $item.PSObject.Properties['pimEmergencyStay']) { Add-PimEmergencyOwnPlace -Scope $Scope -Live $item.live -Stay $item.pimEmergencyStay -Context $Context -What "$($item.key)" }
                    try { $__r = & $p.$handlerName $item $Context; break }
                    catch {
                        $__nv = Get-PimNewObjectRetryDecision -Message "$($_.Exception.Message)" -Op $op -Attempt $__nvAttempt -KnownIds $__nvKnown -Context $Context
                        if (-not $__nv.retry) { throw }
                        Write-Host ("    [~] {0} {1}: object {2} was created by this run and is not visible to this request yet (not found) -- trying again in {3}s ({4}/{5})." -f $op, $item.key, $__nv.id, $__nv.delaySeconds, $__nvAttempt, @((Get-PimNewObjectRetryPolicy).delaysSeconds).Count) -ForegroundColor DarkGray
                        Add-PimNewObjectWait -Id $__nv.id -Seconds $__nv.budgetSeconds -Context $Context
                        if ($__nv.delaySeconds -gt 0) { Start-Sleep -Seconds $__nv.delaySeconds }
                    }
                } } finally { $global:PIM_AuditBeforeWrite = $null }
                if ($__audB.refused) { throw $__audB.refused }   # a handler that swallowed the refusal: the change was not made
                # ...and what a Create returned is an object this run created: a later step may have to wait for it.
                if ($op -eq 'Create') { Register-PimNewObjectsFromResult -Result $__r -Kind $Scope }
                $__reported = $false; $__whyNot = ''; $__waits = ''   # pimWaits: done, but a part of the row is still to be written -- it stays open for the commit
                foreach ($__o in @($__r)) {
                    if ($null -ne $__o -and $__o.PSObject -and ($__o.PSObject.Properties.Name -contains 'pimWaits')) { $__waits = "$($__o.pimWaits)" }
                    if ($null -ne $__o -and $__o.PSObject -and ($__o.PSObject.Properties.Name -contains 'pimApplied') -and (-not $__o.pimApplied)) {
                        $__reported = $true
                        if ($op -eq 'Create' -and $__o.PSObject.Properties['pimNotMade'] -and $__o.pimNotMade) { $script:__notMade++ }
                        # HOLD-SHOWS-WHY-1: the handler's own reason goes to the page ('say' = the same in plain words, when it has one)
                        foreach ($__f in 'say', 'reason', 'note') { if (-not $__whyNot -and $__o.PSObject.Properties[$__f]) { $__whyNot = "$($__o.$__f)".Trim() } }
                    }
                }
                if ($__reported) {
                    & $watchAdd $op $item 'waiting' $(if ($__whyNot) { $__whyNot } else { 'PIM Manager did not make this change in this run, and gave no reason. Look at the log of this run in Jobs > Engine logs & errors.' })
                    if ($__audB.written) { Write-PimEngineChangeAudit -Scope $Scope -Entity $entity -Op $op -Item $item -Result 'not-applied'; & $__audClosed $op $item $entity 'not-applied' }
                    $script:__skipped++
                    # 2026-09-21 (operator, on a held run: "terrible error messages"): a hold reported 117 identical
                    # "[r] ... (reported only)" lines. The first 3 are listed; the rest are counted before the done line.
                    $script:__reportedShown = 1 + [int]$script:__reportedShown
                    if ($script:__reportedShown -le 3) { Write-Host ("    [r] {0} (reported only -- NOT applied)" -f $item.key) -ForegroundColor DarkYellow }
                } else {
                    $script:__applied++; Write-Host ("    [{0}] {1}" -f $sym, $item.key) -ForegroundColor Green
                    & $watchAdd $op $item $(if ($__waits) { 'waiting' } else { 'ok' }) $__waits
                    if (-not $__waits) { $script:__doneKeys.Add("$($item.key)") }
                    # SEC-80: what PIM created now belongs to it; what it removed no longer does.
                    if ($op -eq 'Create') { $script:__createdKeys.Add("$($item.key)") } elseif ($op -eq 'Remove') { $script:__removedKeys.Add("$($item.key)") }
                    if ($op -eq 'Remove' -and $item.PSObject.Properties['reconcileRemoval'] -and $item.reconcileRemoval) { $script:__rrRemoved++ }
                    Write-PimEngineChangeAudit -Scope $Scope -Entity $entity -Op $op -Item $item -Result 'ok'; & $__audClosed $op $item $entity
                    if (-not $__waits) { & $outcomeAdd $op $item 'ok' ''; & $supportDone $op $item 'ok' $__scV }
                    if ($op -eq 'Remove' -and $item.PSObject.Properties['targeted'] -and $item.targeted -and $null -ne $item.row -and $item.rowKey) {
                        # GONE-THEN-CLOSED-1: asked and taken, but Microsoft still shows it: the line stays until a later run finds it gone
                        if (@($__r | Where-Object { $null -ne $_ -and $_.PSObject.Properties['stillShown'] -and $_.stillShown }).Count) { Write-Host ("    [~] {0}: taken away, but Microsoft still shows it. Its line stays until it is gone." -f $item.key) -ForegroundColor DarkYellow }
                        else { $script:__rowDone[$item.rowKey] = 1 + [int]$script:__rowDone[$item.rowKey]; $script:__rowObj[$item.rowKey] = $item.row }
                    }
                }
            }
            catch {
                $em = "$($_.Exception.Message)"
                if ($__lkOn -and $op -eq 'Create' -and $em -match 'unresolved |not found') { $__lw = Get-PimRowLookupRefused -Row $item.desired; if ($__lw) { $em += ": $__lw could not be looked up" } }
                # Already-exists / conflict = the desired setting is already in place -> validate-and-skip,
                # not a failure (idempotent re-run). Mirrors the legacy "RoleAssignmentExists ... skipping".
                # A removal, or a part of an offboarding, that was refused is never "in place", whatever words the answer uses.
                if ($op -ne 'Remove' -and $em -notmatch '^\s*ACCESS-NOT-REMOVED:' -and $em -match '(?i)RoleAssignmentExists|already exist|references already exist|existing assignment|RoleAssignmentRequestPolicyValidationFailed.*active|The Role assignment already exists' -and
                    $em -notmatch '(?i)ConflictingObjects|conflicting object|Another object with the same value') {   # CONFLICT-IS-NOT-THERE-1: something else is in the way, or has the name: not done
                    $script:__skipped++; Write-Host ("    [=] {0} (exists -- validated, skipped)" -f $item.key) -ForegroundColor DarkGray
                    & $watchAdd 'NoChange' $item 'ok' ''
                    if ($null -ne $__audB -and $__audB.written) { Write-PimEngineChangeAudit -Scope $Scope -Entity $entity -Op $op -Item $item -Result 'exists'; & $__audClosed $op $item $entity 'exists' }
                    if ($op -eq 'Create') { $script:__createdKeys.Add("$($item.key)") }   # SEC-80: it is there, as the row asks
                    # 96.1: 'already present' -- and D2: NOT confirmed (it may have existed before PIM asked for it).
                    & $outcomeAdd $op $item 'exists' ''
                    & $supportDone $op $item 'exists' $__scV
                } else {
                    # 🔴 §70.19 (2026-09-13): "Nesting is currently not supported" (an ACTIVE group nesting into a
                    # role-assignable group) used to be a separate branch that counted a SKIP and printed a yellow
                    # line. The delegation never deployed, the job read ok, the Manager's Engine errors showed
                    # nothing, and only verify-convergence complained 18 hours later with no cause. It is a
                    # failure of the row, so it is recorded like one: ENTRA-NESTING-ROLE-ASSIGNABLE, fix = Eligible.
                    # 100.125: still "not found" for an object this run created (the retries are used, the budget is
                    # used, or the handler created it itself) -> a WAITING item with its own class, never UNCLASSIFIED.
                    if ($op -ne 'Remove' -and (Test-PimNotFoundAnswer -Message $em)) {
                        $__nvId = Get-PimNewObjectIdInMessage -Message $em
                        if ($__nvId) { $em = Get-PimNewObjectWaitingMessage -Scope $Scope -Id $__nvId -Message $em }
                    }
                    $script:__errors++; Write-Host ("    [x] {0} {1} FAILED: {2}" -f $op, $item.key, $em) -ForegroundColor Red
                    & $watchAdd $op $item 'failed' $em
                    Write-PimEngineChangeAudit -Scope $Scope -Entity $entity -Op $op -Item $item -Result 'error' -ErrorMessage $em
                    if ($null -ne $__audB -and ($__audB.away -or $__audB.written) -and -not (Test-PimAuditRowWritten).ok) { Add-PimAuditOwed -Scope $Scope -Entity $entity -Op $op -Item $item -Result 'error' }
                    & $outcomeAdd $op $item 'error' $em
                    # Keep WHAT failed and WHY as data, not only as a log line nobody can reach from the
                    # Manager (operator, 2026-09-12: "the eror msg was useless"). PIM-FailureCatalog.ps1.
                    if (Get-Command New-PimEngineItemFailure -ErrorAction SilentlyContinue) {
                        # A targeted removal carries the Remove ROW it came from -- that is the row the
                        # operator can find (and fix) in the grid, not the live object.
                        $__row = if ($op -eq 'Remove') { if ($null -ne $item.row) { $item.row } else { $item.live } } else { $item.desired }
                        # The item's failure is already COUNTED above; only its classification is lost here,
                        # and that must be said rather than swallowed.
                        try { $script:__failures.Add((New-PimEngineItemFailure -Scope $Scope -Entity $entity -Op $op -Key "$($item.key)" -Message $em -Row $__row)) }
                        catch { Write-Warning ("    [engine] could not classify the failure of {0}: {1}" -f $item.key, $_.Exception.Message) }
                    }
                }
            }
        } else {
            Write-Host ("    [{0}] {1} (plan)" -f $sym, $item.key) -ForegroundColor DarkGray
        }
    }
    $script:__applied = 0; $script:__errors = 0; $script:__skipped = 0; $script:__reportedShown = 0; $script:__notMade = 0
    $global:PIM_AuditRefusedInRow = 0   # AUDIT-1: each scope asks the database anew
    $script:__createdKeys = New-Object System.Collections.Generic.List[string]; $script:__removedKeys = New-Object System.Collections.Generic.List[string]
    $script:__failures = New-Object System.Collections.Generic.List[object]; $script:__doneKeys = [System.Collections.Generic.List[string]]::new()
    $script:__outcomes = New-Object System.Collections.Generic.List[object]; $script:__confirm = New-Object System.Collections.Generic.List[object]
    $script:__rrRemoved = 0
    $script:__rowDone = @{}; $script:__rowObj = @{}   # Remove rows: revoked item count + the row, by row key
    # Held by the removal budget (68.6 row 24): explicit Remove rows / type changes that did NOT apply.
    # A plan (WhatIf) only shows them; an apply counts each as a failed item with the reason, so the
    # job cannot read as "done" while the rows it was asked to apply were held.
    foreach ($__h in $__held) {
        $__it = $__h.item
        $__hOp = if ($__it.PSObject.Properties['desired'] -and $null -ne $__it.desired) { 'Update' } else { 'Remove' }
        $__what = if ($__it.PSObject.Properties['typeChange'] -and $__it.typeChange) { 'type change (removes the old assignment type)' } else { 'Remove row' }
        $__hMsg = ("REMOVE-BUDGET-HELD: {0} NOT applied -- this run would remove {1} item(s) in scope '{2}', over the per-run removal budget of {3}, so NOTHING was removed in this scope. Check that the Remove rows and assignment-type changes for this scope are intended, then apply them in batches of at most {3}." -f $__what, $__h.toRemove, $Scope, $__h.budget)
        if ($__h.PSObject.Properties['reason'] -and "$($__h.reason)") { $__hMsg = "$__what NOT applied. $($__h.reason)" }
        Write-Host ("    [h] {0} HELD: {1}" -f $__it.key, $__hMsg) -ForegroundColor Red
        if ($WhatIf) { continue }
        & $watchAdd $__hOp $__it 'held' $__hMsg
        $script:__errors++
        if (Get-Command New-PimEngineItemFailure -ErrorAction SilentlyContinue) {
            $__hRow = if ($__it.PSObject.Properties['row'] -and $null -ne $__it.row) { $__it.row } elseif ($__hOp -eq 'Update') { $__it.desired } else { $__it.live }
            $__hEnt = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
            try { $script:__failures.Add((New-PimEngineItemFailure -Scope $Scope -Entity $__hEnt -Op $__hOp -Key "$($__it.key)" -Message $__hMsg -Row $__hRow)) }
            catch { Write-Warning ("    [engine] could not classify the held item {0}: {1}" -f $__it.key, $_.Exception.Message) }
        }
    }
    # EMERGENCY-EVERY-ROAD-1: what an emergency account keeps. Its line stays and says so every run; the history and the mail say it once.
    foreach ($__h in $__emHeld) {
        $__it = $__h.item; $__hAsked = [bool]($__it.PSObject.Properties['targeted'] -and $__it.targeted)
        $__hRow = if ($__it.PSObject.Properties['row'] -and $null -ne $__it.row) { $__it.row } else { $__it.live }
        $__hWhat = "$($__it.key)"; if (Get-Command Get-PimFailureItemLabel -ErrorAction SilentlyContinue) { try { $__hWhat = "$(Get-PimFailureItemLabel -Key $__it.key -Row $__hRow -Scope $Scope)" } catch { $__hWhat = "$($__it.key)" } }
        $__hMsg = if (Get-Command Get-PimEmergencyHeldText -ErrorAction SilentlyContinue) { Get-PimEmergencyHeldText -Held $__h -What $__hWhat } else { "EMERGENCY-LIST-NOT-READ: '$__hWhat' was not taken away: $($__h.why)" }
        Write-Host ("    [h] {0} HELD: {1}" -f $__it.key, $__hMsg) -ForegroundColor Red
        if ($WhatIf) { continue }
        & $watchAdd 'Remove' $__it 'held' $__hMsg
        $__hNew = $true
        if (Get-Command Add-PimEmergencyHeld -ErrorAction SilentlyContinue) { $__hNew = Add-PimEmergencyHeld -Context $Context -Scope $Scope -Key "$($__it.key)" -What $__hWhat -Text $__hMsg -Accounts @($__h.accounts) -Unread ([bool]$__h.unread) }
        $__hEnt = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
        if ($__hNew) { Write-PimEngineChangeAudit -Scope $Scope -Entity $__hEnt -Op 'Remove' -Item $__it -Result 'refused' -ErrorMessage $__hMsg }
        if (-not $__hAsked) { [void]$Context['__pimScopeWarnings'].Add($__hMsg); continue }   # a clean-up: nobody asked for this one by name
        $script:__errors++
        if (Get-Command New-PimEngineItemFailure -ErrorAction SilentlyContinue) {
            try { $script:__failures.Add((New-PimEngineItemFailure -Scope $Scope -Entity $__hEnt -Op 'Remove' -Key "$($__it.key)" -Message $__hMsg -Row $__hRow)) }
            catch { Write-Warning ("    [engine] could not classify the held item {0}: {1}" -f $__it.key, $_.Exception.Message) }
        }
    }
    foreach ($__h in $__swHeld) { & $watchAdd $(if ($__h.PSObject.Properties['desired'] -and $null -ne $__h.desired) { 'Update' } else { 'Remove' }) $__h 'waiting' (Get-PimSettingsWaitText) }
    foreach ($__h in @($__accessEnd.held)) { & $watchAdd 'Create' $__h.item 'held' $__h.reason }   # a commit that waits for such a line is told why
    foreach ($__h in $__lkHeld) { $__urHeld.Add(@{ row = $__h.row; op = 'Remove'; why = "waits: $($__h.why) could not be looked up; it is tried again at the next run" }) }
    foreach ($__h in @($Context['__pimRowsNotJudged'] | Where-Object { $null -ne $_ })) { $__urHeld.Add(@{ row = $__h.row; op = 'Remove'; why = $__h.why }) }   # no clean pass, no day alert
    foreach ($__h in $__urHeld) { $__hk = ''; try { $__hk = "$(& $p.KeyOf $__h.row)" } catch { $__hk = '' }; & $watchAdd $__h.op ([pscustomobject]@{ key = $__hk; desired = $__h.row; row = $__h.row; live = $__h.row }) 'waiting' $(if ($__h.why) { $__h.why } else { 'waits: the members of the group could not be read; it is tried again at the next run' }) }
    # 100.122 F6: every row that names a duplicated group / AU is a FAILURE ITEM the customer sees (never a silent skip,
    # never a create that fails later with another text). A plan (WhatIf) only shows it.
    foreach ($__dq in $__dupHeld) {
        $__dh = $__dq.held
        $__dKey = ''; try { $__dKey = "$(& $p.KeyOf $__dh.row)" } catch { $__dKey = '' }
        if (-not $__dKey) { $__dKey = "$($__dh.code)|$($__dh.name)" }
        Write-Host ("    [h] {0} HELD: {1}" -f $__dKey, $__dh.message) -ForegroundColor Red
        if ($WhatIf) { continue }
        $__dItem = [pscustomobject]@{ key = $__dKey; desired = $__dh.row; row = $__dh.row }
        & $watchAdd $__dq.op $__dItem 'held' $__dh.message
        $script:__errors++
        if (Get-Command New-PimEngineItemFailure -ErrorAction SilentlyContinue) {
            $__dEnt = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
            try { $script:__failures.Add((New-PimEngineItemFailure -Scope $Scope -Entity $__dEnt -Op $__dq.op -Key $__dKey -Message $__dh.message -Row $__dh.row)) }
            catch { Write-Warning ("    [engine] could not classify the held item {0}: {1}" -f $__dKey, $_.Exception.Message) }
        }
    }
    $__prg = @{ done = 0L; total = [long](@($diff.create).Count + @($diff.update).Count + @($diff.remove).Count + $__polUnread.Count) }
    try {
        foreach ($i in $diff.create) { & $do 'Create' $i 'ApplyCreate' }
        foreach ($i in $diff.update) { & $do 'Update' $i 'ApplyUpdate' }
        foreach ($i in $__polUnread) {
            $__errWas = [int]$script:__errors
            if ($i.handler) { & $do 'Update' $i.item $i.handler; if ([int]$script:__errors -gt $__errWas) { $__puFailed.Add("$($i.name)") } }
            else { & $watchAdd 'Update' $i.item 'waiting' "waits: the policy could not be read ($($i.why)); it is read again at the next run" }
        }
        foreach ($i in $diff.remove) { & $do 'Remove' $i 'ApplyRemove' }   # only present in Full
    } finally { if (Get-Command Exit-PimLastGaLock -ErrorAction SilentlyContinue) { Exit-PimLastGaLock -Context $Context } }
    # POLICY-UNREAD-1: what the run says about the unread policies names those its result counts as errors
    if ($__puFailed.Count) { $__sw = $Context['__pimScopeWarnings']; $__si = $__sw.IndexOf($__puSaid); if ($__si -ge 0) { $__sw[$__si] = "$(& $__puText)" } }
    # §88: an item the platform already matches is LIVE for the watcher.
    foreach ($i in $diff.nochange) { & $watchAdd 'NoChange' $i 'ok' '' }
    # A Remove row REVOKES a delegation and is then DELETED, so nothing re-applies it (operator 2026-09-13:
    # "remove was to revoke a delegation which must be removed deleted so it doesnt reapply"; in the old
    # files the rows were forgotten after the first run). Deleted only when EVERY live item it names
    # (eligible and active) was revoked, or nothing was live. Held, failed or refused revokes keep the row.
    # 🔴 2026-09-20 -- "ABSENT" IS ONLY TRUE IF THE LIVE READ WAS COMPLETE.
    # An absent Remove row means "nothing of this delegation is live, so the revoke is already done" --
    # and the row is then DELETED from pim.Rows. That verdict comes straight from the live set, so a
    # read that was short by even one item silently throws away a revoke the operator staged and
    # committed, and the revoke never happens. (The FULLY-DONE half is safe either way: those rows were
    # observed live and really were removed by this run.) A provider that cannot prove its live read was
    # complete sets __pimLiveIncomplete; absent rows are then kept and re-checked next run.
    $__liveIncomplete = "$($Context['__pimLiveIncomplete'])".Trim()
    if (-not $__liveIncomplete) { $__liveIncomplete = "$(& $__unproven)"; if ($__liveIncomplete) { $__liveIncomplete += ' could not be looked up' } }
    $__rowsDone = 0
    if (-not $WhatIf) {
        $__fullyDone = @(foreach ($__rk in @($script:__rowDone.Keys)) { if ([int]$script:__rowDone[$__rk] -ge [int]$__rowTotal[$__rk]) { $script:__rowObj[$__rk] } })
        $__absentRows = @(@($__absent) | ForEach-Object { $_.row })
        if ($__liveIncomplete -and @($__absentRows).Count) {
            Write-Warning ("  [engine] {0}: {1} Remove row(s) look already-done, but the live read was NOT proven complete ({2}) -- they are KEPT and re-checked next run, never deleted on an unproven 'absent'." -f $Scope, @($__absentRows).Count, $__liveIncomplete)
            [void]$Context['__pimScopeWarnings'].Add("$(@($__absentRows).Count) removal(s) look done, but are not proven yet, because what is there now was not read completely: $__liveIncomplete. The rows stay and are looked at again at a later run [NOT-PROVEN-DONE]")
            # Not a clean pass: "Going live" must not say 'live' for a removal nobody has seen gone.
            foreach ($__a in @($__absent)) { $__urHeld.Add(@{ row = $__a.row; op = 'Remove' }); & $watchAdd 'Remove' ([pscustomobject]@{ key = "$($__a.key)"; desired = $__a.row; row = $__a.row; live = $__a.row }) 'waiting' "waits: what is there now was not read completely ($__liveIncomplete); it is looked at again at a later run" }
            $__absentRows = @()
        }
        # 🔴 BUG-267 (2.4.464) -- a COMPLETE read can still LAG: PIM's schedule list does not show a request made seconds
        # earlier, so "absent" on one read deleted a Remove row whose delegation was about to appear (a test environment E2E run 1).
        # An absent row is now deleted only when a second read at least 10 min after the first still finds it absent.
        # BUG-284 (2026-10-04): the directory work of this run is DONE at this point. A bookkeeping fault here failed the
        # whole run -- every admin delta read "failed" while the removal had landed. It is now a warning that says WHERE it
        # threw; the rows stay and are re-checked next run (fail safe: a Remove row is never deleted on an error).
        try {
            # GONE-TWICE-1: found after all, or to be there again: an earlier empty look no longer counts
            Clear-PimAbsentLook -Entity $(if ($p.entity) { "$($p.entity)" } else { "$Scope" }) -Scope $Scope -Rows @(@(@($diff.remove) | Where-Object { $_ -and $_.PSObject.Properties['rowKey'] -and $_.rowKey -and $null -ne $_.row } | ForEach-Object { $_.row }) + @($desired))
            if (@($__absentRows).Count) {
                $__rdEntA = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
                $__absentRows = @(Select-PimConfirmedAbsentRemoveRows -Entity $__rdEntA -Rows $__absentRows -Scope $Scope)
            }
            $__doneRows = @(@($__fullyDone) + @($__absentRows) | Where-Object { $null -ne $_ })
            if ($__doneRows.Count) {
                $__rdEnt = if ($p.entity) { "$($p.entity)" } else { "$Scope" }
                $__rowsDone = Complete-PimRemoveRows -Entity $__rdEnt -Rows $__doneRows -Scope $Scope
            }
        } catch {
            Write-Warning ("  [engine] {0}: the finished Remove rows were NOT cleaned up (they stay and are re-checked next run): {1} | {2}" -f $Scope, $_.Exception.Message, (Get-PimEngineErrorWhere -ErrorRecord $_))
        }
        # ADMIN-GONE-1 (owner 2026-11-17): a provider may finish rows whose work is DONE outside the diff (the Admins scope: a
        # Deleted / Removed admin whose account is confirmed gone from Microsoft Entra ID). It returns the finished rows; each
        # is LIVE for the commit watcher (its Going-live item is done, never "on hold"). Never fails the pass.
        if ($p.AfterApply -is [scriptblock] -and -not $__onlyOff) {
            try {
                foreach ($__fin in @(& $p.AfterApply $Context)) {
                    if ($null -eq $__fin) { continue }
                    & $watchAdd 'NoChange' ([pscustomobject]@{ key = "$($__fin.key)"; desired = $__fin.row }) 'ok' ''
                }
            } catch {
                Write-Warning ("  [engine] {0}: the finished rows step did not complete (nothing was changed by it; re-checked next run): {1}" -f $Scope, $_.Exception.Message)
            }
        }
    }
    # SEC-80: keep the managed-key ledger in step with this pass -- what PIM matched to a row or created joins it, what PIM
    # removed leaves it, and (only after a COMPLETE live read: not narrowed, not partial) what is no longer live leaves it.
    # Never fails the run; a ledger that falls behind only makes a later prune remove LESS (fail safe).
    if (-not $WhatIf -and $__cleansUp -and $null -ne $__ledger -and (Get-Command Update-PimManagedKeys -ErrorAction SilentlyContinue)) {
        try {
            $__liveComplete = (-not "$($Context['__pimLiveIncomplete'])".Trim()) -and (-not $Context['__pimLiveNarrowed']) -and -not $__urTags.Count -and -not $__lkWanted.Count
            # Members set aside for an access package are still live: named here so the ledger keeps exactly those.
            $__liveKeys = if ($__liveComplete) { @(@($live | Where-Object { $null -ne $_ } | ForEach-Object { "$(& $p.KeyOf $_)" }) + @($__pkgHeldKeys)) } else { @() }
            $__ld = Get-PimManagedKeysDelta -Ledger $__ledger -Matched @(@(@($diff.nochange) + @($diff.update)) | Where-Object { $_ } | ForEach-Object { "$($_.key)" }) `
                -Created @($script:__createdKeys.ToArray()) -Removed @($script:__removedKeys.ToArray()) -LiveKeys $__liveKeys -LiveComplete:$__liveComplete
            if (@($__ld.add).Count -or @($__ld.remove).Count) {
                [void](Update-PimManagedKeys -ConnectionString $__ledgerCs -Scope $Scope -Add @($__ld.add) -Remove @($__ld.remove))
            }
        } catch {
            Write-Warning ("  [engine] {0}: the managed-key ledger was NOT updated (a later prune removes less, never more): {1}" -f $Scope, $_.Exception.Message)
        }
        # D2 (96.5): CONFIRM what PIM created this pass; and on a FULL pass, what a commit's failed create left live after all
        # (the live read now matches it). A key PIM only matched is never confirmed. A ledger that falls behind only makes
        # the reconcile remove LESS.
        if (Get-Command Set-PimManagedKeyConfirmations -ErrorAction SilentlyContinue) {
            try {
                $__conf = New-Object System.Collections.Generic.List[object]
                foreach ($__c in $script:__confirm) { $__conf.Add($__c) }
                if ($Mode -eq 'Full' -and (Get-Command Get-PimCommitAppliedFailedCreates -ErrorAction SilentlyContinue)) {
                    $__matched = @(@(@($diff.nochange) + @($diff.update)) | Where-Object { $_ } | ForEach-Object { "$($_.key)" })
                    if ($__matched.Count) {
                        $__fc = Get-PimCommitAppliedFailedCreates -ConnectionString "$__ledgerCs" -Scope $Scope -LiveKeys $__matched
                        foreach ($__fk in @($__fc.Keys)) { $__conf.Add(@{ key = $__fk; commitId = "$($__fc[$__fk].commitId)"; sourceEntity = "$($__fc[$__fk].sourceEntity)"; sourceKey = "$($__fc[$__fk].sourceKey)" }) }
                    }
                }
                if ($__conf.Count) { [void](Set-PimManagedKeyConfirmations -ConnectionString $__ledgerCs -Scope $Scope -Items @($__conf.ToArray())) }
            } catch {
                Write-Warning ("  [engine] {0}: the ledger confirmations were NOT recorded (the reconcile removes less, never more): {1}" -f $Scope, $_.Exception.Message)
            }
        }
    }
    # CONFIG-1.1 / 96.1: the applied outcome per row, one round trip per pass. Never fails the run.
    if (-not $WhatIf -and $script:__outcomes.Count -and (Get-Command Save-PimCommitAppliedOutcomes -ErrorAction SilentlyContinue)) {
        try {
            $__ocs = $null
            if (-not ($global:PIM_CommitAppliedStore -is [System.Collections.Generic.List[object]]) -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { try { $__ocs = Get-PimSqlSettingsConnectionString } catch { $__ocs = $null } }
            [void](Save-PimCommitAppliedOutcomes -ConnectionString "$__ocs" -Items @($script:__outcomes.ToArray()))
        } catch {
            Write-Warning ("  [engine] {0}: the applied outcome of {1} item(s) was NOT recorded: {2}" -f $Scope, $script:__outcomes.Count, $_.Exception.Message)
        }
    }
    # framework §12.11f item 2 / PIM 100.144a: this pass's signed-request counts into pim.Settings 'SignedRequestStats' (the
    # telemetry source). Mode off / nothing checked = nothing written. Never fails the run.
    if (-not $WhatIf -and (Get-Command Save-PimSignedRequestStats -ErrorAction SilentlyContinue)) { [void](Save-PimSignedRequestStats) }
    if ([int]$script:__reportedShown -gt 3) { Write-Host ("    [r] ... and {0} more reported only -- NOT applied (same reason as above)" -f ([int]$script:__reportedShown - 3)) -ForegroundColor DarkYellow }
    # AUDIT-1: closing rows that could not be written are tried once more; written = their failed item is gone again
    foreach ($__ao in @(Complete-PimAuditOwed)) {
        if ("$($__ao.scope)" -ne "$Scope") { continue }
        for ($__ai = $script:__failures.Count - 1; $__ai -ge 0; $__ai--) {
            if ("$($script:__failures[$__ai].code)" -eq 'AUDIT-END-NOT-RECORDED' -and "$($script:__failures[$__ai].key)" -eq "$($__ao.item.key)") { $script:__failures.RemoveAt($__ai); $script:__errors--; break }
        }
    }
    $__done = ("[engine] {0,-20} done  applied={1} skipped={2} errors={3}" -f $Scope, $script:__applied, $script:__skipped, $script:__errors)
    # §100.46: "done applied=0 skipped=0 errors=0" after a no-op is the same line every run -- on change + daily; anything else prints.
    if (([int]$script:__applied + [int]$script:__skipped + [int]$script:__errors) -gt 0 -or -not (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue)) {
        Write-Host $__done -ForegroundColor $(if ($script:__errors) { 'Yellow' } else { 'Green' })
    } else { Write-PimLogOnce -Key "engine.done|$Scope|$Mode" -Message $__done -ForegroundColor Green }
    # The CURRENTLY-FAILING set for this scope (SQL). A WhatIf run applied nothing, so it proves nothing
    # about what is failing and must not clear or replace the record.
    # ADMINS-GO-ON-1: such a run handled only some accounts -- what failed before for another one stays, with its first-seen time and count.
    if (-not $WhatIf -and (-not $__onlyOff -or $script:__failures.Count -or $script:__doneKeys.Count) -and (Get-Command Update-PimEngineItemFailures -ErrorAction SilentlyContinue)) {
        $__part = if ($__onlyOff) { @{ Merge = $true; Done = $script:__doneKeys.ToArray() } } else { @{} }
        try { [void](Update-PimEngineItemFailures -Scope $Scope -Failures $script:__failures.ToArray() @__part) }
        catch { Write-Warning ("  [engine] {0}: the failing-items record was NOT updated: {1} | {2}" -f $Scope, $_.Exception.Message, (Get-PimEngineErrorWhere -ErrorRecord $_)) }
    }
    # §88 commit watcher: the per-key outcomes + "a CLEAN pass covered these entities" (no error, nothing held). Never
    # fails the run; only when a SQL store is reachable (an offline / fixed-provider run records nothing).
    if (-not $WhatIf -and (Get-Command Update-PimCommitOutcomes -ErrorAction SilentlyContinue) -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) {
        $__wcs = $null; try { $__wcs = Get-PimSqlSettingsConnectionString } catch { $__wcs = $null }
        if ($__wcs) {
            # a clean pass (no error, nothing held) covers every entity THIS scope applies -- Update-PimCommitOutcomes
            # keeps only those (Test-PimCommitWatchScopeApplies)
            $__clean = if ($script:__errors -eq 0 -and -not $__urHeld.Count -and -not $__polUnread.Count -and -not $__onlyOff -and -not $global:PIM_SettingsWait) { @(Get-PimCommitWatchPlatformEntities) } else { @() }
            try { Update-PimCommitOutcomes -ConnectionString $__wcs -Items $script:__watch.ToArray() -CleanEntities $__clean -Scope "$Scope" -Mode "$Mode" }
            catch { Write-Warning ("  [engine] {0}: the commit watcher was NOT updated: {1} | {2}" -f $Scope, $_.Exception.Message, (Get-PimEngineErrorWhere -ErrorRecord $_)) }
        }
    }

    # 2026-10-07 (operator: "in the review current delegations ... by default hide anything managed by pim manager ... this
    # module is all about cleanup, where we remove anything NOT managed by pim engine"): the DRIFT READ records which LIVE
    # items the engine matched to a definition (nochange + update) -- their identity only (principal + group/access, or
    # principal + role + scope). The Review current delegations page marks a live assignment MANAGED from this list.
    $__managedLive = @()
    if (($__driftRead -or ($WhatIf -and $global:PIM_DriftReadPlan)) -and (Get-Command Get-PimManagedLiveIdentity -ErrorAction SilentlyContinue)) {   # PIM-ActiveAssignments.ps1
        $__ml = New-Object System.Collections.Generic.List[object]
        foreach ($__m in @(@($diff.nochange) + @($diff.update))) {
            if ($null -eq $__m -or -not $__m.PSObject.Properties['live'] -or $null -eq $__m.live) { continue }
            $__id = Get-PimManagedLiveIdentity -Live $__m.live
            if ($__id) { $__ml.Add($__id) }
        }
        # Members a package delivers are managed, just not by a row: never shown as unmanaged on the cleanup page.
        if ($__pkg -and $__pkg.active) { foreach ($__h in @($__pkg.heldLive)) { $__id = Get-PimManagedLiveIdentity -Live $__h; if ($__id) { $__ml.Add($__id) } } }
        $__managedLive = $__ml.ToArray()
    }

    if ($global:PIM_SettingsWait) { [void]$Context['__pimScopeWarnings'].Add((Get-PimSettingsWaitText)) }
    $__result = [pscustomobject]@{
        scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf
        managedLive=$__managedLive                # drift read only: the live identities the engine matched to a definition
        create=$diff.create.Count; update=$diff.update.Count; remove=$diff.remove.Count; nochange=$diff.nochange.Count
        desiredCount=@($desired).Count; liveCount=@($live).Count   # PIM 100.72 (6): the run's key numbers (anomaly detection)
        decisionsUnreadable=[bool]$__accessEnd.unreadable; endedHeld=@($__accessEnd.held).Count   # DENY-ENDS-ACCESS-1
        licenceBack="$($__accessEnd.licenceBack)"                  # P2-LICENCE-1: what this run gives back and puts back, in words
        ledgerUnreadable=[bool]$__ledgerUnreadable                 # PIM 100.72 (4): telemetry, not a guard -- the tick marks the run 'warning'
        applied=$script:__applied; skipped=$script:__skipped; errors=$script:__errors; plan=$plan.ToArray(); ok=($script:__errors -eq 0)
        disableAborted=$script:__disableAborted
        failures=$script:__failures.ToArray()
        held=$__held.Count; absent=$__absent.Count; conflicts=$__conflicts.Count
        removeRowsDone=$__rowsDone
        notRead=$__polUnread.Count                # POLICY-UNREAD-1: policies this run could not read (in no other count)
        notMade=[int]$script:__notMade            # PASS-NOT-MADE-SAID-1: of 'create', what the step refused to make (a pass that could not be mailed)
        unmanaged=@($__unmanaged).Count           # SEC-80: live items a prune left alone (not defined in PIM Manager)
        guardReleases=@($__guardReleases.ToArray()) + @($(if (Get-Command Get-PimGuardSpentReleases -ErrorAction SilentlyContinue) { Get-PimGuardSpentReleases -Context $Context -Scope $Scope }) | Where-Object { $_ })  # §96.6: the guard releases this run used ({ guardId; releaseId; planHash })
        guardApprovals=$__guardApprovals.ToArray()  # PIM 100.119: the approvals given at commit this run used ({ guardId; approvalId; approvedBy; items })
        reconcileRemoval=$__rrPlan                # 96.5: the daily reconcile's removal plan (report / enforce), $null otherwise
        reconcileRemoved=[int]$script:__rrRemoved # 96.5: how many of them an ENFORCE pass really removed
        appliedOutcomes=$script:__outcomes.Count  # 96.1: rows recorded in pim.CommitApplied by this pass
        noDefinitions=[bool]$__emptyDesiredRead   # REQ-AU-DRIFT-1: extras listed from a scope with no rows (drift read only)
        noDefinitionsLeftOut=[int]$__noDefsLeftOut   # DRIFT-PIM-NAMED: live items of that scope NOT listed (not PIM-named, or no prefix known)
        overRemoveBudget=$__overBudget            # BUG-269: drift read only -- { toRemove; budget } when an apply would hold
        policyChoices=$Context["$Scope.choiceSummary"]   # PIM 100.93: a policy scope's { waiting; review; decided; keep; changes; held }; $null for other scopes
        ownerMigration=$Context["$Scope.ownerMigration"] # 95.2l: GroupOwners' migration plan { eligibleOn; migrateOn; count; moves; held; moved; kept }; $null otherwise
        warnings=@($Context['__pimScopeWarnings'])
        settingsWait=[bool]$global:PIM_SettingsWait   # removals wait because pim.Setting could not be read: the job is a WARNING
        unreadGroups=@($__urTags)                 # NO-LIST-IS-NOT-READ-1: groups whose rows wait: the job is a WARNING
        adminHeld=$(if (Get-Command Get-PimLastGaHeld -ErrorAction SilentlyContinue) { [int](Get-PimLastGaHeld -Context $Context -Scope $Scope).count } else { 0 })   # held by the administrator check: the job says 'held', the next run is not skipped
        # .ToArray(), never @(): pwsh 7 throws "Argument types do not match" on @() over a List[object] from a hashtable.
        findings=$(if ($Context['__pimLiveFindings'] -is [System.Collections.Generic.List[object]]) { $Context['__pimLiveFindings'].ToArray() } else { @() })
    }
    if ($__onlyOff) {   # ADMINS-GO-ON-1: what it did is in the counts; the scope as a whole was not checked
        $__result.ok = $false
        $__offText = "$([int]$Context['adminsSwitchedOff']) account(s) switched off$(if ([int]$Context['adminsSessionsEnded']) { ", the sign-in sessions of $([int]$Context['adminsSessionsEnded']) account(s) that were off already ended" })"
        foreach ($__kv in @(@('notChecked', $true), @('error', $__onlyOff), @('detail', "${Scope}: $__onlyOff -- $__offText, nothing else was checked"))) { $__result | Add-Member -NotePropertyName $__kv[0] -NotePropertyValue $__kv[1] -Force }
    }
    return $__result
}

function Get-PimFeatureSkipReason {
    # REQ-U. The plain reason a gated scope did not run: the feature is switched off, or not licensed for this edition.
    param([Parameter(Mandatory)][string]$Key)
    $label = ''
    if (Get-Command Get-PimFeatureCatalogEntry -ErrorAction SilentlyContinue) {
        try { $e = Get-PimFeatureCatalogEntry -Key $Key; if ($e) { $label = "$($e.label)" } } catch { $label = '' }
    }
    $what = if ($label) { "the feature '$label' ($Key)" } else { "the feature '$Key'" }
    # REQ-Y: a Pro feature without a Pro licence says so, with the contact and the register command.
    if (Get-Command Test-PimFeatureProLicence -ErrorAction SilentlyContinue) {
        try { $pl = Test-PimFeatureProLicence -Key $Key; if ($pl -and $pl.required -and -not $pl.ok) { return "$($pl.message)" } } catch { }
    }
    $enabled = $true
    if (Get-Command Test-PimFeatureEnabled -ErrorAction SilentlyContinue) {
        try { $enabled = [bool](Test-PimFeatureEnabled -Key $Key) } catch { $enabled = $false }
    }
    if (-not $enabled) { return "$what is turned off" }
    return "$what is not licensed for this edition"
}

function Get-PimEngineErrorWhere {
    # BUG-284 / IMP-269: "at <function>, <file>: line <n>" of an error record's first frame -- no folder, no data.
    param([AllowNull()][object]$ErrorRecord)
    if ($null -eq $ErrorRecord) { return '' }
    foreach ($l in @("$($ErrorRecord.ScriptStackTrace)" -split "`r?`n")) {
        if ("$l".Trim() -match '^at (?<fn>[^,]*), (?<file>.*): line (?<n>\d+)') {
            return ("at {0}, {1}: line {2}" -f "$($Matches.fn)".Trim(), ("$($Matches.file)" -split '[\\/]')[-1], $Matches.n)
        }
    }
    return ''
}

function Select-PimConfirmedAbsentRemoveRows {
    <#
      BUG-267. -Rows: Remove rows this run found ABSENT (nothing of the delegation live). Returns only the rows that
      were ALSO absent on an earlier read at least -MinMinutes (10) before; the others are stamped (first-absent, in
      pim.Settings 'RemoveRowAbsentSeen', "<entity>|<row key>" -> utc) and kept, so the next run re-reads them -- and
      revokes them if the lagging delegation has appeared by then. A stamp of this entity whose row is no longer absent
      is dropped (the two reads must be consecutive); stamps older than 7 days are pruned.
      No SQL store (offline runs, fixed providers -- nothing lags there) = the rows are returned as they are.
      -Load / -Save inject the stamp map (tests).
      GONE-TWICE-1: -Gone = an account or a group that was not found, given as objects with a .key. The same rule and the same
      place, under "<entity>|gone:<key>". -Rows is then the whole list of what is not there now: a key that is not in it is there again.
    #>
    param([Parameter(Mandatory)][string]$Entity, [object[]]$Rows = @(), [string]$Scope = '', [datetime]$NowUtc = [datetime]::UtcNow,
          [int]$MinMinutes = 10, [scriptblock]$Load, [scriptblock]$Save, [switch]$Gone)
    $rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $rows.Count -and -not $Gone) { return @() }
    if (-not $Load -or -not $Save) {
        $cs = $null
        if ((Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue) -and (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) {
            $cs = if ($global:PIM_EngineSqlCs) { $global:PIM_EngineSqlCs } elseif ($global:PIM_SqlConnectionString) { $global:PIM_SqlConnectionString }
                  elseif ((Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue) -and ($global:PIM_SqlServer -or $global:PIM_SqlConnStringVault)) { Get-PimSqlConnectionString } else { $null }
        }
        if (-not $cs) { return $rows }
        # 🔴 PLAIN scriptblocks, NO .GetNewClosure() (2.4.466): a closure is bound to a new module and cannot see
        # Get-PimSqlSetting dot-sourced into the engine's SCRIPT scope -- 2.4.464 failed every stamp read that way (safe:
        # rows kept, but never cleared). Invoked below, inside this function, they see $cs by dynamic scope.
        $Load = { Get-PimSqlSetting -ConnectionString $cs -Name 'RemoveRowAbsentSeen' }
        $Save = { param($m) Set-PimSqlSetting -ConnectionString $cs -Name 'RemoveRowAbsentSeen' -ValueJson ($m | ConvertTo-Json -Depth 3 -Compress) }
    }
    $now = $NowUtc.ToUniversalTime()
    $map = [ordered]@{}
    # pwsh 7's ConvertFrom-Json turns an ISO string into a [datetime] (local kind) -- normalise every value to 'o' UTC text.
    $norm = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime().ToString('o') } else { "$v" } }
    try {
        $cur = & $Load
        if ($cur -is [System.Collections.IDictionary]) { foreach ($k in $cur.Keys) { $map["$k"] = & $norm $cur[$k] } }
        elseif ($cur) { foreach ($pp in $cur.PSObject.Properties) { $map[$pp.Name] = & $norm $pp.Value } }
    } catch {
        # Cannot prove an earlier absent read -> keep every row (never delete on one read); next run tries again.
        Write-Warning ("  [engine] {0}: {1} absent Remove row(s) KEPT -- the first-absent stamps could not be read: {2}" -f $Scope, $rows.Count, $_.Exception.Message)
        return @()
    }
    $orig = ($map | ConvertTo-Json -Depth 3 -Compress)
    $prefix = if ($Gone) { "$Entity|gone:" } else { "$Entity|" }
    $absentKeys = @{}; $confirmed = @(); $waiting = 0
    foreach ($r in $rows) {
        $rk = if ($Gone) { "$($r.key)".Trim() } elseif (Get-Command Get-PimStoreRowKey -ErrorAction SilentlyContinue) { "$(Get-PimStoreRowKey -Base $Entity -Row $r)".Trim() } else { '' }
        if (-not $rk) { $waiting++; continue }   # no key -> cannot stamp -> never deleted on one read
        $k = "$prefix$rk"; $absentKeys[$k] = $true
        $first = $null; if ($map.Contains($k)) { try { $first = ([datetime]::Parse("$($map[$k])", [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal)) } catch { $first = $null } }
        if ($first -and ($now - $first).TotalMinutes -ge $MinMinutes) { $confirmed += $r; $map.Remove($k) }
        else { if (-not $first) { $map[$k] = $now.ToString('o') }; $waiting++ }
    }
    foreach ($k in @($map.Keys)) {
        $drop = ("$k".StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) -and -not $absentKeys.ContainsKey($k) -and ($Gone -or -not "$k".StartsWith("$Entity|gone:", [System.StringComparison]::OrdinalIgnoreCase)))
        if (-not $drop) { try { $drop = ($now - [datetime]::Parse("$($map[$k])", [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal)).TotalDays -gt 7 } catch { $drop = $true } }
        if ($drop) { $map.Remove($k) }
    }
    if (($map | ConvertTo-Json -Depth 3 -Compress) -ne $orig) {
        try { & $Save $map } catch { Write-Warning ("  [engine] {0}: first-absent stamps not saved ({1}) -- the rows stay and are re-checked" -f $Scope, $_.Exception.Message); return @() }
    }
    if ($waiting -and $Gone) { Write-Host ("[engine] {0}: {1} not found at this look -- the row stays until a look at least {2} min later finds the same" -f $Scope, $waiting, $MinMinutes) -ForegroundColor DarkGray }
    elseif ($waiting) { Write-Host ("[engine] {0}: {1} Remove row(s) found nothing live -- KEPT until a read at least {2} min later confirms it (a just-made assignment can lag the live read)" -f $Scope, $waiting, $MinMinutes) -ForegroundColor DarkGray }
    return $confirmed
}

function Clear-PimAbsentLook {
    <#
      GONE-TWICE-1. A first empty look counts only while nothing happened in between: it is forgotten when the row was closed, when the right
      was found after all, or when the row says Assign again. Otherwise a right that is given and taken away again days later would be believed
      gone at one look. Reads one setting, and writes only when there is something to forget. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Entity, [object[]]$Rows = @(), [string]$Scope = '')
    if (-not @($Rows).Count -or -not (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue) -or -not (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue) -or -not (Get-Command Get-PimStoreRowKey -ErrorAction SilentlyContinue)) { return }
    try {
        $cs = if ($global:PIM_EngineSqlCs) { $global:PIM_EngineSqlCs } elseif ($global:PIM_SqlConnectionString) { $global:PIM_SqlConnectionString }
              elseif ((Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue) -and ($global:PIM_SqlServer -or $global:PIM_SqlConnStringVault)) { Get-PimSqlConnectionString } else { $null }
        if (-not $cs) { return }
        $cur = Get-PimSqlSetting -ConnectionString $cs -Name 'RemoveRowAbsentSeen'
        $map = [ordered]@{}
        if ($cur -is [System.Collections.IDictionary]) { foreach ($k in $cur.Keys) { $map["$k"] = $cur[$k] } } elseif ($cur) { foreach ($pp in $cur.PSObject.Properties) { $map[$pp.Name] = $pp.Value } }
        $mine = @($map.Keys | Where-Object { "$_".StartsWith("$Entity|", [System.StringComparison]::OrdinalIgnoreCase) -and -not "$_".StartsWith("$Entity|gone:", [System.StringComparison]::OrdinalIgnoreCase) })
        if (-not $mine.Count) { return }
        $keys = @{}; foreach ($r in $Rows) { if ($null -eq $r) { continue }; $rk = "$(Get-PimStoreRowKey -Base $Entity -Row $r)".Trim(); if ($rk) { $keys["$Entity|$rk"] = $true } }
        $drop = @($mine | Where-Object { $keys.ContainsKey("$_") })
        if (-not $drop.Count) { return }
        foreach ($k in $drop) { $map.Remove($k) }
        foreach ($k in @($map.Keys)) { if ($map[$k] -is [datetime]) { $map[$k] = $map[$k].ToUniversalTime().ToString('o') } }
        Set-PimSqlSetting -ConnectionString $cs -Name 'RemoveRowAbsentSeen' -ValueJson $(if ($map.Count) { $map | ConvertTo-Json -Depth 3 -Compress } else { '{}' })
    } catch { Write-Warning ("  [engine] {0}: an earlier empty look at {1} could not be forgotten: {2}" -f $Scope, $Entity, $_.Exception.Message) }
}

function Complete-PimRemoveRows {
    <#
      Delete Remove rows whose work is done. Each row is re-read by its store key first and deleted ONLY if
      it still says Action=Remove -- a row somebody changed back to Assign since this run read it is kept.
      SQL store when active (audited), else the in-memory desired rows used offline. Returns the count.
    #>
    param([Parameter(Mandatory)][string]$Entity, [object[]]$Rows = @(), [string]$Scope = '')
    $isRemove = {
        param($r)
        $a = if ($r -is [System.Collections.IDictionary]) { $r['Action'] } else { $pp = $r.PSObject.Properties['Action']; if ($pp) { $pp.Value } else { $null } }
        "$a".Trim() -ieq 'Remove'
    }
    $cs = $null
    if ((Get-Command Get-PimSqlRow -ErrorAction SilentlyContinue) -and (Get-Command Remove-PimSqlRow -ErrorAction SilentlyContinue)) {
        $cs = if ($global:PIM_EngineSqlCs) { $global:PIM_EngineSqlCs }
              elseif ($global:PIM_SqlConnectionString) { $global:PIM_SqlConnectionString }
              elseif ((Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue) -and ($global:PIM_SqlServer -or $global:PIM_SqlConnStringVault)) { Get-PimSqlConnectionString }
              else { $null }
    }
    $deleted = New-Object System.Collections.Generic.List[string]; $closed = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) {
        if ($null -eq $r -or -not (& $isRemove $r)) { continue }
        if ($cs) {
            $key = if (Get-Command Get-PimStoreRowKey -ErrorAction SilentlyContinue) { "$(Get-PimStoreRowKey -Base $Entity -Row $r)".Trim() } else { '' }
            if (-not $key) { Write-Warning ("  [engine] {0}: a finished Remove row in '{1}' has no store key -- it was NOT deleted; delete it by hand." -f $Scope, $Entity); continue }
            try {
                $cur = Remove-PimSqlRowWhen -ConnectionString $cs -Entity $Entity -Key $key -While $isRemove
                if ($null -eq $cur) { continue }
                $deleted.Add($key); $closed.Add($r)
                if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) {
                    try { [void](Write-PimAuditEvent -Action 'row.remove.completed' -Target "$Entity|$key" -Before $cur) } catch { Write-Warning ("  [engine] Remove row '{0}' deleted but NOT audited: {1}" -f $key, $_.Exception.Message) }
                }
            } catch { Write-Warning ("  [engine] {0}: could not delete the finished Remove row '{1}' from '{2}' (it stays and is re-checked next run): {3}" -f $Scope, $key, $Entity, $_.Exception.Message) }
        } elseif ($global:PIM_DesiredRows -is [hashtable] -and $global:PIM_DesiredRows.ContainsKey($Entity)) {
            # Offline store: match by row CONTENT (the pipeline may re-wrap the object) and drop one copy.
            $want = $r | ConvertTo-Json -Depth 8 -Compress
            $kept = New-Object System.Collections.Generic.List[object]; $hit = $false
            foreach ($x in @($global:PIM_DesiredRows[$Entity])) {
                if (-not $hit -and $null -ne $x -and ($x | ConvertTo-Json -Depth 8 -Compress) -eq $want) { $hit = $true; continue }
                $kept.Add($x)
            }
            if ($hit) { $global:PIM_DesiredRows[$Entity] = $kept.ToArray(); $deleted.Add('(in-memory)') }
        }
    }
    if ($closed.Count) { Clear-PimAbsentLook -Entity $Entity -Rows $closed.ToArray() -Scope $Scope }
    if ($deleted.Count) {
        Write-Host ("[engine] {0}: {1} Remove row(s) done -- deleted from {2} (a Remove row is a one-time task)" -f $Scope, $deleted.Count, $Entity) -ForegroundColor DarkCyan
    }
    return $deleted.Count
}

function Invoke-PimEngineQueueTake {
    <#
      COMMIT-BY-HAND-1. The engine started by hand with -FromQueue: the CONFIRMED changes of the lists are put in place the way the planned
      job 'queue-apply' does it -- the same function (Invoke-PimSqlCommit: one line, one record, one transaction; a change somebody else took
      is skipped) under the same locks. Then the engine carries out these lines only.
      A confirmed ACTION (rights taken back, a new pass ...) stays for the planned job: it has the parts for it. It is counted and said.
      Returns { changes = @({ Entity; Key; row }); actions; notDone = @(text); busy = text; error = text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Owner, [switch]$WhatIf)
    $o = [pscustomobject]@{ changes = @(); actions = 0; notDone = @(); busy = ''; error = '' }
    $all = @(Get-PimSqlQueue -ConnectionString $ConnectionString -Status 'committed' | Where-Object { $null -ne $_ })
    $o.actions = @($all | Where-Object { "$($_.kind)" -eq 'Action' }).Count
    $mine = @($all | Where-Object { "$($_.kind)" -ne 'Action' })
    if (-not $mine.Count) { return $o }
    $line = { param($e) [pscustomobject]@{ Entity = "$($e.entity)"; Key = "$($e.key)"; row = $true } }
    if ($WhatIf) { $o.changes = @($mine | ForEach-Object { & $line $_ }); return $o }
    $al = Get-PimJobAreas -Job ([pscustomobject]@{ name = 'queue-apply'; type = 'queue-apply' })
    $run = [guid]::NewGuid().ToString('N')
    $lock = Request-PimAreaLocks -Owner $Owner -Areas (@($al.job) + @($al.areas)) -Job 'queue-apply' -RunId $run
    if (-not $lock.ok) {
        if ($lock.conflict) { $o.busy = "$($lock.conflict.job)" -replace '^job:', '' } else { $o.error = "$($lock.error)" }
        return $o
    }
    try { $done = Invoke-PimSqlCommit -ConnectionString $ConnectionString -AppliedBy "$Owner" }
    finally { [void](Remove-PimAreaLocks -Owner $Owner -RunId $run) }
    $o.changes = @(@($done.results) | Where-Object { "$($_.outcome)" -eq 'applied' } | ForEach-Object { & $line $_ })
    $o.notDone = @(@($done.results) | Where-Object { "$($_.outcome)" -in @('failed', 'committed', 'unrecorded') } | ForEach-Object { "$($_.entity) $($_.key): $($_.error)" })
    return $o
}

function Invoke-PimEngineDiscoverySweep {
    # End-of-run discovery sweep (§8): enumerate Azure scopes + Power BI
    # workspaces (LIVE, best-effort), reconcile against the existing definitions, and run
    # each reconcile plan through the per-resource-type AUTO-CREATE policy
    # ($global:PIM_DiscoveryAutoCreate; default 'flag' for every type). Emits
    # resource.discovered / resource.autocreate run-log lines. 'pending' PROPOSES a Create in the
    # review queue (100.122 F3: it never writes a definition row itself -- nothing is defined until a
    # person commits it); 'auto' enqueues a Create on the normal change queue (no prune from
    # this path). Skipped entirely when every type's policy is 'flag' (nothing to stage)
    # AND there is nothing to flag -- but we always RUN it so new resources are at least
    # flagged, matching the legacy resource.discovered behaviour. -WhatIf logs only.
    [CmdletBinding()]
    param([switch]$WhatIf, [string]$ConnectionString)
    if (-not (Get-Command Resolve-PimDiscoveryPolicyPlan -ErrorAction SilentlyContinue)) { return }
    # --- FEATURE GATE (PIM s29) -- discovery sweep is an advanced feature.
    # Disabled/unlicensed => the whole sweep no-ops (no enumeration, no auto-create).
    if ((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and -not (Test-PimFeatureAvailable -Key 'discovery.sweep')) {
        return
    }
    $cs = if ("$ConnectionString".Trim()) { $ConnectionString }
          elseif ($global:PIM_EngineSqlCs) { $global:PIM_EngineSqlCs }
          elseif ($global:PIM_SqlConnectionString) { $global:PIM_SqlConnectionString }
          else { $null }
    $policyMap = $global:PIM_DiscoveryAutoCreate
    Write-Host "[engine] discovery sweep        per-type auto-create policy (default flag)" -ForegroundColor Cyan
    # Existing resource definitions (for reconcile create/rename/orphan). Best-effort.
    $existing = @()
    if ($cs -and (Get-Command Get-PimSqlRows -ErrorAction SilentlyContinue)) {
        try { $existing = @(Get-PimSqlRows -ConnectionString $cs -Entity 'PIM-Definitions-Resources') } catch {}
    }
    # --- Azure subscriptions / management groups ---
    if (Get-Command Get-PimLiveAzureScopes -ErrorAction SilentlyContinue) {
        $az = @()
        try { $az = @(Get-PimLiveAzureScopes -IncludeManagementGroups) } catch { Write-Warning "  [discovery] Azure scope enumeration failed: $($_.Exception.Message)" }
        if (@($az).Count) {
            try {
                $plan = Get-PimAzureReconcilePlan -Discovered $az -Existing $existing
                [void](Invoke-PimDiscoveryAutoCreate -Plan $plan -PolicyMap $policyMap -DefinitionEntity 'PIM-Definitions-Resources' -ConnectionString $cs -WhatIf:$WhatIf)
            } catch { Write-Warning "  [discovery] Azure reconcile failed: $($_.Exception.Message)" }
        }
    }
    # --- Power BI workspaces ---
    # Power BI is its own advanced (Pro) connector feature: skip just this part when
    # it is disabled/unlicensed even if the overall discovery sweep is on.
    $pbiOk = (-not (Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue)) -or (Test-PimFeatureAvailable -Key 'connectors.powerbi' -Quiet)
    if ($pbiOk -and (Get-Command Get-PimLivePowerBiWorkspaces -ErrorAction SilentlyContinue)) {
        $ws = @()
        try { $ws = @(Get-PimLivePowerBiWorkspaces) } catch { Write-Warning "  [discovery] Power BI enumeration failed: $($_.Exception.Message)" }
        if (@($ws).Count) {
            try {
                $plan = Get-PimPowerBiReconcilePlan -Discovered $ws -Existing $existing
                [void](Invoke-PimDiscoveryAutoCreate -Plan $plan -PolicyMap $policyMap -ResourceType 'PowerBIWorkspace' -DefinitionEntity 'PIM-Definitions-Resources' -ConnectionString $cs -WhatIf:$WhatIf)
            } catch { Write-Warning "  [discovery] Power BI reconcile failed: $($_.Exception.Message)" }
        }
    }
}

function Get-PimContextMaxAgeSeconds {
    # BUG-19: how stale the directory snapshot may be when an engine run STARTS.
    # Small on purpose: this is a per-run freshness bound, not the 5-minute cache
    # window Build-PimContext applies to incidental callers. It exists as a knob
    # only so a caller that fans out one Invoke-PimEngine per scope inside a
    # single tick does not re-fetch the directory 19 times.
    $v = $global:PIM_ContextMaxAgeSeconds
    if ($null -eq $v -or "$v" -eq '') { return 30 }
    $n = 0; if (-not [int]::TryParse("$v", [ref]$n)) { return 30 }
    if ($n -lt 0) { return 0 }
    return $n
}

function Update-PimEngineRunContext {
    # BUG-19 -- REFRESH THE DIRECTORY SNAPSHOT AT THE START OF EVERY ENGINE RUN.
    #
    # Before this, the ONLY path that ever built the context was
    # Ensure-PimContextLoaded, whose whole body is
    #     if (-not $Global:PimContextBuiltAt) { Build-PimContext }
    # -- no -Refresh, no age check. So the FIRST build in a process was the LAST:
    # Build-PimContext's own -Refresh/$CacheSeconds were unreachable on this path,
    # and the scheduler (a while($true) loop that calls Invoke-PimEngine IN-PROCESS
    # every $IntervalSeconds) kept reconciling against the directory as it looked
    # when the container started -- for the life of the container.
    #
    # What that cost, observed live 2026-08-06: after two AUs were deleted out of
    # band, five consecutive passes reported "AdministrativeUnits live=18 create=0
    # nochange=2" for AUs that no longer existed, and every dependent member write
    # 404'd on the dead ids. "nochange" is the one word an operator reads as
    # reconciled, so a stale snapshot is worse than a failure.
    #
    # Deliberately at the RUN boundary, not per scope: every scope in one run then
    # shares a single consistent snapshot (a mid-run re-fetch could hand a later
    # scope a directory that does not contain what an earlier scope just created,
    # and Entra's list endpoints lag creates by seconds -- see TEST-16).
    [CmdletBinding()]
    param([switch]$Quiet)
    if (-not (Get-Command Build-PimContext -ErrorAction SilentlyContinue)) { return $false }
    $maxAge = Get-PimContextMaxAgeSeconds
    try {
        Build-PimContext -CacheSeconds $maxAge | Out-Null
        return $true
    } catch {
        # Never fail a run because the refresh failed: an older snapshot still
        # beats no run at all. But SAY so -- silence here is how BUG-19 hid.
        if (-not $Quiet) { Write-Warning "  [engine] directory-context refresh failed: $($_.Exception.Message) -- continuing on the previous snapshot (age unknown)" }
        return $false
    }
}

function Get-PimStoreManagedRowCount {
    <#
      §79.15 -- how many rows the store MANAGES (definitions and assignments). 0 = nothing is defined; -1 = could not be
      counted (the gate treats both as "touch nothing"). Reads through Get-PimDesiredRows, the same source every provider
      uses, and stops at the first entity that has rows.
      R25-32 (decided): PIM-Definitions-Resources is deliberately NOT in the list. The discovery sweep writes rows there by
      itself (auto-create policy, PIM-EngineCore discovery), so counting them would let a store the operator never filled
      unlock the engine on the next run -- exactly what this gate exists to stop. A store that ALSO has any operator-defined
      row counts through the other entities, and then Resources rows are managed like every other row.
    #>
    $entities = @('Account-Definitions-Admins', 'Account-Definitions-Admins-Central',
                  'PIM-Definitions-Roles', 'PIM-Definitions-Services', 'PIM-Definitions-Organization', 'PIM-Definitions-Tasks',
                  'PIM-Definitions-Departments', 'PIM-Definitions-Processes', 'PIM-Definitions-Projects', 'PIM-Definitions-CrossOrg',
                  'PIM-Definitions-AU', 'PIM-Assignments-Admins', 'PIM-Assignments-Groups', 'PIM-Assignments-Roles-Groups',
                  'PIM-Assignments-Roles-AUs', 'PIM-Assignments-Azure-Resources', 'PIM-Assignments-Workloads', 'PIM-Assignments-Roles-Direct',
                  'PIM-Assignments-AppRole', 'PIM-Assignments-Defender', 'PIM-Assignments-Intune')
    if (-not (Get-Command Get-PimDesiredRows -ErrorAction SilentlyContinue)) { return -1 }
    # NONE-READ-IS-NOT-NONE-1: a read that failed comes back as no rows, with a note in PIM_DesiredReadErrors. Nothing found while one
    # list was not read = not known, never "nothing is defined".
    $global:PIM_DesiredReadErrors = @{}
    foreach ($e in $entities) {
        try { $c = @(Get-PimDesiredRows -Entity $e | Where-Object { $null -ne $_ }).Count; if ($c -gt 0) { return $c } } catch { $global:PIM_DesiredReadErrors[$e] = "$($_.Exception.Message)" }
    }
    if ($global:PIM_DesiredReadErrors.Count) { return -1 }
    return 0
}

function Add-PimAdminHeldDeleteResults {
    # ADMIN-DELETE-ORDER: record the held account deletes (Invoke-PimAdminDeferredDeletes) in the ADMINS scope's own result,
    # exactly as Invoke-PimEngineScope records an item of that scope -- so the run reads the same as before the order changed:
    #   applied  -> applied (it was counted skipped while held), the change audit 'ok'
    #   failed   -> an Admins item failure: counted in errors, classified by the failure catalog (New-PimEngineItemFailure),
    #               in the change audit 'error', and in the Admins slice of EngineItemFailures (rewritten with the WHOLE
    #               Admins list of this run, so the first pass's failures stay)
    #   reported -> the counts stay: a guard refused it, reported only, as the scope already counted it
    # What became of each also goes to the follow-up of its commit, which said until now that the delete waits for the membership removals.
    # -ScopeResult is the Admins result object Invoke-PimEngineScope returned (applied / skipped / errors / ok / failures).
    param([AllowNull()][object]$ScopeResult, [AllowNull()][object[]]$Outcomes = @(), [switch]$WhatIf, [string]$Entity = 'Account-Definitions-Admins')
    if ($null -eq $ScopeResult -or $WhatIf) { return }
    $fails = New-Object System.Collections.ArrayList
    if ($ScopeResult.PSObject.Properties['failures']) { foreach ($f in @($ScopeResult.failures)) { if ($null -ne $f) { [void]$fails.Add($f) } } }
    $newFail = 0
    foreach ($o in @($Outcomes)) {
        if ($null -eq $o) { continue }
        $item = $o.item
        if ("$($o.outcome)" -eq 'applied') {
            $ScopeResult.applied = [int]$ScopeResult.applied + 1; $ScopeResult.skipped = [Math]::Max(0, [int]$ScopeResult.skipped - 1)
            Write-Host ("    [~] {0}" -f $o.key) -ForegroundColor Green
            Write-PimEngineChangeAudit -Scope 'Admins' -Entity $Entity -Op 'Update' -Item $item -Result 'ok'
        } elseif ("$($o.outcome)" -eq 'failed') {
            $em = "$($o.error)"
            $ScopeResult.errors = [int]$ScopeResult.errors + 1; $ScopeResult.skipped = [Math]::Max(0, [int]$ScopeResult.skipped - 1)
            Write-Host ("    [x] Update {0} FAILED: {1}" -f $o.key, $em) -ForegroundColor Red
            Write-PimEngineChangeAudit -Scope 'Admins' -Entity $Entity -Op 'Update' -Item $item -Result 'error' -ErrorMessage $em
            if (Get-Command New-PimEngineItemFailure -ErrorAction SilentlyContinue) {
                $row = if ($item.PSObject.Properties['desired']) { $item.desired } else { $null }
                try { [void]$fails.Add((New-PimEngineItemFailure -Scope 'Admins' -Entity $Entity -Op 'Update' -Key "$($o.key)" -Message $em -Row $row)) }
                catch { Write-Warning ("    [engine] could not classify the failure of {0}: {1}" -f $o.key, $_.Exception.Message) }
            }
            $newFail++
        }
    }
    if ((Get-Command Update-PimCommitOutcomes -ErrorAction SilentlyContinue) -and (Get-Command Get-PimCommitWatchItemRef -ErrorAction SilentlyContinue)) {
        try {
            $told = @(foreach ($o in @($Outcomes)) {
                    if ($null -eq $o) { continue }
                    $ref = Get-PimCommitWatchItemRef -Entity $Entity -Item $o.item -Op 'Update'; if (-not $ref) { continue }
                    $res = switch ("$($o.outcome)") { 'applied' { 'ok' } 'failed' { 'failed' } default { 'waiting' } }
                    [pscustomobject]@{ entity = $ref.entity; key = $ref.key; action = 'Update'; result = $res; reason = $(if ($res -eq 'failed') { "$($o.error)" } else { "$($o.reason)" }) }
                })
            $cs = if ($told.Count) { Get-PimSqlSettingsConnectionString }
            if ($cs) { Update-PimCommitOutcomes -ConnectionString $cs -Items $told -Scope 'Admins' }
        } catch { Write-Warning ("  [engine] Admins: what became of the held deletes was not told to the commit: {0}" -f $_.Exception.Message) }
    }
    $ScopeResult.failures = $fails.ToArray()
    $ScopeResult.ok = ([int]$ScopeResult.errors -eq 0)
    if ($newFail -gt 0 -and (Get-Command Update-PimEngineItemFailures -ErrorAction SilentlyContinue)) {
        try { [void](Update-PimEngineItemFailures -Scope 'Admins' -Failures $fails.ToArray()) }
        catch { Write-Warning ("  [engine] Admins: the failing-items record was NOT updated: {0}" -f $_.Exception.Message) }
    }
}

function Invoke-PimEngine {
    # Run one scope, or all registered scopes (Scope='All').
    #   -Mode Full           : whole-scope reconcile (create/update; prune ONLY with -Prune)
    #   -Mode Full -Prune    : also REMOVE live items not in the desired set (destructive,
    #                          opt-in -- guarded so a partial desired set can't disable real
    #                          admins; an empty desired scope is never pruned)
    #   -Mode Delta          : create/update everything that differs (no prune)
    #   -Mode Delta -Changes : apply ONLY these (entity,key) changes (Invoke-PimEngineCore.ps1 -FromQueue gives the confirmed ones)
    # -WhatIf = plan only. This is the entrypoint the scheduler/launcher calls.
    [CmdletBinding()]
    #   -ReconcileRemoval report|enforce : the DAILY RECONCILE (96.5) -- also plan the removal of PIM-managed leftovers
    #                          (report = plan + store the report, remove nothing; enforce = remove what every rule allows)
    param([string]$Scope='All', [ValidateSet('Full','Delta')][string]$Mode='Delta', [switch]$WhatIf, [switch]$Prune, [hashtable]$Context=@{}, [AllowNull()][AllowEmptyCollection()][object[]]$Changes,
          [string]$ReconcileRemoval = '')
    # BUG-19: bound how stale the directory snapshot can be at the start of a run.
    [void](Update-PimEngineRunContext)
    # ADOPT-BY-NAME-SQUAT: the adopted-group record is read fresh for every run (an administrator may have adopted a group
    # in the Manager since the last one; the scheduler process lives across runs).
    $global:PIM_GroupPinState = $null
    # a run without an id reads the sign-in proof setting once, here at its start (a run with one: Initialize-PimSignedRequestRun)
    if (-not "$($global:PIM_JobCorrelationId)".Trim()) { $global:PIM_SignedRequestRun = $null }
    # MODE-CHANGED-OUTSIDE-1 (3.1.97): once per run, before anything is planned; never a plan
    if (-not $WhatIf -and (Get-Command Invoke-PimSignedModeWatch -ErrorAction SilentlyContinue)) {
        $__mwRun = "$($global:PIM_JobCorrelationId)".Trim()
        if (-not $__mwRun -or $__mwRun -ne "$script:PimSignedModeWatchRun") { $script:PimSignedModeWatchRun = $__mwRun; [void](Invoke-PimSignedModeWatch) }
    }
    $useChanges = $PSBoundParameters.ContainsKey('Changes')
    $common = @{ Mode = $Mode; WhatIf = $WhatIf; Prune = $Prune; Context = $Context }
    if ($useChanges) { $common['Changes'] = @($Changes) }
    $__rrRun = "$ReconcileRemoval".Trim().ToLowerInvariant()
    if ($__rrRun) { if ($__rrRun -ne 'enforce') { $__rrRun = 'report' }; $common['ReconcileRemoval'] = $__rrRun }

    # 🔴 BUG-134: AN UNSERVED SCOPE IS A CONFIGURATION ERROR, NOT AN EMPTY RESULT.
    # This used to fall straight through to Invoke-PimEngineScope, which answers an unknown
    # scope with { ok=$false; detail='no provider...' } and NO counts -- and every caller
    # (scheduler, launcher, queue-apply) formatted the blank counts and moved on. Three shipped
    # jobs pointed at v1 CSV scope names the REST engine never registered, so they did nothing
    # for months while reporting success. Resolve (translating the known v1 names) and THROW on
    # anything that still doesn't bind, so a misconfigured scope fails loudly on its first tick.
    # See Get-PimEngineScopeAliasMap for the measurement and why the fix lives at resolve time.
    $res = Resolve-PimEngineScope -Scope $Scope
    if (-not $res.ok) { throw "[engine] $($res.detail)" }
    if ($res.alias) { Write-Host "[engine] $($res.detail)" -ForegroundColor Yellow }

    $out = New-Object System.Collections.Generic.List[object]
    # 🔒 §79.15 CRITICAL GATE (operator 2026-09-25): "as the definitions are empty (no rows), then engine must not touch
    # anythin - no admins, no groups, no pim etc". A store that manages nothing is a store nobody has filled -- a fresh
    # install, a failed import, a wiped database -- never an instruction. So when not ONE managed row exists, EVERY scope
    # is skipped before it reads or writes anything (a Full -Prune on an empty desired set would otherwise target
    # everything live). Fail closed: a store that cannot be COUNTED is treated the same way.
    $__managed = Get-PimStoreManagedRowCount
    if ($__managed -le 0) {
        $__unreadAll = $__managed -lt 0
        $why = if ($__unreadAll) { "the definitions in the database could not be read ($(@($global:PIM_DesiredReadErrors.Values | Where-Object { "$_" })[0]))" } else { 'the store defines nothing (0 managed rows)' }
        # §100.46: a STATE that repeats every run, not a failure (nothing is applied, nothing fails) -- first, on change, daily.
        $__cg = ("[engine] CRITICAL GATE: {0} -- the engine touches NOTHING (no admins, no groups, no policies, no assignments). {1}" -f $why, $(if ($__unreadAll) { 'The next run reads again.' } else { 'Define what PIM manages first.' }))
        if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key 'engine.critical-gate' -Message $__cg -ForegroundColor Red } else { Write-Host $__cg -ForegroundColor Red }
        foreach ($s in @($res.scopes)) {
            if ($__unreadAll) {
                # not read is not empty: not checked, not healthy, and what failed before stays on the page
                $out.Add([pscustomobject]@{ scope = $s; ok = $false; notChecked = $true; error = $why; skipped = 0; detail = "${s}: $why -- not checked, nothing applied"
                    desired = 0; live = 0; create = 0; update = 0; remove = 0; nochange = 0; applied = 0; errors = 0; plan = @() })
                continue
            }
            # BUG-286 (a test environment, 2026-10-04): a store that defines nothing has NOTHING failing. The scopes never run under this
            # gate, so their failure slice was never replaced and the last failures (deleted E2E rows) kept the banner red
            # for days. Clear each skipped scope's slice -- only on a real run, never a plan; never fatal.
            if (-not $WhatIf -and (Get-Command Update-PimEngineItemFailures -ErrorAction SilentlyContinue)) {
                try { [void](Update-PimEngineItemFailures -Scope $s -Failures @()) } catch { Write-Warning "[engine] could not clear the failures of '$s' under the empty-store gate: $($_.Exception.Message)" }
            }
            # R25-32: skipped is a COUNT everywhere (Invoke-PimEngineCore sums it as [int] under Stop -- the text crashed the run,
            # an alert every tick); the reason has its own field.
            $out.Add([pscustomobject]@{ scope = $s; ok = $true; skipped = 0; skipReason = 'no-managed-rows'; detail = "skipped: $why"
                desired = 0; live = 0; create = 0; update = 0; remove = 0; nochange = 0; errors = 0; plan = @() })
        }
        if (@($res.scopes).Count -eq 1 -and -not $res.alias) { return $out[0] }
        return $out.ToArray()
    }
    $__nScopes = @($res.scopes).Count; $__iScope = 0
    # ADMIN-DELETE-ORDER (SUP-2026-00328, owner "Memberships first"): a run that applies Admins AND AdminMembers holds its
    # account deletes until AdminMembers has removed the account's memberships, then deletes them (Invoke-PimAdminDeferredDeletes).
    $__adDefer = [bool]((Get-Command Test-PimAdminDeleteDeferRun -ErrorAction SilentlyContinue) -and (Test-PimAdminDeleteDeferRun -Scopes @($res.scopes) -WhatIf:$WhatIf))
    $Context['adminDeleteDefer'] = $__adDefer
    $Context['adminDeleteDeferred'] = $null
    $Context.Remove('ga')   # the administrator check starts a new notebook: who holds Global Administrator is read once per run
    foreach ($s in @($res.scopes)) {
        # §95.2o: a scheduler run over several AREAS holds only the area of the scope it is on. The gate takes that area
        # (waiting while another run writes it) before the scope runs; a scope whose area stayed busy is reported NOT
        # CHECKED, never applied beside the other run. Only a real run; a plan writes nothing and is never gated.
        if (-not $WhatIf -and $global:PIM_ScopeGateHook -is [scriptblock]) {
            $__gate = $null
            try { $__gate = & $global:PIM_ScopeGateHook $s } catch { $__gate = [pscustomobject]@{ ok = $false; detail = "the area lock could not be taken: $($_.Exception.Message)" } }
            if ($__gate -and $__gate.PSObject.Properties['ok'] -and -not $__gate.ok) {
                Write-Host ("[engine] {0}: NOT CHECKED -- {1}" -f $s, "$($__gate.detail)") -ForegroundColor DarkYellow
                $out.Add([pscustomobject]@{ scope = $s; ok = $true; notChecked = $true; skippedReason = "$($__gate.detail)"; skipped = 0
                    desired = 0; live = 0; create = 0; update = 0; remove = 0; nochange = 0; errors = 0; plan = @()
                    scopeStartedUtc = [datetime]::UtcNow.ToString('o'); scopeSec = 0 })   # TELEMETRY-SAME-1: a skipped step of LastRun
                $__iScope++
                continue
            }
        }
        # STALL-1: the scope this run starts now, on its locks -- a stall report then names the step exactly as this job's
        # OK report lists it in StepsOk (PIM-JobLanes.ps1 Set-PimRunCurrentScope; a no-op outside a tick, never a stop)
        if (-not $WhatIf -and (Get-Command Set-PimRunCurrentScope -ErrorAction SilentlyContinue)) { [void](Set-PimRunCurrentScope -Scope "$s" -Done $__iScope -Total $__nScopes) }
        # TELEMETRY-SAME-1 (3.1.70): when the scope started and how long it took -- the run record's stepTimes (Get-PimEngineRunSteps
        # -> Add-PimRunStepFields), which the heartbeat sends as LastRun.steps. Additive keys only; a stamp that fails is skipped.
        $__scStart = [datetime]::UtcNow
        $out.Add((Invoke-PimEngineScope -Scope $s @common))
        $__scRes = $out[$out.Count - 1]
        if ($null -ne $__scRes -and $__scRes -isnot [array] -and $__scRes -isnot [System.Collections.IDictionary]) {
            try { $__scRes | Add-Member -NotePropertyName scopeStartedUtc -NotePropertyValue $__scStart.ToString('o') -Force; $__scRes | Add-Member -NotePropertyName scopeSec -NotePropertyValue ([int][Math]::Max([double]0, [Math]::Round(([datetime]::UtcNow - $__scStart).TotalSeconds))) -Force } catch { }
        }
        $__iScope++
        if ($__adDefer -and "$s" -ieq 'AdminMembers' -and (Get-Command Invoke-PimAdminDeferredDeletes -ErrorAction SilentlyContinue)) {
            $__adOut = @(Invoke-PimAdminDeferredDeletes -Context $Context)
            $__adRes = $null; foreach ($__o in $out) { if ($__o -and "$($__o.scope)" -ieq 'Admins') { $__adRes = $__o } }
            Add-PimAdminHeldDeleteResults -ScopeResult $__adRes -Outcomes $__adOut -WhatIf:$WhatIf
            if ($__adRes -and $__adRes.PSObject.Properties['adminHeld'] -and (Get-Command Get-PimLastGaHeld -ErrorAction SilentlyContinue)) { $__adRes.adminHeld = [int](Get-PimLastGaHeld -Context $Context -Scope 'Admins').count }
        }
        # §70.22: a scheduler tick sets this so committed queue actions (TAP re-issue, revoke) are applied between the
        # scopes of a long multi-scope run instead of after it. Never on the last scope, never in a plan; output discarded.
        if ($__iScope -lt $__nScopes -and -not $WhatIf -and $global:PIM_BetweenScopesHook -is [scriptblock]) {
            # this run's signed-request state (its mode, what it held, its log lines) is its own: put away, and back afterwards
            $__srRun = $global:PIM_SignedRequestRun; $global:PIM_SignedRequestRun = $null
            try { $null = @(& $global:PIM_BetweenScopesHook) } catch { Write-Verbose "between-scopes hook: $($_.Exception.Message)" }
            finally { $global:PIM_SignedRequestRun = $__srRun }
        }
    }
    # ADMIN-DELETE-ORDER: a delete still held here (AdminMembers was not checked / did not run) is made now -- never dropped.
    if ($Context['adminDeleteDefer'] -eq $true -or ($Context['adminDeleteDeferred'] -is [System.Collections.IList] -and $Context['adminDeleteDeferred'].Count -gt 0)) {
        if (Get-Command Invoke-PimAdminDeferredDeletes -ErrorAction SilentlyContinue) {
            $__adOut = @(Invoke-PimAdminDeferredDeletes -Context $Context)
            $__adRes = $null; foreach ($__o in $out) { if ($__o -and "$($__o.scope)" -ieq 'Admins') { $__adRes = $__o } }
            Add-PimAdminHeldDeleteResults -ScopeResult $__adRes -Outcomes $__adOut -WhatIf:$WhatIf
            if ($__adRes -and $__adRes.PSObject.Properties['adminHeld'] -and (Get-Command Get-PimLastGaHeld -ErrorAction SilentlyContinue)) { $__adRes.adminHeld = [int](Get-PimLastGaHeld -Context $Context -Scope 'Admins').count }
        }
    }
    $Context['adminDeleteDefer'] = $false
    # what the administrator check holds is remembered and, when it is due, mailed once for the whole run
    if (-not $WhatIf -and (Get-Command Save-PimLastGaRun -ErrorAction SilentlyContinue)) { Save-PimLastGaRun -Context $Context -Results $out.ToArray(); Save-PimLastGaWatch -Context $Context -Results $out.ToArray() }
    # what waits because no emergency account is named: one line, one mail (EMERGENCY-UNNAMED-1)
    if (-not $WhatIf -and (Get-Command Save-PimUnnamedRun -ErrorAction SilentlyContinue)) { Save-PimUnnamedRun -Context $Context }
    # the same for what an emergency account kept (EMERGENCY-EVERY-ROAD-1)
    if (-not $WhatIf -and (Get-Command Save-PimEmergencyRun -ErrorAction SilentlyContinue)) { Save-PimEmergencyRun -Context $Context }
    # and whether every account on the emergency list is there at Microsoft (EMERGENCY-LIST-NAME-1)
    if (-not $WhatIf -and (Get-Command Save-PimBreakGlassLook -ErrorAction SilentlyContinue)) { Save-PimBreakGlassLook -Results $out.ToArray() }
    # §83: the upcoming extensions the assignment scopes saw this run -> pim.Settings 'AutoExtendOutlook' (the monthly report
    # and the owner page read it). Best effort: a failed save never fails the run; the next run saves it.
    if (Get-Command Save-PimAutoExtendOutlook -ErrorAction SilentlyContinue) {
        try { [void](Save-PimAutoExtendOutlook) } catch { Write-Warning "[auto-extend] the upcoming-extension list was not saved: $($_.Exception.Message)" }
    }
    # ADOPT-BY-NAME-SQUAT: the pins this run made (the groups it created; on the one-time migration run, every managed group)
    # and the list of groups waiting for adoption -> pim.Settings. Only a real run; a plan never writes them. A failed save
    # never fails the run (the next run writes them; a migration simply runs again).
    # The migration ENDS only on a run that walked every defined group: the Groups scope ran its whole diff (not a queue /
    # change-list run) -- a group outside the run's group list is found (and pinned) only by that scope's create path.
    if (-not $WhatIf -and (Get-Command Save-PimGroupPinState -ErrorAction SilentlyContinue)) {
        $__gRun = @($out | Where-Object { $_ -and "$($_.scope)" -eq 'Groups' }) | Select-Object -First 1
        # the diff RAN (a failed ITEM does not matter: every defined name was still walked); not checked / no result = not walked
        $__pinEnd = (-not $useChanges) -and $__gRun -and -not ($__gRun.PSObject.Properties['notChecked'] -and $__gRun.notChecked) -and -not ($__gRun.PSObject.Properties['error'] -and "$($__gRun.error)".Trim())
        try { Save-PimGroupPinState -EndMigration:$__pinEnd } catch { Write-Warning "[engine] Groups: the adopted-group record was not saved: $($_.Exception.Message)" }
    }
    # which account belongs to each admin, and who was switched off outside PIM Manager: kept for the next run, said by mail once
    if ($WhatIf) { $global:PIM_AdminKnownRun = $null } elseif (Get-Command Save-PimAdminKnownRun -ErrorAction SilentlyContinue) {
        $__lost = @(Save-PimAdminKnownRun)
        # END-DATES-1: a notice that could not be stored counts as an error of the run. A part that was not checked is not in order already.
        $__on = @($out | Where-Object { $_ -and $_.PSObject.Properties['errors'] -and $_.PSObject.Properties['failures'] } | Sort-Object { "$($_.scope)" -ne 'Admins' }) | Select-Object -First 1
        foreach ($__l in $__lost) {
            Write-Warning "  [admins] $__l"
            if ($__on) {
                $__on.errors = [int]$__on.errors + 1; $__on.ok = $false
                if (Get-Command New-PimEngineItemFailure -ErrorAction SilentlyContinue) { $__on.failures = @(@($__on.failures | Where-Object { $_ }) + (New-PimEngineItemFailure -Scope "$($__on.scope)" -Entity 'Account-Definitions-Admins' -Op 'Update' -Key 'end date' -Message $__l)) }
            }
        }
    }
    if (-not $WhatIf -and (Get-Command Send-PimSharedPeopleNotGiven -ErrorAction SilentlyContinue)) { Send-PimSharedPeopleNotGiven }   # SAME-NAME-1
    # 96.5: the daily reconcile's removal report (would remove N, held by rule X) -> pim.TenantCache 'reconcile-removal', for
    # the Jobs page. Only a real run; a failed save never fails the run (the next run saves it).
    if ($__rrRun -and $Mode -eq 'Full' -and -not $WhatIf -and (Get-Command ConvertTo-PimReconcileRemovalReport -ErrorAction SilentlyContinue)) {
        try {
            $__plans = @(foreach ($__o in $out) { if ($__o -and $__o.PSObject.Properties['reconcileRemoval'] -and $null -ne $__o.reconcileRemoval) { $__o.reconcileRemoval } })
            $__rem = 0; foreach ($__o in $out) { if ($__o -and $__o.PSObject.Properties['reconcileRemoved']) { $__rem += [int]$__o.reconcileRemoved } }
            $__doc = ConvertTo-PimReconcileRemovalReport -Plans $__plans -Mode $__rrRun -CorrelationId "$($global:PIM_JobCorrelationId)" -Removed $__rem
            $__where = Save-PimReconcileRemovalReport -Doc $__doc
            Write-Host ("[reconcile] {0} -> {1}" -f $__doc.summary, $__where) -ForegroundColor DarkYellow
        } catch { Write-Warning "[reconcile] the removal report was not saved: $($_.Exception.Message)" }
    }
    # Preserve the single-scope return shape callers depend on (one object, not a 1-element array).
    if (@($res.scopes).Count -eq 1 -and -not $res.alias) { return $out[0] }
    return $out.ToArray()
}
