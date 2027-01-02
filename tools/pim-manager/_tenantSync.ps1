<#
.SYNOPSIS
    Tenant-list cache builder for PIM Manager.

.DESCRIPTION
    Dot-sourced from Open-PimManager.ps1 (the READERS only) and by the scheduler (tools/pim-scheduler/Start-PimScheduler.ps1),
    which runs the refresh as the ENGINE's 'tenant-cache' job. WEB-GRAPH-MIN-1 (3.0.69, owner 2026-11-09): the web app never
    runs Invoke-PimTenantListRefresh -- its "Refresh lists" button QUEUES the engine job; only the operator's local
    'Open-PimManager.ps1 -Refresh' run still calls it. Provides:

      Invoke-PimTenantListRefresh   -> connects to the tenant via the engine
                                       SPN, queries Graph + Resource Graph,
                                       writes the caches to SQL
                                       pim.TenantCache (one row per kind).

      Read-PimTenantListCache       -> returns hashtable of the 4 cached
                                       lists for the UI (no live calls).

    Cache document format is stable:

        { "refreshedUtc": "<iso>", "items": [ ... ] }

    The cache kinds:

      entra-roles          items: { id, displayName, description, isBuiltIn,
                                    rolePermissions: [
                                        { allowedResourceActions, excludedResourceActions,
                                          allowedDataActions,    excludedDataActions } ] }
      aus                  items: { id, displayName, description }
      pim-groups           items: { id, displayName, description }
      azure-scopes         items: { id, displayName, type, scopePath }

    The entra-roles `rolePermissions` field powers the per-role permission
    drill-down in the Manager Graph tab (Roadmap #2 / #25 -- v2.2.0). It is
    persisted as-is from Graph; field-shape per Graph docs for the
    `unifiedRoleDefinition` resource type.

    Connection contract: reuses the engine globals so no browser auth flow
    is ever triggered. Required globals (populated by
    Initialize-PlatformAutomationFramework or the customer's own bootstrap):

      $global:HighPriv_Modern_ApplicationID_Azure
      $global:HighPriv_Modern_CertificateThumbprint_Azure
      $global:AzureTenantID   (or $global:AzureTenantId)

    Refuses with a clear error if any of those is missing. Never falls back
    to interactive Connect-MgGraph / Connect-AzAccount -- this is an
    admin-side automation tool, not an interactive sign-in surface.

.NOTES
    Solution     : PIM4EntraPS
    Developed by : Morten Knudsen, Microsoft MVP
#>
#Requires -Version 5.1

# ---------------------------------------------------------------------------
# Cache store -- SQL pim.TenantCache (one row per kind)
# ---------------------------------------------------------------------------
# PIM v2 is SQL-only (2026-09-13). The caches used to be JSON files under
# tools/pim-manager/cache/<instance>/<kind>.json -- lost on every hosted revision roll and
# invisible to a scheduler running in another container. They are now rows in pim.TenantCache
# (Set-/Get-PimSqlTenantCache, PIM-SqlStore.ps1). The database IS the instance, so per-tenant
# isolation holds without an instance folder.
# Without a store (offline tests, a bare dot-source) the entries live in this process's memory
# only, and a write SAYS so -- it is never presented as persistence.
# 'active-assignments' (§70.1b option 2): { refreshedUtc; rows; counts; surfaceErrors; partial; ok; error; durationMs;
# source; correlationId } -- written by the scheduler job 'active-assignments-snapshot', read by the Manager's
# GET /api/active-assignments. See engine/_shared/PIM-ActiveAssignments.ps1.
# REQ 100.114 (2): since the table form the stored document is { rowStore = 'table'; snapshotId; rowCount; refreshedUtc;
# counts; ... } WITHOUT rows -- the rows are in pim.ActiveAssignmentRows (PIM-SqlStore.ps1). Get-PimTenantCacheEntry
# attaches them (same shape as before) unless -HeaderOnly. The one-document form of earlier versions is still read as is.
# 'drift' (Drift page, 2026-09-14): { refreshedUtc; durationSeconds; total; counts; scopesFailed; ok; scopes[...] } -- written
# by the scheduler job 'drift-snapshot', read by GET /api/drift. See engine/_shared/PIM-DriftSnapshot.ps1.
# 'coverage-report' (REQ-I + REQ-U, Coverage & gaps page): { computedUtc; ok; counts; sources[]; rows[]; ... } -- written by the
# scheduler job 'coverage', read by GET /api/coverage. See engine/coverage/PIM-Coverage.ps1.
# 'workload-roles:defender' / 'workload-roles:intune' (REQ-U wave 2): { read; reason; readUtc; roles:[{ name; id; isBuiltIn; actions? }] }
# -- written by the scheduler jobs 'discovery-defender' / 'discovery-intune' (engine/_shared/PIM-WorkloadRoles.ps1), read by
# the Coverage page. read=false = NOT CHECKED (with its reason), never an empty catalog.
# 'workload-actions:defender' (REQ-U wave 2): { read; reason; readUtc; actions:[{ id; name; description }] } -- Microsoft's Defender
# XDR permission catalog (beta resourceNamespaces?$expand=resourceActions), written by 'discovery-defender'.
# 'tenant-domains' (REQ-T): { refreshedUtc; domains:[{ id; isDefault; isInitial }] } -- this tenant's verified domains,
# written/read by Get-PimManagerTenantDomains for the "Admin account domain" setting.
# 🪤 THIS LIST IS AN ALLOW-LIST, AND AN UNLISTED KIND FAILS SILENTLY. Set-/Get-PimTenantCacheEntry validate
#    -Kind against it, so a kind that is missing here makes BOTH calls throw -- and every caller wraps them in a
#    best-effort try/catch, because a cache is a convenience. Measured 2026-09-20: 'tenant-domains' was never
#    added when REQ-T shipped, so the domain cache was dead in both directions and the Settings dropdown had
#    nothing to offer whenever the live Graph read was unavailable. ADD THE KIND IN THE SAME EDIT AS THE CACHE CALL.
# WEB-GRAPH-MIN-1 (3.0.69, owner 2026-11-09): 'admin-tap-state', 'demo-group', 'pim-app-registrations', 'workload-roles',
# 'pim-identities' (the recorded directory answers) and 'admin-import-reads' are written by the ENGINE's tenant-cache job
# (engine/_shared/PIM-EngineDirectoryFacts.ps1) and only READ by the web app, which makes no Graph call of its own beyond the
# pickers. 'tenant-org' + 'tenant-domains' are written by the same job now (the web app no longer reads Graph for them).
$script:PimTenantCacheKinds = @('admin-tap-state','demo-group','pim-app-registrations','workload-roles','pim-identities','admin-import-reads','access-reviews','entra-roles','aus','pim-groups','azure-scopes','azure-rbac-roles','auth-methods','auth-methods-state','pim-activity','pim-activity-watch','tenant-org','active-assignments','drift','coverage-report','target-check','workload-roles:defender','workload-roles:intune','workload-actions:defender','tenant-domains','powerbi-workspaces','ad-servers','managed-live','mgmt-report','department-groups')   # pim-activity-watch: STALE-YOUNG-1, since when each group is watched; auth-methods-state: AUTH-NOT-KNOWN-1, how the last read of the sign-in methods went; department-groups: GRAPH-PICKER, the Entra groups a department import asked for (the engine reads them); access-reviews: AR-ENGINE-1 (3.0.71), the access reviews the ENGINE read (Get-PimEngineAccessReviewsFact, Pro); mgmt-report: MGMT-REPORT, the latest monthly management report (.pptx) + the figure history its trends use; managed-live: the live assignments the engine matched to a definition (drift read; Review current delegations, 2026-10-07); powerbi-workspaces: REQ-DISC-2 (the discovery-powerbi job); ad-servers: §80.2 server onboarding (written by the hybrid worker)
$script:PimTenantCacheMem   = @{}
$script:PimTenantCacheReadErrors = @{}   # REQ 100.112: kind -> why its last read failed (Get-PimTenantCacheReadError)

# WEB-GRAPH-MIN-1: the engine's directory-fact readers + the web app's cache-only replay (one file, both halves).
$__pimEdfLib = Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-EngineDirectoryFacts.ps1'
if (Test-Path -LiteralPath $__pimEdfLib) { . $__pimEdfLib }
# AR-ENGINE-1 (3.0.71, RIGHTS-1 B): the access-review reader (Pro -- loaded only when present). The engine records the
# reviews (kind 'access-reviews'); the web app builds its views from that record and holds no AccessReview right.
$__pimArLib = Join-Path $PSScriptRoot '..\..\engine\access-reviews\PIM-AccessReviews.ps1'
if (-not (Get-Command Get-PimEngineAccessReviewsFact -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $__pimArLib)) { . $__pimArLib }
# GRAPH-PICKER (framework SECURE-WEB-1, owner 2026-11-16): the directory the web app reads (pim.DirectoryPrincipal) -- the
# engine's scoped collect + the targeted lookups the web asks for (Invoke-PimTenantListRefresh below; both halves, one file).
$__pimDirPLib = Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-DirectoryPrincipals.ps1'
if (-not (Get-Command Invoke-PimDirectoryLookupQueue -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $__pimDirPLib)) { . $__pimDirPLib }

function Get-PimTenantCacheStoreCs {
    # The store connection string, or $null when this process has no store.
    if ("$($script:PimSqlCs)".Trim()) { return "$($script:PimSqlCs)" }
    if ("$($global:PIM_SqlConnectionString)".Trim()) { return "$($global:PIM_SqlConnectionString)" }
    if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) {
        try { $cs = Get-PimSqlSettingsConnectionString; if ("$cs".Trim()) { return "$cs" } } catch { }
    }
    return $null
}

function Set-PimTenantCacheEntry {
    # Persist one cache kind (the whole document). Returns 'sql:pim.TenantCache/<kind>' or 'memory:<kind>'.
    param(
        [Parameter(Mandatory)][ValidateScript({ $script:PimTenantCacheKinds -contains $_ })][string]$Kind,
        [AllowNull()][object]$Value,
        # 100.31 SNAPSHOT-OOM: a document the caller already serialised (one compact string) -- stored as is.
        [AllowNull()][string]$ValueJson = $null
    )
    $hasJson = $PSBoundParameters.ContainsKey('ValueJson')
    if (-not $hasJson -and -not $PSBoundParameters.ContainsKey('Value')) { throw 'Set-PimTenantCacheEntry: pass -Value or -ValueJson' }
    $cs = Get-PimTenantCacheStoreCs
    if ($cs -and (Get-Command Set-PimSqlTenantCache -ErrorAction SilentlyContinue)) {
        if ($hasJson) {
            if ((Get-Command Set-PimSqlTenantCache).Parameters.ContainsKey('ValueJson')) { Set-PimSqlTenantCache -ConnectionString $cs -Kind $Kind -ValueJson $ValueJson }
            else { Set-PimSqlTenantCache -ConnectionString $cs -Kind $Kind -Value $(if ("$ValueJson" -ne '') { $ValueJson | ConvertFrom-Json } else { $null }) }
        } else {
            Set-PimSqlTenantCache -ConnectionString $cs -Kind $Kind -Value $Value
        }
        return "sql:pim.TenantCache/$Kind"
    }
    $script:PimTenantCacheMem[$Kind] = $(if ($hasJson) { $ValueJson } else { ($Value | ConvertTo-Json -Depth 12 -Compress) })
    Write-Warning ("  [tenant-cache] '{0}' kept in this process only -- no SQL store is configured (PIM v2 is SQL-only)" -f $Kind)
    return "memory:$Kind"
}

function Get-PimTenantCacheEntry {
    # One cache kind, parsed; $null when absent. Never throws (a cache is a convenience, not a gate).
    param([Parameter(Mandatory)][ValidateScript({ $script:PimTenantCacheKinds -contains $_ })][string]$Kind,
          # REQ 100.114 (2): 'active-assignments' in the TABLE form is a small header (rowStore = 'table') whose rows are
          # in pim.ActiveAssignmentRows. By default the rows are read and attached, so every reader of the whole set gets
          # the shape it always got; -HeaderOnly returns the header alone (the paged endpoint asks the table itself).
          [switch]$HeaderOnly)
    # REQ 100.112: $null means "absent" OR "could not be read" -- the reason of a FAILED read is kept per kind
    # (Get-PimTenantCacheReadError), so a caller can tell the two apart instead of treating a failure as "nothing stored".
    if ($null -eq $script:PimTenantCacheReadErrors) { $script:PimTenantCacheReadErrors = @{} }
    $script:PimTenantCacheReadErrors.Remove($Kind)
    # C5 (3.1.108): inside the Manager's commit validation gate ONE read per kind (the validator asks for some kinds two or
    # three times). The memo exists only while the gate runs ($null otherwise); a FAILED read is never kept.
    $memo = $script:PimTenantCacheGateMemo
    $memoKey = "$Kind|$([bool]$HeaderOnly)"
    if ($memo -is [hashtable] -and $memo.ContainsKey($memoKey)) { return $memo[$memoKey].value }
    $cs = Get-PimTenantCacheStoreCs
    if ($cs -and (Get-Command Get-PimSqlTenantCache -ErrorAction SilentlyContinue)) {
        try {
            $e = Get-PimSqlTenantCache -ConnectionString $cs -Kind $Kind
            if ($Kind -eq 'active-assignments' -and -not $HeaderOnly -and $null -ne $e -and $e.PSObject.Properties['rowStore'] -and "$($e.rowStore)" -eq 'table') {
                # the rows of that generation, or a FAILED read with its reason -- never a header passed off as an empty snapshot
                if (-not (Get-Command Expand-PimSqlActiveAssignmentsEntry -ErrorAction SilentlyContinue)) { throw 'the reader of the stored active-assignment rows is not loaded in this process' }
                $e = Expand-PimSqlActiveAssignmentsEntry -ConnectionString $cs -Entry $e
            }
            if ($memo -is [hashtable]) { $memo[$memoKey] = @{ value = $e } }
            return $e
        }
        catch {
            $script:PimTenantCacheReadErrors[$Kind] = "$($_.Exception.Message)"
            Write-Warning ("  [tenant-cache] SQL read of '{0}' failed: {1}" -f $Kind, $_.Exception.Message); return $null
        }
    }
    if ($script:PimTenantCacheMem.ContainsKey($Kind)) {
        try { return ($script:PimTenantCacheMem[$Kind] | ConvertFrom-Json) } catch { $script:PimTenantCacheReadErrors[$Kind] = "$($_.Exception.Message)"; return $null }
    }
    return $null
}

function Get-PimTenantCacheReadError {
    # REQ 100.112: why the LAST Get-PimTenantCacheEntry of this kind returned $null; '' when it did not fail (the kind was
    # read, or nothing is stored). Never throws.
    param([Parameter(Mandatory)][string]$Kind)
    if ($null -eq $script:PimTenantCacheReadErrors) { return '' }
    if ($script:PimTenantCacheReadErrors.ContainsKey($Kind)) { return "$($script:PimTenantCacheReadErrors[$Kind])" }
    return ''
}

function Get-PimTenantCacheStamps {
    # REQ 100.112: is a kind stored, and when was it written -- WITHOUT reading its document. Never throws.
    # Returns { ok; error; stamps = @{ kind = UTC text } }; a kind that is not stored is ABSENT from stamps. ok=$false =
    # the store could not be asked (then "absent" proves nothing).
    param([Parameter(Mandatory)][string[]]$Kinds)
    $out = @{}
    $cs = Get-PimTenantCacheStoreCs
    if ($cs -and (Get-Command Get-PimSqlTenantCache -ErrorAction SilentlyContinue)) {
        if (-not (Get-Command Get-PimSqlTenantCacheStamps -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ok = $false; error = 'the store reader for cache stamps is not loaded in this process'; stamps = $out }
        }
        try {
            $got = Get-PimSqlTenantCacheStamps -ConnectionString $cs -Kinds $Kinds
            if ($got -is [System.Collections.IDictionary]) { foreach ($k in @($got.Keys)) { $out["$k"] = "$($got[$k])" } }
            return [pscustomobject]@{ ok = $true; error = ''; stamps = $out }
        } catch {
            return [pscustomobject]@{ ok = $false; error = "$($_.Exception.Message)"; stamps = $out }
        }
    }
    foreach ($k in @($Kinds)) {
        if ($script:PimTenantCacheMem.ContainsKey("$k")) {
            $m = [regex]::Match("$($script:PimTenantCacheMem["$k"])", '"refreshedUtc"\s*:\s*"([^"]*)"')
            $out["$k"] = $(if ($m.Success) { $m.Groups[1].Value } else { '' })
        }
    }
    return [pscustomobject]@{ ok = $true; error = ''; stamps = $out }
}

function Get-PimTenantCacheDocStamp {
    # TRUST-1 round 4: what a job saw of its stored document when it STARTED (one JSON value, e.g. '$.refreshedUtc').
    # { known; exists; value; error } -- known = $false when this process cannot ask (no SQL store / the reader not loaded): the
    # writes below then fall back to the plain write. A failed read = known $false + error (the caller treats it as unreadable).
    param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Path)
    $cs = Get-PimTenantCacheStoreCs
    if (-not $cs -or -not (Get-Command Get-PimSqlTenantCacheDocStamp -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ known = $false; exists = $false; value = ''; error = '' } }
    try { $s = Get-PimSqlTenantCacheDocStamp -ConnectionString $cs -Kind $Kind -Path $Path; return [pscustomobject]@{ known = $true; exists = [bool]$s.exists; value = "$($s.value)"; error = '' } }
    catch { return [pscustomobject]@{ known = $false; exists = $false; value = ''; error = "$($_.Exception.Message)" } }
}

function Set-PimTenantCacheEntryIfUnchanged {
    # TRUST-1 round 4 item 1 (second guard): store -Value only over the document the run STARTED with (-Start from
    # Get-PimTenantCacheDocStamp); a newer one stored meanwhile is kept. -Start unknown / no SQL compare-and-set in this
    # process = the plain write (as before). Returns { stored; newer; where }. A store error THROWS.
    param([Parameter(Mandatory)][ValidateScript({ $script:PimTenantCacheKinds -contains $_ })][string]$Kind, [AllowNull()][object]$Value,
          [Parameter(Mandatory)][string]$Path, [AllowNull()][object]$Start = $null)
    $cs = Get-PimTenantCacheStoreCs
    if ($null -eq $Start -or -not [bool]$Start.known -or -not $cs -or -not (Get-Command Set-PimSqlTenantCacheIfUnchanged -ErrorAction SilentlyContinue)) {
        $w = Set-PimTenantCacheEntry -Kind $Kind -Value $Value
        return [pscustomobject]@{ stored = $true; newer = $false; where = "$w" }
    }
    $json = $Value | ConvertTo-Json -Depth 12 -Compress
    $n = Set-PimSqlTenantCacheIfUnchanged -ConnectionString $cs -Kind $Kind -ValueJson $json -Path $Path -StartExists ([bool]$Start.exists) -StartValue "$($Start.value)"
    if ([int]$n -le 0) { return [pscustomobject]@{ stored = $false; newer = $true; where = '' } }
    return [pscustomobject]@{ stored = $true; newer = $false; where = "sql:pim.TenantCache/$Kind" }
}

function Set-PimTenantCacheLastRun {
    # TRUST-1 round 4 items 6 + 12: 'lastRun' on the stored document the run STARTED with (Set-PimSqlTenantCacheLastRun); the
    # document is otherwise kept. Returns the rows marked; -1 = this process cannot mark (no SQL store / the writer not loaded).
    # Round 5 G3: a process WITHOUT a SQL store (the in-memory store of a test / a dev run, no concurrent writer) marks the stored
    # document with a plain read + write, so the kept document still carries the failure -- and its stale mark (one fix request).
    param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Path, [AllowNull()][object]$Start = $null, [Parameter(Mandatory)][object]$LastRun)
    $cs = Get-PimTenantCacheStoreCs
    if (-not $cs -or -not (Get-Command Set-PimSqlTenantCacheLastRun -ErrorAction SilentlyContinue)) {
        if ($cs) { return -1 }
        $d = Get-PimTenantCacheEntry -Kind $Kind
        if ($null -eq $d) { return 0 }
        $d | Add-Member -NotePropertyName 'lastRun' -NotePropertyValue (($LastRun | ConvertTo-Json -Depth 6 -Compress) | ConvertFrom-Json) -Force
        [void](Set-PimTenantCacheEntry -Kind $Kind -Value $d)
        return 1
    }
    if ($null -eq $Start -or -not [bool]$Start.known) { return -1 }
    return [int](Set-PimSqlTenantCacheLastRun -ConnectionString $cs -Kind $Kind -LastRunJson ($LastRun | ConvertTo-Json -Depth 6 -Compress) -Path $Path -StartValue "$($Start.value)")
}

function Get-PimTenantCacheChangeStamp {
    # TRUST-1 (review finding 4): when a kind's row last CHANGED (pim.TenantCache.UpdatedUtc) -- also when only its document
    # changed and its RefreshedUtc ("as of") did not, e.g. the active-assignments header's lastRun mark. '' when it cannot
    # be read (no SQL store, no row, a failed read): the caller then keys on RefreshedUtc alone, as before. Never throws.
    param([Parameter(Mandatory)][string]$Kind)
    try {
        $cs = Get-PimTenantCacheStoreCs
        if (-not $cs -or -not (Get-Command Invoke-PimSqlScalar -ErrorAction SilentlyContinue)) { return '' }
        $v = Invoke-PimSqlScalar -ConnectionString $cs -Sql 'SELECT CONVERT(nvarchar(40), UpdatedUtc, 126) FROM pim.TenantCache WHERE Kind = @k' -Parameters @{ k = $Kind }
        if ($null -eq $v -or $v -is [System.DBNull]) { return '' }
        return "$v".Trim()
    } catch { return '' }
}

function Write-PimTenantCache {
    param(
        [Parameter(Mandatory)][string]$Kind,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Items
    )
    $body = [ordered]@{
        refreshedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        items        = @($Items)
    }
    return (Set-PimTenantCacheEntry -Kind $Kind -Value $body)
}

function Read-PimTenantListCache {
    # Returns hashtable: @{ entraRoles=@{refreshedUtc;items}; aus=@{...}; pimGroups=@{...}; azureScopes=@{...} }
    # A kind never written yields a $null entry -- UI must tolerate.
    $out = [ordered]@{}
    $kinds = @(
        @{ kind = 'entra-roles';      key = 'entraRoles' },
        @{ kind = 'aus';              key = 'aus' },
        @{ kind = 'pim-groups';       key = 'pimGroups' },
        @{ kind = 'azure-scopes';     key = 'azureScopes' },
        @{ kind = 'azure-rbac-roles'; key = 'azureRbacRoles' }
    )
    foreach ($k in $kinds) {
        $parsed = $null
        try { $parsed = Get-PimTenantCacheEntry -Kind $k.kind } catch { $parsed = $null }
        if ($null -ne $parsed) {
            $out[$k.key] = @{
                refreshedUtc = $parsed.refreshedUtc
                items        = @($parsed.items)
            }
        } else {
            $out[$k.key] = $null
        }
    }
    return $out
}

# ---------------------------------------------------------------------------
# Connection / dependency helpers
# ---------------------------------------------------------------------------

function Test-PimRestTenantAuthAvailable {
    # True when PIM-Rest.ps1 can mint an app-only token with NO PowerShell module:
    #   * a managed identity is present (App Service / Functions / IMDS), OR
    #   * the engine SPN client id + cert thumbprint are configured (never a secret, IDENTITY-TIERS-1).
    # This is the hosted-container path (no Graph/Az SDK).
    if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { return $false }
    if ($env:IDENTITY_ENDPOINT -or $env:MSI_ENDPOINT -or $global:PIM_UseManagedIdentity) { return $true }
    $cid = if ($global:PIM_ClientId) { $global:PIM_ClientId } else { $global:HighPriv_Modern_ApplicationID_Azure }
    if (-not $cid) { return $false }
    # IDENTITY-TIERS-1 / SUPPORT-APP-1 (3.1.91): a certificate only -- the Manager never signs in with a client secret.
    $hasCred = $global:PIM_CertThumbprint -or $global:HighPriv_Modern_CertificateThumbprint_Azure
    return [bool]$hasCred
}

function Assert-PimTenantConnectionContext {
    # Verify a usable tenant connection context. §100.42 (owner 2026-10-09: "modern single connect only"): the ONE
    # connect path is PIM-Rest.ps1's token client -- a managed identity, or the engine SPN client id + certificate
    # (never a client secret: the runtime refuses one, IDENTITY-TIERS-1 / SUPPORT-APP-1). No Graph/Az SDK context is consulted any more.
    # Never falls back to interactive sign-in.
    $tenantId = $null
    if     ($global:AzureTenantID) { $tenantId = $global:AzureTenantID }
    elseif ($global:AzureTenantId) { $tenantId = $global:AzureTenantId }
    elseif ($global:PIM_TenantId)  { $tenantId = $global:PIM_TenantId }
    elseif ($env:PIM_TenantId)     { $tenantId = $env:PIM_TenantId }

    # REST app-only (hosted container / module-less). A managed identity
    # supplies its own tenant in the token, so PIM_TenantId is optional with MI.
    if (Test-PimRestTenantAuthAvailable) {
        if ($tenantId) { return $tenantId }
        if ($env:IDENTITY_ENDPOINT -or $env:MSI_ENDPOINT -or $global:PIM_UseManagedIdentity) { return '' }  # MI: token carries the tenant
        throw "PIM Manager tenant access (REST): a credential is present but the tenant id is not. Set PIM_TenantId (app setting / `$global:PIM_TenantId)."
    }

    $missing = New-Object System.Collections.ArrayList
    if (-not $global:HighPriv_Modern_ApplicationID_Azure) { [void]$missing.Add('$global:HighPriv_Modern_ApplicationID_Azure (or PIM_ClientId)') }
    if (-not $global:HighPriv_Modern_CertificateThumbprint_Azure) {
        [void]$missing.Add('$global:HighPriv_Modern_CertificateThumbprint_Azure (or PIM_CertThumbprint / a managed identity -- never a client secret)')
    }
    if (-not $tenantId) { [void]$missing.Add('$global:AzureTenantID (or PIM_TenantId)') }
    if ($missing.Count -gt 0) {
        $missingList = $missing -join ', '
        throw "PIM Manager tenant access requires the engine SPN context (or a managed identity). Missing: $missingList. Hosted: set PIM_ClientId + PIM_CertThumbprint + PIM_TenantId app settings, or assign the container a managed identity with the needed Graph/ARM permissions. Local: set the same PIM_* globals (PIM-Rest.ps1 is the only connect path)."
    }
    return $tenantId
}

# ---------------------------------------------------------------------------
# Graph paging helper (REST, PIM-Rest.ps1)
# ---------------------------------------------------------------------------

function Invoke-PimGraphGetAll {
    # Pages through a Graph collection URL through PIM-Rest.ps1's Invoke-PimGraph (it mints the app-only token from
    # PIM_* / MI and aggregates @odata.nextLink). §100.42: REST is the only path -- no Invoke-MgGraphRequest fallback.
    param([Parameter(Mandatory)][string]$Uri)
    if (-not (Get-Command Invoke-PimGraph -ErrorAction SilentlyContinue)) { throw 'Invoke-PimGraphGetAll: Invoke-PimGraph (PIM-Rest.ps1) is not loaded.' }
    return ,@(Invoke-PimGraph -Path $Uri -All)
}

# ---------------------------------------------------------------------------
# Per-list fetchers
# ---------------------------------------------------------------------------

function Get-PimEntraRolesFromTenant {
    # rolePermissions is required by the Manager's per-role permission drill-down
    # (Roadmap #2 / #25). Graph returns it by default on roleDefinitions, but we
    # ask for it explicitly so the $select projection doesn't strip it.
    $rows = Invoke-PimGraphGetAll -Uri 'https://graph.microsoft.com/beta/roleManagement/directory/roleDefinitions?$select=id,displayName,description,isBuiltIn,rolePermissions'
    $items = foreach ($r in $rows) {
        # Normalize rolePermissions into a plain array of ordered hashtables so
        # ConvertTo-Json -Depth 10 produces stable, friendly JSON regardless of
        # whether Graph returned PSCustomObject or hashtable.
        $perms = New-Object System.Collections.ArrayList
        if ($r.rolePermissions) {
            foreach ($p in @($r.rolePermissions)) {
                [void]$perms.Add([ordered]@{
                    allowedResourceActions  = @(if ($p.allowedResourceActions)  { $p.allowedResourceActions  } else { @() })
                    excludedResourceActions = @(if ($p.excludedResourceActions) { $p.excludedResourceActions } else { @() })
                    allowedDataActions      = @(if ($p.allowedDataActions)      { $p.allowedDataActions      } else { @() })
                    excludedDataActions     = @(if ($p.excludedDataActions)     { $p.excludedDataActions     } else { @() })
                })
            }
        }
        [ordered]@{
            id              = "$($r.id)"
            displayName     = "$($r.displayName)"
            description     = "$($r.description)"
            isBuiltIn       = [bool]$r.isBuiltIn
            rolePermissions = @($perms)
        }
    }
    return ,@($items | Sort-Object { $_.displayName })
}

function Get-PimAdministrativeUnitsFromTenant {
    $rows = Invoke-PimGraphGetAll -Uri 'https://graph.microsoft.com/beta/directory/administrativeUnits?$select=id,displayName,description'
    $items = foreach ($r in $rows) {
        [ordered]@{
            id          = "$($r.id)"
            displayName = "$($r.displayName)"
            description = "$($r.description)"
        }
    }
    return ,@($items | Sort-Object { $_.displayName })
}

function Get-PimTenantSyncGroupPrefix {
    # BUG-209 (ss33.28): the PIM-group prefix comes from the naming convention (PimGroupPattern, the literal
    # text before the first {Token}), not a hard-coded 'PIM-' -- a tenant whose convention names groups
    # 'GRP-PIM-{Role}' had an EMPTY group cache. Same rule as Get-PimActiveAssignmentsGroupPrefix / the
    # engine; a prefix shorter than 3 characters is ignored (it would list the whole directory).
    $pfx = 'PIM-'
    try {
        $pat = $null
        if ($global:PIM_NamingConventions -and $global:PIM_NamingConventions.PimGroupPattern) { $pat = "$($global:PIM_NamingConventions.PimGroupPattern)" }
        elseif (Get-Command Get-PimNamingConvention -ErrorAction SilentlyContinue) { $c = Get-PimNamingConvention; if ($c -and $c.PimGroupPattern) { $pat = "$($c.PimGroupPattern)" } }
        if ($pat) {
            $p = if (Get-Command Get-PimNamePrefix -ErrorAction SilentlyContinue) { Get-PimNamePrefix -Pattern $pat }
                 else { $i = $pat.IndexOf('{'); if ($i -lt 0) { $pat } else { $pat.Substring(0, $i) } }
            if ($p -and "$p".Length -ge 3) { $pfx = "$p" }
        }
    } catch { }
    return $pfx
}

function Get-PimGroupsFromTenant {
    # Graph filter syntax for startswith requires the property to be filterable;
    # displayName is. Top 999 is the API max per page; paging handles the rest.
    $pfx = (Get-PimTenantSyncGroupPrefix) -replace "'", "''"
    $uri = 'https://graph.microsoft.com/beta/groups?$filter=' +
           [uri]::EscapeDataString("startswith(displayName,'$pfx')") +
           '&$select=id,displayName,description&$top=999'
    $rows = Invoke-PimGraphGetAll -Uri $uri
    $items = foreach ($r in $rows) {
        [ordered]@{
            id          = "$($r.id)"
            displayName = "$($r.displayName)"
            description = "$($r.description)"
        }
    }
    return ,@($items | Sort-Object { $_.displayName })
}

# §79.17 -- the management-group TREE, so the Create wizard can derive the level Lx from the CAF layer a scope sits in
# (Tenant Root Group = L3, one level per layer below it). PURE: walks the answer of
#   GET /providers/Microsoft.Management/managementGroups/{root}?$expand=children&$recurse=true
# and returns @{ '<scope path, lower case>' = '<parent scope path>' } for every management group and subscription in
# it; the root itself maps to ''.
function ConvertFrom-PimMgTree {
    param([object]$Root)
    $map = @{}
    if (-not $Root -or -not "$($Root.id)".Trim()) { return $map }
    $map["$($Root.id)".ToLowerInvariant()] = ''
    $stack = New-Object System.Collections.Stack
    $stack.Push($Root)
    while ($stack.Count) {
        $n = $stack.Pop()
        $kids = if ($n.PSObject.Properties['properties'] -and $n.properties -and $n.properties.PSObject.Properties['children']) { @($n.properties.children) } else { @() }
        foreach ($c in $kids) {
            if (-not $c -or -not "$($c.id)".Trim()) { continue }
            $map["$($c.id)".ToLowerInvariant()] = "$($n.id)"
            # a child of the recursive expand carries its own children directly (no nested 'properties')
            $cc = if ($c.PSObject.Properties['children']) { @($c.children) } else { @() }
            if ($cc.Count) { $stack.Push([pscustomobject]@{ id = "$($c.id)"; properties = [pscustomobject]@{ children = $cc } }) }
        }
    }
    $map
}

# Stamps parentId on each azure-scopes item from the tree ('' = the Tenant Root Group). A tree that cannot be read
# (no read on the root management group) leaves the items as they were: the wizard then falls back to the role rule
# and says so.
function Add-PimAzureScopeParents {
    param([System.Collections.IList]$Items)
    if (-not $Items -or -not (Get-Command Invoke-PimArm -ErrorAction SilentlyContinue)) { return }
    $root = $null
    foreach ($i in $Items) { if ("$($i.type)" -eq 'managementGroup' -and $i.Contains('isRoot') -and $i.isRoot) { $root = $i; break } }
    if (-not $root) { return }
    try {
        $tree = Invoke-PimArm -Method GET -Path ("$($root.id)" + '?$expand=children&$recurse=true') -ApiVersion '2020-05-01'
        $map = ConvertFrom-PimMgTree -Root $tree
    } catch { Write-Warning ("  ARM management-group tree read failed (levels fall back to the role rule): {0}" -f $_.Exception.Message); return }
    foreach ($i in $Items) {
        $k = "$($i.scopePath)".ToLowerInvariant()
        if ($map.ContainsKey($k)) { $i['parentId'] = $map[$k] }
    }
}

function Get-PimAzureScopesFromTenant {
    # Returns subscriptions + management groups + their full ARM scope paths, over ARM REST (PIM-Rest.ps1's
    # Invoke-PimArm). §100.42: REST is the only path -- the Az-module fallbacks (Get-AzManagementGroup, Search-AzGraph,
    # Get-AzSubscription) are gone.
    $items = New-Object System.Collections.ArrayList
    if (-not (Get-Command Invoke-PimArm -ErrorAction SilentlyContinue)) {
        Write-Warning '  Azure scopes: the ARM REST client (Invoke-PimArm, PIM-Rest.ps1) is not loaded -- no scopes listed.'
        Add-PimAzureScopeParents -Items $items   # §79.17
        return ,@($items)
    }
    # Management groups: GET /providers/Microsoft.Management/managementGroups
    try {
        foreach ($m in @(Invoke-PimArm -Path '/providers/Microsoft.Management/managementGroups' -ApiVersion '2020-05-01' -All)) {
            [void]$items.Add([ordered]@{
                id          = "$($m.id)"
                displayName = "$($m.properties.displayName)"
                type        = 'managementGroup'
                scopePath   = "$($m.id)"
                isRoot      = ("$($m.name)" -and "$($m.name)" -eq "$($m.properties.tenantId)")   # §79.17 the Tenant Root Group
            })
        }
    } catch {
        Write-Warning ("  ARM managementGroups list failed: {0}" -f $_.Exception.Message)
        if (Test-PimTenantSyncPermissionError -Message "$($_.Exception.Message)") { Add-PimTenantSyncDenied -What 'management groups: Microsoft.Management/managementGroups/read refused (403) for this identity' }
    }
    # Subscriptions: GET /subscriptions
    try {
        foreach ($s in @(Invoke-PimArm -Path '/subscriptions' -ApiVersion '2020-01-01' -All)) {
            [void]$items.Add([ordered]@{
                id          = "$($s.subscriptionId)"
                displayName = "$($s.displayName)"
                type        = 'subscription'
                scopePath   = "/subscriptions/$($s.subscriptionId)"
            })
        }
    } catch {
        Write-Warning ("  ARM subscriptions list failed: {0}" -f $_.Exception.Message)
        if (Test-PimTenantSyncPermissionError -Message "$($_.Exception.Message)") { Add-PimTenantSyncDenied -What 'subscriptions: list refused (403) for this identity' }
    }
    Add-PimAzureScopeParents -Items $items   # §79.17
    return ,@($items)
}

function Get-PimAzureRbacRolesFromTenant {
    # Azure RBAC role DEFINITIONS (Owner, Contributor, Reader, custom roles...)
    # for the Azure permission-group pickers -- so operators select role names
    # instead of typing them (spelling errors in AzScopePermission silently
    # break the engine's role assignment).
    $items = New-Object System.Collections.ArrayList
    # §100.42: ARM REST only (the Az.Resources Get-AzRoleDefinition fallback is gone).
    if (-not (Get-Command Invoke-PimArm -ErrorAction SilentlyContinue)) {
        Write-Warning '  Azure RBAC roles: the ARM REST client (Invoke-PimArm, PIM-Rest.ps1) is not loaded -- no roles listed.'
        return ,@($items)
    }
    # ARM REST: roleDefinitions are queried at a scope; built-in roles are
    # identical tenant-wide, so list them at the first subscription scope.
    # Custom roles are scope-specific -- a full per-scope sweep is a later
    # increment; built-ins cover the common-role pickers the GUI needs.
    try {
        $sub = @(Invoke-PimArm -Path '/subscriptions' -ApiVersion '2020-01-01' -All | Select-Object -First 1)
        if ($sub.Count -gt 0) {
            $scope = "/subscriptions/$($sub[0].subscriptionId)"
            foreach ($d in @(Invoke-PimArm -Path "$scope/providers/Microsoft.Authorization/roleDefinitions" -ApiVersion '2022-04-01' -All)) {
                [void]$items.Add([ordered]@{
                    id          = "$($d.name)"
                    displayName = "$($d.properties.roleName)"
                    description = "$($d.properties.description)"
                    isCustom    = ("$($d.properties.type)" -ne 'BuiltInRole')
                })
            }
        } else {
            Write-Warning '  ARM roleDefinitions: no subscription reachable to scope the query.'
        }
    } catch { Write-Warning ("  ARM roleDefinitions list failed: {0}" -f $_.Exception.Message) }
    return ,@($items | Sort-Object { $_.displayName })
}


# ---------------------------------------------------------------------------
# BUG-192 (ss33.28) -- the two caches the validator reads and nothing WROTE.
# PIM-AUTH-001/002 read kind 'auth-methods' and PIM-STALE-003 reads 'pim-activity'; both kinds were only LISTED,
# so every environment showed a permanent "skipped" info. Both are written here now, by the tick's tenant-cache
# job. Each is OPTIONAL: a permission the engine identity does not hold (403) SKIPS the step and writes nothing,
# so the validator's own "skipped (needs <permission>)" info stays true -- it is never reported as a failure.
# Both caches are a MAP (not the { refreshedUtc; items } list shape), exactly as the validator reads them.
# ---------------------------------------------------------------------------
function Get-PimTenantSyncRows {
    # Desired rows of one entity from the store: the engine reader in the tick, the SQL reader in the Manager.
    param([Parameter(Mandatory)][string]$Entity)
    if (Get-Command Get-PimDesiredRows -ErrorAction SilentlyContinue) {
        $rows = @(Get-PimDesiredRows -Entity $Entity)
        # An unresolved read is NOT "no rows": writing an empty map would make every admin read as "no methods".
        if (($global:PIM_DesiredResolved -is [hashtable]) -and $global:PIM_DesiredResolved.ContainsKey($Entity) -and -not [bool]$global:PIM_DesiredResolved[$Entity]) {
            throw "'$Entity' could not be read from the store -- nothing is cached rather than an empty list"
        }
        return $rows
    }
    $cs = Get-PimTenantCacheStoreCs
    if ($cs -and (Get-Command Get-PimSqlRows -ErrorAction SilentlyContinue)) { return @(Get-PimSqlRows -ConnectionString $cs -Entity $Entity) }
    throw "no desired-state reader is loaded -- '$Entity' cannot be read"
}

function Test-PimTenantSyncPermissionError {
    param([string]$Message)
    # + AuthorizationFailed: ARM's 403 code (MANAGER-REFRESH-DEGRADES-CACHE).
    return ("$Message" -match '(?i)\b403\b|Forbidden|Authorization_RequestDenied|AuthorizationFailed|Insufficient privileges|PermissionScopeNotGranted')
}

# MANAGER-REFRESH-DEGRADES-CACHE (owner 2026-10-27, internal: "why are we suddenly getting perm error"): a refresh started in
# the Manager read with the Manager's identity, which has no Azure Reader at the management-group root; the management-group
# list was refused (403 AuthorizationFailed), the read went on with the subscriptions alone, and 1 Azure scope was STORED over
# the 27 the engine's own run had. A reader that is refused part of a list records it here (Add-PimTenantSyncDenied), and
# the refresh then keeps the previous, fuller list instead of writing the thinner one.
function Add-PimTenantSyncDenied {
    param([string]$What)
    if (-not ($script:PimTenantSyncDenied -is [System.Collections.IList])) { $script:PimTenantSyncDenied = New-Object System.Collections.Generic.List[string] }
    [void]$script:PimTenantSyncDenied.Add("$What")
}
function Get-PimTenantKeepPreviousReason {
    # PURE. '' = write the new list; otherwise why the previous list is kept: part of the read was REFUSED (permission) and
    # the new list is smaller than the one stored. A refused read that still found as much (or more) is written.
    param([AllowNull()][string[]]$Denied = @(), [int]$NewCount = 0, [int]$PreviousCount = -1)
    $d = @(@($Denied) | Where-Object { "$_".Trim() })
    if (-not $d.Count -or $PreviousCount -lt 0 -or $NewCount -ge $PreviousCount) { return '' }
    return ("kept previous ({0} item(s), not {1}): part of the read was refused -- {2}" -f $PreviousCount, $NewCount, ($d -join '; '))
}

function ConvertTo-PimAuthMethodName {
    # PURE. A Graph authentication method @odata.type -> the short name the validator's required/weak sets use.
    # '' for the password (it is not a second factor and would hide an sms-only admin from PIM-AUTH-002).
    param([string]$ODataType)
    switch -Regex ("$ODataType") {
        'microsoftAuthenticatorAuthenticationMethod' { return 'microsoftAuthenticator' }
        'fido2AuthenticationMethod'                  { return 'fido2' }
        'platformCredentialAuthenticationMethod'     { return 'passkey' }
        'windowsHelloForBusinessAuthenticationMethod' { return 'windowsHelloForBusiness' }
        'x509CertificateAuthenticationMethod'        { return 'certificate' }
        'phoneAuthenticationMethod'                  { return 'phone' }
        'emailAuthenticationMethod'                  { return 'email' }
        'softwareOathAuthenticationMethod'           { return 'softwareOath' }
        'temporaryAccessPassAuthenticationMethod'    { return 'temporaryAccessPass' }
        'passwordAuthenticationMethod'               { return '' }
        default { $n = ("$ODataType" -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', ''); return $n }
    }
}

function Get-PimAdminAuthMethodsFromTenant {
    # upn-lower -> @(method names) for every Entra admin row (TargetPlatform AD has no Entra methods).
    # Needs UserAuthenticationMethod.Read.All. Returns [pscustomobject] map.
    # AUTHMETHODS-1 point 3: an admin who could not be read is LEFT OUT (the check says "not checked", never "none registered") and
    # the next one is read. Five failures in a row, or nobody read at all, is not about one admin: it throws, the last list stays.
    $map = [ordered]@{}; $unread = 0; $inRow = 0
    foreach ($r in @(Get-PimTenantSyncRows -Entity 'Account-Definitions-Admins')) {
        if ($null -eq $r) { continue }
        $upn = "$($r.UserPrincipalName)".Trim(); if (-not $upn) { $upn = "$($r.UserName)".Trim() }
        if (-not $upn -or "$($r.TargetPlatform)".Trim() -ieq 'AD') { continue }
        try {
            $methods = Invoke-PimGraphGetAll -Uri ("https://graph.microsoft.com/beta/users/{0}/authentication/methods" -f [uri]::EscapeDataString($upn))   # returns ,@(...) -- not wrapped (would nest)
        } catch {
            if (Test-PimTenantSyncPermissionError -Message "$($_.Exception.Message)") { throw "PERMISSION: UserAuthenticationMethod.Read.All is not granted to the engine identity ($($_.Exception.Message))" }
            if ("$($_.Exception.Message)" -match '(?i)\b404\b|Request_ResourceNotFound|does not exist') { $inRow = 0; continue }   # not created yet -- nothing to check
            $unread++; $inRow++; $last = $_
            if ($inRow -ge 5) { throw }
            Write-Warning "  [tenant-sync] the sign-in methods of one admin could not be read, the others go on: $($_.Exception.Message)"
            continue
        }
        $inRow = 0
        $names = @($methods | ForEach-Object { ConvertTo-PimAuthMethodName -ODataType "$($_.'@odata.type')" } | Where-Object { $_ } | Sort-Object -Unique)
        $map[$upn.ToLowerInvariant()] = $names
    }
    if ($unread -and -not $map.Count) { throw $last }
    return [pscustomobject]$map
}

# The entities that DEFINE a group -- the same list as Get-PimGroupDefinitionRows (PIM-EngineProviders.ps1). Keep in step.
$script:PimTenantSyncGroupDefinitionEntities = @('PIM-Definitions-Roles', 'PIM-Definitions-Services', 'PIM-Definitions-Organization', 'PIM-Definitions-Tasks',
                                                  'PIM-Definitions-Departments', 'PIM-Definitions-Processes', 'PIM-Definitions-Projects', 'PIM-Definitions-CrossOrg')

function Get-PimTenantSyncOwnedGroups {
    <#
      BUG-192 follow-up (2.4.371). The solution-owned groups resolved to live ids, in EITHER host:
        * the tick (engine providers loaded)  -> Get-PimSolutionOwnedGroups, the engine's own resolver;
        * the Manager (no engine providers)   -> the group DEFINITION rows from the store, matched by displayName
          against the tenant's groups: one paged prefix list (the same read as the 'pim-groups' cache), then a
          direct displayName lookup for each defined group the prefix list did not contain (Department/Project/
          Cross-org groups can carry another prefix). A defined group with no live object is not created yet and
          is simply not in the set -- exactly as the engine resolver treats it.
      2.4.370 threw "the engine providers are not loaded" here, so every Manager-side refresh reported
      "1 of 7 list(s) FAILED". Returns @{ byId = @{ gid -> @{ id; name; tag } }; byTag = @{ tag -> gid }; source }.
    #>
    [CmdletBinding()] param()
    if (Get-Command Get-PimSolutionOwnedGroups -ErrorAction SilentlyContinue) {
        $o = Get-PimSolutionOwnedGroups
        if ($o.PSObject.Properties['recordUnread'] -and $o.recordUnread) { throw "$(@($o.unread)[0])" }   # not read is not "no groups"
        return [pscustomobject]@{ byId = $o.byId; byTag = $o.byTag; source = 'engine' }
    }
    $defs = [ordered]@{}   # name-lower -> @{ name; tag }
    foreach ($e in $script:PimTenantSyncGroupDefinitionEntities) {
        foreach ($r in @(Get-PimTenantSyncRows -Entity $e)) {
            if ($null -eq $r) { continue }
            $gn = "$($r.GroupName)".Trim(); if (-not $gn) { continue }   # Department OWNER rows carry no GroupName -- not groups
            $k = $gn.ToLowerInvariant(); if (-not $defs.Contains($k)) { $defs[$k] = @{ name = $gn; tag = "$($r.GroupTag)".Trim() } }
        }
    }
    $live = @{}   # name-lower -> id
    if ($defs.Count) {
        $glist = Get-PimGroupsFromTenant   # returns ,@(...) -- assign, never wrap in @() (it would NEST the list)
        foreach ($g in $glist) { $n = "$($g.displayName)".Trim().ToLowerInvariant(); if ($n -and -not $live.ContainsKey($n)) { $live[$n] = "$($g.id)" } }
    }
    $byId = @{}; $byTag = @{}
    foreach ($k in @($defs.Keys)) {
        $d = $defs[$k]; $gid = $live[$k]
        if (-not $gid) {
            $flt = [uri]::EscapeDataString(("displayName eq '{0}'" -f ($d.name -replace "'", "''")))
            $hit = Invoke-PimGraphGetAll -Uri ("https://graph.microsoft.com/beta/groups?`$filter={0}&`$select=id,displayName" -f $flt)   # assigned, not wrapped (see above)
            if (@($hit).Count) { $gid = "$(@($hit)[0].id)" }
        }
        if (-not $gid) { continue }   # not created yet -- nothing live to read activity for
        $byId[$gid] = [pscustomobject]@{ id = $gid; name = $d.name; tag = $d.tag }
        if ($d.tag) { $byTag[$d.tag.ToLowerInvariant()] = $gid }
    }
    return [pscustomobject]@{ byId = $byId; byTag = $byTag; source = 'store+graph' }
}

function Get-PimActivityWatchRules {
    <# PURE. LITERAL. STALE-YOUNG-1. gapDays: a group nobody could read for longer than this is watched from the start again.
       freshDays: a group whose last read is older than this is not judged. #>
    return @{ gapDays = 14; freshDays = 3 }
}

function New-PimActivityWatch {
    <#
      PURE. STALE-YOUNG-1: since when PIM Manager watches each group, so that a young group is never called unused (PIM-STALE-003).
        -Previous  the stored record (or $null): { groups = @( { tag; id; sinceUtc; readUtc; lastUtc } ) }
        -Present   @{ tag (lower case) = object id } of the groups that exist in Entra ID now
        -Answered  the same, only the groups whose activations were really read this time
        -Activity  tag -> latest activation, as read now
      The start is kept only for the SAME object id and without a long gap; anything else starts now. A group that gave no answer keeps
      its record as it was. The latest activation ever seen is kept, also when Microsoft does not list it any more.
    #>
    param([AllowNull()][object]$Previous, [hashtable]$Present = @{}, [hashtable]$Answered = @{}, [AllowNull()][object]$Activity, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $gap = (Get-PimActivityWatchRules).gapDays
    $old = @{}
    if ($null -ne $Previous) { foreach ($g in @($Previous.groups)) { if ($g -and "$($g.tag)") { $old["$($g.tag)".ToLowerInvariant()] = $g } } }
    $rows = foreach ($tag in @($Present.Keys | Sort-Object)) {
        $id = "$($Present[$tag])"; $o = $old["$tag"]
        if ($o -and "$($o.id)" -ne $id) { $o = $null }
        if (-not $Answered.ContainsKey($tag)) { if ($o) { $o }; continue }
        $since = $null; $last = $null
        if ($o) {
            $read = Get-PimUtcStamp $o.readUtc; $from = Get-PimUtcStamp $o.sinceUtc
            if ($null -ne $read -and $null -ne $from -and $from -le $now -and ($now - $read).TotalDays -le $gap) { $since = $from }
            $last = Get-PimUtcStamp $o.lastUtc
        }
        $seen = $null
        if ($Activity -and $Activity.PSObject.Properties["$tag"]) { $seen = Get-PimUtcStamp $Activity."$tag" }
        if ($null -ne $seen -and ($null -eq $last -or $seen -gt $last)) { $last = $seen }
        [pscustomobject][ordered]@{ tag = "$tag"; id = $id; sinceUtc = $(if ($null -ne $since) { $since } else { $now }).ToString('o'); readUtc = $now.ToString('o'); lastUtc = $(if ($null -ne $last) { $last.ToString('o') } else { '' }) }
    }
    return [pscustomobject][ordered]@{ refreshedUtc = $now.ToString('o'); groups = @($rows) }
}

function Save-PimActivityWatch {
    # STALE-YOUNG-1: written right after the group activity was read. A record that could not be READ is never overwritten: the groups then
    # are "too early to say" until the next good read. Never fails the refresh.
    param([AllowNull()][object]$Activity)
    try {
        if ($null -eq $script:PimActivityPresent) { return }
        $prev = Get-PimTenantCacheEntry -Kind 'pim-activity-watch'
        $why = if ($null -eq $prev) { Get-PimTenantCacheReadError -Kind 'pim-activity-watch' } else { '' }
        if ($why) { throw "the record so far could not be read: $why" }
        [void](Set-PimTenantCacheEntry -Kind 'pim-activity-watch' -Value (New-PimActivityWatch -Previous $prev -Present $script:PimActivityPresent -Answered $script:PimActivityAnswered -Activity $Activity))
    } catch { Write-Warning "  [tenant-sync] since when the groups are watched was not saved, so no group is called unused for now: $($_.Exception.Message)" }
}

function Get-PimGroupActivityFromTenant {
    # groupTag-lower -> the latest SELF-ACTIVATION (ISO UTC) of each solution-owned PIM group. Groups never activated
    # are simply absent (PIM-STALE-003 then reports "never activated"). One request per group
    # (GET .../group/assignmentScheduleRequests?$filter=groupId eq '<id>' -- the API REQUIRES a groupId or
    # principalId filter). Needs PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup (the engine already holds it).
    # 2.4.371: the owned-group set resolves in the Manager too (Get-PimTenantSyncOwnedGroups) -- no engine dependency.
    $script:PimActivityPresent = $null; $script:PimActivityAnswered = @{}   # STALE-YOUNG-1: which groups exist, and which really answered
    $owned = Get-PimTenantSyncOwnedGroups
    $map = [ordered]@{}
    # 2.4.540 (internal 2026-10-09, mail "too many requests"): ~377 single GETs one after another were throttled (429)
    # right after an update queued tenant-cache + drift on top of the normal jobs. Read them through /$batch (20 per
    # round-trip, paced on Retry-After, the throttled items retried as a batch) -- the active-assignments snapshot's path.
    $tagged = @($owned.byId.Keys | Where-Object { "$($owned.byId[$_].tag)".Trim() })
    $batched = @{}
    if ($tagged.Count -and (Get-Command Invoke-PimGraphBatchGet -ErrorAction SilentlyContinue)) {
        $res = Invoke-PimGraphBatchGet -Paths @($tagged | ForEach-Object { "/identityGovernance/privilegedAccess/group/assignmentScheduleRequests?`$filter=groupId eq '$_'&`$select=action,status,createdDateTime" })   # 2.4.542: NOT @(...) -- the function returns ,$results (one array); @() nested it so only slot 0 held an answer and every other group read "no answer"
        $bad = @(); $transient = 0; $svcCode = 0   # THROTTLE-TRUE-WORDS-1 (3.1.97): a 5xx answer is not called throttling
        for ($i = 0; $i -lt $tagged.Count; $i++) {
            $r = $res[$i]
            if ($r -and $r.ok) { $batched[$tagged[$i]] = @($r.items); continue }
            $msg = if ($r) { "$($r.error)" } else { 'no answer' }
            if (Test-PimTenantSyncPermissionError -Message $msg) { throw "PERMISSION: PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup is not granted to the engine identity ($msg)" }
            # 2.4.541 (internal 2026-10-09 20:37): after the batch's retries a throttled read comes back with NO answer (or
            # status 429/5xx). That is still throttling -- say so, so the refresh keeps the last list (stale) instead of failing.
            $code = if ($r) { [int]"0$($r.status)" } else { 0 }
            if (-not $r -or $msg -match '(?i)no answer' -or $code -eq 429 -or $code -ge 500) { $transient++ }
            if ($code -ge 500) { $svcCode = $code }
            $bad += "$($tagged[$i]): $msg"
        }
        $unanswered = @{}
        if ($bad.Count) {
            $what = if ($transient -ne $bad.Count) { '' } elseif ($svcCode) { "A Microsoft service did not answer (HTTP $svcCode): " } else { 'THROTTLED (HTTP 429) -- ' }
            # 2.4.543 (internal 2026-10-09, §100.44): on a busy big tenant SOME groups always stay throttled, so an
            # all-or-nothing read never refreshed. When every failure is throttling and at least one group answered: keep
            # the answered groups, and carry each unanswered group's PREVIOUS value from the cache -- the list converges a
            # little more on every run instead of never. Nothing answered, or a real error = throw as before.
            if ($transient -eq $bad.Count -and $batched.Count -gt 0) {
                foreach ($gid in $tagged) { if (-not $batched.ContainsKey($gid)) { $unanswered[$gid] = $true } }
                $script:PimActivityPartial = "{0} of {1} groups read; {2} {3} kept their previous value" -f $batched.Count, $tagged.Count, $unanswered.Count, $(if ($svcCode) { 'without an answer' } else { 'throttled' })
            } else {
                throw ("{0}{1} of {2} group activity read(s) failed: {3}" -f $what, $bad.Count, $tagged.Count, (@($bad | Select-Object -First 3) -join '; '))
            }
        } else { $script:PimActivityPartial = $null }
        if ($unanswered.Count) {
            $prev = $null; try { $prev = Get-PimTenantCacheEntry -Kind 'pim-activity' } catch { $prev = $null }
            if ($prev -is [string]) { try { $prev = $prev | ConvertFrom-Json } catch { $prev = $null } }
            foreach ($gid in @($unanswered.Keys)) {
                $k = "$($owned.byId[$gid].tag)".Trim().ToLowerInvariant()
                $pv = $null
                if ($prev -is [System.Collections.IDictionary]) { if ($prev.Contains($k)) { $pv = $prev[$k] } }
                elseif ($prev -and $prev.PSObject.Properties[$k]) { $pv = $prev.$k }
                if ("$pv") { $map[$k] = "$pv" }
            }
        }
    }
    foreach ($gid in @($owned.byId.Keys)) {
        $tag = "$($owned.byId[$gid].tag)".Trim(); if (-not $tag) { continue }
        if ($unanswered -and $unanswered.ContainsKey($gid)) { continue }   # 2.4.543: carried from the cache above, never re-read one by one
        $reqs = @()
        if ($batched.ContainsKey($gid)) { $reqs = $batched[$gid] }
        else {
            try {
                $reqs = Invoke-PimGraphGetAll -Uri ("https://graph.microsoft.com/beta/identityGovernance/privilegedAccess/group/assignmentScheduleRequests?`$filter=groupId eq '{0}'&`$select=action,status,createdDateTime" -f $gid)   # returns ,@(...) -- wrapping it in @() would NEST the list
            } catch {
                if (Test-PimTenantSyncPermissionError -Message "$($_.Exception.Message)") { throw "PERMISSION: PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup is not granted to the engine identity ($($_.Exception.Message))" }
                throw
            }
        }
        $script:PimActivityAnswered[$tag.ToLowerInvariant()] = "$gid"
        $last = $null
        foreach ($q in @($reqs)) {
            if ("$($q.action)" -ine 'selfActivate') { continue }
            if ("$($q.status)" -notmatch '(?i)^(Provisioned|Granted|ScheduleCreated|PendingProvisioning)$') { continue }
            $t = $null; try { $t = ([datetime]"$($q.createdDateTime)").ToUniversalTime() } catch { $t = $null }
            if ($null -ne $t -and ($null -eq $last -or $t -gt $last)) { $last = $t }
        }
        if ($null -ne $last) {
            $k = $tag.ToLowerInvariant()
            if (-not $map.Contains($k) -or ([datetime]$map[$k]) -lt $last) { $map[$k] = $last.ToString('o') }
        }
    }
    $present = @{}
    foreach ($gid in @($owned.byId.Keys | Sort-Object)) { $t = "$($owned.byId[$gid].tag)".Trim().ToLowerInvariant(); if ($t) { $present[$t] = $(if ($script:PimActivityAnswered.ContainsKey($t)) { $script:PimActivityAnswered[$t] } else { "$gid" }) } }
    $script:PimActivityPresent = $present
    return [pscustomobject]$map
}
# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

# §100.45: when the group-activity list ('pim-activity') was last READ from Graph. Kept in pim.Settings
# 'PimActivityReadUtc' (and in this process), not inside the cache document: its keys are group tags.
$script:PimActivityRefreshHours = 24
$script:PimActivityLastReadMem = $null
function Test-PimActivityReadDue {
    # PURE. Due when never read, unreadable, or at least -Hours ago (a stamp in the future counts as due).
    param([AllowNull()][object]$LastReadUtc, [datetime]$NowUtc = [datetime]::UtcNow, [double]$Hours = $script:PimActivityRefreshHours)
    if ($null -eq $LastReadUtc) { return $true }
    $t = $null; try { $t = ([datetime]$LastReadUtc).ToUniversalTime() } catch { return $true }
    $age = ($NowUtc.ToUniversalTime() - $t).TotalHours
    return ($age -lt 0 -or $age -ge $Hours)
}
function Get-PimActivityLastReadUtc {
    # [datetime] UTC of the last group-activity read, or $null. Never throws.
    if ($script:PimActivityLastReadMem -is [datetime]) { return $script:PimActivityLastReadMem }
    $cs = Get-PimTenantCacheStoreCs
    if ($cs -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
        try {
            $v = Get-PimSqlSetting -ConnectionString $cs -Name 'PimActivityReadUtc'
            if ($v -is [datetime]) { return $v.ToUniversalTime() }
            $d = [datetime]::MinValue
            if ("$v".Trim() -and [datetime]::TryParse("$v".Trim('"'), [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { return $d }
        } catch { }
    }
    return $null
}
function Set-PimActivityLastReadUtc {
    param([Parameter(Mandatory)][datetime]$WhenUtc)
    $script:PimActivityLastReadMem = $WhenUtc.ToUniversalTime()
    $cs = Get-PimTenantCacheStoreCs
    if ($cs -and (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) {
        # A failed write is reported, never swallowed: the in-memory value still holds for this process, so the only cost is
        # one extra activity read after a restart.
        try { Set-PimSqlSetting -ConnectionString $cs -Name 'PimActivityReadUtc' -Value $WhenUtc.ToUniversalTime().ToString('o') | Out-Null }
        catch { Write-Warning "[tenant-sync] pim-activity: the last-read time was not saved ($($_.Exception.Message)) -- the next restart reads the activity list again." }
    }
}

function Save-PimAuthMethodsState {
    # AUTH-NOT-KNOWN-1: how the last read of the administrators' sign-in methods went, so the check can say why it does not know them:
    # state = read | refused (Microsoft said no: the right is missing) | failed (anything else). Never fails the refresh.
    param([Parameter(Mandatory)][ValidateSet('read', 'refused', 'failed')][string]$State, [string]$Reason = '')
    try { [void](Set-PimTenantCacheEntry -Kind 'auth-methods-state' -Value ([ordered]@{ state = $State; atUtc = [datetime]::UtcNow.ToString('o'); reason = "$Reason" })) }
    catch { Write-Warning "  [tenant-sync] how the read of the sign-in methods went was not saved: $($_.Exception.Message)" }
}

# Single-flight lock so concurrent UI refresh requests don't hammer Graph.
$script:PimTenantRefreshInProgress = $false

function Invoke-PimTenantDirectorySteps {
    <#
      ENGINE (GRAPH-PICKER, owner 2026-11-16). The directory work of one tenant-cache run, by scope:
        every scope but 'access-reviews' / 'workload-crawl' / 'department-import'  the targeted lookups the web app asked for
        a full refresh (not admin-import / access-reviews / on-demand)             + the scoped collect (Invoke-PimDirectoryPrincipalCollect)
        'workload-crawl'                                                           the connector crawl (Update-PimWorkloadCrawlMap)
        'department-import'                                                        the Entra groups of the stored DepartmentImportPattern
      Each step is OPTIONAL: a failure is reported (stale) and never fails the refresh. Returns kind -> result.
    #>
    param([string]$Scope = 'All', [switch]$IsOnDemand, [switch]$Quiet)
    $out = [ordered]@{}
    $cs = Get-PimTenantCacheStoreCs
    $root = Join-Path $PSScriptRoot '..\..'
    $connDir = Join-Path $root 'workloads\connectors'
    $say = { param($label, $text, $color) if (-not $Quiet) { Write-Host ("    {0,-22} {1}" -f $label, $text) -ForegroundColor $color } }
    $load = { param($rel, $fn) if (-not (Get-Command $fn -ErrorAction SilentlyContinue)) { $p = Join-Path $root $rel; if (Test-Path -LiteralPath $p) { . $p } } }
    if ("$Scope" -eq 'workload-crawl') {
        try {
            . $load 'engine\_shared\PIM-WorkloadConnectors.ps1' 'Read-PimWorkloadConnectors'
            . $load 'engine\_shared\PIM-WorkloadMap.ps1' 'Update-PimWorkloadCrawlMap'
            if (-not (Get-Command Update-PimWorkloadCrawlMap -ErrorAction SilentlyContinue)) { throw 'the workload crawl library is not in this engine' }
            $w = Update-PimWorkloadCrawlMap -ConnectorsDir $connDir
            $out['workload-crawl'] = @{ ok = $true; count = 1; detail = "$w" }; & $say 'Workload crawl' "written ($w)" 'DarkGray'
        } catch { $out['workload-crawl'] = @{ ok = $true; stale = $true; count = 0; reason = "$($_.Exception.Message)" }; & $say 'Workload crawl' "NOT RUN -- $($_.Exception.Message)" 'DarkYellow' }
        return $out
    }
    if ("$Scope" -eq 'department-import') {
        try {
            # the discovery library is Pro (not in the community payload): loaded only when present
            $__disc = Join-Path $root 'engine\discovery\PIM-Discovery.ps1'; if (-not (Get-Command Get-PimLiveEntraDepartmentGroups -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $__disc)) { . $__disc }
            if (-not (Get-Command Get-PimLiveEntraDepartmentGroups -ErrorAction SilentlyContinue)) { throw 'the discovery library is not in this engine' }
            $pat = "$(Get-PimEngineFactSetting -Name 'DepartmentImportPattern')".Trim(); if (-not $pat) { $pat = 'ORG-*' }
            $groups = @(Get-PimLiveEntraDepartmentGroups -Pattern $pat)
            $path = Set-PimTenantCacheEntry -Kind 'department-groups' -Value ([ordered]@{ pattern = $pat; groups = @($groups); readUtc = (Get-Date).ToUniversalTime().ToString('o') })
            $out['department-groups'] = @{ ok = $true; count = $groups.Count; path = $path }; & $say 'Department groups' "$($groups.Count) group(s) for '$pat'" 'DarkGray'
        } catch { $out['department-groups'] = @{ ok = $true; stale = $true; count = 0; reason = "$($_.Exception.Message)" }; & $say 'Department groups' "NOT READ -- $($_.Exception.Message)" 'DarkYellow' }
        return $out
    }
    if ("$Scope" -eq 'access-reviews' -or -not $cs -or -not (Get-Command Invoke-PimDirectoryLookupQueue -ErrorAction SilentlyContinue)) { return $out }
    # the targeted lookups (cheap: only what the web app asked for)
    try {
        $appRoles = {
            param($id)
            . $load 'engine\_shared\PIM-WorkloadConnectors.ps1' 'Read-PimWorkloadConnectors'
            $c = @(Read-PimWorkloadConnectors -ConnectorsDir $connDir) | Where-Object { "$($_.id)" -eq 'entra-approle' } | Select-Object -First 1
            if (-not $c) { throw 'the entra-approle connector is not shipped with this engine' }
            @(Get-PimWorkloadConnectorRoles -Connector $c -Tokens @{ resource = $id })
        }
        $lq = Invoke-PimDirectoryLookupQueue -ConnectionString $cs -AppRoles $appRoles
        $out['directory-lookups'] = @{ ok = $true; count = [int]$lq.processed; found = [int]$lq.found; notFound = [int]$lq.notFound; errors = [int]$lq.errors }
        if ($lq.processed) { & $say 'Directory lookups' ("{0} asked: {1} found, {2} not found, {3} failed" -f $lq.processed, $lq.found, $lq.notFound, $lq.errors) 'DarkGray' }
    } catch { $out['directory-lookups'] = @{ ok = $true; stale = $true; count = 0; reason = "$($_.Exception.Message)" }; & $say 'Directory lookups' "NOT RUN -- $($_.Exception.Message)" 'DarkYellow' }
    # the scoped collect -- a full refresh only
    if (-not $IsOnDemand -and "$Scope" -ne 'admin-import') {
        try {
            $c = Invoke-PimDirectoryPrincipalCollect -ConnectionString $cs
            $n = [int]$c.snapshot + [int]$c.groups + [int]$c.resolved
            $out['directory-principals'] = @{ ok = $true; count = $n; path = 'sql:pim.DirectoryPrincipal' }
            & $say 'Directory principals' ("{0} stored (snapshot {1}, PIM groups {2}, named {3}/{4} read)" -f $n, $c.snapshot, $c.groups, $c.resolved, $c.named) 'DarkGray'
        } catch { $out['directory-principals'] = @{ ok = $true; stale = $true; count = 0; reason = "$($_.Exception.Message)" }; & $say 'Directory principals' "NOT RECORDED -- $($_.Exception.Message)" 'DarkYellow' }
    }
    return $out
}

function Invoke-PimTenantListRefresh {
    [CmdletBinding()]
    param(
        [switch]$Quiet,
        # WEB-GRAPH-MIN-1: 'admin-import' = only the account reads an "Import" asked for (the queued request; a minute,
        # not a whole refresh). AR-ENGINE-1: 'access-reviews' = only the access-review record (after an applied decision /
        # reviewer change, or the page's Refresh). Anything else = every list.
        [string]$Scope = 'All'
    )

    if ($script:PimTenantRefreshInProgress) {
        if (-not $Quiet) { Write-Host "  tenant refresh already in progress -- skipping." -ForegroundColor Yellow }
        return [ordered]@{ ok = $false; reason = 'in-progress' }
    }
    $script:PimTenantRefreshInProgress = $true
    try {
        $tenantId = Assert-PimTenantConnectionContext

        if (-not $Quiet) {
            Write-Host "  refreshing tenant lists (tenant $tenantId) ..." -ForegroundColor Cyan
        }

        # §100.42: nothing to connect -- every read below mints its token through PIM-Rest.ps1 (the one connect path).

        $results = [ordered]@{}

        # WEB-GRAPH-MIN-1 (3.0.69): the directory facts the web app reads instead of calling Graph itself. All OPTIONAL
        # (a missing permission skips that one, a transient failure keeps the last record) and document-shaped (map).
        $hasFacts = [bool](Get-Command Get-PimEngineDirectoryAnswers -ErrorAction SilentlyContinue)
        # GRAPH-PICKER (owner 2026-11-16): ON-DEMAND scopes the web app asks for -- each runs ONLY its own step (below):
        # 'directory-lookup' the targeted collects, 'workload-crawl' the connector crawl, 'department-import' the groups of a pattern.
        $isOnDemand = ("$Scope" -in @('directory-lookup', 'workload-crawl', 'department-import'))
        $factSteps = @()
        if ($hasFacts -and "$Scope" -ne 'access-reviews' -and -not $isOnDemand) {
            $factSteps = @(
                @{ kind = 'admin-import-reads';    label = 'Admin import reads';    fn = { Invoke-PimEngineAdminImportReads };    map = $true; optional = $true; fact = $true }
            )
            if ("$Scope" -ne 'admin-import') {
                $factSteps += @(
                    @{ kind = 'tenant-org';            label = 'Tenant name + domains'; fn = { Get-PimEngineTenantOrgFact };          map = $true; optional = $true; fact = $true },
                    @{ kind = 'admin-tap-state';       label = 'Admin TAP state';       fn = { Get-PimEngineAdminTapFact };           map = $true; optional = $true; fact = $true },
                    @{ kind = 'demo-group';            label = 'Demo guest group';      fn = { Get-PimEngineDemoGroupFact };          map = $true; optional = $true; fact = $true },
                    @{ kind = 'pim-app-registrations'; label = 'PIM app registrations'; fn = { Get-PimEngineAppRegistrationsFact };   map = $true; optional = $true; fact = $true },
                    @{ kind = 'workload-roles';        label = 'Workload role catalogs'; fn = { Get-PimEngineWorkloadRolesFact };     map = $true; optional = $true; fact = $true },
                    @{ kind = 'pim-identities';        label = 'PIM identities + rights'; fn = { Get-PimEngineDirectoryAnswers };     map = $true; optional = $true; fact = $true }
                )
            }
        }
        # AR-ENGINE-1 (3.0.71): the access reviews (Pro; only when the reader is installed). A FACT: a failed read keeps the
        # last record (a 403 is 'PERMISSION:' = skipped), it never fails the refresh.
        if ("$Scope" -ne 'admin-import' -and -not $isOnDemand -and (Get-Command Get-PimEngineAccessReviewsFact -ErrorAction SilentlyContinue)) {
            $factSteps += @(@{ kind = 'access-reviews'; label = 'Access reviews'; fn = { Get-PimEngineAccessReviewsFact }; map = $true; optional = $true; fact = $true })
        }
        $listSteps = @()
        if ("$Scope" -notin @('admin-import', 'access-reviews') -and -not $isOnDemand) { $listSteps = @(
            @{ kind = 'entra-roles';      label = 'Entra ID roles';        fn = { Get-PimEntraRolesFromTenant } },
            @{ kind = 'aus';              label = 'Administrative Units';  fn = { Get-PimAdministrativeUnitsFromTenant } },
            @{ kind = 'pim-groups';       label = 'PIM-* groups';          fn = { Get-PimGroupsFromTenant } },
            @{ kind = 'azure-scopes';     label = 'Azure scopes';          fn = { Get-PimAzureScopesFromTenant } },
            @{ kind = 'azure-rbac-roles'; label = 'Azure RBAC roles';      fn = { Get-PimAzureRbacRolesFromTenant } },
            # BUG-192: the two validator caches nothing wrote. MAP-shaped, OPTIONAL (a missing permission skips).
            @{ kind = 'auth-methods';     label = 'Admin auth methods';    fn = { Get-PimAdminAuthMethodsFromTenant }; map = $true; optional = $true },
            @{ kind = 'pim-activity';     label = 'PIM group activity';    fn = { Get-PimGroupActivityFromTenant };    map = $true; optional = $true }
        ) }
        foreach ($step in @(@($listSteps) + @($factSteps))) {
            $kind  = $step.kind
            $label = $step.label
            # §100.45: the group-activity read (one request per owned group, ~366 on internal) runs at most once per
            # $script:PimActivityRefreshHours -- run on every refresh it overlapped the policy / drift reads and multiplied
            # the 429s. In between the last value is kept and its age reported.
            if ($kind -eq 'pim-activity') {
                $lastAct = Get-PimActivityLastReadUtc
                if (-not (Test-PimActivityReadDue -LastReadUtc $lastAct)) {
                    $ageH = [Math]::Round(((Get-Date).ToUniversalTime() - $lastAct).TotalHours, 1)
                    if (-not $Quiet) { Write-Host ("    {0,-22} KEPT -- read {1} h ago (refreshed every {2} h)" -f $label, $ageH, $script:PimActivityRefreshHours) -ForegroundColor DarkGray }
                    $results[$kind] = @{ ok = $true; kept = $true; count = 0; ageHours = $ageH; lastReadUtc = $lastAct.ToString('o'); reason = "kept: read $ageH h ago, refreshed every $($script:PimActivityRefreshHours) h" }
                    continue
                }
            }
            try {
                $script:PimTenantSyncDenied = New-Object System.Collections.Generic.List[string]
                $items = & $step.fn
                if ($kind -eq 'pim-activity') { Set-PimActivityLastReadUtc -WhenUtc (Get-Date).ToUniversalTime() }
                # MANAGER-REFRESH-DEGRADES-CACHE: part of the read was refused -> never store a thinner list over a fuller one.
                if (-not $step.map -and @($script:PimTenantSyncDenied).Count) {
                    $prevN = -1
                    try { $prev = Get-PimTenantCacheEntry -Kind $kind; if ($null -ne $prev) { $prevN = @($prev.items).Count } } catch { $prevN = -1 }
                    $keep = Get-PimTenantKeepPreviousReason -Denied @($script:PimTenantSyncDenied) -NewCount @($items).Count -PreviousCount $prevN
                    if ($keep) {
                        if (-not $Quiet) { Write-Host ("    {0,-22} KEPT -- {1}" -f $label, $keep) -ForegroundColor DarkYellow }
                        Write-Warning ("  {0}: {1}" -f $label, $keep)
                        $results[$kind] = @{ ok = $true; kept = $true; count = $prevN; reason = $keep }
                        continue
                    }
                }
                if ($step.map) {
                    $path  = Set-PimTenantCacheEntry -Kind $kind -Value $items
                    if ($kind -eq 'pim-activity') { Save-PimActivityWatch -Activity $items }
                    if ($kind -eq 'auth-methods') { Save-PimAuthMethodsState -State 'read' }
                    $count = @($items.PSObject.Properties).Count
                } else {
                    $path  = Write-PimTenantCache -Kind $kind -Items $items
                    $count = @($items).Count
                }
                if (-not $Quiet) {
                    Write-Host ("    {0,-22} {1,5} items -> {2}" -f $label, $count, $path) -ForegroundColor DarkGray
                }
                $results[$kind] = @{ ok = $true; count = $count; path = $path }
            } catch {
                if ($kind -eq 'auth-methods') { Save-PimAuthMethodsState -State $(if ("$($_.Exception.Message)" -like 'PERMISSION:*') { 'refused' } else { 'failed' }) -Reason "$($_.Exception.Message)" }
                if ($step.optional -and "$($_.Exception.Message)" -like 'PERMISSION:*') {
                    # Not a failure: the permission is a deployment choice, and the validator already says the check
                    # is skipped and why. Reported so it is visible, never counted against the refresh.
                    if (-not $Quiet) { Write-Host ("    {0,-22} SKIPPED -- {1}" -f $label, $_.Exception.Message) -ForegroundColor DarkYellow }
                    $results[$kind] = @{ ok = $true; skipped = $true; count = 0; reason = "$($_.Exception.Message)" }
                    continue
                }
                # 2.4.540: an OPTIONAL list that failed for a TRANSIENT reason (Graph throttling 429, a 5xx, a timeout) keeps its
                # last good cache (nothing was written) and is reported STALE -- not a failed refresh, not an alert mail. It
                # refreshes on the next run. A required list, or a real error, still fails the refresh.
                if ($step.optional -and "$($_.Exception.Message)" -match '(?i)\b429\b|too many requests|throttl|\b50[0-4]\b|timed out|service unavailable') {
                    if (-not $Quiet) { Write-Host ("    {0,-22} STALE -- kept the last refresh, transient: {1}" -f $label, $_.Exception.Message) -ForegroundColor DarkYellow }
                    $results[$kind] = @{ ok = $true; stale = $true; count = 0; reason = "$($_.Exception.Message)" }
                    continue
                }
                # WEB-GRAPH-MIN-1: a directory FACT that could not be read keeps its last record (the web app shows its age, or
                # "the engine has not recorded this yet") -- it never fails the lists the delegation pages depend on.
                if ($step.fact) {
                    if (-not $Quiet) { Write-Host ("    {0,-22} NOT RECORDED -- kept the last record: {1}" -f $label, $_.Exception.Message) -ForegroundColor DarkYellow }
                    $results[$kind] = @{ ok = $true; stale = $true; count = 0; reason = "$($_.Exception.Message)" }
                    continue
                }
                if (-not $Quiet) {
                    Write-Warning ("    {0} FAILED: {1}" -f $label, $_.Exception.Message)
                }
                $results[$kind] = @{ ok = $false; error = "$($_.Exception.Message)" }
            }
        }

        # 2.4.544 (framework 12.15 "else what the last collection recorded"): the UPDATER's identity may not $count tenant
        # objects (Graph 403 on every environment, 2026-10-09), so the tick -- which holds the Graph read rights -- records
        # users / groups / service principals here; the updater's sizing reads pim.Settings 'TenantObjectCounts' on a 403.
        # Best effort: never fails or slows the refresh beyond three $count calls.
        # GRAPH-PICKER (owner 2026-11-16): the directory the web app reads instead of Graph (engine/_shared/PIM-DirectoryPrincipals.ps1).
        $__ds = Invoke-PimTenantDirectorySteps -Scope "$Scope" -IsOnDemand:$isOnDemand -Quiet:$Quiet
        foreach ($__k in @($__ds.Keys)) { $results[$__k] = $__ds[$__k] }

        if ("$Scope" -notin @('admin-import', 'access-reviews') -and -not $isOnDemand) { try {
            $csC = Get-PimTenantCacheStoreCs
            if (-not (Get-Command Get-PimTenantObjectCounts -ErrorAction SilentlyContinue)) {
                $tsz = Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-TenantSizing.ps1'   # the tick does not load it otherwise
                if (Test-Path -LiteralPath $tsz) { . $tsz }
            }
            if ($csC -and (Get-Command Get-PimTenantObjectCounts -ErrorAction SilentlyContinue) -and (Get-Command Invoke-PimGraph -ErrorAction SilentlyContinue) -and (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) {
                $oc = Get-PimTenantObjectCounts -GraphGet { param($p) Invoke-PimGraph -Path $p -Headers @{ ConsistencyLevel = 'eventual' } }
                if ($oc.ok) {
                    # framework 8.11 ASSET-COUNTS: enabled MEMBER users and guests too (two more $count calls); a count that
                    # cannot be read is left out (null), never 0.
                    $cnt1 = { param($p) $n = 0L; try { $raw = Invoke-PimGraph -Path $p -Headers @{ ConsistencyLevel = 'eventual' }; if ([long]::TryParse(("$raw".Trim().Trim([char]0xFEFF)), [ref]$n)) { return $n } } catch { }; return $null }
                    # COUNT-ANOMALY-98edba45: a member count far below (or above) the unfiltered total is read once more.
                    $mPath = "/users/`$count?`$filter=userType eq 'Member' and accountEnabled eq true"
                    if (Get-Command Get-PimMemberCountRead -ErrorAction SilentlyContinue) {
                        $mr = Get-PimMemberCountRead -Total $oc.Users -Read { & $cnt1 $mPath }
                        $members = $mr.value
                        if ($mr.reread -and -not $Quiet) { Write-Host "    tenant object counts: $($mr.note)" -ForegroundColor DarkGray }
                    } else { $members = & $cnt1 $mPath }
                    $guests = & $cnt1 "/users/`$count?`$filter=userType eq 'Guest'"
                    Set-PimSqlSetting -ConnectionString $csC -Name 'TenantObjectCounts' -Value ([ordered]@{ Users = $oc.Users; Groups = $oc.Groups; ServicePrincipals = $oc.ServicePrincipals; Members = $members; Guests = $guests; recordedUtc = (Get-Date).ToUniversalTime().ToString('o') }) | Out-Null
                }
            }
        } catch { if (-not $Quiet) { Write-Host "    tenant object counts not recorded: $($_.Exception.Message)" -ForegroundColor DarkYellow } } }

        # Framework 12.27 SQL-STATS: the refresh rewrote pim.TenantCache rows -> refresh the stale pim.* statistics. Only when a
        # list was really written (not all kept / skipped); best effort -- never throws, one warning line.
        if (@($results.Keys | Where-Object { $results[$_].ok -and $results[$_].Contains('path') }).Count -and (Get-Command Invoke-PimSqlStatisticsRefresh -ErrorAction SilentlyContinue)) {
            $csSt = Get-PimTenantCacheStoreCs
            if ($csSt) { [void](Invoke-PimSqlStatisticsRefresh -ConnectionString $csSt -Reason 'tenant-cache refresh') }
        }

        # IMP-49 b (ss33.28): this returned ok=$true even when EVERY step had failed, so the tenant-cache job read green
        # over an empty refresh. ok is now true only when no REQUIRED step failed; an optional step that is skipped
        # (permission not granted) is reported, not failed.
        $failedKinds = @($results.Keys | Where-Object { -not $results[$_].ok })
        $okKinds     = @($results.Keys | Where-Object { $results[$_].ok })
        $reason = if ($failedKinds.Count) {
            ("{0} of {1} list(s) FAILED to refresh: {2}" -f $failedKinds.Count, @($results.Keys).Count,
                ((@($failedKinds) | ForEach-Object { "$_ ($($results[$_].error))" }) -join '; '))
        } else { '' }
        return [ordered]@{
            ok       = ($failedKinds.Count -eq 0)
            partial  = ($failedKinds.Count -gt 0 -and $okKinds.Count -gt 0)
            reason   = $reason
            failed   = $failedKinds
            tenantId = $tenantId
            results  = $results
            refreshedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
    } finally {
        $script:PimTenantRefreshInProgress = $false
    }
}
