<#
  PIM4EntraPS -- update-lifecycle core (the PURE, fully-testable decision brain behind the
  full update-lifecycle automation: detect -> build -> deploy -> verify -> notify ->
  ensure-monitor). REQUIREMENTS.md sec.1 (Hosting/Runtime) + sec.2 (Containers) + sec.5
  (SQL/Data) + sec.20 (Testing).

  This file only DECIDES + RENDERS PLANS. No az calls, no HTTP, no PowerShell modules, no
  git, no file writes. (The one disk READ is Get-PimSolutionContentHash, kept here so the three
  callers that must agree on it load one copy.) The thin orchestrator (tools/setup/Invoke-PimUpdate.ps1) gathers the
  FACTS (pulled GUI content hash vs running image, pulled SQL schema spec vs deployed DB,
  health verdicts, whether the monitor is deployed) and ACTS on the plans this returns. That
  split keeps every risky decision -- "does this pulled update need a SQL upgrade?", "does it
  need a Manager rebuild?", "did the build/deploy/verify succeed -- if not, roll back", "is
  the health monitor in place?" -- unit-testable offline.

  It REUSES the sync-automateit core (PIM-SyncAutomateIT.ps1: semver compare, sync decision,
  health verdict, rollback plan) -- this file does NOT re-implement version math or rollback;
  it dot-sources that core and layers detect/build/notify/ensure-monitor on top.

  PS 5.1-safe: no ?./??/RSA.ImportFromPem; Set-StrictMode -Off; only built-in cmdlets.

  Public functions:
    * Get-PimContentHash             -- stable SHA256 over an ordered list of file digests
    * Get-PimSolutionContentFiles    -- THE file set an image's content hash covers (BUG-174: one definition)
    * Get-PimSolutionContentHash     -- the content hash of that file set (builder, roller stamp and detector)
    * Get-PimGuiUpdatePlan           -- does the pulled Manager web GUI differ from the running one?
    * Get-PimSqlUpdatePlan           -- does the pulled code need a SQL/schema upgrade vs the DB?
    * Get-PimUpdateDetection         -- the combined {SqlUpdateRequired; GuiUpdateRequired; details}
    * Get-PimUpdateSourceProfile     -- normalize the pull source (git-pull community vs sync-automateit hosted)
    * Get-PimBuildPlan               -- when GUI update needed, the image-build plan (tag, repo, dockerfile)
    * Get-PimUpdateApplyPlan         -- the ordered apply plan across all 6 steps (gated)
    * Get-PimVerifyVerdict           -- turn a post-deploy smoke result into pass/fail (rollback trigger)
    * Get-PimNotifyPlan             -- the update-outcome notification (subject/tokens/recipient/severity)
    * Get-PimMonitorEnsurePlan       -- is the health monitor in place? deploy/refresh it if missing/stale
#>

Set-StrictMode -Off

# Reuse the sync-automateit decision core (semver compare, sync decision, health verdict,
# rollback plan) -- never re-implement version math or rollback here. Idempotent dot-source.
if ($PSScriptRoot -and -not (Get-Command Get-PimSyncDecision -ErrorAction SilentlyContinue)) {
    $__pimSync = Join-Path $PSScriptRoot 'PIM-SyncAutomateIT.ps1'
    if (Test-Path -LiteralPath $__pimSync) { . $__pimSync }
}

# ---- content hashing (pure) -----------------------------------------------
function Get-PimContentHash {
    <#
      Stable SHA256 over an ORDERED set of per-file digests. The orchestrator feeds in a list
      of @{ path = <relative>; sha256 = <hex> } records (it computes the per-file SHA256 from
      disk with Get-FileHash); this combines them deterministically (sorted by path, so file
      enumeration order never changes the result) into ONE content hash for the GUI surface.
      An empty/null input returns a fixed sentinel so "no files" never collides with real
      content. This is what lets us detect a Manager GUI change WITHOUT a version bump: the
      content hash moves even when VERSION didn't.
    #>
    param([object[]]$FileDigests)
    $items = @($FileDigests | Where-Object { $_ -and $_.path })
    if ($items.Count -eq 0) { return 'EMPTY-0000000000000000000000000000000000000000000000000000000000000000' }
    $lines = @(
        $items |
        Sort-Object { "$($_.path)".ToLowerInvariant() } |
        ForEach-Object { ("{0}:{1}" -f "$($_.path)".ToLowerInvariant().Replace('\','/'), "$($_.sha256)".ToLowerInvariant()) }
    )
    $joined = ($lines -join "`n")
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($joined)
        $hash  = $sha.ComputeHash($bytes)
        return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}

# ---- THE content file set (BUG-174) --------------------------------------
# 🔴 ONE DEFINITION, THREE CALLERS. Build-PimManagerImage stamps this hash onto the image, Update-PimContainers
# stamps it onto the Manager app (PIM_MANAGER_CONTENT_HASH, where the detector reads it) and Invoke-PimUpdate's
# detector compares it with the pulled tree. They used to walk the disk themselves: the builder and the
# detector hashed the whole solution while the roller's stamp hashed tools\pim-manager only, so the running
# hash NEVER equalled the pulled one, GuiUpdateRequired was always True, and every host-side update rebuilt
# an identical image. Their own comments said the copies "MUST agree"; three copies of a file walk do not.
# 🪤 DENY-LIST, NOT ALLOW-LIST (the builder's lesson, 2026-09-12): the Dockerfile copies the WHOLE solution,
# so everything that ships is hashed and only what cannot affect runtime is excluded -- a new directory is
# covered by default, and the failure mode is an unnecessary rebuild rather than a missed one.
# Excluded: documentation and screenshots (never executed), the test suites (not run in the container), build
# output, VCS/editor noise, runtime caches, and per-customer *.custom.* files.
$script:PimContentHashSkipDirs = '/(docs|tests|output|\.git|\.vs|\.vscode|node_modules|cache)/'

function Get-PimSolutionContentFiles {
    <#
      The files whose content IS the Manager image, relative to the solution root (the folder the
      Dockerfile copies). Returns @{ path; fullName } per file; an absent root returns nothing.
      Directory exclusions are matched on the RELATIVE path, with either separator, so the answer does
      not depend on where the tree is checked out or on the OS the caller runs on.
    #>
    param([Parameter(Mandatory)][string]$SolutionRoot)
    if (-not (Test-Path -LiteralPath $SolutionRoot)) { return @() }
    $root = (Resolve-Path -LiteralPath $SolutionRoot).Path.TrimEnd('\', '/')
    foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)) {
        $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
        $relN = $rel.Replace('\', '/')
        $dir = if ($relN.Contains('/')) { $relN.Substring(0, $relN.LastIndexOf('/')) } else { '' }
        if (("/$dir/") -match $script:PimContentHashSkipDirs) { continue }
        if ($f.Name -match '\.custom\.') { continue }
        [pscustomobject]@{ path = $rel; fullName = $f.FullName }
    }
}

function Get-PimSolutionContentHash {
    <#
      Get-PimContentHash over Get-PimSolutionContentFiles -- THE content hash of a Manager image built
      from -SolutionRoot. '' when the root does not exist (the caller treats blank as "unknown").
    #>
    param([Parameter(Mandatory)][string]$SolutionRoot)
    if (-not (Test-Path -LiteralPath $SolutionRoot)) { return '' }
    $digests = foreach ($f in @(Get-PimSolutionContentFiles -SolutionRoot $SolutionRoot)) {
        [pscustomobject]@{ path = $f.path; sha256 = (Get-FileHash -LiteralPath $f.fullName -Algorithm SHA256).Hash }
    }
    Get-PimContentHash -FileDigests @($digests)
}

# ---- GUI update detection (pure) ------------------------------------------
function Get-PimGuiUpdatePlan {
    <#
      Decide whether the pulled Manager web GUI (tools/pim-manager/*) differs from the GUI in
      the RUNNING image/instance, so it needs a rebuild + roll.

      Inputs (FACTS the orchestrator gathers):
        -PulledContentHash  : Get-PimContentHash over the freshly-pulled tools/pim-manager files.
        -RunningContentHash : the content hash baked into / reported by the running image
                              (read from the deployed image label or a sidecar marker). Blank =
                              unknown (treat as needs-update so we never skip a real change).
        -PulledVersion      : optional VERSION string from the pulled code.
        -RunningVersion     : optional VERSION the running image reports.

      Rule: GUI update REQUIRED when the content hash changed (authoritative -- catches GUI
      edits with no version bump), OR when the pulled VERSION is strictly newer than the
      running one (semver, reusing the sync core), OR when the running hash is unknown.
      Returns { GuiUpdateRequired; reason; pulledContentHash; runningContentHash;
                pulledVersion; runningVersion }.
    #>
    param(
        [Parameter(Mandatory)][string]$PulledContentHash,
        [string]$RunningContentHash,
        [string]$PulledVersion,
        [string]$RunningVersion
    )
    $ph = "$PulledContentHash".Trim().ToLowerInvariant()
    $rh = "$RunningContentHash".Trim().ToLowerInvariant()

    if (-not $rh) {
        return [pscustomobject]@{ GuiUpdateRequired = $true; reason = 'running GUI content hash unknown -- cannot prove parity, rebuild to be safe';
            pulledContentHash = $ph; runningContentHash = $rh; pulledVersion = "$PulledVersion"; runningVersion = "$RunningVersion" }
    }
    if ($ph -ne $rh) {
        return [pscustomobject]@{ GuiUpdateRequired = $true; reason = 'Manager GUI content changed (content hash differs from the running image)';
            pulledContentHash = $ph; runningContentHash = $rh; pulledVersion = "$PulledVersion"; runningVersion = "$RunningVersion" }
    }
    # hashes match -- but a newer VERSION still warrants a roll (e.g. backend-only change with
    # an unchanged GUI surface shouldn't trigger here, yet if VERSION moved we honour it).
    if ("$PulledVersion".Trim() -and "$RunningVersion".Trim() -and (Get-Command Test-PimSyncUpdateNeeded -ErrorAction SilentlyContinue)) {
        if (Test-PimSyncUpdateNeeded -CurrentTag $RunningVersion -LatestTag $PulledVersion) {
            return [pscustomobject]@{ GuiUpdateRequired = $true; reason = "pulled VERSION $PulledVersion newer than running $RunningVersion (GUI content equal but version advanced)";
                pulledContentHash = $ph; runningContentHash = $rh; pulledVersion = "$PulledVersion"; runningVersion = "$RunningVersion" }
        }
    }
    return [pscustomobject]@{ GuiUpdateRequired = $false; reason = 'Manager GUI unchanged (content hash matches the running image)';
        pulledContentHash = $ph; runningContentHash = $rh; pulledVersion = "$PulledVersion"; runningVersion = "$RunningVersion" }
}

# ---- Running version from the app's image reference (pure) ---------------
# BUG-230 (§76.9): Update-PimContainers pins the rolled image BY DIGEST (BUG-40), so the app's
# image reads 'acr.azurecr.io/pim-manager@sha256:<64 hex>'. The detector took "the text after the
# last ':'" as the version -- the digest -- and printed "running VERSION: e84e5c36..." and a schema
# "advance" from a digest to a version. A digest is never a version: resolve it to the registry's
# version tag through -TagResolver (the caller's az lookup), and if that cannot be done the version
# is UNKNOWN (blank, with a note), never the digest.
function Resolve-PimRunningVersionFromImage {
    <#
      PURE. Returns { version; source; digest; note }.
        source: 'tag' (the reference carries a tag), 'registry' (digest resolved to a tag),
                'unknown' (digest-only and unresolvable, or empty).
      -TagResolver: scriptblock { param($repositoryWithRegistry, $digest) -> string[] tags }.
      Only a tag that looks like a version (digits and dots, optional leading v) is accepted.
    #>
    param(
        [AllowEmptyString()][string]$Image,
        [scriptblock]$TagResolver
    )
    $out = [ordered]@{ version = ''; source = 'unknown'; digest = ''; note = '' }
    $r = "$Image".Trim()
    if (-not $r) { $out.note = 'no image reference'; return [pscustomobject]$out }
    $isVersion = { param($t) "$t" -match '^v?\d+(\.\d+){1,3}$' }
    $rest = $r
    $at = $rest.IndexOf('@')
    if ($at -ge 0) { $out.digest = $rest.Substring($at + 1).Trim(); $rest = $rest.Substring(0, $at) }
    $slash = $rest.LastIndexOf('/')
    $last  = if ($slash -ge 0) { $rest.Substring($slash + 1) } else { $rest }
    $colon = $last.IndexOf(':')
    if ($colon -ge 0) {
        $tag = $last.Substring($colon + 1).Trim()
        if (& $isVersion $tag) { $out.version = $tag -replace '^v', ''; $out.source = 'tag'; return [pscustomobject]$out }
        if (-not $out.digest) { $out.note = "image tag '$tag' is not a version"; return [pscustomobject]$out }
        $rest = $(if ($slash -ge 0) { $rest.Substring(0, $slash + 1) } else { '' }) + $last.Substring(0, $colon)
    }
    if (-not $out.digest) { $out.note = 'image reference carries neither a tag nor a digest'; return [pscustomobject]$out }
    $short = if ($out.digest.Length -gt 19) { $out.digest.Substring(0, 19) + '...' } else { $out.digest }
    if ($TagResolver) {
        $tags = @()
        try { $tags = @(& $TagResolver $rest $out.digest) } catch { $out.note = "digest-pinned ($short); tag lookup failed: $($_.Exception.Message)"; return [pscustomobject]$out }
        $v = @($tags | Where-Object { & $isVersion $_ } | ForEach-Object { "$_" -replace '^v', '' } | Sort-Object { [version]("$_" + $(if ("$_".Split('.').Count -lt 3) { '.0' } else { '' })) } -Descending) | Select-Object -First 1
        if ($v) { $out.version = "$v"; $out.source = 'registry'; $out.note = "resolved from $short"; return [pscustomobject]$out }
        $out.note = "digest-pinned ($short); the registry lists no version tag for it"
        return [pscustomobject]$out
    }
    $out.note = "digest-pinned ($short); no tag lookup available"
    return [pscustomobject]$out
}

# ---- SQL / schema update detection (pure) ---------------------------------
function Get-PimSqlUpdatePlan {
    <#
      Decide whether the pulled code needs a SQL/schema upgrade against the DEPLOYED database.

      Inputs (FACTS the orchestrator gathers):
        -DeployedColumns : per-table actual columns read from the live DB, as a hashtable
                           @{ '<table>' = @('Col1','Col2',...) }. A table absent from the map
                           is treated as "not yet created" (needs create).
        -LockedSqlSchema : the pulled locked SQL spec (Get-PimLockedSqlSchema) -- the desired
                           shape. Per table: @{ required=@{col=type}; deprecated=@(); migrations=@() }.
        -DeployedSchemaVersion / -PulledSchemaVersion : optional monotonic schema markers
                           (when the code carries an explicit schema version). A strictly-newer
                           pulled version forces an upgrade even if a column scan looks clean
                           (covers data-only migrations the column audit can't see).

      It reuses Get-PimSchemaConformancePlan (per-table add/drop/migrate) when that function is
      available (loaded from PIM-SchemaConformance.ps1). Returns:
        { SqlUpdateRequired; reason; tables = @(per-table plan); missingTables = @(...);
          deployedSchemaVersion; pulledSchemaVersion }.
      Idempotent + NON-destructive by design: this only DETECTS; the orchestrator applies the
      idempotent guarded DDL (New-PimSqlConformanceDdl) which never drops data unguarded.
    #>
    param(
        [hashtable]$DeployedColumns,
        [Parameter(Mandatory)][hashtable]$LockedSqlSchema,
        [string]$DeployedSchemaVersion,
        [string]$PulledSchemaVersion
    )
    if (-not $DeployedColumns) { $DeployedColumns = @{} }
    $tablePlans = New-Object System.Collections.Generic.List[object]
    $missing = New-Object System.Collections.Generic.List[string]
    $needBecauseCols = $false

    $unknown = New-Object System.Collections.Generic.List[string]
    # (The pim.LocalAdmins quoted below was the only locked table when those incidents were measured.
    # Since 2026-09-18 (IMP-46) the locked set is every table sql/platform-schema.sql creates.)
    foreach ($table in @($LockedSqlSchema.Keys)) {
        $spec = $LockedSqlSchema[$table]
        $hasTable = $DeployedColumns.ContainsKey($table)
        # BUG-24: THREE states, not two. A reader that could not authenticate (or the
        # server was unreachable) knows NOTHING about this table -- it is neither present
        # nor absent. Collapsing that into "absent" is what made a login failure surface as
        #     missing table(s) need create: pim.LocalAdmins
        # for a table that already existed, which then halted an otherwise-successful
        # deploy with "still reports drift after upgrade". Unknown is reported as unknown
        # and never drives an upgrade -- the operator is told to fix the connection, which
        # is the actual problem.
        if ($hasTable -and $null -eq $DeployedColumns[$table]) {
            $unknown.Add("$table") | Out-Null
            $tablePlans.Add([pscustomobject]@{ table = "$table"; exists = $null; conformant = $null; unknown = $true
                toAdd = @(); toDrop = @(); toMigrate = @() }) | Out-Null
            continue
        }
        # 🔴 AN EMPTY COLUMN LIST MEANS THE TABLE IS ABSENT. A table cannot exist in SQL Server with
        # zero columns, so "I read sys.columns successfully and got nothing back" is the reader's way
        # of saying the table is not there. The contract had drifted between the two halves: the
        # READER adds a key for every table it LOOKED AT, while this builder read a present key as
        # "the table EXISTS". A genuinely-absent table therefore came through as exists=$true with
        # every column missing, and the apply path dutifully emitted ALTER TABLE ... ADD against it:
        #     Cannot find the object "pim.LocalAdmins" because it does not exist or you do not have
        #     permissions
        # Measured at a live customer on a first install, 2026-09-08 -- and only reachable once the
        # detect path could authenticate at all, which is why it had never been seen: before that
        # every table came back UNKNOWN (null) and took the branch above.
        if ($hasTable -and @($DeployedColumns[$table]).Count -eq 0) { $hasTable = $false }
        if (-not $hasTable) {
            $missing.Add("$table") | Out-Null
            $needBecauseCols = $true
            $tablePlans.Add([pscustomobject]@{ table = "$table"; exists = $false; conformant = $false; toAdd = @(); toDrop = @(); toMigrate = @() }) | Out-Null
            continue
        }
        $cols = @($DeployedColumns[$table])
        if (Get-Command Get-PimSchemaConformancePlan -ErrorAction SilentlyContinue) {
            $plan = Get-PimSchemaConformancePlan -ActualColumns $cols -Spec $spec
            if (-not $plan.Conformant) { $needBecauseCols = $true }
            $tablePlans.Add([pscustomobject]@{ table = "$table"; exists = $true; conformant = [bool]$plan.Conformant;
                toAdd = @($plan.ToAdd); toDrop = @($plan.ToDrop); toMigrate = @($plan.ToMigrate) }) | Out-Null
        } else {
            # fallback (no conformance helper loaded): plain required-column membership check.
            $reqNames = if ($spec.required -is [hashtable]) { @($spec.required.Keys) } else { @($spec.required) }
            $have = @{}; foreach ($c in $cols) { $have["$c".ToLowerInvariant()] = $true }
            $toAdd = @($reqNames | Where-Object { $_ -and -not $have.ContainsKey("$_".ToLowerInvariant()) })
            $conf = ($toAdd.Count -eq 0)
            if (-not $conf) { $needBecauseCols = $true }
            $tablePlans.Add([pscustomobject]@{ table = "$table"; exists = $true; conformant = $conf; toAdd = $toAdd; toDrop = @(); toMigrate = @() }) | Out-Null
        }
    }

    # schema-version marker: a strictly-newer pulled version forces an upgrade (data migrations).
    $needBecauseVersion = $false
    if ("$PulledSchemaVersion".Trim() -and (Get-Command Test-PimSyncUpdateNeeded -ErrorAction SilentlyContinue)) {
        $dep = if ("$DeployedSchemaVersion".Trim()) { $DeployedSchemaVersion } else { '0.0.0' }
        $needBecauseVersion = Test-PimSyncUpdateNeeded -CurrentTag $dep -LatestTag $PulledSchemaVersion
    }

    $required = ($needBecauseCols -or $needBecauseVersion)
    $reason =
        if ($unknown.Count -gt 0 -and -not $required) { "COULD NOT VERIFY $($unknown.Count) table(s) -- the deployed DB was unreadable (check the connection/identity, not the schema): $($unknown -join ', ')" }
        elseif ($unknown.Count -gt 0) { "$($unknown.Count) table(s) UNVERIFIABLE ($($unknown -join ', ')) -- treat the verdict below as partial; " + $(if ($needBecauseVersion) { "schema version advanced $DeployedSchemaVersion -> $PulledSchemaVersion" } else { 'column drift detected on the tables that COULD be read' }) }
        elseif ($missing.Count -gt 0 -and $needBecauseVersion) { "missing table(s): $($missing -join ', '); + schema version advanced $DeployedSchemaVersion -> $PulledSchemaVersion" }
        elseif ($missing.Count -gt 0) { "missing table(s) need create: $($missing -join ', ')" }
        elseif ($needBecauseCols -and $needBecauseVersion) { "column drift detected + schema version advanced $DeployedSchemaVersion -> $PulledSchemaVersion" }
        elseif ($needBecauseCols) { 'column drift detected vs the deployed DB (add/drop/migrate)' }
        elseif ($needBecauseVersion) { "schema version advanced $DeployedSchemaVersion -> $PulledSchemaVersion (data migration)" }
        else { 'deployed DB already conforms to the pulled schema -- no upgrade needed' }

    return [pscustomobject]@{
        SqlUpdateRequired     = [bool]$required
        reason                = $reason
        tables                = $tablePlans.ToArray()
        missingTables         = $missing.ToArray()
        # BUG-24: tables whose state could not be READ. Never folded into missingTables --
        # a caller that halts on drift must be able to tell "the DB says it needs work"
        # from "I could not ask the DB".
        unverifiableTables    = $unknown.ToArray()
        deployedSchemaVersion = "$DeployedSchemaVersion"
        pulledSchemaVersion   = "$PulledSchemaVersion"
    }
}

# ---- combined detection (pure) --------------------------------------------
function Get-PimUpdateDetection {
    <#
      The combined detect result -- the -DetectOnly payload. Wraps the GUI plan + SQL plan into
      one object the orchestrator prints and (when -Apply) acts on. NO side effects.
      Returns { SqlUpdateRequired; GuiUpdateRequired; AnyUpdateRequired; details = { gui; sql } }.
    #>
    param(
        [Parameter(Mandatory)][object]$GuiPlan,
        [Parameter(Mandatory)][object]$SqlPlan
    )
    $gui = [bool]$GuiPlan.GuiUpdateRequired
    $sql = [bool]$SqlPlan.SqlUpdateRequired
    return [pscustomobject]@{
        SqlUpdateRequired = $sql
        GuiUpdateRequired = $gui
        AnyUpdateRequired = ($gui -or $sql)
        details           = [pscustomobject]@{ gui = $GuiPlan; sql = $SqlPlan }
    }
}

# ---- pull-source normalization (pure) -------------------------------------
function Get-PimUpdateSourceProfile {
    <#
      Normalize the two pull PATHS into one profile the orchestrator can branch on, so a single
      script handles BOTH:
        * 'git-pull'        : community / local / VM -- a `git pull` of the public repo. Store is
                              SQLEXPRESS or Azure SQL; the Manager runs locally. Build = local
                              build/package + relaunch (no ACR roll).
        * 'sync-automateit' : hosted -- the sync-automateit pull. Store is Azure SQL; the Manager
                              runs on Container Apps. Build = az acr build; deploy = roll the ACA
                              revision to the freshly-built image.
        * 'from-master'     : MSP MANAGED/SLAVE downlink (s31 S5/S6) -- the managed tenant pulls the
                              ring's signed template/baseline FROM THE managing tenant (pull-not-push;
                              ring-gated). The CODE update path mirrors the managed tenant's hosting:
                              CENTRAL-hosted (S5) rolls the central ACA revision (acr-build/aca-roll);
                              LOCAL-hosted (S6) does a local build/relaunch -- so the caller passes
                              -ManagedHosting central|local.
                              ringGated is TRUE = "this scenario CONSUMES a ring plan" (AutomateIT
                              RING-1 plane 2 -- see engine/_shared/PIM-RingGate.ps1). It is a
                              DECLARATION, not the gate itself: the decision is made by the vendored
                              platform core, never by PIM-private hold/allow logic.
                              ⚠️ This line previously claimed "the pull only takes the ring's
                              approved version (never a version above the tenant's ring)". That was
                              NOT true as built -- the managing tenant publishes ONE baseline-latest.json and
                              the managed tenant always pulled latest, ring-filtering only the ADMIN
                              SET, never the version. The version gate now exists in
                              Get-PimDownlinkPlan but is OPT-IN via -RingPlan (inert without it, per
                              the non-breaking rule). See docs/REQUIREMENTS.md sec.33 BUG-29.
      Returns { source; buildMode; deployMode; isHosted; ringGated; supported; unsupportedReason } --
      buildMode in {acr-build, local-build}, deployMode in {aca-roll, local-relaunch}.
      🔴 IMP-43: local-relaunch (a local/VM Manager: local build + relaunch, SQLEXPRESS) is NOT a
      supported v2 runtime -- v2 runs on Container Apps only. The profile says so (supported=$false)
      and the orchestrator REFUSES to apply it, instead of half-running it: before this, a git-pull
      update of a hosted environment built an image, rolled nothing, and reported deployed=True.
      The branch is kept (not deleted) so detection still reads, and so the refusal names itself.
      A -Scenario (S1..S6, all Container Apps) corrects isHosted in the orchestrator, and that
      corrected profile is the one that decides.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('git-pull','sync-automateit','from-master')][string]$Source,
        [ValidateSet('central','local')][string]$ManagedHosting = 'local'
    )
    $no = 'the local/VM runtime (local build + relaunch of a local Manager, SQLEXPRESS) is not supported in PIM v2 -- v2 runs on Container Apps only'
    if ($Source -eq 'sync-automateit') {
        return [pscustomobject]@{ source = 'sync-automateit'; buildMode = 'acr-build'; deployMode = 'aca-roll'; isHosted = $true; ringGated = $false; supported = $true; unsupportedReason = '' }
    }
    if ($Source -eq 'from-master') {
        if ($ManagedHosting -eq 'central') {
            return [pscustomobject]@{ source = 'from-master'; buildMode = 'acr-build'; deployMode = 'aca-roll'; isHosted = $true; ringGated = $true; supported = $true; unsupportedReason = '' }
        }
        return [pscustomobject]@{ source = 'from-master'; buildMode = 'local-build'; deployMode = 'local-relaunch'; isHosted = $false; ringGated = $true; supported = $false; unsupportedReason = $no }
    }
    return [pscustomobject]@{ source = 'git-pull'; buildMode = 'local-build'; deployMode = 'local-relaunch'; isHosted = $false; ringGated = $false; supported = $false; unsupportedReason = $no }
}

function Assert-PimUpdateRuntimeSupported {
    <#
      IMP-43. THROWS when an update is about to be APPLIED on a runtime v2 does not support (the
      local/VM relaunch path). -UpdateProfile is the orchestrator's FINAL profile (after any -Scenario
      correction). Detect-only never calls this: reading is harmless, half-applying is not.
    #>
    param([Parameter(Mandatory)][object]$UpdateProfile, [string]$Caller = 'update')
    if ([bool]$UpdateProfile.isHosted) { return }
    $why = if ("$($UpdateProfile.unsupportedReason)".Trim()) { "$($UpdateProfile.unsupportedReason)" } else { 'this is not a Container Apps deployment' }
    throw ("$Caller`: REFUSED -- $why. Nothing was built, rolled or upgraded. If this environment IS on Container Apps, " +
           "run the update with -Scenario <S1..S6> or -Source sync-automateit so it takes the container path.")
}

# ---- build plan (pure) ----------------------------------------------------
function Get-PimBuildPlan {
    <#
      When a GUI update is needed, the plan to BUILD a fresh Manager image FROM THE PULLED CODE.
      This is the GAP the lifecycle adds: sync-automateit / Update-PimContainers -SkipBuild only
      ROLL a pre-built image; nothing built the new image from a fresh pull. Hosted => an
      `az acr build` (Build-PimManagerImage.ps1). Community => a local build/package + relaunch.

      -GuiUpdateRequired : from Get-PimGuiUpdatePlan.
      -Source            : 'git-pull' | 'sync-automateit' | 'from-master' (MSP managed downlink, S5/S6).
      -ManagedHosting    : 'central' | 'local' -- only consulted when Source='from-master' (the
                           managed tenant's hosting: S5 central => ACR build; S6 local => local build).
      -ImageTag          : the tag to build (the orchestrator derives it -- usually the pulled VERSION).
      Returns { BuildRequired; buildMode; imageTag; imageRepo; reason }.
    #>
    param(
        [Parameter(Mandatory)][bool]$GuiUpdateRequired,
        [Parameter(Mandatory)][ValidateSet('git-pull','sync-automateit','from-master')][string]$Source,
        [string]$ImageTag,
        [string]$ImageRepo = 'pim-manager',
        [ValidateSet('central','local')][string]$ManagedHosting = 'local'
    )
    $profile = Get-PimUpdateSourceProfile -Source $Source -ManagedHosting $ManagedHosting
    if (-not $GuiUpdateRequired) {
        return [pscustomobject]@{ BuildRequired = $false; buildMode = $profile.buildMode; imageTag = "$ImageTag"; imageRepo = $ImageRepo;
            reason = 'no GUI update -- nothing to build (SQL-only upgrades do not need an image)' }
    }
    $ringNote = if ($profile.ringGated) { ' (ring-gated from-master downlink)' } else { '' }
    return [pscustomobject]@{ BuildRequired = $true; buildMode = $profile.buildMode; imageTag = "$ImageTag"; imageRepo = $ImageRepo;
        reason = $(if ($profile.isHosted) { "GUI update -- build $ImageRepo`:$ImageTag in ACR from the pulled code (az acr build)$ringNote" } else { "GUI update -- local build/package + relaunch the local Manager$ringNote" }) }
}

# ---- the ordered apply plan (pure) ----------------------------------------
function Get-PimUpdateApplyPlan {
    <#
      The whole 6-step apply plan as an ordered list of steps, GATED. With -DetectOnly the plan
      is detect-only (steps 2-6 are 'skip -- detect-only'). With the gate OPEN (-Apply) the
      steps that are actually needed are 'do', the rest 'skip'. The orchestrator walks this list
      and executes each 'do' step. NO side effects here -- just the plan.

      Inputs:
        -Detection        : Get-PimUpdateDetection result (gui/sql required + details).
        -BuildPlan        : Get-PimBuildPlan result.
        -Source           : 'git-pull' | 'sync-automateit' | 'from-master' (MSP managed downlink, S5/S6).
        -ManagedHosting   : 'central' | 'local' -- only consulted when Source='from-master'.
        -Apply            : the gate -- $false => detect-only (default-safe).
        -MonitorInPlace   : is the synthetic health monitor already deployed + fresh? (fact)
      Returns { detectOnly; steps = @( {step; action; do; detail} ... ) } in order:
        1 detect, 2 build, 3 deploy(gui)+schema(sql), 4 verify, 5 notify, 6 ensure-monitor.
    #>
    param(
        [Parameter(Mandatory)][object]$Detection,
        [Parameter(Mandatory)][object]$BuildPlan,
        [Parameter(Mandatory)][ValidateSet('git-pull','sync-automateit','from-master')][string]$Source,
        [switch]$Apply,
        [bool]$MonitorInPlace = $false,
        [ValidateSet('central','local')][string]$ManagedHosting = 'local'
    )
    $profile = Get-PimUpdateSourceProfile -Source $Source -ManagedHosting $ManagedHosting
    $detectOnly = -not $Apply
    $steps = New-Object System.Collections.Generic.List[object]

    function _step([int]$n,[string]$name,[bool]$needed,[string]$detail) {
        $do = ($needed -and -not $detectOnly)
        $action = if ($detectOnly) { 'skip -- detect-only' } elseif ($needed) { 'do' } else { 'skip -- not needed' }
        [pscustomobject]@{ step = $n; name = $name; do = $do; action = $action; detail = $detail }
    }

    # 1. detect always runs (even detect-only).
    $steps.Add([pscustomobject]@{ step = 1; name = 'detect'; do = $true; action = 'do';
        detail = "GuiUpdateRequired=$($Detection.GuiUpdateRequired); SqlUpdateRequired=$($Detection.SqlUpdateRequired)" }) | Out-Null
    # 2. build (only if a GUI update is needed).
    $steps.Add((_step 2 'build' ([bool]$BuildPlan.BuildRequired) $BuildPlan.reason)) | Out-Null
    # 3. deploy: roll the freshly-built image (GUI) and/or apply the idempotent SQL upgrade.
    $deployNeeded = ([bool]$Detection.GuiUpdateRequired -or [bool]$Detection.SqlUpdateRequired)
    $deployDetail = @()
    if ($Detection.GuiUpdateRequired) { $deployDetail += $(if ($profile.isHosted) { 'roll ACA to the freshly-built image (NOT -SkipBuild path)' } else { 'relaunch the local Manager on the freshly-built package' }) }
    if ($Detection.SqlUpdateRequired) { $deployDetail += 'apply idempotent SQL schema upgrade (preflight -> apply -> re-preflight; never destructive)' }
    if (-not $deployDetail) { $deployDetail = @('nothing to deploy') }
    $steps.Add((_step 3 'deploy' $deployNeeded ($deployDetail -join ' + '))) | Out-Null
    # 4. verify: hosted smoke; auto-rollback on failure. Runs whenever we deployed.
    $steps.Add((_step 4 'verify' $deployNeeded 'run hosted smoke; auto-rollback on failure (prior revision; SQL preflight gate before apply)')) | Out-Null
    # 5. notify: always email the outcome when we applied anything (success OR failure).
    $steps.Add((_step 5 'notify' $deployNeeded 'email update outcome (built/deployed/upgraded; success or failure) to the owner')) | Out-Null
    # 6. ensure-monitor: refresh/deploy the synthetic health monitor after the update. Needed
    #    whenever it is NOT already in place (independent of whether code changed).
    $monNeeded = (-not $MonitorInPlace)
    $steps.Add((_step 6 'ensure-monitor' $monNeeded $(if ($MonitorInPlace) { 'health monitor already in place + fresh' } else { 'health monitor missing/stale -- deploy/refresh the synthetic monitor (reuse feat/synthetic-monitor)' }))) | Out-Null

    return [pscustomobject]@{ detectOnly = $detectOnly; source = $Source; steps = $steps.ToArray() }
}

# ---- verify verdict (pure) ------------------------------------------------
function Get-PimVerifyVerdict {
    <#
      Turn the post-deploy verification into a verdict + rollback plan. We reuse the hosted smoke
      (tests/live/Test-PimManagerHostedSmoke.ps1) and the sync core's health verdict + rollback
      plan -- never re-implement them. Healthy = exit 0 + zero fails. On failure, roll back to
      the captured pre-update revision.
        -ExitCode / -FailCount : the smoke result.
        -PreviousRevision      : the captured rollback target.
        -RollbackOnUnverified  : roll back when the smoke SKIPPED (exit 2) as well as when it failed.
      Returns { Healthy; State = healthy|unverified|failed; rollback = <Get-PimSyncRollbackPlan> }.
      BUG-172: exit 2 (the smoke skipped a check) is NEVER Healthy. Whether it also rolls back is the
      caller's decision: a path whose roll was already gated by the roller's release gate may keep the
      revision as UNVERIFIED (action 'none', said out loud) rather than roll back a deploy that passed.
    #>
    param([int]$ExitCode = 0, [int]$FailCount = 0, [string]$PreviousRevision, [switch]$RollbackOnUnverified)
    $state = if (Get-Command Get-PimSyncHealthState -ErrorAction SilentlyContinue) {
        Get-PimSyncHealthState -ExitCode $ExitCode -FailCount $FailCount
    } elseif ($FailCount -gt 0) { 'failed' } elseif ($ExitCode -eq 0) { 'healthy' } elseif ($ExitCode -eq 2) { 'unverified' } else { 'failed' }
    $healthy = ($state -eq 'healthy')
    if ($state -eq 'unverified' -and -not $RollbackOnUnverified) {
        $rb = [pscustomobject]@{ action='none'; revision=''; reason='health check did NOT RUN in full (skipped) -- UNVERIFIED: not healthy, not rolled back' }
        return [pscustomobject]@{ Healthy = $false; State = $state; rollback = $rb }
    }
    $rb = if (Get-Command Get-PimSyncRollbackPlan -ErrorAction SilentlyContinue) {
        Get-PimSyncRollbackPlan -Healthy $healthy -PreviousRevision $PreviousRevision -Unverified:($state -eq 'unverified')
    } else {
        if ($healthy) { [pscustomobject]@{ action='none'; revision=''; reason='healthy' } }
        elseif ("$PreviousRevision".Trim()) { [pscustomobject]@{ action='rollback'; revision="$PreviousRevision".Trim(); reason='unhealthy -- roll back' } }
        else { [pscustomobject]@{ action='none'; revision=''; reason='unhealthy, no rollback target' } }
    }
    return [pscustomobject]@{ Healthy = [bool]$healthy; State = $state; rollback = $rb }
}

# ---- notify plan (pure) ---------------------------------------------------
function Get-PimNotifyPlan {
    <#
      Build the update-outcome notification -- the subject + token set + recipient + severity --
      that the orchestrator hands to the EXISTING mailer (Send-PimNotifyMail, reusing the
      synthetic-monitor mail path). This is PURE: it composes the message, it does NOT send.

      Inputs:
        -Outcome      : 'success' | 'failure' | 'rolledback' | 'noop'
        -Source       : 'git-pull' | 'sync-automateit' | 'from-master' (IMP-43: every source the
                        profile accepts; the orchestrator used to be unable to notify for from-master)
        -Detection    : Get-PimUpdateDetection result (what was needed).
        -Built/-Deployed/-SchemaUpgraded : what actually happened (bools).
        -ImageTag     : the tag built/deployed (when any).
        -Recipient    : owner mailbox (default the project owner).
        -Error        : failure detail (when Outcome=failure/rolledback).
      Returns { send; type; recipient; severity; subject; tokens } -- `send` is $false for noop.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('success','failure','rolledback','noop')][string]$Outcome,
        [Parameter(Mandatory)][ValidateSet('git-pull','sync-automateit','from-master')][string]$Source,
        [object]$Detection,
        [bool]$Built,
        [bool]$Deployed,
        [bool]$SchemaUpgraded,
        [string]$ImageTag,
        # 🔴 NO DEFAULT RECIPIENT -- BUG-28, which was fixed at the orchestrator and survived here.
        # This was the operator's own mailbox, shipping to every customer as the fallback: a
        # customer's update outcome, tenant name and failure detail addressed to a stranger. The
        # caller already treats an empty recipient as "skip notification", which is the correct
        # behaviour -- a notification is not the deploy, and it must never reach somebody else.
        # 🪤 Found by the structural audit, not by reading: the orchestrator's comment says this
        # class was dealt with, and the pure core it calls still carried it.
        [string]$Recipient = '',
        [string]$ErrorDetail
    )
    $sev = switch ($Outcome) { 'success' { 'info' } 'noop' { 'info' } 'rolledback' { 'warning' } 'failure' { 'critical' } default { 'info' } }
    $what = @()
    if ($Built)          { $what += "built image $ImageTag" }
    if ($Deployed)       { $what += 'deployed (rolled) the Manager' }
    if ($SchemaUpgraded) { $what += 'applied SQL schema upgrade' }
    if (-not $what)      { $what = @('no changes') }
    $subjectMap = @{
        success    = "PIM update OK ($Source): $($what -join ', ')"
        failure    = "PIM update FAILED ($Source)"
        rolledback = "PIM update ROLLED BACK ($Source) -- verification failed"
        noop       = "PIM update: nothing to do ($Source)"
    }
    $tokens = @{
        Outcome        = $Outcome
        Source         = $Source
        WhatHappened   = ($what -join ', ')
        ImageTag       = "$ImageTag"
        GuiUpdate      = $(if ($Detection) { "$($Detection.GuiUpdateRequired)" } else { '' })
        SqlUpdate      = $(if ($Detection) { "$($Detection.SqlUpdateRequired)" } else { '' })
        Severity       = $sev
        ErrorDetail    = "$ErrorDetail"
        TimestampUtc   = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    return [pscustomobject]@{
        send      = ($Outcome -ne 'noop')
        type      = 'update-outcome'
        recipient = $Recipient
        severity  = $sev
        subject   = $subjectMap[$Outcome]
        tokens    = $tokens
    }
}

# ---- ensure-monitor plan (pure) -------------------------------------------
function Get-PimMonitorEnsurePlan {
    <#
      Step 6: make sure the deployable health monitor (the synthetic monitor from
      feat/synthetic-monitor: checks Manager + CEH health every ~5-15 min, emails the owner on
      failure, debounced) is IN PLACE/refreshed after the update -- deploy/refresh it if missing
      or stale. PURE: decides ensure|refresh|noop; the orchestrator runs the monitor's own
      deploy script (we REUSE it, never duplicate the monitor).

      Inputs (FACTS):
        -MonitorDeployed   : is a monitor currently deployed? (e.g. an ACA job / scheduled task exists)
        -DeployedMonitorHash : content hash of the deployed monitor (blank = unknown).
        -PulledMonitorHash   : content hash of the monitor in the freshly-pulled code (blank = no monitor in pull).
        -IntervalMinutes     : the configured cadence (validated to the 5-15 min window).
      Returns { action; reason; intervalMinutes } -- action in {ensure (deploy missing),
      refresh (redeploy stale), noop (already in place + fresh)}.
    #>
    param(
        [bool]$MonitorDeployed = $false,
        [string]$DeployedMonitorHash,
        [string]$PulledMonitorHash,
        [int]$IntervalMinutes = 10
    )
    # clamp/validate cadence into the documented 5-15 min debounced window.
    $iv = $IntervalMinutes
    if ($iv -lt 5)  { $iv = 5 }
    if ($iv -gt 15) { $iv = 15 }

    if (-not $MonitorDeployed) {
        return [pscustomobject]@{ action = 'ensure'; reason = 'health monitor not deployed -- deploy the synthetic monitor (reuse feat/synthetic-monitor)'; intervalMinutes = $iv }
    }
    $dh = "$DeployedMonitorHash".Trim().ToLowerInvariant()
    $ph = "$PulledMonitorHash".Trim().ToLowerInvariant()
    if ($ph -and $dh -and ($ph -ne $dh)) {
        return [pscustomobject]@{ action = 'refresh'; reason = 'health monitor deployed but the pulled monitor differs -- refresh it'; intervalMinutes = $iv }
    }
    if ($ph -and -not $dh) {
        return [pscustomobject]@{ action = 'refresh'; reason = 'health monitor deployed but its content hash is unknown -- refresh to a known-good version'; intervalMinutes = $iv }
    }
    return [pscustomobject]@{ action = 'noop'; reason = 'health monitor already in place + fresh'; intervalMinutes = $iv }
}

# ---- SEC-LANE-1 (framework, owner 2026-11-14 "build tonight") -- THE SHORT IMAGE-ONLY UPDATE PATH ---------------------------
# An IMAGE-ONLY release is <release>.N (3.1.23 -> 3.1.23.1): built by image-patch-release.ps1 from <release>'s TAG, changing
# only the image inputs (base digests = OS / .NET / PowerShell patches, the pinned sign-in front) -- the SAME code and the
# SAME schema. release-pim-fix.ps1 refuses a 4-part version whose diff from its base tag touches any other file, so the
# version name is the proof. On such a roll the updater swaps images only: NO schema step and NO SCHEMA-QUIESCE wait, so a
# running PIM job never holds a security patch back (a running execution keeps its image; the next one takes the new one).
# Anything else -- a 3-part target, a different base, an unreadable running version, a target not newer -- is a full update.
# COMMUNITY-IMAGE-PATCH-1 (b) (3.1.84): the SAME rule for Pro and Community (one call in the update job, after either pull).
# -Manifest = the VERIFIED signed manifest of this pull ($null when the source has none): a manifest that says the release is NOT
# image-only (imageOnly = false -- code changed) is a full update even under a 4-part name. No such field = the name decides.
function Get-PimImageOnlyUpdateDecision {
    param([AllowEmptyString()][string]$RunningVersion = '', [AllowEmptyString()][string]$TargetVersion = '', $Manifest = $null)
    $r = "$RunningVersion".Trim(); $t = "$TargetVersion".Trim()
    $full = { param($why) [pscustomobject]@{ imageOnly = $false; base = ''; reason = $why } }
    $tm = [regex]::Match($t, '^(\d+\.\d+\.\d+)\.(\d+)$')
    if (-not $tm.Success) { return (& $full "a full update: the target '$t' is not an image-only version (<release>.N)") }
    if ($null -ne $Manifest) {
        $mio = $null
        if ($Manifest -is [System.Collections.IDictionary]) { if ($Manifest.Contains('imageOnly')) { $mio = $Manifest['imageOnly'] } }
        elseif ($Manifest.PSObject.Properties['imageOnly']) { $mio = $Manifest.imageOnly }
        if ($null -ne $mio -and -not ($mio -eq $true -or "$mio".Trim() -eq 'true')) {
            return (& $full "a full update: the signed manifest of $t says it is NOT image-only (imageOnly = $mio -- code changed)")
        }
    }
    $rm = [regex]::Match($r, '^(\d+\.\d+\.\d+)(?:\.(\d+))?$')
    if (-not $rm.Success) { return (& $full "a full update: the running version '$r' is not readable") }
    $tBase = $tm.Groups[1].Value; $rBase = $rm.Groups[1].Value
    $tN = [int]$tm.Groups[2].Value; $rN = $(if ($rm.Groups[2].Success) { [int]$rm.Groups[2].Value } else { 0 })
    if ($rBase -ne $tBase) { return (& $full "a full update: $t is an image-only build of $tBase, but this install runs $r") }
    if ($tN -le $rN) { return (& $full "a full update: $t is not newer than the running $r") }
    [pscustomobject]@{ imageOnly = $true; base = $tBase
        reason = "image-only release $t of $tBase (the same code and schema as the running $r): images are swapped, the schema step and the wait for running jobs are skipped" }
}
