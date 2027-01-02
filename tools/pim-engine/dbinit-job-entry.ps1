#Requires -Version 7.0
<#
    dbinit-job-entry.ps1 -- the environment sets up its OWN database, from inside.

    🔑 WHY THIS RUNS IN A CONTAINER AND NOT ON A DEPLOY HOST.
    A policy-restricted tenant creates Azure SQL with publicNetworkAccess disabled. That is correct
    -- SQL needs no inbound path from the internet -- but it means a deploy host OUTSIDE the VNet
    has no route to the server at all, and the deploy used to connect from there to create the
    contained users. Making the deploy identity the Entra admin only moved the problem: it handed
    administration to the one identity that cannot reach the server.

    This job is inside the VNet, so it reaches SQL over the private endpoint, and it carries the
    USER-ASSIGNED managed identity that IS the server's Entra admin. Network access and admin
    rights, both from inside. Nothing public, no jump box, no credential anywhere.

    🪤 THE CONTAINER CARRIES SEVERAL IDENTITIES (system-assigned, the ACR pull identity, and the SQL
    admin), and IMDS returns the SYSTEM one unless asked otherwise -- which here is the identity
    with NO database rights at all. PIM_DBINIT_MI_CLIENT_ID names the one to use, and it is a client
    id, not a secret.

    Every decision -- which principals, what SID, the exact DDL -- is made by
    engine/_shared/PIM-SqlBootstrap.ps1 and proven offline in tests/Test-PimSqlBootstrap.ps1. This
    file only connects, executes and verifies.

    Exit 0 only when every requested principal was READ BACK with the right SID and roles.
#>
$ErrorActionPreference = 'Stop'

$here    = Split-Path -Parent $MyInvocation.MyCommand.Path
$solRoot = Split-Path -Parent (Split-Path -Parent $here)     # SOLUTIONS/PIM4EntraPS

function Say ($m, $c = 'Gray') { try { Write-Host "  $m" -ForegroundColor $c } catch { [Console]::Out.WriteLine("  $m") } }
function Step($m) { try { Write-Host "[dbinit] $m" -ForegroundColor Cyan } catch { [Console]::Out.WriteLine("[dbinit] $m") } }

Step 'start'

# 🪤 DOT-SOURCED, NOT GUARDED WITH Get-Command. A `if (Get-Command X)` around a function this entry
# point never LOADS is the inert-capability class: the step reports "skipped" truthfully and
# forever, and reads as covered.
. (Join-Path $solRoot 'engine/_shared/PIM-Rest.ps1')
# QUIESCE-DIED-1 (1): a process liveness line every 5 min (never fails the job)
. (Join-Path $solRoot 'engine/_shared/PIM-Beat.ps1')
$pimBeat = Start-PimBeat; if ($pimBeat.started -or $pimBeat.reason -match 'could not') { Write-Host "[beat] $($pimBeat.reason)" }
. (Join-Path $solRoot 'engine/_shared/PIM-SqlStore.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-SqlBootstrap.ps1')
# PIM 100.156 B: the access catalog decides each principal's roles (Get-PimSqlComponentAccess) -- loaded BEFORE the plan.
. (Join-Path $solRoot 'engine/_shared/PIM-InstallNames.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-SqlAccess.ps1')
# DATA-PIM-001: Manager access is a row in pim.AccessGrant, written only through pim.usp_AccessGrantSet (the first-SuperAdmin seed)
. (Join-Path $solRoot 'engine/_shared/PIM-AccessGrant.ps1')
# DBINIT-STEP-FILTER (framework 8.18 amended; PIM 3.0.51): the step filter's rules live beside the schema quiesce they extend,
# and the "no open Support session before a re-sign" read is the support-access module's own state read.
. (Join-Path $solRoot 'engine/_shared/PIM-SchemaQuiesce.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-SupportJit.ps1')
# SECAUDIT-1a 4a (PIM 104.8): the Support app's LEGACY standing db_owner, removed after both proofs (step
# support-legacy-owner, a REMOVAL: never in a grants-only run). The rules first, then the job-only statements.
. (Join-Path $solRoot 'engine/_shared/PIM-SupportLegacyOwner.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-SupportLegacyOwnerSql.ps1')
# NO-PERSON-DB-ADMIN D2 (framework 12.23 / SEC-08): the SCHEMA UPGRADE of an existing store (PIM_DBINIT_SCHEMA_UPGRADE), asked by
# the deploy's 'schema' step on an existing install instead of connecting as the signed-in person. The same guard + conformance
# builder the updater uses; Initialize-PimSqlStore calls Get-PimChangeQueueDdl.
. (Join-Path $solRoot 'engine/_shared/PIM-ChangeQueue.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-SchemaConformance.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-UpdateLifecycle.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-UpdateSource.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-DbInitSchemaUpgrade.ps1')
# FIRST-SUPERADMIN-1 (Invardia 2026-11-20): the first SuperAdmin of a private first install comes from ONE Key Vault secret in
# the install's own vault (PIM_KeyVaultId names the vault -- nothing about a person rides the definition or the start).
. (Join-Path $solRoot 'engine/_shared/PIM-FirstAdminSeed.ps1')
# PRIVATE-SUPPORT-READ-1 (owner decision 15f4b90b): the support read schema (pimsupportread), the shared helper's journal VERBATIM,
# the 15 views and the read identity id-pim-support-read with exactly its approved rights -- step support-read, asked by
# PIM_DBINIT_SUPPORT_READ ({ clientId }). The helper (vendored byte for byte) renders the journal and reads it back.
. (Join-Path $solRoot 'engine/_shared/vendor/support-query/SupportQuery.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-SupportQuery.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-SupportQueryDeploy.ps1')   # the admin deploy (CREATE USER / GRANT / DENY): this job only

# PIM_DBINIT_STEPS (per execution): unset / 'all' = every step, as before; 'grants' = ONLY the part that may run BESIDE a running
# PIM job (users, role membership, the access roles + grants; a re-sign of the access procedure only while no Support session is
# open). Every other step keeps waiting for the run end (SCHEMA-QUIESCE-818). Anything else is refused before anything is read.
$stepF = ConvertTo-PimDbInitStepFilter -Value "$($env:PIM_DBINIT_STEPS)"
if (-not $stepF.ok) { Say "REFUSED: $($stepF.reason)" 'Red'; exit 2 }
$grantsOnly = ($stepF.filter -eq 'grants')

# SUPPORT-STEP-ONLY-1: a start whose ask says "only" runs the support step and nothing else, whatever the job's other settings
# ask for. Every other setting of this job is put aside in THIS process before one of them is read (its definition stays as it is).
# A step name that is empty or not known, or an ask that is too old = nothing runs. Without "only" nothing here applies.
$slOnlyAsk = ConvertTo-PimSupportLegacyOwnerAsk -Value "$([Environment]::GetEnvironmentVariable((Get-PimSupportLegacyOwnerEnvName)))"
$supportOnly = [bool]$slOnlyAsk.only
if ($supportOnly) {
    if (-not $slOnlyAsk.ok) { Say "REFUSED: $($slOnlyAsk.reason)" 'Red'; exit 2 }
    if ($grantsOnly) { Say "REFUSED: $(Get-PimDbInitStepsSettingName) = grants, but this start is for the support step alone, which waits for the run end -- nothing was connected to or changed" 'Red'; exit 2 }
    foreach ($n in @(Get-PimDbInitSupportOnlyClearNames -Names @([Environment]::GetEnvironmentVariables().Keys))) { [Environment]::SetEnvironmentVariable($n, $null) }
    $env:PIM_DBINIT_PRINCIPALS = '[]'
    Say "this start is for one step only: $(Get-PimSupportLegacyOwnerStepId). No other step of this job runs." 'Cyan'
}

$sqlServer = "$($env:PIM_SqlServer)".Trim()
$sqlDb     = "$($env:PIM_SqlDatabase)".Trim(); if (-not $sqlDb) { $sqlDb = 'PimPlatform' }
$miCid     = "$($env:PIM_DBINIT_MI_CLIENT_ID)".Trim()
$rawPrin   = "$($env:PIM_DBINIT_PRINCIPALS)".Trim()

if (-not $sqlServer) { Say 'PIM_SqlServer is not set -- refusing to guess which database to set up.' 'Red'; exit 2 }
if (-not $rawPrin)   { Say 'PIM_DBINIT_PRINCIPALS is not set -- nothing to create. That is a configuration error, not an empty job.' 'Red'; exit 2 }

# The identity to authenticate AS. Without it IMDS hands back the system-assigned identity, which
# is precisely the one this job is about to grant rights to -- and which has none yet.
if ($miCid) {
    $global:PIM_ManagedIdentityClientId = $miCid
    Say "authenticating as user-assigned identity $miCid (the SQL Entra admin)"
} else {
    Say 'PIM_DBINIT_MI_CLIENT_ID is not set -- falling back to the system-assigned identity.' 'Yellow'
    Say 'That identity is usually NOT the SQL admin, so expect "Login failed for user" rather than a rights error.' 'Yellow'
}

$principals = $null
try { $principals = @($rawPrin | ConvertFrom-Json) } catch {
    Say "PIM_DBINIT_PRINCIPALS is not valid JSON: $($_.Exception.Message)" 'Red'; exit 2
}

# UPDATER-OLD-USER-OWNER-1: the old updater user is never made again once id-pim-updater is there (here: in the settings; after the
# connection below: in the database)
$djAccess = $null; try { if ("$($env:PIM_DBINIT_SQL_ACCESS)".Trim()) { $djAccess = "$($env:PIM_DBINIT_SQL_ACCESS)".Trim() | ConvertFrom-Json } } catch { $djAccess = $null }
$djOld = Get-PimDbInitOldUpdaterSkip -Principals @($principals | ForEach-Object { $_ }) -Access $djAccess
foreach ($l in @($djOld.lines)) { Say $l 'Yellow' }
$plan = Get-PimSqlBootstrapPlan -Principals @($djOld.principals)
foreach ($p in @($plan.problems)) { Say "PROBLEM: $p" 'Red' }
if (@($plan.problems).Count) {
    # 🔒 REFUSE THE WHOLE RUN. A partially-created set of users is the worst outcome: the deploy
    # reports success and one app cannot log in, which is found days later.
    Say 'refusing to create a PARTIAL set of database users.' 'Red'
    exit 1
}
# OPEN-06: the updater writes this job on EVERY install with PIM_DBINIT_PRINCIPALS = [] (no user to create). An EMPTY list
# skips only the user step; the schema, the access model, the feature gates, the Manager access and the update record still
# run when they are asked for. Nothing at all asked for = exit 0. (An UNSET list is still a configuration error, exit 2.)
$otherWork = @('PIM_DBINIT_SCHEMA', 'PIM_DBINIT_SCHEMA_UPGRADE', 'PIM_DBINIT_DROP_USERS', 'PIM_DBINIT_SQL_ACCESS', 'PIM_DBINIT_FEATURE_GATES', 'PIM_DBINIT_FEATURE_DISABLE', 'PIM_DBINIT_MANAGER_ACCESS', 'PIM_DBINIT_UPDATE_SEED', 'PIM_DBINIT_SUPPORT_LEGACY_OWNER', (Get-PimSupportQueryNames).dbinitEnv, (Get-PimFirstAdminVaultEnvName), (Get-PimInstallNamesDbInitSettingName)) |
             Where-Object { $v = "$([Environment]::GetEnvironmentVariable($_))".Trim(); $v -and ($_ -ne 'PIM_DBINIT_SCHEMA' -or $v -in @('1', 'true', 'yes', 'TRUE', 'Yes')) }
if (-not @($plan.users).Count) {
    if (-not @($otherWork).Count) { Say 'no principals to create and nothing else asked for.' 'Yellow'; exit 0 }
    Say "no principals to create -- the user step is skipped; continuing with: $(@($otherWork) -join ', ')" 'DarkGray'
}

# ---- DBINIT-STEP-FILTER: which steps this execution runs -------------------------------------------------------------------
# The steps it would run without a filter (the SAME conditions as the blocks below), and the ones a starter asked for on
# purpose. Without a filter every asked step runs ($runStep is always true -- today's behaviour). With 'grants' only the grants
# kind runs; a default step of the job's definition (base schema, statistics, templates) is held with one line, and an explicit
# ask that is not a grant (feature gates, Manager access, the update ring record, run 2) refuses the whole run, before connecting.
$djTrue = @('1', 'true', 'yes', 'TRUE', 'Yes')
$askedSteps = New-Object System.Collections.Generic.List[string]; $explicitSteps = New-Object System.Collections.Generic.List[string]
if (@($plan.users).Count) { [void]$askedSteps.Add('users') }
if ("$($env:PIM_DBINIT_DROP_USERS)".Trim()) { [void]$askedSteps.Add('drop-old-users'); [void]$explicitSteps.Add('drop-old-users') }

if ("$($env:PIM_DBINIT_SCHEMA)".Trim() -in $djTrue) { [void]$askedSteps.Add('schema') }
# NO-PERSON-DB-ADMIN D2 (decision A: no setting rides a start): the schema upgrade of an EXISTING store is a DEFAULT step of
# the job's own definition (PIM_DBINIT_SCHEMA, which every database job carries) -- held, never refused, beside a run. Asked
# on purpose with PIM_DBINIT_SCHEMA_UPGRADE (an operator's setting) it is explicit (refused beside a run, never dropped).
$djUpgExplicit = Test-PimDbInitSchemaUpgradeAsked -Value "$([Environment]::GetEnvironmentVariable((Get-PimDbInitSchemaUpgradeSetting)))"
$djUpg = ($djUpgExplicit -or ("$($env:PIM_DBINIT_SCHEMA)".Trim() -in $djTrue))
if ($djUpg) { [void]$askedSteps.Add((Get-PimDbInitSchemaUpgradeStepId)) }
if ($djUpgExplicit) { [void]$explicitSteps.Add((Get-PimDbInitSchemaUpgradeStepId)) }
[void]$askedSteps.Add('statistics')
if ("$($env:PIM_DBINIT_SQL_ACCESS)".Trim()) {
    foreach ($s in @('access-prerequisites', 'access', 'access-facts')) { [void]$askedSteps.Add($s) }
    $djR2 = $false; try { $djSa = "$($env:PIM_DBINIT_SQL_ACCESS)".Trim() | ConvertFrom-Json; $djR2 = [bool]($djSa.PSObject.Properties['run2'] -and [bool]$djSa.run2) } catch { $djR2 = $false }
    if ($djR2) { [void]$askedSteps.Add('access-run2'); [void]$explicitSteps.Add('access-run2') }
}
# SQL-VA-BASELINE-1: an existing install gets the signed facts procedure of this version too -- a DEFAULT step of the definition
$djFactsAlone = ($askedSteps.Contains('schema') -and -not $askedSteps.Contains('access'))   # both decided above; no further read of a job setting
if ($djFactsAlone) { [void]$askedSteps.Add('access-facts') }
[void]$askedSteps.Add('policy-templates'); [void]$askedSteps.Add('mail-templates')
if ("$($env:PIM_DBINIT_FEATURE_GATES)$($env:PIM_DBINIT_FEATURE_DISABLE)".Trim()) { [void]$askedSteps.Add('feature-gates'); [void]$explicitSteps.Add('feature-gates') }
if ("$($env:PIM_DBINIT_MANAGER_ACCESS)".Trim()) { [void]$askedSteps.Add('manager-access'); [void]$explicitSteps.Add('manager-access') }
if ("$($env:PIM_DBINIT_UPDATE_SEED)".Trim()) { [void]$askedSteps.Add('update-seed'); [void]$explicitSteps.Add('update-seed') }
# MOVE-IDENTITIES-INSTALLNAMES-1: the identity mover's record write -- data, asked on purpose (refused beside a run under 'grants')
if ("$([Environment]::GetEnvironmentVariable((Get-PimInstallNamesDbInitSettingName)))".Trim()) { [void]$askedSteps.Add('install-names'); [void]$explicitSteps.Add('install-names') }
# PRIVATE-SUPPORT-READ-1: the setting stays on the job definition once setup / the updater set it -- a DEFAULT step of the
# definition (class schema: views + the journal procedure + grants), held with one line beside a run, never a refusal
$sqAsk = ConvertTo-PimSupportQueryDbInitAsk -Value "$([Environment]::GetEnvironmentVariable((Get-PimSupportQueryNames).dbinitEnv))"
if ($sqAsk.asked) { [void]$askedSteps.Add((Get-PimSupportQueryNames).dbinitStep) }
# SECAUDIT-1a 4a: the setting stays on the job definition once the updater set it, so it is a DEFAULT step of the definition
# (held, one line, under 'grants' -- never a refusal of a grants-only run); it runs only in a full run (after the quiesce)
$slAsk = ConvertTo-PimSupportLegacyOwnerAsk -Value "$([Environment]::GetEnvironmentVariable((Get-PimSupportLegacyOwnerEnvName)))"
if ($slAsk.asked -or -not $slAsk.ok) { [void]$askedSteps.Add((Get-PimSupportLegacyOwnerStepId)) }
$stepPlan = Get-PimSchemaQuiesceDbInitPlan -Filter $stepF.filter -Asked @($askedSteps.ToArray()) -Explicit @($explicitSteps.ToArray())
$runStep = { param($id) (-not $grantsOnly) -or (@($stepPlan.run) -contains "$id") }
if ($supportOnly) { $runStep = { param($id) "$id" -ceq (Get-PimSupportLegacyOwnerStepId) } }   # SUPPORT-STEP-ONLY-1
if ($grantsOnly) {
    foreach ($l in @($stepPlan.lines)) { Say $l $(if ($stepPlan.refused) { 'Red' } else { 'DarkGray' }) }
    if ($stepPlan.refused) { exit 2 }
    if (-not @($stepPlan.run).Count) { Say 'grants only: no grants step is asked for this run -- nothing connected to or changed.' 'Yellow'; exit 0 }
}

Step ("plan: " + $(if (@($plan.users).Count) { (@($plan.users) | ForEach-Object { $_.name }) -join ', ' } else { '(no users)' }))

# 🔴 BLAST-RADIUS GUARD, BEFORE ANY CONNECTION IS OPENED.
# This runs unattended, as a database admin, against a customer's production store. Its legitimate
# footprint is principals and role membership -- never a table, never a row. That is enforced here
# rather than asserted: every statement is checked, and anything data-destructive refuses the run.
foreach ($u in @($plan.users)) {
    $safe = Test-PimSqlBootstrapDdlSafe -Ddl $u.ddl
    if (-not $safe.ok) {
        Say "REFUSING TO RUN: the DDL for '$($u.name)' contains $(@($safe.violations) -join ', ')." 'Red'
        Say 'This job may only create principals and role membership. Nothing here should ever touch data.' 'Red'
        exit 1
    }
}
Say "blast-radius check: $(@($plan.users).Count) statement set(s), none touch tables, rows or schema contents" 'Green'

# ---- THE BASE SCHEMA, for the same reason the users are created here ---------------------------
# 🔑 A PRIVATE SQL SERVER HAS NO ROUTE FROM THE DEPLOY HOST, AND THAT APPLIES TO THE SCHEMA TOO.
# Invoke-PimUpdate applies sql/platform-schema.sql on a first install, from
# the deploy host, over a connection that simply cannot be opened in this topology. So the deploy
# would stand up a perfectly healthy Manager against an EMPTY database -- the §50/BUG-50 shape the
# updater's own comments call the worst one: every environment green, none of them functional.
# The files are applied here instead, from inside, in the same pass that creates the users.
# 🪤 ORDER MATTERS: users FIRST, schema SECOND. The apps authenticate as the contained users, and
# the conformance work the nightly in-cloud updater does later runs as them.
$schemaFiles = @()
if ("$($env:PIM_DBINIT_SCHEMA)".Trim() -in @('1','true','yes','TRUE','Yes') -and (& $runStep 'schema')) {   # DBINIT-STEP-FILTER: never under 'grants'
    # 2026-09-18 (IMP-46): sql/local-schema.sql (only the dead pim.LocalAdmins / pim.LocalResources)
    # was retired. The one shipped base-schema file is platform-schema.sql; the verify below still
    # requires tables in 'pim' after it runs (it creates pim.CentralAdmins + pim.TenantRoleProjection).
    foreach ($rel in @('sql/platform-schema.sql')) {
        $f = Join-Path $solRoot $rel
        if (-not (Test-Path -LiteralPath $f)) {
            Say "PIM_DBINIT_SCHEMA is set but '$rel' is missing from this image -- the store cannot be created." 'Red'
            exit 2
        }
        $sqlText = [IO.File]::ReadAllText($f)
        # 🔴 THE SAME BLAST-RADIUS QUESTION, ASKED OF A BIGGER FOOTPRINT, BEFORE CONNECTING.
        # Creating a table that does not exist cannot lose anything. DELETE/UPDATE/TRUNCATE/DROP
        # TABLE can, and none of them belongs in a shipped schema file -- so any of them refuses the
        # run rather than being executed and reported.
        $sSafe = Test-PimSqlSchemaFileSafe -Sql $sqlText
        if (-not $sSafe.ok) {
            Say "REFUSING TO RUN: '$rel' contains $(@($sSafe.violations) -join ', ')." 'Red'
            Say 'A shipped schema file may create and extend; it may never remove or rewrite existing data.' 'Red'
            exit 1
        }
        $schemaFiles += @{ rel = $rel; sql = $sqlText }
    }
    Say "blast-radius check: $(@($schemaFiles).Count) schema file(s), none remove or rewrite existing data" 'Green'
}

# A dry run prints the exact SQL and stops. Nothing is opened, nothing is executed.
if ("$($env:PIM_DBINIT_WHATIF)".Trim() -in @('1','true','yes','TRUE','Yes')) {
    Step 'WHATIF -- the exact SQL that WOULD run, and nothing else'
    foreach ($u in @($plan.users)) {
        Write-Host ""
        Write-Host "---- $($u.name)  ($($u.sid)) ----" -ForegroundColor Cyan
        Write-Host $u.ddl
    }
    foreach ($s in @($schemaFiles)) {
        Write-Host ""
        Write-Host "---- $($s.rel) ----" -ForegroundColor Cyan
        Write-Host $s.sql
    }
    Step 'WHATIF -- nothing was connected to or changed.'
    exit 0
}

$cs = "Server=tcp:$sqlServer,1433;Database=$sqlDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=60"
$conn = $null
try {
    $conn = New-PimSqlConnection -ConnectionString $cs
    $conn.Open()
    Say "connected to $sqlServer/$sqlDb" 'Green'
} catch {
    Say "could not connect: $($_.Exception.Message)" 'Red'
    Say 'If this is "Login failed for user <token-identified principal>", the identity above is not the' 'Yellow'
    Say 'server Entra admin. If it is a timeout, there is no route -- check the private endpoint and its DNS.' 'Yellow'
    exit 1
}

$failed = 0
try {
    # UPDATER-OLD-USER-OWNER-1: the same rule from the database itself. Not readable = the run stops here, before anything is made
    $djNewC = $conn.CreateCommand(); $djNewC.CommandText = "SELECT COUNT(*) FROM sys.database_principals WHERE name = N'id-pim-updater'"
    $djOld = Get-PimDbInitOldUpdaterSkip -Principals @($plan.users | ForEach-Object { [pscustomobject]$_ }) -Access $djAccess -NewUserInDatabase ([int]$djNewC.ExecuteScalar() -gt 0)
    foreach ($l in @($djOld.lines)) { Say $l 'Yellow' }
    $plan.users = @($djOld.principals); $djAccess = $djOld.access
    # SCHEMA-OWNER-1: at a setup the schemas come before the users, so no user of this database can ever make (and own) one
    $djOwnerCheck = ($djAccess -and $djAccess.PSObject.Properties['ownerCheck'] -and $djAccess.ownerCheck -is [bool] -and $djAccess.ownerCheck -and -not $grantsOnly)
    # DATABASE-LOOK-1: at EVERY start, before the first change: what is in this database (counts only, read only). A database user, a role
    # or a right PIM did not make keeps what it has, and everything goes on. Anything else that is not PIM's, or a look that did not see everything = the
    # steps that make users, give rights and sign wait, and this run says how many of what. It takes nothing away. The answer is kept for the customer's Health page, with the names, and goes to Invardia as counts.
    $lkq = { param($csx, $sql) $c0 = $conn.CreateCommand(); $c0.CommandText = $sql; $c0.CommandTimeout = 120
             $rd0 = $c0.ExecuteReader(); $rows0 = New-Object System.Collections.Generic.List[object]
             while ($rd0.Read()) { $o0 = [ordered]@{}; for ($i0 = 0; $i0 -lt $rd0.FieldCount; $i0++) { $o0[$rd0.GetName($i0)] = $(if ($rd0.IsDBNull($i0)) { $null } else { $rd0.GetValue($i0) }) }; $rows0.Add([pscustomobject]$o0) }
             $rd0.Close(); $rows0.ToArray() }
    $lookNames = @(@($plan.users | ForEach-Object { "$($_.name)" }) + @("$(if ($djAccess) { $djAccess.updaterUserName })") | Where-Object { $_ })
    foreach ($try in 1, 2) { $look = Invoke-PimSqlAccessLook -Query $lkq -UserNames $lookNames; if ($look.read) { break } }
    foreach ($l in @($look.lines)) { Say $l $(if ($look.goOn) { 'DarkGray' } else { 'Yellow' }) }
    $lookStop = -not $look.goOn
    $held = [System.Collections.Generic.List[string]]::new(); $heldUsers = @(); $heldAsked = 0; $look2 = $null
    # a trigger PIM did not make: nothing that changes the database runs here until somebody looked at it, and the record of the look is written by a
    # user with a small right (Open-PimSqlRecordWriter). Every later step that writes has to ask $dataHold
    $dataHold = [bool]($lookStop -and $look.triggers); $heldData = 'the templates, the features and people named at setup, and the names of the parts'
    if ($lookStop) {
        Say "WAITS: the steps that make users, give rights and sign. $($look.reason). $(if ($dataHold) { 'So do the upgrade of the database and the steps that write data.' } else { 'Every other step goes on.' })" 'Yellow'
        $heldUsers = @($plan.users); $plan.users = @()
    }
    if ($dataHold) {
        # named in full on the page, also by a run for one part only; such a run fails when its own part waits (below)
        $held.Add('the upgrade of the database (its tables, procedures and statistics)'); $held.Add($heldData)
        if (-not $grantsOnly -and -not $supportOnly) { $heldAsked++ }
        if ($supportOnly -or $slAsk.asked) { $held.Add('taking the earlier standing right of Invardia support away'); $heldAsked++ }
        if ($sqAsk.asked) { $held.Add('the way Invardia support reads the database'); $heldAsked++ }
        # a SuperAdmin's yes stays as it is, and is carried out by a later run
        $oyWaits = $null; try { $oyWaits = Get-PimSqlOldUpdaterYes -ConnectionString $cs } catch { $oyWaits = $null }
        if ($oyWaits) { $held.Add('a yes that was given to take the rights of an earlier user of the update job away'); Say 'WAITS: a yes of a SuperAdmin, for an earlier user of the update job. It stays, and a later run carries it out.' 'Yellow' }
    }
    if ($djOwnerCheck -and -not $dataHold) {
        try { $cmd = $conn.CreateCommand(); $cmd.CommandText = (Get-PimSqlStoreSchemaSql); [void]$cmd.ExecuteNonQuery() }
        catch { Say "FAILED the database schemas: $($_.Exception.Message)" 'Red'; $failed++ }
    }
    foreach ($u in @($plan.users)) {
        try {
            $cmd = $conn.CreateCommand(); $cmd.CommandText = $u.ddl; $cmd.CommandTimeout = 120
            [void]$cmd.ExecuteNonQuery()
            Say "applied $($u.name) -> $($u.sid) [$(@($u.roles) -join ', ')]" 'Green'
        } catch {
            Say "FAILED $($u.name): $($_.Exception.Message)" 'Red'; $failed++
        }
    }

    # ---- VERIFY, never assume. Read every user back: SID and role membership both. -------------
    # A user that authenticates and can read nothing is harder to diagnose than one that cannot log
    # in at all, so the roles are checked too.
    $seen = @{}
    if (@($plan.users).Count) {   # OPEN-06: an empty principal list has no user to read back
    Step 'verify'
    $q = Get-PimSqlBootstrapVerifyQuery -Names (@($plan.users) | ForEach-Object { $_.name })
    $cmd = $conn.CreateCommand(); $cmd.CommandText = $q
    $r = $cmd.ExecuteReader()
    while ($r.Read()) { $seen[[string]$r['name']] = @{ sid = [string]$r['sid']; roles = [string]$r['roles'] } }
    $r.Close()
    }

    # users that wait for the look: read only. Not there or not as asked = this run did not do what it was asked, and says so at its end
    if ($heldUsers.Count) {
        Step 'verify (read only: making users waits)'
        try {
            $cmd = $conn.CreateCommand(); $cmd.CommandText = (Get-PimSqlBootstrapVerifyQuery -Names ($heldUsers | ForEach-Object { $_.name })); $r = $cmd.ExecuteReader()
            try { while ($r.Read()) { $seen[[string]$r['name']] = @{ sid = [string]$r['sid']; roles = [string]$r['roles'] } } } finally { $r.Close() }
        } catch { Say "the users could not be read ($($_.Exception.Message)) -- they count as not there" 'Yellow' }
        $heldOpen = @($heldUsers | Where-Object { $g0 = $seen[$_.name]; $h0 = @("$($g0.roles)".Split(',') | ForEach-Object { "$_".Trim() }); -not $g0 -or "$($g0.sid)" -ine $_.sid -or @($_.roles | Where-Object { $h0 -notcontains "$_" }).Count })
        if ($heldOpen.Count) { $held.Add("$($heldOpen.Count) database user(s) and their roles"); $heldAsked++; Say "WAITS: $(@($heldOpen | ForEach-Object { $_.name }) -join ', ') -- not there yet, or not in the role(s) asked for" 'Yellow' }
        else { Say "the $($heldUsers.Count) user(s) asked for are there, with their roles" 'DarkGray' }
    }
    foreach ($u in @($plan.users)) {
        $got = $seen[$u.name]
        if (-not $got) { Say "MISSING after apply: $($u.name)" 'Red'; $failed++; continue }
        if ("$($got.sid)" -ine $u.sid) { Say "WRONG SID for $($u.name): $($got.sid), expected $($u.sid)" 'Red'; $failed++; continue }
        $want = (@($u.roles) | Sort-Object) -join ','
        $have = (@("$($got.roles)".Split(',') | Where-Object { "$_".Trim() }) | Sort-Object) -join ','
        # PIM 100.156 B: EVERY wanted role must be held; an EXTRA one is reported, never a failure -- this job only adds,
        # and an existing install still carries the broad roles until the cut-over's second run takes them away.
        $heldR = @("$($got.roles)".Split(',') | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        $miss = @(@($u.roles) | Where-Object { $heldR -notcontains "$_" })
        if ($miss.Count) { Say "WRONG ROLES for $($u.name): '$have', expected '$want' (missing $($miss -join ', '))" 'Red'; $failed++; continue }
        $extra = @($heldR | Where-Object { @($u.roles) -notcontains "$_" })
        if ($extra.Count) { Say "  $($u.name) also holds $($extra -join ', ') (left as it is -- this job never takes a role away)" 'Yellow' }
        Say "verified $($u.name) -> $($got.sid) [$have]" 'Green'
    }

    # ---- DROP-OLD-USERS (PIM item 21 (b), framework 12.11c ruling (b)) ---------------------------------------------------
    # The OLD database users of moved roles (their system identities), asked by app id in PIM_DBINIT_DROP_USERS. A REMOVAL step
    # (never under 'grants'). (The retired sign-in front's signin-owner step is gone, 2026-11-19.) Get-PimDropUsersPlan
    # refuses anything this job's own list uses, any id-pim-* user, a built-in or non-Entra user, a schema owner, a user with an
    # explicit permission; the only statement is DROP USER [name]; each is read back as gone. A refusal is reported, the rest go.
    $duRaw = "$($env:PIM_DBINIT_DROP_USERS)".Trim()
    if ($lookStop -and $duRaw) { $duRaw = ''; $held.Add('taking away the database users of parts that got a new identity'); $heldAsked++ }   # it needs the new users first
    if (-not $failed -and $duRaw -and (& $runStep 'drop-old-users')) {
        Step 'drop-old-users'
        try {
            $duIds = @($duRaw | ConvertFrom-Json | ForEach-Object { "$_" })
            $readUsers = { $c4 = $conn.CreateCommand(); $c4.CommandText = (Get-PimDropUsersReadQuery); $rd = $c4.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                while ($rd.Read()) { $rows.Add([pscustomobject]@{ name = "$($rd['name'])"; sid = "$($rd['sid'])"; type = "$($rd['type'])"; ownsSchema = [int]$rd['ownsSchema']; explicitPerms = [int]$rd['explicitPerms'] }) }; $rd.Close(); $rows.ToArray() }
            $duPlan = Get-PimDropUsersPlan -AppIds $duIds -Existing @(& $readUsers) -KeepSids @($plan.users | ForEach-Object { $_.sid })
            foreach ($r in @($duPlan.refused)) { Say "kept (refused): $r" 'Yellow' }
            foreach ($a in @($duPlan.absent)) { Say "already gone: the user of app $a" 'DarkGray' }
            $duSql = @($duPlan.drop | ForEach-Object { "DROP USER [$_]" })
            $duSafe = Test-PimDropUsersSqlSafe -Statements $duSql
            if (-not $duSafe.ok) { Say "REFUSING drop-old-users: unexpected statement(s) $(@($duSafe.violations) -join ' | ')" 'Red'; $failed++ }
            else {
                foreach ($s in $duSql) { $c5 = $conn.CreateCommand(); $c5.CommandText = $s; $c5.CommandTimeout = 120; [void]$c5.ExecuteNonQuery(); Say "applied: $s" 'Green' }
                $left = @(& $readUsers | ForEach-Object { $_.name })
                $still = @($duPlan.drop | Where-Object { $left -contains $_ })
                if ($still.Count) { Say "drop-old-users NOT verified: still there: $($still -join ', ')" 'Red'; $failed++ }
                elseif ($duPlan.drop.Count) { Say "verified: dropped $($duPlan.drop -join ', ')" 'Green' }
            }
        } catch { Say "FAILED drop-old-users: $($_.Exception.Message)" 'Red'; $failed++ }
    }

    # ---- THE BASE SCHEMA, on the same connection, as the server's Entra admin -------------------
    # Only after the users verify: if the principals are wrong there is no point creating tables
    # nothing can read.
    if ($dataHold) { $schemaFiles = @() }   # it waits (said above)
    if (-not $failed -and @($schemaFiles).Count) {
        Step 'base schema'
        # 🔴 THE PRECONDITION THAT MAKES THIS SAFE, CHECKED AS A FACT RATHER THAN ASSUMED.
        # The deploy-host path applies these files ONLY when the tables are absent. That was an
        # implicit precondition of WHERE it ran, and moving the work in here would have dropped it:
        # this job runs on every deploy, so it would re-apply the shipped schema to a populated
        # customer database. sql/platform-schema.sql line 91 is
        #     IF COL_LENGTH('pim.CentralAdmins','TierLevel') IS NOT NULL
        #         ALTER TABLE pim.CentralAdmins DROP COLUMN TierLevel;
        # -- inert on a store that has never had that column, and a real column drop on one that
        # has. So: a store that already has tables is LEFT ALONE, and conformance stays with the
        # nightly in-cloud updater, which owns drift and refuses destructive migrations by design.
        $c = $conn.CreateCommand()
        $c.CommandText = "SELECT COUNT(*) FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE s.name IN ('pim','platform')"
        $existing = [int]$c.ExecuteScalar()
        if ($existing -gt 0) {
            Say "store already has $existing table(s) -- NOT re-applying the shipped schema." 'Yellow'
            Say 'An existing store is brought up to date by the schema upgrade step below (guarded, never destructive).' 'DarkGray'
            $schemaFiles = @()
        }
    }
    if (-not $failed -and @($schemaFiles).Count) {
        foreach ($s in @($schemaFiles)) {
            try {
                # 🪤 SPLIT ON GO. It is a batch separator understood by tools, not a T-SQL keyword --
                # sent to the server verbatim it is a syntax error, and the whole file fails on a
                # line that looks correct.
                $n = 0
                foreach ($batch in ($s.sql -split '(?im)^\s*GO\s*$')) {
                    if (-not "$batch".Trim()) { continue }
                    $c = $conn.CreateCommand(); $c.CommandText = $batch; $c.CommandTimeout = 300
                    [void]$c.ExecuteNonQuery(); $n++
                }
                Say "applied $($s.rel) ($n batch(es))" 'Green'
            } catch {
                Say "FAILED $($s.rel): $($_.Exception.Message)" 'Red'; $failed++
            }
        }
        # VERIFY: the shipped files are idempotent, so "it ran" is not "the store exists". Read the
        # schemas back -- an empty database that reported success is the failure this whole path
        # exists to prevent (BUG-50: every environment green, none of them functional).
        if (-not $failed) {
            $c = $conn.CreateCommand()
            $c.CommandText = "SELECT COUNT(*) FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE s.name = 'pim'"
            $tables = [int]$c.ExecuteScalar()
            if ($tables -lt 1) {
                Say "the schema files applied but the 'pim' schema has NO tables -- the store was not created." 'Red'
                $failed++
            } else {
                Say "verified: $tables table(s) in schema 'pim'" 'Green'
            }
        }
    }
    # ---- SCHEMA UPGRADE (NO-PERSON-DB-ADMIN D2, framework 12.23 / SEC-08) ------------------------------------------------
    # The deploy's 'schema' step on an EXISTING install starts this job with the EMPTY body (decision A): its own definition
    # (PIM_DBINIT_SCHEMA), its own identity, its own image apply the upgrade the deploy used to apply AS THE SIGNED-IN PERSON --
    # core tables, the shipped file behind the store-aware guard, the conformance
    # DDL (never a drop), re-preflight (engine/_shared/PIM-DbInitSchemaUpgrade.ps1). BEFORE statistics and the access model, so
    # the converge grants the views this step creates. A failure FAILS the job (the deploy then stops before 'code').
    if (-not $failed -and -not $dataHold -and $djUpg -and (& $runStep (Get-PimDbInitSchemaUpgradeStepId))) {   # DBINIT-STEP-FILTER: never under 'grants'
        Step 'schema upgrade'
        $suQ = { param([string]$sql, [hashtable]$prm) $c6 = $conn.CreateCommand(); $c6.CommandText = $sql; $c6.CommandTimeout = 120
                 if ($prm) { foreach ($k in @($prm.Keys)) { [void]$c6.Parameters.AddWithValue("@$k", $(if ($null -eq $prm[$k]) { [DBNull]::Value } else { $prm[$k] })) } }
                 $rd6 = $c6.ExecuteReader(); $rows6 = New-Object System.Collections.Generic.List[object]
                 while ($rd6.Read()) { $o6 = [ordered]@{}; for ($i6 = 0; $i6 -lt $rd6.FieldCount; $i6++) { $o6[$rd6.GetName($i6)] = $(if ($rd6.IsDBNull($i6)) { $null } else { $rd6.GetValue($i6) }) }; $rows6.Add([pscustomobject]$o6) }
                 $rd6.Close(); $rows6.ToArray() }
        $suX = { param([string]$sql) $c6 = $conn.CreateCommand(); $c6.CommandText = $sql; $c6.CommandTimeout = 300; [void]$c6.ExecuteNonQuery() }
        $suI = { Initialize-PimSqlStore -ConnectionString $cs }
        $su = Invoke-PimDbInitSchemaUpgrade -Query $suQ -Exec $suX -InitStore $suI -SolutionRoot $solRoot -LockedSchema (Get-PimLockedSqlSchema)
        foreach ($l in @($su.lines)) { Say $l 'DarkGray' }
        if ($su.ok) { Say "schema upgrade: $($su.reason)" 'Green' } else { Say "FAILED schema upgrade: $($su.reason)" 'Red'; $failed++ }
    }
    # ---- STATISTICS (framework 12.27 SQL-STATS) ----------------------------------------------------
    # AUTO_UPDATE_STATISTICS_ASYNC ON + pim.usp_RefreshStatistics (WITH EXECUTE AS OWNER), as the server's admin: real SQL
    # refuses both to the least-privilege updater, so this admin job sets them (and the access install below does too, the
    # same idempotent call). BEFORE the access block, so its converge grants the job roles EXECUTE on the procedure. Own
    # statements on this connection, no transaction; the async setting is read back. A refusal is a WARNING, never a failed
    # job ($failed is not touched).
    if (-not $failed -and -not $dataHold -and (& $runStep 'statistics')) {   # DBINIT-STEP-FILTER: a procedure the pipeline calls -- never under 'grants'
        Step 'statistics'
        $sq = { param($csx, $sql) $c3 = $conn.CreateCommand(); $c3.CommandText = $sql; $c3.CommandTimeout = 60
                $rd3 = $c3.ExecuteReader(); $rows3 = New-Object System.Collections.Generic.List[object]
                while ($rd3.Read()) { $o3 = [ordered]@{}; for ($i3 = 0; $i3 -lt $rd3.FieldCount; $i3++) { $o3[$rd3.GetName($i3)] = $(if ($rd3.IsDBNull($i3)) { $null } else { $rd3.GetValue($i3) }) }; $rows3.Add([pscustomobject]$o3) }
                $rd3.Close(); $rows3.ToArray() }
        $sx = { param($csx, $sql) $c3 = $conn.CreateCommand(); $c3.CommandText = $sql; $c3.CommandTimeout = 60; [void]$c3.ExecuteNonQuery() }
        $st2 = Initialize-PimSqlStatistics -ConnectionString 'dbinit' -Query $sq -Exec $sx -Admin
        Say $st2.async.message $(if ($st2.async.ok) { 'Green' } else { 'Yellow' })
        Say $(if ($st2.procedure) { 'statistics: pim.usp_RefreshStatistics is in place' } else { "statistics: pim.usp_RefreshStatistics NOT in place: $($st2.procedureError)" }) $(if ($st2.procedure) { 'Green' } else { 'Yellow' })
        # SQL-STATS-PROOF (framework 12.27 point 5): the heartbeat's Database read, created by the same admin call
        Say $(if ($st2.dbStats) { 'statistics: pim.usp_DatabaseStats is in place' } else { "statistics: pim.usp_DatabaseStats NOT in place: $($st2.dbStatsError)" }) $(if ($st2.dbStats) { 'Green' } else { 'Yellow' })
    }
    # ---- LEAST-PRIVILEGE ACCESS (framework §12.23 P4/P9, PIM 100.156) ------------------------------
    # The ADMIN half of the access model, from inside, as the server's Entra admin: the signed procedure, its 2099
    # in-database certificate (private key removed), pim_updater + EXECUTE, the updater's own DDL user, then one
    # converge. ADDITIVE (no fixed role is taken away here). SETUP TURNS IT ON for every new private-SQL install (PIM
    # 100.156 B: Setup-PimContainers / Deploy-PimUpdateJob stamp it on this job); unset = off, as before:
    # PIM_DBINIT_SQL_ACCESS = '{"updaterUserName":"ca-pim-update","updaterAppId":"<client id>"}' (both optional). The
    # prerequisites (platform schema + demo tables) come first, so the signer controls every product schema and the web
    # app never needs DDL. After this, every update is applied by the updater alone -- nothing routine needs the admin group.
    if ($lookStop -and ($djFactsAlone -or "$($env:PIM_DBINIT_SQL_ACCESS)".Trim())) { $held.Add('renewing the rights of the parts of PIM Manager and the two signed procedures'); if ($grantsOnly) { $heldAsked++ } }
    if (-not $failed -and -not $lookStop -and "$($env:PIM_DBINIT_SQL_ACCESS)".Trim()) {
        Step 'least-privilege access'
        try {
            $sa = if ($djAccess) { $djAccess } else { "$($env:PIM_DBINIT_SQL_ACCESS)".Trim() | ConvertFrom-Json }   # unreadable JSON: thrown here, as before
            # NEW-INSTALL-UPDATER-ID-1 (3.1.97): "updaterDbOwner": false = the updater's user gets pim_updater + db_ddladmin only; not
            # there = as before (an existing install)
            $saNoOwner = [bool]($sa.PSObject.Properties['updaterDbOwner'] -and $sa.updaterDbOwner -is [bool] -and -not $sa.updaterDbOwner)
            $q = { param($csx, $sql) $c2 = $conn.CreateCommand(); $c2.CommandText = $sql; $c2.CommandTimeout = 120
                   $rd = $c2.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                   while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add([pscustomobject]$o) }
                   $rd.Close(); $rows.ToArray() }
            $x = { param($csx, $sql) $c2 = $conn.CreateCommand(); $c2.CommandText = $sql; $c2.CommandTimeout = 120; [void]$c2.ExecuteNonQuery() }
            if ($grantsOnly) {
                # DBINIT-STEP-FILTER (framework 8.18): beside a running PIM job -- roles, grants and users only, ADD only; no
                # prerequisites, no statistics or facts procedure (the pipeline calls those); the access procedure is re-signed
                # only when no Support session is open (read here, through the support module's own state procedure).
                $ss = { param($sqlText) $c4 = $conn.CreateCommand(); $c4.CommandText = $sqlText; $c4.CommandTimeout = 60; $c4.ExecuteScalar() }
                $sup = Get-PimSupportJitState -Sql $ss
                $ag = Invoke-PimSqlAccessGrantsOnly -Query $q -Exec $x -UpdaterUserName "$($sa.updaterUserName)" -UpdaterAppId "$($sa.updaterAppId)" -UpdaterNoDbOwner:$saNoOwner -SupportState $sup -SetupGate:("$($sa.mode)" -eq 'setup')
                if ($ag.skipped) { Say "grants only: least-privilege access NOT converged: $($ag.reason)" 'Yellow' }
                else {
                    Say "grants only: re-sign $($ag.resign) -- $($ag.resignReason)" $(if ($ag.resign -eq 'held') { 'Yellow' } else { 'DarkGray' })
                    if ($ag.converge -and $ag.converge.applied) { Say ("grants only: $($ag.converge.statements) statement(s) converged (added only); users $(@($ag.converge.users) -join ', ')") 'Green' }
                    elseif ($ag.converge) { Say "grants only: nothing converged: $($ag.converge.reason)" 'Yellow' }
                }
            } else {
            $ar = Invoke-PimSqlAccessInstall -Query $q -Exec $x -UpdaterUserName "$($sa.updaterUserName)" -UpdaterAppId "$($sa.updaterAppId)" -UpdaterNoDbOwner:$saNoOwner -KnownNames $lookNames -WithPrerequisites -SetupGate:("$($sa.mode)" -eq 'setup')
            if ($ar.skipped) { Say "least-privilege access NOT installed: $($ar.reason)" 'Yellow' }
            else {
            Say ("access model installed: signer $($ar.signer) (expires $($ar.signerExpiry)), " +
                 "$($ar.converge.statements) statement(s) converged; users $(@($ar.converge.users) -join ', ')") 'Green'
            # framework 12.23 P8 EXCEPTION (owner 2026-10-18): "run2": true -- set by the UPDATER only on a later update, once
            # run 1 is old enough and the jobs ran green since -- takes the broad roles off the web app and the engine. Gated,
            # proven AS each user, and put back by itself when the proof fails (Invoke-PimSqlAccessRun2).
            if ($sa.PSObject.Properties['run2'] -and [bool]$sa.run2) {
                Step 'least-privilege access: run 2'
                # NO-RIGHT-TAKEN-1 (3.1.118): an old setting still asks for run 2 at installs that were cut over. Nothing is taken away on
                # that word alone: only when a person set "takeBack": true beside it.
                $r2 = $(if ($sa.PSObject.Properties['takeBack'] -and $sa.takeBack -is [bool] -and $sa.takeBack) { Invoke-PimSqlAccessRun2 -Query $q -Exec $x } else { $null })
                if ($null -eq $r2) { Say 'run 2: not done -- the broad roles of the runtime users stay as they are (PIM takes no right away by itself)' 'DarkGray' }
                elseif ($r2.nothingToDo) { Say 'run 2: nothing to drop -- the runtime users hold no broad role' 'Green' }
                else {
                    Say ("run 2: dropped " + ((@($r2.dropped) | ForEach-Object { "$($_.member) from $($_.role)" }) -join ', ')) 'Green'
                    foreach ($p in @($r2.proofs)) { Say "run 2 PROOF $($p.user): $($p.detail) -> OK" 'Green' }
                }
            }
            }
            }   # DBINIT-STEP-FILTER: end of the full (no filter) admin run
        } catch {
            Say "FAILED least-privilege access: $($_.Exception.Message)" 'Red'; $failed++
        }
    }
    # ---- ACCESS FACTS (SQL-VA-BASELINE-1): the read-only signed procedure of THIS version, where the access model is installed. The access
    # block above does the same when it runs. Telemetry: a refusal is said, never fails the job.
    if (-not $failed -and -not $lookStop -and $djFactsAlone -and (& $runStep 'access-facts')) {
        Step 'access facts procedure'
        $afq = { param($csx, $sql) $c5 = $conn.CreateCommand(); $c5.CommandText = $sql; $c5.CommandTimeout = 120
                 $rd5 = $c5.ExecuteReader(); $rows5 = New-Object System.Collections.Generic.List[object]
                 while ($rd5.Read()) { $o5 = [ordered]@{}; for ($i5 = 0; $i5 -lt $rd5.FieldCount; $i5++) { $o5[$rd5.GetName($i5)] = $(if ($rd5.IsDBNull($i5)) { $null } else { $rd5.GetValue($i5) }) }; $rows5.Add([pscustomobject]$o5) }
                 $rd5.Close(); $rows5.ToArray() }
        $afx = { param($csx, $sql) $c5 = $conn.CreateCommand(); $c5.CommandText = $sql; $c5.CommandTimeout = 120; [void]$c5.ExecuteNonQuery() }
        try {
            $afHas = @(& $afq '' "SELECT CASE WHEN OBJECT_ID(N'pim.usp_ApplyAccess') IS NULL OR DATABASE_PRINCIPAL_ID(N'pim_updater') IS NULL THEN 0 ELSE 1 END AS n;")[0]
            if ("$($afHas.n)" -ne '1') { Say 'access facts procedure: the access model is not installed here -- nothing to do' 'DarkGray' }
            else {
                # OWN-PLACE-1: both signed procedures in their own schema, with the two refusals for the update job
                $af = Invoke-PimSqlAccessOwnPlace -Query $afq -Exec $afx
                if ($af.ok) { Say "signed procedures: this version, in their own schema, signed by $($af.signer)" 'Green' } else { Say "signed procedures: not proven ($(@($af.problems) -join '; '))" 'Yellow' }
            }
        } catch { Say "access facts procedure: not checked ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow' }
    }
    # DATABASE-LOOK-1, once more before the steps that write data: they wait for a trigger PIM did not make (also when nobody can say whether there
    # is one). Anything else it finds is only said and kept.
    if (-not $dataHold -and -not $supportOnly -and -not $grantsOnly) {
        foreach ($try in 1, 2) { $look2 = Invoke-PimSqlAccessLook -Query $lkq -UserNames $lookNames; if ($look2.read) { break } }
        if (-not $look2.goOn) { Say "database look, before data is written: $($look2.reason)" 'Yellow' }
        $dataHold = [bool]$look2.triggers
        if ($dataHold) { $held.Add($heldData); $heldAsked++; Say 'WAITS: the steps that write data' 'Yellow' }
    }
    # ---- POLICY TEMPLATES (2026-09-12: "move templates to sql") ---------------------------------
    # The engine reads PIM policy templates from pim.Settings 'PolicyTemplates' ONLY. A fresh store gets
    # the shipped templates as its baseline HERE; on an existing store, templates still UNMODIFIED since the
    # shipped version they came from are upgraded to the new shipped content (audited), CUSTOMISED ones are
    # kept and flagged TEMPLATE-UPGRADE-AVAILABLE, new shipped templates are seeded (BUG-55 semantics,
    # Update-PimPolicyTemplateStore). Verified by read-back.
    if (-not $failed -and -not $dataHold -and (& $runStep 'policy-templates')) {   # DBINIT-STEP-FILTER: rows the running jobs read -- never under 'grants'
        Step 'policy templates'
        try {
            . (Join-Path $solRoot 'engine/_shared/PIM-PolicyBaseline.ps1')
            . (Join-Path $solRoot 'engine/_shared/PIM-PolicyTemplateStore.ps1')
            $pt = Initialize-PimPolicyTemplateStore -ConnectionString $cs -TemplateDir (Join-Path $solRoot 'templates/policy')
            if ([int]$pt.count -le 0) { Say "no policy templates in SQL after seeding: $($pt.reason)" 'Red'; $failed++ }
            else { Say ("policy templates: {0} in SQL -- {1} (fingerprint {2})" -f $pt.count, $pt.reason, $pt.fingerprint) 'Green' }
        } catch {
            Say "FAILED policy templates: $($_.Exception.Message)" 'Red'; $failed++
        }
    }
    # ---- MAIL TEMPLATES (2026-09-13: ONE template store in SQL) ---------------------------------
    # pim.Settings 'MailTemplates' is seeded from the shipped templates/mail here; unedited entries follow a
    # newer shipped body, edited ones are kept, and the retired MailTemplateOverrides setting is merged in
    # ONCE (additive, audited). The engine and the Manager both read only this store.
    if (-not $failed -and -not $dataHold -and (& $runStep 'mail-templates')) {   # DBINIT-STEP-FILTER: rows the running jobs read -- never under 'grants'
        Step 'mail templates'
        try {
            . (Join-Path $solRoot 'engine/_shared/PIM-MailTemplateStore.ps1')
            $mt = Update-PimMailTemplateStore -ConnectionString $cs -TemplateDir (Join-Path $solRoot 'templates/mail') -Actor 'dbinit'
            if ([int]$mt.count -le 0) { Say "no mail templates in SQL after seeding: $($mt.reason)" 'Red'; $failed++ }
            else { Say ("mail templates: {0} in SQL -- {1}" -f $mt.count, $mt.reason) 'Green' }
        } catch {
            Say "FAILED mail templates: $($_.Exception.Message)" 'Red'; $failed++
        }
    }
    # ---- FEATURE GATES, for the third time the same reason -------------------------------------
    # 🔑 A DISABLED GATE MAKES THE ENGINE A NO-OP THAT LOGS ok=True -- it is the difference between
    # "deployed" and "running". Set-PimFeatureBaseline applies them over a SQL connection FROM THE
    # DEPLOY HOST, which in this topology cannot be opened, and unlike the mail sender that step
    # HALTS the deploy. Users, schema and gates are the three things a store needs before anything
    # works, all three were host-side, and all three move in here together.
    if (-not $failed -and -not $dataHold -and "$($env:PIM_DBINIT_FEATURE_GATES)$($env:PIM_DBINIT_FEATURE_DISABLE)".Trim()) {
        Step 'feature gates'
        $enable  = @("$($env:PIM_DBINIT_FEATURE_GATES)".Split(',')  | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        $disable = @("$($env:PIM_DBINIT_FEATURE_DISABLE)".Split(',') | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        try {
            # 🪤 USE THE SHIPPED HELPERS, DO NOT HAND-WRITE THE SQL. The first version of this block
            # wrote `SELECT [Value] FROM pim.Settings` -- the column is ValueJson, and there is an
            # UpdatedUtc to maintain. It failed the whole bootstrap on a customer deploy, which is
            # the expensive way to rediscover a schema that Set-PimSqlSetting / Get-PimAllSqlSettings
            # in the very file this job already dot-sources have always known.
            # They open their own connection with the same identity -- $global:PIM_ManagedIdentityClientId
            # is already set above, so this is the same principal on the same private endpoint.
            # 🔒 NEVER REPLACE WHAT IS PERSISTED. A read failure must not be read as
            # "nothing persisted" -- that silently discards an operator's existing choices on the
            # next deploy (the ESTATE-14 class, and Set-PimFeatureBaseline refuses for the same
            # reason). A throw here FAILS the job rather than writing a map built from nothing.
            # SETUP-CHOICES-ONCE-1: these stay on the job's definition for good, and an update may start this job. So they fill an EMPTY
            # store only: once choices are stored, they are the customer's (an 'off' that is the default is stored as nothing at all).
            $cur = @{}
            $existing = Get-PimAllSqlSettings -ConnectionString $cs
            if ($existing -and $existing.ContainsKey('FeatureGates') -and $null -ne $existing['FeatureGates']) {
                Say 'feature gates: choices are stored here already -- kept as they are; change them in PIM Manager > Settings > Features' 'DarkGray'
            }
            else {
                foreach ($k in $enable)  { $cur[$k] = $true }
                foreach ($k in $disable) { $cur[$k] = $false }
                Set-PimSqlSetting -ConnectionString $cs -Name 'FeatureGates' -Value ([ordered]@{ gates = $cur })

                # VERIFY by reading back -- a write that silently did nothing looks exactly like one
                # that worked, and the symptom is an engine that runs and does nothing.
                $back = @{}
                $b = Get-PimAllSqlSettings -ConnectionString $cs
                if ($b -and $b.ContainsKey('FeatureGates')) {
                    $bp = $b['FeatureGates']
                    if ($bp -is [string]) { $bp = $bp | ConvertFrom-Json }
                    if ($bp -and $bp.gates) { foreach ($p in $bp.gates.PSObject.Properties) { $back["$($p.Name)"] = [bool]$p.Value } }
                }
                $bad = @(@($enable | Where-Object { -not $back[$_] }) + @($disable | Where-Object { $back[$_] }))
                if (@($bad).Count) { Say "gates did NOT take effect: $(@($bad) -join ', ')" 'Red'; $failed++ }
                else { Say ("gates verified: " + (($back.GetEnumerator() | Sort-Object Key | ForEach-Object { "$($_.Key)=$(if ($_.Value) { 'ON' } else { 'off' })" }) -join ', ')) 'Green' }
            }
        } catch {
            Say "FAILED feature gates: $($_.Exception.Message)" 'Red'; $failed++
        }
    }
    # ---- MANAGER ACCESS (who is a SuperAdmin), same route, same reason -------------------------
    # 🔴 THE ONE WHERE "NOT APPLIED" MEANS NOBODY CAN ADMINISTER ANYTHING. Set-PimManagerAccess
    # writes pim.Settings['ManagerAccess'] from the DEPLOY HOST, which a private store has no route
    # from -- the fourth thing in this deploy to need moving inside, after the users, the schema and
    # the feature gates. Without it the named SuperAdmins simply are not SuperAdmins (DATA-PIM-001: the
    # grants are rows in pim.AccessGrant by object id; there is no environment fallback).
    # The procedure the next two steps run as dbo is written again from this release's text first. An older text is normal, so it is no finding.
    if (-not $dataHold -and -not $failed -and -not $grantsOnly -and -not $supportOnly -and ("$($env:PIM_DBINIT_MANAGER_ACCESS)".Trim() -or "$([Environment]::GetEnvironmentVariable((Get-PimFirstAdminVaultEnvName)))".Trim())) {
        $ota = Write-PimSqlOwnTextAgain -Names 'pim.usp_AccessGrantSet' -Query $lkq -Exec { param($csx, $sql) $c0 = $conn.CreateCommand(); $c0.CommandText = $sql; $c0.CommandTimeout = 120; [void]$c0.ExecuteNonQuery() }
        if ($ota) { Say "FAILED: the procedure that gives access could not be written again: $ota" 'Red'; $failed++ }
    }
    if (-not $failed -and -not $dataHold -and "$($env:PIM_DBINIT_MANAGER_ACCESS)".Trim()) {
        Step 'manager access'
        try {
            $incoming = @("$($env:PIM_DBINIT_MANAGER_ACCESS)".Trim() | ConvertFrom-Json)
            # SETUP-CHOICES-ONCE-1: only while nobody is SuperAdmin here. An update may start this job, and a person who was removed since
            # setup must never come back that way.
            $had = Get-PimAccessGrantCounts -ConnectionString $cs
            if (-not $had.ok) { throw "the access table could not be read ($($had.error)) -- nothing written" }
            if ([int]$had.SuperAdmin -ge 1) { Say "manager access: $($had.SuperAdmin) SuperAdmin(s) here already -- kept as it is; change it in PIM Manager" 'DarkGray' }
            else {
                Say "manager access: nobody is SuperAdmin here now (read from the access table) -- the $(@($incoming).Count) person(s) named at setup are asked for" 'Yellow'
                # DATA-PIM-001 (framework DATA-IN-SQL-1 point 2a): every entry becomes ONE grant in pim.AccessGrant, through the
                # procedure (audited; the last-SuperAdmin guard inside it), by OBJECT ID + this job's own tenant. An entry WITHOUT an
                # object id is refused -- a name never authorises -- and fails the step (nobody is silently left out).
                $jobTok = "$(Get-PimRestToken -Resource 'https://database.windows.net/')".Trim()
                $jobTid = ''; if (Get-Command ConvertFrom-PimFirstAdminJwtPayload -ErrorAction SilentlyContinue) { $jobTid = "$((ConvertFrom-PimFirstAdminJwtPayload -Token $jobTok).tid)".Trim() }
                if (-not (Test-PimAccessGrantGuid $jobTid)) { throw 'this job''s own tenant id could not be read from its token -- nothing written' }
                # Nobody is SuperAdmin, but a person who has or had access here (it ran out, was lowered or taken away) does not get it back from setup's list.
                $known = Get-PimAccessGrantKnownIds -ConnectionString $cs
                if (-not $known.ok) { throw "who had access before could not be read ($($known.error)) -- nothing written" }
                $ordered = @(@($incoming) | Where-Object { $_ } | Sort-Object { -(Get-PimAccessGrantRoleRank "$($_.role)") })
                $skipped = @($ordered | Where-Object { @($known.ids) -contains "$($_.objectId)".Trim().ToLowerInvariant() })
                foreach ($i in $skipped) { Say "access entry '$("$($i.identity)".Trim())' NOT granted: this person has or had access here before, and an update never gives it back" 'Yellow' }
                $ordered = @($ordered | Where-Object { @($known.ids) -notcontains "$($_.objectId)".Trim().ToLowerInvariant() })
                foreach ($i in $ordered) {
                    $iid = "$($i.identity)".Trim(); $ioid = "$($i.objectId)".Trim(); $irole = "$($i.role)".Trim()
                    if (-not (Test-PimAccessGrantGuid $ioid)) { Say "access entry '$iid' NOT granted: it carries no Entra object id (a name never authorises)" 'Red'; $failed++; continue }
                    $w = Invoke-PimAccessGrantChange -ConnectionString $cs -Action 'set' -ObjectId $ioid -TenantId $jobTid -Role $irole -DisplayName $iid `
                             -GrantedBy 'job:dbinit (deploy input)' -Reason 'PIM_DBINIT_MANAGER_ACCESS' -Actor 'job:dbinit' -ActorSource 'job'
                    if (-not $w.ok) { Say "access entry '$iid' NOT granted: $($w.error)" 'Red'; $failed++ }
                    $wAl = Get-PimAccessGrantAlertLine -Result $w; if ($wAl.text) { Say "access entry '$iid': $($wAl.text)" $(if ($wAl.ok) { 'Gray' } else { 'Red' }) }   # ACCESS-ALERT-QUEUE-1
                }
                $cnt = Get-PimAccessGrantCounts -ConnectionString $cs
                if (-not $cnt.ok) { Say "access NOT verified: the access table could not be read back ($($cnt.error))" 'Red'; $failed++ }
                elseif ([int]$cnt.SuperAdmin -lt 1 -and $skipped.Count -and -not $ordered.Count) { Say 'NOBODY is SuperAdmin here now, so nobody can administer PIM Manager. The person who installed PIM Manager can run the installation again and becomes SuperAdmin. If that person is not there any more, ask Invardia support. The update goes on.' 'Red' }
                elseif ([int]$cnt.SuperAdmin -lt 1) { Say 'the access table holds NO SuperAdmin after the step -- nobody can administer this environment' 'Red'; $failed++ }
                else { Say ("access verified: $($cnt.total) grant(s), $($cnt.SuperAdmin) SuperAdmin (pim.AccessGrant)") 'Green' }
            }
        } catch {
            Say "FAILED manager access: $($_.Exception.Message)" 'Red'; $failed++
        }
    }    # ---- FIRST SUPERADMIN (FIRST-SUPERADMIN-1, Invardia approved 2026-11-20) -------------------------------------------
    # The installer wrote ONE secret 'pim-first-superadmin' in the install's own vault (PIM_KeyVaultId) and gave THIS job's
    # identity Key Vault Secrets Officer on that one secret. Read it, check it (own tenant from this identity's own token,
    # not expired, the oid a GUID), seed ManagerAccess ONLY when it holds no SuperAdmin (never overwritten), DELETE the
    # secret + read back 404, remove this identity's grant when it may (else the installer / the updater does), and record
    # pim.Settings FirstAdminSeed. Full runs only (never under 'grants'). No secret = nothing to do.
    $faVaultId = "$([Environment]::GetEnvironmentVariable((Get-PimFirstAdminVaultEnvName)))".Trim()
    if ($dataHold) { $faVaultId = '' }   # it waits (said above); the secret stays
    if (-not $failed -and -not $grantsOnly -and $faVaultId) {
        Step 'first superadmin'
        try {
            $faVaultName = ($faVaultId.TrimEnd('/') -split '/')[-1]
            $faTok = "$(Get-PimRestToken -Resource 'https://vault.azure.net')".Trim()
            $faClaims = ConvertFrom-PimFirstAdminJwtPayload -Token $faTok
            $faTid = "$($faClaims.tid)".Trim(); $faMe = "$($faClaims.oid)".Trim()
            $faKv = { param([string]$Method, [string]$Name)
                $hc = [System.Net.Http.HttpClient]::new(); $hc.Timeout = [TimeSpan]::FromSeconds(30)
                try {
                    $rq = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method), "https://$faVaultName.vault.azure.net/secrets/$Name`?api-version=7.4")
                    $rq.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $faTok)
                    $rs = $hc.SendAsync($rq).GetAwaiter().GetResult()
                    @{ status = [int]$rs.StatusCode; body = $rs.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
                }
                finally { $hc.Dispose() }
            }
            $faScope = Get-PimFirstAdminSecretScope -VaultId $faVaultId
            $faUngrant = {
                if (-not (Test-PimFirstAdminGuid $faMe)) { return @{ removed = $false; reason = 'this identity''s object id is not in its token' } }
                $raPath = "$faScope/providers/Microsoft.Authorization/roleAssignments/$(Get-PimFirstAdminRoleAssignmentName -Scope $faScope -PrincipalId $faMe)"
                try { [void](Invoke-PimArm -Method DELETE -Path $raPath -ApiVersion (Get-PimFirstAdminAuthzApi)) } catch { if (-not (Test-PimFirstAdminNotFound $_)) { return @{ removed = $false; reason = "this identity may not remove it: $((("$($_.Exception.Message)") -split "`n")[0])" } } }
                try { [void](Invoke-PimArm -Method GET -Path $raPath -ApiVersion (Get-PimFirstAdminAuthzApi)); return @{ removed = $false; reason = 'still there after the removal' } }
                catch { if (Test-PimFirstAdminNotFound $_) { return @{ removed = $true; reason = 'read back 404' } }; return @{ removed = $false; reason = "not read back: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            }
            $fa = Invoke-PimFirstAdminSeedJob -TenantId $faTid `
                      -KvGet { param($n) & $faKv 'GET' $n } -KvDelete { param($n) & $faKv 'DELETE' $n } `
                      -ReadAccess {
                          # DATA-PIM-001: the active grants of pim.AccessGrant (THROWS when unreadable -- never read as "empty")
                          $faAll = Get-PimAccessGrantAll -ConnectionString $cs -ActiveOnly
                          if (-not $faAll.ok) { throw "the access table could not be read: $($faAll.error)" }
                          [pscustomobject]@{ managerAccess = @($faAll.rows | ForEach-Object { $fe = ConvertTo-PimAccessGrantEntry -Row $_; [pscustomobject]@{ identity = $fe.identity; role = $fe.role; objectId = $fe.objectId } }) }
                      } `
                      -WriteGrant {
                          param($e)
                          # SEC-104: a NEW install gives a signed-in person without a role no access -- decided before the first grant exists
                          $ndR = Set-PimAccessNewInstallDefaultRole -ConnectionString $cs; Say "first superadmin: $($ndR.detail)"
                          if ($ndR.wrote) { try { Write-PimSqlAuditEvent -ConnectionString $cs -Actor 'job:dbinit' -ActorSource 'job' -Action 'access.default-role' -Target 'settings:HostedDefaultRole' -After @{ role = 'None' } -Result 'ok' } catch { Say "first superadmin: that setting was not audited ($($_.Exception.Message))" 'Yellow' } }
                          # ONE grant row through the procedure, GrantedBy 'first-install', in this job's OWN tenant (the token's tid)
                          $fw = Invoke-PimAccessGrantChange -ConnectionString $cs -Action 'set' -ObjectId "$($e.objectId)" -TenantId $faTid -Role 'SuperAdmin' -DisplayName "$($e.identity)" `
                                    -GrantedBy (Get-PimFirstAdminSeededBy) -Reason 'the first SuperAdmin' -Actor 'job:dbinit' -ActorSource 'job'
                          if (-not $fw.ok) { throw "the first SuperAdmin grant was not written: $($fw.error)" }
                          $fwAl = Get-PimAccessGrantAlertLine -Result $fw; if ($fwAl.text) { Say "first superadmin: $($fwAl.text)" $(if ($fwAl.ok) { 'Gray' } else { 'Red' }) }   # ACCESS-ALERT-QUEUE-1
                      } `
                      -ReadRecord { Get-PimSqlSettingRaw -ConnectionString $cs -Name (Get-PimFirstAdminSettingName) } `
                      -WriteRecord { param($v) Set-PimSqlSetting -ConnectionString $cs -Name (Get-PimFirstAdminSettingName) -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } `
                      -RemoveGrant $faUngrant
            foreach ($l in @($fa.lines)) { Say $l $(if ($fa.failed) { 'Red' } elseif ($fa.state -in @('used', '')) { 'Green' } else { 'Yellow' }) }
            if ($fa.state) {
                # FIRST-SUPERADMIN-1 (Support-app install): the audit row names who was named, by which Support app, with the
                # reason / ticket its session carried, and the object id (all in -After = the FirstAdminSeed record)
                $faTarget = "$($fa.state)"
                if ($fa.namedBy) { $faTarget = "$($fa.state); $($fa.named) named by the Invardia Support app $($fa.namedBy.appId)" }
                try { Write-PimSqlAuditEvent -ConnectionString $cs -Actor 'job:dbinit' -ActorSource 'job' -Action 'first-superadmin' -Target $faTarget -After $fa.record -Result "$($fa.state)" } catch { Say "first superadmin: not audited ($($_.Exception.Message))" 'Yellow' }
            }
            if ($fa.failed) { $failed++ }
        } catch { Say "first superadmin: not done ($($_.Exception.Message)) -- the secret stays; the next run reads it again" 'Yellow' }
    }
    # ---- THE UPDATE RING THE DEPLOY SET, same route, same reason (2026-10-08) --------------------
    # Deploy-PimUpdateJob records the ring it wrote onto the update job in pim.Settings['UpdateState'] (kind
    # 'deploy'), so a fresh install's header says "ring N -- no update run yet" instead of "not recorded". On a
    # private store that write cannot be made from the deploy host, so it is handed in here as
    # PIM_DBINIT_UPDATE_SEED. One implementation (Invoke-PimUpdateStateDeploySeed): a REAL run record is never
    # replaced, and a read failure writes nothing. A REPORTING record: its failure is a warning, never a failed job.
    if (-not $failed -and -not $dataHold -and "$($env:PIM_DBINIT_UPDATE_SEED)".Trim()) {
        Step 'update ring record'
        try {
            . (Join-Path $solRoot 'engine/_shared/PIM-UpdateState.ps1')
            $sd = "$($env:PIM_DBINIT_UPDATE_SEED)".Trim() | ConvertFrom-Json
            $cfgUtc = "$($sd.configuredUtc)"
            if ($sd.configuredUtc -is [datetime]) { $cfgUtc = $sd.configuredUtc.ToUniversalTime().ToString('o') }
            $sr = Invoke-PimUpdateStateDeploySeed -ConnectionString $cs -Environment "$($sd.environment)" -Ring "$($sd.ring)" `
                      -Source "$($sd.source)" -InstalledVersion "$($sd.installedVersion)" -Hold ([bool]$sd.hold) -ConfiguredUtc $cfgUtc
            if ($sr.ok) { Say "update state: $($sr.reason)" 'Green' }
            else { Say "update state NOT recorded ($($sr.reason)) -- the update job records it on its first run" 'Yellow' }
            # the release this install runs: only when THIS image's own VERSION file is the version the setup says it deployed
            $rrVer = ''; try { $rrVer = [IO.File]::ReadAllText((Join-Path $solRoot 'VERSION')).Trim() } catch { $rrVer = '' }
            $rr = Invoke-PimRunningReleaseDeployRecord -ConnectionString $cs -InstalledVersion "$($sd.installedVersion)" -DeployedVersion $rrVer
            if ($rr.ok) { Say "running release: $($rr.reason)" 'Green' } else { Say "running release NOT recorded: $($rr.reason)" 'Yellow' }
        } catch {
            Say "update state NOT recorded: $($_.Exception.Message) -- the update job records it on its first run" 'Yellow'
        }
    }
    # ---- INSTALL NAMES (MOVE-IDENTITIES-INSTALLNAMES-1, 2026-12-07) ------------------------------------------------------
    # The identity mover moved a role (the docs job: id-pim-asbuilt -> id-pim-docs) and hands the new IDENTITY name in here, so
    # the install record (pim.Settings 'InstallNames') names what the job now runs as -- else the updater's as-built converge
    # puts the old identity back. Only identity keys, only id-pim-<word> values (ConvertTo-PimInstallNamesIdentityAsk); every
    # other key of the record is kept; a read failure fails (never overwrites an unread record); READ BACK, else the job fails
    # -- and the mover does not clean up the old identity.
    $inRaw = "$([Environment]::GetEnvironmentVariable((Get-PimInstallNamesDbInitSettingName)))".Trim()
    if (-not $failed -and -not $dataHold -and $inRaw -and (& $runStep 'install-names')) {
        Step 'install names'
        try {
            $inAsk = ConvertTo-PimInstallNamesIdentityAsk -Value $inRaw
            if (-not $inAsk.ok) { Say "install names REFUSED: $($inAsk.reason)" 'Red'; $failed++ }
            else {
                $inStep = Invoke-PimInstallNamesIdentityStep -Names $inAsk.names `
                              -Read { Get-PimSqlSetting -ConnectionString $cs -Name 'InstallNames' } `
                              -Write { param($r) Set-PimSqlSetting -ConnectionString $cs -Name 'InstallNames' -Value $r }
                foreach ($l in @($inStep.lines)) { Say $l $(if ($inStep.ok) { 'Green' } else { 'Red' }) }
                if (-not $inStep.ok) { $failed++ }
            }
        } catch { Say "FAILED install names: $($_.Exception.Message)" 'Red'; $failed++ }
    }
    # ---- SUPPORT-READ (framework PRIVATE-SUPPORT-READ-1 point 3 / 9 / 10, owner decision 15f4b90b) ---------------------------
    # The read path of a PRIVATE install, deployed from INSIDE (this job reaches SQL over the private endpoint as the SQL admin):
    # the shared helper's journal SQL VERBATIM (pimsupportread owned by pim's owner, two append-only ledger tables, the journal
    # procedure, the customer-facing audit view), PIM's 15 views, the read identity's database user and EXACTLY its rights
    # (SELECT on the views, EXECUTE on the journal + the read-only state procedure, VIEW DEFINITION, DENY on PIM's base schemas).
    # Then ALL of it is read back (Invoke-PimSupportQueryDeploy). Nothing here touches the server's network settings.
    if (-not $failed -and -not $dataHold -and $sqAsk.asked -and (& $runStep (Get-PimSupportQueryNames).dbinitStep)) {
        Step 'support-read'
        if (-not $sqAsk.ok) { Say "support-read REFUSED: $($sqAsk.reason)" 'Red'; $failed++ }
        else {
            try {
                $sqSeam = New-SupportQuerySqlSession -Connection $conn
                $sqExec = { param($sqlText) $c8 = $conn.CreateCommand(); $c8.CommandText = $sqlText; $c8.CommandTimeout = 120; [void]$c8.ExecuteNonQuery() }
                $sqRows = { param($text, $params) $x = & $sqSeam @{ Op = 'Rows'; Kind = 'Deploy'; Text = $text; Parameters = @($params); TimeoutSeconds = 60 }; return , @($x | Where-Object { $null -ne $_ }) }
                $sqPack = $null; try { $sqPack = ConvertFrom-SupportQueryJsonBytes -Bytes ([IO.File]::ReadAllBytes((Get-PimSupportQueryPackPath))) } catch { $sqPack = $null }
                $sq = Invoke-PimSupportQueryDeploy -ReaderClientId $sqAsk.clientId -Exec $sqExec -Rows $sqRows -Pack $sqPack
                foreach ($l in @($sq.lines)) { Say $l $(if ($sq.ok) { 'Green' } else { 'Red' }) }
                if (-not $sq.ok) { $failed++ }
            } catch { Say "FAILED support-read: $($_.Exception.Message)" 'Red'; $failed++ }
        }
    }
    # ---- SUPPORT-LEGACY-OWNER (framework SECAUDIT-1a 4a, PIM 104.8) -- THE SWITCH'S LAST STEP -------------------
    # The Invardia Support app's LEGACY standing db_owner (one no support grant marker added, so the JIT revoke never takes it)
    # is removed DELIBERATELY, as this job's identity (the SQL admin group). 3.1.45 (Invardia ruling, option B "remove, then
    # prove, else restore"): preconditions P1 (its read-only user in pim_support_read), no open support session, the signed
    # procedures there and the recorded consent setup; then the membership is dropped, ONE add + take-back is proved through
    # the SAME signed procedures the support SQL access job uses, and on any failure exactly what was removed is put back.
    # The user is found BY SID from the app id the updater asked for (checked against the recorded consent). Every
    # precondition is checked again inside the one batch that drops the membership; it is read back, audited, and the answer recorded for the updater (pim.Settings
    # SupportLegacyOwner), which tells Invardia. A REMOVAL step: never in a grants-only run. Its problem is a yellow line,
    # never a failed job (the other steps did their work). LAST: after every other step of this run.
    if (-not $failed -and -not $dataHold -and ($slAsk.asked -or -not $slAsk.ok) -and (& $runStep (Get-PimSupportLegacyOwnerStepId))) {
        Step 'support-legacy-owner'
        if (-not $slAsk.ok) { Say "support-legacy-owner: $($slAsk.reason)" 'Yellow' }
        else {
            try {
                $slScalar = { param($sqlText) $c6 = $conn.CreateCommand(); $c6.CommandText = $sqlText; $c6.CommandTimeout = 60; $c6.ExecuteScalar() }
                $slExec = { param($sqlText) $c7 = $conn.CreateCommand(); $c7.CommandText = $sqlText; $c7.CommandTimeout = 120; [void]$c7.ExecuteNonQuery() }
                $slAudit = { param($rec) Write-PimSqlAuditEvent -ConnectionString $cs -Actor 'job:dbinit' -ActorSource 'job' -Action "$($rec.action)" -Target "$($rec.target)" -After $rec -Result "$($rec.result)" }
                $slRecord = { param($val) Set-PimSqlSetting -ConnectionString $cs -Name (Get-PimSupportLegacyOwnerSettingName) -ValueJson (ConvertTo-Json -InputObject $val -Depth 6 -Compress) }
                # 3.1.45 (option B): a restore an earlier run could not finish is finished first
                $slPrev = $null; try { $slPrev = ConvertTo-PimSupportLegacyOwnerRecord (Get-PimSqlSetting -ConnectionString $cs -Name (Get-PimSupportLegacyOwnerSettingName)) } catch { $slPrev = $null }
                $sl = Invoke-PimSupportLegacyOwnerStep -Scalar $slScalar -Exec $slExec -AppId $slAsk.appId -Audit $slAudit -Record $slRecord -PreviousRecord $slPrev -TakeBack:($slAsk.takeBack -eq $true)
                foreach ($l in @($sl.lines)) { Say $l $(switch ($sl.state) { 'removed' { 'Green' } 'failed' { 'Yellow' } 'refused' { 'Yellow' } 'restore-pending' { 'Yellow' } default { 'DarkGray' } }) }
            } catch { Say "support-legacy-owner: not done ($($_.Exception.Message)) -- the standing db_owner stays; the updater asks again" 'Yellow' }
        }
    }
    # UPDATER-TWO-USERS-1: a SuperAdmin's yes on the page to take the rights of one earlier user of the update job away. No yes = nothing. Also after a
    # problem above, and when the look found something: that user can be what it found. Only a trigger PIM did not make holds it: the yes stays
    if (-not $dataHold -and -not $supportOnly -and -not $grantsOnly -and (Get-Command Invoke-PimSqlOldUpdaterYes -ErrorAction SilentlyContinue)) {
        $oy = Invoke-PimSqlOldUpdaterYes -ConnectionString $cs
        if ($oy.line) { Say $oy.line $(if ($oy.state -eq 'done') { 'Green' } else { 'Yellow' }) }
    }
    # SCHEMA-OWNER-1: how the database's protection is NOW, after every step. This job sees every right; the update job may not, so it uses
    # the answer this leaves (Get-PimSqlRightsCheckSql).
    if (-not $dataHold -and -not $supportOnly -and (Get-Command Invoke-PimSqlStoreCheck -ErrorAction SilentlyContinue)) {
        $dc = Invoke-PimSqlStoreCheck -ConnectionString $cs -Query { param($c0, $q0) @(Invoke-PimSqlQuery -ConnectionString $c0 -Sql $q0) }
        if (@($dc.lines).Count) { foreach ($l in @($dc.lines)) { Say $l 'Yellow' } } else { Say "database check: $($dc.state)" 'DarkGray' }
    }
    # SCHEMA-OWNER-1, LAST: a setup is not finished while a schema of PIM does not belong to dbo, or that cannot be read. Never at an
    # existing install (the updater's own start does not ask it).
    if ($djOwnerCheck) {
        $soA = ''
        try { $c9 = $conn.CreateCommand(); $c9.CommandText = (Get-PimSqlSchemaOwnerReadSql); $c9.CommandTimeout = 60; $soA = "$($c9.ExecuteScalar())" } catch { $soA = "not readable: $(("$($_.Exception.Message)" -split "`n")[0])" }
        if ($soA -eq 'ok') { Say "verified: PIM's database schemas belong to dbo" 'Green' }
        else { Say "NOT FINISHED: PIM's database schemas must belong to dbo -- $(if ($soA) { $soA } else { 'no answer' }). Run setup again: this job puts it right; if it still says so, send this log to Invardia support." 'Red'; $failed++ }
    }
    # DATABASE-LOOK-1: the look is kept for the customer's own page, with what waits for it; also a good one, so that the line there goes away
    if (-not $supportOnly -and (-not $grantsOnly -or -not $look.ok)) {
        $lookKept = $(if ($look2 -and ($dataHold -or -not $lookStop)) { $look2 } else { $look })
        $lkWhy = Save-PimSqlDatabaseLook -ConnectionString $cs -Look $lookKept -Held @($held.ToArray()) -SmallRight:$dataHold -UserNames $lookNames
        if ($lkWhy) { Say "database look: not kept or not reported: $lkWhy" 'Yellow' }
    }
} finally {
    try { $conn.Close() } catch { }
}

if ($heldAsked) { Say "NOT FINISHED: this waits until somebody looked at what PIM did not make: $(@($held.ToArray()) -join '; '). The page Health of PIM Manager says what it is and what to do." 'Red'; $failed++ }
if ($heldAsked -and $grantsOnly) { Step 'grants only: NOT done; it waits' }
if ($heldAsked -and $supportOnly) { Step 'one step only: NOT done; it waits' }
if ($failed) { Step "FAILED ($failed problem(s))"; exit 1 }
if ($grantsOnly) { Step "grants only: done ($(@($stepPlan.run) -join ', ')); every other step waits for the run end" }
if ($supportOnly) { Step "one step only: done ($(Get-PimSupportLegacyOwnerStepId)); no other step ran"; exit 0 }
Step $(if ($held.Count) { "done, except what waits: $(@($held.ToArray()) -join '; ')" } else { 'done -- every principal created and verified' })
exit 0
