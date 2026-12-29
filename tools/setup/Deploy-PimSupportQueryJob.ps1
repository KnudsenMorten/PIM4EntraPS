<#
.SYNOPSIS
    PRIVATE-SUPPORT-READ-1 v4 (framework; owner decisions 15f4b90b + 48ae1150) -- the support read path of an install: the queue
    pim-support-query, the read identity id-pim-support-read, the event-triggered job caj-pim-support-query, their rights, the
    read schema in the database (through the install's own database job) and the identity's registration with Invardia.

.DESCRIPTION
    Idempotent, every step read back (engine/_shared/PIM-SupportQuery.ps1). In order:
      1. the queue, the identity and the job (Invoke-PimSupportQueryConverge -Grant): the identity gets Storage Queue Data Message
         Processor + Storage Queue Data Reader on THAT queue only, and AcrPull on the install's registry -- nothing else (no
         Graph permission, no Key Vault, no other Azure role). Needs an Owner / User Access Administrator of the resource group.
      2. the read schema (pimsupportread: the shared helper's journal verbatim, the 15 views, the reader user with exactly its
         rights): the install's database job (ca-pim-dbinit / caj-pim-dbinit) gets PIM_DBINIT_SUPPORT_READ = { clientId } and ONE
         execution is started and waited for -- the job is inside the network and is the SQL admin, so this works on a PRIVATE
         install too. -SkipDatabase leaves it to the database job's next full run.
      3. the registration of the identity's object id with Invardia (PUT /api/support/pim-manager/query-identity, the install key
         + the install id): with -InstallKey + -InstallId, else read from the store (-SqlServerFqdn, reachable only on a public
         install); otherwise the in-cloud updater registers it on its next run.
    The Invardia Support app's Message Sender on the queue is given by Grant-PimSupportAccess.ps1 (from the read level up),
    never here. NOTHING here opens the network: no firewall rule, no public access, no private-endpoint change.

.EXAMPLE
    .\Deploy-PimSupportQueryJob.ps1 -SubscriptionId <s> -ResourceGroup rg-pim
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [string]$TickJobName = '',
    [string]$StorageAccount = '',
    [string]$DbInitJobName = '',
    [string]$TenantId = '',
    [string]$SqlServerFqdn = '',
    [string]$SqlDatabase = 'PimPlatform',
    [string]$InstallKey = '',
    [string]$InstallId = '',
    [string]$InvardiaBaseUrl = 'https://invardia.com',
    [switch]$UseSignedInAccount,
    [switch]$SkipDatabase,
    # report only: grant nothing (what the updater does)
    [switch]$SkipGrant
)
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$solRoot = Split-Path -Parent (Split-Path -Parent $here)
if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-Rest.ps1') }
if (-not (Get-Command Invoke-PimSetupArm -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-ArmSetup.ps1') }
if (-not (Get-Command Set-PimAcaJobEnvValues -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-ArmContainerApps.ps1') }
. (Join-Path $solRoot 'engine\_shared\PIM-SupportQuery.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-SupportLegacyOwner.ps1')   # SUPPORT-STEP-ONLY-1: the one check before the database job is started
function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Note($m) { Write-Host "    $m" -ForegroundColor DarkGray }
function Warn($m) { Write-Host "    $m" -ForegroundColor Yellow }

$S = "$SubscriptionId".Trim()
if (-not "$($global:PIM_SetupRestMode)".Trim()) { [void](Connect-PimSetupRest -SubscriptionId $S) }
# CUSTOMER-TRUST-LAYER-1: the job is written with a FULL body -- a customer CA layer it carries rides into the write (PS 7), or the
# run is refused before any write (Windows PowerShell 5.1 cannot carry it), as for the wake job
. (Join-Path $solRoot 'engine\_shared\PIM-CustomerTrustState.ps1')
if ($PSVersionTable.PSVersion.Major -ge 7) { try { . (Join-Path $solRoot 'engine\_shared\PIM-CustomerTrust.ps1') } catch { Write-Verbose "customer CA library: $($_.Exception.Message)" } }
$ctArm = { param($m, $p, $b) if ("$m" -eq 'GET') { Invoke-PimSetupArm -Path $p -ApiVersion '2025-01-01' } else { Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion '2025-01-01' } }
[void](Assert-PimCtSetupCanKeep -Arm $ctArm -SubscriptionId $S -ResourceGroup $ResourceGroup)
$n = Get-PimSupportQueryNames
if (-not "$TickJobName".Trim()) {
    foreach ($j in @('caj-pim-engine', 'ca-pim-engine', 'ca-pim-tick')) { if (-not "$TickJobName".Trim() -and (Get-PimArmAcaJob -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $j -ErrorAsNull)) { $TickJobName = $j } }
}
if (-not "$TickJobName".Trim()) { throw "no engine job (caj-pim-engine / ca-pim-tick) in $ResourceGroup -- deploy the hosting step first." }
$abJob = ''
foreach ($j in @('caj-pim-docs', 'caj-pim-asbuilt')) { if (-not $abJob -and (Get-PimArmAcaJob -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $j -ErrorAsNull)) { $abJob = $j } }
Write-Host "`n=== PIM Manager support read path ($($n.jobName)) ===" -ForegroundColor Cyan

# ---- 1. queue, identity, job, rights ---------------------------------------------------------------------------------------
# the job runs the engine job's image: its tags invardia-image / invardia-code-version go out in the job's own write, as the updater does it
$engNow = Get-PimArmAcaJob -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $TickJobName -ErrorAsNull
$engImage = "$(@($engNow.properties.template.containers)[0].image)".Trim()
$engCode = Get-PimIuTagValue -Tags $engNow.tags -Name (Get-PimIuTagNames).code
$arm = {
    param($m, $p, $b)
    # the paths carry their own api-version (Invoke-PimSetupArm appends one only when the path has none)
    if ($m -eq 'GET') { return (Invoke-PimSetupArm -Path $p -ApiVersion '2025-01-01' -NotFoundOk -ErrorAsNull) }
    if ($WhatIfPreference) { Note "WhatIf: $m $(($p -split '\?')[0])"; return $null }
    $b = Add-PimIuBodyTags -Method $m -Path $p -Body $b -ManagerImage $engImage -ManagerCode $engCode
    return (Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion '2025-01-01')
}
$grant = $null
if (-not $SkipGrant) {
    $grant = {
        param($scope, $oid, $roleId)
        if ($WhatIfPreference) { Note "WhatIf: grant role $roleId to $oid on $scope"; return $null }
        [void](New-PimArmRoleAssignment -SubscriptionId $S -Scope $scope -PrincipalId $oid -PrincipalType ServicePrincipal -Role $roleId)
    }
}
$cvArgs = @{ SubscriptionId = $S; ResourceGroup = $ResourceGroup; EngineJob = $TickJobName; Arm = $arm }
if ("$StorageAccount".Trim()) { $cvArgs['StorageAccount'] = "$StorageAccount".Trim() }
if ($abJob) { $cvArgs['AsBuiltJob'] = $abJob }
if ($grant) { $cvArgs['Grant'] = $grant }
$cvArgs['BeforeWrite'] = { param($nm, $res) Add-PimCtLayerToResource -Arm $ctArm -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $nm -Resource $res }
Step 'converge: queue, read identity, job, the identity''s rights (queue + AcrPull only)'
$r = Invoke-PimSupportQueryConverge @cvArgs
foreach ($l in @($r.lines)) { if ($l.level -eq 'warn') { Warn $l.text } else { Note $l.text } }
if ($r.state -ne 'ok') { throw "the support read path is not in place ($(@($r.lines | Where-Object { $_.level -eq 'warn' } | ForEach-Object { $_.text }) -join ' | '))" }
if ($r.rights -eq 'missing' -and -not $SkipGrant -and -not $WhatIfPreference) { throw 'a right of the read identity did not read back (see above) -- this needs an Owner / User Access Administrator of the resource group' }
$oid = "$($r.reader.principalId)"; $cid = "$($r.reader.clientId)"

$schemaWaits = [bool]$SkipDatabase   # until the database job has run
# ---- 2. the read schema, through the install's own database job (inside the network) ---------------------------------------
if ($SkipDatabase) { Note "-SkipDatabase: the read schema is deployed by the database job's next full run" }
else {
    Step 'the read schema (pimsupportread) through the database job'
    $dbj = "$DbInitJobName".Trim()
    if (-not $dbj) { foreach ($j in @('caj-pim-dbinit', 'ca-pim-dbinit')) { if (-not $dbj -and (Get-PimArmAcaJob -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $j -ErrorAsNull)) { $dbj = $j } } }
    $schemaWaits = -not $WhatIfPreference
    if (-not $dbj) { Warn 'no database job (ca-pim-dbinit / caj-pim-dbinit) in this resource group -- the read schema waits for it (the updater creates the job)' }
    elseif ($WhatIfPreference) { Note "WhatIf: $dbj gets $($n.dbinitEnv) and one execution" }
    else {
        $want = ConvertTo-Json -Compress -InputObject ([ordered]@{ clientId = $cid })
        [void](Set-PimAcaJobEnvValues -SubscriptionId $S -ResourceGroup $ResourceGroup -JobName $dbj -Values ([ordered]@{ $($n.dbinitEnv) = $want }))
        Note "$dbj : $($n.dbinitEnv) set (read back)"
        # $ctArm: a read that fails THROWS (never 'nothing there')
        $free = Clear-PimSupportLegacyOwnerOnly -Arm $ctArm -SubscriptionId $S -ResourceGroup $ResourceGroup -JobName $dbj -WaitSeconds 600
        if ($free.changed) { Note $free.reason }
        $st = $(if ($free.free) { Start-PimAcaJobExecution -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $dbj } else { @{ ok = $false; execution = ''; reason = $free.reason } })
        if (-not $st.ok) { Warn "the database job could not be started ($($st.reason)) -- it deploys the read schema on its next full run" }
        else {
            $status = ''; $waited = 0
            while ($waited -lt 900) {
                Start-Sleep -Seconds 20; $waited += 20
                $ex = Get-PimArmAcaJobExecution -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $dbj -Execution $st.execution
                $status = if ($ex) { "$($ex.properties.status)" } else { '' }
                if ($status -in @('Succeeded', 'Failed', 'Stopped', 'Degraded')) { break }
            }
            if ($status -eq 'Succeeded') { $schemaWaits = $false; Note "the database job deployed and read back the read schema (execution $($st.execution))" }
            else { Warn "the database job execution $($st.execution) ended '$status' -- its log names the step (support-read); the read stays unavailable until it succeeds" }
        }
    }
}

# ---- 3. the registration of the read identity's object id with Invardia ----------------------------------------------------
Step 'the read identity''s registration with Invardia'
$key = "$InstallKey".Trim(); $iid = "$InstallId".Trim()
if ((-not $key -or -not $iid) -and "$SqlServerFqdn".Trim() -and "$TenantId".Trim()) {
    try {
        . (Join-Path $here '_PimSetupSql.ps1')
        $cs = Connect-PimSetupStore -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase -TenantId $TenantId -UseSignedInAccount:$UseSignedInAccount
        if (-not $key) { $key = "$(Get-PimSqlSetting -ConnectionString $cs -Name 'InvardiaInstallKey')".Trim().Trim('"') }
        if (-not $iid) { $iid = "$(Get-PimSqlSetting -ConnectionString $cs -Name 'InstallId')".Trim().Trim('"') }
    } catch { Note "the store could not be reached from this host ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}
if (-not $key -or -not $iid) { Note 'no install key / install id on this host: the in-cloud updater registers the read identity on its next run' }
elseif ($WhatIfPreference) { Note "WhatIf: PUT /api/support/$($n.routeProduct)/query-identity { objectId: $oid }" }
else {
    $http = {
        param($m, $u, $h, $b)
        try { $x = Invoke-WebRequest -UseBasicParsing -Method $m -Uri $u -Headers $h -Body $b -ContentType 'application/json; charset=utf-8' -TimeoutSec 20 -MaximumRedirection 0; $rb = $null; try { $rb = "$($x.Content)" | ConvertFrom-Json } catch { $rb = $null }; return @{ status = [int]$x.StatusCode; body = $rb } }
        catch { $sc = 0; try { $sc = [int]$_.Exception.Response.StatusCode } catch { $sc = 0 }; if ($sc) { return @{ status = $sc; body = $null } }; throw }
    }
    $reg = Register-PimSupportQueryIdentity -BaseUrl $InvardiaBaseUrl -InstallKey $key -InstallId $iid -ObjectId $oid -Http $http
    if ($reg.ok) { Note "registered: $($reg.reason)" } else { Warn "not registered: $($reg.reason) -- the in-cloud updater tries again on its next run" }
}
Write-Host "==> support read path ready$(if ($schemaWaits) { ' except the read schema: it waits for the database job' }): $($r.account)/$($n.queueName) -> $($n.jobName) as $($n.identityName) (rights: $($r.rights)). The Support app's Message Sender on the queue: Grant-PimSupportAccess.ps1." -ForegroundColor $(if ($schemaWaits) { 'Yellow' } else { 'Green' })
exit 0
