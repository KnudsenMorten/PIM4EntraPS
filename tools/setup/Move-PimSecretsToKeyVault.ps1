<#
.SYNOPSIS
  Moves the secrets of one PIM Manager install that are not Key Vault references -- Container Apps secrets stored as values and plain container settings that hold a secret -- into the install's own Key Vault, and switches each app and job to a Key Vault reference read with its own identity.

.DESCRIPTION
  SEC-10 mover (framework 4 "secrets in Key Vault only"; the setup step 'keyvault-secrets-only' reports what this moves).
  Without -Apply (or with -WhatIf) the script only PLANS, read-only, and prints names only: each secret -> its vault secret
  name, each role assignment to add, each app / job secret switched to keyVaultUrl + identity, and what the switch does
  (the Manager app gets a new revision; a job's change applies to its next execution).

  With -Apply, per install, each step read back before the next:
    1. 'Key Vault Secrets User' for the identity that reads the reference (the app's / job's own id-pim-<role>), ONLY on
       the install's own vault, at resource scope -- never the resource group or the subscription; read back at the vault;
    2. per app / job: the value (Container Apps listSecrets, or the plain setting) into the vault -- the same value already
       there is reused -- and read back, compared by SHA-256 (never printed);
    3. with -WaitForIdleRuns a job is switched only between its runs (bounded; deferred otherwise, nothing is stopped);
    4. ONE update of the app / job: the secret becomes keyVaultUrl + identity, a plain setting becomes a secretRef;
    5. read back: the reference is on the app / job and the vault still holds the same value. A failed read-back puts the
       previous definitions back. The old value is never dropped before the vault read-back passed.
  A rollback record (JSON) holds the previous app / job secret definitions WITHOUT values (the values stay in the vault)
  and how to switch back. No secret value is printed, logged or written anywhere.

  -GrantOnly is THE SUPPORT-APP GRANT STEP (Invardia 2026-11-11): the install's own updater moves the secrets inside its
  update run, and the updater may not assign roles -- so this grants, ONCE per install and only at the install's own vault,
  Key Vault Secrets Officer to the updater (id-pim-updater) and Key Vault Secrets User to each identity that reads a secret
  to move; each read back. It reads, writes and switches no secret.

  Authentication: -UseSignedInAccount (the Invardia Support session open in this window, else your own browser sign-in)
  or an admin app's certificate (-AdminAppId -AdminCertThumbprint). The Key Vault writes need Key Vault Secrets Officer
  on the vault for whoever runs it. REST only: no command-line tool, no PowerShell module.

.PARAMETER SubscriptionId
  The subscription of the PIM install (explicit, always).
.PARAMETER ResourceGroup
  The resource group of the PIM install (its container apps, jobs and Key Vault).
.PARAMETER TenantId
  The tenant id.
.PARAMETER VaultName
  The install's own Key Vault (it must be in -ResourceGroup and use Azure RBAC). Default for -Apply and -GrantOnly: the
  vault setup recorded, else kv-pim-<token> of the SQL server's name; not known = the run stops and asks for it. A vault
  that does not carry PIM Manager's own mark is used only when it is named here. A plan without it shows the one vault of
  the group.
.PARAMETER Only
  Limit the move to these app / job names.
.PARAMETER Apply
  Move. Without it the script only plans.
.PARAMETER GrantOnly
  The Support-app grant step: the updater's Key Vault Secrets Officer and the readers' Key Vault Secrets User at the vault;
  no secret is moved (the updater moves them in its next update run). With -WhatIf: the grants it would make.
.PARAMETER WaitForIdleRuns
  Switch a job only when none of its executions runs (waits at most -IdleWaitMinutes, then that job is deferred).
.PARAMETER IdleWaitMinutes
  The bound of -WaitForIdleRuns per job (default 20).
.PARAMETER RbacWaitSeconds
  Wait this long after a NEW role assignment before the first switch (default 60).
.PARAMETER LogDir
  Where the plan and the rollback record are written as JSON.
.PARAMETER UseSignedInAccount
  Sign in as yourself (browser), or use the Invardia Support session open in this window.
.PARAMETER AdminAppId
  Automation: the admin application's client id (with -AdminCertThumbprint).
.PARAMETER AdminCertThumbprint
  Automation: the thumbprint of the admin application's certificate in the local machine store.

.EXAMPLE
  .\Move-PimSecretsToKeyVault.ps1 -TenantId <tenant id> -SubscriptionId <sub> -ResourceGroup <rg> -UseSignedInAccount
  The plan, read-only.
.EXAMPLE
  .\Move-PimSecretsToKeyVault.ps1 -TenantId <tenant id> -SubscriptionId <sub> -ResourceGroup <rg> -UseSignedInAccount -Apply -WaitForIdleRuns -LogDir C:\temp\skv
.EXAMPLE
  .\Move-PimSecretsToKeyVault.ps1 -TenantId <tenant id> -SubscriptionId <sub> -ResourceGroup <rg> -UseSignedInAccount -GrantOnly
  The Support-app grant step (the updater then moves the secrets in its update run).

.NOTES
  Requirements:
    PowerShell: 5.1 or 7.
    Role: Contributor (or Container Apps Contributor) on the install's resource group; User Access Administrator (or Role Based Access Control Administrator) and Key Vault Secrets Officer on the install's Key Vault.
    Hosts: login.microsoftonline.com, management.azure.com, *.vault.azure.net

    PERMISSIONS AND CHANGES (from Move-PimSecretsToKeyVault.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/Move-PimSecretsToKeyVault/)
    The person running it needs:
      - Contributor (or Container Apps Contributor) [azureRbac, the install's resource group] -- Reads the container apps and jobs, reads their secrets (listSecrets) and switches their secret definitions (a new revision of a switched app).
      - User Access Administrator (or Role Based Access Control Administrator) [azureRbac, the install's own Key Vault] -- Creates the Azure role assignment Key Vault Secrets User for the identities that read the moved secrets, at the vault only.
      - Key Vault Secrets Officer [azureRbac, the install's own Key Vault] -- Writes each moved value as a vault secret and reads it back to compare (by SHA-256; the value is never printed).
    What it creates, changes or grants:
      - create one secret per moved value, named <app or job>-<secret> (an existing secret with the same value is reused, no new version) (Azure Key Vault) @ the install's own Key Vault (-VaultName, or the one vault of the resource group; Azure RBAC authorization required) -- Secrets live in Key Vault only. The value is written, read back and compared by SHA-256 before anything is switched. Undo: Disable or delete the vault secret -- only after the app / job was switched back (see the rollback record).
      - grant the user-assigned identity id-pim-<role> of each app / job whose secret moves (engine, updater, docs, downlink only -- never the Manager's id-pim-web: the Manager's secrets are not moved) (Azure role assignment): Key Vault Secrets User (Azure role 4633458b-17de-408a-b874-0445c86b69e6) @ the install's own Key Vault at resource scope (/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.KeyVault/vaults/<vault>) -- never the resource group or the subscription -- Container Apps reads a Key Vault reference with that identity. An existing assignment at the vault is left alone; it is read back before any switch. Undo: Remove the role assignment on the vault (Azure portal > key vault > Access control), after switching the app / job back.
      - grant with -GrantOnly (the Support-app grant step): the updater job's own user-assigned identity id-pim-updater (Azure role assignment): Key Vault Secrets Officer (Azure role b86a8fe4-44ce-4948-aee5-eccb2c155cd7) @ the install's own Key Vault at resource scope -- never the resource group or the subscription -- The install's own updater writes the secrets into the vault and switches the apps and jobs inside its update run; the updater may not assign roles itself, so the Support app grants this once. Undo: Remove the role assignment on the vault (Azure portal > key vault > Access control); the updater's step then reports the right missing and moves nothing.
      - update each moved secret of a container app / job becomes keyVaultUrl + identity; each plain setting that held a secret becomes a secretRef to a new Key Vault referenced secret; every other secret and setting is kept (Azure Container Apps) @ the install's container apps and jobs (-Only limits them), never the Manager app (its secrets are not moved); a switched app gets a new revision, a job applies it to its next execution -- No secret value left in an app or job definition. Read back; a failed read-back puts the previous definitions back. Undo: The rollback record (JSON, no values) lists the previous definitions and the steps: read the value from its vault secret and set the app / job secret back to a value (ARM PATCH).
      - create the plan and the rollback record (JSON, names only -- never a value) in -LogDir (Local file) @ this computer -- What was planned and done, and how to switch back. Undo: Delete the files.
    -WhatIf: Signs in and reads, and prints the plan with names only: 'What if: would MOVE secret <name> (a value in the app definition) -> vault secret <app>-<name> -> keyVaultUrl ... + identity id-pim-<role>', 'What if: would MOVE env <container>/<NAME> (a plain value) -> ...', 'What if: would GRANT Key Vault Secrets User (4633458b-...) to id-pim-<role> ... at /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.KeyVault/vaults/<vault> (resource scope: the vault only)', the effect per app / job (new revision / next execution) and with -Apply the steps as 'would'. Nothing is written in Azure; the plan file (names only) is written locally.
    Undo: Follow the rollback record: for each app / job set the moved secrets back to values (read each from its vault secret) and the moved settings back to plain values, then optionally remove the Key Vault Secrets User assignments at the vault and the vault secrets.

.LINK
    https://invardia.com/docs/pim/scripts/Move-PimSecretsToKeyVault/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$SubscriptionId,
    [string]$ResourceGroup,
    [string]$TenantId,
    [string]$VaultName = '',
    [string[]]$Only = @(),
    [switch]$Apply,
    [switch]$GrantOnly,
    [switch]$WaitForIdleRuns,
    [int]$IdleWaitMinutes = 20,
    [int]$RbacWaitSeconds = 60,
    [string]$LogDir = '',
    [switch]$UseSignedInAccount,
    [string]$AdminAppId,
    [string]$AdminCertThumbprint,
    # TEST seams (tests\Test-PimSecretsToKeyVault.ps1): ARM, the Key Vault data plane, the wait
    [scriptblock]$Arm,
    [scriptblock]$Kv,
    [scriptblock]$Sleep
)

#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-Rest.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-SecretsToKeyVault.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-KeyVaultPrivate.ps1')   # PIM Manager's own mark on a vault, one check
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '_PimSignedIn.ps1')                # -UseSignedInAccount: the Support session, else the browser

function Invoke-PimSkvKvSecret {
    # The Key Vault data plane over REST (PIM-Rest's one token client: the signed-in identity or the admin app). The seam.
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Url, [object]$Body)
    if ("$Method".ToUpperInvariant() -eq 'PUT') { return (Invoke-PimRest -Method PUT -Url $Url -Body $Body -Resource 'https://vault.azure.net' -MaxRetry 2) }
    return (Invoke-PimRest -Method GET -Url $Url -Resource 'https://vault.azure.net' -MaxRetry 2)
}

$null = Start-PimScriptRun -Script 'Move-PimSecretsToKeyVault'
try {
    function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
    $dry = [bool]$WhatIfPreference
    if ($GrantOnly -and $Apply) { throw '-GrantOnly and -Apply are two different runs: -GrantOnly grants (the updater then moves), -Apply moves by hand' }
    $act = [bool]($Apply -or $GrantOnly)
    $mode = if ($GrantOnly) { if ($dry) { 'GRANT, What if' } else { 'GRANT (the Support-app step)' } } elseif ($Apply -and -not $dry) { 'APPLY' } elseif ($Apply) { 'APPLY, What if' } else { 'PLAN, read-only' }
    Say "=== Move secrets to Key Vault: $ResourceGroup ($mode) ===" 'Cyan'
    foreach ($p in @(@{ n = 'SubscriptionId'; v = $SubscriptionId }, @{ n = 'ResourceGroup'; v = $ResourceGroup }, @{ n = 'TenantId'; v = $TenantId })) {
        if (-not "$($p.v)".Trim()) { throw "-$($p.n) is required" }
    }
    if ($IdleWaitMinutes -lt 1 -or $IdleWaitMinutes -gt 240) { throw '-IdleWaitMinutes must be 1..240' }

    # --- identity (seams given = the offline test: no sign-in) -------------------------------------------------------------
    if (-not $Arm -or -not $Kv) {
        if ($UseSignedInAccount) {
            if ("$AdminAppId".Trim() -or "$AdminCertThumbprint".Trim()) { throw '-UseSignedInAccount cannot be combined with -AdminAppId/-AdminCertThumbprint' }
            $skvWho = Get-PimSignedInIdentity -TenantId $TenantId -SubscriptionId $SubscriptionId
            if (-not $skvWho.ok) { throw "$($skvWho.reason)" }
            Set-PimSignedInGlobals -TenantId $TenantId
            Say "  identity: $($skvWho.reason)" 'DarkGray'
        } else {
            if (-not "$AdminAppId".Trim() -or -not "$AdminCertThumbprint".Trim()) { throw 'supply -UseSignedInAccount (browser, or the Invardia Support session in this window), or -AdminAppId with -AdminCertThumbprint' }
            $global:PIM_TenantId = $TenantId; $global:PIM_ClientId = $AdminAppId; $global:PIM_CertThumbprint = $AdminCertThumbprint
            Say "  identity: app $AdminAppId (certificate)" 'DarkGray'
        }
    }
    if (-not $Arm)   { $Arm   = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } } }
    if (-not $Kv)    { $Kv    = { param($m, $u, $b) if ($null -ne $b) { Invoke-PimSkvKvSecret -Method $m -Url $u -Body $b } else { Invoke-PimSkvKvSecret -Method $m -Url $u } } }
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    if (-not "$LogDir".Trim()) { $LogDir = Join-Path ([IO.Path]::GetTempPath()) 'pim-secrets-to-keyvault' }
    if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force -WhatIf:$false | Out-Null }
    $stamp = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')

    # --- read + plan (GET only) ----------------------------------------------------------------------------------------------
    $skvInstall = Read-PimSkvInstall -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    # 3.1.97: a run that GRANTS (-GrantOnly / -Apply) works only on the install's own vault BY NAME: "the one vault of the resource group"
    # can be the customer's own. The plan alone still shows that one.
    if ($act) {
        $skvNamed = [bool]"$VaultName".Trim()
        $skvOwn = Get-PimSkvOwnVaultName -Given $VaultName -RecordedId (Get-PimSkvInstallSetting -Install $skvInstall -Name 'PIM_KeyVaultId') -SqlServer (Get-PimSkvInstallSetting -Install $skvInstall -Name 'PIM_SqlServer') `
                      -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        if (-not $skvOwn) { Say 'RESULT: REFUSED -- the name of the install''s own Key Vault is not known; give it with -VaultName. Nothing was changed.' 'Yellow'; exit 1 }
        $VaultName = $skvOwn
        # 3.1.97: a name is no proof. Without PIM Manager's own mark (both tags) the person must name the vault; with it named, it is said.
        $skvLive = @($skvInstall.vaults | Where-Object { $_ -and "$($_.name)" -ieq $skvOwn })[0]
        if ($skvLive -and -not (Test-PimKeyVaultMadeByPim -Vault $skvLive)) {
            if (-not $skvNamed) { Say "RESULT: REFUSED -- the Key Vault $skvOwn does not carry PIM Manager's own mark. If it is the install's own, give it with -VaultName. Nothing was changed." 'Yellow'; exit 1 }
            Say "  the Key Vault $skvOwn does not carry PIM Manager's own mark -- it is used because it was given with -VaultName" 'Yellow'
        }
    }
    $skvChoice = Get-PimSkvVaultChoice -Vaults @($skvInstall.vaults) -VaultName $VaultName -ByMarks
    $skvAssign = @()
    if ($skvChoice.ok) { $skvAssign = @(Read-PimSkvVaultAssignments -Arm $Arm -Scope (Get-PimSkvVaultScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $skvChoice.name)) }
    $plan = Get-PimSkvPlan -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Install $skvInstall -VaultName $VaultName -Assignments $skvAssign -Only $Only -WithWriter:$GrantOnly
    foreach ($l in @(Format-PimSkvPlanLines -Plan $plan -WhatIfPrefix:($dry -or -not $act) -WaitForIdleRuns:$WaitForIdleRuns -IdleWaitMinutes $IdleWaitMinutes)) {
        $col = if ($l -match '^REFUSED|: refused') { 'Yellow' } elseif ($l -match '^summary') { 'Cyan' } else { 'Gray' }
        Say "  $l" $col
    }
    if (-not $GrantOnly -and $skvChoice.ok -and @($plan.resources | Where-Object { $_.state -eq 'move' }).Count) {
        $skvRead = Test-PimSkvVaultReadable -Kv $Kv -VaultUri $skvChoice.uri
        if (-not $skvRead.ok) { Say "  vault data plane: $($skvRead.reason)" 'Yellow' } else { Say '  vault data plane: reachable by the signed-in identity' 'DarkGray' }
    }
    $planOut = Join-Path $LogDir "secrets-to-keyvault-plan-$stamp.json"
    $planJson = [ordered]@{ subscriptionId = $plan.subscriptionId; resourceGroup = $plan.resourceGroup; vault = [ordered]@{ name = $plan.vault.name; scope = $(if ($plan.vault.name) { Get-PimSkvVaultScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $plan.vault.name } else { '' }) }
                            refusal = $plan.refusal; counts = $plan.counts; grants = @($plan.grants); writer = $plan.writer
                            resources = @($plan.resources | ForEach-Object { [ordered]@{ name = $_.name; kind = $_.kind; role = $_.role; identity = $_.identityName; state = $_.state; reason = $_.reason; effect = $_.effect
                                secrets = @($_.secrets | ForEach-Object { [ordered]@{ secret = $_.acaSecret; vaultSecret = $_.vaultSecret; keyVaultUrl = $_.vaultUrl } })
                                env = @($_.envs | ForEach-Object { [ordered]@{ container = $_.container; env = $_.env; newSecret = $_.acaSecret; vaultSecret = $_.vaultSecret; keyVaultUrl = $_.vaultUrl } })
                                kept = @($_.kept) } }) }
    Set-Content -LiteralPath $planOut -Value ($planJson | ConvertTo-Json -Depth 8) -Encoding UTF8 -WhatIf:$false
    Say "  plan written: $planOut (names only)" 'DarkGray'

    if ($plan.refusal) { Say "RESULT: REFUSED -- $($plan.refusal)" 'Yellow'; exit 1 }
    if (-not $act) { Say "`nPLAN ONLY -- nothing was changed. Grant for the updater with -GrantOnly (the Support-app step), or move by hand with -Apply (add -WaitForIdleRuns on a busy install)." 'Cyan'; exit 0 }
    if ($dry) { Say "What if: Performing the operation `"$(if ($GrantOnly) { 'grant the Key Vault rights' } else { 'move secrets to Key Vault references' })`" -- every step below is what WOULD happen; nothing is written." 'Yellow' }

    # --- apply ---------------------------------------------------------------------------------------------------------------
    $res = Invoke-PimSkvApply -Arm $Arm -Kv $Kv -Plan $plan -Sleep $Sleep -DryRun:$dry -WaitForIdleRuns:$WaitForIdleRuns -IdleWaitMinutes $IdleWaitMinutes -RbacWaitSeconds $RbacWaitSeconds -GrantOnly:$GrantOnly
    foreach ($g in @($res.grants)) { Say "  [grant] $($g.action): $($g.role) for $($g.identity) at $($g.scope)" 'Gray' }
    foreach ($r in @($res.resources)) {
        foreach ($s in @($r.steps)) { Say ("  [{0}] {1}{2}" -f $s.step, $s.what, $(if ($s.readBack) { "  ($($s.readBack))" } else { '' })) 'Gray' }
        Say "  RESULT $($r.resource) : $($r.state)$(if ($r.error) { ' -- ' + $r.error })" $(switch ($r.state) { 'done' { 'Green' } 'dry-run' { 'Yellow' } 'failed' { 'Red' } default { 'Yellow' } })
    }
    if (-not $dry -and -not $GrantOnly) {
        $recOut = Join-Path $LogDir "secrets-to-keyvault-rollback-$stamp.json"
        $recJson = [ordered]@{ generatedUtc = $res.generatedUtc; subscriptionId = $res.subscriptionId; resourceGroup = $res.resourceGroup; vault = $res.vault; state = $res.state; error = $res.error
                               note = 'previous app / job secret definitions WITHOUT values -- every moved value is in the vault secret named next to it'; grants = @($res.grants); resources = @($res.rollback) }
        Set-Content -LiteralPath $recOut -Value ($recJson | ConvertTo-Json -Depth 10) -Encoding UTF8
        Say "  rollback record written: $recOut (no values)" 'DarkGray'
    }
    Say "RESULT: $($res.state)$(if ($res.error) { ' -- ' + $res.error })" $(switch ($res.state) { 'done' { 'Green' } 'nothing-to-do' { 'Green' } 'failed' { 'Red' } default { 'Yellow' } })
    if ($dry) { Say 'What if: nothing was changed.' 'Yellow' }
    if ($res.state -in @('failed', 'refused')) { exit 1 }
    exit 0
} finally {
    Stop-PimScriptRun -Script 'Move-PimSecretsToKeyVault'
}
