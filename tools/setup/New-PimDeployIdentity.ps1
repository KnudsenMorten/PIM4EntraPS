<#
.SYNOPSIS
    Create (or find) the DEPLOY identity a first deploy needs, and hand back the three forms of it
    the rest of the toolchain wants: appId, certificate thumbprint, and a PEM on disk (-AdminCertPem).

.DESCRIPTION
    🔴 WHY THIS EXISTS. `Invoke-PimDeployAll`'s prereq step refuses without -AdminAppId plus a
    credential, and nothing in the toolchain could MAKE one -- so the very first deploy into a new
    customer tenant stopped on a prerequisite the operator had to hand-build in the portal, in front
    of the customer. That is the only genuinely manual step left in an otherwise one-shot deploy,
    and it is the one that costs the visit.

    IDEMPOTENT. Run it again and it finds the existing registration by display name and reuses it,
    adding a fresh certificate only when the current one is missing or expiring. Safe to put in
    front of every deploy.

    🔒 CERTIFICATE, NEVER A SECRET. A real customer tenant authenticates with a certificate.

    DATA-PIM-008 (a) -- PRIVATE KEYS NEVER IN A FILE.
      * -KeyVaultName <vault>: the certificate is made IN KEY VAULT with a NON-EXPORTABLE key (the policy says
        exportable = false, and the vault's own answer is read back and refused otherwise). The client assertion is signed
        by the Key Vault 'sign' operation, as the setup session's own identity (PIM-KeyVaultCert.ps1). No PEM, no store
        key. The result carries KeyVaultCertificateId -- pass it on as -AdminKeyVaultCertId.
        MIGRATION: an existing registration this host made earlier (its store certificate is bound to it) gets the Key
        Vault certificate ADDED next to the old one; only after a sign-in signed through Key Vault is PROVEN are the old
        credential, the old store certificate and the old PEM removed -- and if the sign-in fails after the old credential
        is gone, the old one is put back. A working credential is never deleted before the new one is proven.
      * without -KeyVaultName (an install that has not moved yet): as before, the certificate is in the store, but the
        PEM written for -AdminCertPem now holds ONLY the certificate -- never the private key (no call site ever read the
        key from it: every one finds the certificate in the store by the PEM's thumbprint).

.NOTES
    You must already be signed in to the CUSTOMER's tenant with an identity that can create an app
    registration and assign a role (Global Admin / Privileged Role Admin + Owner). That sign-in is
    the one human step this cannot remove -- everything after it is automated.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [string]$DisplayName = 'PIM4EntraPS Deploy',
    # Where the PEM lands. One file per tenant so two engagements cannot overwrite each other.
    [string]$PemDir,
    # 🔒 LocalMachine, per the repo's identity model: deployment certificates live in
    # `LocalMachine\My` and are found by thumbprint. CurrentUser is the wrong default here -- it is
    # invisible to every other account, so the unattended 03:00 update (which runs as a service
    # account, not as whoever stood the environment up) could not use a certificate placed there,
    # and the failure would surface months later as an update that silently stopped working.
    # Requires elevation; the run says so plainly rather than failing inside New-SelfSignedCertificate.
    [ValidateSet('CurrentUser','LocalMachine')][string]$CertStore = 'LocalMachine',
    [int]$CertYears = 2,
    # The role the deploy identity needs on the subscription. Owner because prereq creates the
    # resource group, VNet, ACR, SQL AND assigns AcrPull to the managed identity -- that last one
    # is a role assignment, which Contributor cannot make.
    [string]$RoleName = 'Owner',
    # 🔴 CROSS-SUBSCRIPTION HUB. Peering is a TWO-SIDED operation: the identity needs
    # Microsoft.Network/virtualNetworks/peer/action on BOTH VNets. Owner on the PIM subscription
    # covers the spoke and nothing else, so when the hub lives in another subscription the peering
    # half fails with an authorization error that reads like a bad VNet name. Pass the hub's full
    # resource id and 'Network Contributor' is granted on it -- scoped to that ONE VNet, never the
    # hub subscription.
    # ⚠️ Your CURRENT sign-in must be able to assign a role there. If it cannot, this is the piece
    # the customer's network owner has to run; the cmdlet is printed so you can hand it over.
    [string]$PeerVnetResourceId,
    [string]$PeerRoleName = 'Network Contributor',
    # 🔴 BUG-155 -- OWNER IS ARM, NOT GRAPH. The infra step resolves every container's managed
    # identity and grants it Graph app roles, which the DEPLOYING identity can only do with
    # Directory.Read.All + AppRoleAssignment.ReadWrite.All + Application.Read.All. Without this
    # switch a public install stops at the infra step with "the DEPLOYING identity was REFUSED".
    # Requires your CURRENT sign-in to be able to grant application permissions (Global
    # Administrator or Privileged Role Administrator). Idempotent: only missing roles are added,
    # nothing the identity already holds is removed. See tools/setup/_PimDeployGraph.ps1.
    [switch]$GrantGraph,
    # DATA-PIM-008 (a): the vault (in this tenant) the deploy certificate is made in, with a NON-EXPORTABLE key. Your
    # current sign-in needs to create certificates there and to sign with their keys (Key Vault Certificates Officer +
    # Key Vault Crypto User, or the access-policy equivalents). The vault must already exist.
    [string]$KeyVaultName,
    [string]$KeyVaultCertificateName = 'pim-deploy',
    [string]$KeyVaultDnsSuffix = 'vault.azure.net',
    # DATA-PIM-008 (MSP build): the object id of the MSP build host's MANAGED IDENTITY id-pim-msp-build. It gets SIGN ONLY on this certificate's
    # key (the custom role "PIM Manager deploy key sign only - <vault>/<key>", made by YOUR administrator, never by PIM, assigned at the KEY; or, in an access-policy vault, keys = sign) --
    # no get, no export. Needs -KeyVaultName and -KeyVaultResourceGroup (the vault's resource group in -SubscriptionId).
    [string]$SignOnlyPrincipalId,
    [string]$KeyVaultResourceGroup,
    [switch]$Apply
)
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_PimDeployGraph.ps1')
# 100.41 (framework 12.17 NO-AZ): Graph + ARM REST through PIM-Rest's one token client (engine/_shared/PIM-ArmSetup.ps1).
# 🔴 BUG-158 was az's stderr WARNING captured as the app id ("reusing app registration D:\a\_work\...UserWarning: ...",
# measured 2026-09-14). There is no CLI text to capture any more: every value is a property of a parsed REST answer, and a
# refusal is an exception carrying the service's own error ("<METHOD> <url> -> HTTP <code> : <code> -- <message>").
$solRootDi = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . (Join-Path $solRootDi 'engine\_shared\PIM-Rest.ps1') }
if (-not (Get-Command Invoke-PimSetupArm -ErrorAction SilentlyContinue)) { . (Join-Path $solRootDi 'engine\_shared\PIM-ArmSetup.ps1') }

function Say ($m){ Write-Host "    $m" -ForegroundColor DarkGray }
function Ok  ($m){ Write-Host "    [ok] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "    [warn] $m" -ForegroundColor Yellow }

# DATA-PIM-008: the PEM holds ONLY THE CERTIFICATE now. The folder stays locked down, because it held (and on a host that
# has not run this since, may still hold) A PRIVATE KEY FOR AN IDENTITY THAT IS SUBSCRIPTION *OWNER*.
# It was defaulting to %ProgramData%\pim\deploy-certs. ProgramData is machine-wide, and on the
# operator's own build host `BUILTIN\Users` holds Read AND Write on %ProgramData%\pim -- on a box
# ~50 people sign in to. Any one of them could have read that key and become Owner of the
# customer's subscription. Measured 2026-09-11 by reading the live ACL, after the operator asked
# the right question.
# LOCALAPPDATA is per-user and its default ACL is the user + SYSTEM + Administrators. The ACL is
# then set EXPLICITLY anyway (inheritance disabled) rather than trusted, and verified below --
# because "it's under the profile so it must be private" is an assumption, and this is a key.
if (-not "$PemDir".Trim()) { $PemDir = Join-Path $env:LOCALAPPDATA 'pim\deploy-certs' }
$pemPath = Join-Path $PemDir ("deploy-$TenantId.pem")
$subject = "CN=pim-deploy-$TenantId"
# DATA-PIM-008 (a): Key Vault mode -- the certificate's key is made in the vault, non-exportable, and never leaves it.
$kvMode = [bool]"$KeyVaultName".Trim()
$vaultUri = ''; $kvPlannedId = ''
if ($kvMode) {
    if ("$KeyVaultName".Trim() -notmatch '^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$') { throw "-KeyVaultName '$KeyVaultName' is not a Key Vault name." }
    if ("$KeyVaultCertificateName" -notmatch '^[A-Za-z0-9-]{1,127}$') { throw "-KeyVaultCertificateName '$KeyVaultCertificateName' is not a Key Vault certificate name." }
    $vaultUri = "https://$("$KeyVaultName".Trim().ToLowerInvariant()).$("$KeyVaultDnsSuffix".Trim().Trim('.'))"
    $kvPlannedId = "$vaultUri/certificates/$KeyVaultCertificateName"
}
if ("$SignOnlyPrincipalId".Trim()) {
    if (-not $kvMode) { throw '-SignOnlyPrincipalId needs -KeyVaultName (the sign-only grant is on the Key Vault key).' }
    if ("$SignOnlyPrincipalId".Trim() -notmatch '^[0-9a-fA-F-]{36}$') { throw '-SignOnlyPrincipalId must be the managed identity''s object id.' }
    if (-not "$KeyVaultResourceGroup".Trim()) { throw '-SignOnlyPrincipalId needs -KeyVaultResourceGroup (the vault''s resource group).' }
}

if (-not $Apply) {
    Say "WOULD ensure app registration '$DisplayName' in tenant $TenantId"
    if ($kvMode) {
        Say "WOULD ensure a certificate '$subject' in Key Vault $kvPlannedId with a NON-EXPORTABLE key (no PEM, no key on this host)"
        if (Test-Path -LiteralPath $pemPath) { Say "WOULD remove the older deploy PEM $pemPath once the Key Vault sign-in is proven" }
    } else { Say "WOULD ensure a certificate '$subject' in Cert:\$CertStore\My and write its certificate (no private key) to $pemPath" }
    Say "WOULD ensure role '$RoleName' on /subscriptions/$SubscriptionId"
    if ($GrantGraph) { Say ("WOULD ensure Microsoft Graph application roles: " + ((Get-PimDeployIdentityGraphRoles).Keys -join ', ')) }
    return [pscustomobject]@{ AppId=$null; Thumbprint=$null; PemPath=$(if ($kvMode) { $null } else { $pemPath }); KeyVaultCertificateId=$(if ($kvMode) { $kvPlannedId } else { $null }); Created=$false; Planned=$true }
}

if (-not $kvMode) {
$null = New-Item -ItemType Directory -Force -Path $PemDir
# Lock the directory down EXPLICITLY: inheritance off, and only this user, SYSTEM and local
# Administrators. Never rely on the parent's defaults -- a shared host may have loosened them, and
# the failure mode is silent readability of a subscription-Owner key.
try {
    $acl = Get-Acl -LiteralPath $PemDir
    $acl.SetAccessRuleProtection($true, $false)   # protect from inheritance, drop inherited rules
    foreach ($r in @($acl.Access)) { $null = $acl.RemoveAccessRule($r) }
    foreach ($id in @([System.Security.Principal.WindowsIdentity]::GetCurrent().User, (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')), (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))) {   # SIDs: names fail on non-English Windows (2026-10-10)
        try {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                $id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        } catch { Warn "could not add an ACL entry for '$id': $($_.Exception.Message)" }
    }
    Set-Acl -LiteralPath $PemDir -AclObject $acl
} catch { Warn "could not harden the ACL on $PemDir : $($_.Exception.Message)" }

# VERIFY, never assume -- this is the whole point of the exercise.
try {
    $bad = @((Get-Acl -LiteralPath $PemDir).Access |
             Where-Object { $_.AccessControlType -eq 'Allow' -and
                            "$($_.IdentityReference)" -match 'Everyone|BUILTIN\\Users|Authenticated Users|INTERACTIVE' })
    if ($bad.Count) {
        throw ("$PemDir is readable by $((@($bad | ForEach-Object { "$($_.IdentityReference)" }) | Sort-Object -Unique) -join ', ') " +
               "-- refusing to keep the deploy identity's files somewhere other users can read or change them. " +
               "Pass -PemDir <a directory only you can read>.")
    }
    Ok "pem directory locked to this user ($PemDir)"
} catch { throw }
}   # end: legacy (store) mode only -- Key Vault mode writes no file at all

# ---- 1. the app registration -------------------------------------------------------------------
# Find by display name first. Creating a second registration with the same name is legal in Entra
# and produces two identities that look identical in the portal -- a trap worth not setting.
# 🪤 "CANNOT SEE IT" AND "DOES NOT EXIST" MUST NOT LOOK IDENTICAL HERE. az's `ad app list` returned an
# EMPTY result -- not an error -- when the signed-in identity could not read the directory. A deploy SPN has
# Owner on the SUBSCRIPTION (ARM) and usually no Graph rights at all, so the lookup came back empty,
# the script went straight to create, and failed with "Insufficient privileges to complete the
# operation" -- which names neither the identity that lacked them nor the registration that already
# existed under that very display name. Measured at a customer 2026-09-11, mid-deploy.
# So: the directory must be READABLE before "not found" counts as "absent" -- a refused list THROWS.
# The session: a calling deploy's, else the Invardia Support app's for this tenant, else the person signing in.
if (-not "$($global:PIM_SetupRestMode)".Trim()) { [void](Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId) }
$listErr = ''
try { $appId = "$(@(Find-PimGraphApplications -DisplayName $DisplayName)[0].appId)".Trim() } catch { $listErr = "$($_.Exception.Message)"; $appId = '' }
if ($listErr) {
    $who = "$((Get-PimSetupAccount -SubscriptionId $SubscriptionId -TenantId $TenantId).user.name)".Trim()
    throw ("cannot read app registrations in tenant $TenantId as '$who' -- so whether " +
           "'$DisplayName' already exists is UNKNOWN, and creating one blindly would either fail on " +
           "privileges or make a duplicate. This is normal for a deploy SPN: Owner on the " +
           "subscription is ARM, not Graph. Either sign in as an account that can manage app " +
           "registrations, or skip this step entirely by passing " +
           "-AdminAppId/-AdminCertPem for an identity you already have. Graph said: $listErr")
}
$created = $false
if ($appId) { Ok "reusing app registration $appId ('$DisplayName')" }
else {
    try { $appId = "$((New-PimGraphApplication -Body @{ displayName = $DisplayName; signInAudience = 'AzureADMyOrg' }).appId)".Trim() }
    catch { $appId = "$($_.Exception.Message)" }
    if (-not ($appId -match '^[0-9a-f-]{36}$')) {
        throw ("could not create the app registration '$DisplayName' in tenant $TenantId. The " +
               "directory was readable and no registration of that name existed, so this is a " +
               "privilege to CREATE one (Application Administrator, or Application.ReadWrite.All). " +
               "Graph said: $appId")
    }
    $created = $true
    Ok "created app registration $appId"
}

# The service principal. A create of one that already exists is refused, which is not an error here.
$spId = "$((Get-PimGraphServicePrincipal -Id $appId -Select 'id' -ErrorAsNull).id)".Trim()
if (-not $spId) {
    # 🪤 Graph is eventually consistent: a registration created a second ago is not always readable
    # yet, and the failure reads as "does not exist" rather than "not yet replicated".
    # 🔴 BUG-159 -- RETRY THE CREATE, NOT JUST THE READ. A service principal create issued seconds after
    # the application create is itself refused on replication ("The appId ... does not reference a valid
    # application object"); the loop used to re-READ ten times after that single refused create, so
    # nothing ever created the principal. And a re-run could not recover: the registration now
    # "already existed", so the certificate step refused to bind a credential. Measured 2026-09-14,
    # public-edition install step 1.
    for ($i = 0; $i -lt 20 -and -not $spId; $i++) {
        try { $spId = "$((New-PimGraphServicePrincipal -AppId $appId).id)".Trim() } catch { $spId = '' }
        if (-not $spId) {
            Say "application not replicated yet -- retrying the service principal create ($([int](($i+1)*5))s)..."
            Start-Sleep -Seconds 5
            $spId = "$((Get-PimGraphServicePrincipal -Id $appId -Select 'id' -ErrorAsNull).id)".Trim()
        }
    }
    if (-not $spId) { throw "the service principal for $appId did not become readable." }
    Ok "created service principal $spId"
} else { Ok "service principal $spId already present" }

# ---- 2. the certificate ------------------------------------------------------------------------
$storePath = "Cert:\$CertStore\My"
$kvCertId = ''; $certDer = $null; $legacyCerts = @()
if ($kvMode) {
    # DATA-PIM-008 (a): made in the vault with a NON-EXPORTABLE key, then READ BACK (New-PimKvDeployCertificate refuses an
    # exportable key, a missing policy, or a vault answer it cannot verify). The setup session's own sign-in calls the vault.
    $kv = New-PimKvDeployCertificate -VaultUri $vaultUri -Name $KeyVaultCertificateName -Subject $subject -ValidityMonths ([Math]::Min(36, [Math]::Max(1, $CertYears * 12))) -TenantId $TenantId
    $thumb = "$($kv.thumbprint)"; $certDer = [byte[]]$kv.cerBytes; $kvCertId = "$($kv.versionless)"
    if ($kv.created) { Ok "created certificate $thumb in Key Vault ($kvCertId), key NOT exportable" }
    else { Ok "reusing Key Vault certificate $thumb ($kvCertId), key NOT exportable" }
    # Every call site that names the deploy identity BY THUMBPRINT (the SQL admin, child steps) now signs through Key
    # Vault: the thumbprint is mapped to the certificate id for this process and its children (ids only, no key material).
    Register-PimKvCertificateThumbprint -Thumbprint $thumb -CertificateId $kvCertId
    # VERSIONLESS (Invardia ruling 2026-12-23): the MSP config survives a certificate renewal (a new key version)
    $kvKeyId = ("$($kv.kid)".Trim().TrimEnd('/') -replace '/[0-9a-fA-F]{32}$', '')
    if ("$SignOnlyPrincipalId".Trim()) {
        # the MSP build host's managed identity id-pim-msp-build: SIGN ONLY on this key (read back inside Grant-PimKvSignOnly)
        $kvKeyName = (($kvKeyId -split '/keys/')[1] -split '/')[0]
        $g = Grant-PimKvSignOnly -VaultResourceId "/subscriptions/$SubscriptionId/resourceGroups/$("$KeyVaultResourceGroup".Trim())/providers/Microsoft.KeyVault/vaults/$("$KeyVaultName".Trim())" `
                                 -KeyName $kvKeyName -PrincipalId "$SignOnlyPrincipalId".Trim() -TenantId $TenantId
        Ok "the MSP build identity id-pim-msp-build ($SignOnlyPrincipalId) may SIGN with $kvKeyName only ($($g.model), read back)"
    }
    # The certificates this host made before (the store + PEM shape) -- candidates for the migration, never removed here.
    # Test seam: $global:PIM_DeployIdentityLegacyCertsStub = { <X509Certificate2 objects> } (offline suites have no store certificate).
    $legacyCerts = if ($global:PIM_DeployIdentityLegacyCertsStub -is [scriptblock]) { @(& $global:PIM_DeployIdentityLegacyCertsStub) }
                   else { @(Get-ChildItem $storePath -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq $subject }) }
    $cert = $null
} else {
$cert = Get-ChildItem $storePath | Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
if ($cert) { Ok "reusing certificate $($cert.Thumbprint) (expires $($cert.NotAfter.ToString('yyyy-MM-dd')))" }
else {
    if ($CertStore -eq 'LocalMachine') {
        $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
                    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $elevated) {
            throw ("writing to LocalMachine\My needs an elevated session. Re-run this as Administrator, " +
                   "or pass -CertStore CurrentUser -- but understand what that costs: a CurrentUser " +
                   "certificate is invisible to every other account, including the service account the " +
                   "unattended update runs as.")
        }
    }
    # 🪤 -KeySpec AND -Provider ARE MUTUALLY EXCLUSIVE. -KeySpec belongs to the legacy CSP model;
    # naming a CNG KSP alongside it fails outright with
    #     CertEnroll::CX509Enrollment::_CreateRequest: Provider type not defined.
    #     0x80090017 (NTE_PROV_TYPE_NOT_DEF)
    # Measured here 2026-09-11 while probing three variants. The algorithm and length are stated
    # explicitly and the provider is left to the platform -- the most portable combination across hosts.
    # DATA-PIM-008: the key is NOT exportable -- nothing reads it out of the store any more (the PEM holds only the
    # certificate; sign-in signs with the store key by thumbprint).
    $cert = New-SelfSignedCertificate -Subject $subject -CertStoreLocation $storePath `
              -KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 2048 `
              -NotAfter (Get-Date).AddYears($CertYears)
    Ok "created certificate $($cert.Thumbprint) in $storePath"
}
$thumb = $cert.Thumbprint
$certDer = [byte[]]$cert.RawData
}

# DATA-PIM-008 (a): the PEM -AdminCertPem takes holds ONLY THE CERTIFICATE -- never the private key. Every call site
# (Connect-PimSetupRest and the scripts that call it) reads the CERTIFICATE block to learn the thumbprint and signs with
# the key in the store; the key block was never read. It used to be exported here (PKCS#8, with a PFX round-trip when the
# store object carried no key handle) and written next to the certificate: a subscription-Owner key in a file. Gone.
# Written every run, so an older PEM that still held the key is overwritten with the certificate alone.
if (-not $kvMode) {
    $pem = "-----BEGIN CERTIFICATE-----`n" +
           [Convert]::ToBase64String($certDer, 'InsertLineBreaks') +
           "`n-----END CERTIFICATE-----`n"
    Set-Content -LiteralPath $pemPath -Value $pem -Encoding ascii -NoNewline
    $pem = $null
    Ok "wrote $pemPath (certificate only, no private key)"
}

# ---- 3. bind the certificate to the registration -----------------------------------------------
# NEVER TOUCH THE CREDENTIALS OF A REGISTRATION THIS RUN DID NOT CREATE.
# This used az's `ad app credential reset --append`. "reset" is the wrong verb to aim at an existing
# identity under any flag: the operator reported credentials being reset in a live tenant, and the
# risk is not worth the convenience -- an app registration shared with anything else loses whatever
# was authenticating with it, silently, and the breakage shows up somewhere entirely different.
#
# So the rule is now structural rather than careful: a credential is added ONLY to a registration
# that did not exist a moment ago and therefore has none to lose. An EXISTING registration is left
# completely alone -- if its certificate is not on this host, that is for the operator to resolve
# by supplying one, not for this script to "fix" by writing to the directory.
# DATA-PIM-008 MIGRATION -- the one exception, and only in Key Vault mode: an existing registration whose CURRENT
# credential is this host's own older deploy certificate (same subject, in this store, bound to it) is this identity's
# own earlier shape. The Key Vault certificate is ADDED next to it (the old one keeps working); the old one is removed
# only in step 6, after the Key Vault sign-in is proven.
$migrateFrom = @()
$bound = Get-PimGraphAppCertificateKeyId -Id $appId -Thumbprint $thumb
if ($kvMode -and -not $created) {
    # also on a re-run whose Key Vault certificate is already bound (a migration stopped half-way): finish it in step 6
    foreach ($lc in @($legacyCerts)) {
        $lk = Get-PimGraphAppCertificateKeyId -Id $appId -Thumbprint "$($lc.Thumbprint)"
        if ($lk) { $migrateFrom += [pscustomobject]@{ Thumbprint = "$($lc.Thumbprint)".ToUpperInvariant(); KeyId = $lk; RawData = [byte[]]$lc.RawData } }
    }
}
if ($bound) { Ok 'certificate already bound to the registration' }
elseif (-not $created) {
    if (@($migrateFrom).Count -eq 0) {
        throw ("app registration '$DisplayName' ($appId) already existed, and the certificate on this " +
               "host ($thumb) is not one of its credentials. This script will NOT add a credential to a " +
               "registration it did not create -- that means touching an identity other things may be " +
               "using. Resolve it deliberately: pass -AdminAppId/-AdminKeyVaultCertId for a credential you " +
               "already hold, or add a certificate to '$DisplayName' yourself and re-run.")
    }
    # The registration is this host's own (its older certificate is bound): ADD the Key Vault certificate. Nothing is removed here.
    try { Add-PimGraphAppCertificate -Id $appId -CertificateDer $certDer -Years $CertYears }
    catch { throw "could not add the Key Vault certificate next to the older one: $($_.Exception.Message)" }
    Ok "Key Vault certificate ADDED next to the older deploy certificate ($((@($migrateFrom) | ForEach-Object { $_.Thumbprint }) -join ', ')) -- that one keeps working until the new sign-in is proven"
}
else {
    # Safe only because $created is true: the registration was made seconds ago by this run and has
    # no other credential that could be revoked. The public certificate (DER) goes up in the PATCH; no file.
    try { Add-PimGraphAppCertificate -Id $appId -CertificateDer $certDer -Years $CertYears }
    catch { throw "could not upload the certificate: $($_.Exception.Message)" }
    Ok 'certificate bound to the newly-created registration'
}

# ---- 4. the Azure role -------------------------------------------------------------------------
$scope = "/subscriptions/$SubscriptionId"
$has = "$(@(Get-PimArmRoleAssignments -Scope $scope -PrincipalId $spId -Role $RoleName -SubscriptionId $SubscriptionId)[0].id)".Trim()
if ($has) { Ok "'$RoleName' already assigned on the subscription" }
else {
    # 🪤 A brand-new service principal is not yet visible to the RBAC service: the assignment fails
    # with "PrincipalNotFound" and reads as a rights problem. Retry rather than stop.
    $assigned = $false
    for ($i = 0; $i -lt 12 -and -not $assigned; $i++) {
        $out = ''
        try { [void](New-PimArmRoleAssignment -Scope $scope -PrincipalId $spId -PrincipalType ServicePrincipal -Role $RoleName -SubscriptionId $SubscriptionId); $assigned = $true; break }
        catch { $out = "$($_.Exception.Message)" }
        if ($out -notmatch 'PrincipalNotFound|does not exist') { throw "role assignment failed: $out" }
        Say "waiting for the principal to replicate to RBAC ($([int](($i+1)*5))s)..."
        Start-Sleep -Seconds 5
    }
    if (-not $assigned) { throw "could not assign '$RoleName' to $appId on $scope." }
    Ok "'$RoleName' assigned on the subscription"
}

# ---- 4a. BUG-155: Microsoft Graph application roles the deploy itself needs --------------------
$graphGranted = @()
if ($GrantGraph) {
    $graphAppId = '00000003-0000-0000-c000-000000000000'
    $graphSpId = "$((Get-PimGraphServicePrincipal -Id $graphAppId -Select 'id' -ErrorAsNull).id)".Trim()
    if (-not ($graphSpId -match '^[0-9a-f-]{36}$')) { throw "could not read the Microsoft Graph service principal in tenant $TenantId." }
    # One GET, then a pure plan: only what is missing is written, nothing is ever removed.
    try { $existingRaw = @(Invoke-PimSetupGraph -Path "/servicePrincipals/$spId/appRoleAssignments" -All) }
    catch { throw "could not list the deploy identity's app-role assignments: $($_.Exception.Message)" }
    $existing = @($existingRaw | Where-Object { $_ -and "$($_.resourceId)" -eq $graphSpId } | ForEach-Object { "$($_.appRoleId)" } | Where-Object { $_ -match '^[0-9a-f-]{36}$' })
    $plan = Get-PimDeployIdentityGraphPlan -AssignedRoleIds $existing
    if (@($plan).Count -eq 0) { Ok 'Microsoft Graph application roles already granted' }
    foreach ($p in @($plan)) {
        # The body is the one New-PimAppRoleAssignmentBody builds (JSON), POSTed as it is -- no command line in between.
        $body = New-PimAppRoleAssignmentBody -PrincipalId $spId -ResourceId $graphSpId -AppRoleId $p.Id
        $done = $false
        for ($i = 0; $i -lt 12 -and -not $done; $i++) {
            $said = ''
            try { [void](Invoke-PimSetupGraph -Method POST -Path "/servicePrincipals/$spId/appRoleAssignments" -Body $body); $done = $true; break }
            catch { $said = "$($_.Exception.Message)" }
            if ($said -match 'Permission being assigned already exists') { $done = $true; break }
            if ($said -match 'Authorization_RequestDenied|Insufficient privileges|Forbidden') {
                throw ("your sign-in cannot grant application permissions ('$($p.Name)'). Sign in as a " +
                       "Global Administrator or Privileged Role Administrator and re-run -- everything is idempotent. Graph said: $said")
            }
            Say "waiting for the new principal to replicate before granting $($p.Name) ($([int](($i+1)*5))s)..."
            Start-Sleep -Seconds 5
        }
        if (-not $done) { throw "could not grant Microsoft Graph role '$($p.Name)' to $appId." }
        $graphGranted += $p.Name
        Ok "granted Microsoft Graph application role $($p.Name)"
    }
}

# ---- 4b. rights on the hub VNet, when it is in another subscription ----------------------------
if ("$PeerVnetResourceId".Trim()) {
    # The hub VNet may live in ANOTHER subscription: scope these calls to the one its id names.
    $peerSubId = @("$PeerVnetResourceId".Trim() -split '/' | Where-Object { $_ })[1]
    if ("$PeerVnetResourceId" -notmatch '(?i)^/subscriptions/[0-9a-f-]{36}/') { throw "PeerVnetResourceId '$PeerVnetResourceId' is not a full /subscriptions/<id>/... resource id." }
    $hubHas = ''
    try { $hubHas = "$(@(Get-PimArmRoleAssignments -Scope $PeerVnetResourceId -PrincipalId $spId -Role $PeerRoleName -SubscriptionId $peerSubId)[0].id)".Trim() } catch { $hubHas = '' }
    if ($hubHas) { Ok "'$PeerRoleName' already assigned on the hub VNet" }
    else {
        $peerOk = $false
        try { [void](New-PimArmRoleAssignment -Scope $PeerVnetResourceId -PrincipalId $spId -PrincipalType ServicePrincipal -Role $PeerRoleName -SubscriptionId $peerSubId); $peerOk = $true } catch { $peerOk = $false }
        if ($peerOk) { Ok "'$PeerRoleName' assigned on the hub VNet" }
        else {
            # Do NOT fail the run. The hub usually belongs to a different team, and the deploy can
            # still build everything except the peering -- which the reachability step reports
            # honestly. Hand over the exact command instead of guessing at their process.
            Warn "could not grant '$PeerRoleName' on the hub VNet -- your sign-in has no rights there."
            Warn 'PEERING WILL FAIL until the hub owner runs:'
            Write-Host "      az role assignment create --assignee $appId --role '$PeerRoleName' --scope $PeerVnetResourceId" -ForegroundColor White
        }
    }
}

# ---- 5. prove it can actually sign in -----------------------------------------------------------
# The whole point is that the NEXT step authenticates as this identity. Proving it here means a
# failure is attributed to identity creation, where it belongs, instead of to the deploy.
# Signed in AS the new identity -- its store certificate by thumbprint, or (DATA-PIM-008) an assertion SIGNED BY KEY VAULT,
# forced fresh -- this run's own session is untouched. In Key Vault mode this is the READ-BACK the migration waits for.
$signArgs = if ($kvMode) { @{ KeyVaultCertificateId = $kvCertId } } else { @{ CertThumbprint = $thumb } }
$signed = $false
for ($i = 0; $i -lt 10 -and -not $signed; $i++) {
    if ((Test-PimSignInAs -TenantId $TenantId -ClientId $appId @signArgs).signedIn) { $signed = $true; break }
    Say "credential not replicated yet, retrying ($([int](($i+1)*6))s)..."
    Start-Sleep -Seconds 6
}
if (-not $signed) {
    $keep = if (@($migrateFrom).Count) { ' The older deploy certificate was NOT removed and keeps working.' } else { '' }
    throw "the identity was created but cannot sign in yet. Wait a minute and re-run -- everything is idempotent.$keep"
}
Ok $(if ($kvMode) { 'the deploy identity signs in (assertion signed by Key Vault)' } else { 'the deploy identity signs in' })
if ($GrantGraph) {
    # BUG-155: prove the capability the infra step USES -- a real directory read AS this identity
    # -- not that a grant call returned 200. App-role grants reach new tokens only after
    # replication, so retry (each try mints a FRESH token), and say so plainly rather than fail an otherwise good identity.
    $read = $false
    for ($i = 0; $i -lt 20 -and -not $read; $i++) {
        if ((Test-PimSignInAs -TenantId $TenantId -ClientId $appId @signArgs -GraphProbePath "/servicePrincipals?`$top=1").read) { $read = $true; break }
        Say "Graph read not yet effective for the new roles, retrying ($([int](($i+1)*15))s)..."
        Start-Sleep -Seconds 15
    }
    if ($read) { Ok 'the deploy identity can read the directory (Microsoft Graph)' }
    else { Warn 'Graph roles are granted but not yet effective for this identity; wait a few minutes before the deploy (they are cached per token).' }
}

# ---- 6. DATA-PIM-008 migration: retire the older store/PEM credential -- ONLY after step 5 proved the Key Vault one ----
# Order: (1) remove the older credential from the registration, (2) prove the Key Vault sign-in AGAIN with the older one
# gone -- if that fails, put the older one back and stop, (3) only then delete the older store certificate (its key) and
# shred the older PEM. Never the last credential of the registration (Remove-PimGraphAppCertificate refuses that).
$migrated = $false
if ($kvMode -and $signed) {
    $removed = @()
    foreach ($m in @($migrateFrom)) {
        try { if (Remove-PimGraphAppCertificate -Id $appId -KeyId $m.KeyId) { $removed += $m } }
        catch { Warn "the older deploy certificate $($m.Thumbprint) stays on the registration: $($_.Exception.Message)" }
    }
    $stillOk = $true
    if (@($removed).Count) {
        $stillOk = $false
        for ($i = 0; $i -lt 10 -and -not $stillOk; $i++) {
            if ((Test-PimSignInAs -TenantId $TenantId -ClientId $appId @signArgs).signedIn) { $stillOk = $true; break }
            Start-Sleep -Seconds 6
        }
        if (-not $stillOk) {
            foreach ($m in @($removed)) {
                try { Add-PimGraphAppCertificate -Id $appId -CertificateDer ([byte[]]$m.RawData) -Years $CertYears } catch { Warn "could not put the older deploy certificate $($m.Thumbprint) back: $($_.Exception.Message)" }
            }
            throw 'the Key Vault sign-in failed once the older certificate was removed -- the older certificate was put back and nothing on this host was deleted. Re-run when Key Vault answers.'
        }
        Ok "older deploy certificate(s) removed from the registration ($((@($removed) | ForEach-Object { $_.Thumbprint }) -join ', ')); the Key Vault sign-in still works"
    }
    if ($stillOk) {
        # the older certificates' KEYS on this host (store) -- this identity's only, by subject
        foreach ($lc in @($legacyCerts)) {
            $stillBound = Get-PimGraphAppCertificateKeyId -Id $appId -Thumbprint "$($lc.Thumbprint)"
            if ($stillBound) { Warn "the older certificate $($lc.Thumbprint) is still a credential of the registration -- its store key is kept"; continue }
            try { Remove-Item -LiteralPath (Join-Path $storePath $lc.Thumbprint) -DeleteKey -ErrorAction Stop; Ok "removed the older certificate $($lc.Thumbprint) and its key from $storePath" }
            catch { Warn "could not remove the older certificate $($lc.Thumbprint) from ${storePath}: $($_.Exception.Message)" }
        }
        # the older PEM file (a private key in a file): overwritten, then deleted
        if (Test-Path -LiteralPath $pemPath) {
            try {
                $len = (Get-Item -LiteralPath $pemPath).Length
                if ($len -gt 0) { $junk = New-Object byte[] $len; (New-Object System.Security.Cryptography.RNGCryptoServiceProvider).GetBytes($junk); [IO.File]::WriteAllBytes($pemPath, $junk) }
                Remove-Item -LiteralPath $pemPath -Force -ErrorAction Stop
                Ok "removed the older deploy PEM $pemPath"
            } catch { Warn "could not remove the older deploy PEM ${pemPath}: $($_.Exception.Message)" }
        }
        $migrated = (@($migrateFrom).Count -gt 0)
    }
}

[pscustomobject]@{
    AppId      = $appId
    Thumbprint = $thumb
    PemPath    = $(if ($kvMode) { $null } else { $pemPath })
    KeyVaultCertificateId = $(if ($kvMode) { $kvCertId } else { $null })
    # the MSP build config: deployIdentity.keyVaultKeyId (VERSIONLESS) + deployIdentity.certificate (PUBLIC, base64 DER)
    KeyVaultKeyId = $(if ($kvMode) { $kvKeyId } else { $null })
    CertificateBase64 = [Convert]::ToBase64String([byte[]]$certDer)
    Created    = $created
    Migrated   = $migrated
    GraphRolesGranted = @($graphGranted)
    Planned    = $false
}
