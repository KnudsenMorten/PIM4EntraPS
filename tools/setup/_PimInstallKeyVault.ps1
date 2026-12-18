<#
.SYNOPSIS
  The install's OWN Key Vault step (BUILT-IN-AUTH-1, owner 2026-11-14) and the installer's REST I/O (New-PimInstallIo).

.DESCRIPTION
  Install-PimManager.ps1 runs Invoke-PimInstallKeyVault after the deploy, the licence and the support access: ONE step,
  'install-keyvault' -- the install's own vault (Standard, RBAC, soft delete 90 days, purge protection; private on a
  private install, framework installer rule 11), the place PIM's secrets go (SEC-10). No key, no role on a key.
  UPDATER-VAULT-RIGHT-1 (3.1.97, owner decision b8d8bc2c): the same step gives the updater's identity id-pim-updater ONE right, Key
  Vault Secrets Officer on that one vault, and reads it back. The updater never grants a role itself; an install made before
  this gets the right from Invardia support (Move-PimSecretsToKeyVault.ps1 -GrantOnly).
  The sign-in is Microsoft's built-in sign-in (the deploy's 'easyauth' step). The shared sign-in front is RETIRED
  (framework SECURE-WEB-1 ONE STANDARD (a), owner 2026-11-14 / 2026-11-19): nothing here installs, builds or moves to it.
  This file replaces tools/setup/_PimInstallSigninFront.ps1 (its front steps were removed 2026-11-19).

  PURE functions are offline-tested (tests/Test-PimInstallKeyVault.ps1); the I/O is injected (-Io), so the step runs with
  no Azure at all. PS 5.1 + 7, REST / .NET only, no modules.
#>

#Requires -Version 5.1

function Test-PimInstallKeyVaultName {
    <# PURE. A Key Vault name Azure accepts: 3-24 letters, digits and dashes, starts with a letter, ends with a letter or digit, no '--'. #>
    param([AllowEmptyString()][string]$Name)
    $n = "$Name".Trim()
    return ($n -match '^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$' -and $n -notmatch '--')
}

function Get-PimInstallKeyVaultName {
    <#
      PURE. The install's vault name: -Configured (config 'keyVaultName', the customer's own naming) when it is a valid name,
      else 'kv-pim-<token>' (the install's name token, so it is globally unique like the registry and the SQL server).
      @{ ok; name; reason }.
    #>
    param([AllowEmptyString()][string]$Configured = '', [Parameter(Mandatory)][string]$Token)
    $c = "$Configured".Trim()
    if ($c) {
        if (Test-PimInstallKeyVaultName $c) { return @{ ok = $true; name = $c.ToLowerInvariant(); reason = 'the name from the answers (keyVaultName)' } }
        return @{ ok = $false; name = ''; reason = "keyVaultName '$c' is not a valid Key Vault name (3-24 letters, digits and dashes; starts with a letter; no '--')" }
    }
    $t = ("$Token".Trim().ToLowerInvariant() -replace '[^a-z0-9]', '')
    if (-not $t) { return @{ ok = $false; name = ''; reason = 'no name token to derive the Key Vault name from' } }
    $n = "kv-pim-$t"
    if ($n.Length -gt 24) { $n = $n.Substring(0, 24).TrimEnd('-') }
    return @{ ok = $true; name = $n; reason = 'derived from the install''s name token' }
}

function New-PimInstallKeyVaultBody {
    <# PURE. The vault: Standard (no monthly fee), RBAC, soft delete 90 days, purge protection (owner 2026-10-21: "A vault per install"). #>
    # KV-POLICY-DENIED-PRIVATE / framework installer rule 11: a PRIVATE install's vault is private FROM BIRTH (Disabled + Deny +
    # bypass AzureServices -- never None -- + no rules); Invoke-PimKeyVaultRule11 then adds the endpoint and reads it back.
    param([Parameter(Mandatory)][string]$Location, [Parameter(Mandatory)][string]$TenantId, [switch]$Private)
    $p = [ordered]@{ tenantId = $TenantId; sku = [ordered]@{ family = 'A'; name = 'standard' }; enableRbacAuthorization = $true
                     enableSoftDelete = $true; softDeleteRetentionInDays = 90; enablePurgeProtection = $true; publicNetworkAccess = 'Enabled' }
    if ($Private) {
        $p['publicNetworkAccess'] = 'Disabled'
        $p['networkAcls'] = [ordered]@{ defaultAction = 'Deny'; bypass = 'AzureServices'; ipRules = @(); virtualNetworkRules = @() }
    }
    return [ordered]@{ location = $Location; tags = [ordered]@{ product = 'pim-manager'; purpose = 'pim-secrets' }; properties = $p }
}

function Invoke-PimInstallVaultCore {
    <#
      The install's OWN Key Vault (no key, no role): found, or made (name checked first -- a deleted vault keeps its name for 90
      days), Azure RBAC required, and on a private install made private and READ BACK private with its endpoint (framework
      installer rule 11). The install's 'install-keyvault' step.
      -OnLine { param($State, $Message) }. Returns @{ vault; customerTasks }. Throws on a refusal (the caller names its step).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$Location,
          [Parameter(Mandatory)][string]$VaultPath, [Parameter(Mandatory)][string]$KeyVaultName, [AllowEmptyString()][string]$SqlServer = '',
          [Parameter(Mandatory)][string]$SolutionRoot, [bool]$PrivateNetwork = $false, [Parameter(Mandatory)][hashtable]$Io,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$OnLine)
    $kvApi = '2023-07-01'
    $tasks = @(); $made = $false
    $vault = & $Io.Arm 'GET' $VaultPath $null $kvApi
    if (-not $vault) {
        $avail = & $Io.Arm 'POST' "/subscriptions/$SubscriptionId/providers/Microsoft.KeyVault/checkNameAvailability" @{ name = $KeyVaultName; type = 'Microsoft.KeyVault/vaults' } $kvApi
        if ($avail -and $avail.PSObject.Properties['nameAvailable'] -and -not [bool]$avail.nameAvailable) {
            throw ("the Key Vault name '$KeyVaultName' is taken ($($avail.reason)) -- a deleted vault keeps its name for 90 days. " +
                   "Set another name in the answers (keyVaultName) and resume the installation")
        }
        $made = $true
        $vault = & $Io.Arm 'PUT' $VaultPath (New-PimInstallKeyVaultBody -Location $Location -TenantId $TenantId -Private:$PrivateNetwork) $kvApi
        for ($i = 0; $i -lt 36 -and "$($vault.properties.provisioningState)" -notin 'Succeeded', ''; $i++) { & $Sleep 5; $vault = & $Io.Arm 'GET' $VaultPath $null $kvApi }
        if (-not $vault) { throw "the Key Vault $KeyVaultName was not created" }
    }
    if (-not [bool]$vault.properties.enableRbacAuthorization) { throw "the Key Vault $KeyVaultName does not use Azure RBAC -- the install's vault must (it was not made by this install)" }
    if ($PrivateNetwork) {
        # rule 11: PATCH to the shape + READ BACK + the endpoint in the zone, BEFORE any key (a recovered vault ignores
        # networkAcls and comes back with bypass None -> the ARM key calls answer 400 ForbiddenByConnection)
        if (-not (Get-Command Invoke-PimKeyVaultRule11 -ErrorAction SilentlyContinue)) { . (Join-Path $SolutionRoot 'engine\_shared\PIM-KeyVaultPrivate.ps1') }
        # no GetNewClosure() (see New-PimInstallIo): $Io / $kvApi are found through the call chain
        $kvArm = { param($m, $p, $b) $pp, $q = "$p" -split '\?api-version=', 2; & $Io.Arm $m $pp $b $(if ($q) { $q } else { $kvApi }) }
        $kv11 = Invoke-PimKeyVaultRule11 -Arm $kvArm -VaultId $VaultPath -SqlServerName (("$SqlServer" -split '\.')[0]) -Sleep $Sleep -Made:$made -Proven
        foreach ($l in @($kv11.lines)) { if ($OnLine) { & $OnLine $(if ("$($l.level)" -eq 'warn') { 'warning' } else { 'waiting' }) "$($l.text)" } }
        if ($kv11.ok -and "$($kv11.customerTask)".Trim()) { $tasks += "$($kv11.customerTask)" }
        if (-not $kv11.ok -and $kv11.notOwn) { throw "the Key Vault $KeyVaultName already exists and does not carry PIM Manager's own mark, so nothing in it was changed -- set another name in the answers (keyVaultName) and resume the installation" }
        if (-not $kv11.ok) { throw "the install is private, so its Key Vault must be too -- $($kv11.reason). Nothing was stored in the vault; resume the installation once it is fixed" }
    }
    return @{ vault = $vault; customerTasks = @($tasks); made = $made }
}

function Get-PimInstallKeyVaultStepId { <# PURE. LITERAL. The install's Key Vault step (BUILT-IN-AUTH-1: no sign-in front steps any more). #> return 'install-keyvault' }

function Get-PimInstallGivenRightsLines {
    <#
      PURE. UPDATER-VAULT-RIGHT-1 + NEW-INSTALL-UPDATER-ID-1: what the installer says BEFORE it starts about the rights a new
      installation gives the update identity -- customer words, at most 40 each. The Graph names are the ones setup grants
      (Get-PimUpdaterGraphAppRoles; tests/Test-PimUpdaterIdentity.ps1 holds the two together).
    #>
    param([Parameter(Mandatory)][string]$KeyVaultName, [Parameter(Mandatory)][string]$ResourceGroup)
    return @(
        "Azure: Contributor on the resource group $ResourceGroup, so it can update the apps and jobs."
        "Azure: Key Vault Secrets Officer on this installation's own Key Vault ($KeyVaultName) only, so updates can store the installation's secrets there."
        'Microsoft Graph: GroupMember.Read.All, Application.Read.All, Application.ReadWrite.OwnedBy and User.ReadBasic.All.'
        'Database: the roles pim_updater and db_ddladmin in the PIM database. Not database owner.'
    )
}

function Invoke-PimInstallUpdaterVaultRight {
    <#
      UPDATER-VAULT-RIGHT-1: Key Vault Secrets Officer for id-pim-updater at the install's OWN vault (resource scope), READ BACK.
      A new install's update job signs in as it from the first run (NEW-INSTALL-UPDATER-ID-1), so the identity is there; it is made
      here only when it is not (an install whose updater step was skipped). No other identity gets anything. The grant is
      Invoke-PimSkvGrant (PIM-SecretsToKeyVault.ps1): that vault only, refused at any
      other scope and for any other role. A new identity reaches the directory late: PrincipalNotFound is tried again.
      ONLY on a vault that is PROVEN to be PIM's own: made in this very run (-Made), or it carries both tags PIM makes a vault with
      (Test-PimKeyVaultMadeByPim). A role assignment is a change too: on any other vault nothing is written, not even the identity;
      .notOwn = $true with the reason, and a right that is already there is read and used.
      Never throws. Returns @{ ok; action = granted | present | ''; identity; reason; notOwn }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Location,
          [Parameter(Mandatory)][string]$KeyVaultName, [Parameter(Mandatory)][string]$SolutionRoot, [Parameter(Mandatory)][hashtable]$Io,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Tries = 12, [bool]$Made = $false)
    $o = @{ ok = $false; action = ''; identity = 'id-pim-updater'; reason = ''; notOwn = $false }
    $msiApi = '2023-01-31'
    try {
        if (-not (Get-Command Invoke-PimSkvGrant -ErrorAction SilentlyContinue)) { . (Join-Path $SolutionRoot 'engine\_shared\PIM-SecretsToKeyVault.ps1') }
        $o.identity = Get-PimSkvIdentityName -Role (Get-PimSkvWriterRole)
        $idPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($o.identity)"
        $idObj = & $Io.Arm 'GET' $idPath $null $msiApi
        $vScope = Get-PimSkvVaultScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $KeyVaultName
        # no GetNewClosure() (see New-PimInstallIo): $Io is found through the call chain; the path carries its own api-version
        $grantArm = { param($m, $p, $b) & $Io.Arm $m $p $b '2022-04-01' }
        if (-not $Made) {
            if (-not (Get-Command Test-PimKeyVaultMadeByPim -ErrorAction SilentlyContinue)) { . (Join-Path $SolutionRoot 'engine\_shared\PIM-KeyVaultPrivate.ps1') }
            if (-not (Test-PimKeyVaultMadeByPim -Vault (& $Io.Arm 'GET' $vScope $null '2023-07-01'))) {
                $who = if ($idObj) { "$($idObj.properties.principalId)".Trim() } else { '' }
                if ($who) {
                    $has = @(Read-PimSkvVaultAssignments -Arm $grantArm -Scope $vScope | Where-Object { $_ -and "$($_.properties.principalId)" -ieq $who -and "$($_.properties.roleDefinitionId)" -like "*/$(Get-PimSkvOfficerRoleId)" -and "$($_.properties.scope)".TrimEnd('/') -ieq $vScope })
                    if ($has.Count) { $o.ok = $true; $o.action = 'present'; $o.reason = "$($o.identity) has $(Get-PimSkvOfficerRoleName) on $KeyVaultName only (read back)"; return $o }
                }
                $o.notOwn = $true
                $o.reason = "the Key Vault $KeyVaultName does not carry PIM Manager's own mark, so PIM Manager gave no right on it. Updates cannot store the installation's secrets there until the owner of the installation gives $($o.identity) the role $(Get-PimSkvOfficerRoleName) on it"
                return $o
            }
        }
        if (-not $idObj) {
            [void](& $Io.Arm 'PUT' $idPath ([ordered]@{ location = $Location; tags = [ordered]@{ 'pim-component' = 'updater' } }) $msiApi)
            for ($i = 0; $i -lt $Tries; $i++) {
                $idObj = & $Io.Arm 'GET' $idPath $null $msiApi
                if ($idObj -and "$($idObj.properties.principalId)".Trim()) { break }
                & $Sleep 5
            }
        }
        $principal = if ($idObj) { "$($idObj.properties.principalId)".Trim() } else { '' }
        if (-not $principal) { throw "the identity $($o.identity) does not read back with a principal id" }
        $grant = [pscustomobject]@{ identityName = $o.identity; identityId = $idPath; principalId = $principal; roleId = (Get-PimSkvOfficerRoleId); roleName = (Get-PimSkvOfficerRoleName)
                                    scope = $vScope }
        for ($i = 1; $i -le $Tries; $i++) {
            $err = ''
            try { $g = Invoke-PimSkvGrant -Arm $grantArm -Grant $grant -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $KeyVaultName -Sleep $Sleep; $o.action = "$($g.action)" }
            catch { $err = "$((("$($_.Exception.Message)") -split "`n")[0])" }
            if (-not $err) { break }
            if ($err -notmatch '(?i)PrincipalNotFound|does not exist in the directory' -or $i -ge $Tries) { throw $err }
            & $Sleep 10
        }
        $o.ok = $true; $o.reason = "$($o.identity) has $(Get-PimSkvOfficerRoleName) on $KeyVaultName only (read back)"
    } catch { $o.ok = $false; $o.reason = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $o
}

function Invoke-PimInstallKeyVault {
    <#
      BUILT-IN-AUTH-1 (owner 2026-11-14): a NEW install ends on Microsoft's built-in sign-in (the deploy's 'easyauth' step --
      secretless, read back), so the sign-in front is NOT installed: no 'signin-front' key, no
      role on any key, no front state, no front image, no front container. What the install still needs from this file is
      its OWN Key Vault (Standard, RBAC, soft delete 90 days, purge protection; private on a private install) -- the place
      PIM's secrets go (SEC-10). ONE step, id 'install-keyvault'; -Done = step ids already completed (resume).
      UPDATER-VAULT-RIGHT-1: then the updater's one right on that vault (Invoke-PimInstallUpdaterVaultRight), read back. Refused = the
      vault stands, the step ends 'warning' and is NOT counted as completed, so a resume tries the right again.
      -OnStep { param($Id, $State, $Message) }; -Io = New-PimInstallIo (Arm; Sleep).
      Returns @{ ok; failedStep; reason; completed[]; keyVaultId; customerTasks }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$TenantId,
          [Parameter(Mandatory)][string]$Location, [Parameter(Mandatory)][string]$ManagerApp, [Parameter(Mandatory)][string]$KeyVaultName,
          [Parameter(Mandatory)][string]$SolutionRoot, [string[]]$Done = @(), [scriptblock]$OnStep, [Parameter(Mandatory)][hashtable]$Io,
          [bool]$PrivateNetwork = $false)
    $step = Get-PimInstallKeyVaultStepId
    $res = @{ ok = $false; failedStep = ''; reason = ''; completed = (New-Object System.Collections.Generic.List[string]); keyVaultId = ''; customerTasks = @(); updaterRight = $null }
    $say = { param($id, $st, $msg) if ($OnStep) { try { & $OnStep $id $st $msg } catch { } } }
    $sleep = if ($Io.Sleep) { $Io.Sleep } else { { param($s) Start-Sleep -Seconds $s } }
    $vaultPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults/$KeyVaultName"
    $res.keyVaultId = $vaultPath
    if ($Done -contains $step) { & $say $step 'skipped' 'already done (resume)'; $res.completed.Add($step) | Out-Null; $res.ok = $true; $res.reason = 'already done'; return $res }
    try {
        & $say $step 'started' "the install's own Key Vault $KeyVaultName (the place PIM keeps its secrets)"
        $sqlServer = ''
        if ($PrivateNetwork) {
            $app = & $Io.Arm 'GET' "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$ManagerApp" $null '2025-01-01'
            foreach ($c in @($app.properties.template.containers)) { foreach ($e in @($c.env)) { if ($e -and "$($e.name)" -eq 'PIM_SqlServer' -and "$($e.value)".Trim()) { $sqlServer = "$($e.value)".Trim() } } }
        }
        $core = Invoke-PimInstallVaultCore -SubscriptionId $SubscriptionId -TenantId $TenantId -Location $Location -VaultPath $vaultPath -KeyVaultName $KeyVaultName `
                    -SqlServer $sqlServer -SolutionRoot $SolutionRoot -PrivateNetwork $PrivateNetwork -Io $Io -Sleep $sleep -OnLine { param($st, $msg) & $say $step $st $msg }
        $res.customerTasks = @($core.customerTasks)
        $right = Invoke-PimInstallUpdaterVaultRight -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Location $Location -KeyVaultName $KeyVaultName -SolutionRoot $SolutionRoot -Io $Io -Sleep $sleep -Made ([bool]$core.made)
        $res.ok = $true; $res.updaterRight = [bool]$right.ok
        if ($right.ok) {
            & $say $step 'ok' "Key Vault $KeyVaultName (Azure RBAC, soft delete 90 days, purge protection$(if ($PrivateNetwork) { ', private' })) -- no sign-in key: the sign-in is Microsoft's built-in sign-in; $($right.reason)"
            $res.completed.Add($step) | Out-Null
            $res.reason = 'the install''s Key Vault is in place'
        } elseif ($right.notOwn) {
            # nothing a resume could do: said, and left to the owner of the vault
            $res.reason = "the install's Key Vault is in place; $($right.reason)"
            $res.customerTasks = @($res.customerTasks) + $right.reason
            & $say $step 'warning' "Key Vault $KeyVaultName is in place and used. $($right.reason)."
            $res.completed.Add($step) | Out-Null
        } else {
            $res.reason = "the install's Key Vault is in place, but $($right.identity) did not get its right on it: $($right.reason)"
            & $say $step 'warning' "Key Vault $KeyVaultName is in place, but the update identity did not get its right on it ($($right.reason)). Run the same command again with -Resume."
        }
    } catch {
        $res.ok = $false; $res.failedStep = $step
        $res.reason = "$((("$($_.Exception.Message)") -split "`n")[0])"
        & $say $step 'failed' $res.reason
    }
    return $res
}

function New-PimInstallIo {
    <#
      The real I/O for the install's steps: ARM / Graph over PIM-ArmSetup (the installer's own sign-in) and the PIM database
      as the signed-in installer (-SqlServerFqdn / -SqlDatabase). The caller loads PIM-ArmSetup and PIM-SqlStore at ITS file
      scope (Install-PimManager does).
      🪤 NO GetNewClosure(): a closure is bound to a module of its own and does not see the installer's dot-sourced
      functions (Invoke-PimSetupArm, ...). Each block reads its context from $Io.Ctx -- $Io being the hashtable the step
      receives, found through the call chain when the block runs there.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$TenantId,
          [Parameter(Mandatory)][string]$SqlServerFqdn, [Parameter(Mandatory)][string]$SqlDatabase)
    return @{
        Ctx = @{ sub = $SubscriptionId; rg = $ResourceGroup; fqdn = $SqlServerFqdn; db = $SqlDatabase; tid = $TenantId }
        Arm = {
            param($Method, $Path, $Body, $ApiVersion)
            if ($Method -eq 'GET') { return (Invoke-PimSetupArm -Path $Path -ApiVersion $ApiVersion -NotFoundOk) }
            return (Invoke-PimSetupArm -Method $Method -Path $Path -Body $Body -ApiVersion $ApiVersion)
        }
        Graph = {
            param($Method, $Path, $Body)
            # a filtered list answers { value = @(...) } -- whatever paging PIM-Rest did
            if ($Method -eq 'GET' -and $Path -match '\?\$filter=') { return @{ value = @(Invoke-PimSetupGraph -Path $Path -All -NotFoundOk | Where-Object { $_ }) } }
            if ($Method -eq 'GET') { return (Invoke-PimSetupGraph -Path $Path -NotFoundOk) }
            return (Invoke-PimSetupGraph -Method $Method -Path $Path -Body $Body)
        }
        Sql = {
            param($Sql)
            $tok = "$(Get-PimRestToken -Resource 'https://database.windows.net' -TenantId $Io.Ctx.tid)".Trim()
            $c = New-Object (Resolve-PimSqlClientType).FullName "Server=tcp:$($Io.Ctx.fqdn),1433;Database=$($Io.Ctx.db);Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;Pooling=False"
            $c.AccessToken = $tok
            try { $c.Open(); $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 60; return "$($cmd.ExecuteScalar())" } finally { try { $c.Close() } catch { } }
        }
        Sleep = { param($s) Start-Sleep -Seconds $s }
    }
}
