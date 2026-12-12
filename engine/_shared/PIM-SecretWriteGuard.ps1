<#
.SYNOPSIS
  SECRETS-WRITE (framework 12.25, Version 1): THE ONE GUARD every PIM component calls BEFORE it writes a Key Vault secret.
  "Only product-declared, customer-settable names, enforced in the web app's handler AND in the updater; Invardia-issued
  secrets (the per-install key, the updater feed SAS) are refused (Invardia's condition)."

.DESCRIPTION
  Test-PimSecretWriteTarget -Purpose <p> -VaultName <target> -OwnVaultName <the install's own vault> -SecretName <name>
  answers @{ ok; reason }. A write is allowed ONLY when ALL hold:
    1. the purpose is one PIM declares (Get-PimSecretWriteAllowList) -- a new purpose is a code change, never a setting;
    2. the install's own vault is known, and the target IS that vault (a name, a https://<vault>.vault.azure.net/ URI or a
       .../vaults/<vault> resource id are all read as the vault name; Key Vault names compare case-insensitively).
       The install's own vault = the ONE vault of the install's resource group (setup creates kv-pim-<token>; the database
       job records it as PIM_KeyVaultId; the updater picks it with Get-PimSkvVaultChoice and publishes it in pim.Settings
       SecretHandoverPublicKey.vault -- the record the web app reads; an Admin-editable setting never decides it);
    3. the secret name is a Key Vault name AND not an Invardia-issued secret (the per-install key, the licence and its pull
       token, the updater feed SAS, signing keys, the Invardia Support app's material) -- refused for EVERY purpose, by
       exact name and by word, with ONE exception (see 4);
    4. the name is on the purpose's literal allow-list. 'app-secret-move' (SEC-10, Invardia decision 2026-11-11: the
       updater / Move-PimSecretsToKeyVault.ps1 move the install's OWN app / job secrets into its vault) has no literal
       list: its name is derived '<resource>-<secret>' and must start with '<resource>-' of the app / job it is moved from,
       and is never one of the other purposes' names. THE ONE EXCEPTION (Invardia 2026-12-11): the move of the app / job's
       own PIM_UPLINK_KEY -- exactly the one vault name the move uses for THAT setting (-UplinkKeyName, set by the move
       for the value its env PIM_UPLINK_KEY reads, never by a setting) passes the Invardia-name WORD check; its exact
       names are still refused, and every other Invardia-issued name (a name merely containing 'uplink' too) is refused.
  PURE. No I/O, no value ever passes through it. PowerShell 5.1 + 7; ASCII; no modules.
#>
Set-StrictMode -Off

function Get-PimSecretWriteAllowList {
    <#
      PURE. LITERAL. purpose -> THE ONLY secret names that purpose may write. Derived from every place PIM writes a secret:
        smtp-relay-password  the SMTP relay password (CUSTOMER-SETTABLE): the sealed hand-over -- PIM Manager's Set relay
                             password, Set-PimSmtpRelayPassword.ps1 (sealed + the direct fallback) -- and the updater's write
                             (engine/_shared/PIM-SecretHandover.ps1); Get-PimSmtpRelayDefaultSecretName
        handover-key         the updater's own hand-over private key (Get-PimShoKeySecretName)
        customer-trust-ca    the customer CA layer (Set-PimCustomerTrustSecret; Get-PimCustomerTrustSecretName)
        first-superadmin     the installer's one-time first SuperAdmin secret (Invoke-PimFirstAdminSecretIssue)
        engine-thumbprint    the bootstrap's engine certificate thumbprint (New-PimEngineCertificate.ps1)
        app-secret-move      derived names '<resource>-<secret>' (Invoke-PimSkvVaultPut) -- no literal list, see the rule
    #>
    return [ordered]@{
        'smtp-relay-password' = @('PIM-SmtpRelayPassword')
        'handover-key'        = @('pim-secret-handover-key')
        'customer-trust-ca'   = @('customer-trust-ca')
        'first-superadmin'    = @('pim-first-superadmin')
        'engine-thumbprint'   = @('Modern-Thumbprint')
        'app-secret-move'     = @()
    }
}

function Get-PimSecretWriteCustomerSettable {
    <# PURE. LITERAL. The purposes a PERSON may set a value for (through the sealed hand-over). Everything else is PIM's own. #>
    return @('smtp-relay-password')
}

function Get-PimSecretWriteInvardiaNames {
    <#
      PURE. LITERAL. Invardia-issued secrets by exact name (the names PIM keeps them under anywhere: Container Apps secret,
      pim.Settings row, the names an operator would type). PIM never writes a vault secret of one of these names.
    #>
    return @('pim-uplink-key', 'uplink-key', 'install-key', 'invardia-install-key', 'InvardiaInstallKey',
             'licence', 'license', 'LicenseText', 'licence-text', 'license-text', 'LicenceRequestToken', 'licence-request-token', 'license-request-token',
             'feed-sas', 'update-feed-sas', 'updater-feed-sas', 'pim-update-sas',
             'signing-key', 'signingKey', 'release-signing-key', 'baseline-signing-key',
             'support-app-secret', 'support-app-access', 'invardia-support-secret', 'invardia-support-app')
}

function Get-PimSecretWriteInvardiaPattern {
    <# PURE. LITERAL. Any name carrying one of these words is treated as Invardia-issued (refused; see the rule for the move). #>
    return '(?i)(uplink-?key|install-?key|licen[cs]e|feed-?sas|update-?sas|signing-?key|support-?app|invardia)'
}

function Test-PimSecretWriteInvardiaName {
    <# PURE. Is -Name an Invardia-issued secret? With the ExactOnly switch: by exact name only (the guard's one uplink key exception). #>
    param([AllowEmptyString()][string]$Name, [switch]$ExactOnly)
    $n = "$Name".Trim()
    if (-not $n) { return $false }
    foreach ($x in @(Get-PimSecretWriteInvardiaNames)) { if ($n -ieq $x) { return $true } }
    if ($ExactOnly) { return $false }
    return ($n -match (Get-PimSecretWriteInvardiaPattern))
}

function ConvertTo-PimSecretWriteVaultName {
    <# PURE. A vault name from a name, a https://<vault>.vault.azure.net/ URI or a .../vaults/<vault> resource id ('' = none). #>
    param([AllowEmptyString()][string]$Vault)
    $v = "$Vault".Trim()
    if (-not $v) { return '' }
    if ($v -match '^(?i)https://(?<n>[^./:]+)[./:]') { return $Matches['n'].ToLowerInvariant() }   # https://<vault>.vault.azure.net/ (any cloud's suffix)
    if ($v -match '(?i)/providers/Microsoft\.KeyVault/vaults/(?<n>[^/?]+)') { return $Matches['n'].ToLowerInvariant() }
    return $v.TrimEnd('/').ToLowerInvariant()
}

function Get-PimSecretWriteMovePrefix {
    <# PURE. The '<resource>-' prefix every moved secret of -Resource carries (the rule of ConvertTo-PimSkvVaultSecretName). #>
    param([AllowEmptyString()][string]$Resource)
    $r = ("$Resource" -replace '[^0-9A-Za-z-]', '-' -replace '-{2,}', '-').Trim('-')
    if (-not $r) { return '' }
    return "$r-"
}

function Test-PimSecretWriteTarget {
    <#
      PURE. THE GUARD. May -Purpose write -SecretName into -VaultName, given the install's own vault -OwnVaultName?
      @{ ok; reason; purpose; vault; secret } -- reason set (one plain line, names only) when refused. -Resource: the app / job
      a moved secret comes from ('app-secret-move' only). -UplinkKeyName: the ONE vault name the move uses for the app / job's
      PIM_UPLINK_KEY ('app-secret-move' only; ignored for every other purpose). Never throws; a refusal means: no call, say the line.
    #>
    param([AllowEmptyString()][string]$Purpose, [AllowEmptyString()][string]$VaultName, [AllowEmptyString()][string]$OwnVaultName,
          [AllowEmptyString()][string]$SecretName, [AllowEmptyString()][string]$Resource = '', [AllowEmptyString()][string]$UplinkKeyName = '')
    $p = "$Purpose".Trim(); $s = "$SecretName".Trim()
    $v = ConvertTo-PimSecretWriteVaultName $VaultName; $own = ConvertTo-PimSecretWriteVaultName $OwnVaultName
    $out = @{ ok = $false; reason = ''; purpose = $p; vault = $v; secret = $s }
    $list = Get-PimSecretWriteAllowList
    if (-not $p -or -not $list.Contains($p)) { $out.reason = "REFUSED: '$p' is not a secret PIM writes (a new kind of secret is a code change, never a setting) -- nothing was written"; return $out }
    if (-not $own -or $own -notmatch '^[a-z][a-z0-9-]{1,22}[a-z0-9]$') { $out.reason = "REFUSED: this installation's own Key Vault is not known -- nothing was written"; return $out }
    if ($v -ne $own) { $out.reason = "REFUSED: PIM writes secrets only into this installation's own Key Vault ($own), not '$v' -- nothing was written"; return $out }
    if ($s -cnotmatch '^[0-9A-Za-z-]{1,127}$') { $out.reason = "REFUSED: '$s' is not a Key Vault secret name -- nothing was written"; return $out }
    $isMove = ($p -eq 'app-secret-move')
    $isUplink = ($isMove -and "$UplinkKeyName".Trim() -and $s -ieq "$UplinkKeyName".Trim())
    if (Test-PimSecretWriteInvardiaName -Name $s -ExactOnly:$isUplink) { $out.reason = "REFUSED: '$s' is an Invardia-issued secret (install key, licence, feed SAS, signing key or Support app material) -- PIM never writes it, whatever a setting says; nothing was written"; return $out }
    if ($isMove) {
        $pre = Get-PimSecretWriteMovePrefix -Resource $Resource
        if (-not $pre -or -not $s.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase) -or $s.Length -le $pre.Length) { $out.reason = "REFUSED: '$s' is not the vault name of a secret moved from '$Resource' (<resource>-<secret>) -- nothing was written"; return $out }
        foreach ($k in @($list.Keys)) { foreach ($n in @($list[$k])) { if ($s -ieq $n) { $out.reason = "REFUSED: '$s' belongs to '$k', never to a moved app / job secret -- nothing was written"; return $out } } }
        $out.ok = $true; return $out
    }
    if (-not @($list[$p] | Where-Object { $s -ieq "$_" }).Count) { $out.reason = "REFUSED: '$s' is not a secret name PIM declares for $p (allowed: $(@($list[$p]) -join ', ')) -- nothing was written"; return $out }
    $out.ok = $true
    return $out
}
