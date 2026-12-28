<#
.SYNOPSIS
  CUSTOMER-TRUST-LAYER-1 (framework; owner 2026-12-09: "this is an optional security option that must be opt-in with
  support to onboard thrugh the support app + cmdlets during setup" / "it is important that the setup supports future
  image updates" / "no gui option, but info and alerts should be shown in gui. we must also get warnings when the cert
  expire"): the WRITE side of the customer trust layer for PIM Manager.

.DESCRIPTION
  A customer whose firewall inspects TLS gives PIM its CA certificate(s). They live in ONE place -- the install's OWN Key
  Vault secret 'customer-trust-ca' (public certificates only) -- and every PIM app and job reads them through the shared
  helper's Env route (engine/_shared/vendor/customer-trust/CustomerTrust.ps1, Invardia's, vendored byte for byte): a
  Container Apps Key Vault reference, the Secret volume at /mnt/customer-trust and the TEMPLATE env
  SSL_CERT_DIR=/etc/ssl/certs:/mnt/customer-trust + NODE_EXTRA_CA_CERTS. Outside the image, so every image update keeps it
  (the updater's image swap is a GET-modify-PATCH of the whole template).

    Get-PimCustomerTrustPlan          PURE: per PIM app / job -- add | kept | blocked | remove | none, with the reason
    Invoke-PimCustomerTrustInstall    the setup script's run: validate the PEM, write ONLY the normalised PEM to the vault
                                      secret (read back by SHA-256), add the layer to every app / job whose identity may
                                      read the secret, read every one back; -Remove takes it all off, then DISABLES the
                                      secret (never deletes it), then the removal marker; -WhatIf prints the plan and writes nothing
    Invoke-PimCustomerTrustKeep       setup / deploy re-runs: when the vault HAS the secret, the layer is put back on the
                                      apps / jobs the run wrote; when it does NOT, nothing is ever added
    Add-PimCustomerTrustToBody        PURE: carry a resource's own layer into a full-body write the setup builds from code
    Save-PimCustomerTrustFact         the updater: the heartbeat value (never the PEM) -> pim.Settings 'CustomerTrustState'

  NO NEW RIGHT. An app / job is given the layer only when the identity it reads Key Vault references with ALREADY holds a
  read role on the vault (Key Vault Secrets User / Officer / Administrator, at the vault or the secret). Any other one is
  'blocked' and said so -- the Manager (id-pim-web, SECURE-WEB-1: no Key Vault edge) always is. Nothing here grants a role.
  I/O only through seams: -Arm { param($Method, $Path, $Body) } (the path carries its api-version), -Kv { param($Method,
  $Url, $Body) }, -Sleep { param($Seconds) }. The PEM is never printed, logged or returned. ASCII only; PowerShell 7.
#>
#Requires -Version 7.0
Set-StrictMode -Off

. (Join-Path $PSScriptRoot 'vendor\customer-trust\CustomerTrust.ps1')   # Invardia's shared helper (never edited here)
. (Join-Path $PSScriptRoot 'PIM-CustomerTrustState.ps1')                 # the setting names, the fact shape, Get-PimCtField
. (Join-Path $PSScriptRoot 'PIM-SecretWriteGuard.ps1')                   # SECRETS-WRITE: the one guard before every secret write (pure; no grant code)
. (Join-Path $PSScriptRoot 'PIM-KeyVaultPrivate.ps1')   # PIM's two Azure tags on a vault, one check (VAULT-CHOICE-BY-MARKS-1)

# ---------------------------------------------------------------------------------------------------- small reads (own copies)
# Deliberately NOT PIM-SecretsToKeyVault.ps1 / PIM-IdentitySplit.ps1: the published setup script carries this file, and it
# must carry no grant or rights-copy code. The few reads it needs are here, under their own names.
function Get-PimCtRoleWords { <# PURE. LITERAL. The id-pim-<role> words of PIM's identity standard (+ docs = asbuilt). #> return @('engine', 'web', 'updater', 'mcp', 'downlink', 'publish', 'requests', 'dbinit', 'asbuilt', 'docs') }

function Get-PimCtRoleOfName {
    <# PURE. The role an app / job of a PIM install plays, from its resource name ('' = not a PIM name). #>
    param([AllowEmptyString()][string]$Name)
    switch -Regex ("$Name".Trim().ToLowerInvariant()) {
        '^ca-pim-(manager|web)$'            { return 'web' }
        '^ca-pim-tick$|^ca(j)?-pim-engine$' { return 'engine' }
        '^ca-pim-update$|^caj-pim-updater$' { return 'updater' }
        '^caj-pim-image-patch$'             { return 'updater' }   # the shared image-update job runs as the updater's identity
        '^ca(j)?-pim-downlink(-s\d+)?$'     { return 'downlink' }
        '^ca(j)?-pim-publish$'              { return 'publish' }
        '^ca-pim-rfa$|^ca-pim-requests$'    { return 'requests' }
        '^ca(j)?-pim-mcp$'                  { return 'mcp' }
        '^ca(j)?-pim-dbinit$'               { return 'dbinit' }
        '^caj-pim-(asbuilt|docs)$'          { return 'asbuilt' }
        default                             { return '' }
    }
}

function Get-PimCtResourceIdentity {
    <#
      PURE. The identity an app / job reads Key Vault references with: its attached user-assigned id-pim-<role> (the role from
      its name, else from its ONE attached standard identity -- a customer-named or wake job). @{ role; name; id; principalId;
      reason } -- role '' = not PIM's (never touched).
    #>
    param([Parameter(Mandatory)][object]$Resource)
    $ua = Get-PimCtField (Get-PimCtField $Resource 'identity') 'userAssignedIdentities'
    $pairs = @()
    if ($ua -is [System.Collections.IDictionary]) { $pairs = @($ua.Keys | ForEach-Object { @{ key = "$_"; value = $ua[$_] } }) }
    elseif ($null -ne $ua) { $pairs = @($ua.PSObject.Properties | ForEach-Object { @{ key = "$($_.Name)"; value = $_.Value } }) }
    $words = @(Get-PimCtRoleWords)
    $std = @($pairs | Where-Object { (@("$($_.key)" -split '/')[-1]) -match '^(?i)id-pim-([a-z0-9]+)$' -and $words -contains $Matches[1].ToLowerInvariant() })
    $role = Get-PimCtRoleOfName -Name "$(Get-PimCtField $Resource 'name')"
    if (-not $role -and $std.Count -eq 1) { $w = (@("$($std[0].key)" -split '/')[-1]).Substring(7).ToLowerInvariant(); $role = $(if ($w -eq 'docs') { 'asbuilt' } else { $w }) }
    $out = @{ role = $role; name = ''; id = ''; principalId = ''; reason = '' }
    if (-not $role) { return $out }
    $want = if ($role -eq 'asbuilt') { 'id-pim-docs' } else { "id-pim-$role" }
    $out.name = $want
    $hit = @($pairs | Where-Object { (@("$($_.key)" -split '/')[-1]) -ieq $want })
    if (-not $hit.Count) { $out.reason = "its own identity $want is not attached -- move the identities first (Move-PimIdentities.ps1), then run this again"; return $out }
    $out.id = "$($hit[0].key)"; $out.principalId = "$(Get-PimCtField $hit[0].value 'principalId')".Trim()
    if (-not $out.principalId) { $out.reason = "the principal id of $want is not readable on this resource" }
    return $out
}

function Invoke-PimCtGet {
    <#
      A GET through a seam; the object ITSELF absent -> $null. Any other error throws. "Absent" is ONLY SecretNotFound / ResourceNotFound for the object on -Path, or a bare 404 that names no other
      cause -- a SubscriptionNotFound / ResourceGroupNotFound (a wrong subscription, a missing resource group), a 403 or a throttle
      is NOT "absent" and throws, so a caller never strips a layer on it (consistent with Assert-PimCtSetupCanKeep).
    #>
    param([Parameter(Mandatory)][scriptblock]$Seam, [Parameter(Mandatory)][string]$Path)
    $res = $null; $err = $null
    try { $res = & $Seam 'GET' $Path $null } catch { $err = $_ }
    if ($err) { if (Test-PimCtAbsentError "$($err.Exception.Message)") { $res = $null } else { throw $err } }
    return $res
}

function Test-PimCtAbsentError {
    <# PURE. Does an error message say the object ITSELF is absent (not its subscription / resource group, not a refusal)? #>
    param([AllowEmptyString()][string]$Message)
    $m = "$Message"
    if ($m -match '(?i)SubscriptionNotFound|ResourceGroupNotFound|InvalidSubscription|AuthorizationFailed|Forbidden|\b403\b|\b429\b|throttl') { return $false }
    if ($m -match '\b(SecretNotFound|ResourceNotFound)\b') { return $true }   # a whole word: ParentResourceNotFound = what it lives in is gone
    return [bool]($m -match '\b404\b' -and $m -notmatch '(?i)[a-z]+NotFound|subscription|resource group')
}

function Get-PimCtSecretReadState {
    <#
      PURE. CUSTOMER-TRUST-LAYER-1 point 15: what a FAILED read of the customer CA secret means, decided by the shared helper
      (Get-CustomerTrustReadState): 'absent' only when the secret itself is gone; a vault that is gone or cannot be found, a wrong
      subscription / resource group, a refusal or no answer = 'unreadable', and nothing is taken off.
      -Message: "GET <path> -> HTTP <status> : <code> -- <text>" (Invoke-PimArm). The path in front names the secret, so only the
      part after it is judged.
    #>
    param([Parameter(Mandatory)][string]$SecretPath, [AllowEmptyString()][string]$Message = '')
    $m = "$Message" -replace '^(?i)(GET|PUT|POST|PATCH|DELETE)\s+\S+\s+->\s+', ''
    $status = 0; if ($m -match '(?i)\bHTTP\s+(\d{3})\b') { $status = [int]$Matches[1] } elseif ($m -match '\b(40[0-9]|429|50[0-9])\b') { $status = [int]$Matches[1] }
    $text = ($m -replace '^(?i).*?\bHTTP\s+\d{3}\b\s*:?\s*', '').Trim()
    $codes = @([regex]::Matches($text, '\b[A-Z][A-Za-z]*(?:NotFound|Failed|Disabled|Forbidden)\b|\bForbidden\b') | ForEach-Object { $_.Value })
    $body = $null
    if ($codes.Count) { foreach ($c in @($codes[($codes.Count - 1)..0])) { $e = @{ code = $c; message = $text }; if ($null -ne $body) { $e['innererror'] = $body }; $body = $e }; $body = @{ error = $body } }
    elseif ($text) { $body = @{ error = @{ message = $text } } }
    return (Get-CustomerTrustReadState -StatusCode $status -Uri "https://management.azure.com$(($SecretPath -split '\?')[0])" -Body $body)
}

function Get-PimCtList {
    <# A list GET through a seam: .value unwrapped, nextLink followed. Absent -> empty. #>
    param([Parameter(Mandatory)][scriptblock]$Seam, [Parameter(Mandatory)][string]$Path)
    $out = New-Object System.Collections.Generic.List[object]; $next = $Path; $guard = 0
    while ($next -and $guard -lt 50) {
        $guard++
        $r = Invoke-PimCtGet -Seam $Seam -Path $next; $next = $null
        if ($null -eq $r) { break }
        foreach ($x in @(Get-PimCtField $r 'value')) { if ($null -ne $x) { $out.Add($x) } }
        $nl = Get-PimCtField $r 'nextLink'; if ($nl) { $next = "$nl" }
    }
    return @($out.ToArray())
}

function Read-PimCtInstall {
    <# READ (ARM GET only). The install's container apps, jobs and key vaults (its resource group). #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $api = Get-PimCtApi; $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    return @{
        apps   = @(Get-PimCtList -Seam $Arm -Path "$rg/providers/Microsoft.App/containerApps?api-version=$($api.aca)")
        jobs   = @(Get-PimCtList -Seam $Arm -Path "$rg/providers/Microsoft.App/jobs?api-version=$($api.aca)")
        vaults = @(Get-PimCtList -Seam $Arm -Path "$rg/providers/Microsoft.KeyVault/vaults?api-version=$($api.kv)")
    }
}

function Get-PimCtVaultChoice {
    <#
      PURE. The install's OWN vault: -VaultName when given (it must be in the install's resource group), else the ONE vault of
      the resource group. @{ ok; name; id; uri; reason }. Azure RBAC authorization only (the read check reads role assignments).
      -ByMarks (VAULT-CHOICE-BY-MARKS-1, the updater's customer CA refresh): no name given and exactly ONE vault carries PIM's own
      two marks (Test-PimKeyVaultMadeByPim, the one check) = that vault, whatever other vaults are there; more than one marked =
      refused; none marked = the rule above, unchanged. -LayerHosts: the vault hosts the apps' / jobs' customer-trust-ca references
      read from now (Get-PimCtLayerHosts). The marked vault is NOT taken when the layer is read from another vault: the refresh
      would find the secret absent there and take a working layer off -- refused instead, said (name it with PIM_KeyVaultName).
    #>
    param([AllowEmptyCollection()][object[]]$Vaults = @(), [AllowEmptyString()][string]$VaultName = '', [switch]$ByMarks,
          [AllowEmptyCollection()][string[]]$LayerHosts = @())
    $vs = @($Vaults | Where-Object { $null -ne $_ })
    # missing (CUSTOMER-TRUST-LAYER-1 point 15) = the vault itself is not there: the caller reports the layer as not readable, never as off
    $out = @{ ok = $false; name = ''; id = ''; uri = ''; reason = ''; missing = $false }
    $pick = $null
    if ($ByMarks -and -not "$VaultName".Trim() -and $vs.Count) {
        if (-not (Get-Command Test-PimKeyVaultMadeByPim -ErrorAction SilentlyContinue)) { $out.reason = 'the check of PIM Manager''s own mark on a key vault is not loaded (PIM-KeyVaultPrivate.ps1) -- no vault is chosen'; return $out }
        $marked = @($vs | Where-Object { Test-PimKeyVaultMadeByPim -Vault $_ })
        if ($marked.Count -gt 1) { $out.reason = "the install's resource group has $($marked.Count) key vaults with PIM Manager's own mark -- name the install's own one with PIM_KeyVaultName"; return $out }
        if ($marked.Count -eq 1) {
            $mName = "$(Get-PimCtField $marked[0] 'name')".ToLowerInvariant()
            $mHost = "$(([uri]"$(if ("$(Get-PimCtField (Get-PimCtField $marked[0] 'properties') 'vaultUri')".Trim()) { "$(Get-PimCtField (Get-PimCtField $marked[0] 'properties') 'vaultUri')".Trim() } else { "https://$mName.vault.azure.net/" })").Host)".ToLowerInvariant()
            $other = @(@($LayerHosts) | Where-Object { "$_".Trim() -and "$_".Trim().ToLowerInvariant() -ne $mHost } | Select-Object -Unique)
            if ($other.Count) { $out.reason = "the customer CA layer is read from $($other -join ', '), not from $mName (the vault with PIM Manager's own mark) -- name the vault with PIM_KeyVaultName; nothing is changed"; return $out }
            $VaultName = $mName
        }
    }
    if ("$VaultName".Trim()) {
        $pick = @($vs | Where-Object { "$(Get-PimCtField $_ 'name')" -ieq "$VaultName".Trim() })[0]
        if (-not $pick) { $out.missing = $true; $out.reason = "key vault '$VaultName' is not in the install's resource group -- only the install's own vault is used"; return $out }
    } elseif ($vs.Count -eq 1) {
        $pick = $vs[0]
        if ($ByMarks) {
            # the one vault that is left is not the one the layer is read from: that one is gone, and a secret not found HERE says nothing
            $oUri = "$(Get-PimCtField (Get-PimCtField $pick 'properties') 'vaultUri')".Trim(); if (-not $oUri) { $oUri = "https://$("$(Get-PimCtField $pick 'name')".ToLowerInvariant()).vault.azure.net/" }
            $oHost = "$(([uri]$oUri).Host)".ToLowerInvariant()
            $gone = @(@($LayerHosts) | Where-Object { "$_".Trim() -and "$_".Trim().ToLowerInvariant() -ne $oHost } | Select-Object -Unique)
            if ($gone.Count) { $out.missing = $true; $out.reason = "the customer CA layer is read from $($gone -join ', '), which is not in the install's resource group -- name the vault with PIM_KeyVaultName; nothing is changed"; return $out }
        }
    }
    elseif (-not $vs.Count) { $out.missing = $true; $out.reason = 'the install''s resource group has no key vault'; return $out }
    else { $out.reason = "the install's resource group has $($vs.Count) key vaults -- name the install's own one with -KeyVaultName"; return $out }
    $pp = Get-PimCtField $pick 'properties'
    $out.name = "$(Get-PimCtField $pick 'name')".ToLowerInvariant(); $out.id = "$(Get-PimCtField $pick 'id')"
    # the audited removal marker Set-PimCustomerTrustCa.ps1 -Remove leaves on the vault (Set-PimCtRemovedMarker); '' = none
    $out['removedMarker'] = "$(Get-PimCtField (Get-PimCtField $pick 'tags') (Get-PimCtRemovedTagName))".Trim()
    $out.uri = "$(Get-PimCtField $pp 'vaultUri')".Trim(); if (-not $out.uri) { $out.uri = "https://$($out.name).vault.azure.net/" }
    if (-not [bool](Get-PimCtField $pp 'enableRbacAuthorization')) { $out.reason = "key vault '$($out.name)' uses access policies, not Azure RBAC -- switch it to Azure RBAC first"; return $out }
    $out.ok = $true
    return $out
}

function Get-PimCtLayerHosts {
    <# PURE. The vault hosts (lower case) the customer-trust-ca Key Vault references of these apps / jobs read from, each once. #>
    param([AllowEmptyCollection()][object[]]$Resources = @())
    $sn = Get-PimCustomerTrustSecretName
    return @(foreach ($r in @($Resources | Where-Object { $null -ne $_ })) {
        foreach ($s in @(Get-PimCtField (Get-PimCtField (Get-PimCtField $r 'properties') 'configuration') 'secrets')) {
            if ($s -and "$(Get-PimCtField $s 'name')" -ceq $sn -and "$(Get-PimCtField $s 'keyVaultUrl')" -match '(?i)^https://([a-z0-9.-]+)/') { $Matches[1].ToLowerInvariant() }
        }
    }) | Select-Object -Unique
}

function Get-PimCustomerTrustPinnedVersion {
    <# PURE. LITERAL. THE ONE PIN: the shared helper version PIM is built on (tests/Test-PimCustomerTrust.ps1 checks VERSION). #>
    return '1.0.6'
}
function Get-PimCtWeakRoots {
    <#
      PURE. CUSTOMER-TRUST-LAYER-1 v7 point 4 (helper 1.0.6): the certificates of a bundle the shared helper ACCEPTED WITH A
      WARNING -- a self-signed root CA with an RSA key of 1024..2047 bits, the customer's responsibility. One item per such
      certificate: @{ subject; thumbprint (SHA-256); bits; warning }. The decision is the helper's alone (its AcceptedWeak);
      PIM only adds the key size. An intermediate under 2048 bits or any key under 1024 bits is never here (the helper refuses
      it). -AllowExpired: the updater's read of a stored bundle (an expired root keeps its mark). Never the PEM.
    #>
    param([AllowEmptyString()][string]$Pem, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$AllowExpired)
    if (-not "$Pem".Trim()) { return @() }
    $t = Test-CustomerTrustPem -Pem $Pem -Now ([DateTimeOffset]$NowUtc) -AllowExpired:$AllowExpired
    $weak = @(@($t.Certs) | Where-Object { $_ -and $_.PSObject.Properties['AcceptedWeak'] -and $_.AcceptedWeak })
    if (-not $weak.Count) { return @() }
    $bits = @{}
    foreach ($b in @((ConvertFrom-CustomerTrustPemBlock -Pem $Pem).Blocks)) {
        if (-not $b.Cert) { continue }
        $pub = $null
        try { $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($b.Cert) } catch { $pub = $null }
        if ($pub) { $bits[(Get-CustomerTrustThumbprint -Certificate $b.Cert)] = Get-CustomerTrustKeySize $pub; $pub.Dispose() }
    }
    return @(foreach ($c in $weak) {
        [ordered]@{ subject = (ConvertTo-CustomerTrustSubject "$($c.Subject)"); thumbprint = "$($c.Thumbprint)"; bits = [int]$bits["$($c.Thumbprint)"]; warning = "$($c.Warning)" }
    })
}
function Get-PimCtApi { <# PURE. LITERAL. #> return @{ aca = '2025-01-01'; kv = '2023-07-01'; auth = '2022-04-01'; kvData = '7.4' } }
function Get-PimCtReadRoleIds {
    <# PURE. LITERAL. The vault roles that READ a secret: Key Vault Secrets User, Secrets Officer, Administrator. #>
    return @('4633458b-17de-408a-b874-0445c86b69e6', 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7', '00482a5a-887f-4fb3-b363-3b7fe8e74483')
}

function ConvertTo-PimCtHashtable {
    <# PURE. An ARM object (or hashtable) -> nested hashtables, the shape the shared helper takes. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    return ($Value | ConvertTo-Json -Depth 64 -Compress | ConvertFrom-Json -AsHashtable -Depth 64)
}

function Test-PimCtIdentityCanRead {
    <# PURE. Does -PrincipalId hold a read role (Get-PimCtReadRoleIds) in -Assignments (read atScope() at the vault / secret)? #>
    param([AllowEmptyCollection()][object[]]$Assignments = @(), [AllowEmptyString()][string]$PrincipalId)
    if (-not "$PrincipalId".Trim()) { return $false }
    $ids = @(Get-PimCtReadRoleIds)
    foreach ($a in @($Assignments | Where-Object { $_ })) {
        $p = Get-PimCtField $a 'properties'
        if ("$(Get-PimCtField $p 'principalId')" -ine "$PrincipalId".Trim()) { continue }
        $rd = "$(Get-PimCtField $p 'roleDefinitionId')".ToLowerInvariant()
        foreach ($r in $ids) { if ($rd.EndsWith("/$r")) { return $true } }
    }
    return $false
}

function Get-PimCustomerTrustSecretUrl {
    <# PURE. The VERSIONLESS URL of the install vault's secret (the only URL the helper accepts). #>
    param([Parameter(Mandatory)][string]$VaultName)
    return "https://$("$VaultName".Trim().ToLowerInvariant()).vault.azure.net/secrets/$(Get-PimCustomerTrustSecretName)"
}

function Get-PimCtValueRouteRoles {
    <#
      PURE. LITERAL. Invardia ruling 2026-12-09: the identities of INTERNET-FACING apps (Get-PimRightsIdentityCatalog
      internetFacing: web = the Manager, requests = the RFA broker) hold no Key Vault edge (SECURE-WEB-1 / SECURITY-BASELINE-1),
      so their apps take the VALUE route: the checked PEM as a Container Apps secret value, never a Key Vault reference.
      The UPDATER job takes the value route too -- it always STARTS even when
      the vault secret or its read right is gone; at run time it reads the bundle through the Key Vault API with its own
      one-secret read right and refreshes the values (Sync-PimCustomerTrustValueRoute).
    #>
    return @('web', 'requests', 'updater')
}
function Get-PimCtInternetFacingRoles { <# PURE. LITERAL. Never given any Key Vault right. #> return @('web', 'requests') }
function Get-PimCtGrantRoles {
    <#
      PURE. LITERAL. The ALLOW-LIST: the ONLY identities that may get Key Vault Secrets User on the one
      secret -- exactly the roles of engine\_shared\PIM-RightsList.ps1 'key-vault-secrets-user@customer-trust-secret' (engine,
      updater, downlink, publish, dbinit, docs = code role asbuilt). Any other role (mcp, a future app) gets NO grant and is
      reported.
    #>
    return @('engine', 'updater', 'downlink', 'publish', 'dbinit', 'asbuilt')
}
# THE ONE SWITCH for the one-secret read right: Key Vault Secrets User on the vault item customer-trust-ca only, only while the
# layer is set up, removed by -Remove, the allow-listed job roles only (Get-PimCtGrantRoles), the web / request identities
# never. Set to $false, nothing grants it: Set-PimCustomerTrustCa.ps1 refuses at the grant step (writes nothing; -WhatIf still
# shows the whole plan) and the setup keep step grants nothing.
$script:PimCtItemReadApproved = $true
function Test-PimCtItemReadApproved { return [bool]$script:PimCtItemReadApproved }
function Get-PimCtItemReadWaitText { <# PURE. LITERAL. #> return "the read right waits for the owner's decision" }
function Get-PimCtItemReadRoleId { <# PURE. LITERAL. Key Vault Secrets User -- the ONLY role granted, on the ONE vault item. #> return '4633458b-17de-408a-b874-0445c86b69e6' }
function Get-PimCtSecretScope { <# PURE. The vault ITEM scope (never the vault). #> param([Parameter(Mandatory)][string]$VaultId) return "$("$VaultId".TrimEnd('/'))/secrets/$(Get-PimCustomerTrustSecretName)" }

function Test-PimTrustWebValue {
    <#
      PURE. The VALUE route check = the shared helper's (1.0.2, SHARED-METHOD-1): Test-CustomerTrustMounted -Route Value -Pem --
      the secret customer-trust-ca is a VALUE (no Key Vault reference) whose SHA-256 equals -Pem's (the vault bundle, normalised),
      plus the whole volume / mount / env. ARM GET never returns secret values, so -Values (name -> value as listSecrets returned
      them, in memory only) are filled into a COPY of -Properties first. Exactly one customer-trust-ca entry, else $false.
    #>
    param([AllowNull()][System.Collections.IDictionary]$Properties, [AllowNull()][System.Collections.IDictionary]$Values, [AllowEmptyString()][string]$Pem)
    $K = Get-CustomerTrustConstant
    if ($null -eq $Properties -or -not "$Pem".Trim() -or $null -eq $Values -or -not $Values.Contains($K.SecretName)) { return $false }
    if (@(@($Properties['configuration'].secrets) | Where-Object { $_ -and "$($_['name'])" -eq $K.SecretName }).Count -ne 1) { return $false }
    $c = ConvertTo-PimCtHashtable $Properties
    foreach ($s in @($c['configuration']['secrets'])) { if ($s -and "$($s['name'])" -eq $K.SecretName -and -not "$($s['keyVaultUrl'])".Trim()) { $s['value'] = "$($Values[$K.SecretName])" } }
    $ok = Test-CustomerTrustMounted -Properties $c -Route Value -Pem $Pem
    $c = $null
    return [bool]$ok
}

function ConvertTo-PimCtShapeAsReference {
    <# PURE. A copy of the properties where a VALUE entry customer-trust-ca stands in as a reference (for the helper's structure check). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Properties)
    $K = Get-CustomerTrustConstant
    $c = ConvertTo-PimCtHashtable $Properties
    if ($c['configuration']) {
        $c['configuration']['secrets'] = @(foreach ($s in @($c['configuration']['secrets'])) { if ($s -and "$($s['name'])" -eq $K.SecretName -and -not "$($s['keyVaultUrl'])".Trim()) { [ordered]@{ name = $K.SecretName; keyVaultUrl = 'https://value-route.vault.azure.net/secrets/customer-trust-ca'; identity = 'system' } } elseif ($s) { $s } })
    }
    return $c
}

function Get-PimCtSecretValues {
    <# READ (POST listSecrets: a read action). name -> value; values in memory only. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$ResourceId)
    $ls = & $Arm 'POST' "$ResourceId/listSecrets?api-version=$((Get-PimCtApi).aca)" @{}
    $vals = @{}
    foreach ($s in @(Get-PimCtField $ls 'value')) { if ($s) { $vals["$(Get-PimCtField $s 'name')"] = Get-PimCtField $s 'value' } }
    return $vals
}

function Set-PimTrustWebValue {
    <#
      THE ONE value-route step (Invardia ruling 2026-12-09), on the shared helper 1.0.2's value route (SHARED-METHOD-1):
      Update-CustomerTrustTemplate -Route Value -Pem writes the checked, NORMALISED PEM as the Container Apps secret value (no
      Key Vault reference, no identity) with the volume / mount / env; Test-CustomerTrustMounted -Route Value reads it back.
      ONE app / job on the value route: the PEM checked first (Test-CustomerTrustPem -- a refused PEM writes nothing); GET +
      listSecrets; already carrying the value with the same SHA-256 and the whole volume / mount / env = nothing written; else
      the value set (refreshed when the vault secret changed), the other plain secrets' values filled from listSecrets, ONE PATCH
      of { configuration, template }, then READ BACK. Returns @{ name; ok; changed; mounted; detail }. The PEM is never printed.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Write')]
    param([Parameter(ParameterSetName = 'Write', Mandatory)][scriptblock]$Arm, [Parameter(ParameterSetName = 'Write', Mandatory)][object]$Row,
          [Parameter(Mandatory)][string]$Pem, [Parameter(Mandatory)][string]$VaultName, [Parameter(ParameterSetName = 'Write')][scriptblock]$Sleep,
          # PURE mode (a deploy script's full-body write carries the value): -Properties in, the value-route properties out (no I/O)
          [Parameter(ParameterSetName = 'Transform', Mandatory)][System.Collections.IDictionary]$Properties)
    $K = Get-CustomerTrustConstant
    if ($PSCmdlet.ParameterSetName -eq 'Transform') {
        # the helper's value route: checks -Pem (throws when refused -- nothing to write) and writes its normalised form
        return (Update-CustomerTrustTemplate -Properties $Properties -Action Add -Route Value -Pem $Pem).Properties
    }
    $path = "$($Row.id)?api-version=$((Get-PimCtApi).aca)"
    $out = @{ name = "$($Row.name)"; ok = $false; changed = $false; mounted = $false; detail = '' }
    $chk = Test-CustomerTrustPem -Pem $Pem
    if (-not $chk.Ok) { $out.detail = "the certificate is refused, nothing was written -- $(@($chk.Errors) -join '; ')"; return $out }
    $pemN = "$($chk.NormalizedPem)"; $chk = $null
    $cur = & $Arm 'GET' $path $null
    if (-not $cur) { $out.detail = 'not found'; return $out }
    $props = ConvertTo-PimCtHashtable (Get-PimCtField $cur 'properties')
    $vals = Get-PimCtSecretValues -Arm $Arm -ResourceId $Row.id
    if (-not (Test-PimTrustWebValue -Properties $props -Values $vals -Pem $pemN)) {
        # the secret value, volume, mounts and template env all from the shared helper's value route; the helper is never edited
        $p = Set-PimTrustWebValue -Properties $props -Pem $pemN -VaultName $VaultName
        foreach ($s in @($p['configuration']['secrets'])) {
            if (-not $s -or "$($s['name'])" -eq $K.SecretName -or $s['keyVaultUrl'] -or $null -ne $s['value']) { continue }
            if (-not $vals.ContainsKey("$($s['name'])") -or $null -eq $vals["$($s['name'])"]) { $out.detail = "the value of its secret '$($s['name'])' could not be read -- nothing was written (a write without it would drop it)"; return $out }
            $s['value'] = $vals["$($s['name'])"]
        }
        [void](& $Arm 'PATCH' $path @{ properties = @{ configuration = $p['configuration']; template = $p['template'] } })
        $p = $null
        $out.changed = $true
    }
    $vals = $null
    $back = Wait-PimCtProvisioned -Arm $Arm -Path $path -Sleep $Sleep
    $st = "$(Get-PimCtField (Get-PimCtField $back 'properties') 'provisioningState')"
    $bvals = Get-PimCtSecretValues -Arm $Arm -ResourceId $Row.id
    $out.mounted = Test-PimTrustWebValue -Properties (ConvertTo-PimCtHashtable (Get-PimCtField $back 'properties')) -Values $bvals -Pem $pemN
    $bvals = $null; $pemN = $null
    $out.ok = $out.mounted -and $st -notmatch '^(?i)Failed'
    $out.detail = $(if ($out.ok) { "read back: the certificate value (SHA-256 compared with the vault's) and the whole layer are on$(if (-not $out.changed) { ' (unchanged)' })" } else { "read back: the value layer is NOT complete (provisioning '$st')" })
    return $out
}

function Add-PimCtItemRead {
    <#
      Invardia ruling 2026-12-09 -- a NEW RIGHT (owner-approved 1b081f4f, 2026-12-09): Key Vault Secrets User for
      -PrincipalId on the ONE vault item customer-trust-ca (scope <vault>/secrets/customer-trust-ca; never the vault, never wider),
      only while the layer is set up. Created, then READ BACK. Never for an internet-facing identity (refused here).
      Returns @{ ok; created; detail }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][object]$Row)
    if (@(Get-PimCtInternetFacingRoles) -contains "$($Row.role)") { return @{ ok = $false; created = $false; detail = "REFUSED: $($Row.identityName) is internet-facing and gets no Key Vault right" } }
    if (@(Get-PimCtGrantRoles) -notcontains "$($Row.role)") { return @{ ok = $false; created = $false; detail = "REFUSED: $($Row.identityName) is not on the approved rights list for this right" } }
    if (-not (Test-PimCtItemReadApproved)) { return @{ ok = $false; created = $false; detail = "REFUSED: $(Get-PimCtItemReadWaitText) -- nothing was granted" } }
    $scope = Get-PimCtSecretScope -VaultId $VaultId
    $rid = Get-PimCtItemReadRoleId
    $q = "/providers/Microsoft.Authorization/roleAssignments?api-version=$((Get-PimCtApi).auth)&`$filter=atScope()"
    if (Test-PimCtIdentityCanRead -Assignments @(Get-PimCtList -Seam $Arm -Path "$scope$q") -PrincipalId $Row.principalId) { return @{ ok = $true; created = $false; detail = 'already may read the secret' } }
    $body = @{ properties = @{ roleDefinitionId = "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/$rid"; principalId = "$($Row.principalId)"; principalType = 'ServicePrincipal' } }
    [void](& $Arm 'PUT' "$scope/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid().ToString())?api-version=$((Get-PimCtApi).auth)" $body)
    $ok = Test-PimCtIdentityCanRead -Assignments @(Get-PimCtList -Seam $Arm -Path "$scope$q") -PrincipalId $Row.principalId
    return @{ ok = [bool]$ok; created = $true; detail = $(if ($ok) { "Key Vault Secrets User on the one secret customer-trust-ca given to $($Row.identityName) and read back" } else { "read back: the right for $($Row.identityName) is not there" }) }
}

function Remove-PimCtItemReads {
    <#
      -Remove (ALWAYS, also when the secret is already gone): every Key Vault Secrets User assignment made EXACTLY at the vault
      item customer-trust-ca (scope equal to it) AND held by one of PIM's OWN identities (-PrincipalIds: the principals of the
      install's PIM apps / jobs, their id-pim-<role>) is deleted, then READ BACK. Another principal's assignment at that item, and
      rights at the vault or wider, are never touched. Returns @{ ok; removed; kept (others); detail }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId, [AllowEmptyCollection()][string[]]$PrincipalIds = @())
    $scope = Get-PimCtSecretScope -VaultId $VaultId
    $rid = Get-PimCtItemReadRoleId
    $mine = @($PrincipalIds | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    $q = "/providers/Microsoft.Authorization/roleAssignments?api-version=$((Get-PimCtApi).auth)&`$filter=atScope()"
    $atItem = { @(Get-PimCtList -Seam $Arm -Path "$scope$q" | Where-Object { $p = Get-PimCtField $_ 'properties'; "$(Get-PimCtField $p 'scope')".TrimEnd('/') -ieq $scope -and "$(Get-PimCtField $p 'roleDefinitionId')".ToLowerInvariant().EndsWith("/$rid") }) }
    $own = { @(& $atItem | Where-Object { $mine -contains "$(Get-PimCtField (Get-PimCtField $_ 'properties') 'principalId')".ToLowerInvariant() }) }
    $n = 0
    foreach ($a in @(& $own)) { [void](& $Arm 'DELETE' "$(Get-PimCtField $a 'id')?api-version=$((Get-PimCtApi).auth)" $null); $n++ }
    $left = @(& $own).Count
    $others = @(& $atItem).Count - $left
    return @{ ok = ($left -eq 0); removed = $n; kept = $others; detail = $(if ($left -eq 0) { "$n item-scoped read right(s) of PIM's identities on customer-trust-ca removed and read back$(if ($others) { "; $others held by other principals left as they are" })" } else { "read back: $left item-scoped read right(s) are still there" }) }
}

function Get-PimCustomerTrustPlan {
    <#
      PURE. -Install: Read-PimCtInstall (apps, jobs); -Assignments: the role assignments read atScope() at the vault (and the
      secret); -Action Add | Remove; -Only: resource names (empty = every PIM app and job).
      One row per PIM app / job: @{ kind; name; id; role; identityName; identityId; principalId; state; reason }.
        Add:    add (its identity may read the secret) | kept (already carries the whole layer) | blocked (why; nothing is
                granted) | skipped (not in -Only)
        Remove: remove (carries any part of it) | none
      A resource that is not PIM's (no PIM name, no id-pim-<role> identity) is never listed.
    #>
    param([Parameter(Mandatory)][hashtable]$Install, [AllowEmptyCollection()][object[]]$Assignments = @(),
          [Parameter(Mandatory)][ValidateSet('Add', 'Remove')][string]$Action, [AllowEmptyCollection()][string[]]$Only = @(), [AllowEmptyString()][string]$VaultName = '')
    $K = Get-CustomerTrustConstant
    $url = if ("$VaultName".Trim()) { Get-PimCustomerTrustSecretUrl -VaultName $VaultName } else { '' }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($pair in @(@('app', @($Install.apps)), @('job', @($Install.jobs)))) {
        foreach ($r in @($pair[1] | Where-Object { $null -ne $_ })) {
            $name = "$(Get-PimCtField $r 'name')"
            $idn = Get-PimCtResourceIdentity -Resource $r
            if (-not $idn.role) { continue }
            $row = [ordered]@{ kind = $pair[0]; name = $name; id = "$(Get-PimCtField $r 'id')"; role = $idn.role; identityName = $idn.name; identityId = $idn.id
                               principalId = $idn.principalId; state = ''; reason = '' }
            if (@($Only).Count -and -not @($Only | Where-Object { "$_".Trim() -ieq $name }).Count) { $row.state = 'skipped'; $row.reason = 'not written by this run'; $rows.Add([pscustomobject]$row); continue }
            $props = ConvertTo-PimCtHashtable (Get-PimCtField $r 'properties')
            if ($Action -eq 'Remove') {
                $has = $false
                if ($props) {
                    $has = [bool](@(@($props['configuration'].secrets) | Where-Object { $_ -and "$($_['name'])" -eq $K.SecretName }).Count -or
                                  @(@($props['template'].volumes) | Where-Object { $_ -and "$($_['name'])" -eq $K.VolumeName }).Count)
                }
                $row.state = $(if ($has) { 'remove' } else { 'none' }); $row.reason = $(if ($has) { 'carries the customer CA layer' } else { 'does not carry it' })
                $rows.Add([pscustomobject]$row); continue
            }
            $row['needsGrant'] = $false
            # Invardia ruling 2026-12-09: an INTERNET-FACING app (the Manager) takes the VALUE route -- the checked PEM as a
            # Container Apps secret VALUE; its identity gets NO Key Vault right (SECURITY-BASELINE-1 / SECURE-WEB-1)
            if (@(Get-PimCtInternetFacingRoles) -contains $idn.role) {
                $row.state = 'add-value'; $row.reason = 'internet-facing: the certificate is set on the app as a value (its identity gets no Key Vault right)'
                $rows.Add([pscustomobject]$row); continue
            }
            # the UPDATER job takes the value route too (it always starts); it still reads the vault
            # bundle at run time with its own one-secret read right
            if (@(Get-PimCtValueRouteRoles) -contains $idn.role) {
                $row.state = 'add-value'; $row.reason = 'the certificate is set on the job as a value (it always starts); it reads the vault bundle at run time'
                if (-not $idn.reason -and -not (Test-PimCtIdentityCanRead -Assignments $Assignments -PrincipalId $idn.principalId)) {
                    $row.needsGrant = $true; $row.reason += "; its identity $($idn.name) gets Key Vault Secrets User on the one secret $($K.SecretName) only"
                }
                $rows.Add([pscustomobject]$row); continue
            }
            if ($idn.reason) { $row.state = 'blocked'; $row.reason = $idn.reason; $rows.Add([pscustomobject]$row); continue }
            if (-not (Test-PimCtIdentityCanRead -Assignments $Assignments -PrincipalId $idn.principalId)) {
                if (@(Get-PimCtGrantRoles) -notcontains $idn.role) {
                    $row.state = 'blocked'; $row.reason = "its identity $($idn.name) cannot read the secret and its role '$($idn.role)' is not on the approved rights list -- nothing is granted"
                    $rows.Add([pscustomobject]$row); continue
                }
                # Invardia ruling 2026-12-09 (NEW RIGHT, owner-approved 1b081f4f, 2026-12-09): Key Vault Secrets User on the ONE vault
                # item customer-trust-ca -- never the vault -- created only while the layer is set up, removed by -Remove
                $row.state = 'grant-add'
                $row.reason = "its identity $($idn.name) gets Key Vault Secrets User on the one secret $($K.SecretName) only (never the vault), then the layer"
                $rows.Add([pscustomobject]$row); continue
            }
            $mounted = $false
            if ($props -and $url) {
                $mounted = (Test-CustomerTrustMounted -Properties $props) -and [bool]@(@($props['configuration'].secrets) | Where-Object { $_ -and "$($_['name'])" -eq $K.SecretName -and "$($_['keyVaultUrl'])" -ceq $url -and "$($_['identity'])" -ieq $idn.id }).Count
            }
            $row.state = $(if ($mounted) { 'kept' } else { 'add' }); $row.reason = $(if ($mounted) { 'already carries the whole layer' } else { "reads the secret as $($idn.name)" })
            $rows.Add([pscustomobject]$row)
        }
    }
    return @($rows.ToArray())
}

function Wait-PimCtProvisioned {
    <# Polls the resource until it leaves InProgress (bounded); returns the last read (or $null). #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path, [scriptblock]$Sleep, [int]$Tries = 60)
    $last = $null
    for ($i = 0; $i -lt $Tries; $i++) {
        $last = & $Arm 'GET' $Path $null
        $st = "$(Get-PimCtField (Get-PimCtField $last 'properties') 'provisioningState')"
        if ($st -notmatch '^(?i)(InProgress|Waiting|Updating|Deleting|Pending)$') { return $last }
        if ($Sleep) { & $Sleep 10 } else { Start-Sleep -Seconds 10 }
    }
    return $last
}

function Invoke-PimCustomerTrustResourceWrite {
    <#
      ONE app / job: GET, Update-CustomerTrustTemplate (-Action Add | Remove), the plain secrets' values filled from
      listSecrets (an ARM GET carries none; a PATCH without them would drop them), PATCH { properties: { configuration,
      template } } -- the whole of both -- then wait and READ BACK (Test-CustomerTrustMounted). Values stay in memory only.
      Returns @{ name; ok; changed; mounted; detail }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][object]$Row, [Parameter(Mandatory)][ValidateSet('Add', 'Remove')][string]$Action,
          [string]$SecretUrl = '', [string]$VaultName = '', [scriptblock]$Sleep)
    $K = Get-CustomerTrustConstant
    $api = (Get-PimCtApi).aca
    $path = "$($Row.id)?api-version=$api"
    $out = @{ name = "$($Row.name)"; ok = $false; changed = $false; mounted = $false; detail = '' }
    $cur = & $Arm 'GET' $path $null
    if (-not $cur) { $out.detail = 'not found'; return $out }
    $props = ConvertTo-PimCtHashtable (Get-PimCtField $cur 'properties')
    $ua = @{ Properties = $props; Action = $Action }
    if ($Action -eq 'Add') { $ua['KeyVaultSecretUrl'] = $SecretUrl; $ua['Identity'] = "$($Row.identityId)"; $ua['ExpectedVaultName'] = $VaultName }
    $u = Update-CustomerTrustTemplate @ua
    if ($u.Changed) {
        $p = $u.Properties
        if (@($u.NeedsSecretValues).Count) {
            $ls = & $Arm 'POST' "$($Row.id)/listSecrets?api-version=$api" @{}
            $vals = @{}
            foreach ($s in @(Get-PimCtField $ls 'value')) { if ($s) { $vals["$(Get-PimCtField $s 'name')"] = Get-PimCtField $s 'value' } }
            foreach ($s in @($p['configuration']['secrets'])) {
                if (-not $s -or $s['keyVaultUrl'] -or $null -ne $s['value']) { continue }
                if (-not $vals.ContainsKey("$($s['name'])") -or $null -eq $vals["$($s['name'])"]) { $out.detail = "the value of its secret '$($s['name'])' could not be read -- nothing was written (a write without it would drop it)"; return $out }
                $s['value'] = $vals["$($s['name'])"]
            }
            $vals = $null
        }
        [void](& $Arm 'PATCH' $path @{ properties = @{ configuration = $p['configuration']; template = $p['template'] } })
        $p = $null
        $out.changed = $true
    }
    $back = Wait-PimCtProvisioned -Arm $Arm -Path $path -Sleep $Sleep
    $bp = ConvertTo-PimCtHashtable (Get-PimCtField $back 'properties')
    $st = "$(Get-PimCtField (Get-PimCtField $back 'properties') 'provisioningState')"
    $out.mounted = [bool]($bp -and (Test-CustomerTrustMounted -Properties $bp))
    $anyPart = [bool]($bp -and (@(@($bp['configuration'].secrets) | Where-Object { $_ -and "$($_['name'])" -eq $K.SecretName }).Count -or @(@($bp['template'].volumes) | Where-Object { $_ -and "$($_['name'])" -eq $K.VolumeName }).Count))
    if ($Action -eq 'Add') { $out.ok = $out.mounted -and $st -notmatch '^(?i)Failed'; $out.detail = $(if ($out.ok) { 'read back: the whole layer is on' } else { "read back: the layer is NOT complete (provisioning '$st')" }) }
    else { $out.ok = -not $anyPart -and $st -notmatch '^(?i)Failed'; $out.detail = $(if ($out.ok) { 'read back: no part of the layer is left' } else { "read back: a part of the layer is still there (provisioning '$st')" }) }
    return $out
}

function Get-PimCtSha256 { param([AllowNull()][string]$Text) return [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$Text"))).ToLowerInvariant() }

function Get-PimCtRecoverText {
    <#
      PURE. LITERAL. Framework shared text CT-SCRIPT-RECOVER (CUSTOMER-TRUST-LAYER-1, Invardia 2026-12-11), word for word with
      {vault} filled in. CT-NO-RECOVER-1: setup NEVER recovers a soft-deleted secret -- it stops with this line.
    #>
    param([AllowEmptyString()][string]$VaultName = '')
    return "NOT DONE: the secret customer-trust-ca was deleted earlier and is still in the vault's deleted secrets, which this script cannot recover. Ask an admin of your Azure subscription to recover it (Key Vault $VaultName > Secrets > Manage deleted secrets > customer-trust-ca > Recover), then run this command again. Nothing was written."
}

function Test-PimCtSoftDeletedError {
    <# PURE. Does a write error say the secret is soft-deleted (ARM / data plane: ObjectIsDeletedButRecoverable, "deleted but recoverable")? #>
    param([AllowEmptyString()][string]$Message)
    return [bool]("$Message" -match '(?i)ObjectIsDeletedButRecoverable|deleted but recoverable|is currently in a deleted')
}

function Set-PimCustomerTrustSecret {
    <#
      Writes the NORMALISED PEM (and nothing else) to the vault secret over ARM (Microsoft.KeyVault/vaults/secrets PUT --
      CUSTOMER-TRUST-LAYER-1 point 16: ARM reaches a private vault from outside its network), ENABLED (a secret -Remove
      disabled gets a new, enabled version), and reads it back over ARM (present AND enabled). The VALUE is then compared by
      SHA-256 over the data plane when the vault answers from here; a private vault that does not = "value not compared from
      outside" (said, not a failure). Never printed.
      CT-NO-RECOVER-1 (Invardia ruling 2026-12-11, framework change-log 2026-12-13): a secret found soft-deleted (ARM's
      ObjectIsDeletedButRecoverable conflict -- also on a private install) is NEVER recovered: setup STOPS with the shared text
      CT-SCRIPT-RECOVER and makes no recover call. Returns @{ ok; detail; code } (code 'CT-SCRIPT-RECOVER' on that stop).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId, [Parameter(Mandatory)][scriptblock]$Kv,
          [Parameter(Mandatory)][string]$VaultUri, [Parameter(Mandatory)][string]$Pem, [scriptblock]$Sleep)
    $A = Get-PimCtApi; $n = Get-PimCustomerTrustSecretName; $base = "$("$VaultUri".TrimEnd('/'))"
    # SECRETS-WRITE: the one declared name, and the data-plane vault must be the same vault as the resource id (the install's own)
    $sg = Test-PimSecretWriteTarget -Purpose 'customer-trust-ca' -VaultName $VaultUri -OwnVaultName $VaultId -SecretName $n
    if (-not $sg.ok) { return @{ ok = $false; detail = $sg.reason; code = '' } }
    $path ="$("$VaultId".TrimEnd('/'))/secrets/${n}?api-version=$($A.kv)"
    $body = @{ tags = @{ purpose = 'customer-trust-layer' }; properties = @{ value = $Pem; contentType = 'application/x-pem-file'; attributes = @{ enabled = $true } } }
    $err = $null
    try { [void](& $Arm 'PUT' $path $body) } catch { $err = "$($_.Exception.Message)" }
    $body = $null
    if ($err -and (Test-PimCtSoftDeletedError $err)) {
        return @{ ok = $false; code = 'CT-SCRIPT-RECOVER'; detail = (Get-PimCtRecoverText -VaultName ("$VaultId".TrimEnd('/') -split '/')[-1]) }
    }
    if ($err) { return @{ ok = $false; detail = "the vault refused the write: $(($err -split "`n")[0])"; code = '' } }
    $st = 'absent'
    try { $st = Get-PimCtSecretState -Arm $Arm -VaultId $VaultId } catch { $st = 'unreadable' }
    if ($st -ne 'enabled') { return @{ ok = $false; detail = "read back: the vault secret is not there and enabled after the write (ARM: $st)"; code = '' } }
    $back = $null; $dpErr = $null
    try { $back = & $Kv 'GET' "$base/secrets/${n}?api-version=$($A.kvData)" $null } catch { $dpErr = "$($_.Exception.Message)" }
    if ($dpErr) { return @{ ok = $true; detail = "written to $n over ARM and read back (present); the value was not compared from this machine (the vault's data plane does not answer here)" } }
    $same = ((Get-PimCtSha256 "$(Get-PimCtField $back 'value')") -eq (Get-PimCtSha256 $Pem))
    $back = $null
    if (-not $same) { return @{ ok = $false; detail = 'read back: the vault secret does not hold what was written (compared by SHA-256)' } }
    return @{ ok = $true; detail = "written to $n over ARM and read back (compared by SHA-256)" }
}

function Disable-PimCustomerTrustSecret {
    <#
      CT-NO-RECOVER-1 / CT-REMOVE-DISABLES-1 (framework CUSTOMER-TRUST-LAYER-1, Invardia 2026-12-11, "one way for all"):
      -Remove DISABLES the vault secret, never deletes it -- ONE ARM PATCH of Microsoft.KeyVault/vaults/secrets/customer-trust-ca
      with properties.attributes.enabled = false (control plane: reaches a private vault from outside, never reads the value),
      then READ BACK over ARM (disabled). A deleted secret would land in the vault's soft delete, which ARM cannot recover.
      Returns @{ ok; detail }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId)
    $n = Get-PimCustomerTrustSecretName
    $path = "$("$VaultId".TrimEnd('/'))/secrets/${n}?api-version=$((Get-PimCtApi).kv)"
    try { [void](& $Arm 'PATCH' $path @{ properties = @{ attributes = @{ enabled = $false } } }) }
    catch { return @{ ok = $false; detail = "the vault refused the disable: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    $st = ''
    try { $st = Get-PimCtSecretState -Arm $Arm -VaultId $VaultId } catch { $st = "unreadable ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    if ($st -ne 'disabled') { return @{ ok = $false; detail = "read back: the vault secret is not disabled (ARM: $st)" } }
    return @{ ok = $true; detail = "disabled $n and read back (disabled; never deleted)" }
}

function Get-PimCtRemovedTagName { <# PURE. LITERAL. The vault tag -Remove leaves: its value = removed-<UTC yyyyMMddTHHmmssZ> of the audited removal. #> return 'pim-customer-trust-removed' }

function Set-PimCtRemovedMarker {
    <#
      THE AUDITED REMOVAL MARKER. Set-PimCustomerTrustCa.ps1 has no store access, so -Remove leaves
      its record where the updater reads it anyway: the tag pim-customer-trust-removed = removed-<UTC time> on the install's Key Vault
      (one ARM PATCH of the vault's tags, the other tags kept; the Azure activity log records who wrote it, and the script's
      transcript says so). -On $false (a later Add) takes it off. The updater: the marker + the secret absent = the layer is off
      by an audited removal -> the "deleted outside setup" record is cleared (Save-PimCustomerTrustFact -RemovalMarker).
      Read back. Returns @{ ok; changed; detail }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId, [bool]$On = $true, [datetime]$NowUtc = [datetime]::UtcNow)
    $tn = Get-PimCtRemovedTagName
    $path = "$VaultId`?api-version=$((Get-PimCtApi).kv)"
    $v = & $Arm 'GET' $path $null
    $tags = [ordered]@{}
    $cur = Get-PimCtField $v 'tags'
    if ($cur -is [System.Collections.IDictionary]) { foreach ($k in $cur.Keys) { $tags["$k"] = "$($cur[$k])" } }
    elseif ($null -ne $cur) { foreach ($pp in $cur.PSObject.Properties) { $tags[$pp.Name] = "$($pp.Value)" } }
    $has = $tags.Contains($tn)
    if (-not $On -and -not $has) { return @{ ok = $true; changed = $false; detail = 'no removal record on the vault' } }
    # the value is NOT a bare ISO time: a JSON reader turns one into a local [datetime] and the read-back would never match
    if ($On) { $tags[$tn] = 'removed-' + $NowUtc.ToUniversalTime().ToString('yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $tags.Remove($tn) }
    [void](& $Arm 'PATCH' $path @{ tags = $tags })
    $back = Get-PimCtField (& $Arm 'GET' $path $null) 'tags'
    $now = "$(Get-PimCtField $back $tn)".Trim()
    $ok = $(if ($On) { $now -ceq $tags[$tn] } else { -not $now })
    return @{ ok = [bool]$ok; changed = $true; detail = $(if (-not $ok) { "read back: the removal record ($tn) on the vault is not as written" } elseif ($On) { "the removal is recorded on the vault (tag $tn = $($tags[$tn])), read back -- the updater shows the layer as off" } else { "the earlier removal record ($tn) taken off the vault, read back" }) }
}

function Get-PimCtSecretPresence {
    <#
      The UPDATER's read of the secret: @{ exists; error }. Absent ONLY when the secret itself is not
      there (Get-PimCtSecretReadState; a missing vault is an error, never "no certificate"); any other error = exists $true + the error -- the caller then strips NOTHING and records
      the fact UNREADABLE with the reason.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId)
    try { return @{ exists = [bool](Test-PimCustomerTrustSecretExists -Arm $Arm -VaultId $VaultId); error = '' } }
    catch { return @{ exists = $true; error = ((("$($_.Exception.Message)" -split "`n")[0]) -replace '^(GET|PUT|POST|PATCH|DELETE) \S+ -> ', '').Trim() } }
}

function Get-PimCtSecretState {
    <#
      READ (ARM control plane, no secret value): 'enabled' | 'disabled' | 'absent'; throws when unreadable. 'disabled' =
      properties.attributes.enabled is false (what -Remove leaves, CT-REMOVE-DISABLES-1; the shared helper 1.0.5 reads it the
      same way: Get-CustomerTrustReadState 'disabled'). Only the flag is looked at -- never the value.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId)
    $sp = "$VaultId/secrets/$(Get-PimCustomerTrustSecretName)"
    $r = $null
    try { $r = & $Arm 'GET' "$sp`?api-version=$((Get-PimCtApi).kv)" $null }
    catch { if ((Get-PimCtSecretReadState -SecretPath $sp -Message "$($_.Exception.Message)").State -eq 'absent') { return 'absent' }; throw }
    if ($null -eq $r) { throw 'the read of the customer CA secret gave no answer' }   # never read as "not there"
    $en = Get-PimCtField (Get-PimCtField (Get-PimCtField $r 'properties') 'attributes') 'enabled'
    if ($null -ne $en -and "$en" -eq 'False') { return 'disabled' }
    return 'enabled'
}

function Test-PimCustomerTrustSecretExists {
    <#
      READ (ARM control plane, no secret value): does the install vault hold the secret, ENABLED? $true / $false; throws when
      unreadable. A DISABLED secret (-Remove, CT-REMOVE-DISABLES-1) = NOT set: never carried, never "set" (a Key Vault reference
      to a disabled secret stops the app / job from starting).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId)
    return ((Get-PimCtSecretState -Arm $Arm -VaultId $VaultId) -eq 'enabled')
}

function Read-PimCtAssignments {
    <# READ. The role assignments at the vault (atScope(): its own + inherited) and, when the secret exists, at the secret. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId, [bool]$SecretExists = $false)
    $q = "/providers/Microsoft.Authorization/roleAssignments?api-version=$((Get-PimCtApi).auth)&`$filter=atScope()"
    $a = @(Get-PimCtList -Seam $Arm -Path "$VaultId$q")
    if ($SecretExists) { $a += @(Get-PimCtList -Seam $Arm -Path "$VaultId/secrets/$(Get-PimCustomerTrustSecretName)$q") }
    return @($a)
}

function Invoke-PimCustomerTrustInstall {
    <#
      The run of tools/setup/Set-PimCustomerTrustCa.ps1. -Pem (Add) is the text of the customer's file; -Remove takes the
      layer off. -WhatIf: everything is READ and the plan is printed; nothing is written.
      Add:    Test-CustomerTrustPem (any error = REFUSED, each error said, nothing written) -> the plan -> the NORMALISED PEM
              into the vault secret (read back) -> every 'add' app / job written and read back.
      The secret is written over ARM and disabled over ARM: no step needs the vault's data plane (point 16; 2026-12-13, EPS:
      -Remove needs no data-plane probe any more). CT-NO-RECOVER-1: a secret found soft-deleted is NEVER recovered -- Add
              stops with CT-SCRIPT-RECOVER before anything is written (no recover call).
      Remove: every app / job that carries any part of it -> Remove, read back; ONLY when all of them are clean are PIM's
              one-secret read rights taken off, then the vault secret DISABLED (never deleted) and read back, and only THEN
              the removal marker written and read back (the one order for every product, framework 2026-12-13: a failed
              disable leaves no marker -- never half a removal).
      Returns @{ ok; whatIf; exit (0 done / 1 not done); lines[ @{ level = info|plan|changed|warn|error; text } ]; rows;
                 results; certs; weak (Get-PimCtWeakRoots: the roots accepted with a weaker key); stopCode ('' | 'CT-SCRIPT-RECOVER') }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Kv,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$VaultName = '',
          [AllowEmptyString()][string]$Pem = '', [switch]$Remove, [switch]$WhatIfOnly, [scriptblock]$Sleep, [datetime]$NowUtc = [datetime]::UtcNow)
    $L = New-Object System.Collections.Generic.List[object]
    $say = { param($lv, $t) $L.Add([pscustomobject]@{ level = $lv; text = "$t" }) }
    $res = @{ ok = $false; whatIf = [bool]$WhatIfOnly; exit = 1; lines = $L; rows = @(); results = @(); certs = @(); weak = @() }
    $action = if ($Remove) { 'Remove' } else { 'Add' }
    $K = Get-CustomerTrustConstant
    & $say 'info' "shared helper customer-trust $($K.Version) (PIM is built on $(Get-PimCustomerTrustPinnedVersion))"
    $norm = ''
    if ($action -eq 'Add') {
        $t = Test-CustomerTrustPem -Pem $Pem -Now ([DateTimeOffset]$NowUtc)
        foreach ($c in @($t.Certs)) { & $say 'info' "certificate: $($c.Subject) | SHA-256 $($c.Thumbprint) | valid until $($c.NotAfter)" }
        $res.certs = @($t.Certs)
        if (-not $t.Ok) {
            foreach ($e in @($t.Errors)) { & $say 'error' "REFUSED: $e" }
            & $say 'error' 'The file was refused. Nothing was written.'
            return $res
        }
        $norm = "$($t.NormalizedPem)"
        # CUSTOMER-TRUST-LAYER-1 v7 point 4 (helper 1.0.6): a self-signed root CA with an RSA key of 1024..2047 bits is ACCEPTED
        # WITH A WARNING, the customer's responsibility -- each of the helper's Warnings[] as CT-SCRIPT-WEAK, word for word
        # (also in a preview); CT-SCRIPT-WEAK-END after the write. The install's updater audits it as accepted-weak.
        $res['weak'] = @(Get-PimCtWeakRoots -Pem $norm -NowUtc $NowUtc)
        foreach ($wl in @($t.Warnings)) { & $say 'warn' (Get-PimCtWeakText -Id 'CT-SCRIPT-WEAK' -Warning "$wl") }
    }
    $inst = Read-PimCtInstall -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $vault = Get-PimCtVaultChoice -Vaults @($inst.vaults) -VaultName $VaultName
    if (-not $vault.ok) { & $say 'error' "NOT DONE: $($vault.reason). Nothing was written."; return $res }
    & $say 'info' "the install's own Key Vault: $($vault.name) (secret $($K.SecretName))"
    $res['stopCode'] = ''
    # 'enabled' | 'disabled' (an earlier -Remove) | 'absent'; only an ENABLED secret is "set" (CT-REMOVE-DISABLES-1)
    $secretState = Get-PimCtSecretState -Arm $Arm -VaultId $vault.id
    $exists = ($secretState -eq 'enabled')
    & $say 'info' "the secret $($K.SecretName) is $(switch ($secretState) { 'enabled' { 'set' } 'disabled' { 'not set (disabled)' } default { 'not set' } }) now"
    # CUSTOMER-TRUST-LAYER-1 point 16 + 2026-12-13 (EPS): Add writes the secret over ARM and -Remove DISABLES it over ARM -- both
    # reach a private vault from outside its network, so no step probes the vault's data plane any more (CT-NO-RECOVER-1).
    $asg = @(Read-PimCtAssignments -Arm $Arm -VaultId $vault.id -SecretExists ($secretState -ne 'absent'))
    $rows = @(Get-PimCustomerTrustPlan -Install $inst -Assignments $asg -Action $action -VaultName $vault.name)
    $res.rows = $rows
    foreach ($r in $rows) {
        $verb = switch ($r.state) { 'add' { 'add the layer to' } 'kept' { 'keep (already on)' } 'add-value' { 'add the layer as a value to' } 'grant-add' { 'give the one-secret read right and add the layer to' } 'blocked' { 'NOT add to' } 'remove' { 'remove the layer from' } default { 'leave' } }
        & $say $(if ($r.state -eq 'blocked') { 'warn' } else { 'plan' }) ("{0} {1} {2} -- {3}" -f $verb, $r.kind, $r.name, $r.reason)
    }
    $grantRows = @($rows | Where-Object { $_.state -eq 'grant-add' -or ($_.PSObject.Properties['needsGrant'] -and $_.needsGrant) })
    if ($WhatIfOnly) {
        if ($action -eq 'Add') { & $say 'plan' "What if: write the checked certificate(s) ($(@($res.certs).Count)) to the secret $($K.SecretName) in $($vault.name) and read it back" }
        foreach ($r in $grantRows) { & $say 'plan' "What if: give $($r.identityName) Key Vault Secrets User on the one secret $($K.SecretName) (never the vault), then read it back$(if (-not (Test-PimCtItemReadApproved)) { " -- NOT now: $(Get-PimCtItemReadWaitText)" })" }
        foreach ($r in @($rows | Where-Object { $_.state -in @('add', 'grant-add', 'remove') })) { & $say 'plan' "What if: $(if ($action -eq 'Add') { 'add the secret reference, the volume /mnt/customer-trust and SSL_CERT_DIR / NODE_EXTRA_CA_CERTS to' } else { 'take the secret reference, the volume and the two settings off' }) $($r.kind) $($r.name), then read it back" }
        foreach ($r in @($rows | Where-Object { $_.state -eq 'add-value' })) { & $say 'plan' "What if: set the certificate as a value, the volume /mnt/customer-trust and SSL_CERT_DIR / NODE_EXTRA_CA_CERTS on $($r.kind) $($r.name), then read it back (SHA-256)" }
        if ($action -eq 'Remove') { & $say 'plan' "What if: remove the read rights PIM's identities hold on the one secret $($K.SecretName), then read it back" }
        # framework shared text CT-SCRIPT-WHATIF-DELETE (2026-12-11), word for word
        if ($action -eq 'Remove' -and $exists) { & $say 'plan' "What if: disable the secret $($K.SecretName) once every app and job is clean, then read it back" }
        if ($action -eq 'Remove') { & $say 'plan' "What if: record the removal on $($vault.name) (tag $(Get-PimCtRemovedTagName)) so PIM shows the layer as off, then read it back" }
        if ($action -eq 'Add' -and $vault.removedMarker) { & $say 'plan' "What if: take the earlier removal record ($(Get-PimCtRemovedTagName)) off $($vault.name), then read it back" }
        & $say 'info' 'Preview only: nothing was changed.'
        $res.ok = $true; $res.exit = 0
        return $res
    }
    $results = New-Object System.Collections.Generic.List[object]
    if ($action -eq 'Add') {
        if (-not @($rows | Where-Object { $_.state -in @('add', 'kept', 'add-value', 'grant-add') }).Count) {
            & $say 'error' 'NOT DONE: this install has no PIM app or job the layer could reach. Nothing was written.'
            return $res
        }
        # the one-secret read right waits for the owner's decision -- refused at the grant step, BEFORE
        # anything is written (no secret, no right, no app / job change)
        if ($grantRows.Count -and -not (Test-PimCtItemReadApproved)) {
            foreach ($r in $grantRows) { & $say 'error' ("REFUSED: {0} {1} needs Key Vault Secrets User on the one secret {2} -- {3}." -f $r.kind, $r.name, $K.SecretName, (Get-PimCtItemReadWaitText)) }
            & $say 'error' 'NOT DONE: nothing was written.'
            return $res
        }
        $w = Set-PimCustomerTrustSecret -Arm $Arm -VaultId $vault.id -Kv $Kv -VaultUri $vault.uri -Pem $norm -Sleep $Sleep
        if (-not $w.ok) {
            $norm = $null
            # CT-NO-RECOVER-1: a soft-deleted secret = the shared text CT-SCRIPT-RECOVER as it stands (no recover was made)
            if ("$($w.code)" -eq 'CT-SCRIPT-RECOVER') { $res.stopCode = 'CT-SCRIPT-RECOVER'; & $say 'error' "$($w.detail)" }
            else { & $say 'error' "NOT DONE: the secret: $($w.detail)" }
            return $res
        }
        & $say 'changed' "the secret: $($w.detail)"
        $granted = 0
        foreach ($r in $grantRows) {
            $g = $null
            try { $g = Add-PimCtItemRead -Arm $Arm -VaultId $vault.id -SubscriptionId $SubscriptionId -Row $r } catch { $g = @{ ok = $false; created = $false; detail = "the right could not be given: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            if ($g.created) { $granted++ }
            & $say $(if ($g.ok) { 'changed' } else { 'error' }) ("{0} {1}: {2}" -f $r.kind, $r.name, $g.detail)
            if (-not $g.ok -and $r.state -eq 'grant-add') { $r.state = 'blocked'; $results.Add(@{ name = $r.name; ok = $false; changed = $false; mounted = $false; detail = $g.detail }) }
            elseif (-not $g.ok) { $results.Add(@{ name = $r.name; ok = $false; changed = $false; mounted = $false; detail = $g.detail }) }
        }
        if ($granted) { & $say 'info' 'waiting 60 seconds for the new read right(s) to reach Key Vault'; if ($Sleep) { & $Sleep 60 } else { Start-Sleep -Seconds 60 } }
        foreach ($r in @($rows | Where-Object { $_.state -in @('add', 'grant-add') })) {
            $o = $null
            try { $o = Invoke-PimCustomerTrustResourceWrite -Arm $Arm -Row $r -Action 'Add' -SecretUrl (Get-PimCustomerTrustSecretUrl -VaultName $vault.name) -VaultName $vault.name -Sleep $Sleep }
            catch { $o = @{ name = $r.name; ok = $false; changed = $false; mounted = $false; detail = "the write failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            $results.Add($o)
            & $say $(if ($o.ok) { 'changed' } else { 'error' }) ("{0} {1}: {2}" -f $r.kind, $r.name, $o.detail)
        }
        foreach ($r in @($rows | Where-Object { $_.state -eq 'add-value' })) {
            $o = $null
            try { $o = Set-PimTrustWebValue -Arm $Arm -Row $r -Pem $norm -VaultName $vault.name -Sleep $Sleep }
            catch { $o = @{ name = $r.name; ok = $false; changed = $false; mounted = $false; detail = "the write failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            $results.Add($o)
            & $say $(if ($o.ok) { 'changed' } else { 'error' }) ("{0} {1}: {2}" -f $r.kind, $r.name, $o.detail)
        }
        $norm = $null
        foreach ($r in @($rows | Where-Object { $_.state -eq 'kept' })) { & $say 'info' ("{0} {1}: already on (kept)" -f $r.kind, $r.name) }
        # set up again = the earlier audited removal record no longer applies
        if ($vault.removedMarker) {
            $mk = $null
            try { $mk = Set-PimCtRemovedMarker -Arm $Arm -VaultId $vault.id -On $false } catch { $mk = @{ ok = $false; detail = "the earlier removal record could not be taken off: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            & $say $(if ($mk.ok) { 'changed' } else { 'error' }) "the removal record: $($mk.detail)"
            if (-not $mk.ok) { $results.Add(@{ name = 'removal record'; ok = $false; detail = $mk.detail }) }
        }
    } else {
        foreach ($r in @($rows | Where-Object { $_.state -eq 'remove' })) {
            $o = $null
            try { $o = Invoke-PimCustomerTrustResourceWrite -Arm $Arm -Row $r -Action 'Remove' -Sleep $Sleep }
            catch { $o = @{ name = $r.name; ok = $false; changed = $false; mounted = $false; detail = "the write failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            $results.Add($o)
            & $say $(if ($o.ok) { 'changed' } else { 'error' }) ("{0} {1}: {2}" -f $r.kind, $r.name, $o.detail)
        }
        if (@($results | Where-Object { -not $_.ok }).Count) {
            # framework shared text CT-SCRIPT-KEPT (2026-12-11), word for word
            & $say 'error' "NOT DONE: the secret $($K.SecretName) is kept, because an app or job still carries the layer (disabling it would stop that app's next start). Run -Remove again."
            $res.results = @($results.ToArray()); return $res
        }
        # the one-secret read rights of PIM's OWN identities are removed ALWAYS -- also when the
        # secret is already gone; another principal's assignment at that item is never touched
        $ir = $null
        $pids = @($rows | ForEach-Object { "$($_.principalId)" } | Where-Object { $_.Trim() } | Sort-Object -Unique)
        try { $ir = Remove-PimCtItemReads -Arm $Arm -VaultId $vault.id -PrincipalIds $pids } catch { $ir = @{ ok = $false; detail = "the read rights could not be removed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
        & $say $(if ($ir.ok) { 'changed' } else { 'error' }) "the one-secret read rights: $($ir.detail)"
        if (-not $ir.ok) { $results.Add(@{ name = 'read rights'; ok = $false; detail = $ir.detail }); $res.results = @($results.ToArray()); return $res }
        # CT-NO-RECOVER-1 / framework 2026-12-13, ONE order for every product: DISABLE the secret (never delete it) and read it
        # back FIRST; only a disable read back as disabled lets the removal marker be written. A failed disable stops here: no
        # marker (marker + an enabled secret would be no removal -- the updater would carry the layer again).
        if ($exists) {
            $d = $null
            try { $d = Disable-PimCustomerTrustSecret -Arm $Arm -VaultId $vault.id } catch { $d = @{ ok = $false; detail = "the disable failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            & $say $(if ($d.ok) { 'changed' } else { 'error' }) "the secret: $($d.detail)"
            if (-not $d.ok) { $results.Add(@{ name = 'secret'; ok = $false; detail = $d.detail }); $res.results = @($results.ToArray()); return $res }
        } else { & $say 'info' "the secret $($K.SecretName) was not set$(if ($secretState -eq 'disabled') { ' (already disabled)' }) -- nothing to disable" }
        # the AUDITED removal record the updater reads -- the install's next fact is "off" (readable), the "deleted
        # outside setup" record is cleared and its warning closes. Written only AFTER the disable was read back (above).
        $mk = $null
        try { $mk = Set-PimCtRemovedMarker -Arm $Arm -VaultId $vault.id -On $true -NowUtc $NowUtc } catch { $mk = @{ ok = $false; detail = "the removal could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0])" } }
        & $say $(if ($mk.ok) { 'changed' } else { 'error' }) "the removal record: $($mk.detail)"
        if (-not $mk.ok) { $results.Add(@{ name = 'removal record'; ok = $false; detail = $mk.detail }) }
    }
    $res.results = @($results.ToArray())
    $failed = @($results | Where-Object { -not $_.ok })
    $res.ok = ($failed.Count -eq 0)
    $res.exit = $(if ($res.ok) { 0 } else { 1 })
    # CUSTOMER-TRUST-LAYER-1 v7 point 4: the written bundle holds a root accepted with a weaker key -- CT-SCRIPT-WEAK-END, word for word
    if ($action -eq 'Add' -and $res.ok -and @($res['weak']).Count) { & $say 'warn' (Get-PimCtWeakText -Id 'CT-SCRIPT-WEAK-END') }
    return $res
}

function Add-PimCustomerTrustToBody {
    <#
      PURE. Setup writes some jobs from code with a FULL body (configuration + template built in memory). When the resource
      as it is now (-Current, its ARM properties) carries the layer AND the install vault has the secret (-SecretExists), the
      SAME layer (its own Key Vault reference: URL + identity) is put into -Properties (the body's properties) before the
      write -- so the write never drops it. -SecretsSent: the body carries configuration.secrets (else the existing secrets
      stay on the resource and only the template part is added). Not set / not carried = -Properties unchanged.
      Returns @{ properties; carried; reason }.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Properties, [AllowNull()][object]$Current, [bool]$SecretExists, [string]$VaultName = '')
    $K = Get-CustomerTrustConstant
    $out = @{ properties = $Properties; carried = $false; reason = '' }
    if (-not $SecretExists) { $out.reason = 'the install vault has no customer CA secret -- nothing added'; return $out }
    $cur = ConvertTo-PimCtHashtable $Current
    $ref = if ($cur) { @(@($cur['configuration'].secrets) | Where-Object { $_ -and "$($_['name'])" -eq $K.SecretName -and "$($_['keyVaultUrl'])".Trim() })[0] } else { $null }
    if (-not $ref -or -not (Test-CustomerTrustMounted -Properties $cur)) { $out.reason = 'the resource does not carry the layer now -- the keep step adds it where its identity may read the secret'; return $out }
    $vn = "$VaultName".Trim(); if (-not $vn -and "$($ref['keyVaultUrl'])" -match '^https://([a-z0-9-]{3,24})\.vault\.azure\.net/') { $vn = $Matches[1] }
    $sentSecrets = ($Properties.Contains('configuration') -and $Properties['configuration'] -is [System.Collections.IDictionary] -and $Properties['configuration'].Contains('secrets'))
    $u = Update-CustomerTrustTemplate -Properties $Properties -Action Add -KeyVaultSecretUrl "$($ref['keyVaultUrl'])" -Identity "$($ref['identity'])" -ExpectedVaultName $vn
    $p = $u.Properties
    if (-not $sentSecrets -and $p['configuration'] -is [System.Collections.IDictionary]) { $p['configuration'].Remove('secrets') }
    $out.properties = $p; $out.carried = $true; $out.reason = 'the layer this resource carries is kept in the write'
    return $out
}

function Invoke-PimCustomerTrustKeep {
    <#
      Setup / deploy re-run (CUSTOMER-TRUST-LAYER-1 point 2): when the install vault HAS the secret, every PIM job the run wrote
      (-Only; empty = all) gets the layer back (Add is idempotent: 'kept' when it is on); a job whose identity cannot read the
      secret yet is first given Key Vault Secrets User on that ONE secret (Add-PimCtItemRead; a NEW RIGHT, owner-approved
      1b081f4f, 2026-12-09). The internet-facing apps are left to the updater (value route). When the vault does NOT have it, NOTHING is
      added or granted. Never removes. -WhatIfOnly reads only.
      Returns @{ set; lines[]; results[] }. Never throws (a failure is a line).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowEmptyString()][string]$VaultName = '', [AllowEmptyCollection()][string[]]$Only = @(), [switch]$WhatIfOnly, [scriptblock]$Sleep)
    $out = @{ set = $false; lines = (New-Object System.Collections.Generic.List[string]); results = @() }
    try {
        $inst = Read-PimCtInstall -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $vault = Get-PimCtVaultChoice -Vaults @($inst.vaults) -VaultName $VaultName
        if (-not $vault.ok) { $out.lines.Add("customer CA layer: not checked -- $($vault.reason)"); return $out }
        if (-not (Test-PimCustomerTrustSecretExists -Arm $Arm -VaultId $vault.id)) { $out.lines.Add('customer CA layer: not set (no secret in the install vault) -- nothing added'); return $out }
        $out.set = $true
        $asg = @(Read-PimCtAssignments -Arm $Arm -VaultId $vault.id -SecretExists $true)
        $rows = @(Get-PimCustomerTrustPlan -Install $inst -Assignments $asg -Action 'Add' -Only $Only -VaultName $vault.name)
        $res = New-Object System.Collections.Generic.List[object]
        foreach ($r in $rows) {
            if ($r.state -eq 'skipped') { continue }
            if ($r.state -eq 'blocked') { $out.lines.Add("customer CA layer: $($r.name) not added -- $($r.reason)"); continue }
            if ($r.state -eq 'kept') { $out.lines.Add("customer CA layer: $($r.name) kept"); continue }
            # the value route (internet-facing apps): the updater keeps / refreshes it on its next run (it reads the vault secret)
            if ($r.state -eq 'add-value') {
                # the updater job (value route) still needs its own one-secret read to refresh the values at run time
                if ($r.PSObject.Properties['needsGrant'] -and $r.needsGrant -and -not $WhatIfOnly) {
                    if (-not (Test-PimCtItemReadApproved)) { $out.lines.Add("customer CA layer: $($r.name) cannot read the vault bundle -- $(Get-PimCtItemReadWaitText)") }
                    else {
                        $g = $null
                        try { $g = Add-PimCtItemRead -Arm $Arm -VaultId $vault.id -SubscriptionId $SubscriptionId -Row $r } catch { $g = @{ ok = $false; created = $false; detail = "the right could not be given: $((("$($_.Exception.Message)") -split "`n")[0])" } }
                        $out.lines.Add("customer CA layer: $($r.name) -- $($g.detail)")
                    }
                }
                $out.lines.Add("customer CA layer: $($r.name) is kept by the updater's next run (value route)"); continue
            }
            if ($WhatIfOnly) { $out.lines.Add("customer CA layer: What if: put it back on $($r.name)"); continue }
            if ($r.state -eq 'grant-add') {
                # the one-secret read right waits for the owner's decision -- the keep step grants NOTHING then
                if (-not (Test-PimCtItemReadApproved)) { $out.lines.Add("customer CA layer: $($r.name) not added -- $(Get-PimCtItemReadWaitText)"); continue }
                $g = $null
                try { $g = Add-PimCtItemRead -Arm $Arm -VaultId $vault.id -SubscriptionId $SubscriptionId -Row $r } catch { $g = @{ ok = $false; created = $false; detail = "the right could not be given: $((("$($_.Exception.Message)") -split "`n")[0])" } }
                $out.lines.Add("customer CA layer: $($r.name) -- $($g.detail)")
                if (-not $g.ok) { continue }
                if ($g.created) { if ($Sleep) { & $Sleep 60 } else { Start-Sleep -Seconds 60 } }
            }
            $o = $null
            try { $o = Invoke-PimCustomerTrustResourceWrite -Arm $Arm -Row $r -Action 'Add' -SecretUrl (Get-PimCustomerTrustSecretUrl -VaultName $vault.name) -VaultName $vault.name -Sleep $Sleep }
            catch { $o = @{ name = $r.name; ok = $false; detail = "the write failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            $res.Add($o)
            $out.lines.Add("customer CA layer: $($r.name) $(if ($o.ok) { 'put back' } else { 'NOT put back' }) -- $($o.detail)")
        }
        $out.results = @($res.ToArray())
    } catch { $out.lines.Add("customer CA layer: not checked -- $((("$($_.Exception.Message)") -split "`n")[0])") }
    return $out
}

function Save-PimCustomerTrustFact {
    <#
      The updater (every run; reporting only): the fact { enabled; certs; notMounted; invalidBlocks; readUtc } from the
      shared helper's Get-CustomerTrustHeartbeat -> pim.Settings 'CustomerTrustState', written when it changed or is 6 h old.
      The PEM: -ReadPem { } (the vault bundle through the updater's own one-secret read) -- used in memory only, never stored or
      printed. -SecretExists: from ARM ($false = not set -> enabled false).
      the secret EXISTS but the bundle could NOT be read (-ReadError) = the fact is recorded as
      UNREADABLE with the reason, NEVER the old green: enabled true, the last known certificates (their expiry stays watched),
      every PIM app / job listed as not checked (notMounted), unreadable + unreadableReason (local only; the heartbeat field
      carries the agreed keys). Resources: every PIM app / job (Name, Properties). Returns @{ written; reason }.
    #>
    param([bool]$SecretExists, [scriptblock]$ReadPem, [AllowEmptyCollection()][object[]]$Resources = @(), [scriptblock]$GetSetting, [scriptblock]$SetSetting, [datetime]$NowUtc = [datetime]::UtcNow,
          # the value-route resources PIM's own check (Test-PimTrustWebValue: value + SHA-256 + structure) found mounted; the
          # helper's check expects a Key Vault reference, so these are handed to it in the reference shape
          [AllowEmptyCollection()][string[]]$ValueMounted = @(), [AllowEmptyString()][string]$ReadError = '',
          # the apps / jobs Sync-PimCustomerTrustValueRoute took the layer off because the secret was deleted
          # OUTSIDE setup -- recorded as removedOutside (+ the names), never a plain "off"; it stays until the layer is set up again
          [AllowEmptyCollection()][string[]]$RemovedOutside = @(),
          # the audited removal record on the vault (Get-PimCtVaultChoice .removedMarker). Set + the secret absent = the
          # layer is off by Set-PimCustomerTrustCa.ps1 -Remove -> the "deleted outside setup" record is CLEARED (a plain, readable off)
          [AllowEmptyString()][string]$RemovalMarker = '',
          # CUSTOMER-TRUST-LAYER-1 v7 point 4: { param($Record) } -- PIM's audit trail (the updater: Write-PimSqlAuditEvent). Called
          # ONCE per root newly accepted with a weaker key (not weak in the previous fact): Record = @{ action; target; after; result }
          [scriptblock]$Audit)
    if (-not $SetSetting) { return @{ written = $false; reason = 'no store' } }
    $prev = $null
    if ($GetSetting) { try { $prev = ConvertTo-PimCustomerTrustFact -Fact (& $GetSetting (Get-PimCustomerTrustStateSettingName)) } catch { $prev = $null } }
    $pem = ''
    if ($SecretExists) {
        if (-not "$ReadError".Trim()) { try { $pem = "$(& $ReadPem)" } catch { $pem = ''; $ReadError = "$($_.Exception.Message)" } }
        if (-not $pem.Trim()) {
            $why = ("$ReadError" -replace '[\r\n\t]+', ' ').Trim(); if (-not $why) { $why = 'the vault secret could not be read' }
            $names = @(@($Resources | Where-Object { $_ } | ForEach-Object { "$(Get-PimCtField $_ 'name')".ToLowerInvariant() }) | Sort-Object -Unique | Select-Object -First 40)
            $uf = [ordered]@{ enabled = $true; certs = [object[]]@($(if ($prev -and $prev.enabled) { @($prev.certs) } else { @() })); notMounted = [string[]]$names
                              invalidBlocks = $(if ($prev) { [int]$prev.invalidBlocks } else { 0 }); readUtc = (Format-PimCtUtc $NowUtc); unreadable = $true; unreadableReason = $why }
            & $SetSetting (Get-PimCustomerTrustStateSettingName) ([pscustomobject]$uf | ConvertTo-Json -Depth 6 -Compress)
            return @{ written = $true; reason = "recorded as UNREADABLE: the customer CA secret is set but could not be read ($why) -- nothing was changed" }
        }
    }
    $res = @(foreach ($r in @($Resources | Where-Object { $_ })) {
        $nm = "$(Get-PimCtField $r 'name')".ToLowerInvariant(); $pp = ConvertTo-PimCtHashtable (Get-PimCtField $r 'properties')
        if ($pp -and @($ValueMounted | Where-Object { "$_" -ieq $nm }).Count) { $pp = ConvertTo-PimCtShapeAsReference -Properties $pp }
        @{ Name = $nm; Properties = $pp; Route = 'Env' } })
    $hb = Get-CustomerTrustHeartbeat -Pem $pem -Resources $res -Now ([DateTimeOffset]$NowUtc)
    $weakRoots = @(); try { $weakRoots = @(Get-PimCtWeakRoots -Pem $pem -NowUtc $NowUtc -AllowExpired) } catch { $weakRoots = @() }
    $pem = $null
    # v7 point 4: each root the helper accepted with a weaker key carries its key size in the LOCAL fact (the GUI's CT-GUI-WEAK)
    if ($hb -and @($weakRoots).Count) {
        foreach ($hc in @($hb.certs)) {
            $wr = @($weakRoots | Where-Object { "$($_.thumbprint)" -eq "$(Get-PimCtField $hc 'thumbprint')" } | Select-Object -First 1)
            if ($wr.Count -and $hc -is [System.Collections.IDictionary]) { $hc['weakBits'] = [int]$wr[0].bits }
        }
    }
    $fact = ConvertTo-PimCustomerTrustFact -Fact $hb
    if ($null -eq $fact) { return @{ written = $false; reason = 'not recorded: the value is not the agreed shape' } }
    # v7 point 4 -- THE AUDIT: a root newly accepted with a weaker key (not weak in the previous fact) is recorded once in PIM's
    # audit trail as accepted-weak: subject, SHA-256 thumbprint, key size, the customer's responsibility. A failed write is said.
    $auditNote = ''
    $prevWeak = @(if ($prev -and $prev.enabled) { @($prev.certs) | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('weakBits') } | ForEach-Object { "$($_.thumbprint)" } })
    foreach ($fc in @($fact.certs | Where-Object { $_.Contains('weakBits') -and $prevWeak -notcontains "$($_.thumbprint)" })) {
        $rec = @{ action = (Get-PimCtWeakAuditAction); target = "customer CA certificate $($fc.subject)"; result = 'accepted-weak'
                  after = [ordered]@{ subject = "$($fc.subject)"; thumbprint = "$($fc.thumbprint)"; keyType = 'RSA'; keyBits = [int]$fc.weakBits; notAfter = "$($fc.notAfter)"
                                      acceptedAs = "the customer's responsibility" } }
        if (-not $Audit) { $auditNote += "; accepted-weak root $($fc.subject) ($($fc.weakBits)-bit) NOT audited: no audit trail in this run"; continue }
        try { & $Audit $rec; $auditNote += "; audited: accepted-weak root $($fc.subject) ($($fc.weakBits)-bit RSA, the customer's responsibility)" }
        catch { $auditNote += "; accepted-weak root $($fc.subject) NOT audited: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    if (-not $SecretExists -and "$RemovalMarker".Trim()) { $RemovedOutside = @(); $prev = $(if ($prev -and $prev.Contains('removedOutside')) { $null } else { $prev }) }
    if (-not $SecretExists) {
        $ro = @(@($RemovedOutside) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
        if ($prev -and $prev.Contains('removedOutside')) { $ro = @(@($prev.removedNames) + $ro) }
        if ($ro.Count -or ($prev -and $prev.Contains('removedOutside'))) { $fact['removedOutside'] = $true; $fact['removedNames'] = [string[]]@($ro | Sort-Object -Unique | Select-Object -First 40) }
    }
    if ($prev) {
        $a = [ordered]@{}; foreach ($k in $fact.Keys) { if ($k -ne 'readUtc') { $a[$k] = $fact[$k] } }
        $b = [ordered]@{}; foreach ($k in $prev.Keys) { if ($k -ne 'readUtc') { $b[$k] = $prev[$k] } }
        $age = ($NowUtc.ToUniversalTime() - (ConvertTo-PimCtUtc $prev.readUtc)).TotalMinutes
        if (($a | ConvertTo-Json -Depth 6 -Compress) -ceq ($b | ConvertTo-Json -Depth 6 -Compress) -and $age -lt 360) { return @{ written = $false; reason = 'unchanged' } }
    }
    & $SetSetting (Get-PimCustomerTrustStateSettingName) ([pscustomobject]$fact | ConvertTo-Json -Depth 6 -Compress)
    return @{ written = $true; reason = $(if ($fact.enabled) { "recorded: $(@($fact.certs).Count) certificate(s), not mounted on $(@($fact.notMounted).Count)$auditNote" } elseif ($fact.Contains('removedOutside')) { "recorded: DELETED OUTSIDE SETUP -- the layer was taken off $(@($fact.removedNames) -join ', ') so they start" } else { 'recorded: not set' }) }
}

function Sync-PimCustomerTrustValueRoute {
    <#
      The UPDATER, every run: the VALUE-route resources (the Manager, the request app, the updater job itself) follow the vault.
        -SecretExists + -Pem read:  each carries the value with the vault bundle's SHA-256 and the whole layer -- written only
                                    when it differs (a renewed certificate refreshes every one of them), read back
        -SecretExists, NO -Pem:     the bundle could not be read this run (-ReadError) -- NOTHING is changed anywhere, one line
                                    (a failed / denied read never strips the layer)
        secret ABSENT (ARM says):   EVERY PIM app / job that still carries any part of it (the value route AND the Key Vault
                                    reference of the engine / downlink / publish / dbinit / as-built jobs, which would not
                                    start) has it taken off with the same Remove path, read back:
                                    the secret was deleted OUTSIDE setup (-Remove cleans every app / job first); those names
                                    are returned in removedOutside[] so the fact is not a plain "off"
      -Install: Read-PimCtInstall. Returns @{ lines[]; mounted[] (names value-mounted now); unreadable; removedOutside[] }.
      Never throws; never prints the PEM.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][hashtable]$Install, [Parameter(Mandatory)][bool]$SecretExists,
          [AllowEmptyString()][string]$Pem = '', [AllowEmptyString()][string]$VaultName = '', [AllowEmptyString()][string]$ReadError = '', [scriptblock]$Sleep,
          # the install vault's id -- when the secret was deleted outside setup, it is said that PIM's own read rights on it stay
          [AllowEmptyString()][string]$VaultId = '')
    $out = @{ lines = (New-Object System.Collections.Generic.List[string]); mounted = (New-Object System.Collections.Generic.List[string]); unreadable = $false
              removedOutside = (New-Object System.Collections.Generic.List[string]) }
    $K = Get-CustomerTrustConstant
    if ($SecretExists -and -not "$Pem".Trim()) {
        $out.unreadable = $true
        $out.lines.Add("customer CA layer: the vault secret is set but could not be read this run ($((("$ReadError" -split "`n")[0]).Trim())) -- nothing was changed")
        return $out
    }
    foreach ($pair in @(@('app', @($Install.apps)), @('job', @($Install.jobs)))) {
        foreach ($a in @($pair[1] | Where-Object { $_ })) {
            $idn = Get-PimCtResourceIdentity -Resource $a
            if (-not $idn.role) { continue }   # not PIM's: never touched
            if ($SecretExists -and @(Get-PimCtValueRouteRoles) -notcontains $idn.role) { continue }
            $row = [pscustomobject]@{ kind = $pair[0]; name = "$(Get-PimCtField $a 'name')"; id = "$(Get-PimCtField $a 'id')"; role = $idn.role; identityName = $idn.name; identityId = $idn.id; principalId = $idn.principalId; state = ''; reason = '' }
            try {
                if ($SecretExists) {
                    if (-not "$VaultName".Trim()) { $out.lines.Add("customer CA layer: $($row.name) not checked -- no install vault"); continue }
                    $o = Set-PimTrustWebValue -Arm $Arm -Row $row -Pem $Pem -VaultName $VaultName -Sleep $Sleep
                    if ($o.mounted) { $out.mounted.Add($row.name.ToLowerInvariant()) }
                    if ($o.changed -or -not $o.ok) { $out.lines.Add("customer CA layer: $($row.name) $(if ($o.ok) { 'set / refreshed as a value' } else { 'NOT set' }) -- $($o.detail)") }
                } else {
                    $pp = ConvertTo-PimCtHashtable (Get-PimCtField $a 'properties')
                    $has = [bool]($pp -and (@(@($pp['configuration'].secrets) | Where-Object { $_ -and "$($_['name'])" -eq $K.SecretName }).Count -or @(@($pp['template'].volumes) | Where-Object { $_ -and "$($_['name'])" -eq $K.VolumeName }).Count))
                    if ($has) {
                        $out.removedOutside.Add($row.name.ToLowerInvariant())
                        $o = Invoke-PimCustomerTrustResourceWrite -Arm $Arm -Row $row -Action 'Remove' -Sleep $Sleep
                        $out.lines.Add("customer CA layer: $($row.name) $(if ($o.ok) { 'taken off -- the secret was deleted outside setup, so it starts again' } else { 'NOT taken off' }) -- $($o.detail)")
                    }
                }
            } catch { $out.lines.Add("customer CA layer: $($row.name) not checked -- $((("$($_.Exception.Message)") -split "`n")[0])") }
        }
    }
    # ORDER-ONLY-ADD (owner 2026-12-27, "no more removing of permissions as a start, only add"): PIM's read right on the deleted secret STAYS and is
    # only said. SUPERSEDED: "deleted outside setup = PIM's own one-secret read rights are removed too". A person's -Remove still takes them.
    if ($out.removedOutside.Count -and "$VaultId".Trim()) {
        $out.lines.Add("customer CA layer: PIM's read rights on the deleted secret stay as they are (PIM takes no right away by itself)")
    }
    return $out
}

function Add-PimCtLayerToJobWrite {
    <#
      a deploy script that writes a job / app with a FULL body built from code calls this BEFORE the
      write. -Properties: the body's properties. The resource AS IT IS NOW (ARM GET):
        no layer                      -> -Properties unchanged
        the layer, Key Vault route    -> the SAME reference (URL + identity) carried into -Properties (Add-PimCustomerTrustToBody)
        the layer, VALUE route        -> its current value (listSecrets, in memory only) carried through Set-PimTrustWebValue
      A body without configuration.secrets (a PATCH) leaves the resource's secrets as they are; only the template part is added.
      Anything that cannot be carried (the vault secret gone, the value unreadable, a write that would drop it) THROWS "REFUSED:
      ... Nothing was written." -- the caller must not write. Returns the properties to write.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$Name, [ValidateSet('job', 'app')][string]$Kind = 'job', [Parameter(Mandatory)][System.Collections.IDictionary]$Properties,
          [AllowEmptyString()][string]$VaultName = '')
    $K = Get-CustomerTrustConstant
    $type = if ($Kind -eq 'app') { 'containerApps' } else { 'jobs' }
    $id = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/$type/$Name"
    $cur = Invoke-PimCtGet -Seam $Arm -Path "$id`?api-version=$((Get-PimCtApi).aca)"
    if ($null -eq $cur -or -not (Test-PimCtLayerPresent -Resource $cur)) { return $Properties }
    $fail = { param($why) throw "REFUSED: the customer CA layer is set up on $Name and could not be kept in this write ($why). Nothing was written." }
    $inst = Read-PimCtInstall -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $vault = Get-PimCtVaultChoice -Vaults @($inst.vaults) -VaultName $VaultName
    if (-not $vault.ok) { & $fail $vault.reason }
    if (-not (Test-PimCustomerTrustSecretExists -Arm $Arm -VaultId $vault.id)) { & $fail "the vault secret $($K.SecretName) is gone or disabled -- run Set-PimCustomerTrustCa.ps1 -Remove first" }
    $cp = ConvertTo-PimCtHashtable (Get-PimCtField $cur 'properties')
    $entry = @(@($cp['configuration'].secrets) | Where-Object { $_ -and "$($_['name'])" -eq $K.SecretName })[0]
    if ($entry -and -not "$($entry['keyVaultUrl'])".Trim()) {
        $vals = Get-PimCtSecretValues -Arm $Arm -ResourceId $id
        $v = "$($vals[$K.SecretName])"; $vals = $null
        if (-not $v.Trim()) { & $fail 'its certificate value could not be read' }
        $sent = ($Properties.Contains('configuration') -and $Properties['configuration'] -is [System.Collections.IDictionary] -and $Properties['configuration'].Contains('secrets'))
        $np = $null
        try { $np = Set-PimTrustWebValue -Properties $Properties -Pem $v -VaultName $vault.name } catch { $v = $null; & $fail "its certificate value is refused by the check: $((("$($_.Exception.Message)") -split "`n")[0])" }
        $v = $null
        # a body without a secrets list (a PATCH) leaves the resource's secrets -- the value among them -- as they are
        if (-not $sent -and $np['configuration'] -is [System.Collections.IDictionary]) { $np['configuration'].Remove('secrets') }
        return $np
    }
    $r = Add-PimCustomerTrustToBody -Properties $Properties -Current $cur.properties -SecretExists $true -VaultName $vault.name
    if (-not $r.carried) { & $fail $r.reason }
    return $r.properties
}
