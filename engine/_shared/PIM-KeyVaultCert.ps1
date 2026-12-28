<#
.SYNOPSIS
    PIM4EntraPS -- DATA-PIM-008 (a): the deploy identity's certificate lives in Key Vault with a NON-EXPORTABLE key, and
    its client assertion is signed through the Key Vault 'sign' operation. No private key is ever written to, or read
    from, a file. REST / .NET only, no PowerShell module (machine rule 3). PS 5.1-safe.

.DESCRIPTION
    Same pattern as the baseline signer (engine/msp/PIM-BaselinePublish.ps1, Invoke-PimBaselineKeyVaultSign): the
    SHA-256 digest is computed HERE, Key Vault signs it RS256 (RSASSA-PKCS1-v1_5), and the signature is VERIFIED locally
    against the certificate's own public key before it is used. Duplicated (not dot-sourced) on purpose: the setup layer
    does not load the MSP publish code, and isolation beats DRY in this repo.

      Test-PimKvCertificateId              PURE. https://<vault>.vault.azure.net/certificates/<name>[/<version>]
      New-PimKvDeployCertificatePolicy     PURE. The certificate policy: RSA 2048, key_props.exportable = FALSE.
      Get-PimKvCertificateProblem          PURE. '' or the reason a certificate bundle is REFUSED (exportable, no key, ...).
      New-PimKvJwtSigningInput             PURE. The JWT header.claims a client assertion signs (x5t from the certificate).
      Get-PimKvCertificate                 GET the certificate; refused unless the key is non-exportable.
      Invoke-PimKvSignDigest               POST <kid>/sign RS256 over a digest; left-pads to the modulus length.
      New-PimKvClientAssertion             the RS256 client assertion, signed by Key Vault, verified locally.
      Get-PimClientKvCertToken             the app-only token for that assertion (what PIM-Rest calls for a 'kvcert' identity).
      New-PimKvDeployCertificate           create (or reuse) the deploy certificate in a vault -- non-exportable, read back.
      Register-PimKvCertificateThumbprint  map a certificate thumbprint to its Key Vault certificate id for this process AND
                                           its child processes (env PIM_KV_CERT_MAP: ids only, never key material), so every
                                           call site that names the deploy identity by THUMBPRINT signs through Key Vault.
      Resolve-PimKvCertificateForThumbprint  that map, read back.
      Test-PimTextHoldsPrivateKey          PURE. Does a PEM text carry a private key block? (a legacy deploy PEM)

    WHO CALLS KEY VAULT. The sign call cannot run as the deploy identity itself (that is the token being made). It runs as
    the SETUP session's own identity, the one that created the certificate: a managed identity in a job, else the Invardia
    Support app's REST session for the tenant, else the signed-in person's token source, else a handed-over vault token
    (PIM_HANDOFF_TOKENS), else -- only at an interactive console -- the person's browser sign-in. It needs 'sign' on the
    key (Key Vault Crypto User) and 'get' on the certificate; nothing else. Get-PimKvSignerToken never goes through the
    deploy identity's own credential (no recursion), and a token for another tenant is refused (SEC-12).

    TEST SEAMS: $global:PIM_KvRestStub = { param($Method, $Uri, $Body) <parsed JSON> } replaces every Key Vault call;
    $global:PIM_KvSignerTokenProvider = { param($Audience, $TenantId) <token> } replaces the signer sign-in;
    $global:PIM_KvTokenPostStub = { param($TokenUrl, $Body) <@{ access_token; expires_in }> } replaces the token POST.
#>
#Requires -Version 5.1

Set-StrictMode -Off

$script:PimKvApi = '7.4'
$script:PimKvCertIdPattern = '^https://[A-Za-z0-9-]{3,24}\.vault\.(azure\.net|azure\.cn|usgovcloudapi\.net|microsoftazure\.de)/certificates/[A-Za-z0-9-]{1,127}(/[0-9a-fA-F]{32})?$'
$script:PimKvKeyIdPattern = '^https://[A-Za-z0-9-]{3,24}\.vault\.(azure\.net|azure\.cn|usgovcloudapi\.net|microsoftazure\.de)/keys/[A-Za-z0-9-]{1,127}/[0-9a-fA-F]{32}$'

function Get-PimKvApiVersion { return '7.4' }   # LITERAL (child-scope safe)

function ConvertTo-PimKvB64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    return ([Convert]::ToBase64String($Bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-PimKvB64Url {
    param([Parameter(Mandatory)][string]$Value)
    $s = "$Value".Trim().Replace('-', '+').Replace('_', '/')
    while ($s.Length % 4) { $s += '=' }
    return [Convert]::FromBase64String($s)
}

function Test-PimKvCertificateId {
    <# PURE. Is -Id a Key Vault CERTIFICATE id (versioned or not)? Never a key id, a secret id, a query or a fragment. #>
    param([AllowEmptyString()][string]$Id)
    $v = "$Id".Trim().TrimEnd('/')
    return [bool]($v -match '^https://[A-Za-z0-9-]{3,24}\.vault\.(azure\.net|azure\.cn|usgovcloudapi\.net|microsoftazure\.de)/certificates/[A-Za-z0-9-]{1,127}(/[0-9a-fA-F]{32})?$' -and $v -notmatch '[?#]')
}

function Get-PimKvCertificateVersionless {
    <# PURE. The versionless certificate id (https://<vault>/certificates/<name>) of a certificate id. #>
    param([Parameter(Mandatory)][string]$Id)
    $v = "$Id".Trim().TrimEnd('/')
    return ($v -replace '/[0-9a-fA-F]{32}$', '')
}

function Test-PimTextHoldsPrivateKey {
    <# PURE. True when the text carries a PEM private key block (PKCS#8, RSA, EC or encrypted). #>
    param([AllowEmptyString()][string]$Text)
    return [bool]("$Text" -match '-----BEGIN [A-Z ]*PRIVATE KEY-----')
}

function New-PimKvDeployCertificatePolicy {
    <#
      PURE. The Key Vault certificate policy of the deploy identity's certificate. The KEY IS NOT EXPORTABLE
      (key_props.exportable = $false): the private key is created inside the vault and never leaves it. RSA 2048, a new key
      on every renewal (reuse_key $false), self-issued, digitalSignature only.
    #>
    param([Parameter(Mandatory)][string]$Subject, [int]$ValidityMonths = 24)
    if ("$Subject" -notmatch '^CN=') { throw "New-PimKvDeployCertificatePolicy: the subject must start with CN= (got '$Subject')" }
    $m = [Math]::Max(1, [Math]::Min(36, $ValidityMonths))
    return @{
        key_props    = @{ exportable = $false; kty = 'RSA'; key_size = 2048; reuse_key = $false }
        secret_props = @{ contentType = 'application/x-pkcs12' }
        x509_props   = @{ subject = "$Subject"; validity_months = $m; key_usage = @('digitalSignature') }
        issuer       = @{ name = 'Self' }
    }
}

function Get-PimKvCertificateProblem {
    <#
      PURE. '' when a Key Vault certificate bundle is usable as the deploy identity's credential, else the reason it is
      REFUSED. Fail closed: the policy must SAY exportable = false -- a bundle without a policy, or with exportable true or
      absent, is refused. Also refused: no key id (kid), a kid that is not a versioned Key Vault key id, no certificate
      (cer), a key that is not RSA, a disabled or expired certificate.
    #>
    param([AllowNull()]$Bundle)
    if ($null -eq $Bundle) { return 'Key Vault returned no certificate' }
    $pol = $Bundle.policy
    if ($null -eq $pol -or $null -eq $pol.key_props) { return 'the certificate has no key policy -- its key cannot be shown to be non-exportable (REFUSED)' }
    $kp = $pol.key_props
    $hasExp = $false
    if ($kp -is [hashtable]) { $hasExp = $kp.ContainsKey('exportable') } else { $hasExp = [bool]$kp.PSObject.Properties['exportable'] }
    if (-not $hasExp) { return 'the certificate policy does not state exportable = false -- REFUSED (the private key must never leave the vault)' }
    if ($kp.exportable -ne $false -and "$($kp.exportable)" -ne 'False') { return 'the certificate key is EXPORTABLE -- REFUSED (the private key must never leave the vault)' }
    if ("$($kp.kty)".Trim() -and "$($kp.kty)" -notmatch '^RSA(-HSM)?$') { return "the certificate key is '$($kp.kty)' -- REFUSED (RSA or RSA-HSM only)" }
    if (-not ("$($Bundle.kid)".Trim() -match $script:PimKvKeyIdPattern -or "$($Bundle.kid)".Trim() -match '^https://[A-Za-z0-9-]{3,24}\.vault\.[a-z.]+/keys/[A-Za-z0-9-]{1,127}/[0-9a-fA-F]{32}$')) { return "the certificate's key id '$($Bundle.kid)' is not a versioned Key Vault key id" }
    if (-not "$($Bundle.cer)".Trim()) { return 'the certificate carries no public certificate (cer)' }
    $att = $Bundle.attributes
    if ($att) {
        if ($att.PSObject.Properties['enabled'] -and $att.enabled -eq $false) { return 'the certificate is disabled in Key Vault' }
        if ($att.PSObject.Properties['exp'] -and "$($att.exp)".Trim()) {
            try { if ([DateTimeOffset]::FromUnixTimeSeconds([long]$att.exp).UtcDateTime -le [datetime]::UtcNow) { return 'the certificate has expired' } } catch { }
        }
    }
    return ''
}

function New-PimKvJwtSigningInput {
    <#
      PURE. The 'header.claims' a client assertion signs, for -ClientId at -TenantId, x5t = base64url(SHA-1 of the DER
      certificate). -Now / -Jti are the test seams. Returns @{ signingInput; tokenUrl }.
    #>
    # -Thumbprint (40 hex = the SHA-1 of the certificate) instead of -CertificateDer: the MSP build's sign-only identity cannot
    # read the certificate from the vault, and x5t needs nothing else.
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$ClientId, [byte[]]$CertificateDer, [string]$Thumbprint,
          [Nullable[DateTimeOffset]]$Now, [string]$Jti)
    $tokenUrl = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
    $t = if ($null -ne $Now) { [DateTimeOffset]$Now } else { [DateTimeOffset]::UtcNow }
    $j = if ("$Jti".Trim()) { "$Jti".Trim() } else { [guid]::NewGuid().ToString() }
    if ($CertificateDer) {
        $sha1 = [System.Security.Cryptography.SHA1]::Create()
        try { $x5t = ConvertTo-PimKvB64Url -Bytes $sha1.ComputeHash($CertificateDer) } finally { $sha1.Dispose() }
    } else {
        $tp = ("$Thumbprint" -replace '\s', '').ToUpperInvariant()
        if ($tp -notmatch '^[0-9A-F]{40}$') { throw 'New-PimKvJwtSigningInput: give -CertificateDer or a 40-hex -Thumbprint' }
        $tb = New-Object byte[] 20; for ($i = 0; $i -lt 20; $i++) { $tb[$i] = [Convert]::ToByte($tp.Substring($i * 2, 2), 16) }
        $x5t = ConvertTo-PimKvB64Url -Bytes $tb
    }
    $header = [ordered]@{ alg = 'RS256'; typ = 'JWT'; x5t = $x5t } | ConvertTo-Json -Compress
    $claims = [ordered]@{ aud = $tokenUrl; iss = $ClientId; sub = $ClientId; jti = $j
                          nbf = $t.ToUnixTimeSeconds(); exp = $t.AddMinutes(10).ToUnixTimeSeconds() } | ConvertTo-Json -Compress
    $h = ConvertTo-PimKvB64Url -Bytes ([Text.Encoding]::UTF8.GetBytes($header))
    $c = ConvertTo-PimKvB64Url -Bytes ([Text.Encoding]::UTF8.GetBytes($claims))
    return @{ signingInput = "$h.$c"; tokenUrl = $tokenUrl }
}

function Get-PimKvSignerToken {
    <#
      A Key Vault data-plane token for the SETUP session's own identity (see WHO CALLS KEY VAULT above). Never the deploy
      identity's own credential. A token whose tid is not -TenantId is refused (SEC-12). Throws when there is no signer.
    #>
    param([string]$TenantId)
    $aud = 'https://vault.azure.net'
    $tid = "$TenantId".Trim().ToLowerInvariant()
    $tok = ''
    $src = ''
    if ($global:PIM_KvSignerTokenProvider -is [scriptblock]) {
        $tok = "$(& $global:PIM_KvSignerTokenProvider $aud $tid)"; $src = 'test seam'
    } elseif ("$env:PIM_KV_SIGNER" -eq 'managedIdentity') {
        # the MSP build (DATA-PIM-008): ONLY the host's managed identity id-pim-msp-build signs -- sign on the one key, nothing else. No fallback
        # to a person or a session: a failure here is an error.
        if (-not (Get-Command Get-PimManagedIdentityToken -ErrorAction SilentlyContinue)) { throw 'Key Vault sign: PIM_KV_SIGNER=managedIdentity, but PIM-Rest is not loaded' }
        $tok = "$((Get-PimManagedIdentityToken -Audience $aud).token)"; $src = 'the managed identity (sign only)'
        if (-not "$tok".Trim()) { throw 'Key Vault sign: the managed identity gave no token (PIM_KV_SIGNER=managedIdentity: no other signer is used)' }
    } elseif ("$env:IDENTITY_ENDPOINT".Trim() -and (Get-Command Get-PimManagedIdentityToken -ErrorAction SilentlyContinue)) {
        $tok = "$((Get-PimManagedIdentityToken -Audience $aud).token)"; $src = 'managed identity'
    }
    if (-not "$tok".Trim() -and $tid -and (Get-Command Get-PimSupportRestSession -ErrorAction SilentlyContinue) -and (Get-Command Get-PimClientSecretToken -ErrorAction SilentlyContinue)) {
        $sup = Get-PimSupportRestSession -TenantId $tid
        if ($sup) { $tok = "$((Get-PimClientSecretToken -TenantId $tid -ClientId $sup.appId -ClientSecret $sup.secret -Audience $aud).token)"; $src = 'the Invardia Support app session'; $sup = $null }
    }
    if (-not "$tok".Trim() -and ($global:PIM_TokenProvider -is [scriptblock])) {
        $pt = & $global:PIM_TokenProvider $aud $tid
        $tok = if ($pt -is [string]) { $pt } else { "$($pt.token)" }; $src = 'the signed-in session'
    }
    $hoRaw = "$env:PIM_HANDOFF_TOKENS"   # read ONCE (DATA-IN-SQL-1 counts environment reads)
    if (-not "$tok".Trim() -and $hoRaw.Trim()) {
        try {
            $ho = $hoRaw | ConvertFrom-Json
            foreach ($pp in $ho.PSObject.Properties) {
                if ("$($pp.Name)".TrimEnd('/').ToLowerInvariant() -ne $aud) { continue }
                $tok = if ($pp.Value -is [string]) { "$($pp.Value)" } elseif ($pp.Value -and $pp.Value.PSObject.Properties['access_token']) { "$($pp.Value.access_token)" } else { '' }
                $src = 'the handed-over session'
            }
        } catch { $tok = '' }
    }
    if (-not "$tok".Trim() -and (Get-Command Get-PimInteractiveToken -ErrorAction SilentlyContinue) -and (Get-Command Test-PimSetupInteractiveHost -ErrorAction SilentlyContinue) -and (Test-PimSetupInteractiveHost)) {
        $tok = "$((Get-PimInteractiveToken -Audience $aud -TenantId $tid).token)"; $src = 'the browser sign-in'
    }
    if (-not "$tok".Trim()) {
        throw ('Key Vault sign: no identity to call Key Vault with. The deploy certificate is signed by the setup session (a managed ' +
               'identity, the Invardia Support app session, or your own sign-in) -- none is available in this process.')
    }
    if ($tid -and (Get-Command Get-PimTokenTenantId -ErrorAction SilentlyContinue)) {
        $claimed = Get-PimTokenTenantId -Token $tok
        # SEC-12: a token for another tenant is never used
        if ($claimed -and $claimed -ne $tid) { throw "Key Vault sign: REFUSED a token from $src for tenant $claimed, not the requested $tid." }
    }
    return $tok
}

function Invoke-PimKvRest {
    <# One Key Vault data-plane call as the signer (Get-PimKvSignerToken). -Body is sent as JSON. Seam: $global:PIM_KvRestStub. #>
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, [object]$Body, [string]$TenantId)
    if ($global:PIM_KvRestStub -is [scriptblock]) { return (& $global:PIM_KvRestStub $Method $Uri $Body) }
    $tid = if ("$TenantId".Trim()) { "$TenantId".Trim() } elseif ("$($global:PIM_TenantId)".Trim()) { "$($global:PIM_TenantId)".Trim() } else { '' }
    $h = @{ Authorization = "Bearer $(Get-PimKvSignerToken -TenantId $tid)" }
    if ($null -eq $Body) { return (Invoke-RestMethod -Method $Method -Uri $Uri -Headers $h -TimeoutSec 60 -ErrorAction Stop) }
    $json = $Body | ConvertTo-Json -Depth 8 -Compress
    return (Invoke-RestMethod -Method $Method -Uri $Uri -Headers $h -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec 60 -ErrorAction Stop)
}

function Get-PimKvCertificate {
    <#
      GET the certificate -CertificateId (versioned or not) and return @{ id; kid; cerBytes; thumbprint; versionless }.
      REFUSED (throws) unless Get-PimKvCertificateProblem says ''. The kid must belong to the SAME vault and name.
    #>
    param([Parameter(Mandatory)][string]$CertificateId, [string]$TenantId)
    $id = "$CertificateId".Trim().TrimEnd('/')
    if (-not (Test-PimKvCertificateId -Id $id)) { throw "'$CertificateId' is not a Key Vault certificate id (https://<vault>.vault.azure.net/certificates/<name>[/<version>])" }
    $b = Invoke-PimKvRest -Method 'GET' -Uri ($id + '?api-version=' + (Get-PimKvApiVersion)) -TenantId $TenantId
    $why = Get-PimKvCertificateProblem -Bundle $b
    if ($why) { throw "Key Vault certificate ${id}: $why" }
    $vl = Get-PimKvCertificateVersionless -Id $id
    $expectKey = ($vl -replace '/certificates/', '/keys/')
    $kid = "$($b.kid)".Trim()
    if (-not $kid.StartsWith($expectKey + '/', [StringComparison]::OrdinalIgnoreCase)) { throw "Key Vault certificate ${id}: its key '$kid' is not the certificate's own key -- REFUSED" }
    $der = [Convert]::FromBase64String(("$($b.cer)" -replace '\s', ''))
    $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $der)
    return @{ id = "$($b.id)".Trim(); kid = $kid; cerBytes = $der; thumbprint = "$($x.Thumbprint)".ToUpperInvariant(); versionless = $vl; notAfter = $x.NotAfter.ToUniversalTime() }
}

function Invoke-PimKvSignDigest {
    <#
      POST <kid>/sign { alg RS256, value base64url(digest) } -> signature bytes, left-padded (I2OSP) to -ModulusBytes.
      Refused: a 'kid' in the answer that is not the key that was asked, an empty or over-long signature.
    #>
    # -ModulusBytes 0 (the sign-only MSP identity cannot read the key): the signature is taken at its own length, 256+ bytes.
    param([Parameter(Mandatory)][string]$Kid, [Parameter(Mandatory)][byte[]]$Digest, [int]$ModulusBytes = 0, [string]$TenantId)
    if ($Digest.Length -ne 32) { throw 'Invoke-PimKvSignDigest: RS256 signs a 32-byte SHA-256 digest' }
    $resp = Invoke-PimKvRest -Method 'POST' -Uri ("$Kid".TrimEnd('/') + '/sign?api-version=' + (Get-PimKvApiVersion)) -Body @{ alg = 'RS256'; value = (ConvertTo-PimKvB64Url -Bytes $Digest) } -TenantId $TenantId
    if ($null -eq $resp -or -not "$($resp.value)".Trim()) { throw 'Key Vault sign returned no signature' }
    # a VERSIONLESS -Kid (the MSP build, Invardia ruling 2026-12-23): Key Vault signs with the current version -- the answer must be a version OF THAT KEY
    $rk = "$($resp.kid)".Trim(); $ak = "$Kid".Trim().TrimEnd('/')
    if ($rk -and $rk -ne $ak -and -not ($ak -match '/keys/[A-Za-z0-9-]+$' -and $rk -match ('^' + [regex]::Escape($ak) + '/[0-9a-fA-F]{32}$'))) { throw "Key Vault signed with '$($resp.kid)', not '$Kid' -- REFUSED" }
    $sig = ConvertFrom-PimKvB64Url -Value "$($resp.value)"
    if ($ModulusBytes -le 0) {
        if ($sig.Length -lt 256) { throw "Key Vault signature is $($sig.Length) bytes -- REFUSED (RSA 2048 minimum)" }
        return , $sig
    }
    if ($sig.Length -gt $ModulusBytes) { throw "Key Vault signature is $($sig.Length) bytes for a $ModulusBytes-byte modulus -- REFUSED" }
    if ($sig.Length -lt $ModulusBytes) {
        $p = New-Object byte[] $ModulusBytes
        [Array]::Copy($sig, 0, $p, $ModulusBytes - $sig.Length, $sig.Length)
        $sig = $p
    }
    return , $sig
}

function New-PimKvClientAssertion {
    <#
      The RS256 client assertion for -ClientId, signed by the Key Vault certificate -CertificateId (no private key on this
      host). The signature is VERIFIED against the certificate's own public key before it is returned -- a signature that
      does not verify is never sent. -Now / -Jti: test seams.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][string]$CertificateId,
          [Nullable[DateTimeOffset]]$Now, [string]$Jti)
    $c = Get-PimKvCertificate -CertificateId $CertificateId -TenantId $TenantId
    $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$c.cerBytes)
    $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($x)
    if ($null -eq $pub) { throw "Key Vault certificate $CertificateId does not carry an RSA public key" }
    try {
        # the modulus length, never the key's KeySize property: on Linux PowerShell binds RSAOpenSsl's setter-only override ("write-only")
        $modBytes = [int]([byte[]]$pub.ExportParameters($false).Modulus).Length
        if ($modBytes * 8 -lt 2048) { throw "Key Vault certificate $CertificateId is $($modBytes * 8) bits -- REFUSED (2048 minimum)" }
        $si = New-PimKvJwtSigningInput -TenantId $TenantId -ClientId $ClientId -CertificateDer ([byte[]]$c.cerBytes) -Now $Now -Jti $Jti
        $data = [Text.Encoding]::UTF8.GetBytes($si.signingInput)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $digest = $sha.ComputeHash($data) } finally { $sha.Dispose() }
        $sig = Invoke-PimKvSignDigest -Kid $c.kid -Digest $digest -ModulusBytes $modBytes -TenantId $TenantId
        $ok = $pub.VerifyData($data, [byte[]]$sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if (-not $ok) { throw 'the Key Vault signature does NOT verify against the certificate''s public key -- the assertion is not sent' }
        return ($si.signingInput + '.' + (ConvertTo-PimKvB64Url -Bytes ([byte[]]$sig)))
    } finally { $pub.Dispose() }
}

function Get-PimClientKvCertToken {
    <#
      The app-only token for -ClientId at -TenantId, its assertion signed through Key Vault. Same answer shape as PIM-Rest's
      Get-PimClientCertToken: [pscustomobject]@{ token; expiresUtc }. Seam: $global:PIM_KvTokenPostStub.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][string]$CertificateId, [Parameter(Mandatory)][string]$Audience)
    $jwt = New-PimKvClientAssertion -TenantId $TenantId -ClientId $ClientId -CertificateId $CertificateId
    $tokenUrl = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
    $body = @{ grant_type = 'client_credentials'; client_id = $ClientId; scope = "$Audience/.default"
               client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'; client_assertion = $jwt }
    $r = if ($global:PIM_KvTokenPostStub -is [scriptblock]) { & $global:PIM_KvTokenPostStub $tokenUrl $body }
         else { Invoke-RestMethod -Method POST -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body $body -TimeoutSec 60 }
    $jwt = $null
    return [pscustomobject]@{ token = $r.access_token; expiresUtc = (Get-Date).ToUniversalTime().AddSeconds([int]$r.expires_in - 60) }
}

function New-PimKvDeployCertificate {
    <#
      Create -- or reuse -- the deploy certificate -Name in the vault -VaultUri, with a NON-EXPORTABLE key
      (New-PimKvDeployCertificatePolicy). Reused when it exists, passes Get-PimKvCertificateProblem and is valid for more
      than 30 days. An existing certificate of that name whose key IS exportable is REFUSED (never silently replaced: an
      operator decides). A new one is READ BACK after creation and checked again. Returns Get-PimKvCertificate's shape
      plus @{ created }.
    #>
    param([Parameter(Mandatory)][string]$VaultUri, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Subject,
          [int]$ValidityMonths = 24, [string]$TenantId, [int]$PollSeconds = 5, [int]$PollMax = 36)
    $v = "$VaultUri".Trim().TrimEnd('/')
    if ($Name -notmatch '^[A-Za-z0-9-]{1,127}$') { throw "Key Vault certificate name '$Name' is not valid (letters, digits, '-')" }
    $id = "$v/certificates/$Name"
    if (-not (Test-PimKvCertificateId -Id $id)) { throw "'$VaultUri' is not a Key Vault URI (https://<vault>.vault.azure.net)" }
    $existing = $null
    try { $existing = Invoke-PimKvRest -Method 'GET' -Uri ($id + '?api-version=' + (Get-PimKvApiVersion)) -TenantId $TenantId }
    catch { if ("$($_.Exception.Message)" -notmatch '(?i)\b404\b|NotFound|CertificateNotFound') { throw } ; $existing = $null }
    if ($existing) {
        $why = Get-PimKvCertificateProblem -Bundle $existing
        if ($why -match '(?i)EXPORTABLE|exportable = false|no key policy') { throw "Key Vault certificate ${id} already exists and $why. It is not replaced automatically -- remove it or name another certificate." }
        $fresh = $false
        if (-not $why) {
            try { $c0 = Get-PimKvCertificate -CertificateId $id -TenantId $TenantId; $fresh = ($c0.notAfter -gt [datetime]::UtcNow.AddDays(30)) } catch { $fresh = $false }
            if ($fresh) { $c0['created'] = $false; return $c0 }
        }
    }
    $policy = New-PimKvDeployCertificatePolicy -Subject $Subject -ValidityMonths $ValidityMonths
    $op = Invoke-PimKvRest -Method 'POST' -Uri ($id + '/create?api-version=' + (Get-PimKvApiVersion)) -Body @{ policy = $policy; attributes = @{ enabled = $true } } -TenantId $TenantId
    $status = "$($op.status)"
    for ($i = 0; $i -lt $PollMax -and $status -match '(?i)^inProgress$'; $i++) {
        if ($PollSeconds -gt 0) { Start-Sleep -Seconds $PollSeconds }
        $op = Invoke-PimKvRest -Method 'GET' -Uri ($id + '/pending?api-version=' + (Get-PimKvApiVersion)) -TenantId $TenantId
        $status = "$($op.status)"
    }
    if ($status -notmatch '(?i)^completed$') { throw "Key Vault did not complete the certificate $id (status '$status'$(if ($op.error) { ": $($op.error.message)" }))" }
    # READ BACK -- the policy the vault holds now, not the one sent.
    $c = Get-PimKvCertificate -CertificateId $id -TenantId $TenantId
    $c['created'] = $true
    return $c
}

function Register-PimKvCertificateThumbprint {
    <#
      Record that the certificate -Thumbprint lives in Key Vault as -CertificateId: in this process ($global:PIM_KvCertByThumbprint)
      and for its child processes (env PIM_KV_CERT_MAP = 'THUMB=id;...'). Ids only -- never key material.
    #>
    param([Parameter(Mandatory)][string]$Thumbprint, [Parameter(Mandatory)][string]$CertificateId)
    $t = ("$Thumbprint" -replace '\s', '').ToUpperInvariant()
    if ($t -notmatch '^[0-9A-F]{40}$') { throw "Register-PimKvCertificateThumbprint: '$Thumbprint' is not a 40-hex thumbprint" }
    $id = "$CertificateId".Trim().TrimEnd('/')
    if (-not (Test-PimKvCertificateId -Id $id) -and -not (Test-PimKvSignKeyId -Id $id)) { throw "Register-PimKvCertificateThumbprint: '$CertificateId' is not a Key Vault certificate id or a versioned key id" }
    if (-not ($global:PIM_KvCertByThumbprint -is [hashtable])) { $global:PIM_KvCertByThumbprint = @{} }
    $global:PIM_KvCertByThumbprint[$t] = $id
    $env:PIM_KV_CERT_MAP = (@($global:PIM_KvCertByThumbprint.Keys | Sort-Object | ForEach-Object { "$_=$($global:PIM_KvCertByThumbprint[$_])" }) -join ';')
}

function Resolve-PimKvCertificateForThumbprint {
    <# The Key Vault certificate id -- or the versioned KEY id of a sign-only identity (the MSP build) -- registered for -Thumbprint (this process, else env PIM_KV_CERT_MAP), or ''. Invalid entries are ignored. #>
    param([AllowEmptyString()][string]$Thumbprint)
    $t = ("$Thumbprint" -replace '\s', '').ToUpperInvariant()
    if ($t -notmatch '^[0-9A-F]{40}$') { return '' }
    if ($global:PIM_KvCertByThumbprint -is [hashtable] -and $global:PIM_KvCertByThumbprint.ContainsKey($t)) {
        $v = "$($global:PIM_KvCertByThumbprint[$t])"
        if ((Test-PimKvCertificateId -Id $v) -or (Test-PimKvSignKeyId -Id $v)) { return $v }
    }
    foreach ($pair in @("$env:PIM_KV_CERT_MAP" -split ';')) {
        $kv = "$pair".Split('=', 2)
        if ($kv.Count -ne 2) { continue }
        if ("$($kv[0])".Trim().ToUpperInvariant() -eq $t -and ((Test-PimKvCertificateId -Id "$($kv[1])".Trim()) -or (Test-PimKvSignKeyId -Id "$($kv[1])".Trim()))) { return "$($kv[1])".Trim() }
    }
    return ''
}

# ======================================================================================================================
# DATA-PIM-008 -- the MSP build: its managed identity id-pim-msp-build may ONLY sign with the deploy identity's key (no get, no export)
# ======================================================================================================================

function Test-PimKvSignKeyId {
    <# PURE. A Key Vault KEY id, versionless (https://<vault>.vault.azure.net/keys/<name>) or versioned (/<32 hex>) -- what a sign-only identity signs with. #>
    param([AllowEmptyString()][string]$Id)
    $v = "$Id".Trim().TrimEnd('/')
    return [bool]($v -match '^https://[A-Za-z0-9-]{3,24}\.vault\.(azure\.net|azure\.cn|usgovcloudapi\.net|microsoftazure\.de)/keys/[A-Za-z0-9-]{1,127}(/[0-9a-fA-F]{32})?$' -and $v -notmatch '[?#]')
}

function ConvertTo-PimKvVersionlessKeyId {
    <#
      PURE. Invardia ruling 2026-12-23: the MSP config names the deploy key VERSIONLESS, so a certificate renewal (a new key
      version) never breaks it. A versioned key id is normalised by dropping the version. @{ id; normalised (bool) }; throws
      when -Id is no Key Vault key id at all.
    #>
    param([AllowEmptyString()][string]$Id)
    $v = "$Id".Trim().TrimEnd('/')
    if (-not (Test-PimKvSignKeyId -Id $v)) { throw "'$Id' is not a Key Vault key id (https://<vault>.vault.azure.net/keys/<name>)" }
    $vl = $v -replace '/[0-9a-fA-F]{32}$', ''
    return @{ id = $vl; normalised = ($vl -ne $v) }
}

function New-PimKvKeyClientAssertion {
    <#
      The RS256 client assertion for -ClientId signed with the Key Vault KEY -KeyId through ONE call: POST <KeyId>/sign (the MSP
      build names it VERSIONLESS: Key Vault signs with the current version). Nothing is read from the vault (the identity has sign only): x5t comes from -Thumbprint, and Entra
      checks the signature against the certificate it holds for the application.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][string]$KeyId,
          [Parameter(Mandatory)][string]$Thumbprint, [Nullable[DateTimeOffset]]$Now, [string]$Jti)
    if (-not (Test-PimKvSignKeyId -Id $KeyId)) { throw "'$KeyId' is not a Key Vault key id (https://<vault>.vault.azure.net/keys/<name>)" }
    $si = New-PimKvJwtSigningInput -TenantId $TenantId -ClientId $ClientId -Thumbprint $Thumbprint -Now $Now -Jti $Jti
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($si.signingInput)) } finally { $sha.Dispose() }
    $sig = Invoke-PimKvSignDigest -Kid "$KeyId".Trim().TrimEnd('/') -Digest $digest -TenantId $TenantId
    return ($si.signingInput + '.' + (ConvertTo-PimKvB64Url -Bytes ([byte[]]$sig)))
}

function Get-PimClientKvKeyToken {
    <# The app-only token for -ClientId, its assertion signed by the sign-only Key Vault key -KeyId. Same answer shape as Get-PimClientKvCertToken. #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][string]$KeyId,
          [Parameter(Mandatory)][string]$Thumbprint, [Parameter(Mandatory)][string]$Audience)
    $jwt = New-PimKvKeyClientAssertion -TenantId $TenantId -ClientId $ClientId -KeyId $KeyId -Thumbprint $Thumbprint
    $tokenUrl = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
    $body = @{ grant_type = 'client_credentials'; client_id = $ClientId; scope = "$Audience/.default"
               client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'; client_assertion = $jwt }
    $r = if ($global:PIM_KvTokenPostStub -is [scriptblock]) { & $global:PIM_KvTokenPostStub $tokenUrl $body }
         else { Invoke-RestMethod -Method POST -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body $body -TimeoutSec 60 }
    $jwt = $null
    return [pscustomobject]@{ token = $r.access_token; expiresUtc = (Get-Date).ToUniversalTime().AddSeconds([int]$r.expires_in - 60) }
}

function Get-PimKvSignOnlyRoleName { param([Parameter(Mandatory)][string]$VaultName, [Parameter(Mandatory)][string]$KeyName) return "PIM Manager deploy key sign only - $VaultName/$KeyName" }

function Get-PimKvSignOnlyRoleText {
    <#
      PURE. NO-ROLE-DEF-1: PIM never makes a role definition. This is the ready text for the administrator of the managing company, who makes
      the role: its name, its ONE right (Microsoft.KeyVault/vaults/keys/sign/action) and where it may be used. Azure takes a management
      group, a subscription or a resource group there, never one key, so the text names the vault's resource group; PIM then assigns the
      role at the ONE key only. (Key Vault Crypto User would also read, change, back up, wrap, encrypt and decrypt -- too wide.)
    #>
    param([Parameter(Mandatory)][string]$RoleName, [Parameter(Mandatory)][string]$KeyScope)
    if ("$KeyScope" -notmatch '(?i)^(/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+)/providers/Microsoft\.KeyVault/vaults/[A-Za-z0-9-]{3,24}/keys/[A-Za-z0-9-]{1,127}$') {
        throw "Get-PimKvSignOnlyRoleText: '$KeyScope' is not ONE Key Vault key's resource id"
    }
    $rg = $Matches[1]
    $json = [ordered]@{ properties = [ordered]@{ roleName = $RoleName; description = 'Sign with one Key Vault key. No read, no change, no export.'; assignableScopes = @($rg)
                        permissions = @([ordered]@{ actions = @(); notActions = @(); dataActions = @('Microsoft.KeyVault/vaults/keys/sign/action'); notDataActions = @() }) } } | ConvertTo-Json -Depth 6
    return "An administrator of the managing company makes the role once: Azure portal, the resource group '$(($rg -split '/')[-1])', Access control (IAM), Add, Add custom role, Start from JSON, with this file:`n$json`nThen run this script again: it assigns the role at the one key $KeyScope."
}

function New-PimKvSignOnlyAccessPolicy {
    <# PURE. The access-policy form (a vault WITHOUT Azure RBAC): keys = sign ONLY -- no get, no list, no backup, no release. Vault-wide by design of access policies. #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$PrincipalId)
    return @{ properties = @{ accessPolicies = @(@{ tenantId = $TenantId; objectId = $PrincipalId
                                                     permissions = @{ keys = @('sign'); secrets = @(); certificates = @(); storage = @() } }) } }
}

function Grant-PimKvSignOnly {
    <#
      Grant -PrincipalId (the MSP build host's managed identity id-pim-msp-build) SIGN ONLY with the key -KeyName of the vault -VaultResourceId.
      Azure RBAC vault: LOOKS FOR the custom role of that exact name, checks that it carries exactly the one right, and assigns it AT THE KEY.
      PIM never makes the role (NO-ROLE-DEF-1): not there = DEPLOY-KEY-ROLE-MISSING, not that one right = DEPLOY-KEY-ROLE-DIFFERS, both with
      the ready text for the administrator (Get-PimKvSignOnlyRoleText); nothing is assigned.
      Access-policy vault: an access policy with keys = sign only (accessPolicies/add; other policies are kept).
      READ BACK: RBAC -- the assignment at the key scope exists and its role carries exactly the one sign data action;
      access policy -- the principal's key permissions are exactly 'sign'. Throws when the read-back differs.
      Uses PIM-ArmSetup (Invoke-PimSetupArm / New-PimArmRoleAssignment / Get-PimArmRoleAssignments). Returns @{ model; scope; roleName }.
    #>
    param([Parameter(Mandatory)][string]$VaultResourceId, [Parameter(Mandatory)][string]$KeyName, [Parameter(Mandatory)][string]$PrincipalId,
          [Parameter(Mandatory)][string]$TenantId)
    if ("$PrincipalId".Trim() -notmatch '^[0-9a-fA-F-]{36}$') { throw 'Grant-PimKvSignOnly: -PrincipalId must be the managed identity''s object id' }
    $vid = "$VaultResourceId".Trim().TrimEnd('/')
    $sub = ([regex]::Match($vid, '(?i)^/subscriptions/([0-9a-f-]{36})/')).Groups[1].Value
    if (-not $sub) { throw "Grant-PimKvSignOnly: '$VaultResourceId' is not a vault resource id" }
    $vault = Invoke-PimSetupArm -Path $vid -ApiVersion (Get-PimSetupApiVersion keyVault)
    $vaultName = "$($vault.name)"
    $authApi = Get-PimSetupApiVersion authorization
    if ([bool]$vault.properties.enableRbacAuthorization) {
        $scope = "$vid/keys/$KeyName"
        $roleName = Get-PimKvSignOnlyRoleName -VaultName $vaultName -KeyName $KeyName
        $f = [uri]::EscapeDataString("roleName eq '$($roleName.Replace("'", "''"))'")
        $have = @(@(Invoke-PimSetupArm -Path "$scope/providers/Microsoft.Authorization/roleDefinitions?`$filter=$f" -ApiVersion $authApi -All -ErrorAsNull) |
                  Where-Object { $_ -and "$($_.properties.type)" -eq 'CustomRole' -and "$($_.properties.roleName)" -eq $roleName }) | Select-Object -First 1
        if (-not $have) { throw "DEPLOY-KEY-ROLE-MISSING: the role '$roleName' is not there -- nothing assigned. $(Get-PimKvSignOnlyRoleText -RoleName $roleName -KeyScope $scope)" }
        $perm = @($have.properties.permissions)
        $da = @($perm | ForEach-Object { @($_.dataActions) } | Where-Object { $_ })
        $ac = @($perm | ForEach-Object { @($_.actions) } | Where-Object { $_ })
        if ($ac.Count -or ($da -join ',') -ne 'Microsoft.KeyVault/vaults/keys/sign/action') { throw "DEPLOY-KEY-ROLE-DIFFERS: the role '$roleName' is not sign-only ($(($ac + $da) -join ', ')) -- REFUSED, nothing assigned. Give it exactly this one right. $(Get-PimKvSignOnlyRoleText -RoleName $roleName -KeyScope $scope)" }
        $rdId = "/subscriptions/$sub/providers/Microsoft.Authorization/roleDefinitions/$($have.name)"
        $ok = $false
        for ($try = 1; $try -le 12 -and -not $ok; $try++) {
            $out = ''
            try { [void](New-PimArmRoleAssignment -Scope $scope -PrincipalId $PrincipalId -PrincipalType ServicePrincipal -Role $rdId -SubscriptionId $sub); $ok = $true; break } catch { $out = "$($_.Exception.Message)" }
            if ("$out" -notmatch '(?i)does not exist|RoleDefinitionDoesNotExist|not found|PrincipalNotFound') { throw "could not assign '$roleName': $out" }
            Start-Sleep -Seconds 15
        }
        if (-not $ok) { throw "the role '$roleName' could not be assigned within 3 minutes -- re-run (idempotent)" }
        $back = @(Get-PimArmRoleAssignments -Scope $scope -PrincipalId $PrincipalId -SubscriptionId $sub | Where-Object { (("$($_.roleDefinitionId)" -split '/')[-1]) -ieq "$($have.name)" -and "$($_.scope)".TrimEnd('/') -ieq $scope })
        if (-not $back.Count) { throw "read-back: the sign-only assignment at $scope is not there" }
        return @{ model = 'rbac'; scope = $scope; roleName = $roleName }
    }
    # access-policy vault: add (never replace) a policy with keys = sign only
    [void](Invoke-PimSetupArm -Method PUT -Path "$vid/accessPolicies/add" -Body (New-PimKvSignOnlyAccessPolicy -TenantId $TenantId -PrincipalId $PrincipalId) -ApiVersion (Get-PimSetupApiVersion keyVault))
    $v2 = Invoke-PimSetupArm -Path $vid -ApiVersion (Get-PimSetupApiVersion keyVault)
    $mine = @(@($v2.properties.accessPolicies) | Where-Object { "$($_.objectId)" -ieq "$PrincipalId".Trim() })
    $keys = @($mine | ForEach-Object { @($_.permissions.keys) } | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $other = @($mine | ForEach-Object { @($_.permissions.secrets) + @($_.permissions.certificates) + @($_.permissions.storage) } | Where-Object { $_ })
    if (($keys -join ',') -ne 'sign' -or $other.Count) { throw "read-back: the principal's access policy is not sign-only (keys: $($keys -join ', '); other: $($other -join ', ')) -- fix it by hand, a wider policy was there before" }
    return @{ model = 'accessPolicy'; scope = $vid; roleName = '' }
}
