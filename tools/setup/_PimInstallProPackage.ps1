<#
.SYNOPSIS
    PRO-PACKAGE-FROM-INVARDIA (2026-11-03; framework INSTALL-1 "github should be for community only" / "pro installs from
    invardia"): the Pro copy of
    Start-PimManagerInstall.ps1 takes the PIM Manager package from Invardia, never from GitHub.

.DESCRIPTION
    Loaded by Start-PimManagerInstall.ps1 (inlined into both published copies by Build-PimSupportScripts; only the Pro copy --
    $script:PimInstallChannel = 'pro' -- calls it; the Community copy takes its file from GitHub and Invardia's signature from Get-PimInstallCommunityChoice).

      1. SIGN-IN   the person's own browser sign-in (auth code + PKCE on the localhost loopback, the Azure CLI first-party
                   public client id over REST -- the same client PIM-Rest uses, so no module, no az, never device code), for
                   the TARGET tenant only, audience https://management.azure.com. The token's tid must be -TenantId.
      2. ASK       GET https://invardia.com/api/install/pim-manager/package?ring=<0-3>&tenantId=<guid>
                   Authorization: Bearer <that ARM token>. Invardia checks issuer, tid == tenantId, expiry, and audits it.
      3. VERIFY    the answer is the SAME signed manifest the ring serves the updater: RS256 over manifestB64 by a key in the
                   EMBEDDED trusted list (InvardiaUpdate.verify.ps1 -- Invardia's GET /api/updates/keys, embedded; a key
                   fetched at run time is never trusted), product pim-manager, kind code, THIS ring, a version, SHA-256, size.
      4. DOWNLOAD  the short-lived link into a NEW folder in the temp folder; the zip's size + SHA-256 must be the signed ones,
                   or the folder is removed and nothing runs.
    NO GitHub fallback: any failure is ONE calm line ("Invardia could not be reached" / "Invardia refused ...") and a non-zero
    exit. Nothing here writes outside the new temp folder; no token is printed, logged or written.

    !!! THE ANSWER'S SHAPE IS NOT FINAL. Invardia sends the exact fields and status codes when the route is live; until then
    ConvertFrom-PimInstallProPackageAnswer (below) reads the updater's manifest shape. It is the ONE place to change.
#>
#Requires -Version 5.1

. (Join-Path $PSScriptRoot '../../engine/_shared/InvardiaUpdate.verify.ps1')
. (Join-Path $PSScriptRoot '../../engine/_shared/PIM-CheckedRelease.ps1')   # FOLDER-CHECKED-1: the check of a release folder
. (Join-Path $PSScriptRoot '../../engine/_shared/PIM-InvardiaRetry.ps1')   # UPDATE-RETRY-AFTER-1: one implementation, the updater's
. (Join-Path $PSScriptRoot '_PimLoopbackAnswer.ps1')
. (Join-Path $PSScriptRoot '../../engine/_shared/PIM-InstallNames.ps1')   # 3.1.84: the updater job by every name it carries (pure; inlined)

$script:PimInstallProBaseUrl = 'https://invardia.com'
$script:PimInstallProProduct = 'pim-manager'
$script:PimInstallSupportMail = 'support@invardia.com'
$script:PimInstallArmAudience = 'https://management.azure.com'
# the Microsoft Azure CLI first-party public client APP ID, used over REST (not the az program) -- pre-authorised for ARM in
# every tenant; the same id PIM-Rest's browser sign-in uses (Get-PimInteractiveClientId)
$script:PimInstallSignInClientId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'
$script:PimInstallGuidRx = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

function Resolve-PimInstallPackageRing {
    <#
      PURE. INSTALL-1 point 4 + RING-AUTHORITY-1 (Invardia 2026-12-06): WHICH RING'S PACKAGE the Pro copy downloads.
        -Given      the -UpdateRing the person typed ('' = not given)                          -> that ring, source 'given'
        -RecordRing Invardia's recorded ring for this install (-1 = no answer / not available)   -> that ring, source 'record'
        -Job        @{ ok; ring ('' = no updater job: a NEW install); reason } -- the install's ca-pim-update PIM_UPDATE_RING
                    read through ARM with the same sign-in                                       -> that ring, source 'job'
        nothing recorded and no updater job                                                      -> 3, source 'new'
      A re-run is NEVER given ring 3's package by default: when the job could not be READ (403, 5xx, a value that is not a
      ring) the answer is ok = $false with one calm line asking for -UpdateRing -- never a guess.
      Returns @{ ok; ring; source; line; reason }.
    #>
    param([AllowEmptyString()][string]$Given = '', [int]$RecordRing = -1, [AllowNull()][object]$Job = $null)
    $g = "$Given".Trim()
    if ($g) {
        if ($g -notmatch '^[0-3]$') { return @{ ok = $false; ring = -1; source = ''; line = ''; reason = "-UpdateRing '$g' is not a ring" } }
        return @{ ok = $true; ring = [int]$g; source = 'given'; line = "Update ring $g (as given)"; reason = '' }
    }
    if ($RecordRing -ge 0 -and $RecordRing -le 3) { return @{ ok = $true; ring = $RecordRing; source = 'record'; line = "Update ring $RecordRing (this installation's ring, as Invardia records it)"; reason = '' } }
    if ($null -eq $Job -or -not $Job.ok) {
        $why = if ($null -ne $Job -and "$($Job.reason)".Trim()) { " ($("$($Job.reason)".Trim()))" } else { '' }
        return @{ ok = $false; ring = -1; source = ''; line = ''; reason = "this installation's update ring could not be read$why -- run the command again with -UpdateRing <the ring of this installation>, or check your access to its resource group" }
    }
    $jr = "$($Job.ring)".Trim()
    if (-not $jr) { return @{ ok = $true; ring = 3; source = 'new'; line = 'Update ring 3 (a new installation)'; reason = '' } }
    if ($jr -notmatch '^(?i)(ring)?([0-3])$') { return @{ ok = $false; ring = -1; source = ''; line = ''; reason = "this installation's updater carries the ring '$jr', which is not a ring -- run the command again with -UpdateRing <the ring of this installation>" } }
    $r = [int]$Matches[2]
    return @{ ok = $true; ring = $r; source = 'job'; line = "Update ring $r (this installation's own ring, kept)"; reason = '' }
}

function Get-PimInstallJobRing {
    <#
      The install's updater ring, read through ARM with the person's (or the Support app's) ARM token: GET the ca-pim-update
      job in the install's resource group and take PIM_UPDATE_RING from its container env. Seam -Http { param($Url, $Token) }
      -> @{ status; body; error } (default Invoke-PimInstallProHttp, a plain GET). Returns @{ ok; ring; reason }:
        200 with the value -> ring '<n>'; 200 without it, or 404 (no job / no resource group) -> ring '' (a NEW install);
        anything else -> ok = $false (never read as "new" -- a re-run is never moved to ring 3 by a failed read).
      -JobName '' (default) = EVERY name the updater carries at any install (Get-PimInstallNameCandidates -Role updater:
      ca-pim-update, then caj-pim-updater after JOB-RENAME / at a new install), in order: a 404 asks the next name, the first
      200 answers, any other status stops at once (ok = $false). Only when EVERY name is 404 is it a new install.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup = 'rg-pim', [AllowEmptyString()][string]$JobName = '',
          [Parameter(Mandatory)][string]$Token, [scriptblock]$Http)
    if (-not $Http) { $Http = { param($u, $k) Invoke-PimInstallProHttp -Url $u -Token $k } }
    $rg = if ("$ResourceGroup".Trim()) { "$ResourceGroup".Trim() } else { 'rg-pim' }
    $names = if ("$JobName".Trim()) { @("$JobName".Trim()) } else { @(Get-PimInstallNameCandidates -Role updater) }
    foreach ($jn in $names) {
        $url = "{0}/subscriptions/{1}/resourceGroups/{2}/providers/Microsoft.App/jobs/{3}?api-version=2025-01-01" -f $script:PimInstallArmAudience, "$SubscriptionId".Trim(), $rg, $jn
        $a = $null
        try { $a = & $Http $url $Token } catch { $a = @{ status = 0; body = $null; error = 'the request failed' } }
        $st = [int]$a.status
        if ($st -eq 404) { continue }
        if ($st -ne 200) { return @{ ok = $false; ring = ''; reason = $(if ($st) { "Azure answered HTTP $st for the updater job $jn in $rg" } else { "Azure could not be reached ($("$($a.error)".Trim()))" }) } }
        $val = ''
        foreach ($c in @($a.body.properties.template.containers)) { foreach ($e in @($c.env)) { if ("$($e.name)" -eq 'PIM_UPDATE_RING') { $val = "$($e.value)".Trim() } } }
        return @{ ok = $true; ring = $val; reason = '' }
    }
    return @{ ok = $true; ring = ''; reason = '' }
}

function Get-PimInstallProPackageUrl {
    <# PURE. The package route for -Ring and -TenantId (lower-cased). -Ring -1 = NO ring: Invardia serves the install's
       RECORDED ring (Invardia 1.0.1594, INSTALL-1 point 4 / RING-AUTHORITY-1) and names it in ring + ringSource. #>
    param([string]$BaseUrl = '', [Parameter(Mandatory)][ValidateRange(-1, 3)][int]$Ring, [Parameter(Mandatory)][string]$TenantId)
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:PimInstallProBaseUrl }
    if ($Ring -lt 0) { return ("{0}/api/install/{1}/package?tenantId={2}" -f $base, $script:PimInstallProProduct, "$TenantId".Trim().ToLowerInvariant()) }
    return ("{0}/api/install/{1}/package?ring={2}&tenantId={3}" -f $base, $script:PimInstallProProduct, $Ring, "$TenantId".Trim().ToLowerInvariant())
}

function ConvertFrom-PimInstallProPackageAnswer {
    <#
      THE ONE PLACE THAT KNOWS THE SHAPE OF INVARDIA'S ANSWER (PRO-PACKAGE-FROM-INVARDIA). FINAL shape from Invardia
      2026-11-03 (apps/front/src/installpackage.ts), tests/Test-PimGuidedInstall.ps1 PP* pin it:
        200  FLAT { product; version; sequence; ring; manifest; manifestB64; signature; keyId; downloadUrl; sha256; size } --
             the signature is over manifestB64's bytes with keyId's key (/api/updates/keys); the archive is then checked
             against the SIGNED manifest's sha256 + size (never the unsigned top-level copies). 'package' nesting still read.
        401 notSignedIn | 403 wrongTenant (the token's tid != tenantId) | 404 noEnvironment / nothingReleased / notFound |
        422 invalid | 503 notConfigured -- each { error; message }: the message is shown, the launcher exits 3.
      PURE. Returns @{ ok; response (the object Test-InvardiaManifest reads); refused (Invardia said no) ; reason (one calm
      sentence, never a token) }.
    #>
    param([int]$Status, [AllowNull()][object]$Body, [string]$ErrorText = '', [int]$Ring = 3)
    $g = { param($o, $n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { return $o[$n] }; $pp = $o.PSObject.Properties[$n]; if ($pp) { $pp.Value } }
    # Invardia's refusal is { error; message }: its plain message first, then the code (older answers: 'reason')
    $why = "$(& $g $Body 'message')".Trim(); if (-not $why) { $why = "$(& $g $Body 'reason')".Trim() }; if (-not $why) { $why = "$(& $g $Body 'error')".Trim() }
    if ($why.Length -gt 300) { $why = $why.Substring(0, 297) + '...' }
    $whyTxt = if ($why) { " ($why)" } else { '' }
    switch ($Status) {
        200 {
            $o = $Body
            if (-not "$(& $g $o 'manifestB64')".Trim() -and $null -ne (& $g $o 'package')) { $o = & $g $o 'package' }
            if (-not "$(& $g $o 'manifestB64')".Trim()) { return @{ ok = $false; refused = $false; response = $null; reason = 'Invardia answered, but without a signed package manifest' } }
            # Invardia 1.0.1594: ring = the ring served, ringSource = asked | record | new (-1 / '' when an older answer lacks them)
            $aRing = -1; $rv = "$(& $g $o 'ring')".Trim(); if (-not $rv) { $rv = "$(& $g $Body 'ring')".Trim() }; if ($rv -match '^[0-3]$') { $aRing = [int]$rv }
            $aSrc = "$(& $g $o 'ringSource')".Trim(); if (-not $aSrc) { $aSrc = "$(& $g $Body 'ringSource')".Trim() }
            return @{ ok = $true; refused = $false; response = [pscustomobject]@{ manifestB64 = "$(& $g $o 'manifestB64')"; signature = "$(& $g $o 'signature')"; keyId = "$(& $g $o 'keyId')"; downloadUrl = "$(& $g $o 'downloadUrl')" }; reason = ''; ring = $aRing; ringSource = $aSrc }
        }
        204 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia has no PIM Manager release for ring $Ring yet" } }
        401 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia refused the sign-in$whyTxt -- sign in with an administrator account of the tenant you install into" } }
        403 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia refused the download for this tenant$whyTxt -- sign in with an account of the tenant you install into (-TenantId)" } }
        404 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia has no PIM Manager package for this tenant and ring $Ring$whyTxt" } }
        422 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia could not use the request$whyTxt" } }
        503 { return @{ ok = $false; refused = $false; response = $null; reason = "Invardia's install service is not ready$whyTxt -- run the command again later" } }
        429 { return @{ ok = $false; refused = $true; response = $null; reason = 'Invardia asked to wait (rate limit) -- run the command again in a few minutes' } }
        0   { return @{ ok = $false; refused = $false; response = $null; reason = "Invardia could not be reached$(if ("$ErrorText".Trim()) { " ($("$ErrorText".Trim()))" })" } }
        default { return @{ ok = $false; refused = ($Status -ge 400 -and $Status -lt 500); response = $null; reason = "Invardia answered HTTP $Status$whyTxt" } }
    }
}

function Invoke-PimInstallProHttp {
    <# The real seam: one GET with the bearer token, 60 s, @{ status; body; error; retryAfter }. A non-2xx is a status, never a
       throw; the error text never carries the token; retryAfter = the Retry-After header as sent ('' = none). #>
    # -Token '' = asked without a sign-in (the free edition's channel)
    param([Parameter(Mandatory)][string]$Url, [AllowEmptyString()][string]$Token = '')
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.ServicePointManager]::SecurityProtocol } catch { }
    try {
        $h = @{ Accept = 'application/json'; 'User-Agent' = 'PIM-Manager-Installer' }; if ($Token) { $h['Authorization'] = "Bearer $Token" }
        $r = Invoke-WebRequest -Uri $Url -Method GET -Headers $h -TimeoutSec 60 -UseBasicParsing -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; error = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $b = $null; try { $t = "$($_.ErrorDetails.Message)".Trim(); if ($t.StartsWith('{')) { $b = $t | ConvertFrom-Json } } catch { $b = $null }
        $e = ((("$($_.Exception.Message)") -split "`n")[0]); if ($Token -and $e.Contains($Token)) { $e = 'the request failed' }
        $ra = ''; try { $ra = Get-PimInvardiaRetryAfterHeader -Response $_.Exception.Response } catch { $ra = '' }
        return @{ status = $code; body = $b; error = $e; retryAfter = $ra }
    }
}

function Invoke-PimInstallProAsk {
    <#
      UPDATE-RETRY-AFTER-1 for the installer. One call to Invardia (-Call { } -> @{ status; body; error; retryAfter }): on 503 /
      429 it waits the seconds the answer names (30 when it names none) and asks again, three attempts in all. Above 120 s, or a
      value that cannot be read = given up at once. -Once = one attempt. -Sleep { param($Seconds) } is the seam.
      Returns the last answer with giveUp ('' | 'attempts' | 'slow-down' | 'no-retry').
      The names are this function's own: the blocks run below Invoke-PimInvardiaRetry, which has a -Call and a -Sleep too.
    #>
    param([Parameter(Mandatory)][scriptblock]$Call, [scriptblock]$Sleep, [switch]$Once)
    $ipaCall = $Call; $ipaSleep = $Sleep
    $ipaWait = { param($ipaSec)
        Write-Host "Invardia is busy. Trying again in $ipaSec seconds."
        if ($ipaSleep) { $null = & $ipaSleep $ipaSec } else { Start-Sleep -Seconds $ipaSec } }
    $ipaR = Invoke-PimInvardiaRetry -Retry (-not $Once) -Sleep $ipaWait -What 'the install package' -Call { & $ipaCall }
    $ipaA = $ipaR.answer
    $ipaSt = 0; try { $ipaSt = [int](Get-PimInvardiaAnswerField $ipaA 'status') } catch { $ipaSt = 0 }
    return @{ status = $ipaSt; body = (Get-PimInvardiaAnswerField $ipaA 'body'); error = "$(Get-PimInvardiaAnswerField $ipaA 'error')"; giveUp = "$($ipaR.giveUp)"; attempts = [int]$ipaR.attempts }
}

function Get-PimInstallJwtClaims {
    # PURE. The payload claims of a JWT (claims read only, to ASSERT the tenant before it is used; the resource validates the token), or $null.
    param([string]$Token)
    try { $p = "$Token".Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; return ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json) } catch { return $null }
}

function Get-PimInstallSignInToken {
    <#
      The person's browser sign-in for the TARGET tenant: auth code + PKCE on the localhost loopback (IPv4 and, where the
      machine has it, IPv6 on the same port), the Azure CLI public client id over REST, -Audience (default ARM). An InPrivate
      Edge window when Edge is there (a saved profile account never signs in silently), else the default browser; the
      address is printed too. Never device code. Returns @{ token; expiresOn (epoch seconds) } in memory only; throws on a
      failed or timed-out sign-in, or a token for another tenant.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [string]$Audience = $script:PimInstallArmAudience)
    $tenant = "$TenantId".Trim().ToLowerInvariant()
    $rnd = New-Object byte[] 32; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rnd)
    $b64u = { param([byte[]]$B) [Convert]::ToBase64String($B).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $verifier = & $b64u $rnd
    $sha = [System.Security.Cryptography.SHA256]::Create(); try { $challenge = & $b64u ($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier))) } finally { $sha.Dispose() }
    $state = [guid]::NewGuid().ToString('N')
    $v4 = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0); $v4.Start()
    $listeners = @($v4)
    $port = ([System.Net.IPEndPoint]$v4.LocalEndpoint).Port
    if ([System.Net.Sockets.Socket]::OSSupportsIPv6) { try { $v6 = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::IPv6Loopback, $port); $v6.Start(); $listeners += $v6 } catch { } }
    $redirect = "http://localhost:$port/"
    $scope = "$("$Audience".TrimEnd('/'))/.default offline_access openid profile"
    $authUrl = "https://login.microsoftonline.com/$tenant/oauth2/v2.0/authorize?client_id=$($script:PimInstallSignInClientId)&response_type=code&response_mode=query" +
               "&redirect_uri=$([uri]::EscapeDataString($redirect))&scope=$([uri]::EscapeDataString($scope))&state=$state" +
               "&code_challenge=$challenge&code_challenge_method=S256&prompt=select_account"
    Write-Host "Sign in in the browser as an administrator of tenant $tenant (PIM Manager Pro is downloaded from Invardia for that tenant)." -ForegroundColor Yellow
    Write-Host "  If the browser opens in the wrong profile or account, open this address in the right one: $authUrl" -ForegroundColor DarkGray
    $query = $null
    try {
        $edge = @((Join-Path "${env:ProgramFiles(x86)}" 'Microsoft\Edge\Application\msedge.exe'), (Join-Path "$env:ProgramFiles" 'Microsoft\Edge\Application\msedge.exe')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
        if ("$env:PIM_SIGNIN_BROWSER".Trim() -ieq 'none') { }
        elseif ($edge) { Start-Process -FilePath $edge -ArgumentList @('--inprivate', '--new-window', $authUrl) -WhatIf:$false }
        else { try { Start-Process $authUrl -WhatIf:$false } catch { } }   # no browser here (Cloud Shell): the printed address
        $query = Wait-PimLoopbackAnswer -Listeners $listeners -Seconds 300 -TimeoutMessage 'the sign-in did not come back within 5 minutes'
    } finally { foreach ($l in $listeners) { try { $l.Stop() } catch { } } }
    $kv = @{}
    foreach ($pair in ("$query" -split '&')) { $k, $v = $pair -split '=', 2; $kv[$k] = if ($null -ne $v) { [uri]::UnescapeDataString(($v -replace '\+', ' ')) } else { '' } }
    if ($kv['error']) { throw "the sign-in failed: $($kv['error'])" }
    if ($kv['state'] -ne $state -or -not $kv['code']) { throw 'the sign-in answer was not this sign-in''s' }
    $r = Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$tenant/oauth2/v2.0/token" -ContentType 'application/x-www-form-urlencoded' -TimeoutSec 60 -Body @{
        client_id = $script:PimInstallSignInClientId; grant_type = 'authorization_code'; code = $kv['code']; redirect_uri = $redirect; code_verifier = $verifier; scope = $scope }
    $tok = "$($r.access_token)"
    $c = Get-PimInstallJwtClaims -Token $tok
    if (-not $c -or "$($c.tid)".Trim().ToLowerInvariant() -ne $tenant) { throw "you signed in to another tenant than $tenant -- sign in with an administrator account of $tenant" }
    $exp = [long]0; if (-not [long]::TryParse("$($c.exp)", [ref]$exp)) { $exp = [DateTimeOffset]::UtcNow.AddSeconds([int]$r.expires_in).ToUnixTimeSeconds() }
    return @{ token = $tok; expiresOn = $exp }
}

function Get-PimInstallEditionName {
    # PURE. 'pro' -> 'Pro', 'community' -> 'Community', anything else (a note of an older launcher) -> 'edition not recorded'
    param([string]$Channel)
    switch ("$Channel".Trim().ToLowerInvariant()) { 'pro' { 'Pro' } 'community' { 'Community' } default { '(edition not recorded)' } }
}

function Get-PimInstallResumeLine {
    <# PURE. Framework installer rule 12's ONE line when -Resume does NOT reuse the release downloaded before. #>
    param([string]$BeforeVersion, [string]$BeforeEdition, [string]$NowVersion, [string]$NowEdition)
    $bv = if ("$BeforeVersion".Trim()) { "$BeforeVersion".Trim().TrimStart('v') } else { '(version not recorded)' }
    $nv = if ("$NowVersion".Trim()) { "$NowVersion".Trim().TrimStart('v') } else { 'the current release' }
    return "Resume: the release downloaded before is $bv $(Get-PimInstallEditionName $BeforeEdition); this launcher installs $nv $(Get-PimInstallEditionName $NowEdition) - downloading it. The installation keeps its own progress, so it continues where it stopped."
}

function Get-PimInstallResumeChoice {
    <#
      FRAMEWORK INSTALLER RULE 12 (2026-11-04, "-Resume never reuses a different package"; PIM OPEN-24). PURE.
      On -Resume the launcher reuses the release folder it downloaded before ONLY when that folder is still there, really
      holds the version its note says, was downloaded by the SAME edition (the note's 'edition' = this copy's
      $script:PimInstallChannel; a note without one -- an older launcher -- is never trusted), and -- when the version this
      launcher installs now is known (-WantVersion: -Version, or the release GitHub / the ring serves now) -- is that
      version. Anything else: download afresh, say so in ONE line, and the installation continues from its OWN saved
      progress (its state folder), which the download never touches.
        -Note        the folder note (path, version, edition) or $null      -Tree        the release tree found in note.path, or ''
        -TreeVersion that tree's VERSION file ('' = none)                   -Channel     'community' | 'pro' (this copy)
        -WantVersion the version this launcher installs now ('' = not known yet: folderOk tells whether the folder is still a
                     candidate, and the caller asks again with the version once GitHub / the ring has named it)
        -Sha256 / -WantSha256  the SHA-256 of the file that folder came from, and the one Invardia signed: they must be the same
      Returns @{ reuse; folderOk; tree; version; edition; line } (line '' = nothing to say yet).
    #>
    param([AllowNull()][object]$Note, [string]$Tree = '', [string]$TreeVersion = '', [Parameter(Mandatory)][string]$Channel, [string]$WantVersion = '',
          [string]$Sha256 = '', [string]$WantSha256 = '')
    $norm = { param($v) "$v".Trim().TrimStart('v') }
    $ch = "$Channel".Trim().ToLowerInvariant()
    $prop = { param($o, $n) if ($null -eq $o) { return '' }; if ($o -is [System.Collections.IDictionary]) { return "$($o[$n])" }; $pp = $o.PSObject.Properties[$n]; if ($pp) { "$($pp.Value)" } else { '' } }
    $nVer = & $norm (& $prop $Note 'version')
    $nEd = (& $prop $Note 'edition').Trim().ToLowerInvariant()
    $res = @{ reuse = $false; folderOk = $false; tree = "$Tree"; version = $nVer; edition = $nEd; line = '' }
    if (-not $Note -or -not "$Tree".Trim()) {
        $res.line = 'Resume: the release folder of the first run is not there any more, so the release is downloaded again. The installation keeps its own progress, so it still continues where it stopped.'
        return $res
    }
    if ((& $norm $TreeVersion) -and $nVer -and (& $norm $TreeVersion) -ne $nVer) {
        $res.line = "Resume: the release folder of the first run holds $(& $norm $TreeVersion), not the $nVer it was downloaded as, so the release is downloaded again. The installation keeps its own progress, so it continues where it stopped."
        return $res
    }
    $res.folderOk = $true
    $want = & $norm $WantVersion
    if (-not $want) { return $res }   # the caller resolves the version this launcher installs now, then asks again
    if ($nEd -ne $ch -or -not $nVer -or $want -ne $nVer) {
        $res.line = Get-PimInstallResumeLine -BeforeVersion $nVer -BeforeEdition $nEd -NowVersion $want -NowEdition $ch
        return $res
    }
    if (-not "$WantSha256".Trim() -or "$Sha256".Trim() -ne "$WantSha256".Trim()) {
        $res.line = "Resume: the release downloaded before is not the file Invardia signed for $nVer, so the release is downloaded again. The installation keeps its own progress, so it continues where it stopped."
        return $res
    }
    $res.reuse = $true
    $res.line = "Resume: using the release downloaded before ($nVer $(Get-PimInstallEditionName $nEd)) in $Tree -- nothing is downloaded."
    return $res
}

function Get-PimInstallTreeSha {
    <# FIRST-INSTALL-SIGNED-1: one SHA-256 over every file (path + content) of a release folder. '' = not readable or empty. #>
    param([Parameter(Mandatory)][string]$Root)
    try {
        $top = (Get-Item -LiteralPath $Root -ErrorAction Stop).FullName.TrimEnd('\', '/')
        $files = [string[]]@(Get-ChildItem -LiteralPath $top -Recurse -File -Force -ErrorAction Stop | ForEach-Object { $_.FullName.Substring($top.Length + 1) })
        if (-not $files.Count) { return '' }
        [Array]::Sort($files, [StringComparer]::Ordinal)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $list = foreach ($f in $files) {
                $fs = [IO.File]::OpenRead((Join-Path $top $f))
                try { $f + '|' + (-join ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') })) } finally { $fs.Dispose() }
            }
            return (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($list -join "`n"))) | ForEach-Object { $_.ToString('x2') }))
        } finally { $sha.Dispose() }
    } catch { return '' }
}

function Get-PimInstallCommunityChoice {
    <#
      FIRST-INSTALL-SIGNED-1: which Community version a first installation takes, and which SHA-256 Invardia signed for it. The same
      signed answer the update at night reads: GET /api/updates/pim-manager/community/<2|3>, without a sign-in, checked by
      Test-InvardiaManifest. -Version = asked for by the person ('' = the version Invardia released). Seam -Http { param($Url) }.
      Returns @{ ok; reason; version; sha256 (the signed one, always there when ok); newest (the version Invardia released); answer (the signed answer) }.
      ok $false = nothing is installed: no release offered for the ring (204 / 404), a wrong signature, no answer, or a -Version that is
      not the released one. Invardia signs the released version of a ring only: there is no signed record to ask for of an older one.
    #>
    param([ValidateRange(2, 3)][int]$Ring = 3, [string]$Version = '', [scriptblock]$Http, [scriptblock]$Sleep, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $res = @{ ok = $false; reason = ''; version = "$Version".Trim().TrimStart('v'); sha256 = ''; newest = ''; answer = $null }
    $iccUrl = "$($script:PimInstallProBaseUrl)/api/updates/$($script:PimInstallProProduct)/community/$Ring"
    $iccHttp = if ($Http) { $Http } else { { param($u) Invoke-PimInstallProHttp -Url $u } }
    $a = Invoke-PimInstallProAsk -Sleep $Sleep -Call { try { & $iccHttp $iccUrl } catch { @{ status = 0; body = $null; error = 'the request failed' } } }
    $st = [int]$a.status
    if ($st -in 204, 404) {
        $res.reason = "there is no version to install right now. Try again later, or write to Invardia support ($script:PimInstallSupportMail)"
        return $res
    }
    if ($st -ne 200 -or -not $a.body) { $res.reason = "Invardia's signature of the release could not be read ($(if ($st) { "HTTP $st" } else { 'no answer from invardia.com' })). Try again in a few minutes"; return $res }
    $v = Test-InvardiaManifest -Response $a.body -TrustedKeys $TrustedKeys -Kind 'community' -Product $script:PimInstallProProduct -Ring $Ring
    if (-not $v.ok) { $res.reason = "the release is not signed by Invardia ($($v.reason))"; return $res }
    $res.newest = "$($v.version)"; $res.answer = $a.body
    if (-not $res.version) { $res.version = $res.newest }
    if ($res.version -eq $res.newest) { $res.ok = $true; $res.sha256 = $v.sha256; return $res }
    if ((Compare-InvardiaReleaseVersion $res.version $res.newest) -gt 0) { $res.reason = "Invardia has not released $($res.version); the newest released version is $($res.newest)"; return $res }
    $res.reason = "$($res.version) is an older version and cannot be installed; the version that can be installed is $($res.newest) (run the command without -Version)"
    return $res
}

function Get-PimInstallProPackage {
    <#
      The Pro copy's whole download, every outside call a seam:
        -GetToken { param($TenantId) } -> @{ token; expiresOn } (or a token string)   default: Get-PimInstallSignInToken
        -Http     { param($Url, $Token) } -> @{ status; body; error }                 default: Invoke-PimInstallProHttp
        -Download { param($Url, $OutFile) }                                         the launcher's own download
        -Sleep    { param($Seconds) }   the waits of UPDATE-RETRY-AFTER-1 (both asks and the download)   default: Start-Sleep
      -ResumeFrom (framework installer rule 12, -Resume): @{ version; edition; tree; sha256 } of the release downloaded before (the
      launcher's Get-PimInstallResumeChoice with folderOk). When it is the Pro package of exactly the version the ring serves
      now, and the file that is signed for it, nothing is downloaded (reused = $true); otherwise its ONE line is printed and the package the ring serves now is
      downloaded.
      Returns @{ ok; reused; line (the reuse line); reason; dir; zip; version; sha256; size; token; expiresOn }. ok=$false -> reason is ONE calm
      sentence (never a token, never a link); the new folder is removed. Nothing is ever asked of GitHub.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$TenantId, [ValidateRange(0, 3)][int]$Ring = 3, [string]$Version = '',
          [scriptblock]$GetToken, [scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$Download,
          [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys, [string]$BaseUrl = '', [string]$TempRoot = ([IO.Path]::GetTempPath()),
          [hashtable]$ResumeFrom,
          # INSTALL-1 point 4: { param($Token) } -> Resolve-PimInstallPackageRing's answer, asked AFTER the one sign-in and
          # BEFORE Invardia is asked; its ring replaces -Ring (none = -Ring as given)
          [scriptblock]$ResolveRing, [scriptblock]$Sleep)
    $res = @{ ok = $false; reused = $false; line = ''; reason = ''; dir = ''; zip = ''; version = ''; sha256 = ''; size = 0; token = ''; expiresOn = 0; ring = $Ring; ringSource = '' }
    $tid = "$TenantId".Trim().ToLowerInvariant()
    if ($tid -notmatch $script:PimInstallGuidRx) { $res.reason = 'PIM Manager Pro is downloaded for a tenant: give -TenantId (the tenant id, a GUID)'; return $res }
    if (-not $GetToken) { $GetToken = { param($t) Get-PimInstallSignInToken -TenantId $t } }
    if (-not $Http) { $Http = { param($u, $k) Invoke-PimInstallProHttp -Url $u -Token $k } }
    # 1. sign-in
    $tk = $null
    try { $tk = & $GetToken $tid } catch { $res.reason = "the sign-in for the download did not complete ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $res }
    $token = if ($tk -is [string]) { $tk } else { "$($tk.token)" }
    if (-not $token.Trim()) { $res.reason = 'the sign-in for the download did not complete (no token)'; return $res }
    $res.token = $token; $res.expiresOn = $(if ($tk -isnot [string]) { [long]"$($tk.expiresOn)" } else { 0 })
    # 2. ask Invardia. INSTALL-1 point 4 / RING-AUTHORITY-1 (-ResolveRing = no -UpdateRing given): FIRST without a ring --
    #    Invardia serves the install's RECORDED ring (ring 0 included) and names it (ring + ringSource, 1.0.1594). Only when
    #    that route cannot answer (unreachable, 5xx, an answer without a ring) is the install's own ring read (-ResolveRing:
    #    its updater job through ARM; a new install = 3; an unreadable ring stops -- never ring 3 by default) and the
    #    package asked for that ring. A refusal (401 / 403 / 404 ...) is a refusal, never a fallback.
    #    UPDATE-RETRY-AFTER-1: a 503 / 429 waits as the answer says, three attempts. "Come back later" (over 120 s, or not
    #    readable) ends the command at once: no second route is tried. Three times busy = the second route is asked ONCE.
    $a = $null; $p = $null; $proOnce = $false
    if ($ResolveRing) {
        $proUrl = Get-PimInstallProPackageUrl -BaseUrl $BaseUrl -Ring -1 -TenantId $tid
        $a = Invoke-PimInstallProAsk -Sleep $Sleep -Call { & $Http $proUrl $token }
        $p = ConvertFrom-PimInstallProPackageAnswer -Status ([int]$a.status) -Body $a.body -ErrorText "$($a.error)" -Ring 3
        if ($p.ok -and [int]$p.ring -ge 0) {
            $Ring = [int]$p.ring; $res.ring = $Ring; $res.ringSource = $(if ("$($p.ringSource)".Trim()) { "$($p.ringSource)".Trim() } else { 'record' })
            Write-Host $(if ($res.ringSource -eq 'new') { "Update ring $Ring (a new installation)" } else { "Update ring $Ring (this installation's ring, as Invardia records it)" })
        } elseif ($a.giveUp -ne 'slow-down' -and ($p.ok -or [int]$a.status -eq 0 -or [int]$a.status -ge 500)) {
            $proOnce = ($a.giveUp -eq 'attempts')
            $rr = $null
            try { $rr = & $ResolveRing $token } catch { $rr = @{ ok = $false; reason = "this installation's update ring could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
            if (-not $rr -or -not $rr.ok) { $res.reason = "$($rr.reason)"; return $res }
            $Ring = [int]$rr.ring; $res.ring = $Ring; $res.ringSource = "$($rr.source)"
            if ("$($rr.line)".Trim()) { Write-Host "$($rr.line)" }
            $p = $null
        } else { $res.reason = $p.reason; return $res }
    }
    if (-not $p) {
        $proUrl = Get-PimInstallProPackageUrl -BaseUrl $BaseUrl -Ring $Ring -TenantId $tid
        $a = Invoke-PimInstallProAsk -Sleep $Sleep -Once:$proOnce -Call { & $Http $proUrl $token }
        $p = ConvertFrom-PimInstallProPackageAnswer -Status ([int]$a.status) -Body $a.body -ErrorText "$($a.error)" -Ring $Ring
    }
    if (-not $p.ok) { $res.reason = $p.reason; return $res }
    # 3. verify the signed manifest exactly as the updater does (this ring, kind code)
    $v = Test-InvardiaManifest -Response $p.response -TrustedKeys $TrustedKeys -Kind 'code' -Product $script:PimInstallProProduct -Ring $Ring
    if (-not $v.ok) { $res.reason = "the package Invardia sent did not verify ($($v.reason)) -- refused"; return $res }
    if ($v.hold) { $res.reason = "the release Invardia holds for ring $Ring cannot be installed by this command ($($v.reason))"; return $res }
    if ("$Version".Trim() -and "$($v.version)" -ne "$Version".Trim().TrimStart('v')) { $res.reason = "ring $Ring holds PIM Manager $($v.version), not $Version"; return $res }
    $res.answer = $p.response
    # 3b. framework installer rule 12: -Resume reuses the package downloaded before only when the ring serves that version now
    if ($ResumeFrom) {
        $rc = Get-PimInstallResumeChoice -Note $ResumeFrom -Tree "$($ResumeFrom.tree)" -Channel 'pro' -WantVersion "$($v.version)" -Sha256 "$($ResumeFrom.sha256)" -WantSha256 $v.sha256
        if ($rc.reuse) { $res.ok = $true; $res.reused = $true; $res.version = "$($v.version)"; $res.line = $rc.line; return $res }
        Write-Host $rc.line -ForegroundColor Yellow
    }
    # 4. download into a NEW folder; size + SHA-256 must be the signed ones
    $dir = Join-Path $TempRoot ("pim-manager-release-{0}-{1}" -f $v.version, [guid]::NewGuid().ToString('N').Substring(0, 6))
    [void][IO.Directory]::CreateDirectory($dir)
    $zip = Join-Path $dir 'release.zip'
    Write-Host "PIM Manager Pro $($v.version) (ring $Ring, signed by Invardia) -- downloading into $dir"
    # the link is Invardia's own archive route, so it waits as the two asks above; every other failure is final as before
    $proLink = "$($v.downloadUrl)"
    $null = Invoke-PimInstallProAsk -Sleep $Sleep -Call {
        try { $null = & $Download $proLink $zip; @{ status = 200 } }
        catch {
            Write-Verbose "download: $((("$($_.Exception.Message)") -split "`n")[0] -replace '\?\S+', '?***')"
            $dlR = $null; try { $dlR = $_.Exception.Response } catch { $dlR = $null }
            $dlS = 0; try { if ($dlR) { $dlS = [int]$dlR.StatusCode } } catch { $dlS = 0 }
            @{ status = $dlS; error = 'the download failed'; retryAfter = (Get-PimInvardiaRetryAfterHeader -Response $dlR) }
        }
    }
    $chk = if (Test-Path -LiteralPath $zip -PathType Leaf) { Test-InvardiaArchiveFile -Path $zip -ExpectedSha256 $v.sha256 -ExpectedSize $v.size } else { @{ ok = $false; reason = 'the download did not complete' } }
    if (-not $chk.ok) { try { [IO.Directory]::Delete($dir, $true) } catch { }; $res.reason = "$($chk.reason) -- nothing was installed, the folder is removed"; return $res }
    $res.ok = $true; $res.dir = $dir; $res.zip = $zip; $res.version = "$($v.version)"; $res.sha256 = $v.sha256; $res.size = $v.size
    return $res
}
