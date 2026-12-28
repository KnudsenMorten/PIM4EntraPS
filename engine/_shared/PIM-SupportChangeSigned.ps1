<#
  Framework SUPPORT-CHANGE-SIGNED-1 (owner decision 500b88c4, 2026-12-10) -- PIM's verifier of a signed Support-app change
  request, point 5 (the web side). The Invardia Support app is an APPLICATION: its token proves only "the Support app called".
  A change it asks PIM to make runs only on Invardia's signature over that exact change, bound to this install, one ticket,
  at most 15 minutes and one use.

  The header X-Invardia-Signed-Request = base64 of the JSON { envelopeB64, signature, keyId }. In this order, stopping at the
  first failure (nothing changes):
    1. keyId = a PINNED support-change kid + the RS256 signature (the shared helper's Test-SupportChangeSignature, vendored byte
       for byte at engine/_shared/vendor/support-query, the pinned keys in its support-signing-keys.json -- never the update
       key, never the support-query key);
    2. schema 'invardia.support-change/1', a closed field set;
    3. its OWN product, environmentId, installId;
    4. not expired (expiresAt <= issuedAt + 15 min; issuedAt not more than 2 min in the future);
    5. action + target equal the call it came with;
    6. bodySha256 = SHA-256 of the body bytes received;
    7. where the body carries a ticket, it equals the envelope's ticket;
    8. the install's recorded support level is 'troubleshoot' or above ('read', 'none', unknown = refused); access-add: 'setup';
    9. the nonce (and requestId) recorded ONCE in PIM's own store -- a seen nonce = replay.
  The caller gets the fixed code only (framework 12.32); the full reason goes to the audit row. Point 6, the engine's own check before
  it carries the change out, is in PIM-SupportChangeEngine.ps1.

  PS 7.2+ (the vendored helper). PURE except -ClaimNonce (the store seam). REST / .NET only. Never throws.
#>

Set-StrictMode -Off

function Get-PimSupportChangeSchema { <# PURE. LITERAL. #> return 'invardia.support-change/1' }
function Get-PimSupportChangeHeaderName { <# PURE. LITERAL. #> return 'X-Invardia-Signed-Request' }
function Get-PimSupportChangeProduct { <# PURE. LITERAL: the product id Invardia's signer binds a PIM request to. #> return 'pim-manager' }
function Get-PimSupportChangeNonceSetting { <# PURE. LITERAL: the pim.Settings record of the nonces seen. #> return 'SupportChangeNonces' }
function Get-PimSupportChangeMaxValiditySeconds { <# PURE. LITERAL (framework point 3: <= 15 min). #> return 900 }
function Get-PimSupportChangeClockSkewSeconds { <# PURE. LITERAL (framework point 5: 2 min skew). #> return 120 }
function Get-PimSupportChangeNonceKeepHours { <# PURE. LITERAL (framework point 5: kept at least 24 h past expiresAt). #> return 24 }
function Get-PimSupportChangeFields {
    <# PURE. LITERAL: the envelope's closed field set (framework point 3). #>
    return @('schema', 'requestId', 'product', 'environmentId', 'installId', 'action', 'target', 'bodySha256', 'reason', 'ticket', 'requestedBy', 'issuedAt', 'expiresAt', 'nonce')
}
function Get-PimSupportChangeTargetFields {
    <# PURE. LITERAL: each action's closed target field set (framework point 3). #>
    param([string]$Action)
    switch ("$Action") { 'fix' { return @('fixId', 'failureId', 'itemKey') } 'setting' { return @('name') } 'support-session' { return @('op', 'hours') } 'access-add' { return @('principal', 'principalType', 'role', 'scope') } }
    return $null
}

function Get-PimSupportChangeSha256Hex {
    <# PURE. 64 lower-case hex of the bytes (an empty body = the hash of no bytes). #>
    param([AllowNull()][byte[]]$Bytes)
    if ($null -eq $Bytes) { $Bytes = [byte[]]@() }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join ($sha.ComputeHash([byte[]]$Bytes) | ForEach-Object { $_.ToString('x2') })) } finally { $sha.Dispose() }
}

function Test-PimSupportChangeLevel {
    <# PURE. framework point 5: 'troubleshoot' or above (troubleshoot | setup). 'read' (Read only), 'none', '' or any other
       word = refused. Invardia's own words only -- the database's v1 word mapping is NOT applied here.
       -Action access-add (SUPPORT-ADD-PERSON-1 point 3): 'setup' only. #>
    param([AllowNull()][string]$Level, [string]$Action = '')
    if ("$Action" -ceq 'access-add') { return ("$Level".Trim().ToLowerInvariant() -eq 'setup') }
    return ("$Level".Trim().ToLowerInvariant() -in @('troubleshoot', 'setup'))
}

function Get-PimSupportChangeRecordedLevel {
    <#
      PURE. The install's recorded support level (pim.Settings 'SupportConsentState', written by the
      updater on every run: { consent; atUtc; ... }) -> Invardia's level word, with the SAME freshness rule as the support read
      (Get-PimSupportQueryRecordedConsent): a record that is unreadable, carries no atUtc, or was written more than -MaxAgeHours
      (48) ago = '' (the level is not known -- the updater stopped -- and the verifier refuses 'consent'). Never widens.
    #>
    param([AllowNull()]$Record, [datetime]$NowUtc = ([datetime]::UtcNow), [int]$MaxAgeHours = 48)
    $r = $Record
    if ($r -is [string]) { $t = "$r".Trim(); if (-not $t.StartsWith('{')) { return '' }; try { $r = $t | ConvertFrom-Json } catch { return '' } }
    if ($null -eq $r) { return '' }
    $c = $null; $at = $null
    if ($r -is [System.Collections.IDictionary]) { if ($r.Contains('consent')) { $c = $r['consent'] }; if ($r.Contains('atUtc')) { $at = $r['atUtc'] } }
    else { if ($r.PSObject.Properties['consent']) { $c = $r.consent }; if ($r.PSObject.Properties['atUtc']) { $at = $r.atUtc } }
    $when = $null
    if ($at -is [datetime]) { $when = $at.ToUniversalTime() }
    elseif ("$at" -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$') { $o = [datetimeoffset]::MinValue; if ([datetimeoffset]::TryParse("$at", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { $when = $o.UtcDateTime } }
    if ($null -eq $when) { return '' }
    if (($NowUtc.ToUniversalTime() - $when).TotalHours -gt $MaxAgeHours) { return '' }
    if ($null -eq $c -or $c -isnot [string]) { return '' }
    return "$c".Trim()
}

# ---- the support level the GATES use (Invardia ruling 2026-12-23, review round 1): the database's own consent row --------------
# The level gates (the signed support change, the support access re-check, the support query) read the consent level from the
# signed, read-only state procedure [pimsupport].[usp_SupportState] (its source is [pimsupport].[Consent], which only the
# owner-level support step writes) -- never from pim.Settings 'SupportConsentState', which the runtime identities can write.
# EXECUTE on that procedure is granted to pim_engine, pim_web and the support read identity by the support SQL itself
# (PIM-SupportJit.ps1 Get-PimSupportJitExecuteGrants). Not readable = no level (the gates refuse).
function Get-PimSupportChangeStateCall { <# PURE. LITERAL. The ONE read of the support level. #> return 'EXEC [pimsupport].[usp_SupportState];' }

function Get-PimSupportChangeStateLevel {
    <#
      PURE. The JSON scalar of [pimsupport].[usp_SupportState] -> its 'consented' word, exactly one of none | read | troubleshoot |
      setup. Anything else (not JSON, no 'consented', not a string, a v1 word such as owner, an unknown word) = '' (not known:
      the gates refuse). Never widens.
    #>
    param([AllowNull()]$State)
    $s = $State
    if ($s -is [string]) { $t = "$s".Trim(); if (-not $t.StartsWith('{')) { return '' }; try { $s = $t | ConvertFrom-Json } catch { return '' } }
    if ($null -eq $s) { return '' }
    $c = $null
    if ($s -is [System.Collections.IDictionary]) { if ($s.Contains('consented')) { $c = $s['consented'] } }
    elseif ($s.PSObject.Properties['consented']) { $c = $s.consented }
    if ($null -eq $c -or $c -isnot [string]) { return '' }
    $w = "$c".Trim().ToLowerInvariant()
    if ($w -cin @('none', 'read', 'troubleshoot', 'setup')) { return $w }
    return ''
}

function Read-PimSupportChangeState {
    <#
      The JSON scalar of [pimsupport].[usp_SupportState] as THIS identity reads it now, or $null when it cannot be read (no store,
      no right, no procedure, an error). NEVER throws -- a $null gives no level (fails closed). -Scalar { param($Sql) } is the test seam.
    #>
    param([string]$ConnectionString = '', [scriptblock]$Scalar = $null)
    try {
        if ($Scalar) { $raw = & $Scalar (Get-PimSupportChangeStateCall) }
        else {
            if (-not "$ConnectionString".Trim() -or -not (Get-Command Invoke-PimSqlScalar -ErrorAction SilentlyContinue)) { return $null }
            $raw = Invoke-PimSqlScalar -ConnectionString $ConnectionString -Sql (Get-PimSupportChangeStateCall)
        }
        if ($null -eq $raw -or $raw -is [System.DBNull]) { return $null }
        return "$raw"
    } catch { return $null }
}

function Get-PimSupportChangeNonceClaimKeys {
    <# PURE. The two claim keys of one signed support change -- SHA-256 hex of 'support-change-nonce:<nonce>'
       and of 'support-change-request:<requestId lower>' -- each claimed ONCE in pim.SignedTokenUse (Kind support-change). #>
    param([Parameter(Mandatory)][string]$Nonce, [Parameter(Mandatory)][string]$RequestId)
    $h = { param($s) $sha = [System.Security.Cryptography.SHA256]::Create(); try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($s)) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() } }
    return @((& $h ("support-change-nonce:" + $Nonce)), (& $h ("support-change-request:" + "$RequestId".Trim().ToLowerInvariant())))
}

function Request-PimSupportChangeNonceClaim {
    <#
      the nonce claim in ONE SQL statement per key -- never the read-modify-write of a pim.Settings
      list. The nonce, then the requestId, each claimed atomically (Request-PimSignedTokenClaim: INSERT ... WHERE NOT EXISTS
      WITH (UPDLOCK, HOLDLOCK), the primary key the backstop). -> $true only when BOTH were first uses; $false = seen before
      (a replay). THROWS when the store cannot take a claim (the verifier then refuses 'replay': fails closed). Kept until the
      request's expiresAt + 24 h (the framework's minimum).
    #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][string]$Nonce, [Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][datetime]$ExpiresAtUtc,
          [scriptblock]$Query = $null)
    if (-not (Get-Command Request-PimSignedTokenClaim -ErrorAction SilentlyContinue)) { throw 'the claim store library (PIM-SignedRequests.ps1) is not loaded' }
    $keep = $ExpiresAtUtc.ToUniversalTime().AddHours((Get-PimSupportChangeNonceKeepHours))
    $keys = Get-PimSupportChangeNonceClaimKeys -Nonce $Nonce -RequestId $RequestId
    foreach ($k in $keys) {
        $a = @{ ConnectionString = $ConnectionString; Sha256Hex = $k; Kind = 'support-change'; RequestRef = "support-change $RequestId"; ExpiresUtc = $keep }
        if ($Query) { $a['Query'] = $Query }
        $c = Request-PimSignedTokenClaim @a
        if (-not $c.ok) { throw "the nonce could not be recorded: $($c.error)" }
        if (-not $c.claimed) { return $false }
    }
    return $true
}

function Test-PimSupportChangeRequest {
    <#
      PURE except -ClaimNonce. SUPPORT-CHANGE-SIGNED-1 point 5. Returns @{ ok; code; reason; requestId; requestedBy; ticket;
      keyId; nonce } -- code = the fixed code the caller gets ('' on ok); reason = the full reason (audit only).
        -Header       the X-Invardia-Signed-Request value as received ('' / $null = no signed request)
        -BodyBytes    the EXACT body bytes received
        -Action       fix | setting | support-session | access-add (what THIS call is)
        -Target       the call's target (fix: fixId, failureId, itemKey; setting: name; support-session: op, hours; access-add: principal, principalType, role, scope)
        -Install      @{ product; environmentId; installId } -- this install's own ids
        -ConsentLevel the install's recorded support level (Invardia's word)
        -BodyTicket   the SUP id the call's body carries ('' = none)
        -ClaimNonce   { param($nonce, $requestId, $expiresAtUtc) -> $true (recorded now) | $false (seen before) }; throws = refused
    #>
    param([AllowNull()][string]$Header, [AllowNull()][byte[]]$BodyBytes, [string]$Action = '', [AllowNull()][System.Collections.IDictionary]$Target,
          [AllowNull()][System.Collections.IDictionary]$Install, [AllowNull()][string]$ConsentLevel = '', [AllowNull()][string]$BodyTicket = '',
          [datetime]$NowUtc = ([datetime]::UtcNow), [AllowNull()][scriptblock]$ClaimNonce)
    $r = @{ ok = $false; code = ''; reason = ''; requestId = ''; requestedBy = ''; ticket = ''; keyId = ''; nonce = ''; statedReason = '' }   # statedReason = the signed 'reason': why support does it
    $no = { param($c, $why) $r.code = "signed-request-$c"; $r.reason = "support change refused ($c): $why -- nothing was changed"; return $r }
    try {
        $h = "$Header".Trim()
        if (-not $h) { $r.code = 'signed-request-required'; $r.reason = 'support change refused: no X-Invardia-Signed-Request -- an application change runs only on an Invardia-signed request; nothing was changed'; return $r }
        if (-not (Get-Command Test-SupportChangeSignature -ErrorAction SilentlyContinue)) { return (& $no 'keyId' 'the shared support-query helper (the pinned support-change key) is not loaded -- fails closed') }
        # ---- 1. keyId + signature (the vendored helper, the pinned support-change kid the request names)
        $outer = ConvertFrom-SupportQueryBase64 $h
        if ($null -eq $outer) { return (& $no 'signature' 'the header is not base64') }
        $json = ''
        try { $json = [System.Text.UTF8Encoding]::new($false, $true).GetString([byte[]]$outer) } catch { return (& $no 'signature' 'the header is not UTF-8 JSON') }
        $sig = Test-SupportChangeSignature -Request $json
        if (-not $sig.Ok) { return (& $no "$($sig.Refused)" "$($sig.Reason)") }
        $r.keyId = "$($sig.KeyId)"
        # ---- 2. schema: a closed field set
        $e = $null
        try { $e = ConvertFrom-SupportQueryJsonBytes -Bytes ([byte[]]$sig.EnvelopeBytes) } catch { return (& $no 'schema' 'the envelope is not JSON (or repeats a key)') }
        if ($e -isnot [System.Collections.IDictionary]) { return (& $no 'schema' 'the envelope is not a JSON object') }
        $fields = @(Get-PimSupportChangeFields)
        if ("$($e['schema'])" -cne (Get-PimSupportChangeSchema)) { return (& $no 'schema' "schema is not '$(Get-PimSupportChangeSchema)'") }
        foreach ($f in $fields) { if (-not $e.ContainsKey($f)) { return (& $no 'schema' "the envelope has no '$f'") } }
        foreach ($f in @($e.Keys)) { if ($fields -cnotcontains "$f") { return (& $no 'schema' 'the envelope has a field outside the closed field set') } }
        foreach ($f in $fields) { if ($f -ne 'target' -and $e[$f] -isnot [string]) { return (& $no 'schema' "'$f' is not a string") } }
        if ($e['target'] -isnot [System.Collections.IDictionary]) { return (& $no 'schema' "'target' is not an object") }
        $g = [guid]::Empty
        if (-not [guid]::TryParseExact($e['requestId'], 'D', [ref]$g)) { return (& $no 'schema' 'requestId is not a uuid') }
        if ($e['nonce'] -cnotmatch '^[0-9a-f]{32}\z') { return (& $no 'schema' 'nonce is not 32 lower-case hex') }
        if ($e['bodySha256'] -cnotmatch '^[0-9a-f]{64}\z') { return (& $no 'schema' 'bodySha256 is not 64 lower-case hex') }
        if ($e['action'] -cnotin @('fix', 'setting', 'support-session', 'access-add')) { return (& $no 'schema' 'action is not fix, setting, support-session or access-add') }
        if ($e['reason'].Length -lt 1 -or $e['reason'].Length -gt 200 -or $e['reason'] -match '\p{Cc}') { return (& $no 'schema' 'reason must be 1..200 characters of plain text') }
        if ($e['ticket'] -cnotmatch '^SUP-[A-Za-z0-9][A-Za-z0-9-]{0,59}\z') { return (& $no 'schema' "ticket is not 'SUP-...'") }
        if (-not "$($e['requestedBy'])".Trim() -or $e['requestedBy'].Length -gt 320) { return (& $no 'schema' 'requestedBy is empty or too long') }
        $times = @{}
        foreach ($f in 'issuedAt', 'expiresAt') {
            $dto = [DateTimeOffset]::MinValue
            if ($e[$f] -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z\z' -or
                -not [DateTimeOffset]::TryParse($e[$f], [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) { return (& $no 'schema' "$f is not an ISO UTC time") }
            $times[$f] = $dto.UtcDateTime
        }
        $r.requestId = $g.ToString('D'); $r.requestedBy = "$($e['requestedBy'])"; $r.ticket = "$($e['ticket'])"; $r.nonce = "$($e['nonce'])"; $r.statedReason = "$($e['reason'])".Trim()
        # ---- 3. its OWN product, environment, install
        $ip = "$(if ($Install) { $Install['product'] })"; $ie = "$(if ($Install) { $Install['environmentId'] })".Trim(); $ii = "$(if ($Install) { $Install['installId'] })".Trim()
        if (-not $ip -or $e['product'] -cne $ip) { return (& $no 'scope' 'the request names another product') }
        if (-not $ie -or -not [string]::Equals($e['environmentId'], $ie, [StringComparison]::OrdinalIgnoreCase)) { return (& $no 'scope' 'the request names another environment (or this install does not know its environment id)') }
        if (-not $ii -or -not [string]::Equals($e['installId'], $ii, [StringComparison]::OrdinalIgnoreCase)) { return (& $no 'scope' 'the request names another install (or this install has no install id)') }
        # ---- 4. expiry
        $now = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), [DateTimeKind]::Utc)
        $iss = $times['issuedAt']; $exp = $times['expiresAt']
        if ($exp -le $iss) { return (& $no 'expired' 'expiresAt is not after issuedAt') }
        if (($exp - $iss).TotalSeconds -gt (Get-PimSupportChangeMaxValiditySeconds)) { return (& $no 'expired' 'the request is valid for more than 15 minutes') }
        if (($iss - $now).TotalSeconds -gt (Get-PimSupportChangeClockSkewSeconds)) { return (& $no 'expired' 'issuedAt is in the future') }
        if ($now -gt $exp) { return (& $no 'expired' 'the request has expired') }
        # ---- 5. action + target = the call it came with (exact, closed set)
        if ($e['action'] -cne "$Action") { return (& $no 'target' "the request is for action '$($e['action'])', this call is '$Action'") }
        $tf = @(Get-PimSupportChangeTargetFields -Action "$Action")
        $et = $e['target']
        foreach ($k in @($et.Keys)) { if ($tf -cnotcontains "$k") { return (& $no 'target' "the target has a field outside the '$Action' set") } }
        foreach ($k in $tf) {
            if (-not $et.ContainsKey($k)) { return (& $no 'target' "the target has no '$k'") }
            $want = if ($Target -and $Target.Contains($k)) { "$($Target[$k])" } else { '' }
            if ("$($et[$k])" -cne $want) { return (& $no 'target' "the target's '$k' is not this call's") }
        }
        # ---- 6. bodySha256 = the body bytes received
        if ((Get-PimSupportChangeSha256Hex -Bytes $BodyBytes) -cne $e['bodySha256']) { return (& $no 'body' 'the body received is not the body Invardia signed (bodySha256)') }
        # ---- 7. the body's ticket = the envelope's ticket
        $bt = "$BodyTicket".Trim()
        if ($bt -and $bt -cne $e['ticket']) { return (& $no 'ticket' "the body's ticket is not the signed ticket") }
        # ---- 8. the install's recorded support level
        if (-not (Test-PimSupportChangeLevel -Level $ConsentLevel -Action $Action)) { return (& $no 'consent' "this install's recorded support level ('$("$ConsentLevel".Trim())') does not allow a support change -- $(if ($Action -ceq 'access-add') { "'setup'" } else { "'troubleshoot' or above" }) is needed") }
        # ---- 9. the nonce, ONCE in PIM's own store
        if (-not $ClaimNonce) { return (& $no 'replay' 'no nonce store -- fails closed') }
        $claimed = $false
        try { $claimed = [bool](& $ClaimNonce $r.nonce $r.requestId $exp) } catch { return (& $no 'replay' "the nonce could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0])) -- fails closed") }
        if (-not $claimed) { return (& $no 'replay' 'this nonce (or requestId) was used before') }
        $r.ok = $true; $r.code = ''; $r.reason = "verified: kid $($r.keyId), request $($r.requestId), ticket $($r.ticket), by $($r.requestedBy)"
        return $r
    } catch {
        return (& $no 'error' "the verification stopped ($((("$($_.Exception.Message)") -split "`n")[0])) -- fails closed")
    }
}

function Update-PimSupportChangeNonceList {
    <#
      PURE. The nonce record after claiming -Nonce / -RequestId: @{ claimed; list }. A nonce OR requestId already in the list
      = claimed $false (the list unchanged). Entries more than 24 h past their expiresAt are dropped (kept at least that long).
      -Previous: the stored list (array, or its JSON text; unreadable = refused by the caller -- this throws).
    #>
    param([AllowNull()][object]$Previous, [Parameter(Mandatory)][string]$Nonce, [Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][datetime]$ExpiresAtUtc, [datetime]$NowUtc = ([datetime]::UtcNow))
    $p = $Previous
    if ($p -is [string]) { if ("$p".Trim()) { $p = $p | ConvertFrom-Json -ErrorAction Stop } else { $p = @() } }
    $keep = New-Object System.Collections.Generic.List[object]
    $cut = $NowUtc.ToUniversalTime().AddHours(-1 * (Get-PimSupportChangeNonceKeepHours))
    foreach ($x in @($p)) {
        if ($null -eq $x) { continue }
        $xe = $null
        try { $xe = [DateTimeOffset]::Parse("$($x.expiresAt)", [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime } catch { $xe = $null }
        if ($null -ne $xe -and $xe -lt $cut) { continue }   # an unreadable stamp is KEPT (never forget a nonce by accident)
        if ("$($x.nonce)" -ceq $Nonce -or "$($x.requestId)" -ieq $RequestId) { return @{ claimed = $false; list = @($p) } }
        $keep.Add([pscustomobject]@{ nonce = "$($x.nonce)"; requestId = "$($x.requestId)"; expiresAt = "$($x.expiresAt)"; atUtc = "$($x.atUtc)" })
    }
    $keep.Add([pscustomobject]@{ nonce = $Nonce; requestId = $RequestId; expiresAt = $ExpiresAtUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); atUtc = $NowUtc.ToUniversalTime().ToString('o') })
    return @{ claimed = $true; list = @($keep.ToArray()) }
}
