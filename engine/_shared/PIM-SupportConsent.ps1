# =================================================================================================
# PIM-SupportConsent.ps1 -- OPEN-01: time-limited support database access driven by INVARDIA'S CONSENT CHANNEL
# (framework "SUPPORT ACCESS" points 1 + 2 -- referenced, not restated; PIM "CONSENT CHANNEL").
#
#   GET <base>/api/support/consent   header x-invardia-install-key
#   -> { environmentId, product, supportConsent: { level: troubleshoot | setup | none, appId? },
#        support: { state: 'open', level, maxUntil, reason, ticketNumber?, openedBy } | { state: 'closed' } }
#
# WHO: the UPDATER (ca-pim-update) reads it on EVERY run -- the nightly one and every 15-minute "update now" check --
# early, cheap, never failing the update. It DECIDES here (Get-PimSupportConsentDecision, PURE) and, when an action is
# due, starts ONE run of the in-network support SQL job (tools/setup/_PimSupportSqlJob.ps1, mode consent: a one-time
# job copied from ca-pim-dbinit, the database job) which does the SQL through the signed procedures and the
# support-session step (engine/_shared/PIM-SupportJit.ps1) and reads it back. NEVER the engine: the heartbeat's
# supportConsent is information only (Test-PimSupportConsent scans the engine's entry points for it).
#
# [!] NO SECURITY STATEMENT IN THIS FILE (Test-PimSqlAccess L2: it is on the update path). The only SQL it sends is the
#    read of the signed state procedure; every right is given or taken by the job, as the database job's identity.
# [!] Consent and session come ONLY from Invardia's answer -- never from a row the engine can write.
# [!] Doubt changes nothing: an unreadable answer (no key, no answer, a bad shape, an open session without a readable end)
#    = NOTHING is opened or closed; an already-ended grant is still closed by the sweep (heartbeat, Manager, every job run).
#
# PS 5.1 + 7 (no ?. / ??, no ternary). ASCII only. Never throws (every caller-facing function).
# =================================================================================================
Set-StrictMode -Off

function Get-PimSupportConsentPath { <# PURE. The consent channel's path (a literal). #> return '/api/support/consent' }
function Get-PimSupportConsentStateSetting { <# PURE. The pim.Settings name the updater records the last decision in (a literal). #> return 'SupportConsentState' }
function Get-PimSupportConsentJobName { <# PURE. The one-time job of a consent run (a literal; never the manual job's caj-pim-supportsql). #> return 'caj-pim-supportconsent' }
function Get-PimSupportConsentMaxHours { <# PURE. The longest an admin access may run after its open (framework point 1, a literal). #> return 8 }
function Get-PimSupportConsentRetryMinutes { <# PURE. A failed action is not started again within this many minutes (a literal). #> return 60 }
function Get-PimSupportConsentLevels { <# PURE. Invardia's consent levels (literals). SUPPORT-ACCESS-1 2026-12-04: + read (Read only = the standing read-only user, never admin). The heartbeat's SupportLevels lists exactly these. #> return @('none', 'read', 'troubleshoot', 'setup') }
function Get-PimSupportSessionsMax { <# PURE. SUPPORT-ACCESS-1 pt 3: the heartbeat's SupportSessions carries at most this many, newest first (a literal). #> return 20 }
function Get-PimSupportConsentDbLevel {
    # PURE. Invardia's level -> the level the DATABASE records ([pimsupport].[Consent]). SUPPORT-CONSENT-READ-SPLIT-1 (3.1.92):
    # 'read' (Read only) is recorded AS read (the consent table allows it from support module v5), no longer as troubleshoot --
    # so the signed procedure itself can tell Read only from troubleshoot and refuse the admin access for it (defence in depth).
    param([AllowNull()][string]$Level)
    return "$Level".Trim().ToLowerInvariant()
}
function Test-PimSupportConsentSessionWithin {
    # PURE. Does a support session at -Session give the admin access (db_owner) under Invardia's consent -Consent?
    # Framework SHARED-METHOD-1 pick 6 (settled 2026-12-08, the NEWEST decision): "Troubleshoot = READ-ONLY (PIM), never
    # db_owner (least privilege)". So ONLY consent setup AND a session at level setup; troubleshoot on either side, none,
    # read (Read only), an unknown or empty word = $false. A session above the consent (troubleshoot consent + setup
    # session) is refused too. (The job and the signed procedure check the same again: PIM-SupportJit.ps1
    # Test-PimSupportJitSessionWithinConsent, usp_SupportGrant v4 @SessionLevel.)
    param([AllowNull()][string]$Session, [AllowNull()][string]$Consent)
    $s = "$Session".Trim().ToLowerInvariant(); $c = "$Consent".Trim().ToLowerInvariant()
    return ($s -eq 'setup' -and $c -eq 'setup')
}
function Get-PimSupportConsentActions { <# PURE. What the updater may decide (literals). #> return @('nothing', 'ensure-read-user', 'remove-user', 'open-admin', 'close-admin') }
# SUPPORT-OBJECTS-REFRESH-1 (3.1.93): the support module mark THIS code installs -- a COPY of PIM-SupportJit.ps1
# Get-PimSupportJitVersionMark (this file carries no security SQL and never loads that one; Test-PimSupportConsent keeps the two
# literals equal). usp_SupportState answers the installed one as moduleMark (v6 on); an older module answers none.
function Get-PimSupportConsentModuleMark { <# PURE. LITERAL. = Get-PimSupportJitVersionMark. #> return 'pim-support-jit v6' }
function ConvertTo-PimSupportModuleMarkNumber {
    # PURE. 'pim-support-jit v<N>' -> N; '' / $null (a module before v6 answers no mark) -> 0; anything else -> -1 (not known:
    # never acted on).
    param([AllowNull()][AllowEmptyString()][string]$Mark)
    $t = "$Mark".Trim()
    if (-not $t) { return 0 }
    if ($t -cmatch '^pim-support-jit v(\d{1,4})$') { return [int]$Matches[1] }
    return -1
}

# SUPPORT-SQL-VERSION-1 (3.1.93, Invardia ruling 2026-12-13, one way for all products): the release's SHA-256 of the support
# SQL text -- a COPY of PIM-SupportJit.ps1 Get-PimSupportJitSqlHash for THIS release (the same reason as the module mark above:
# the update path never loads PIM-SupportJit.ps1 -- Test-PimSqlAccess L2, Test-PimWebAppAlwaysOn J1b). Test-PimSupportConsent SSV1
# computes the hash from PIM-SupportJit.ps1 and keeps this literal equal, so a change of the support SQL text without a new
# literal fails the suite. The signed procedure [pimsupport].[usp_SupportSqlVersion] answers the INSTALLED one (EXECUTE: the
# updater's role only). ok = equal; differs = older (or other) objects -> the refresh (SUPPORT-OBJECTS-REFRESH-1); missing = no
# such procedure (an install before 3.1.93); unknown = not read.
function Get-PimSupportConsentSqlHash { <# PURE. LITERAL. = Get-PimSupportJitSqlHash of this release. #> return 'a80904bd1c67e578a6676e165feaefd50fbdd2415873e7ed14feddc532d5be1d' }
function Get-PimSupportConsentSqlVersionCall { <# PURE. The ONE read of the version procedure (a literal). #> return 'EXEC [pimsupport].[usp_SupportSqlVersion];' }
function Get-PimSupportConsentSqlVersion {
    <#
      SUPPORT-SQL-VERSION-1: the setup step support-sql -- the installed support SQL version (the signed version procedure,
      EXECUTE only) against this release's (-RunningHash). Never throws. Returns { state = ok | differs | missing | unknown;
      installed (the 64-hex hash read, or ''); running; detail }. A server message never goes into the detail.
    #>
    param([AllowNull()][scriptblock]$Sql, [string]$RunningHash = (Get-PimSupportConsentSqlHash))
    $o = [ordered]@{ state = 'unknown'; installed = ''; running = "$RunningHash"; detail = '' }
    $short = { param($h) if ("$h".Length -ge 12) { "$h".Substring(0, 12) } else { "$h" } }
    if (-not $Sql) { $o.detail = 'not read: no database session this run'; return [pscustomobject]$o }
    try {
        $v = "$(& $Sql (Get-PimSupportConsentSqlVersionCall))".Trim().ToLowerInvariant()
        if ($v -cnotmatch '^[0-9a-f]{64}$') { $o.detail = 'not read: the support SQL version procedure gave no SHA-256'; return [pscustomobject]$o }
        $o.installed = $v
        if ($v -ceq "$RunningHash") { $o.state = 'ok'; $o.detail = "the support SQL objects are this release's (SHA-256 $(& $short $v))" }
        else { $o.state = 'differs'; $o.detail = "the support SQL objects differ from this release's (installed $(& $short $v), this release $(& $short $RunningHash)) -- the consent job's install step brings them to this release" }
    } catch {
        $m = ((("$($_.Exception.Message)") -split "`n")[0]).Trim()
        if ($m -match '(?i)Could not find stored procedure|Msg 2812|Invalid object name .pimsupport') { $o.state = 'missing'; $o.detail = 'no support SQL version procedure (support objects older than 3.1.93, or not set up) -- the consent job''s install step makes it' }
        elseif ($m -match '(?i)EXECUTE permission was denied') { $o.detail = 'not read: the updater may not run the support SQL version procedure (missing (Invardia support grants it): EXECUTE on [pimsupport].[usp_SupportSqlVersion])' }
        else { $o.detail = 'not read: the database could not be read this run' }
    }
    return [pscustomobject]$o
}

function ConvertFrom-PimSupportConsentUtc {
    # PURE. A time from Invardia or from the state procedure -> a UTC [datetime], or $null. ISO 8601 with Z or an offset,
    # with or without fractions; a [datetime] (PowerShell 7's ConvertFrom-Json makes one). Never the local culture.
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime }
    $t = "$Value".Trim()
    if ($t -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})$') { return $null }
    $o = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $o.UtcDateTime }
    return $null
}

function ConvertFrom-PimSupportStoredUtc {
    <#
      PURE. A time from PIM's OWN stored record (pim.Settings SupportConsentState) -> a UTC [datetime], or $null. Everything
      ConvertFrom-PimSupportConsentUtc reads, plus the one text PIM itself wrote by mistake until 3.1.97: 'MM/dd/yyyy HH:mm:ss' (a
      [datetime] put into a text: always that order, whatever the culture; UTC, the updater runs in a container). Any other text =
      $null: not guessed. Never for a time from Invardia or from the database.
    #>
    param([AllowNull()]$Value)
    $d = ConvertFrom-PimSupportConsentUtc $Value
    if ($null -ne $d) { return $d }
    $t = "$Value".Trim(); $o = [DateTimeOffset]::MinValue
    if ($t -match '^\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}$' -and [DateTimeOffset]::TryParseExact($t, 'MM/dd/yyyy HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $o.UtcDateTime }
    return $null
}

function ConvertTo-PimSupportStoredUtcText {
    # PURE. A stored time as yyyy-MM-ddTHH:mm:ssZ; '' for none; a text that is no time stays as it is (kept, never guessed).
    param([AllowNull()]$Value)
    $d = ConvertFrom-PimSupportStoredUtc $Value
    if ($null -ne $d) { return (Format-PimSupportConsentUtc $d) }
    return "$Value"
}

function Format-PimSupportConsentUtc {
    # PURE. yyyy-MM-ddTHH:mm:ssZ (invariant), '' for $null.
    param([AllowNull()]$Utc)
    if ($null -eq $Utc) { return '' }
    return ([datetime]$Utc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-PimSupportConsentLevel {
    # PURE. none | read | troubleshoot | setup; anything else ''. (The database's v1 word owner -> setup; read is its own level
    # since SUPPORT-CONSENT-READ-SPLIT-1 -- a read-only consent either way, never widened.)
    param([AllowNull()][string]$Level)
    $l = "$Level".Trim().ToLowerInvariant()
    switch ($l) { 'owner' { return 'setup' } }
    if ($l -in @(Get-PimSupportConsentLevels)) { return $l }
    return ''
}

function ConvertTo-PimSupportSessionId {
    <# PURE. SUPPORT-SESSIONID-1 (framework SUPPORT-ACCESS-1 pt 3, 2026-12-11): the back office's support session id as a
       lowercase guid; anything else (missing, not a guid, the empty guid) = '' -- never a made-up one. #>
    param([AllowNull()]$Id)
    if ($null -eq $Id -or $Id -isnot [string]) { return '' }
    $s = "$Id".Trim().ToLowerInvariant()
    if ($s -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -or $s -eq '00000000-0000-0000-0000-000000000000') { return '' }
    return $s
}

function ConvertFrom-PimSupportConsentAnswer {
    <#
      PURE. Invardia's answer body -> { ok; consent; appId; sessionId (lowercase guid or ''); session = { state; open; level; maxUntil ([datetime] UTC);
      reason; ticketNumber; openedBy }; environmentId; unknownLevel; problem }. ok = $false + problem on ANY doubt: no object,
      no supportConsent, an appId that is not an id, a session state that is not open / closed, or an OPEN session without a
      readable maxUntil, or a MISSING / EMPTY consent level. A doubtful answer changes nothing (the caller acts only on ok).
      A consent level WORD this version does not know is not doubt: SUPPORT-ACCESS-1 "Unknown level values = 'none'" --
      consent none, the word kept in unknownLevel.
    #>
    param([AllowNull()]$Body)
    $o = [ordered]@{ ok = $false; consent = ''; unknownLevel = ''; appId = ''; sessionId = ''; environmentId = ''; activity = ''; session = [ordered]@{ state = ''; open = $false; level = ''; maxUntil = $null; reason = ''; ticketNumber = ''; openedBy = '' }; problem = '' }
    try {
        if ($null -eq $Body -or $Body -is [string] -or $Body -is [array]) { $o.problem = 'the answer is not an object'; return [pscustomobject]$o }
        $sc = $Body.supportConsent
        if ($null -eq $sc) { $o.problem = 'the answer carries no supportConsent'; return [pscustomobject]$o }
        $lv = "$($sc.level)".Trim().ToLowerInvariant()
        # SUPPORT-ACCESS-1 (framework): a MISSING or EMPTY level is DOUBT --
        # nothing changes (one malformed answer must never strip read access fleet-wide). Only an unrecognised WORD is none.
        if (-not $lv) { $o.problem = 'the answer carries no consent level'; return [pscustomobject]$o }
        # SUPPORT-ACCESS-1 pt 2 (2026-12-04): "Unknown level values = 'none'" -- a level WORD PIM does not know takes access
        # AWAY (no Support user), never keeps or widens it. Said in unknownLevel so the run's line names it.
        $o.unknownLevel = ''
        if ($lv -notin @(Get-PimSupportConsentLevels)) { $o.unknownLevel = $lv; $lv = 'none' }
        $o.consent = $lv
        $aid = "$($sc.appId)".Trim().ToLowerInvariant()
        if ($aid) {
            if ($aid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -or $aid -eq '00000000-0000-0000-0000-000000000000') { $o.problem = 'the Support app id in the answer is not an application id'; return [pscustomobject]$o }
            $o.appId = $aid
        }
        # SUPPORT-SESSIONID-1: the back office's session id (lowercase guid) while a session is open; additive -- a missing or
        # malformed one is '' and never doubt (the answer stays ok)
        $o.sessionId = ConvertTo-PimSupportSessionId $sc.sessionId
        $o.environmentId = "$($Body.environmentId)".Trim()
        $sp = $Body.support
        $st = if ($null -eq $sp) { 'closed' } else { "$($sp.state)".Trim().ToLowerInvariant() }
        if ($st -notin @('open', 'closed')) { $o.problem = "the support session state '$st' is not open or closed"; return [pscustomobject]$o }
        $o.session.state = $st
        # shown in the log and kept in the record, never decided on: the last activity by a person (a time), or what Invardia names instead
        foreach ($av in @($(if ($null -ne $sp) { $sp.activityAtUtc }), $sc.activityAtUtc)) {
            if ($o.activity -or -not "$av".Trim()) { continue }
            $ad = ConvertFrom-PimSupportConsentUtc $av
            $o.activity = if ($null -ne $ad) { Format-PimSupportConsentUtc $ad } else { (("$av" -replace '[^A-Za-z0-9 ._:#-]', ' ') -replace '\s+', ' ').Trim() }
            if ($o.activity.Length -gt 60) { $o.activity = $o.activity.Substring(0, 60) }
        }
        if ($st -eq 'open') {
            $mu = ConvertFrom-PimSupportConsentUtc $sp.maxUntil
            if (-not $mu) { $o.problem = 'the open support session has no readable end (maxUntil)'; return [pscustomobject]$o }
            $o.session.open = $true; $o.session.maxUntil = $mu
            # SUPPORT-ACCESS-1 pt 1: a session's level is troubleshoot or setup, word for word; anything else (also the database's
            # v1 words read / owner, none) = '' -- a session without a level never opens an admin access
            $sl = "$($sp.level)".Trim().ToLowerInvariant()
            $o.session.level = if ($sl -in @('troubleshoot', 'setup')) { $sl } else { '' }
            $o.session.reason = (("$($sp.reason)" -replace '[^A-Za-z0-9 ._@:#/()+,-]', ' ') -replace '\s+', ' ').Trim()
            if ($o.session.reason.Length -gt 120) { $o.session.reason = $o.session.reason.Substring(0, 120) }
            $o.session.ticketNumber = (("$($sp.ticketNumber)" -replace '[^A-Za-z0-9._#-]', '')).Trim()
            if ($o.session.ticketNumber.Length -gt 40) { $o.session.ticketNumber = $o.session.ticketNumber.Substring(0, 40) }
            $o.session.openedBy = (("$($sp.openedBy)" -replace '[^A-Za-z0-9 ._@:#/()+,-]', ' ') -replace '\s+', ' ').Trim()
            if ($o.session.openedBy.Length -gt 120) { $o.session.openedBy = $o.session.openedBy.Substring(0, 120) }
        }
        $o.ok = $true
    } catch { $o.ok = $false; $o.problem = "the answer could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" }
    return [pscustomobject]$o
}

function Invoke-PimSupportConsentHttp {
    <# The real seam: one GET, 15 s, @{ status; body; error } -- the update client's signal seam (PIM-InvardiaUpdate.ps1) when loaded. #>
    param([Parameter(Mandatory)][string]$Url, [hashtable]$Headers = @{})
    if (Get-Command Invoke-PimInvardiaSignalHttp -ErrorAction SilentlyContinue) { return (Invoke-PimInvardiaSignalHttp -Url $Url -Headers $Headers) }
    try {
        $r = Invoke-WebRequest -Uri $Url -Method GET -Headers $Headers -TimeoutSec 15 -UseBasicParsing -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; error = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        return @{ status = $code; body = $null; error = ((("$($_.Exception.Message)") -split "`n")[0]) }
    }
}

function Invoke-PimSupportConsentRead {
    <#
      Ask Invardia for this install's consent and support session. Never throws. -Http { param($Url, $Headers) } ->
      @{ status; body; error } (default Invoke-PimSupportConsentHttp: 15 s). ONE retry, only when there was no answer at all
      (status 0) or a gateway answer (502 / 503 / 504), after -RetryDelaySec. No install key = NO call.
      Returns @{ status; attempts; answer (ConvertFrom-PimSupportConsentAnswer); error }. The key is never in any text.
    #>
    param([scriptblock]$Http, [string]$BaseUrl = '', [AllowEmptyString()][AllowNull()][string]$InstallKey = '', [int]$RetryDelaySec = 5, [scriptblock]$Sleep)
    $key = "$InstallKey".Trim()
    # 2026-11-05 (a Community test install): the recorded reason must name the REAL cause (no key / not https), not the
    # empty answer's generic 'the answer is not an object'.
    $no = { param($e) $a0 = ConvertFrom-PimSupportConsentAnswer $null; $a0.problem = $e; @{ status = 0; attempts = 0; answer = $a0; error = $e } }
    if (-not $key) { return (& $no 'no install key -- the consent channel was not asked') }
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { 'https://invardia.com' }
    if ($base -notmatch '^(?i)https://') { return (& $no 'the Invardia address is not https -- the consent channel was not asked') }
    $url = "$base$(Get-PimSupportConsentPath)"
    $h = @{ 'x-invardia-install-key' = $key }
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $r = $null; $n = 0
    while ($n -lt 2) {
        $n++
        try { if ($Http) { $r = & $Http $url $h } else { $r = Invoke-PimSupportConsentHttp -Url $url -Headers $h } }
        catch { $r = @{ status = 0; body = $null; error = ((("$($_.Exception.Message)") -split "`n")[0]) } }
        $code = 0; try { $code = [int]$r.status } catch { $code = 0 }
        if (-not ($code -eq 0 -or $code -eq 502 -or $code -eq 503 -or $code -eq 504) -or $n -ge 2) { break }
        if ($RetryDelaySec -gt 0) { & $Sleep $RetryDelaySec }
    }
    $code = 0; try { $code = [int]$r.status } catch { $code = 0 }
    $err = ((("$($r.error)") -split "`n")[0]); if ($err.Contains($key)) { $err = 'the request failed' }
    $ans = $null
    if ($code -eq 200) { $ans = ConvertFrom-PimSupportConsentAnswer $r.body }
    else {
        $ans = ConvertFrom-PimSupportConsentAnswer $null
        $ans.problem = $(switch ($code) { 0 { "no answer from Invardia ($err)" } 401 { 'Invardia refused the install key (401)' } 403 { 'Invardia refused the install key (403)' } 404 { 'Invardia has no consent channel for this install (404)' } default { "Invardia answered HTTP $code" } })
    }
    return @{ status = $code; attempts = $n; answer = $ans; error = $err }
}

function ConvertFrom-PimSupportConsentState {
    <#
      PURE. The ONE JSON scalar of [pimsupport].[usp_SupportState] -> { installed; read; consented; appId; userExists;
      readOnly; legacyReader; inOwner; jitOpen; jitUntil; jitOpenedUtc; expiredOpen; problem }. A v1 procedure (not yet
      re-installed) sends no userExists -> $null (the decision then migrates). The same answer Get-PimSupportJitState
      reads -- a small copy here, so this file carries no security SQL (PIM-SupportJit.ps1 holds the install batches).
    #>
    param([AllowNull()]$Raw)
    $o = [ordered]@{ installed = $true; read = $false; consented = ''; appId = ''; userExists = $null; readOnly = $null; legacyReader = $null; inOwner = $null
                     jitOpen = $null; jitUntil = ''; jitOpenedUtc = ''; expiredOpen = 0; moduleMark = ''; problem = ''
                     # 3.1.97 (an older procedure sends none: '' / $null = not judged): what is missing of the rights the support SQL sets,
                     # how many token tables there are / the read role is kept out of, and the members of db_owner
                     rightsMissing = ''; tokenTables = $null; tokenDenies = $null; dbOwners = $null; dbOwnersOther = $null
                     # 3.1.118: rights nobody planned, '<name>: <right>' -- a security finding, never taken back ($null = an older procedure)
                     rightsExtra = $null }
    $t = "$Raw".Trim()
    if (-not $t.StartsWith('{')) { $o.problem = 'the database did not answer the support access state'; return [pscustomobject]$o }
    try { $a = $t | ConvertFrom-Json } catch { $o.problem = 'the support access state is not JSON'; return [pscustomobject]$o }
    $b = { param($n) if ($a.PSObject.Properties[$n]) { ([int]$a.$n -eq 1) } else { $null } }
    $o.read = $true
    # SUPPORT-OBJECTS-REFRESH-1: the installed module's own mark (v6 on); none = an older module ('')
    if ($a.PSObject.Properties['moduleMark']) { $o.moduleMark = "$($a.moduleMark)".Trim() }
    $o.consented = ConvertTo-PimSupportConsentLevel "$($a.consented)"; if (-not $o.consented) { $o.consented = "$($a.consented)".Trim().ToLowerInvariant() }
    if ($a.PSObject.Properties['appId']) { $o.appId = "$($a.appId)".Trim().ToLowerInvariant() }
    $o.userExists = & $b 'userExists'; $o.readOnly = & $b 'readOnly'; $o.legacyReader = & $b 'legacyReader'; $o.inOwner = & $b 'inOwner'
    $o['withdrawn'] = & $b 'withdrawn'   # R8-02: the customer withdrew the support access here ($null = an older procedure, not judged)
    $om = 0; if ($a.PSObject.Properties['openMarkers']) { $om = [int]$a.openMarkers }
    $o.jitOpen = ($om -gt 0)
    if ($a.PSObject.Properties['expiredOpen']) { $o.expiredOpen = [int]$a.expiredOpen }
    $gone = @()
    if ($a.PSObject.Properties['updaterMayRevoke'] -and "$($a.updaterMayRevoke)" -eq '0') { $gone += 'the updater''s right to run the support-grant sweep (EXECUTE on [pimsupport].[usp_SupportRevoke])' }
    if ($a.PSObject.Properties['tokenTables'] -and $a.PSObject.Properties['tokenDenies']) {
        $o.tokenTables = [int]$a.tokenTables; $o.tokenDenies = [int]$a.tokenDenies
        if ($o.tokenDenies -lt $o.tokenTables) { $gone += "database check 1 ($($o.tokenDenies) of $($o.tokenTables) in place)" }
    }
    # R8-01 (review round 1): the read role's write denies on the support markers + the consent (a db_owner Support user that takes
    # one back is found here, and the install step runs again); an older procedure sends neither field -> not judged
    if ($a.PSObject.Properties['markerDenies'] -and $a.PSObject.Properties['markerDeniesNeeded'] -and [int]$a.markerDenies -lt [int]$a.markerDeniesNeeded) {
        $gone += "the support markers' write protection ($([int]$a.markerDenies) of $([int]$a.markerDeniesNeeded) in place)"
    }
    $o.rightsMissing = $gone -join '; '
    if ($a.PSObject.Properties['dbOwners']) {
        # expected: dbo, the updater's own user (the caller), the support signer, the Support user while its access is open (the rule of
        # Get-PimDbOwnerReport, PIM-UpdaterOldUser.ps1); everyone else is reported by name, never removed
        $mem = @($a.dbOwners | Where-Object { $_ -and "$($_.name)" })
        $o.dbOwners = @($mem | ForEach-Object { "$($_.name)" })
        $o.dbOwnersOther = @($mem | Where-Object { -not ("$($_.name)" -ceq 'dbo' -or "$($_.me)" -eq '1' -or ("$($_.type)".Trim() -ceq 'C' -and "$($_.name)" -clike 'pimsupport_signer*') -or ("$($_.support)" -eq '1' -and $o.jitOpen)) } | ForEach-Object { "$($_.name)" })
    }
    if ($a.PSObject.Properties['userName'] -or $a.PSObject.Properties['execExtra'] -or $a.PSObject.Properties['roleExtra']) {
        $x = New-Object System.Collections.Generic.List[string]
        if ($a.PSObject.Properties['execExtra']) { foreach ($e in @($a.execExtra | Where-Object { $_ })) { $x.Add("$($e.name): EXECUTE on $($e.obj)") } }
        if ($a.PSObject.Properties['roleExtra']) { foreach ($e in @($a.roleExtra | Where-Object { $_ })) { $x.Add("pim_support_read: $($e.perm) on $($e.obj)$(if ($e.PSObject.Properties['col'] -and "$($e.col)") { " (column $($e.col))" })") } }
        if ($o.legacyReader) { $x.Add("$(if ($a.PSObject.Properties['userName'] -and "$($a.userName)") { "$($a.userName)" } else { 'the Support user' }): member of db_datareader") }
        $o.rightsExtra = @($x.ToArray())
    }
    if ($o.jitOpen) { $o.jitUntil = Format-PimSupportConsentUtc (ConvertFrom-PimSupportConsentUtc (Join-PimSupportConsentZ $a.jitUntil)) }
    if ($o.jitOpen -and $a.PSObject.Properties['jitOpenedUtc']) { $o.jitOpenedUtc = Format-PimSupportConsentUtc (ConvertFrom-PimSupportConsentUtc (Join-PimSupportConsentZ $a.jitOpenedUtc)) }
    return [pscustomobject]$o
}

function Format-PimSupportConsentOwners {
    <# PURE. The members of db_owner as one line, the ones that are not expected first. #>
    param([string[]]$Owners = @(), [string[]]$Other = @())
    $oth = @($Other | Where-Object { $_ }); $all = @($Owners | Where-Object { $_ })
    return "$(if ($oth.Count) { "NOT expected in db_owner: $($oth -join ', '); " })members of db_owner: $(if ($all.Count) { $all -join ', ' } else { 'none' })"
}

function Format-PimSupportConsentExtra {
    <# PURE. The rights nobody planned as one line; '' when there are none. #>
    param([string[]]$Extra = @())
    $x = @($Extra | Where-Object { $_ })
    if (-not $x.Count) { return '' }
    return "SECURITY FINDING, rights that are not planned (nothing was taken away): $($x -join ', ')"
}

function Join-PimSupportConsentZ {
    # PURE. A procedure time ('yyyy-MM-ddTHH:mm:ssZ' text, or a [datetime] from PowerShell 7) as something ConvertFrom-PimSupportConsentUtc reads.
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [datetime]) { return $Value }
    $t = "$Value".Trim(); if ($t -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$') { $t += 'Z' }
    return $t
}

function Get-PimSupportConsentDbState {
    <#
      Read the support access state through the SIGNED read procedure (EXECUTE only; the updater's role pim_updater has
      it from the support-session step; while it is still in the SQL admin group it is dbo). Never throws. A missing
      procedure = installed $false (the step has not run here -- a known state, not a doubt).
    #>
    param([AllowNull()][scriptblock]$Sql)
    if (-not $Sql) { return [pscustomobject]@{ installed = $null; read = $false; problem = 'no database session' } }
    try { return (ConvertFrom-PimSupportConsentState (& $Sql 'EXEC [pimsupport].[usp_SupportState];')) }
    catch {
        $m = ((("$($_.Exception.Message)") -split "`n")[0]).Trim()
        if ($m -match '(?i)Could not find stored procedure|Msg 2812|Invalid object name .pimsupport') {
            return [pscustomobject]@{ installed = $false; read = $true; consented = 'none'; appId = ''; userExists = $null; readOnly = $false; legacyReader = $null; inOwner = $null; jitOpen = $false; jitUntil = ''; jitOpenedUtc = ''; expiredOpen = 0; problem = 'time-limited support access is not set up on this install' }
        }
        # 2026-11-04 live proof at internal: an EARLIER (v1) support module grants its state procedure to the engine, not to
        # the updater -> "The EXECUTE permission was denied on the object 'usp_SupportState'". That is a KNOWN state (the module
        # predates this version), not doubt: report it as installed v1 (userExists $null) so the decision maps it to v2 with
        # ensure-read-user (the job installs the current module; never widens, never opens an admin access).
        if ($m -match "(?i)EXECUTE permission was denied on the object 'usp_SupportState'") {
            return [pscustomobject]@{ installed = $true; read = $true; consented = ''; appId = ''; userExists = $null; readOnly = $null; legacyReader = $null; inOwner = $null; jitOpen = $false; jitUntil = ''; jitOpenedUtc = ''; expiredOpen = 0; problem = 'an earlier support access module (its state is not readable by the updater) -- the step installs the current one' }
        }
        return [pscustomobject]@{ installed = $null; read = $false; problem = $m }
    }
}

function Get-PimSupportConsentHeldBy {
    <# PURE. SUPPORT-REASON-TICKET-1 (3.1.99): what keeps the support access open, for the reason a person reads. Invardia sends a sessionId
       only while a support SESSION is open; an open answer without one is held by a TICKET. With both, the ticket is named too (its end
       can be later than the session's, and Invardia sends the later one). Words only: nothing is decided on it. #>
    param([AllowNull()]$Answer)
    $s = if ($Answer) { $Answer.session } else { $null }
    $lv = if ($s) { "$($s.level)".Trim() } else { '' }; $tk = if ($s) { "$($s.ticketNumber)".Trim() } else { '' }
    $hasSession = [bool]($Answer -and $Answer.PSObject.Properties['sessionId'] -and "$($Answer.sessionId)".Trim())
    if (-not $hasSession -and $tk) { return "active support ticket $tk ($lv)" }
    return "open $lv support session$(if ($tk) { " (ticket $tk)" })"
}

function Get-PimSupportConsentDecision {
    <#
      PURE. (Invardia's answer, the database's state) -> the ONE action: nothing | ensure-read-user | remove-user |
      open-admin (with untilUtc) | close-admin, and the reason. -Answer: ConvertFrom-PimSupportConsentAnswer (or $null);
      -State: Get-PimSupportConsentDbState; -Last: the previous decision record (pim.Settings SupportConsentState) for the
      retry pause. Rules (framework "SUPPORT ACCESS" points 1 + 2):
        * an unreadable answer -> NOTHING (never close or open on doubt; an ended grant is closed by the sweep)
        * the state not readable -> NOTHING
        * none -> no Support database user at all: remove-user while one is there (or the step is not set up here)
        * read / troubleshoot -> the standing read-only user only; NEVER an admin access (an open one is closed) --
          framework SHARED-METHOD-1 pick 6 (2026-12-08): "Troubleshoot = READ-ONLY (PIM), never db_owner"
        * setup -> the read-only user, and db_owner while Invardia reports an open session of level setup (a support session, or an
          active ticket: Invardia then opens the next one by itself), each ending at
          the earlier of maxUntil and 8 h after the open (an open past maxUntil is closed even if Invardia still says open).
          A troubleshoot session, a session above the consent or a session without a level never opens it (an open one is
          closed).
        * a v1 install (read / owner, db_datareader) -> ensure-read-user: the job records Invardia's level, never widened
        * the database records another word than Invardia's level (e.g. troubleshoot from before SUPPORT-CONSENT-READ-SPLIT-1
          while Invardia says read) -> ensure-read-user: the job records it (and installs support module v5 on the way)
        * the same action failed less than -RetryMinutes ago -> nothing (said), so a broken install is not hit every 15 min
      Returns [pscustomobject]{ action; consent; appId; untilUtc; session; reason; note }.
    #>
    param([AllowNull()]$Answer, [AllowNull()]$State, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()]$Last = $null,
          [int]$RetryMinutes = (Get-PimSupportConsentRetryMinutes))
    $now = $NowUtc.ToUniversalTime()
    $d = [ordered]@{ action = 'nothing'; consent = ''; appId = ''; untilUtc = ''; session = ''; reason = ''; note = '' }
    $fin = { return [pscustomobject]$d }
    if (-not $Answer -or -not $Answer.ok) {
        $why = if ($Answer -and "$($Answer.problem)") { "$($Answer.problem)" } else { 'no answer' }
        $d.reason = "Invardia's consent could not be read ($why) -- nothing changes; an ended grant is closed by the sweep"
        return (& $fin)
    }
    $d.consent = "$($Answer.consent)"
    if ($Answer.PSObject.Properties['unknownLevel'] -and "$($Answer.unknownLevel)") { $d.note = "Invardia sent the consent level '$($Answer.unknownLevel)', which this version does not know -- applied as none" }
    $sess = $Answer.session
    $d.session = if ($sess -and $sess.open) { "open until $(Format-PimSupportConsentUtc $sess.maxUntil)$(if ($sess.level) { " ($($sess.level))" })" } else { 'closed' }
    if (-not $State -or (-not $State.read -and $State.installed -ne $false)) {
        $d.reason = "the support access state could not be read ($(if ($State) { "$($State.problem)" } else { 'no state' })) -- nothing changes"
        return (& $fin)
    }
    $installed = ($State.installed -ne $false)
    $v2 = ($installed -and $null -ne $State.userExists)
    $d.appId = if ("$($Answer.appId)") { "$($Answer.appId)" } elseif ("$($State.appId)") { "$($State.appId)" } else { '' }
    if ($installed -and $State.inOwner -and -not $State.jitOpen) { $d.note = ((@("$($d.note)") + @('the Support user holds db_owner outside any support session (not given by a grant) -- not taken here; the support access step removes the standing access')) | Where-Object { $_ }) -join '; ' }   # appended, never overwrites the unknown-level note

    # R8-02 (review round 1): the CUSTOMER withdrew the support access on this install (Grant-PimSupportAccess -Remove, recorded in
    # the database as consent none with its own SetBy). Invardia's channel never re-creates the Support user over it: nothing --
    # or, should anything be left (a user, an open grant), remove-user (consent none again; the install keeps the withdrawal).
    # Only a new grant by the customer (Grant-PimSupportAccess with a level) ends it.
    if ($installed -and $State.withdrawn -eq $true -and $d.consent -ne 'none') {
        if ($State.jitOpen -or $State.userExists -eq $true) {
            if (-not $d.appId) { $d.reason = 'the customer withdrew the support access here, but no Support app is known -- nothing to remove'; return (& $fin) }
            $d.action = 'remove-user'
            $d.reason = "the customer withdrew the support access here (Grant-PimSupportAccess -Remove), but a Support user or an open grant is there -- removed again; Invardia's consent $($d.consent) is not applied"
            return (Test-PimSupportConsentRetry -Decision $d -Last $Last -NowUtc $now -RetryMinutes $RetryMinutes)
        }
        $d.reason = "the customer withdrew the support access here (Grant-PimSupportAccess -Remove) -- Invardia's consent $($d.consent) is not applied; a new grant by the customer gives it again"
        return (& $fin)
    }
    if ($d.consent -eq 'none') {
        if ($installed -and $v2 -and $State.userExists -eq $false -and -not $State.jitOpen) { $d.reason = 'consent none: no Support database user -- as agreed'; return (& $fin) }
        if (-not $d.appId) { $d.reason = 'consent none, and no Support app is known (neither Invardia''s answer nor the database names one) -- nothing to remove'; return (& $fin) }
        $d.action = 'remove-user'
        $d.reason = $(if (-not $installed) { 'consent none: the support access is not set up here -- the step runs with none (no Support database user)' } elseif ($State.jitOpen) { 'consent none: an admin access is open -- every grant closed and the Support user removed' } else { 'consent none: the Support database user is there -- removed' })
    } else {
        if (-not $d.appId) { $d.reason = "consent $($d.consent), but Invardia's answer names no Support app and the database knows none -- nothing changes"; return (& $fin) }
        $open = [bool]($sess -and $sess.open -and $sess.maxUntil -and ([datetime]$sess.maxUntil) -gt $now)
        $sessLevel = if ($sess -and "$($sess.level)") { "$($sess.level)".Trim().ToLowerInvariant() } else { '' }   # a session without a level gives no admin
        # SHARED-METHOD-1 pick 6 (2026-12-08): consent setup AND a setup session only; troubleshoot / read / none never
        $admin = ($open -and (Test-PimSupportConsentSessionWithin -Session $sessLevel -Consent $d.consent))
        # 2026-11-04 live proof: an EARLIER (v1) module is first brought to the current one (ensure-read-user); an admin access
        # is opened only on the current module, on the next run -- never through the old procedures.
        if ($admin -and $installed -and -not $v2 -and -not $State.jitOpen) {
            $d.action = 'ensure-read-user'
            $d.reason = "consent $($d.consent) and an $(Get-PimSupportConsentHeldBy -Answer $Answer), but this install runs an earlier support access module -- the current one is installed first (read-only user); the admin access opens on the next run"
            return (Test-PimSupportConsentRetry -Decision $d -Last $Last -NowUtc $now -RetryMinutes $RetryMinutes)
        }
        if ($admin) {
            $cap = $now.AddHours((Get-PimSupportConsentMaxHours))
            $openedAt = ConvertFrom-PimSupportConsentUtc "$($State.jitOpenedUtc)"
            if ($State.jitOpen -and $openedAt) { $cap = $openedAt.AddHours((Get-PimSupportConsentMaxHours)) }     # 8 h from the OPEN, also when extended
            # Review round 1: the 8 hours count per support SESSION, not per opening -- after the cap closed it, the next run must
            # not open it again for the SAME session (sessionId). The cap runs from the FIRST opening this job recorded for that
            # session. An answer without a sessionId (held by an active ticket) keeps the per-opening cap (reopened while the
            # ticket is active, as designed).
            $sidNow = if ($Answer.PSObject.Properties['sessionId']) { ConvertTo-PimSupportSessionId "$($Answer.sessionId)" } else { '' }
            $sessCapped = $false
            if ($sidNow) {
                $firstOpen = $null
                foreach ($e in @((Repair-PimSupportSessionList -Previous $Last).sessions)) {
                    if (-not $e.PSObject.Properties['sessionId'] -or "$($e.sessionId)" -ne $sidNow) { continue }
                    $o = ConvertFrom-PimSupportConsentUtc "$($e.openedUtc)"
                    if ($o -and (-not $firstOpen -or $o -lt $firstOpen)) { $firstOpen = $o }
                }
                if ($firstOpen) { $c2 = $firstOpen.AddHours((Get-PimSupportConsentMaxHours)); if ($c2 -lt $cap) { $cap = $c2; $sessCapped = $true } }
            }
            $until = [datetime]$sess.maxUntil; if ($until -gt $cap) { $until = $cap }
            if ($until -le $now) {
                # the 8 hours of this session are used up while Invardia's session runs on: closed (a new session opens it again)
                if ($State.jitOpen) { $d.action = 'close-admin'; $d.reason = "the admin access reached $(Get-PimSupportConsentMaxHours) h after its open -- closed (never longer)" }
                elseif ($sessCapped) { $d.reason = "the admin access already had its $(Get-PimSupportConsentMaxHours) h in this support session -- not opened again (a new session opens it)" }
                else { $d.reason = 'the admin access reached its cap' }
                return (Test-PimSupportConsentRetry -Decision $d -Last $Last -NowUtc $now -RetryMinutes $RetryMinutes)
            }
            $d.untilUtc = Format-PimSupportConsentUtc $until
            $cur = ConvertFrom-PimSupportConsentUtc "$($State.jitUntil)"
            if ($State.jitOpen -and $State.inOwner -and $cur) {
                if ($cur -gt $until.AddSeconds(60)) { $d.action = 'close-admin'; $d.reason = "Invardia's session now ends at $($d.untilUtc), before the open grant ($(Format-PimSupportConsentUtc $cur)) -- closed; the next run opens it to the new end" }
                elseif ($cur -lt $until.AddSeconds(-60)) { $d.action = 'open-admin'; $d.reason = "Invardia's session runs to $($d.untilUtc) -- the open grant (to $(Format-PimSupportConsentUtc $cur)) is extended, at most $(Get-PimSupportConsentMaxHours) h after its open" }
                else { $d.reason = "consent $($d.consent), $(Get-PimSupportConsentHeldBy -Answer $Answer): admin until $(Format-PimSupportConsentUtc $cur) as Invardia's session says" }
            } else {
                $d.action = 'open-admin'
                $d.reason = "consent $($d.consent) and an $(Get-PimSupportConsentHeldBy -Answer $Answer): db_owner until $($d.untilUtc)"
            }
        } else {
            $why = if (-not ($sess -and $sess.open)) { 'the support session is closed' } elseif (-not $open) { "the support session ended at $(Format-PimSupportConsentUtc $sess.maxUntil)" } elseif ($d.consent -ne 'setup') { "consent $($d.consent) never gives an admin access (read only)" } elseif (-not $sessLevel) { 'the support session names no level (troubleshoot or setup)' } else { "a $sessLevel support session is read only -- only a setup session opens the admin access" }
            if ($State.jitOpen) { $d.action = 'close-admin'; $d.reason = "$why -- the open admin access is closed" }
            elseif (-not $installed -or -not $v2 -or -not $State.readOnly -or "$($State.consented)" -ne (Get-PimSupportConsentDbLevel $d.consent)) {
                $d.action = 'ensure-read-user'
                $d.reason = $(if (-not $installed) { "consent $($d.consent): the support access is not set up here -- the step runs (the standing read-only user)" }
                              elseif (-not $v2) { "consent $($d.consent): this install is on the v1 support access (read / owner, db_datareader) -- mapped to v2, never widened" }
                              elseif (-not $State.readOnly) { "consent $($d.consent): the standing read-only user is missing" }
                              else { "consent $($d.consent): the database records '$($State.consented)' -- Invardia's level is recorded" })
            } else { $d.reason = "consent $($d.consent): the standing read-only user is in place; $why" }
        }
    }
    return (Test-PimSupportConsentRetry -Decision $d -Last $Last -NowUtc $now -RetryMinutes $RetryMinutes)
}

function Test-PimSupportConsentRetry {
    # PURE. The same action that FAILED less than -RetryMinutes ago is not started again (said in the reason).
    param([Parameter(Mandatory)]$Decision, [AllowNull()]$Last, [datetime]$NowUtc, [int]$RetryMinutes)
    $d = $Decision
    # TAKING ACCESS AWAY is never paused -- a failed close-admin / remove-user is tried again on the
    # very next run, so an ended session's db_owner never outlives it by the retry pause. Only giving access backs off.
    if ("$($d.action)" -in @('close-admin', 'remove-user')) { return [pscustomobject]$d }
    if ("$($d.action)" -ne 'nothing' -and $Last -and "$($Last.action)" -eq "$($d.action)" -and "$($Last.result)" -eq 'failed') {
        # the value itself, never "$(...)" of it: that text was unreadable, so this pause never held (3.1.97 and older)
        $at = ConvertFrom-PimSupportStoredUtc $Last.atUtc
        if ($at -and $NowUtc -lt $at.AddMinutes($RetryMinutes)) {
            $d.reason = "$($d.reason) -- NOT started again yet: the same action failed at $(Format-PimSupportConsentUtc $at) ($("$($Last.detail)".Trim())); next try after $(Format-PimSupportConsentUtc $at.AddMinutes($RetryMinutes))"
            $d.action = 'nothing'
        }
    }
    return [pscustomobject]$d
}

function Get-PimSupportConsentRefreshDecision {
    <#
      PURE. SUPPORT-OBJECTS-REFRESH-1 (3.1.93): the support SQL objects (the consent CHECK with 'read', usp_SupportGrant v4/v5,
      usp_SupportRevoke, usp_SupportState) landed ONLY when a consent action ran the consent job; an install whose consent and
      state did not change kept the old ones. So when the base decision (Get-PimSupportConsentDecision) is 'nothing', the
      installed module mark (usp_SupportState's moduleMark, -State.moduleMark) is compared with -RunningMark (this code's); when
      it is OLDER, the consent job runs with the action that applies the SAME consent again -- ensure-read-user (read /
      troubleshoot / setup) or remove-user (none) -- and its install step (Invoke-PimSupportJitInstall, every consent action)
      re-creates + re-signs the procedures. Never widens: the consent is Invardia's, unchanged; never an admin access.
      SUPPORT-REPAIR-NO-ANSWER-1 (3.1.109): WITHOUT an answer from Invardia (no install key, refused, no line) the same repair runs with the
      consent the DATABASE itself records -- the same level again, for a Support user that is there and that the customer has not
      withdrawn. Until 3.1.108 such an install was never brought to this version's support SQL.
      Not refreshed (the base decision returned as it is, a note says why): any action already due (it runs the install step
      itself), an unreadable state (doubt), a module not set up / a v1 module (the base decision handles those), an
      OPEN admin access (after its close), a mark that is not readable as 'pim-support-jit v<N>', the mark current or newer, no
      Support app known, or a refresh started less than -RetryMinutes ago (-Last.refreshUtc) -- so a job on an older image is
      not started every 15 minutes. Returns the decision with refresh = $true when it refreshes.
      SUPPORT-SQL-VERSION-1 (3.1.93): -SqlVersion (Get-PimSupportConsentSqlVersion) COMPLEMENTS the mark: on the SAME mark, a
      support-sql 'differs' (the text changed without a new version line) or 'missing' (no version procedure yet) refreshes too
      (sqlRefresh = $true), under the very same gates. The mark keeps the ORDER (a newer installed mark is never refreshed back,
      whatever the hash says -- a hash cannot say older or newer); 'ok' / 'unknown' on the same mark = nothing.
    #>
    param([Parameter(Mandatory)]$Decision, [AllowNull()]$Answer, [AllowNull()]$State, [AllowNull()]$Last = $null, [datetime]$NowUtc = [datetime]::UtcNow,
          [string]$RunningMark = (Get-PimSupportConsentModuleMark), [int]$RetryMinutes = (Get-PimSupportConsentRetryMinutes), [AllowNull()]$SqlVersion = $null)
    $d = [ordered]@{}; foreach ($p in $Decision.PSObject.Properties) { $d[$p.Name] = $p.Value }
    $d['refresh'] = $false; $d['sqlRefresh'] = $false
    $fin = { return [pscustomobject]$d }
    $noteAdd = { param($t) $d['note'] = ((@("$($d['note'])", $t)) | Where-Object { "$_".Trim() }) -join '; ' }
    if ("$($d['action'])" -ne 'nothing') { return (& $fin) }
    if (-not $State -or -not $State.read -or $State.installed -eq $false -or $null -eq $State.userExists) { return (& $fin) }
    if (-not $Answer -or -not $Answer.ok) {
        # SUPPORT-REPAIR-NO-ANSWER-1: the level the database records, never another one; no user, withdrawn, or a word not known = nothing
        $own = "$($State.consented)".Trim().ToLowerInvariant()
        if ($State.userExists -ne $true -or $State.withdrawn -eq $true -or $own -notin @('read', 'troubleshoot', 'setup')) { return (& $fin) }
        $d['consent'] = $own; $d['appId'] = "$($State.appId)"
        & $noteAdd "Invardia's consent could not be read -- the level this install records ($own) is kept"
    }
    $haveP = $State.PSObject.Properties['moduleMark']
    $have = if ($haveP) { "$($State.moduleMark)".Trim() } else { '' }
    $hN = ConvertTo-PimSupportModuleMarkNumber $have; $rN = ConvertTo-PimSupportModuleMarkNumber $RunningMark
    if ($hN -lt 0 -or $rN -le 0 -or $hN -gt $rN) { return (& $fin) }
    $sqlState = if ($SqlVersion -and $SqlVersion.PSObject.Properties['state']) { "$($SqlVersion.state)".Trim().ToLowerInvariant() } else { '' }
    $sqlOld = ($hN -eq $rN -and $sqlState -in @('differs', 'missing'))
    # 3.1.97 review: the version can be this release's while a right it sets is gone (taken away later, or a token table made after it) --
    # the state procedure says so, and the same install step sets it again
    $rightsGone = if ($hN -eq $rN -and $State.PSObject.Properties['rightsMissing']) { "$($State.rightsMissing)".Trim() } else { '' }
    if ($hN -eq $rN -and -not $sqlOld -and -not $rightsGone) { return (& $fin) }
    $haveTxt = if ($have) { "'$have'" } else { 'no mark (before v6)' }
    $why = if ($hN -lt $rN) { "the support SQL objects are older ($haveTxt, this version '$RunningMark')" } elseif (-not $sqlOld) { "the support SQL is this release's, but missing: $rightsGone" } else { "the support SQL objects are not this release's (support-sql $sqlState, the same mark '$RunningMark')" }
    if ($State.jitOpen) { & $noteAdd "$why -- refreshed after the open admin access closes"; return (& $fin) }
    if (-not "$($d['appId'])") { & $noteAdd "$why, but no Support app is known -- not refreshed"; return (& $fin) }
    $lastAt = $null; $lastFailAt = $null
    if ($Last) {
        $lr = $null; $lres = ''; $lat = $null
        if ($Last -is [System.Collections.IDictionary]) { if ($Last.Contains('refreshUtc')) { $lr = $Last['refreshUtc'] }; if ($Last.Contains('result')) { $lres = "$($Last['result'])" }; if ($Last.Contains('atUtc')) { $lat = $Last['atUtc'] } }
        elseif ($Last -isnot [string]) { if ($Last.PSObject.Properties['refreshUtc']) { $lr = $Last.refreshUtc }; if ($Last.PSObject.Properties['result']) { $lres = "$($Last.result)" }; if ($Last.PSObject.Properties['atUtc']) { $lat = $Last.atUtc } }
        $lastAt = ConvertFrom-PimSupportStoredUtc $lr
        # a consent job that FAILED within the retry window (any action -- the base decision paused it to 'nothing') is not
        # started again through the refresh either
        if ($lres -eq 'failed') { $lastFailAt = ConvertFrom-PimSupportStoredUtc $lat; if ($lastFailAt -and (-not $lastAt -or $lastFailAt -gt $lastAt)) { $lastAt = $lastFailAt } }
    }
    $now = $NowUtc.ToUniversalTime()
    if ($lastAt -and $lastAt -le $now -and $now -lt $lastAt.AddMinutes($RetryMinutes)) {
        & $noteAdd "$why -- the last attempt (a refresh, or a consent job that failed) was at $(Format-PimSupportConsentUtc $lastAt); the next refresh after $(Format-PimSupportConsentUtc $lastAt.AddMinutes($RetryMinutes))"
        return (& $fin)
    }
    # R8-02: an install the customer withdrew is refreshed with consent none (remove-user), never with Invardia's level
    $d['action'] = $(if ("$($d['consent'])" -eq 'none' -or $State.withdrawn -eq $true) { 'remove-user' } else { 'ensure-read-user' })
    $d['refresh'] = $true
    $d['sqlRefresh'] = [bool]$sqlOld
    $d['untilUtc'] = ''
    $d['reason'] = "$why -- the consent job's install step brings them to this version; consent $($d['consent']) unchanged"
    return (& $fin)
}

function Get-PimSupportConsentCloseProof {
    <#
      PURE. SUPPORT-CLOSE-PROOF-1 (3.1.93, internal 2026-12-13: a close was reported failed because the consent job's log was
      not readable yet, while the converge read the Support user held no db_owner 23 min later). The CLOSE (close-admin /
      remove-user) is proven by the SAME direct database read the converge uses -- -State: the signed state procedure as the
      updater read it AFTER the job (IS_ROLEMEMBER db_owner of the Support user, its open grant markers, whether the user
      exists) -- never by the job's own log or result line. -Job: the consent job's answer (ok, problems, sqlAdminGroup).
        database part   proven  = read: no open grant AND the Support user holds no db_owner (remove-user: no Support user)
                        open    = read: a grant is still open (remove-user: the user is still there) -> failed
                        held    = read: no grant open, but the user holds db_owner (IS_ROLEMEMBER, the real membership) -> FAILED
                                  (R8-01, review round 1: the markers alone never prove a close -- a marker revoked or deleted by
                                  the Support user itself, or a legacy standing owner, both leave db_owner; the close is proven only
                                  when the read shows no db_owner; a legacy owner stays the legacy-owner step's to remove)
                        pending = NOT READ (no database session / an error) -> NOT PROVEN YET: result 'pending', never 'failed';
                                  re-checked on the next run (Get-PimSupportConsentCloseRecheck)
        SQL admin group the job's group close (a Graph read): still-member = failed; a close that could not read it = pending
                        (re-checked by running the close again, at most once per -RetryMinutes); a state that was read = proven.
                        NO state (the job did not start, stopped, or was skipped) = pending too, never 'ok';
                        'not-checked' only when the job SAYS the group was not its to check (groupExpected = $false)
      A one-time job left in the resource group stays a failure (it carries the SQL admin identity). Every other job problem
      (no log line, an execution that ended otherwise) is REPORTED in the detail but proves nothing either way.
      Returns { result = ok | pending | failed; db; group; detail }.
    #>
    param([Parameter(Mandatory)][string]$Action, [AllowNull()]$State, [AllowNull()]$Job)
    $probs = @(@($(if ($Job) { $Job.problems } else { @() })) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $grpRx = '(?i)^the close did NOT remove all admin access|^the SQL admin group close stopped'
    $groupProbs = @($probs | Where-Object { $_ -match $grpRx })
    $leftover = @($probs | Where-Object { $_ -match '(?i)is STILL in resource group' })
    $other = @($probs | Where-Object { $_ -notmatch $grpRx -and $_ -notmatch '(?i)is STILL in resource group' })
    $gState = if ($Job -and $Job.sqlAdminGroup) { "$($Job.sqlAdminGroup)".Trim().ToLowerInvariant() } else { '' }
    $db = 'pending'
    if ($State -and $State.read) {
        if ("$Action" -eq 'remove-user') {
            if ($State.jitOpen -or $State.userExists -eq $true) { $db = 'open' } elseif ($State.userExists -eq $false) { $db = 'proven' }
        } else {
            if ($State.jitOpen) { $db = 'open' } elseif ($State.inOwner -eq $false) { $db = 'proven' } elseif ($State.inOwner -eq $true) { $db = 'held' }
        }
    }
    $group = if ($gState -eq 'still-member' -or @($groupProbs | Where-Object { $_ -match '(?i)STILL a member|still an owner|STILL pending' }).Count) { 'open' } elseif ($groupProbs.Count) { 'pending' } elseif ($gState -in @('not-member', 'removed', 'no-group', 'no-sp')) { 'proven' } elseif (-not $gState -and $Job -and $Job.groupExpected -is [bool] -and -not $Job.groupExpected) { 'not-checked' } else { 'pending' }
    $dbTxt = switch ($db) {
        'proven'  { $(if ("$Action" -eq 'remove-user') { 'proven by the database read: the Support user is gone (no db_owner, no open grant)' } else { 'proven by the database read: no grant is open and the Support user holds no db_owner' }) }
        'open'    { $(if ("$Action" -eq 'remove-user') { 'the database read shows the Support user still there' } else { 'the database read shows an admin access still open' }) }
        'held'    { 'NOT CLOSED: the database read shows no grant open, but the Support user STILL holds db_owner (its real membership; a grant marker never proves the close) -- a legacy standing owner is removed by the legacy owner step, any other case is a finding' }
        default   { "NOT PROVEN YET: the database could not be read after the close ($(if ($State -and "$($State.problem)") { "$($State.problem)" } else { 'no state' })) -- re-checked on the next run" }
    }
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add($dbTxt)
    if ($group -eq 'open') { $parts.Add("SQL admin group: $($groupProbs -join '; ')") }
    elseif ($group -eq 'pending') { $parts.Add("SQL admin group NOT PROVEN YET ($(if ($groupProbs.Count) { $groupProbs -join '; ' } else { 'the close did not report its state' })) -- re-checked by the next close run") }
    if ($leftover.Count) { $parts.Add($leftover -join '; ') }
    if ($other.Count) { $parts.Add("the job's own report (not the proof): $($other -join '; ')") }
    # R8-01 (review round 1): 'held' = the Support user still in db_owner after the close -> failed, whatever the job says
    $result = if ($db -eq 'open' -or $db -eq 'held' -or $group -eq 'open' -or $leftover.Count) { 'failed' }
              elseif ($db -eq 'pending' -or $group -eq 'pending') { 'pending' }
              else { 'ok' }
    return [pscustomobject]@{ result = $result; db = $db; group = $group; detail = ($parts -join '; ') }
}

function Get-PimSupportConsentCloseAction {
    # PURE. The close the carried proof belongs to: closeProofAction, else (a record without it) the record's own action; '' = none.
    param([AllowNull()]$Last)
    foreach ($k in 'closeProofAction', 'action') {
        $v = ''
        if ($Last -is [System.Collections.IDictionary]) { if ($Last.Contains($k)) { $v = "$($Last[$k])" } }
        elseif ($null -ne $Last -and $Last -isnot [string] -and $Last.PSObject.Properties[$k]) { $v = "$($Last.$k)" }
        if ($v -in @('close-admin', 'remove-user')) { return $v }
    }
    return ''
}

function Get-PimSupportConsentCloseRecheck {
    <#
      PURE. SUPPORT-CLOSE-PROOF-1: a run AFTER a close that was not proven yet. Driven by the CARRIED proof
      (-Last.closeProof 'pending' + closeProofAction), not by the last record's action / result -- a skipped close run or another
      action in between (e.g. an objects refresh) never loses it; only a proven / failed close or a new admin open ends it.
      Only when this run's own decision is 'nothing' (a decided action runs and is judged by itself), and not while an admin
      session is open (its own end closes and proves):
        the database part was pending -> recheck 'db': this run's state read is the proof (Get-PimSupportConsentCloseProof)
        the SQL admin group part was pending -> the SAME close action runs again (recheck 'job'), at most once per -RetryMinutes
                                                after the last close run (-Last.closeCheckedUtc); before that the record stays
                                                pending, said in the note
      Returns the decision with recheck = '' | 'db' | 'job'.
    #>
    param([Parameter(Mandatory)]$Decision, [AllowNull()]$Last, [datetime]$NowUtc = [datetime]::UtcNow, [int]$RetryMinutes = (Get-PimSupportConsentRetryMinutes))
    $d = [ordered]@{}; foreach ($p in $Decision.PSObject.Properties) { $d[$p.Name] = $p.Value }
    $d['recheck'] = ''
    $g = { param($n) if ($null -eq $Last -or $Last -is [string]) { return $null }; if ($Last -is [System.Collections.IDictionary]) { if ($Last.Contains($n)) { return $Last[$n] }; return $null }; if ($Last.PSObject.Properties[$n]) { return $Last.$n }; return $null }
    $la = Get-PimSupportConsentCloseAction -Last $Last
    if ("$($d['action'])" -ne 'nothing' -or "$(& $g 'closeProof')" -ne 'pending' -or -not $la) { return [pscustomobject]$d }
    # judged against TODAY's consent. Not read = nothing is re-checked now (the proof stays pending). Consent
    # given back since a remove-user = the user is allowed again: only the ADMIN access is still to be proven closed -> close-admin
    # (a remove-user would set the consent to none and drop the user Invardia's consent allows).
    if (-not "$($d['consent'])".Trim()) { return [pscustomobject]$d }
    if ($la -eq 'remove-user' -and "$($d['consent'])" -ne 'none') { $la = 'close-admin' }
    $d['closeAction'] = $la
    if ("$($d['consent'])" -eq 'setup' -and "$($d['session'])" -match '^open until (\S+)') {
        $se = ConvertFrom-PimSupportConsentUtc $Matches[1]
        if ($se -and $se -gt $NowUtc.ToUniversalTime()) { return [pscustomobject]$d }   # a session past its end is not open, whatever the answer says
    }
    if ("$(& $g 'closeProofGroup')" -eq 'pending') {
        $at = ConvertFrom-PimSupportStoredUtc (& $g 'closeCheckedUtc')
        $now = $NowUtc.ToUniversalTime()
        if (-not $at -or $now -ge $at.AddMinutes($RetryMinutes)) {
            $d['action'] = $la; $d['recheck'] = 'job'; $d['untilUtc'] = ''
            $d['reason'] = "the close at $(ConvertTo-PimSupportStoredUtcText (& $g 'atUtc')) is not proven yet (the SQL admin group could not be read) -- the close runs again to prove it"
            return [pscustomobject]$d
        }
        $d['note'] = ((@("$($d['note'])", "the close is not proven yet (the SQL admin group could not be read); it runs again after $(Format-PimSupportConsentUtc $at.AddMinutes($RetryMinutes))")) | Where-Object { "$_".Trim() }) -join '; '
    }
    $d['recheck'] = 'db'
    return [pscustomobject]$d
}

function Repair-PimSupportSessionList {
    <#
      PURE. HEARTBEAT-TRUTH-1 (3.1.99): the stored sessions (-Previous: the record) with every time as ISO UTC text, ready to be
      written again. Until 3.1.97 the second write turned each time into 'MM/dd/yyyy HH:mm:ss'; that text is read back (the same
      moment, to the second). Nothing is guessed: another text stays as it is and is counted as unreadable.
      A closedUtc AFTER the session's own end was never that session's close: with an unreadable end, a later session's close was written
      on every session that had ended by itself. When it really ended is not known, so closedUtc goes back to $null (still open, or
      ended by itself at untilUtc), closedEstimatedUtc = untilUtc says the end is ESTIMATED, and closedUtcRemoved keeps the time
      that was taken out. Running it again changes nothing.
      Returns @{ sessions = [object[]]; repaired; estimated; unreadable } (sessions changed / found in this call).
    #>
    param([AllowNull()]$Previous)
    $out = @{ sessions = @(); repaired = 0; estimated = 0; unreadable = 0 }
    $prev = $null
    if ($Previous -is [System.Collections.IDictionary]) { if ($Previous.Contains('sessions')) { $prev = $Previous['sessions'] } }
    elseif ($Previous -and $Previous -isnot [string] -and $Previous.PSObject.Properties['sessions']) { $prev = $Previous.sessions }
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($s in @($prev)) {
        if ($null -eq $s) { continue }
        $g = { param($n) if ($s -is [System.Collections.IDictionary]) { if ($s.Contains($n)) { $s[$n] } } elseif ($s.PSObject.Properties[$n]) { $s.$n } }
        $e = [pscustomobject][ordered]@{ openedUtc = ''; untilUtc = ''; closedUtc = $null; level = "$(& $g 'level')"; reason = "$(& $g 'reason')"; ticket = "$(& $g 'ticket')"; openedBy = "$(& $g 'openedBy')" }
        $fixed = $false; $bad = $false
        foreach ($k in 'openedUtc', 'untilUtc', 'closedUtc') {
            $raw = & $g $k; $txt = ConvertTo-PimSupportStoredUtcText $raw
            if (-not $txt.Trim()) { continue }
            $e.$k = $txt
            if ($null -eq (ConvertFrom-PimSupportConsentUtc $txt)) { $bad = $true } elseif ($raw -is [string] -and $null -eq (ConvertFrom-PimSupportConsentUtc $raw)) { $fixed = $true }
        }
        # carried: what an earlier run already marked; else judged now
        $est = ConvertFrom-PimSupportStoredUtc (& $g 'closedEstimatedUtc'); $was = "$(ConvertTo-PimSupportStoredUtcText (& $g 'closedUtcRemoved'))"
        $end = ConvertFrom-PimSupportConsentUtc $e.untilUtc; $cl = ConvertFrom-PimSupportConsentUtc $e.closedUtc
        if ($null -ne $end -and $null -ne $cl -and $cl -gt $end) { $was = $e.closedUtc; $e.closedUtc = $null; $est = $end; $out.estimated++ }
        if ($null -ne $est) { $e | Add-Member -NotePropertyName 'closedEstimatedUtc' -NotePropertyValue (Format-PimSupportConsentUtc $est) -Force }
        if ($was) { $e | Add-Member -NotePropertyName 'closedUtcRemoved' -NotePropertyValue $was -Force }
        # SUPPORT-SESSIONID-1: the id the session was opened for is kept as it was recorded (lowercase guid); none / malformed = left out
        $sidPrev = ConvertTo-PimSupportSessionId (& $g 'sessionId')
        if ($sidPrev) { $e | Add-Member -NotePropertyName 'sessionId' -NotePropertyValue $sidPrev -Force }
        if ($fixed) { $out.repaired++ }; if ($bad) { $out.unreadable++ }
        $list.Add($e)
    }
    $out.sessions = $list.ToArray()
    return $out
}

function Update-PimSupportSessionList {
    <#
      PURE. SUPPORT-ACCESS-1 pt 3: the list of support sessions this job opened, after this run -> @( { openedUtc; untilUtc;
      closedUtc ($null = still open or ended by itself); level (troubleshoot | setup: the level of the session it was opened for); reason;
      ticket; openedBy; sessionId? (SUPPORT-SESSIONID-1: the supportConsent.sessionId it was opened for, lowercase; absent
      when the answer had none) } ), newest first, at most Get-PimSupportSessionsMax. Only a SUCCESSFUL action changes it:
        open-admin, nothing open before -> a new entry; open-admin on an open one (extended) -> the newest open entry's untilUtc
        close-admin / remove-user -> every entry still open gets closedUtc = now
    #>
    param([AllowNull()]$Previous, [AllowNull()]$Decision, [AllowNull()]$Answer, [string]$Result = '', [bool]$WasOpen = $false, [datetime]$NowUtc = [datetime]::UtcNow, [bool]$AdminClosed = $false)
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @((Repair-PimSupportSessionList -Previous $Previous).sessions)) { $list.Add($e) }   # every time as ISO, never as it was read
    $act = if ($Decision) { "$($Decision.action)" } else { '' }
    if ($Result -eq 'ok' -and $act -eq 'open-admin') {
        $openNow = @($list | Where-Object { -not $_.closedUtc -and -not $_.PSObject.Properties['closedEstimatedUtc'] }) | Select-Object -First 1
        if ($WasOpen -and $openNow) { $openNow.untilUtc = "$($Decision.untilUtc)" }
        else {
            $sess = if ($Answer) { $Answer.session } else { $null }
            # SUPPORT-ACCESS-1 pt 1 (owner 2026-12-05): the level of the session it was opened for (troubleshoot or setup)
            $lvNew = if ($sess -and "$($sess.level)" -in @('troubleshoot', 'setup')) { "$($sess.level)" } else { 'setup' }
            $new = [pscustomobject][ordered]@{ openedUtc = (Format-PimSupportConsentUtc $NowUtc); untilUtc = "$($Decision.untilUtc)"; closedUtc = $null; level = $lvNew
                                               reason = $(if ($sess) { "$($sess.reason)" } else { '' }); ticket = $(if ($sess) { "$($sess.ticketNumber)" } else { '' }); openedBy = $(if ($sess) { "$($sess.openedBy)" } else { '' }) }
            # SUPPORT-SESSIONID-1 (framework SUPPORT-ACCESS-1 pt 3, 2026-12-11): the supportConsent.sessionId this session was
            # opened for, lowercase; a missing / malformed id is LEFT OUT (never a made-up one)
            $sidNew = if ($Answer -and $Answer.PSObject.Properties['sessionId']) { ConvertTo-PimSupportSessionId "$($Answer.sessionId)" } else { '' }
            if ($sidNew) { $new | Add-Member -NotePropertyName 'sessionId' -NotePropertyValue $sidNew -Force }
            $list.Insert(0, $new)
        }
    }
    # a close is recorded when the run succeeded OR the read-back shows the admin access closed (a later step, e.g. the SQL
    # admin group, may still fail -- that does not keep the session "open"). Only sessions whose end is still ahead are closed
    # now: one that reached its end closed by itself and keeps closedUtc $null
    if ($act -in @('close-admin', 'remove-user') -and ($Result -eq 'ok' -or $AdminClosed)) {
        foreach ($s in $list) {
            if ($s.closedUtc) { continue }
            $end = ConvertFrom-PimSupportConsentUtc $s.untilUtc
            if ($end -and $end -le $NowUtc.ToUniversalTime()) { continue }
            # an end that is there but cannot be read: whether this session was still open is not known, so no close time is made up for it
            if (-not $end -and "$($s.untilUtc)".Trim()) { continue }
            $s.closedUtc = (Format-PimSupportConsentUtc $NowUtc)
        }
    }
    $max = Get-PimSupportSessionsMax
    return @($list | Select-Object -First $max)
}

function Invoke-PimSupportConsentStep {
    <#
      The updater's step, on EVERY run. NEVER throws, never fails the update. Seams:
        -Http      { param($Url, $Headers) } -> @{ status; body; error }   (default: the 15 s GET)
        -Sql       { param($Query) } ONE scalar from the PIM database as the updater ($null = no store)
        -StartJob  { param($Decision, $Answer) } -> @{ ok; status; problems[] }: ONE run of the support SQL job with that
                   action, waited for (the updater builds it from tools/setup/_PimSupportSqlJob.ps1, mode consent)
        -GetLast / -SetLast  the previous record / record this one (pim.Settings SupportConsentState) -- for the heartbeat
      Returns { ok; action; started; jobOk; line; record; answer; appId }. ok = $false only when a due action could not be applied.
    #>
    param([scriptblock]$Http, [string]$BaseUrl = '', [AllowEmptyString()][AllowNull()][string]$InstallKey = '', [AllowNull()][scriptblock]$Sql,
          [AllowNull()][scriptblock]$StartJob, [AllowNull()][scriptblock]$GetLast, [AllowNull()][scriptblock]$SetLast,
          [datetime]$NowUtc = [datetime]::UtcNow, [int]$RetryDelaySec = 5, [scriptblock]$Sleep)
    # SUPPORT-SQL-JIT-1: answer + appId are handed on to the caller (the updater's SQL admin group step was retired with its library;
    # support database access is the SQL-level JIT of the support SQL access job), and the record carries an earlier record's
    # sqlGroup forward unchanged -- this step never reads or changes it.
    $out = [ordered]@{ ok = $true; action = 'nothing'; started = $false; jobOk = $null; line = ''; record = $null; answer = $null; appId = '' }
    try {
        $last = $null; if ($GetLast) { try { $last = & $GetLast; if ($last -is [string] -and "$last".Trim().StartsWith('{')) { $last = "$last" | ConvertFrom-Json } } catch { $last = $null } }
        $rd = Invoke-PimSupportConsentRead -Http $Http -BaseUrl $BaseUrl -InstallKey $InstallKey -RetryDelaySec $RetryDelaySec -Sleep $Sleep
        $st = Get-PimSupportConsentDbState -Sql $Sql
        # SUPPORT-SQL-VERSION-1 (3.1.93): the installed support SQL version (the signed version procedure, EXECUTE only) -- read
        # only where the support objects are set up and the state was read; not set up = missing (no call)
        $sv = if ($st -and $st.installed -eq $false) { [pscustomobject]@{ state = 'missing'; installed = ''; running = (Get-PimSupportConsentSqlHash); detail = 'the support access is not set up on this install' } }
              elseif ($st -and $st.read) { Get-PimSupportConsentSqlVersion -Sql $Sql }
              else { [pscustomobject]@{ state = 'unknown'; installed = ''; running = (Get-PimSupportConsentSqlHash); detail = 'not read: the support access state could not be read' } }
        $dec = Get-PimSupportConsentDecision -Answer $rd.answer -State $st -NowUtc $NowUtc -Last $last
        # SUPPORT-OBJECTS-REFRESH-1 (3.1.93): no consent change, but the installed support SQL objects are older than this code's
        # (the module mark) or not this release's (support-sql differs / missing, SUPPORT-SQL-VERSION-1) -> the consent job's
        # install step runs (same consent; at most once in the retry window)
        $dec = Get-PimSupportConsentRefreshDecision -Decision $dec -Answer $rd.answer -State $st -Last $last -NowUtc $NowUtc -SqlVersion $sv
        # SUPPORT-CLOSE-PROOF-1: a close that was not proven yet is re-checked (the database read now; the group by a close re-run)
        $dec = Get-PimSupportConsentCloseRecheck -Decision $dec -Last $last -NowUtc $NowUtc
        $out.answer = $rd.answer; $out.appId = "$($dec.appId)"
        $out.action = "$($dec.action)"
        $res = 'ok'; $detail = ''
        $after = $st
        $closeProof = $null; $closeRan = $false
        if ($dec.action -ne 'nothing') {
            if (-not $StartJob) { $res = 'failed'; $detail = 'no way to start the support SQL job in this run' }
            else {
                $out.started = $true
                $j = $null
                try { $j = & $StartJob $dec $rd.answer } catch { $j = @{ ok = $false; status = ''; problems = @("the job could not be started: $((("$($_.Exception.Message)") -split "`n")[0])") } }
                $out.jobOk = [bool]($j -and $j.ok)
                if ($j -and $j.skipped) {
                    # another updater execution is applying it right now (its one-time job is there): left to it, not a failure
                    $out.started = $false; $out.jobOk = $null; $res = 'skipped'; $detail = "not started: $($j.reason)"
                }
                elseif (-not $out.jobOk) { $res = 'failed'; $detail = (@(@($j.problems) | Where-Object { "$_" }) -join '; '); if (-not $detail) { $detail = "the job ended '$($j.status)'" } }
                # READ BACK: the state as the job left it
                $after = Get-PimSupportConsentDbState -Sql $Sql
                if ($res -ne 'skipped' -and "$($dec.action)" -in @('close-admin', 'remove-user')) {
                    # SUPPORT-CLOSE-PROOF-1: the close is proven by the direct database read, never by the job's log
                    $closeRan = $true
                    $closeProof = Get-PimSupportConsentCloseProof -Action "$($dec.action)" -State $after -Job $j
                    $res = "$($closeProof.result)"; $detail = "$($closeProof.detail)"
                }
                elseif ($res -eq 'skipped' -and "$($dec.action)" -in @('close-admin', 'remove-user')) {
                    # a due close that did not run proves nothing -- it stays pending (closeRan stays false: the
                    # next run may start it at once), whatever the next run decides
                    $closeProof = [pscustomobject]@{ result = 'pending'; db = 'pending'; group = 'pending'; detail = '' }
                }
                elseif ($out.jobOk -and $after.read) {
                    $miss = switch ($dec.action) {
                        'ensure-read-user' { if (-not $after.readOnly) { 'the read-only user is not there' } }
                        'remove-user'      { if ($after.userExists -ne $false) { 'the Support user is still there' } }
                        'open-admin'       { if (-not ($after.inOwner -and $after.jitOpen)) { 'no open admin access' } }
                        'close-admin'      { if ($after.jitOpen) { 'an admin access is still open' } }
                    }
                    # SUPPORT-OBJECTS-REFRESH-1: a refresh is read back by the module mark too
                    if (-not $miss -and $dec.refresh -and (ConvertTo-PimSupportModuleMarkNumber "$($after.moduleMark)") -lt (ConvertTo-PimSupportModuleMarkNumber (Get-PimSupportConsentModuleMark))) {
                        $miss = "the support SQL objects still read $(if ("$($after.moduleMark)") { "'$($after.moduleMark)'" } else { 'no mark (before v6)' }), not '$(Get-PimSupportConsentModuleMark)'"
                    }
                    if ($miss) { $res = 'failed'; $detail = "read back: $miss" }
                } elseif ($out.jobOk) { $detail = "the job read it back; the updater could not ($($after.problem))" }
                # SUPPORT-SQL-VERSION-1: every consent job runs the install step -- the version is read again after it; a refresh
                # the version started is read back by it (still differs / missing = failed, never ok)
                if ($res -ne 'skipped' -and $after -and $after.read -and $after.installed -ne $false) {
                    $sv = Get-PimSupportConsentSqlVersion -Sql $Sql
                    if ($res -eq 'ok' -and $dec.refresh -and "$($sv.state)" -in @('differs', 'missing')) { $res = 'failed'; $detail = "read back: support-sql still $($sv.state) -- $($sv.detail)" }
                    elseif ($res -eq 'ok' -and $dec.refresh -and $after.PSObject.Properties['rightsMissing'] -and "$($after.rightsMissing)") { $res = 'failed'; $detail = "read back: still missing: $($after.rightsMissing)" }
                }
            }
        } elseif ($dec.recheck -eq 'db') {
            # SUPPORT-CLOSE-PROOF-1: the last close was not proven yet -- this run's direct database read is the proof
            $lastGroup = ''; if ($last -is [System.Collections.IDictionary]) { if ($last.Contains('closeProofGroup')) { $lastGroup = "$($last['closeProofGroup'])" } } elseif ($last -and $last -isnot [string] -and $last.PSObject.Properties['closeProofGroup']) { $lastGroup = "$($last.closeProofGroup)" }
            $lastAction = "$($dec.closeAction)"
            # this run reads the DATABASE only: the group part is the carried one (put back right below)
            $closeProof = Get-PimSupportConsentCloseProof -Action $lastAction -State $st -Job ([pscustomobject]@{ ok = $true; problems = @(); sqlAdminGroup = ''; groupExpected = $false })
            if ($lastGroup -eq 'pending' -and $closeProof.result -eq 'ok') { $closeProof = [pscustomobject]@{ result = 'pending'; db = $closeProof.db; group = 'pending'; detail = "$($closeProof.detail); the SQL admin group is still not proven" } }
            elseif ($lastGroup -and $lastGroup -ne 'pending') { $closeProof.group = $lastGroup }
            $res = "$($closeProof.result)"
            $detail = "re-check of the close of $(if ($last -isnot [string] -and $last) { if ($last -is [System.Collections.IDictionary]) { ConvertTo-PimSupportStoredUtcText $last['atUtc'] } else { ConvertTo-PimSupportStoredUtcText $last.atUtc } }): $($closeProof.detail)"
        }
        $out.ok = ($res -ne 'failed')
        $stateText = if ($after -and $after.read) { "read-only $(if ($after.readOnly) { 'yes' } else { 'no' }), admin $(if ($after.jitOpen) { "open until $($after.jitUntil)" } else { 'closed' })" } else { 'state not read' }
        $actShown = if ($dec.recheck -eq 'db') { "nothing (re-check of the close: $res)" } else { "$($dec.action)$(if ($dec.action -ne 'nothing') { " ($res)" })" }
        $out.line = "support consent: $(if ($rd.answer.ok) { "Invardia says $($rd.answer.consent), session $($dec.session)" } else { 'Invardia not read' }) -> $actShown -- $($dec.reason)$(if ($detail) { " -- $detail" }); $stateText; support-sql $($sv.state)$(if ($dec.note) { " -- NOTE: $($dec.note)" })"
        # SUPPORT-CLOSE-PROOF-1: a re-check of a close that was not proven yet is recorded under that close's action (so a
        # re-check that is still pending is re-checked again on the next run, and a proven one closes the session)
        $recAction = "$($dec.action)"
        if ($dec.recheck -eq 'db') { $recAction = "$($dec.closeAction)" }
        $out.record = [pscustomobject][ordered]@{
            atUtc = (Format-PimSupportConsentUtc $NowUtc); action = $recAction; result = $res; detail = $detail; reason = "$($dec.reason)"
            consent = "$($dec.consent)"; session = "$($dec.session)"; untilUtc = "$($dec.untilUtc)"; invardiaStatus = [int]$rd.status
            readOnly = $(if ($after -and $after.read) { $after.readOnly } else { $null }); jitOpen = $(if ($after -and $after.read) { $after.jitOpen } else { $null }); jitUntil = $(if ($after -and $after.read) { "$($after.jitUntil)" } else { '' })
        }
        # SUPPORT-OBJECTS-REFRESH-1: when a refresh was STARTED (refreshUtc, carried forward otherwise -- the hourly clock) and the
        # module mark this run read back (for the heartbeat / support)
        $rfPrev = ''
        if ($last -is [System.Collections.IDictionary]) { if ($last.Contains('refreshUtc')) { $rfPrev = ConvertTo-PimSupportStoredUtcText $last['refreshUtc'] } }
        elseif ($last -and $last -isnot [string] -and $last.PSObject.Properties['refreshUtc']) { $rfPrev = ConvertTo-PimSupportStoredUtcText $last.refreshUtc }
        $out.record | Add-Member -NotePropertyName 'refresh' -NotePropertyValue ([bool]$dec.refresh) -Force
        $out.record | Add-Member -NotePropertyName 'refreshUtc' -NotePropertyValue $(if ($dec.refresh -and $out.started) { Format-PimSupportConsentUtc $NowUtc } else { $rfPrev }) -Force
        $out.record | Add-Member -NotePropertyName 'moduleMark' -NotePropertyValue $(if ($after -and $after.read -and $after.PSObject.Properties['moduleMark']) { "$($after.moduleMark)" } else { '' }) -Force
        # SUPPORT-SQL-VERSION-1: the setup step support-sql (ok | differs | missing | unknown) with its detail and the installed hash
        $out.record | Add-Member -NotePropertyName 'supportSql' -NotePropertyValue "$($sv.state)" -Force
        $out.record | Add-Member -NotePropertyName 'supportSqlDetail' -NotePropertyValue "$($sv.detail)" -Force
        $out.record | Add-Member -NotePropertyName 'supportSqlHash' -NotePropertyValue "$($sv.installed)" -Force
        # 3.1.97: what the support SQL should have set and is not there, and EVERY member of db_owner by name at every install (reported,
        # never removed) -- not read (no support access here, or an older procedure) = the keys are left out
        if ($after -and $after.read -and $after.PSObject.Properties['rightsMissing']) {
            $out.record | Add-Member -NotePropertyName 'supportSqlRightsMissing' -NotePropertyValue "$($after.rightsMissing)" -Force
            if ($null -ne $after.dbOwners) {
                $out.record | Add-Member -NotePropertyName 'dbOwners' -NotePropertyValue @($after.dbOwners) -Force
                $out.record | Add-Member -NotePropertyName 'dbOwnersOther' -NotePropertyValue @($after.dbOwnersOther) -Force
                if ($dec.action -ne 'nothing' -or @($after.dbOwnersOther).Count) { $out.line += "; $(Format-PimSupportConsentOwners -Owners @($after.dbOwners) -Other @($after.dbOwnersOther))" }
            }
        }
        # NO-RIGHT-TAKEN-1 (3.1.118): rights nobody planned, by name -- not read (an older procedure) = the key is left out
        if ($after -and $after.read -and $after.PSObject.Properties['rightsExtra'] -and $null -ne $after.rightsExtra) {
            $out.record | Add-Member -NotePropertyName 'rightsExtra' -NotePropertyValue @($after.rightsExtra) -Force
            if (@($after.rightsExtra).Count) { $out.line += "; $(Format-PimSupportConsentExtra -Extra @($after.rightsExtra))" }
        }
        # SUPPORT-CLOSE-PROOF-1: how the last close was proven (the database read; the SQL admin group) and when a close job last
        # ran (the hourly clock of a group re-check) -- carried forward while no close runs
        $cpKeys = @('closeProof', 'closeProofDb', 'closeProofGroup', 'closeProofAction', 'closeCheckedUtc')
        $cpPrev = @{}
        foreach ($k in $cpKeys) {
            $v0 = ''
            if ($last -is [System.Collections.IDictionary]) { if ($last.Contains($k)) { $v0 = "$($last[$k])" } }
            elseif ($last -and $last -isnot [string] -and $last.PSObject.Properties[$k]) { $v0 = "$($last.$k)" }
            $cpPrev[$k] = $(if ($k -eq 'closeCheckedUtc') { ConvertTo-PimSupportStoredUtcText $(if ($last -is [System.Collections.IDictionary]) { $last[$k] } elseif ($last -and $last -isnot [string] -and $last.PSObject.Properties[$k]) { $last.$k }) } else { $v0 })
        }
        if ($closeProof) {
            $cpPrev['closeProof'] = "$($closeProof.result)"; $cpPrev['closeProofDb'] = "$($closeProof.db)"; $cpPrev['closeProofGroup'] = "$($closeProof.group)"
            $cpPrev['closeProofAction'] = $recAction
            if ($closeRan) { $cpPrev['closeCheckedUtc'] = Format-PimSupportConsentUtc $NowUtc }
        } elseif ("$($dec.action)" -eq 'open-admin' -and $res -eq 'ok') {
            foreach ($k in $cpKeys) { $cpPrev[$k] = '' }   # a NEW admin session: its own close is the next thing to prove
        }
        foreach ($k in $cpKeys) { $out.record | Add-Member -NotePropertyName $k -NotePropertyValue $cpPrev[$k] -Force }
        $sgPrev = $null
        if ($last -is [System.Collections.IDictionary]) { if ($last.Contains('sqlGroup')) { $sgPrev = $last['sqlGroup'] } }
        elseif ($last -and $last -isnot [string] -and $last.PSObject.Properties['sqlGroup']) { $sgPrev = $last.sqlGroup }
        if ($null -ne $sgPrev) { $out.record | Add-Member -NotePropertyName 'sqlGroup' -NotePropertyValue $sgPrev -Force }
        # SUPPORT-ACCESS-1 pt 3 (2026-12-04): the support sessions THIS job opened, newest first, at most 20 -- the heartbeat
        # sends them as SupportSessions. Kept in the same record (the updater is its only writer).
        $out.record | Add-Member -NotePropertyName 'sessions' -NotePropertyValue @(Update-PimSupportSessionList -Previous $last -Decision $(if ($dec.recheck -eq 'db') { [pscustomobject]@{ action = $recAction } } else { $dec }) -Answer $rd.answer -Result $res -WasOpen ([bool]($st -and $st.read -and $st.jitOpen)) -NowUtc $NowUtc -AdminClosed ([bool]($after -and $after.read -and -not $after.jitOpen))) -Force
        # HEARTBEAT-TRUTH-1: what the repair of the stored times did is said once (a repaired list has nothing left to repair); a time
        # that cannot be read is said on every run, until somebody looks at it
        if ($rd.answer -and $rd.answer.PSObject.Properties['activity'] -and "$($rd.answer.activity)") {
            $out.line += "; last activity of a person at Invardia: $($rd.answer.activity)"
            $out.record | Add-Member -NotePropertyName 'activity' -NotePropertyValue "$($rd.answer.activity)" -Force
        }
        $rpS = Repair-PimSupportSessionList -Previous $last
        if ($rpS.repaired) { $out.line += "; support sessions: the stored times of $($rpS.repaired) are written as UTC again" }
        if ($rpS.estimated) { $out.line += "; $($rpS.estimated) support session(s) had a close time later than their own end: taken out, the end is marked as estimated" }
        if ($rpS.unreadable) { $out.line += "; NOTE: $($rpS.unreadable) support session(s) have a stored time that cannot be read -- kept as it is, not sent to Invardia" }
        if ($SetLast) { try { & $SetLast $out.record } catch { $out.line += " (not recorded: $((("$($_.Exception.Message)") -split "`n")[0]))" } }
    } catch {
        $out.ok = $false
        $out.line = "support consent: the check stopped ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing changes; the update continues"
    }
    return [pscustomobject]$out
}

function Get-PimSupportConsentOldUpdaterJob {
    <#
      UPDATER-OLD-USER-OWNER-1 (3.1.97): the state of the OLD updater job ca-pim-update for the consent job's last step --
      self (it IS this updater job) | gone (Azure answers 404) | there | unknown (not readable). READ ONLY; never throws. The step
      (engine/_shared/PIM-UpdaterOldUser.ps1, run by the job as the SQL admin identity) changes something only on gone / self.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$SelfJob = '')
    $old = 'ca-pim-update'
    if ("$SelfJob".Trim() -ieq $old) { return 'self' }
    try { $j = & $Arm 'GET' "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/${old}?api-version=2025-01-01" $null }
    catch { if ("$($_.Exception.Message)" -match '(?i)HTTP 404\b|ResourceNotFound') { return 'gone' }; return 'unknown' }
    if ($j) { return 'there' }
    return 'unknown'
}

function Invoke-PimSupportConsentJob {
    <#
      ONE run of the in-network support SQL job for a decision (mode consent), waited for. Never throws. Needs the job
      builder loaded by the caller (tools/setup/_PimSupportSqlJob.ps1: Invoke-PimSupportSqlJobGrant) -- this file loads
      nothing that carries SQL. -Arm { param($Method, $Path, $Body) } (the path carries its api-version; throws "HTTP <code>").
      A consent job of the same name created less than -BusyMinutes ago = another updater execution is applying it ->
      @{ skipped = $true } (never removed under it). Returns @{ ok; skipped; reason; status; problems[] }.
      -Graph (optional, SECAUDIT-1a close path 2026-12-04): Microsoft Graph for the CLOSE only -- on close-admin / remove-user
      the job builder also takes back a SQL admin group membership of the Support app and reads it back (-AdminGroupGraph).
      -UpdaterAppId / -UpdaterOldJob (UPDATER-OLD-USER-OWNER-1): the app id THIS updater signs in to the database with (its own token)
      and Get-PimSupportConsentOldUpdaterJob's answer -- handed to the job, whose last step reports db_owner and takes the old
      updater user out of it. Not given = that step does not run.
    #>
    param([Parameter(Mandatory)]$Decision, [AllowNull()]$Answer, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$ResourceGroup, [string]$TemplateJobName = 'ca-pim-dbinit', [int]$BusyMinutes = 30, [int]$TimeoutSeconds = 600,
          [int]$PollSeconds = 10, [scriptblock]$Sleep, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][scriptblock]$Graph,
          [AllowEmptyString()][string]$UpdaterAppId = '', [AllowEmptyString()][string]$UpdaterOldJob = '')
    $jn = Get-PimSupportConsentJobName
    try {
        if (-not (Get-Command Invoke-PimSupportSqlJobGrant -ErrorAction SilentlyContinue)) { return @{ ok = $false; skipped = $false; reason = ''; status = ''; problems = @('the support SQL job builder is not loaded') } }
        $old = $null
        try { $old = & $Arm 'GET' "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/${jn}?api-version=2025-01-01" $null }
        catch { if ("$($_.Exception.Message)" -notmatch '(?i)HTTP 404\b|ResourceNotFound|NotFound') { return @{ ok = $false; skipped = $false; reason = ''; status = ''; problems = @("could not read whether the job $jn is there: $((("$($_.Exception.Message)") -split "`n")[0])") } } }
        if ($old) {
            $made = $null; try { $made = ConvertFrom-PimSupportConsentUtc $old.systemData.createdAt } catch { $made = $null }
            if (-not $made -or $made -gt $NowUtc.ToUniversalTime().AddMinutes(-$BusyMinutes)) {
                return @{ ok = $true; skipped = $true; reason = "the job $jn is there$(if ($made) { " (made $(Format-PimSupportConsentUtc $made))" }) -- another updater run is applying the consent"; status = ''; problems = @() }
            }
        }
        # CONSENT-AFTER-CONVERGE (seen live 2026-11-05): the consent step runs at the TOP of every updater run, the database job
        # it copies is created by the converge later in the run (OPEN-06). On the first run after an upgrade that job is not
        # there YET: NOT READY -- nothing started, skipped (never 'failed', so no retry pause); the next run applies it. Only a
        # confirmed 404 is 'not ready'; any other read error goes on to the builder, which reports it as before.
        $tplMissing = $false
        try { [void](& $Arm 'GET' "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/${TemplateJobName}?api-version=2025-01-01" $null) }
        catch { if ("$($_.Exception.Message)" -match '(?i)HTTP 404\b|ResourceNotFound|NotFound') { $tplMissing = $true } }
        if ($tplMissing) {
            return @{ ok = $true; skipped = $true; notReady = $true; reason = "not ready yet: this installation has no job '$TemplateJobName' yet -- the updater's full run creates it, and the next run after that applies the consent"; status = ''; problems = @() }
        }
        $sess = if ($Answer) { $Answer.session } else { $null }
        $by = if ($sess -and "$($sess.openedBy)") { "Invardia: $($sess.openedBy)" } else { 'Invardia consent channel' }
        $a = @{ Arm = $Arm; Graph = $null; Logs = $null; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; SupportAppId = "$($Decision.appId)"
                TemplateJobName = $TemplateJobName; JobName = $jn; Mode = 'consent'; ConsentAction = "$($Decision.action)"; ConsentLevel = (Get-PimSupportConsentDbLevel "$($Decision.consent)")
                UntilUtc = "$($Decision.untilUtc)"; SessionLevel = $(if ("$($Decision.action)" -eq 'open-admin' -and $sess) { "$($sess.level)" } else { '' }); Reason = $(if ($sess) { "$($sess.reason)" } else { '' }); TicketNumber = $(if ($sess) { "$($sess.ticketNumber)" } else { '' }); OpenedBy = $by
                TimeoutSeconds = $TimeoutSeconds; PollSeconds = $PollSeconds; LogWaitSeconds = 0; NowUtc = $NowUtc }
        if ($Sleep) { $a['Sleep'] = $Sleep }
        if ("$UpdaterOldJob".Trim()) { $a['UpdaterAppId'] = "$UpdaterAppId"; $a['UpdaterOldJob'] = "$UpdaterOldJob" }
        # SECAUDIT-1a: the close takes back EVERYTHING the open gave -- also a SQL admin group membership (read back)
        if ($Graph -and "$($Decision.action)" -in @('close-admin', 'remove-user')) { $a['AdminGroupGraph'] = $Graph }
        $r = Invoke-PimSupportSqlJobGrant @a
        # SUPPORT-CLOSE-PROOF-1: the SQL admin group close's own state (not-member | removed | still-member | no-group | no-sp |
        # unread; '' = not run) goes with the answer -- the step judges the close by its database read + this, never by a log
        $sag = ''; try { if ($r.sqlAdminGroup) { $sag = "$($r.sqlAdminGroup.state)" } } catch { $sag = '' }
        return @{ ok = [bool]$r.ok; skipped = $false; reason = ''; status = "$($r.status)"; sqlAdminGroup = $sag; groupExpected = [bool]("$($Decision.action)" -in @('close-admin', 'remove-user')); problems = @(@($r.problems) | ForEach-Object { (("$_" -split "`n")[0]).Trim() }) }
    } catch { return @{ ok = $false; skipped = $false; reason = ''; status = ''; problems = @("the support SQL job stopped: $((("$($_.Exception.Message)") -split "`n")[0])") } }
}
