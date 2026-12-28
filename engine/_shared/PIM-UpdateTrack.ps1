<#
.SYNOPSIS
  OPEN-13 / framework 8.8 UPDATE-TRACK (owner 2026-10-09: "same with the updater telemetry"): every Pro update run reports
  its STAGES to Invardia, like a tracked install. Used by the updater (tools/pim-engine/update-job-entry.ps1).

.DESCRIPTION
  Contract (Invardia, live -- the same events endpoint as a tracked install, tools/setup/_PimInstallTracking.ps1):
    open   POST {base}/api/install/runs   header X-Invardia-Install-Key: <the install key>   (the uplink's / update pull's key)
           {"productId":"pim-manager","kind":"update","ring":0-3,"fromVersion":"<running>","toVersion":"<target>"}
           -> 201 { runId, token, eventsUrl, statusUrl }
    event  POST {eventsUrl}   header X-Invardia-Install-Token: <token>
           {"seq":N,"step":{"id","title"},"state":"started|ok|warning|failed|skipped|waiting|completed","at":"<ISO UTC>",
            "durationMs":<ms>,"message":"<one plain line>","errorClass":"<class>"(failed only),
            "retry":{transient,willRetry,cause,attempt,priorVersion,priorHealthy}(a failed BUILD stage with a retry statement only)}
  BUILD-TRANSIENT-1 (2026-11-17): Invardia raises "Update failed" from the stage-failed event, so a build that failed on a
  passing registry fault carries the SAME TRANSIENT-RETRY-1 object as the run report (New-PimUpdateBuildRetryInfo, passed
  through Complete-PimUpdateTrack -Retry). No statement -> no field (as before).
  Stage ids (stable, every product): check, download, verify, build, apply, migrate, health, then done (completed) |
  failed (the failed stage is the last event) | rollback (rolled back to the last good image, then done completed
  "rolled back"). PIM changes the schema BEFORE it rolls (additive-only, "schema before containers"), so its
  order is check -> download -> verify -> build -> migrate -> apply -> health -> done.

  The run is opened LAZILY: 'check' starts when the update decision starts, but the open call needs the target version,
  so the events wait in memory until the decision is known (or the run ends) and are then sent in order, each with the
  time it happened. ONLY A RUN THAT MOVES A VERSION IS REPORTED (Test-PimUpdateTrackDue: the plan builds or rolls to a
  target that is not the running one): a run that ends with nothing to do, ahead, held, or before an update was known to be
  due is never opened and sends nothing -- its waiting events are dropped.

  BEST EFFORT, ALWAYS: the update itself never waits for, fails on or changes because of a report. Every call is bounded (15 s).
  STAGE RULE (framework UPDATE-TRACK, Invardia 2026-12-19, TELEMETRY-LIVE-1219 point 4; nine updates lost their end on
  2026-12-15): a post without an answer (no answer, 408, 425, 429, 5xx) is tried 3 times over about a minute with a random
  wait between the tries (Invoke-PimUpdateTrackPost); ONE LOST STAGE NEVER STOPS THE REST (one log line, the next stages are
  still sent; Invardia stores a repeated stage once). A refused open stops the tracking (there is no run to report to).
  LATE END (UPDATE-END-BY-KEY-1, Invardia 2026-12-19): an END (done / failed / rolled back) that was still not taken is kept in
  the store (-SaveEnd) and sent at the NEXT start, BEFORE a new run is opened (Submit-PimUpdateTrackLateEnd):
    POST {base}/api/install/runs/<run id>/end   header X-Invardia-Install-Key
         { product, outcome: done|failed|rolledback|superseded, message, time [, step, errorClass] }
    202 = taken once (forgotten) ; 404 / 409 / 401 / 422 (any other refusal) = never sent again unchanged (forgotten, one line)
    503 / no answer = later (kept for the next start) ; older than 7 days = forgotten (Invardia keeps an end 7 days).
  INERT without an install key (a Community install has none), without a ring 0-3, without a plain running version, or
  with PIM_UPDATE_TRACK = 0/false/off/no on the updater job (ON by default).
  NO SECRETS: the key and the token are only ever headers; every message is one scrubbed line.

  PURE except the default HTTP seam. ASCII; 5.1 + 7.
#>
#Requires -Version 5.1
Set-StrictMode -Off

$script:PimUpdateTrackProduct = 'pim-manager'
$script:PimUpdateTrackDefaultBase = 'https://invardia.com'
# STAGE RULE: 3 tries, a random wait of 8-20 s between two tries (two waits + three bounded calls = about a minute)
$script:PimUpdateTrackTries = 3
$script:PimUpdateTrackWaitMinMs = 8000
$script:PimUpdateTrackWaitMaxMs = 20000
# UPDATE-TRACK-RETRY-AFTER-1: a Retry-After the answer sends is waited FIRST (in place of the random wait); all waits of one
# post together stay within this budget -- a Retry-After that would go past it is not waited and the post stops trying.
$script:PimUpdateTrackWaitBudgetMs = 60000
# LATE END: the setting that keeps an end not yet taken; Invardia keeps an open run's end UPDATE_END_MAX_DAYS = 7 days
$script:PimUpdateTrackPendingEndSetting = 'UpdateTrackPendingEnd'
$script:PimUpdateTrackLateEndMaxDays = 7

function Get-PimUpdateTrackStages { <# PURE. LITERAL. Invardia's closed list of update step ids (core install.ts UPDATE_STEPS). #> return @('check', 'download', 'verify', 'build', 'apply', 'migrate', 'health', 'done', 'failed', 'rollback') }

function Get-PimUpdateTrackStageTitle {
    <# PURE. The plain title Invardia shows for a stage. #>
    param([Parameter(Mandatory)][string]$Stage)
    switch ("$Stage") {
        'check'    { return 'Check for an approved version' }
        'download' { return 'Download the release' }
        'verify'   { return 'Verify the release' }
        'build'    { return 'Build the image' }
        'migrate'  { return 'Database schema' }
        'apply'    { return 'Roll out the new version' }
        'health'   { return 'Health check' }
        'rollback' { return 'Roll back to the last good version' }
        'done'     { return 'Update finished' }
    }
    return "$Stage"
}

function Test-PimUpdateTrackOn {
    <# PURE. PIM_UPDATE_TRACK: ON by default; only 0 / false / off / no switches it off. #>
    param([AllowNull()][string]$Value)
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function ConvertTo-PimUpdateTrackBase {
    <# PURE. The Invardia origin: '' -> https://invardia.com; a plain https origin (no path, query or space) else '' (= off). #>
    param([AllowNull()][string]$BaseUrl)
    $b = "$BaseUrl".Trim().TrimEnd('/')
    if (-not $b) { return $script:PimUpdateTrackDefaultBase }
    if ($b -match '^https://[^\s/?#]+$') { return $b }
    return ''
}

function ConvertTo-PimUpdateTrackRing {
    <# PURE. 'ring2' / 'Ring 2' / '2' -> 2; anything not 0..3 -> $null. #>
    param([AllowNull()][object]$Ring)
    $n = ("$Ring".Trim() -replace '^(?i)ring[\s_-]*', ''); $r = 0
    if ($n -and [int]::TryParse($n, [ref]$r) -and $r -ge 0 -and $r -le 3) { return $r }
    return $null
}

function Test-PimUpdateTrackVersion {
    <# PURE. Invardia's version shape: ^[0-9A-Za-z][0-9A-Za-z.+-]{0,49}$. #>
    param([AllowNull()][string]$Version)
    return [bool]("$Version".Trim() -match '^[0-9A-Za-z][0-9A-Za-z.+-]{0,49}$')
}

function New-PimUpdateTrackOpenBody {
    <# PURE. The open body, exactly the five keys Invardia takes, or $null when one value is not in its shape. #>
    param([AllowNull()][object]$Ring, [AllowNull()][string]$FromVersion, [AllowNull()][string]$ToVersion)
    $r = ConvertTo-PimUpdateTrackRing -Ring $Ring
    if ($null -eq $r -or -not (Test-PimUpdateTrackVersion $FromVersion) -or -not (Test-PimUpdateTrackVersion $ToVersion)) { return $null }
    return [ordered]@{ productId = $script:PimUpdateTrackProduct; kind = 'update'; ring = [int]$r; fromVersion = "$FromVersion".Trim(); toVersion = "$ToVersion".Trim() }
}

function Protect-PimUpdateTrackText {
    <# PURE. One plain line, at most 400 characters, with anything credential-shaped replaced by '***' (the install-tracking rules). #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text" -replace "[\r\n\t]+", ' '
    $t = $t -replace '(?i)\bBearer\s+[A-Za-z0-9\-\._~\+/]+=*', 'Bearer ***'
    $t = $t -replace '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(\.[A-Za-z0-9_-]*)?', '***'
    $t = $t -replace '\b(inv|ek)-[A-Za-z0-9_-]{12,}', '$1-***'
    $t = $t -replace '(?i)([?&](sig|se|sp|sv|st|skoid|sktid|skt|ske|sks|skv|sr|spr)=)[^&\s]+', '$1***'
    $t = $t -replace '(?i)\b(password|passwd|pwd|secret|clientsecret|client_secret|apikey|api_key|token|accountkey|sharedaccesskey)(\s*[=:]\s*)("[^"]*"|''[^'']*''|\S+)', '$1$2***'
    $t = ($t -replace '\s{2,}', ' ').Trim()
    if ($t.Length -gt 400) { $t = $t.Substring(0, 400) + ' ...' }
    return $t
}

function Get-PimUpdateTrackErrorClass {
    <# PURE. The failed stage's class ('pim-update.<stage>', a registry push fault 'pim-update.registry-push'); Invardia's shape. #>
    param([AllowNull()][string]$Stage, [AllowNull()][string]$ErrorText)
    $s = "$Stage".Trim().ToLowerInvariant(); if ($s -notmatch '^[a-z]{1,20}$') { $s = 'check' }
    if ("$ErrorText" -match '(?i)push to the registry failed') { return 'pim-update.registry-push' }
    return "pim-update.$s"
}

function ConvertFrom-PimUpdateTrackRetryAfter {
    <# PURE. UPDATE-TRACK-RETRY-AFTER-1: a Retry-After value -- whole seconds or an HTTP date -- -> the milliseconds to wait
       (a date in the past = 0), or -1 when there is none or it cannot be read (then the random wait applies). #>
    param([AllowNull()][object]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    $v = "$Value".Trim(); if (-not $v) { return [long]-1 }
    $sec = [long]0
    if ([long]::TryParse($v, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$sec)) {
        if ($sec -gt 86400) { $sec = 86400 }
        return [long]($sec * 1000)
    }
    if ($v -notmatch '[A-Za-z]' -or $v -notmatch '\d{4}') { return [long]-1 }
    $d = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) {
        $ms = ($d.UtcDateTime - $NowUtc.ToUniversalTime()).TotalMilliseconds
        if ($ms -lt 0) { $ms = 0 }; if ($ms -gt 86400000) { $ms = 86400000 }
        return [long]$ms
    }
    return [long]-1
}

function Invoke-PimUpdateTrackHttp {
    <# The real HTTP seam: param($Method, $Url, $Headers, $BodyJson) -> @{ status; body; retryAfter }. 15 s, no retry; a
       non-2xx is a status. retryAfter = the answer's Retry-After as sent (seconds or an HTTP date), '' when none. #>
    param([string]$Method, [string]$Url, [hashtable]$Headers, [string]$BodyJson)
    try {
        $r = Invoke-WebRequest -Method $Method -Uri $Url -Headers $Headers -Body $BodyJson -ContentType 'application/json; charset=utf-8' -TimeoutSec 15 -UseBasicParsing -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { } }
        $ra = ''; try { $ra = "$(@($r.Headers['Retry-After'])[0])" } catch { $ra = '' }
        return @{ status = [int]$r.StatusCode; body = $b; retryAfter = $ra }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { }
        $ra = ''
        try {
            $resp = $_.Exception.Response
            if ($resp -and $resp.Headers -and ($resp.Headers.PSObject.Properties['RetryAfter'])) {
                $h = $resp.Headers.RetryAfter
                if ($h -and $null -ne $h.Delta) { $ra = "$([long]$h.Delta.TotalSeconds)" }
                elseif ($h -and $null -ne $h.Date) { $ra = $h.Date.UtcDateTime.ToString('r', [Globalization.CultureInfo]::InvariantCulture) }
            } elseif ($resp -and $resp.Headers) { $ra = "$($resp.Headers['Retry-After'])" }
        } catch { $ra = '' }
        return @{ status = $code; body = $null; error = "$($_.Exception.Message)"; retryAfter = $ra }
    }
}

function Test-PimUpdateTrackRetryable {
    <# PURE. STAGE RULE: "without an answer" = no answer (0), 408, 425, 429 or a 5xx -- tried again. Any other status is an answer. #>
    param([int]$Status)
    return [bool]($Status -eq 0 -or $Status -in @(408, 425, 429) -or $Status -ge 500)
}

function Invoke-PimUpdateTrackPost {
    <#
      STAGE RULE: one POST, tried up to 3 times over about a minute (a random wait of 8-20 s between two tries) while there is
      no answer (Test-PimUpdateTrackRetryable). Returns @{ status; body; error; tries }. Never throws. -Once = a single try.
      UPDATE-TRACK-RETRY-AFTER-1: when the answer sends Retry-After, THAT is the wait (not the random one); the waits of one post
      stay within PimUpdateTrackWaitBudgetMs -- a wait that would go past the budget is not waited, and the post stops there.
    #>
    param([Parameter(Mandatory)][object]$Track, [string]$Url, [hashtable]$Headers, [string]$BodyJson, [switch]$Once)
    # A literal floor when the script-level values are empty (loaded in a child scope): 3 tries, 8-20 s.
    $tries = 0; try { $tries = [int]$script:PimUpdateTrackTries } catch { $tries = 0 }; if ($tries -lt 1) { $tries = 3 }
    $wMin = 0; try { $wMin = [int]$script:PimUpdateTrackWaitMinMs } catch { $wMin = 0 }; if ($wMin -lt 1) { $wMin = 8000 }
    $wMax = 0; try { $wMax = [int]$script:PimUpdateTrackWaitMaxMs } catch { $wMax = 0 }; if ($wMax -lt $wMin) { $wMax = 20000 }; if ($wMax -lt $wMin) { $wMax = $wMin }
    $budget = 0; try { $budget = [long]$script:PimUpdateTrackWaitBudgetMs } catch { $budget = 0 }; if ($budget -lt 1) { $budget = 60000 }
    $max = $(if ($Once) { 1 } else { $tries })
    $r = $null; $st = 0; $n = 0; $waited = [long]0
    while ($n -lt $max) {
        $n++
        try { $r = & $Track.http 'POST' $Url $Headers $BodyJson } catch { $r = @{ status = 0; error = "$($_.Exception.Message)" } }
        $st = 0; try { $st = [int]$r.status } catch { $st = 0 }
        if (-not (Test-PimUpdateTrackRetryable -Status $st)) { break }
        if ($n -lt $max) {
            $ms = [long]$wMin
            $raMs = [long]-1
            try {
                $raRaw = $(if ($r -is [System.Collections.IDictionary]) { $r['retryAfter'] } elseif ($r) { $r.retryAfter } else { $null })
                $trackRetryNowUtc = [datetime]::UtcNow;   # a name no seam uses: a seam scriptblock reads by dynamic scope
                try { if ($Track.clock) { $trackRetryNowUtc = ([datetime](& $Track.clock)).ToUniversalTime() } } catch { }
                $raMs = [long](ConvertFrom-PimUpdateTrackRetryAfter -Value $raRaw -NowUtc $trackRetryNowUtc)
            } catch { $raMs = [long]-1 }
            if ($raMs -ge 0) { $ms = $raMs }
            else { try { $ms = [long](& $Track.random $wMin $wMax) } catch { } }
            if (($waited + $ms) -gt $budget) { break }
            $waited += $ms
            try { & $Track.sleep ([int]$ms) } catch { }
        }
    }
    $body = $null; $err = ''
    try { if ($r -is [System.Collections.IDictionary]) { $body = $r['body']; $err = "$($r['error'])" } elseif ($r) { $body = $r.body; $err = "$($r.error)" } } catch { }
    return @{ status = $st; body = $body; error = $err; tries = $n }
}

function New-PimUpdateTrack {
    <#
      A tracker for ONE update run. Inert (every call a no-op) unless -Enabled, an install key in Invardia's shape, a ring
      0..3 and a usable base. -Http: TEST seam (Invoke-PimUpdateTrackHttp shape); -Clock: [datetime] UTC; -Log { param($Line) }.
      STAGE RULE seams: -Sleep { param($Milliseconds) } (default Start-Sleep), -Random { param($Min, $Max) } (default Get-Random).
      LATE END seams: -LoadEnd { } -> the stored end not yet taken (or $null); -SaveEnd { param($Value) } ($null = forget it).
    #>
    param([bool]$Enabled = $true, [AllowNull()][string]$InstallKey = '', [AllowNull()][string]$BaseUrl = '', [AllowNull()][object]$Ring = $null,
          [scriptblock]$Http = $null, [scriptblock]$Clock = $null, [scriptblock]$Log = $null,
          [scriptblock]$Sleep = $null, [scriptblock]$Random = $null, [scriptblock]$LoadEnd = $null, [scriptblock]$SaveEnd = $null)
    $key = "$InstallKey".Trim(); $base = ConvertTo-PimUpdateTrackBase -BaseUrl $BaseUrl; $rn = ConvertTo-PimUpdateTrackRing -Ring $Ring
    $why = ''
    if (-not $Enabled) { $why = 'switched off (PIM_UPDATE_TRACK)' }
    elseif ($key -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { $why = 'no install key (a Pro install reports its update stages)' }
    elseif ($null -eq $rn) { $why = 'no update ring 0-3' }
    elseif (-not $base) { $why = 'the Invardia address is not a plain https origin' }
    if (-not $Http) { $Http = { param($m, $u, $h, $b) Invoke-PimUpdateTrackHttp -Method $m -Url $u -Headers $h -BodyJson $b } }
    if (-not $Clock) { $Clock = { [datetime]::UtcNow } }
    if (-not $Sleep) { $Sleep = { param($ms) Start-Sleep -Milliseconds ([int]$ms) } }
    if (-not $Random) { $Random = { param($a, $b) Get-Random -Minimum ([int]$a) -Maximum ([int]$b) } }
    return [pscustomobject]@{
        enabled = (-not $why); why = $why; key = $key; base = $base; ring = $rn; http = $Http; clock = $Clock; log = $Log
        sleep = $Sleep; random = $Random; loadEnd = $LoadEnd; saveEnd = $SaveEnd
        opened = $false; runId = ''; token = ''; eventsUrl = ''; seq = 0; buffer = [System.Collections.Generic.List[object]]::new()
        current = ''; started = @{}; stopped = $false; finished = $false; sent = 0; lost = 0; fromVersion = ''; toVersion = ''
        lateEndTried = $false; lateEndResult = ''; pendingEnd = $null
    }
}

function Write-PimUpdateTrackLog {
    param([object]$Track, [string]$Line)
    if ($Track -and $Track.log) { try { & $Track.log ("update track: " + $Line) } catch { } }
}

function Stop-PimUpdateTrack {
    <# One line, then silence. Only for a run that was not opened (or a fault in the tracker itself): a LOST STAGE never stops the track. #>
    param([object]$Track, [string]$Why)
    $Track.stopped = $true; $Track.buffer.Clear()
    Write-PimUpdateTrackLog -Track $Track -Line "stopped ($(Protect-PimUpdateTrackText $Why)) -- the update continues; Invardia shows this run as incomplete"
}

function Send-PimUpdateTrackEventNow {
    <# STAGE RULE: 3 tries over about a minute; a stage that is still not taken is LOST (one line) and the next stages are still sent. #>
    param([object]$Track, [object]$Ev)
    $body = $Ev | ConvertTo-Json -Depth 5 -Compress
    $r = Invoke-PimUpdateTrackPost -Track $Track -Url $Track.eventsUrl -Headers @{ 'X-Invardia-Install-Token' = $Track.token } -BodyJson $body
    $st = [int]$r.status
    if ($st -lt 200 -or $st -ge 300) {
        $Track.lost = [int]$Track.lost + 1
        $err = "$($r.error)"; if ($Track.key -and $err.Contains($Track.key)) { $err = 'the request failed' }
        Write-PimUpdateTrackLog -Track $Track -Line ("event '{0}' ({1}) not taken after {2} tr{3} (answered {4}{5}) -- the next stages are still sent" -f "$($Ev.step.id)", "$($Ev.state)", $r.tries, $(if ([int]$r.tries -eq 1) { 'y' } else { 'ies' }), $st, $(if ($err.Trim()) { ": $(Protect-PimUpdateTrackText $err)" }))
        return $false
    }
    $Track.sent = [int]$Track.sent + 1
    return $true
}

function ConvertTo-PimUpdateTrackLateEnd {
    <#
      PURE. A stored late end (as the store gives it back: an object, a hashtable or JSON text) checked and normalised, or $null:
        @{ runId (Invardia's run id, a GUID); outcome done|failed|rolledback|superseded; message; time (ISO UTC .fffZ);
           step (failed only); errorClass (failed only); savedUtc }
      $null for anything else, and for an end older than 7 days (-NowUtc) -- Invardia no longer takes it.
    #>
    param([AllowNull()][object]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $v = $Value
        if ($v -is [string]) { if (-not "$v".Trim()) { return $null }; $v = $v | ConvertFrom-Json -ErrorAction Stop }
        if ($null -eq $v) { return $null }
        $f = { param($n) if ($v -is [System.Collections.IDictionary]) { $v[$n] } elseif ($v.PSObject.Properties[$n]) { $v.$n } else { $null } }
        $toUtc = { param($x) if ($null -eq $x) { return $null }; if ($x -is [datetime]) { if ($x.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($x, [DateTimeKind]::Utc) }; return $x.ToUniversalTime() }
                   $s = "$x".Trim(); if (-not $s) { return $null }; return [datetimeoffset]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime }
        $rid = "$(& $f 'runId')".Trim().ToLowerInvariant()
        if ($rid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return $null }
        $oc = "$(& $f 'outcome')".Trim().ToLowerInvariant()
        if ($oc -notin @('done', 'failed', 'rolledback', 'superseded')) { return $null }
        $at = & $toUtc (& $f 'time'); if ($null -eq $at) { return $null }
        $saved = & $toUtc (& $f 'savedUtc'); if ($null -eq $saved) { $saved = $at }
        $maxDays = 0.0; try { $maxDays = [double]$script:PimUpdateTrackLateEndMaxDays } catch { $maxDays = 0.0 }; if ($maxDays -le 0) { $maxDays = 7.0 }
        if (($NowUtc.ToUniversalTime() - $saved).TotalDays -gt $maxDays) { return $null }
        $o = [ordered]@{ runId = $rid; outcome = $oc; message = (Protect-PimUpdateTrackText "$(& $f 'message')"); time = $at.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
        if ($oc -eq 'failed') {
            $stp = "$(& $f 'step')".Trim().ToLowerInvariant()
            if ($stp -and (Get-PimUpdateTrackStages) -contains $stp -and $stp -notin @('done', 'rollback')) { $o['step'] = $stp }
            $ec = "$(& $f 'errorClass')".Trim(); if ($ec -match '^[A-Za-z][A-Za-z0-9._-]{0,39}$') { $o['errorClass'] = $ec }
        }
        $o['savedUtc'] = $saved.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        return $o
    } catch { return $null }
}

function New-PimUpdateTrackLateEndBody {
    <# PURE. Invardia's late-end body from a checked late end: product, outcome, message, time [, step, errorClass] -- nothing else. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$LateEnd)
    $b = [ordered]@{ product = $script:PimUpdateTrackProduct; outcome = "$($LateEnd.outcome)"; message = "$($LateEnd.message)"; time = "$($LateEnd.time)" }
    if ($LateEnd.Contains('step')) { $b['step'] = "$($LateEnd.step)" }
    if ($LateEnd.Contains('errorClass')) { $b['errorClass'] = "$($LateEnd.errorClass)" }
    return $b
}

function Save-PimUpdateTrackLateEnd {
    <# The store seam (-SaveEnd), never throws. $null = forget the kept end. #>
    param([object]$Track, [AllowNull()][object]$Value)
    if (-not $Track -or -not $Track.saveEnd) { return $false }
    try { [void](& $Track.saveEnd $Value); return $true } catch { Write-PimUpdateTrackLog -Track $Track -Line "the kept end could not be written ($(Protect-PimUpdateTrackText "$($_.Exception.Message)"))"; return $false }
}

function Submit-PimUpdateTrackLateEnd {
    <#
      LATE END (UPDATE-END-BY-KEY-1): send the END a previous run could not deliver, ONCE per tracker and BEFORE a new run is
      opened (Open-PimUpdateTrack calls it too). Returns none | sent | dropped | later. Never throws.
        2xx = taken (forgotten) ; 404 / 409 / 401 / 422 and any other refusal = never resent unchanged (forgotten, one line)
        503 / 5xx / 429 / no answer = later (kept for the next start; ONE try now -- Invardia's 503 says Retry-After 300 s).
    #>
    param([Parameter(Mandatory)][object]$Track)
    if (-not $Track -or -not $Track.enabled) { return 'none' }
    if ($Track.lateEndTried) { return "$($Track.lateEndResult)" }
    $Track.lateEndTried = $true; $Track.lateEndResult = 'none'
    try {
        if (-not $Track.loadEnd) { return 'none' }
        $raw = $null; try { $raw = & $Track.loadEnd } catch { $raw = $null }
        if ($null -eq $raw -or ($raw -is [string] -and -not "$raw".Trim())) { return 'none' }
        $le = ConvertTo-PimUpdateTrackLateEnd -Value $raw -NowUtc ([datetime](& $Track.clock))
        if ($null -eq $le) {
            # an end that cannot be sent (unreadable, or older than Invardia keeps it) is forgotten, never sent in another shape
            if ("$(try { $raw | ConvertTo-Json -Compress -Depth 4 } catch { '' })" -match '"runId"') { [void](Save-PimUpdateTrackLateEnd -Track $Track -Value $null); Write-PimUpdateTrackLog -Track $Track -Line 'a kept run end was too old or not readable -- forgotten' }
            return 'none'
        }
        $body = New-PimUpdateTrackLateEndBody -LateEnd $le
        $r = Invoke-PimUpdateTrackPost -Track $Track -Url "$($Track.base)/api/install/runs/$($le.runId)/end" -Headers @{ 'X-Invardia-Install-Key' = $Track.key } -BodyJson ($body | ConvertTo-Json -Compress) -Once
        $st = [int]$r.status
        if ($st -ge 200 -and $st -lt 300) {
            [void](Save-PimUpdateTrackLateEnd -Track $Track -Value $null); $Track.lateEndResult = 'sent'
            Write-PimUpdateTrackLog -Track $Track -Line ("the end of an earlier update run ({0}) was taken now" -f $le.outcome)
        } elseif (Test-PimUpdateTrackRetryable -Status $st) {
            $Track.lateEndResult = 'later'
            Write-PimUpdateTrackLog -Track $Track -Line ("the end of an earlier update run is kept for the next start (answered {0})" -f $st)
        } else {
            [void](Save-PimUpdateTrackLateEnd -Track $Track -Value $null); $Track.lateEndResult = 'dropped'
            Write-PimUpdateTrackLog -Track $Track -Line ("the end of an earlier update run was not taken (answered {0}) -- forgotten, never sent again" -f $st)
        }
    } catch { $Track.lateEndResult = 'later' }
    return "$($Track.lateEndResult)"
}

function Add-PimUpdateTrackEvent {
    <# Queue (not opened yet) or post one event. Never throws. 'started' records the time; the stage's next state carries durationMs. #>
    param([Parameter(Mandatory)][object]$Track, [Parameter(Mandatory)][string]$Stage,
          [Parameter(Mandatory)][ValidateSet('started', 'ok', 'warning', 'failed', 'skipped', 'waiting', 'completed')][string]$State,
          [string]$Message = '', [string]$ErrorClass = '', [AllowNull()][object]$Retry = $null)
    if (-not $Track -or -not $Track.enabled -or $Track.stopped -or $Track.finished) { return $false }
    if ((Get-PimUpdateTrackStages) -notcontains $Stage) { return $false }
    try {
        $now = ([datetime](& $Track.clock)).ToUniversalTime()
        $Track.seq = [int]$Track.seq + 1
        $ev = [ordered]@{ seq = $Track.seq; step = [ordered]@{ id = $Stage; title = (Get-PimUpdateTrackStageTitle -Stage $Stage) }; state = $State; at = $now.ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
        if ($State -eq 'started') { $Track.started[$Stage] = $now }
        elseif ($Track.started.ContainsKey($Stage)) { $ev['durationMs'] = [int64][math]::Max([double]0, ($now - [datetime]$Track.started[$Stage]).TotalMilliseconds) }
        $m = Protect-PimUpdateTrackText $Message; if ($m) { $ev['message'] = $m }
        if ($State -eq 'failed' -and "$ErrorClass" -match '^[A-Za-z][A-Za-z0-9._-]{0,39}$') { $ev['errorClass'] = "$ErrorClass" }
        # BUILD-TRANSIENT-1: the retry statement, on a failed BUILD stage only, the object as given (the run report's own)
        if ($State -in @('failed', 'warning') -and $Stage -eq 'build' -and $null -ne $Retry) { $ev['retry'] = $Retry }
        if (-not $Track.opened) { $Track.buffer.Add([pscustomobject]$ev); return $true }
        return (Send-PimUpdateTrackEventNow -Track $Track -Ev ([pscustomobject]$ev))
    } catch { Stop-PimUpdateTrack -Track $Track -Why "$($_.Exception.Message)"; return $false }
}

function Test-PimUpdateTrackDue {
    <# PURE. Does THIS run move a version? The plan builds or rolls, to a plain target version that is NOT the running one.
       Only then is a run opened at Invardia; anything else (none, ahead, held, same version) reports nothing.
       -HeldStep: this run does the running version's OWN database step again, which a running job had held up. That is work
       (UPDATE-TRACK: "an update that failed and is tried again"), so its run is opened although the version stays. #>
    param([AllowNull()][string]$PlanAction, [AllowNull()][string]$TargetVersion, [AllowNull()][string]$RunningVersion, [bool]$HeldStep = $false)
    if ($HeldStep) { return (Test-PimUpdateTrackVersion "$RunningVersion".Trim()) }
    if ("$PlanAction".Trim() -notin @('build', 'roll')) { return $false }
    $t = "$TargetVersion".Trim()
    if (-not (Test-PimUpdateTrackVersion $t)) { return $false }
    return ($t -ne "$RunningVersion".Trim())
}

function Open-PimUpdateTrack {
    <#
      Open the run at Invardia (once) and send what waited. -ToVersion '' = the running version (a run that ended before a
      target was known). Returns $true when the run is open. Never throws.
    #>
    param([Parameter(Mandatory)][object]$Track, [AllowNull()][string]$FromVersion, [AllowNull()][string]$ToVersion = '')
    if (-not $Track -or -not $Track.enabled -or $Track.stopped) { return $false }
    if ($Track.opened) { return $true }
    $to = "$ToVersion".Trim(); if (-not $to) { $to = "$FromVersion".Trim() }
    $body = New-PimUpdateTrackOpenBody -Ring $Track.ring -FromVersion $FromVersion -ToVersion $to
    if ($null -eq $body) { Stop-PimUpdateTrack -Track $Track -Why "the versions are not plain versions (from '$FromVersion' to '$to')"; return $false }
    # LATE END: the end an earlier run could not deliver goes BEFORE a new run is opened (once per tracker)
    [void](Submit-PimUpdateTrackLateEnd -Track $Track)
    # STAGE RULE: the open is tried like a stage (3 tries over about a minute while there is no answer)
    $r = Invoke-PimUpdateTrackPost -Track $Track -Url "$($Track.base)/api/install/runs" -Headers @{ 'X-Invardia-Install-Key' = $Track.key } -BodyJson ($body | ConvertTo-Json -Compress)
    $st = [int]$r.status
    $get = { param($n) $b = $r.body; if ($null -eq $b) { '' } elseif ($b -is [System.Collections.IDictionary]) { "$($b[$n])" } elseif ($b.PSObject.Properties[$n]) { "$($b.$n)" } else { '' } }
    $tok = "$(& $get 'token')".Trim()
    if ($st -lt 200 -or $st -ge 300 -or -not $tok) {
        $err = "$($r.error)"; if ($Track.key -and $err.Contains($Track.key)) { $err = 'the request failed' }
        Stop-PimUpdateTrack -Track $Track -Why ("Invardia did not open the run (HTTP {0}{1})" -f $st, $(if ($err.Trim()) { ": $err" } elseif (-not $tok -and $st -ge 200 -and $st -lt 300) { ': no token in the answer' }))
        return $false
    }
    $ev = "$(& $get 'eventsUrl')".Trim()
    if ($ev -notmatch '^https://[^\s/?#]+(/[^\s?#]*)?$') { $ev = "$($Track.base)/api/install/events" }
    $Track.token = $tok; $Track.eventsUrl = $ev; $Track.runId = "$(& $get 'runId')".Trim(); $Track.opened = $true
    $Track.fromVersion = "$($body.fromVersion)"; $Track.toVersion = "$($body.toVersion)"
    Write-PimUpdateTrackLog -Track $Track -Line ("run opened at Invardia ({0} -> {1}, ring {2})" -f $body.fromVersion, $body.toVersion, $body.ring)
    $waiting = @($Track.buffer.ToArray()); $Track.buffer.Clear()
    # STAGE RULE: one lost stage never stops the rest -- every waiting event is tried
    foreach ($e in $waiting) { [void](Send-PimUpdateTrackEventNow -Track $Track -Ev $e) }
    return $true
}

function Start-PimUpdateTrackStage {
    <# A new stage starts: the open one (if any, and not this one) is closed 'ok' first. Never throws. #>
    param([Parameter(Mandatory)][object]$Track, [Parameter(Mandatory)][string]$Stage, [string]$Message = '')
    if (-not $Track -or -not $Track.enabled -or $Track.stopped -or $Track.finished) { return $false }
    if ($Track.current -eq $Stage) { return $true }
    if ($Track.current) { [void](Add-PimUpdateTrackEvent -Track $Track -Stage $Track.current -State ok) }
    $Track.current = $Stage
    return (Add-PimUpdateTrackEvent -Track $Track -Stage $Stage -State started -Message $Message)
}

function Close-PimUpdateTrackStage {
    <# The open stage ends with -State (ok | warning | skipped). Never throws. #>
    param([Parameter(Mandatory)][object]$Track, [ValidateSet('ok', 'warning', 'skipped')][string]$State = 'ok', [string]$Message = '')
    if (-not $Track -or -not $Track.enabled -or $Track.stopped -or $Track.finished -or -not $Track.current) { return $false }
    $s = $Track.current; $Track.current = ''
    return (Add-PimUpdateTrackEvent -Track $Track -Stage $s -State $State -Message $Message)
}

function Get-PimUpdateTrackFinalPlan {
    <#
      PURE. How a run's outcome ends its stages: @{ kind = done | failed | waiting | rollback }.
        ok / ahead / skipped        -> done      (the open stage ok, then done completed)
        failed / attention          -> failed    (the open stage failed + errorClass: the LAST event)
        failed + -RolledBack        -> rollback  (the open stage failed, rollback ok, then done completed "rolled back")
        waiting                     -> waiting   (the open stage waiting: the next update run tries again)
    #>
    param([AllowNull()][string]$Outcome, [switch]$RolledBack)
    switch ("$Outcome".Trim().ToLowerInvariant()) {
        { $_ -in @('ok', 'ahead', 'skipped', '') } { return [pscustomobject]@{ kind = 'done' } }
        'waiting' { return [pscustomobject]@{ kind = 'waiting' } }
    }
    if ($RolledBack) { return [pscustomobject]@{ kind = 'rollback' } }
    return [pscustomobject]@{ kind = 'failed' }
}

function Complete-PimUpdateTrack {
    <#
      The run's end (called from the updater's ONE outcome function, so every exit path ends its run). NEVER opens a run (a run
      that was not opened moved no version: its waiting events are dropped, nothing is sent). Never throws; returns $true when the final event was sent.
    #>
    param([Parameter(Mandatory)][object]$Track, [AllowNull()][string]$Outcome = 'ok', [AllowNull()][string]$ErrorText = '',
          [AllowNull()][string]$FromVersion = '', [AllowNull()][string]$ToVersion = '', [switch]$RolledBack,
          # BUILD-TRANSIENT-1: the run's retry statement (New-PimUpdateBuildRetryInfo) -> 'retry' on a failed BUILD stage
          [AllowNull()][object]$Retry = $null)
    if (-not $Track -or -not $Track.enabled -or $Track.stopped -or $Track.finished) { return $false }
    # NEVER OPENS A RUN ITSELF: a run that was not opened moved no version -- nothing to
    # do, ahead, held, or stopped before an update was known to be due -- and reports NOTHING (no noise at Invardia).
    if (-not $Track.opened) { $Track.buffer.Clear(); $Track.current = ''; $Track.finished = $true; return $false }
    try {
        $plan = Get-PimUpdateTrackFinalPlan -Outcome $Outcome -RolledBack:$RolledBack
        $stage = $(if ($Track.current) { $Track.current } else { 'check' })
        $msg = Protect-PimUpdateTrackText $ErrorText
        $ok = $false
        switch ($plan.kind) {
            'done' {
                if ($Track.current) { [void](Add-PimUpdateTrackEvent -Track $Track -Stage $Track.current -State ok) }
                $ok = Add-PimUpdateTrackEvent -Track $Track -Stage 'done' -State completed -Message $(if ("$Outcome" -eq 'ahead') { 'this environment runs a newer version than its ring approves -- nothing to do' } elseif ($msg) { $msg } else { '' })
            }
            'waiting' { $ok = Add-PimUpdateTrackEvent -Track $Track -Stage $stage -State waiting -Message $msg }
            'failed'  {
                # TELEMETRY-LIVE-1219 / TRANSIENT-RETRY-1 (Invardia 2026-12-19): a RETRIED build try (transient, the updater WILL
                # try again) is a WARNING stage with its retry, as on the run report -- only the last try is failed
                $rtT = $null; $rtW = $null
                if ($null -ne $Retry) { try { if ($Retry -is [System.Collections.IDictionary]) { $rtT = $Retry['transient']; $rtW = $Retry['willRetry'] } else { $rtT = $Retry.transient; $rtW = $Retry.willRetry } } catch { } }
                if ($stage -eq 'build' -and $rtT -eq $true -and $rtW -eq $true) { $plan = [pscustomobject]@{ kind = 'retry' }; $ok = Add-PimUpdateTrackEvent -Track $Track -Stage $stage -State warning -Message $msg -Retry $Retry }
                else { $ok = Add-PimUpdateTrackEvent -Track $Track -Stage $stage -State failed -Message $msg -ErrorClass (Get-PimUpdateTrackErrorClass -Stage $stage -ErrorText $ErrorText) -Retry $Retry }
            }
            'rollback' {
                [void](Add-PimUpdateTrackEvent -Track $Track -Stage $stage -State failed -Message $msg -ErrorClass (Get-PimUpdateTrackErrorClass -Stage $stage -ErrorText $ErrorText))
                [void](Add-PimUpdateTrackEvent -Track $Track -Stage 'rollback' -State ok -Message 'rolled back to the last good version')
                $ok = Add-PimUpdateTrackEvent -Track $Track -Stage 'done' -State completed -Message 'rolled back'
            }
        }
        $Track.current = ''; $Track.finished = $true
        # LATE END: an END that was still not taken after its tries is kept and sent at the next start (before a new run opens).
        # A 'waiting' stage is no end (the next update run goes on with the run).
        if (-not $ok -and $plan.kind -in @('done', 'failed', 'rollback') -and "$($Track.runId)" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') {
            $nowEnd = ([datetime](& $Track.clock)).ToUniversalTime()
            $leOut = switch ($plan.kind) { 'done' { 'done' } 'failed' { 'failed' } default { 'rolledback' } }
            $leMsg = $(if ($plan.kind -eq 'rollback') { "rolled back$(if ($msg) { ": $msg" })" } elseif ($plan.kind -eq 'done' -and "$Outcome" -eq 'ahead') { 'this environment runs a newer version than its ring approves -- nothing to do' } else { $msg })
            $le = [ordered]@{ runId = "$($Track.runId)".ToLowerInvariant(); outcome = $leOut; message = (Protect-PimUpdateTrackText $leMsg); time = $nowEnd.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
            if ($leOut -eq 'failed') { $le['step'] = $stage; $le['errorClass'] = (Get-PimUpdateTrackErrorClass -Stage $stage -ErrorText $ErrorText) }
            $le['savedUtc'] = $nowEnd.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
            $Track.pendingEnd = $le
            if (Save-PimUpdateTrackLateEnd -Track $Track -Value ([pscustomobject]$le)) { Write-PimUpdateTrackLog -Track $Track -Line "the end of this run ($leOut) was not taken -- kept, and sent at the next start" }
        }
        return [bool]$ok
    } catch { Stop-PimUpdateTrack -Track $Track -Why "$($_.Exception.Message)"; return $false }
}
