<#
.SYNOPSIS
    UPDATE-RETRY-AFTER-1 (framework): the ONE implementation of "wait as the server asks" for every call PIM makes to Invardia.

.DESCRIPTION
    Pure helpers and one loop, no other file needed. Loaded by PIM-InvardiaUpdate.ps1 (the updater, the licence and key calls)
    and by tools/setup/_PimInstallProPackage.ps1 (the installer's package download, inlined in the published launcher).
#>
#Requires -Version 5.1

# ---- UPDATE-RETRY-AFTER-1 (framework, Invardia 2026-12-04) ------
# invardia.com answers an update call during its own deploy with 503 + Retry-After: 30, and a rate limit with 429 + Retry-After.
# Every PIM call to Invardia's update platform (manifest pull, /head, /signal, the Community channel, the archive download,
# the install-key claim, the installer's package and its download) on 503 / 429:
#   * Retry-After <= 120 s (delay-seconds, or an IMF-fixdate HTTP date -- both RFC 9110 forms) -> wait it (30 s when the header
#     is missing) and ask again, 3 attempts in all;
#   * Retry-After  > 120 s ("slow down", e.g. a 429 saying 3600) OR UNPARSABLE (made precise 2026-12-04: "never a guessed
#     default") -> give up THIS check at once; the next scheduled check asks;
#   * then give up for this check as before -- and the check makes NO further Invardia call (busy = $true).
# No retry (one call, its answer final) on: the 15-minute quick check's first call, a job-start wake-up check, and a "Run now"
# started by a person. The nightly full run's calls DO wait and ask again (a miss costs a whole night).
# PIM's earlier UPD-RETRY (no answer / 502 / 504) stays, on the same 3-attempt, 30 s footing (no header to read there).
$script:PimInvardiaRetryMaxAttempts = 3
$script:PimInvardiaRetryDefaultSec = 30
$script:PimInvardiaRetryCapSec = 120

function Get-PimInvardiaAnswerField {
    <# PURE. One field of a seam's answer (hashtable or object); $null when absent. #>
    param([AllowNull()][object]$Answer, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Answer) { return $null }
    if ($Answer -is [System.Collections.IDictionary]) { if ($Answer.Contains($Name)) { return $Answer[$Name] }; return $null }
    $pr = $Answer.PSObject.Properties[$Name]; if ($pr) { return $pr.Value }
    return $null
}

function Get-PimInvardiaRetryAfterSeconds {
    <#
      PURE. Framework UPDATE-RETRY-AFTER-1 (made precise 2026-12-04: "Retry-After is read in BOTH RFC 9110 forms - delay-seconds
      or an IMF-fixdate HTTP-date (converted to seconds from now); a value over 120 s, or unparsable, = give up this check and
      try at the next run (never a guessed default)"). The Retry-After header value -> whole seconds (>= 0); -1 when the
      header is MISSING (empty); -2 when it is there but UNPARSABLE (Get-PimInvardiaRetryStep gives up the check on -2).
      Both forms of RFC 9110: delay-seconds (ANY run of digits; a huge value is capped at [int]::MaxValue, so it gives up at
      once) and an HTTP date in the exact IMF-fixdate form ('Fri, 04 Dec 2026 10:00:30 GMT', format 'r'; no loose parsing;
      a date in the past = 0). A [TimeSpan] (PowerShell 7's typed header) is read too. A READ 0 (or a past date) waits the
      30 s floor in the step -- a value was given, so that is a floor against a zero-second loop, not a guessed default.
    #>
    param([AllowNull()][object]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Value) { return -1 }
    if ($Value -is [TimeSpan]) { $ts = [Math]::Ceiling($Value.TotalSeconds); if ($ts -ge [int]::MaxValue) { return [int]::MaxValue }; return [int][Math]::Max(0, $ts) }
    $t = "$(@($Value)[0])".Trim()
    if (-not $t) { return -1 }
    if ($t -match '^\d+$') {
        $big = [decimal]0
        if (-not [decimal]::TryParse($t, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$big) -or $big -ge [int]::MaxValue) { return [int]::MaxValue }
        return [int]$big
    }
    $d = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParseExact($t, 'r', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) {
        $s = [Math]::Ceiling(($d.UtcDateTime - $NowUtc.ToUniversalTime()).TotalSeconds)
        if ($s -ge [int]::MaxValue) { return [int]::MaxValue }
        return [int][Math]::Max(0, $s)
    }
    return -2   # there, but neither delay-seconds nor an IMF-fixdate: UNPARSABLE (UPDATE-RETRY-AFTER-1: give up this check)
}

function Get-PimInvardiaRetryStep {
    <#
      PURE. After attempt -Attempt (1-based) answered -Status with -RetryAfter: ask again? Returns @{ again; waitSec; busy;
      giveUp; line }:
        busy    = the answer was 503 / 429 (the check then makes no further Invardia call)
        giveUp  = '' (asked again, or nothing to retry) | 'no-retry' (this check makes one call) | 'attempts' (3 asked) |
                  'slow-down' (Retry-After above 120 s: never asked sooner than the next scheduled check)
      Only 503 / 429 (Retry-After) are asked again -- and, with -RetryNoAnswer (the manifest pull and the Community pull, PIM's
      UPD-RETRY of 2026-11-03), also 0 / 502 / 504 (no answer); every other answer is final.
    #>
    param([int]$Status, [AllowNull()][object]$RetryAfter, [int]$Attempt = 1, [bool]$Retry = $true, [bool]$RetryNoAnswer = $false,
          [int]$MaxAttempts = $script:PimInvardiaRetryMaxAttempts, [int]$CapSec = $script:PimInvardiaRetryCapSec,
          [int]$DefaultSec = $script:PimInvardiaRetryDefaultSec, [datetime]$NowUtc = [datetime]::UtcNow)
    $busy = ($Status -eq 503 -or $Status -eq 429)
    $transport = ($RetryNoAnswer -and ($Status -eq 0 -or $Status -eq 502 -or $Status -eq 504))
    $res = @{ again = $false; waitSec = 0; busy = $busy; giveUp = ''; line = '' }
    if (-not $busy -and -not $transport) { return $res }
    $ra = Get-PimInvardiaRetryAfterSeconds -Value $RetryAfter -NowUtc $NowUtc
    $what = $(if ($busy) { "HTTP $Status" } elseif ($Status -eq 0) { 'no answer' } else { "HTTP $Status" })
    if ($busy -and $ra -gt $CapSec) {
        $res.giveUp = 'slow-down'
        $res.line = "Invardia asked to wait $ra s ($what, above $CapSec s) -- not asked again in this check; the next scheduled check asks"
        return $res
    }
    if ($busy -and $ra -eq -2) {
        # UPDATE-RETRY-AFTER-1 (precise 2026-12-04): an UNPARSABLE Retry-After gives up this check -- never a guessed 30 s
        $res.giveUp = 'slow-down'
        $res.line = "Invardia asked to wait with a Retry-After that cannot be read ($what) -- not asked again in this check; the next scheduled check asks"
        return $res
    }
    if (-not $Retry) { $res.giveUp = 'no-retry'; $res.line = "Invardia answered $what -- this check asks once; the next check asks again"; return $res }
    if ($Attempt -ge $MaxAttempts) { $res.giveUp = 'attempts'; $res.line = "Invardia answered $what $Attempt times -- given up for this check"; return $res }
    $res.again = $true
    $res.waitSec = $(if ($ra -gt 0) { $ra } else { $DefaultSec })   # missing = 30 s (the rule); a read 0 / a past date = the 30 s floor
    $res.line = "Invardia answered $what -- asking again in $($res.waitSec) s (attempt $($Attempt + 1) of $MaxAttempts)"
    return $res
}

function Invoke-PimInvardiaRetry {
    <#
      Runs -Call { } (-> an answer with 'status' and, when the server sent one, 'retryAfter') under UPDATE-RETRY-AFTER-1.
      -Sleep { param($Seconds) } is the seam (default Start-Sleep). Returns @{ answer; attempts; busy; giveUp; waits; line }.
      Never throws for a throwing -Call: that is status 0 ('the request failed').
    #>
    param([Parameter(Mandatory)][scriptblock]$Call, [bool]$Retry = $true, [bool]$RetryNoAnswer = $false, [scriptblock]$Sleep, [string]$What = 'the call')
    $attempt = 0; $waits = New-Object System.Collections.Generic.List[int]; $step = $null; $ans = $null; $seenBusy = $false
    while ($true) {
        $attempt++
        try { $ans = & $Call } catch { $ans = @{ status = 0; body = $null; error = 'the request failed'; reason = 'Invardia could not be reached: the request failed' } }
        $st = 0; try { $st = [int](Get-PimInvardiaAnswerField $ans 'status') } catch { $st = 0 }
        # once a 503 / 429 was met in this check it STAYS busy: a later no-answer / 502 / 504 is not asked again
        $step = Get-PimInvardiaRetryStep -Status $st -RetryAfter (Get-PimInvardiaAnswerField $ans 'retryAfter') -Attempt $attempt -Retry $Retry -RetryNoAnswer ($RetryNoAnswer -and -not $seenBusy)
        if ($step.busy) { $seenBusy = $true }
        # a later answer that is not a success keeps the check busy (no further Invardia call); a success clears it
        if ($seenBusy -and -not ($st -ge 200 -and $st -lt 400)) { $step.busy = $true }
        if (-not $step.again) { break }
        $waits.Add([int]$step.waitSec)
        Write-Verbose "$What`: $($step.line)"
        if ($step.waitSec -gt 0) { if ($Sleep) { & $Sleep $step.waitSec } else { Start-Sleep -Seconds $step.waitSec } }
    }
    return @{ answer = $ans; attempts = $attempt; busy = [bool]$step.busy; giveUp = "$($step.giveUp)"; waits = $waits.ToArray(); line = "$($step.line)" }
}

function Get-PimInvardiaRetryAfterHeader {
    <#
      The Retry-After header of a web answer or of a failed request's response, as text ('' = none). Windows PowerShell 5.1
      (WebHeaderCollection / HttpWebResponse) and PowerShell 7 (HttpResponseHeaders, its typed RetryAfter) both. Never throws.
    #>
    param([AllowNull()][object]$Response)
    if ($null -eq $Response) { return '' }
    try {
        $h = $Response.Headers
        if ($null -eq $h) { return '' }
        $typed = $null; try { if ($h.PSObject.Properties['RetryAfter']) { $typed = $h.RetryAfter } } catch { $typed = $null }
        if ($null -ne $typed) {
            if ($null -ne $typed.Delta) { return "$([int][Math]::Ceiling($typed.Delta.TotalSeconds))" }
            if ($null -ne $typed.Date) { return $typed.Date.UtcDateTime.ToString('r', [Globalization.CultureInfo]::InvariantCulture) }
        }
        $v = $null
        if ($h -is [System.Collections.IDictionary]) { if ($h.Contains('Retry-After')) { $v = $h['Retry-After'] } }
        else {
            try { $v = $h['Retry-After'] } catch { $v = $null }
            # PowerShell 7: a value that is neither seconds nor a date has no typed form -- read it as sent, so it counts as
            # "there but unreadable" (given up), never as "missing" (a guessed 30 s)
            if ($null -eq $v) { try { if ($h.Contains('Retry-After')) { $v = @($h.GetValues('Retry-After'))[0] } } catch { $v = $null } }
        }
        if ($null -ne $v) { return "$(@($v)[0])".Trim() }
    } catch { }
    return ''
}
