<#
.SYNOPSIS
  "UPDATE NOW" for a ring / an environment (framework 8.18 UPDATE-NOW; PIM
  33.0 bullet '"UPDATE NOW" FOR A RING / AN ENVIRONMENT'; agreed SI + PIM + Invardia 2026-10-16, owner: "i like it").

.DESCRIPTION
  PIM's tick has no right to start the updater, and a no-contact install (framework 12.23 P9) can never be given one -- so
  the UPDATER (ca-pim-update, tools/pim-engine/update-job-entry.ps1) reads the signal ITSELF:

    * its cron becomes every 15 minutes, on the minutes of its nightly time ('40 3 * * *' -> '10,25,40,55 * * * *'), and
      the nightly time is kept on the job as PIM_UPDATE_NIGHTLY_UTC ('03:40'). No PIM_UPDATE_NIGHTLY_UTC = the job is
      still on its nightly cron: every execution is a full run, exactly as before (Get-PimUpdaterRunKind 'legacy').
    * each execution decides what it is (Get-PimUpdaterRunKind):
        nightly  it started inside the nightly slot -> the normal update, exactly as before
        manual   it did not start on a 15-minute slot, or the slot's scheduled execution already ran (somebody started
                 it: ops, the updater's own follow-up run) -> the normal update, exactly as before
        quick    the slot's scheduled execution -> ONLY the signal check (seconds), then exit 0 with one line -- unless
                 the signal says "now" for a version the ring approves, then the normal update runs in this execution
    * the signal: GET <base>/api/updates/pim-manager/signal?ring=N, header X-Invardia-Install-Key, If-None-Match
      -> 200 { updateNow; version; raisedAt; by; scope: ring|environment } + ETag, 304 unchanged. 404 / unreachable /
      anything else = "no signal", quietly (Invardia may not be live yet) -- never an error run.
    * the signal says NOW, never WHICH version: the version the ring approves (the signed manifest / channel.json) stays
      the authority (Get-PimUpdateNowApprovalDecision), and every block of the nightly run still applies.
    * at most ONE update per raisedAt (marked BEFORE the update starts); a failed update is not retried by the signal (the
      nightly run retries); none while another execution of the updater is running; a signal older than 24 h is ignored.

  UPDATE-NOW-HEAD (Invardia 2026-11-03, "Quicker updates"; owner rule 2026-10-12) -- the quick check
  now asks first:
      POST <base>/api/updates/pim-manager/head   headers X-Invardia-Install-Key [+ X-Invardia-Install-Id]
           body { kind: 'code'; licence: <the licence text, as the manifest pull sends it>; ring }   (writes nothing)
      -> 200 { version; sequence; wave?; expedite?: { apply: now|window; until; reason } }
         401 key / 403 licence|installKeyBound|ring / 422 invalid = do nothing, ONE line naming the refusal.
      * expedite.apply 'now' + a version newer than installed -> the update runs in this slot (the existing path).
      * 'window' -> only inside the install's update window (PIM_UPDATE_WINDOW 'HH:MM-HH:MM' UTC on the updater job; the
        default is the hour of the nightly slot, Get-PimUpdateWindowDefault), and never after 'until'.
      * no expedite / not newer -> nothing (the nightly run covers it).
      * 404 = an older Invardia without /head -> the old GET /signal (below) ONCE in this run, so the deploy order does not
        matter. 0 / 429 / 5xx = no answer, quietly; NO retry here -- the next 15-minute slot is the retry.
      * "at most once": a head expedite has no raisedAt -- the first time THIS updater saw it (version + sequence + apply)
        stands in for it, so the once-per-raisedAt rule below is unchanged.
      * the licence text and the install key are never written to a line, the store or the heartbeat.

  [!] OFF by default behind a per-ring switch (framework 8.18 "built OFF behind a per-ring switch, ring 0 first"):
     Get-PimUpdateNowDefaultRings (a literal: ring 0) unless PIM_UPDATE_NOW on the updater job says 1/0.
  [!] SEC-PATCH-PIPELINE-1 pt 9 (Invardia 2026-11-27; framework SEC-LANE-1 G5 / IMAGE-30MIN-1): security is not something an
     operator opts out of. The 15-minute slot ALWAYS makes the cheap security check (the one POST /head; GET /signal only as
     the 404 fallback), whatever PIM_UPDATE_NOW says, and the updater's cron always keeps its quarter-hour slots
     (Get-PimUpdateNowSelfCronPlan). PIM_UPDATE_NOW=0 stops only FEATURE (code) updates in that slot: a newer image-only
     <build>.N of the running build is still applied at once; a code release waits for the nightly window, as before.
  [!] The heartbeat's UpdatePending { signal; raisedAt; startedUtc }: ON by default since UPDATE-NOW-HEAD;
     PIM_UPLINK_UPDATENOWFIELDS = 0/false/off/no switches the three fields off.

  State: pim.Settings 'UpdateNowState' { etag; signal { updateNow; version; raisedAt; scope }; handledRaisedAt;
  handledVersion; startedUtc; lastResult; changedUtc } -- written only when something in it changes.
  PURE except Invoke-PimUpdateNowQuickCheck / Set-PimUpdateNowHandled, whose I/O is injected (seams). ASCII; 5.1 + 7.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimUpdateNowDefaultRings {
    <# PURE. LITERAL (child-scope safe). The rings UPDATE NOW is on for by default. UPDATE-NOW-ALL-RINGS: EVERY ring -- the
       15-minute signal check is PIM's default in setup AND the updater; PIM_UPDATE_NOW=0 on a job still switches it off. #>
    return @(0, 1, 2, 3)
}
function Get-PimUpdateNowMaxAgeHours  { <# PURE. LITERAL. A signal older than this is ignored (Invardia clears it after 24 h). #> return 24 }
function Get-PimUpdateNowStaleRunHours { <# PURE. LITERAL. A 'Running' updater execution older than this is presumed hung. #> return 6 }
function Get-PimUpdateNowSlotMinutes  { <# PURE. LITERAL. The cadence of the updater's cron when UPDATE NOW is on. #> return 15 }
function Get-PimUpdateNowStateName    { <# PURE. LITERAL. #> return 'UpdateNowState' }

function Test-PimUpdateNowEnabled {
    <#
      PURE. Is UPDATE NOW on for this environment? -Value = PIM_UPDATE_NOW on the updater job: 1/true/on/yes = on,
      0/false/off/no = off, anything else (unset) = on only when -Ring is one of Get-PimUpdateNowDefaultRings.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Ring, [AllowNull()][AllowEmptyString()][string]$Value)
    $v = "$Value".Trim()
    if ($v -match '^(?i)(1|true|on|yes)$') { return $true }
    if ($v -match '^(?i)(0|false|off|no)$') { return $false }
    $n = -1
    if (-not [int]::TryParse("$Ring".Trim(), [ref]$n)) { return $false }
    return [bool](@(Get-PimUpdateNowDefaultRings) -contains $n)
}

function Test-PimUpdateNowFieldsOn {
    <# PURE. PIM_UPLINK_UPDATENOWFIELDS: ON by default (UPDATE-NOW-HEAD) -- an off-switch: only 0/false/off/no switches the
       three UpdatePending fields off; unset or anything else = on. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    return (-not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$'))
}

# ---- UPDATE-NOW-HEAD: the install's update window ----------------------------------------------------------------------
function Get-PimUpdateWindowDefault {
    <#
      PURE. LITERAL default (child-scope safe) of the update window when PIM_UPDATE_WINDOW is unset or unreadable: the HOUR
      of the nightly slot, 'HH:00-HH+1:00' UTC (nightly '03:40' -> '03:00-04:00'). No readable nightly time = the setup
      default ('0 3 * * *') -> '03:00-04:00'.
    #>
    param([AllowNull()][AllowEmptyString()][string]$NightlyUtc)
    $n = ConvertFrom-PimUpdateNowNightly -Text $NightlyUtc
    $h = 3; if ($n.ok) { $h = $n.hour }
    return ('{0:D2}:00-{1:D2}:00' -f $h, (($h + 1) % 24))
}

function ConvertFrom-PimUpdateWindow {
    <# PURE. 'HH:MM-HH:MM' (UTC; may cross midnight, '24:00' allowed as an end) -> @{ ok; startMin; endMin; text }. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $bad = @{ ok = $false; startMin = -1; endMin = -1; text = '' }
    $t = ("$Text".Trim() -replace '\s+', '')
    if ($t -notmatch '^(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})$') { return $bad }
    $a = [int]$Matches[1]; $b = [int]$Matches[2]; $c = [int]$Matches[3]; $d = [int]$Matches[4]
    if ($a -gt 23 -or $b -gt 59 -or $c -gt 24 -or $d -gt 59 -or ($c -eq 24 -and $d -ne 0)) { return $bad }
    $s = $a * 60 + $b; $e = $c * 60 + $d
    if ($s -eq ($e % 1440)) { return $bad }
    return @{ ok = $true; startMin = $s; endMin = $e; text = ('{0:D2}:{1:D2}-{2:D2}:{3:D2}' -f $a, $b, $c, $d) }
}

function Get-PimUpdateWindowState {
    <#
      PURE. Is -NowUtc inside the install's update window? -Window = PIM_UPDATE_WINDOW on the updater job ('' = the default,
      Get-PimUpdateWindowDefault from -NightlyUtc). Returns @{ open; text; source = setting|default; note }.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Window, [AllowNull()][AllowEmptyString()][string]$NightlyUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    $src = 'setting'; $note = ''
    $w = ConvertFrom-PimUpdateWindow -Text $Window
    if (-not $w.ok) {
        $raw = "$Window".Trim(); if ($raw.Length -gt 40) { $raw = $raw.Substring(0, 40) }
        if ($raw) { $note = "PIM_UPDATE_WINDOW '$raw' is not 'HH:MM-HH:MM' -- the default is used" }
        $src = 'default'; $w = ConvertFrom-PimUpdateWindow -Text (Get-PimUpdateWindowDefault -NightlyUtc $NightlyUtc)
    }
    $n = $NowUtc.ToUniversalTime(); $m = $n.Hour * 60 + $n.Minute
    $open = if ($w.startMin -lt $w.endMin) { ($m -ge $w.startMin -and $m -lt $w.endMin) } else { ($m -ge $w.startMin -or $m -lt $w.endMin) }
    return @{ open = [bool]$open; text = $w.text; source = $src; note = $note }
}

function Compare-PimUpdateNowVersion {
    <# PURE. 1 / 0 / -1 by the numeric parts ('2.4.645' vs '2.4.99'); $null when either is not a dotted number. #>
    param([AllowNull()][string]$A, [AllowNull()][string]$B)
    $pa = "$A".Trim().TrimStart('v', 'V'); $pb = "$B".Trim().TrimStart('v', 'V')
    if ($pa -notmatch '^\d+(\.\d+){0,5}$' -or $pb -notmatch '^\d+(\.\d+){0,5}$') { return $null }
    $xa = @($pa -split '\.'); $xb = @($pb -split '\.')
    $n = [Math]::Max($xa.Count, $xb.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $va = [int64]0; $vb = [int64]0
        if ($i -lt $xa.Count) { $va = [int64]$xa[$i] }
        if ($i -lt $xb.Count) { $vb = [int64]$xb[$i] }
        if ($va -gt $vb) { return 1 }
        if ($va -lt $vb) { return -1 }
    }
    return 0
}

function ConvertTo-PimUpdateNowUtc {
    # PURE. A stored / answered time as UTC [datetime], or $null.
    param([AllowNull()][object]$Value)
    try {
        if ($null -eq $Value) { return $null }
        if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
        if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
        $s = "$Value".Trim(); if (-not $s) { return $null }
        return [datetimeoffset]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
    } catch { return $null }
}

function ConvertTo-PimUpdateNowIso {
    # PURE. A stored time back as round-trip ISO UTC text ('' when none). NEVER "$value": PowerShell 7's ConvertFrom-Json
    # hands a [datetime] back, and its string form is culture-formatted without the fraction -- a raisedAt kept that way
    # would no longer equal the signal's, and the same signal would be acted on twice.
    param([AllowNull()][object]$Value)
    $t = ConvertTo-PimUpdateNowUtc $Value
    if ($null -eq $t) { return '' }
    return $t.ToString('o')
}

function Get-PimUpdateNowField {
    # PURE. A property of an object or a dictionary, $null when absent.
    param([AllowNull()][object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function ConvertFrom-PimUpdateNowStored {
    # PURE. A stored setting (an object, or JSON text -- twice encoded too) as an object, or $null.
    param([AllowNull()][object]$Value)
    $v = $Value
    for ($i = 0; $i -lt 2 -and $v -is [string]; $i++) {
        $t = "$v".Trim(); if (-not $t) { return $null }
        try { $v = $t | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    }
    return $v
}

# ---- the cron -------------------------------------------------------------------------------------------------------
function ConvertFrom-PimUpdateNowNightly {
    <# PURE. 'HH:mm' (UTC) -> @{ ok; hour; minute; text }. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text".Trim()
    if ($t -notmatch '^(\d{1,2}):(\d{2})$') { return @{ ok = $false; hour = -1; minute = -1; text = '' } }
    $h = [int]$Matches[1]; $m = [int]$Matches[2]
    if ($h -gt 23 -or $m -gt 59) { return @{ ok = $false; hour = -1; minute = -1; text = '' } }
    return @{ ok = $true; hour = $h; minute = $m; text = ('{0:D2}:{1:D2}' -f $h, $m) }
}

function Get-PimUpdateNowQuarterCron {
    <# PURE. The 15-minute cron on the minutes of a nightly minute: 0 -> '0,15,30,45 * * * *', 40 -> '10,25,40,55 * * * *'. #>
    param([ValidateRange(0, 59)][int]$Minute)
    $o = $Minute % 15
    return ('{0},{1},{2},{3} * * * *' -f $o, ($o + 15), ($o + 30), ($o + 45))
}

# ---- never widen the CODE cadence -------------------------------------------------------
# The quarter-hour cron carries the SECURITY check only. An install whose own nightly cron runs on certain DAYS (a weekly
# '0 3 * * 0', a monthly '0 3 1 * *') keeps that day pattern as the gate for CODE updates: it is kept on the job as
# PIM_UPDATE_NIGHTLY_DAYS ('<day-of-month> <month> <day-of-week>', '* * *' = every day = the setting is left off), and
# Get-PimUpdaterRunKind calls the nightly time of any other day a 'quick' (security-only) slot.
function Get-PimUpdateNowEveryDay { <# PURE. LITERAL. The day pattern of a daily cron. #> return '* * *' }

function ConvertTo-PimUpdateNowCronNumbers {
    <# PURE. One cron field with day / month NAMES as numbers --
       -Kind dow: SUN..SAT -> 0..6 ('MON-FRI' -> '1-5', 'SAT,SUN' -> '6,0'); -Kind month: JAN..DEC -> 1..12. Case-insensitive.
       A name that is not one of them is LEFT AS IT IS (the caller's check then calls the field unreadable -- fail safe). #>
    param([AllowNull()][AllowEmptyString()][string]$Field, [ValidateSet('dow', 'month')][string]$Kind)
    $names = $(if ($Kind -eq 'dow') { @('SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT') } else { @('JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC') })
    $base = $(if ($Kind -eq 'dow') { 0 } else { 1 })
    $sb = New-Object System.Text.StringBuilder
    foreach ($tok in [regex]::Split("$Field", '([,\-/])')) {
        $i = [Array]::IndexOf($names, "$tok".ToUpperInvariant())
        if ($tok -match '^[A-Za-z]{3}$' -and $i -ge 0) { [void]$sb.Append("$($i + $base)") } else { [void]$sb.Append($tok) }
    }
    return $sb.ToString()
}

function ConvertFrom-PimUpdateNowDays {
    <# PURE. '<dom> <month> <dow>' -> @{ ok; text; every }. '' / $null = every day. A field must be * or digits , - / only.
       D2 (3.1.73): day-of-week names SUN..SAT and month names JAN..DEC (ranges, lists) are read as their numbers first, and
       text carries the NUMBERS ('* * SUN' -> '* * 0'). Anything else that is not readable = ok $false (the code gate stays shut). #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = ("$Text".Trim() -replace '\s+', ' ')
    if (-not $t) { return @{ ok = $true; text = (Get-PimUpdateNowEveryDay); every = $true } }
    $f = @($t -split ' ')
    if ($f.Count -eq 3) {
        $f = @($f[0], (ConvertTo-PimUpdateNowCronNumbers -Field $f[1] -Kind month), (ConvertTo-PimUpdateNowCronNumbers -Field $f[2] -Kind dow))
        $t = ($f -join ' ')
    }
    if ($f.Count -ne 3 -or @($f | Where-Object { $_ -notmatch '^(\*|\d{1,2}(-\d{1,2})?)(/\d{1,2})?(,(\*|\d{1,2}(-\d{1,2})?)(/\d{1,2})?)*$' }).Count) { return @{ ok = $false; text = $t; every = $false } }
    return @{ ok = $true; text = $t; every = ($t -eq (Get-PimUpdateNowEveryDay)) }
}

function Get-PimUpdateNowDaysText {
    <# PURE. UPDATE-HOLD-REPORT-1: PIM_UPDATE_NIGHTLY_DAYS in plain words for the heartbeat (Update.days): 'every day', 'Sunday',
       'Monday and Thursday', 'day 1 and 15 of the month'. Read with the product's own reader (ConvertFrom-PimUpdateNowDays) and its
       own day rule (Test-PimUpdateNowDayMatch), no second one. A readable pattern that does not fit those words in 60 characters:
       'certain days of the month', 'certain months' or 'certain days in certain months'. '' = an unreadable value or a pattern that
       matches no day at all: the caller leaves it out, never 'every day'. Text only: what the updater does on a day is not decided here. #>
    param([AllowNull()][AllowEmptyString()][string]$Days)
    $d = ConvertFrom-PimUpdateNowDays -Text $Days
    if (-not $d.ok) { return '' }
    if ($d.every) { return 'every day' }
    $f = @($d.text -split ' ')
    $join = { param([string[]]$Names) if ($Names.Count -eq 1) { $Names[0] } else { (@($Names[0..($Names.Count - 2)]) -join ', ') + ' and ' + $Names[-1] } }
    if ($f[0] -eq '*' -and $f[1] -eq '*') {
        $monday = [datetime]::new(2026, 1, 5, 12, 0, 0, [DateTimeKind]::Utc)
        $names = @(foreach ($i in 0..6) { $at = $monday.AddDays($i); if (Test-PimUpdateNowDayMatch -Days $d.text -DateUtc $at) { "$($at.DayOfWeek)" } })
        if ($names.Count -eq 0) { return '' }
        if ($names.Count -eq 7) { return 'every day' }
        return (& $join $names)
    }
    # days of the month / months: one leap year, day by day (2028)
    $jan1 = [datetime]::new(2028, 1, 1, 12, 0, 0, [DateTimeKind]::Utc)
    $hits = @(foreach ($i in 0..365) { $at = $jan1.AddDays($i); if (Test-PimUpdateNowDayMatch -Days $d.text -DateUtc $at) { $at } })
    if ($hits.Count -eq 0) { return '' }
    if ($hits.Count -eq 366) { return 'every day' }
    if ($f[1] -ne '*') { return $(if ($f[0] -eq '*' -and $f[2] -eq '*') { 'certain months' } else { 'certain days in certain months' }) }
    if ($f[2] -eq '*') {
        $text = 'day ' + (& $join @($hits | Where-Object { $_.Month -eq 1 } | ForEach-Object { "$($_.Day)" })) + ' of the month'
        if ($text.Length -le 60) { return $text }
    }
    return 'certain days of the month'
}

function Get-PimUpdateNowCodeDaysFact {
    <# PURE. The job's PIM_UPDATE_NIGHTLY_DAYS as a FACT, so an unreadable
       one is never only a run-log line. @{ state = ok | unreadable; days; line }. '' / '* * *' / a readable pattern = ok.
       unreadable = the install is security-only (no code update ever): the updater counts it "to fix by hand", records it for the
       heartbeat (UpdateState.setupFacts.updaterCodeDays -> the setup control 'updater-schedule' = wrong / disabled) and the
       15-minute check's one line says it. #>
    param([AllowNull()][AllowEmptyString()][string]$Days)
    $raw = "$Days".Trim()
    $d = ConvertFrom-PimUpdateNowDays -Text $raw
    if ($d.ok) { return @{ state = 'ok'; days = $d.text; line = '' } }
    return @{ state = 'unreadable'; days = $raw
              line = "PIM_UPDATE_NIGHTLY_DAYS '$raw' cannot be read -- CODE updates are CLOSED here (security check only); re-run Deploy-PimUpdateJob with a readable -Cron (fix by hand)" }
}

function Resolve-PimUpdateJobSetupCron {
    <# PURE. The NIGHTLY cron a setup re-run works with.
         -Cron / -CronGiven   the -Cron parameter and whether it was passed      -ExistingCron  the job's cronExpression now
         -ExistingNightlyUtc / -ExistingNightlyDays   PIM_UPDATE_NIGHTLY_UTC / PIM_UPDATE_NIGHTLY_DAYS on the job now
       -Cron passed = that cron. NOT passed = the job's existing DAY pattern is kept (SUPERSEDED: the default '0 3 * * *' replaced
       it and dropped PIM_UPDATE_NIGHTLY_DAYS -- a weekly install became daily for code on a plain re-run):
         the job still on a one-time-a-day-pattern cron (e.g. '0 3 * * 0')            -> that cron
         PIM_UPDATE_NIGHTLY_UTC + a non-daily readable PIM_UPDATE_NIGHTLY_DAYS       -> 'M H <days>' at that time
         PIM_UPDATE_NIGHTLY_UTC + an UNREADABLE PIM_UPDATE_NIGHTLY_DAYS              -> 'M H * * *' + keepDaysRaw = the value
                                                                                       (written back as it is: the gate stays shut)
         anything else (a new job, a daily one)                                       -> -Cron (the default), as before
       @{ cron; keepDaysRaw; reason }. #>
    param([AllowNull()][AllowEmptyString()][string]$Cron, [bool]$CronGiven, [AllowNull()][AllowEmptyString()][string]$ExistingCron = '',
          [AllowNull()][AllowEmptyString()][string]$ExistingNightlyUtc = '', [AllowNull()][AllowEmptyString()][string]$ExistingNightlyDays = '')
    $def = @{ cron = "$Cron"; keepDaysRaw = ''; reason = '' }
    if ($CronGiven) { $def.reason = "-Cron '$Cron' as given"; return $def }
    $every = Get-PimUpdateNowEveryDay
    $ec = Get-PimUpdateNowCronPlan -NightlyCron $ExistingCron
    if ($ec.ok -and "$($ec.nightlyDays)" -ne $every) { return @{ cron = "$($ec.nightlyCron)"; keepDaysRaw = ''; reason = "kept the job's own cron '$($ec.nightlyCron)' (no -Cron given)" } }
    $n = ConvertFrom-PimUpdateNowNightly -Text $ExistingNightlyUtc
    $raw = "$ExistingNightlyDays".Trim()
    if ($n.ok -and $raw) {
        $d = ConvertFrom-PimUpdateNowDays -Text $raw
        if ($d.ok -and -not $d.every) { $c = ('{0} {1} {2}' -f $n.minute, $n.hour, $d.text); return @{ cron = $c; keepDaysRaw = ''; reason = "kept the job's day pattern '$($d.text)' at $($n.text) UTC (no -Cron given)" } }
        if (-not $d.ok) { return @{ cron = ('{0} {1} * * *' -f $n.minute, $n.hour); keepDaysRaw = $raw; reason = "kept the job's PIM_UPDATE_NIGHTLY_DAYS '$raw' as it is (unreadable: CODE updates stay closed -- give -Cron to fix it)" } }
    }
    $def.reason = "-Cron '$Cron' (the default; the job had no day pattern to keep)"
    return $def
}

function Test-PimUpdateNowCronField {
    <# PURE. Does -Value match ONE cron field (*, n, a-b, */s, a-b/s, lists)? #>
    param([string]$Field, [int]$Value, [int]$Min, [int]$Max)
    foreach ($part in @("$Field" -split ',')) {
        $step = 1; $rng = $part
        if ($part -match '^(.+)/(\d{1,2})$') { $rng = $Matches[1]; $step = [Math]::Max(1, [int]$Matches[2]) }
        $lo = $Min; $hi = $Max
        if ($rng -eq '*') { }
        elseif ($rng -match '^(\d{1,2})-(\d{1,2})$') { $lo = [int]$Matches[1]; $hi = [int]$Matches[2] }
        elseif ($rng -match '^\d{1,2}$') { $lo = [int]$rng; $hi = $(if ($part -match '/') { $Max } else { [int]$rng }) }
        else { continue }
        if ($Value -ge $lo -and $Value -le $hi -and (($Value - $lo) % $step) -eq 0) { return $true }
    }
    return $false
}

function Test-PimUpdateNowDayMatch {
    <# PURE. Is -DateUtc a nightly day of -Days ('<dom> <month> <dow>')? Cron rule: when BOTH day-of-month and day-of-week
       are restricted, either one matching is enough. Unreadable days = $false (fail safe: no code update outside the day). #>
    param([AllowNull()][AllowEmptyString()][string]$Days, [Parameter(Mandatory)][datetime]$DateUtc)
    $d = ConvertFrom-PimUpdateNowDays -Text $Days
    if (-not $d.ok) { return $false }
    if ($d.every) { return $true }
    $f = @($d.text -split ' ')
    $u = $DateUtc.ToUniversalTime()
    if (-not (Test-PimUpdateNowCronField -Field $f[1] -Value $u.Month -Min 1 -Max 12)) { return $false }
    $dow = [int]$u.DayOfWeek
    $domOk = Test-PimUpdateNowCronField -Field $f[0] -Value $u.Day -Min 1 -Max 31
    $dowOk = (Test-PimUpdateNowCronField -Field $f[2] -Value $dow -Min 0 -Max 7) -or ($dow -eq 0 -and (Test-PimUpdateNowCronField -Field $f[2] -Value 7 -Min 0 -Max 7))
    if ($f[0] -ne '*' -and $f[2] -ne '*') { return [bool]($domOk -or $dowOk) }
    return [bool]($domOk -and $dowOk)
}

function Get-PimUpdateNowCronPlan {
    <#
      PURE. A nightly cron ('M H * * *', the only shape the updater has ever been deployed with) -> @{ ok; nightlyUtc
      ('HH:mm'); quarterCron; nightlyCron; nightlyDays; reason }. Any other shape -> ok = $false: the job keeps that cron, every
      execution a full run, and UPDATE NOW cannot be used there (said in reason).
      a cron at ONE time on certain days ('M H <dom> <month> <dow>', e.g. weekly '0 3 * * 0') is ok too:
      nightlyDays = '<dom> <month> <dow>' (the CODE gate, kept on the job as PIM_UPDATE_NIGHTLY_DAYS); a daily cron = '* * *'.
    #>
    param([AllowNull()][AllowEmptyString()][string]$NightlyCron)
    $c = ("$NightlyCron".Trim() -replace '\s+', ' ')
    $res = @{ ok = $false; nightlyUtc = ''; quarterCron = ''; nightlyCron = $c; nightlyDays = (Get-PimUpdateNowEveryDay); reason = '' }
    if ($c -notmatch '^(\d{1,2}) (\d{1,2}) (\S+) (\S+) (\S+)$') { $res.reason = "the updater's cron '$c' is not a daily 'M H * * *' -- it is kept, and UPDATE NOW needs a daily one"; return $res }
    $m = [int]$Matches[1]; $h = [int]$Matches[2]; $days = "$($Matches[3]) $($Matches[4]) $($Matches[5])"
    if ($m -gt 59 -or $h -gt 23) { $res.reason = "the updater's cron '$c' is not a valid time"; return $res }
    $dd = ConvertFrom-PimUpdateNowDays -Text $days
    if (-not $dd.ok) { $res.reason = "the updater's cron '$c' has a day pattern ('$days') this updater cannot read -- it is kept, and UPDATE NOW needs a daily one"; return $res }
    $res.ok = $true; $res.nightlyUtc = ('{0:D2}:{1:D2}' -f $h, $m); $res.quarterCron = Get-PimUpdateNowQuarterCron -Minute $m
    $res.nightlyDays = $dd.text
    $res.nightlyCron = ('{0} {1} {2}' -f $m, $h, $dd.text)
    $res.reason = $(if ($dd.every) { "nightly at $($res.nightlyUtc) UTC; every 15 minutes = '$($res.quarterCron)'" }
                    else { "code updates only at $($res.nightlyUtc) UTC on the days '$($dd.text)' (the install's own cron, kept as PIM_UPDATE_NIGHTLY_DAYS); every 15 minutes = '$($res.quarterCron)' for the security check" })
    return $res
}

function Get-PimUpdateNowSelfCronPlan {
    <#
      PURE. What the UPDATER does with ITS OWN job's cron on a full run (an existing install converges here; it already holds
      Contributor on its resource group -- the right that rolls the Manager and stamps its own image).
        -CurrentCron   the job's cronExpression now          -NightlyUtc  PIM_UPDATE_NIGHTLY_UTC on the job ('' = none)
        -Enabled       Test-PimUpdateNowEnabled for this environment
      Returns @{ action = none|quarter; cron; nightlyUtc; reason }:
        quarter  the job is on a daily cron                 -> cron = the 15-minute cron, nightlyUtc = that daily time
                 a 15-minute cron off the nightly minute    -> corrected to the nightly minute's quarter-hours
                 any other cron, nightly time readable      -> the 15-minute cron on PIM_UPDATE_NIGHTLY_UTC's minute
                 any other cron, no nightly time            -> the 15-minute cron on setup's default nightly 03:00
        none     already right, or a 15-minute cron with no nightly time (it cannot tell the nightly slot; said in reason)
      SEC-PATCH-PIPELINE-1 pt 9 (Invardia 2026-11-27; framework SEC-LANE-1 G5 / IMAGE-30MIN-1): -Enabled (PIM_UPDATE_NOW) no
      longer changes the cron -- the quarter-hour slot carries the security check, and security is not something an
      operator opts out of. (Was: OFF on a 15-minute cron -> 'nightly', back to the daily cron.) -Enabled is kept for callers.
    #>
    # -NightlyDays = PIM_UPDATE_NIGHTLY_DAYS on the job; every result carries nightlyDays (the CODE gate,
    # '* * *' = every day). A cron at one time on certain days (weekly / monthly) keeps its day pattern there.
    param([AllowNull()][AllowEmptyString()][string]$CurrentCron, [AllowNull()][AllowEmptyString()][string]$NightlyUtc, [bool]$Enabled,
          [AllowNull()][AllowEmptyString()][string]$NightlyDays = '')
    $cur = ("$CurrentCron".Trim() -replace '\s+', ' ')
    $n = ConvertFrom-PimUpdateNowNightly -Text $NightlyUtc
    $keptDays = ConvertFrom-PimUpdateNowDays -Text $NightlyDays
    $kd = $(if ($keptDays.ok) { $keptDays.text } else { "$NightlyDays".Trim() })
    $daily = Get-PimUpdateNowCronPlan -NightlyCron $cur
    $isQuarter = [bool]($cur -match '^\d{1,2},\d{1,2},\d{1,2},\d{1,2} \* \* \* \*$')
    if ($daily.ok) { return @{ action = 'quarter'; cron = $daily.quarterCron; nightlyUtc = $daily.nightlyUtc; nightlyDays = $daily.nightlyDays; reason = "the updater checks every 15 minutes -- the security check always, feature updates when UPDATE NOW is on ($($daily.reason))" } }
    # a cron at ONE time whose day part this updater still cannot read
    # (not '* * *', not a number / name pattern) keeps the CODE gate CLOSED: nightlyDays = that day part as written (unreadable ->
    # Test-PimUpdateNowDayMatch says no day, ever) -- never the daily fall-back below, which WIDENED code updates to every night.
    # The security check still gets its quarter-hour slots. SUPERSEDED: such a cron fell through to "nightlyDays = $kd" (''
    # on a job without PIM_UPDATE_NIGHTLY_DAYS = every day).
    if ($cur -match '^(\d{1,2}) (\d{1,2}) (\S+) (\S+) (\S+)$' -and [int]$Matches[1] -le 59 -and [int]$Matches[2] -le 23) {
        $um = [int]$Matches[1]; $uh = [int]$Matches[2]; $ud = "$($Matches[3]) $($Matches[4]) $($Matches[5])"
        if ($ud -ne (Get-PimUpdateNowEveryDay) -and -not (ConvertFrom-PimUpdateNowDays -Text $ud).ok) {
            return @{ action = 'quarter'; cron = (Get-PimUpdateNowQuarterCron -Minute $um); nightlyUtc = ('{0:D2}:{1:D2}' -f $uh, $um); nightlyDays = $ud; codeGateClosed = $true
                      reason = "the updater's cron '$cur' has a day part ('$ud') this updater cannot read -- CODE updates stay CLOSED (security check only, every 15 minutes) until Deploy-PimUpdateJob is re-run with a readable -Cron (fix by hand)" }
        }
    }
    if ($isQuarter -and $n.ok) {
        $want = Get-PimUpdateNowQuarterCron -Minute $n.minute
        # D2 (3.1.73): an unreadable kept day pattern is said in the run line (the code gate stays closed)
        $kdNote = $(if (-not $keptDays.ok) { " -- PIM_UPDATE_NIGHTLY_DAYS '$kd' cannot be read: CODE updates stay CLOSED (security check only) until Deploy-PimUpdateJob is re-run (fix by hand)" } else { '' })
        if ($cur -eq $want) { return @{ action = 'none'; cron = $cur; nightlyUtc = $n.text; nightlyDays = $kd; reason = "every 15 minutes, nightly at $($n.text) UTC$kdNote" } }
        return @{ action = 'quarter'; cron = $want; nightlyUtc = $n.text; nightlyDays = $kd; reason = "the 15-minute cron did not match the nightly time $($n.text) -- corrected$kdNote" }
    }
    if ($isQuarter) { return @{ action = 'none'; cron = $cur; nightlyUtc = ''; nightlyDays = $kd; reason = 'a 15-minute cron with no nightly time (PIM_UPDATE_NIGHTLY_UTC) -- left as it is; re-run Deploy-PimUpdateJob' } }
    # not daily, not quarter-hourly: the quarter-hour slot is restored on the nightly minute the job keeps (else setup's 03:00)
    $nn = $(if ($n.ok) { $n } else { ConvertFrom-PimUpdateNowNightly -Text '03:00' })
    $src = $(if ($n.ok) { "PIM_UPDATE_NIGHTLY_UTC $($nn.text)" } else { "no readable nightly time -- setup's default $($nn.text)" })
    return @{ action = 'quarter'; cron = (Get-PimUpdateNowQuarterCron -Minute $nn.minute); nightlyUtc = $nn.text; nightlyDays = $kd
              reason = "the updater's cron '$cur' has no 15-minute slot -- restored on the nightly time ($src) UTC: the security check runs every 15 minutes" }
}

# ---- which kind of execution is this ---------------------------------------------------------------------------------
function ConvertTo-PimUpdateNowExecutions {
    # PURE. ARM executions (value[] or a list) -> @{ name; status; startUtc; endUtc } objects.
    param([AllowNull()][object]$Items)
    if ($null -eq $Items) { return $null }
    $list = @(if ($Items.PSObject.Properties['value']) { $Items.value } else { $Items })
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($x in @($list | Where-Object { $null -ne $_ })) {
        $props = Get-PimUpdateNowField $x 'properties'
        $st = if ($null -ne $props) { Get-PimUpdateNowField $props 'status' } else { Get-PimUpdateNowField $x 'status' }
        $t  = if ($null -ne $props) { Get-PimUpdateNowField $props 'startTime' } else { Get-PimUpdateNowField $x 'startTime' }
        $te = if ($null -ne $props) { Get-PimUpdateNowField $props 'endTime' } else { Get-PimUpdateNowField $x 'endTime' }   # SCHEMA-QUIESCE-LONG-SNAPSHOT: a job's usual length
        $out.Add([pscustomobject]@{ name = "$(Get-PimUpdateNowField $x 'name')".Trim(); status = "$st".Trim(); startUtc = (ConvertTo-PimUpdateNowUtc $t); endUtc = (ConvertTo-PimUpdateNowUtc $te) }) | Out-Null
    }
    return @($out.ToArray())
}

function Get-PimUpdaterRunKind {
    <#
      PURE. @{ kind = legacy|nightly|manual|quick; reason; startUtc; slotUtc }.
        -NightlyUtc       PIM_UPDATE_NIGHTLY_UTC ('' = the job is on its nightly cron -> legacy: a full run, as before)
        -StartUtc         when THIS execution started (its ARM startTime; else the process start, with a wider -ToleranceSeconds)
        -Executions       the job's executions (ConvertTo-PimUpdateNowExecutions); $null = not readable
        -OwnExecution     CONTAINER_APP_JOB_EXECUTION_NAME
        -Enabled          Test-PimUpdateNowEnabled -- IGNORED since SEC-PATCH-PIPELINE-1 pt 9 (was: $false = legacy, every
                          execution a full run); the quarter-hour slot is always 'quick' (the security check)
      A scheduled execution starts on a 15-minute slot (the nightly minute's quarter-hour minutes), within -ToleranceSeconds.
      Off-slot, or not the FIRST execution of its slot (the scheduled one already ran) = somebody started it = manual.
    #>
    param([AllowNull()][AllowEmptyString()][string]$NightlyUtc, [Parameter(Mandatory)][datetime]$StartUtc, [AllowNull()][object[]]$Executions = $null,
          [AllowNull()][AllowEmptyString()][string]$OwnExecution = '', [int]$ToleranceSeconds = 120, [bool]$Enabled = $true,
          # PIM_UPDATE_NIGHTLY_DAYS ('' = every day). The nightly TIME on a day outside it is a 'quick'
          # (security-only) slot -- the install's own code cadence is never widened.
          [AllowNull()][AllowEmptyString()][string]$NightlyDays = '')
    $n = ConvertFrom-PimUpdateNowNightly -Text $NightlyUtc
    $s = $StartUtc.ToUniversalTime()
    if (-not $n.ok) { return @{ kind = 'legacy'; reason = 'the updater runs on its nightly cron (no PIM_UPDATE_NIGHTLY_UTC) -- a full run, as before'; startUtc = $s; slotUtc = $null } }
    # SEC-PATCH-PIPELINE-1 pt 9 (Invardia 2026-11-27): -Enabled (PIM_UPDATE_NOW) no longer makes every execution a full run --
    # a scheduled quarter-hour slot is ALWAYS 'quick' (it carries the security check; security is not something an operator
    # opts out of), and the quick check itself stops only feature updates when UPDATE NOW is off. A hand-started execution is
    # still 'manual' (off-slot, or not the slot's first) -- never a do-nothing check. -Enabled is kept for callers.
    $q = Get-PimUpdateNowSlotMinutes
    $o = $n.minute % $q
    $back = (($s.Minute - $o) % $q + $q) % $q
    $slot = (New-Object datetime ($s.Year, $s.Month, $s.Day, $s.Hour, $s.Minute, 0, [DateTimeKind]::Utc)).AddMinutes(-$back)
    $isNightlyTime = ($slot.Hour -eq $n.hour -and $slot.Minute -eq $n.minute)
    if ($isNightlyTime -and (Test-PimUpdateNowDayMatch -Days $NightlyDays -DateUtc $slot)) {
        return @{ kind = 'nightly'; reason = "the nightly slot ($($n.text) UTC) -- the normal update"; startUtc = $s; slotUtc = $slot }
    }
    if ($isNightlyTime -and ($s - $slot).TotalSeconds -le $ToleranceSeconds) {
        # N2/C2: the nightly time, not a nightly day -> the scheduled security check of this slot (a hand start stays manual below)
        $own0 = "$OwnExecution".Trim(); $taken = $false
        foreach ($e in @($Executions | Where-Object { $null -ne $_ })) { if ($own0 -and "$($e.name)" -eq $own0) { continue }; if ($null -ne $e.startUtc -and $e.startUtc -ge $slot -and $e.startUtc -lt $s) { $taken = $true } }
        if (-not $taken) { return @{ kind = 'quick'; reason = ("the {0:HH:mm} UTC slot is the nightly time, but not a nightly day ('{1}') -- the security check only" -f $slot, "$NightlyDays".Trim()); startUtc = $s; slotUtc = $slot; offDay = $true } }
    }
    $delta = ($s - $slot).TotalSeconds
    if ($delta -gt $ToleranceSeconds) {
        return @{ kind = 'manual'; reason = ("started off the 15-minute schedule ({0:HH:mm:ss} UTC) -- started by hand: the normal update" -f $s); startUtc = $s; slotUtc = $slot }
    }
    $own = "$OwnExecution".Trim()
    foreach ($e in @($Executions | Where-Object { $null -ne $_ })) {
        if ($own -and "$($e.name)" -eq $own) { continue }
        $t = $e.startUtc
        if ($null -ne $t -and $t -ge $slot -and $t -lt $s) {
            return @{ kind = 'manual'; reason = ("the {0:HH:mm} UTC slot already had its scheduled execution ({1}) -- this one was started by hand: the normal update" -f $slot, "$($e.name)"); startUtc = $s; slotUtc = $slot }
        }
    }
    return @{ kind = 'quick'; reason = ("the {0:HH:mm} UTC 15-minute check" -f $slot); startUtc = $s; slotUtc = $slot }
}

function Get-PimUpdateNowOtherRunning {
    <#
      PURE. Is ANOTHER execution of the updater running? $true / $false, $null when -Executions is $null (not readable).
      Running / Processing / Unknown count, unless they started more than Get-PimUpdateNowStaleRunHours ago (a hung run
      must not block every update for the job's 7-day run limit).
    #>
    param([AllowNull()][object[]]$Executions, [AllowNull()][AllowEmptyString()][string]$OwnExecution = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Executions) { return $null }
    $own = "$OwnExecution".Trim()
    $stale = Get-PimUpdateNowStaleRunHours
    foreach ($e in @($Executions | Where-Object { $null -ne $_ })) {
        if ($own -and "$($e.name)" -eq $own) { continue }
        if ("$($e.status)" -notmatch '^(?i)(Running|Processing|Unknown)$') { continue }
        if ($null -ne $e.startUtc -and ($NowUtc.ToUniversalTime() - $e.startUtc).TotalHours -ge $stale) { continue }
        return $true
    }
    return $false
}

function Get-PimUpdateNowFirstRunning {
    <#
      PURE. Which of the runs that work now goes on: the NAME of the one that started first; at the same second the smallest name.
      Every run reads the same list and gets the same answer. '' when that cannot be told: no list, this run is not in it, or a
      start time is missing. The same runs count as in Get-PimUpdateNowOtherRunning; this run itself always counts.
    #>
    param([AllowNull()][object[]]$Executions, [AllowNull()][AllowEmptyString()][string]$OwnExecution = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $own = "$OwnExecution".Trim(); $stale = Get-PimUpdateNowStaleRunHours
    if ($null -eq $Executions -or -not $own) { return '' }
    $first = ''; $firstSec = [long]0; $ownSeen = $false
    foreach ($e in @($Executions | Where-Object { $null -ne $_ })) {
        $n = "$($e.name)".Trim()
        if ($n -eq $own) { $ownSeen = $true }
        else {
            if ("$($e.status)" -notmatch '^(?i)(Running|Processing|Unknown)$') { continue }
            if ($null -ne $e.startUtc -and ($NowUtc.ToUniversalTime() - $e.startUtc).TotalHours -ge $stale) { continue }
        }
        if (-not $n -or $null -eq $e.startUtc) { return '' }
        $sec = [long][math]::Floor($e.startUtc.Ticks / [timespan]::TicksPerSecond)
        if (-not $first -or $sec -lt $firstSec -or ($sec -eq $firstSec -and [string]::CompareOrdinal($n, $first) -lt 0)) { $first = $n; $firstSec = $sec }
    }
    if (-not $ownSeen) { return '' }
    return $first
}

function Get-PimUpdateNowOtherGoesFirst {
    <#
      PURE. ONE-NIGHT-RUN-1 for the 15-minute run: must it leave the update to another run? $null when the runs cannot be read; $false when no
      other run works, or when this one started first (the nightly run then stops for it); else $true, also when it cannot be told who was first.
    #>
    param([AllowNull()][object[]]$Executions, [AllowNull()][AllowEmptyString()][string]$OwnExecution = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $other = Get-PimUpdateNowOtherRunning -Executions $Executions -OwnExecution $OwnExecution -NowUtc $NowUtc
    if ($other -ne $true) { return $other }
    $first = Get-PimUpdateNowFirstRunning -Executions $Executions -OwnExecution $OwnExecution -NowUtc $NowUtc
    return [bool](-not $first -or $first -ne "$OwnExecution".Trim())
}

# ---- the signal ------------------------------------------------------------------------------------------------------
function ConvertFrom-PimUpdateNowSignal {
    <# PURE. Invardia's answer body -> @{ ok; updateNow; version; raisedAt (UTC or $null); scope (ring|environment); by }. #>
    param([AllowNull()][object]$Body)
    $b = ConvertFrom-PimUpdateNowStored $Body
    $res = @{ ok = $false; updateNow = $false; version = ''; raisedAt = $null; scope = ''; by = '' }
    if ($null -eq $b) { return $res }
    $res.ok = $true
    $u = Get-PimUpdateNowField $b 'updateNow'
    $res.updateNow = [bool]($u -is [bool] -and $u) -or [bool]("$u" -match '^(?i)(true|1)$')
    $v = "$(Get-PimUpdateNowField $b 'version')".Trim()
    if ($v -match '^\d+(\.\d+){1,5}$') { $res.version = $v }
    $res.raisedAt = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $b 'raisedAt')
    $sc = "$(Get-PimUpdateNowField $b 'scope')".Trim().ToLowerInvariant()
    $res.scope = $(if ($sc -in @('ring', 'environment')) { $sc } else { 'ring' })
    $by = ("$(Get-PimUpdateNowField $b 'by')" -replace '\s+', ' ').Trim(); if ($by.Length -gt 80) { $by = $by.Substring(0, 80) }
    $res.by = $by
    # UPDATE-NOW-FORCE-1: force (a real boolean true) counts ONLY on an environment signal -- a ring signal never forces.
    # forceReason = the owner's words: for the log and the report only, never parsed (Invardia enforces the large-4 rule).
    $fv = Get-PimUpdateNowField $b 'force'
    $res.force = [bool]($fv -is [bool] -and $fv -and $res.scope -eq 'environment')
    $fr = ("$(Get-PimUpdateNowField $b 'forceReason')" -replace '\s+', ' ').Trim(); if ($fr.Length -gt 200) { $fr = $fr.Substring(0, 200) }
    $res.forceReason = $(if ($res.force) { $fr } else { '' })
    # UPDATE-NOW-AUDIT-1: the order's reason as Invardia sent it -- for the audit row only (never stored with the signal)
    $rs = ("$(Get-PimUpdateNowField $b 'reason')" -replace '\s+', ' ').Trim(); if ($rs.Length -gt 200) { $rs = $rs.Substring(0, 200) }
    $res.reason = $rs
    # UPDATE-NOW-HEAD: a STORED record of a /head expedite carries its source + apply / until / sequence / key
    $res.source = 'signal'; $res.apply = ''; $res.until = $null; $res.sequence = 0; $res.key = ''
    if ("$(Get-PimUpdateNowField $b 'source')".Trim() -eq 'head') {
        $res.source = 'head'
        $ap = "$(Get-PimUpdateNowField $b 'apply')".Trim().ToLowerInvariant(); if ($ap -in @('now', 'window')) { $res.apply = $ap }
        $res.until = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $b 'until')
        $sq = [int64]0; if ([int64]::TryParse("$(Get-PimUpdateNowField $b 'sequence')".Trim(), [ref]$sq) -and $sq -gt 0) { $res.sequence = $sq }
        $res.key = "$(Get-PimUpdateNowField $b 'key')".Trim()
    }
    return $res
}

function ConvertTo-PimUpdateNowSignalRecord {
    # PURE. A parsed signal as the object kept in the state (no 'by': a name stays out of the store and the heartbeat).
    # A /head expedite (source 'head') also keeps apply / until / sequence / key -- never the expedite's reason text.
    param([AllowNull()][hashtable]$Signal)
    if ($null -eq $Signal) { return $null }
    $o = [ordered]@{ updateNow = [bool]$Signal.updateNow; version = "$($Signal.version)"
                     raisedAt = $(if ($Signal.raisedAt) { ([datetime]$Signal.raisedAt).ToString('o') } else { '' }); scope = "$($Signal.scope)" }
    if ($Signal.force) { $o['force'] = $true; $o['forceReason'] = "$($Signal.forceReason)" }   # UPDATE-NOW-FORCE-1
    if ("$($Signal.source)" -eq 'head') {
        $o['source'] = 'head'; $o['apply'] = "$($Signal.apply)"
        $o['until'] = $(if ($Signal.until) { ([datetime]$Signal.until).ToString('o') } else { '' })
        $o['sequence'] = [int64]$(if ($Signal.sequence) { $Signal.sequence } else { 0 }); $o['key'] = "$($Signal.key)"
    }
    return [pscustomobject]$o
}

function ConvertFrom-PimUpdateNowHead {
    <#
      PURE. The POST /head 200 body -> @{ ok; version; sequence; wave; apply (now|window|''); until (UTC or $null); reason }.
      version null / not a release version = ''. An expedite whose apply is neither 'now' nor 'window' is no expedite.
    #>
    param([AllowNull()][object]$Body)
    $b = ConvertFrom-PimUpdateNowStored $Body
    $res = @{ ok = $false; version = ''; sequence = [int64]0; wave = ''; apply = ''; until = $null; reason = ''; force = $false; imagePatch = $null }
    if ($null -eq $b -or $b -is [string] -or $b -is [ValueType]) { return $res }
    $res.ok = $true
    $v = "$(Get-PimUpdateNowField $b 'version')".Trim(); if ($v -match '^\d+(\.\d+){1,5}$') { $res.version = $v }
    $sq = [int64]0; if ([int64]::TryParse("$(Get-PimUpdateNowField $b 'sequence')".Trim(), [ref]$sq) -and $sq -gt 0) { $res.sequence = $sq }
    $w = "$(Get-PimUpdateNowField $b 'wave')".Trim(); if ($w -match '^[A-Za-z0-9._-]{1,40}$') { $res.wave = $w }
    $x = Get-PimUpdateNowField $b 'expedite'
    if ($null -ne $x -and -not ($x -is [string]) -and -not ($x -is [ValueType])) {
        $ap = "$(Get-PimUpdateNowField $x 'apply')".Trim().ToLowerInvariant()
        if ($ap -in @('now', 'window')) { $res.apply = $ap }
        $res.until = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $x 'until')
        $r = ("$(Get-PimUpdateNowField $x 'reason')" -replace '\s+', ' ').Trim(); if ($r.Length -gt 120) { $r = $r.Substring(0, 120) }
        $res.reason = $r
        # UPDATE-NOW-FORCE-1 (Invardia 2026-11-30): expedite.force === true = this install's newest live ENVIRONMENT signal
        # carries a live force -> the quick check reads GET /signal for force / forceReason / version. Only a real boolean true.
        $fv = Get-PimUpdateNowField $x 'force'
        $res.force = [bool]($fv -is [bool] -and $fv -and $res.apply -eq 'now')
    }
    # IPRC-HEAD-FAST-1 (framework IMAGE-PATCH-FOR-RUNNING-CODE-1 point 4, Invardia apps/front/src/updates.ts /head): beside the
    # ring's answer, imagePatch { version; sequence; patchOf } = Invardia has a signed image-only patch of the version this install
    # named as running. UNSIGNED here -- only a reason to look: the signed patch manifest is verified by the install's own check
    # (Get-PimInvardiaImagePatchChoice) before anything moves. A malformed one = none.
    $ip = Get-PimUpdateNowField $b 'imagePatch'
    if ($null -ne $ip -and -not ($ip -is [string]) -and -not ($ip -is [ValueType])) {
        $iv = "$(Get-PimUpdateNowField $ip 'version')".Trim(); $io = "$(Get-PimUpdateNowField $ip 'patchOf')".Trim()
        $isq = [int64]0; [void][int64]::TryParse("$(Get-PimUpdateNowField $ip 'sequence')".Trim(), [ref]$isq)
        if ($iv -match '^\d+\.\d+\.\d+\.\d+$' -and $io -match '^\d+\.\d+\.\d+(\.\d+)?$' -and $isq -gt 0) { $res.imagePatch = @{ version = $iv; sequence = $isq; patchOf = $io } }
    }
    return $res
}

function Test-PimUpdateNowHeadPatch {
    <#
      PURE. IPRC-HEAD-FAST-1: may the 15-minute check START an update for the /head answer's imagePatch? Only when its patchOf
      is EXACTLY the version this install runs and its version is a newer image-only build of it (Test-PimUpdateNowImageOnly).
      This is the trigger only -- the update itself takes the patch only after the install's own check of the SIGNED patch
      (Get-PimUpdateNowPatchDecision -> Get-PimInvardiaImagePatchChoice + Select-PimInvardiaRingOrPatch). @{ ok; reason }.
    #>
    param([AllowNull()][hashtable]$Patch, [AllowEmptyString()][string]$RunningVersion = '')
    if ($null -eq $Patch -or -not "$($Patch.version)") { return @{ ok = $false; reason = 'no image patch offered' } }
    $run = "$RunningVersion".Trim()
    if ("$($Patch.patchOf)" -cne $run) { return @{ ok = $false; reason = "the offered image patch $($Patch.version) patches $($Patch.patchOf), but this install runs '$run' -- not taken" } }
    if (-not (Test-PimUpdateNowImageOnly -Running $run -Target "$($Patch.version)")) { return @{ ok = $false; reason = "the offered $($Patch.version) is not a newer image-only build of the running $run -- not taken (a code release waits for the ring)" } }
    return @{ ok = $true; reason = "image-only patch $($Patch.version) of the running $run" }
}

function Get-PimUpdateNowPatchDecision {
    <#
      IPRC-HEAD-FAST-1: the 15-minute check's approval of an image patch -- the SAME install-side check the nightly run uses
      (Get-PimInvardiaUpdateTarget / Get-PimInvardiaCommunityTarget): the ring's manifest verified (Test-PimInvardiaManifest),
      the offered patch checked by Get-PimInvardiaImagePatchChoice, and Select-PimInvardiaRingOrPatch decides. ok ONLY when it
      decides 'patch' and the patch is a newer image-only build of the running version: a code release is never started here
      (the ring's version that may be taken waits for the nightly run). Needs PIM-InvardiaUpdate.ps1. Never throws.
      -Status / -Body = the manifest pull's answer (Pro POST /manifest or the Community channel, both with runningVersion).
      Returns @{ ok; version; sequence; line }.
    #>
    param([int]$Status, [AllowNull()][object]$Body, [AllowEmptyString()][string]$PullReason = '', [AllowEmptyString()][string]$RunningVersion = '',
          [int]$AppliedSequence = 0, [int]$Ring = -1, [ValidateSet('code', 'community')][string]$Kind = 'code', [AllowEmptyString()][string]$HighestKnownVersion = '',
          [object[]]$TrustedKeys, [switch]$AllowDowngrade, [switch]$AllowMajor)
    $res = @{ ok = $false; version = ''; sequence = 0; line = '' }
    $pre = "update now: the image-only patch of the running $RunningVersion"
    try {
        if ($Status -eq 204) { $res.line = "$pre -- Invardia releases nothing for ring $Ring (204), so no patch either; not started"; return $res }
        if ($Status -ne 200) { $res.line = "$pre -- the manifest could not be read ($PullReason); not started (the next slot asks again)"; return $res }
        $run = ConvertTo-PimInvardiaRunningVersion -Version $RunningVersion
        if (-not $run) { $res.line = "$pre -- the running version is not known; not started"; return $res }
        $tk = @{}; if ($PSBoundParameters.ContainsKey('TrustedKeys')) { $tk['TrustedKeys'] = $TrustedKeys }
        $v = Test-PimInvardiaManifest -Response $Body @tk -Kind $Kind -AppliedSequence $AppliedSequence -RunningVersion $RunningVersion -Ring $Ring
        if (-not $v.ok) { $res.line = "$pre -- the ring's manifest was refused ($($v.reason)); not started"; return $res }
        $ipx = Get-PimInvardiaAnswerField $Body 'imagePatch'
        if ($null -eq $ipx) { $res.line = "$pre -- the manifest answer carries no imagePatch; not started"; return $res }
        $patch = Get-PimInvardiaImagePatchChoice -ImagePatch $ipx -RunningVersion $run -AppliedSequence $AppliedSequence @tk -Kind $Kind -Ring $Ring
        $sel = Select-PimInvardiaRingOrPatch -Verified $v -Patch $patch -RunningVersion $RunningVersion -HighestKnownVersion $HighestKnownVersion -AppliedSequence $AppliedSequence `
                   -AllowDowngrade:$AllowDowngrade -AllowMajor:$AllowMajor -RingLabel $(if ($Kind -eq 'community') { 'the Community ring' } else { 'the ring' })
        if ($sel.outcome -ne 'patch') {
            if ($sel.outcome -eq 'ring') { $res.line = "$pre -- ring $Ring's $($v.version) may be taken here, and a code release is never started by the 15-minute check: the nightly run takes it$(if ($patch -and -not $patch.ok) { " ($($patch.reason))" })"; return $res }
            $res.line = "$pre -- not taken: $($sel.reason)"; return $res
        }
        $pv = "$($sel.v.version)"
        if (-not (Test-PimUpdateNowImageOnly -Running $run -Target $pv)) { $res.line = "$pre -- $pv is not a newer image-only build of $run; not started"; return $res }
        $res.ok = $true; $res.version = $pv; $res.sequence = [int]$sel.v.sequence
        $res.line = "update now: ring $Ring -- the verified image-only patch $pv of the running $run is rolled at once (signed, patchOf $run, sequence $($sel.v.sequence); image-only path, no schema step)"
    } catch { $res.ok = $false; $res.line = "$pre -- the check failed ($((("$($_.Exception.Message)") -split "`n")[0])); not started" }
    return $res
}

# ---- UPDATES-SWITCH-WORKS-1 (3.1.97; framework UPDATE-1.6 (g), UPDATE-NOW point 6) -- THE CUSTOMER'S UPDATES-OFF SWITCH ------
# 'updates.invardia' (updates) and 'scheduler.jobs' (the jobs master switch) are the CUSTOMER's. Until now only a FORCED update read
# them, so every other path updated an installation that had switched updates off. One read and one decision for all of them.
#
# UPDATES-SWITCH-SECURITY-1 (3.1.97 fix, Invardia's ruling, owner: "security updates are NOT controlled by the solutions"):
#   1. the switch stops FEATURE versions only. A release whose VERIFIED signed manifest says lane = security (and an image-only
#      x.y.z.N of the running release, as before) is never stopped by it -- nor by 'Scheduled jobs' off as far as that gates a move.
#   2. EVERY stored OFF counts (UPDATE-1, Invardia's ruling 2026-12-19; the exception for an OFF of an older text is gone). PIM
#      Manager's save writes a separate row (pim.Settings 'UpdateSwitchMarks', never inside FeatureGates) when a person sets the
#      switch: it says WHO and WHEN, and nothing else. No mark that fits = not known who. Nothing here rewrites a stored value.
function Get-PimUpdateLaneField { <# PURE. LITERAL. The signed manifest's optional field that names the release's lane. #> return 'lane' }
function Get-PimUpdateSecurityLane { <# PURE. LITERAL. Its value for a security release; absent or anything else = a feature release. #> return 'security' }
function Get-PimUpdateSwitchMarkSetting { <# PURE. LITERAL. The pim.Settings row the marks are kept in. #> return 'UpdateSwitchMarks' }
function Get-PimUpdateSwitchTextVersion { <# PURE. LITERAL. The text a mark must be set under to say who set the OFF (2 = 3.1.97's). #> return 2 }
function Get-PimUpdateSwitchMarkKeys { <# PURE. LITERAL. The switches whose OFF stops a feature version; a mark says who set it. #> return @('updates.invardia', 'scheduler.jobs') }

function Get-PimUpdateManifestLane {
    <#
      PURE. The lane of a release, read ONLY from the VERIFIED signed manifest (Test-PimInvardiaManifest's .manifest, the signed
      bytes): 'security' when its lane field says so (case-insensitive), else 'feature'. Never read from an answer's unsigned parts.
      -Verified = the hashtable Test-PimInvardiaManifest / Get-PimInvardiaUpdateTarget returned (ok + manifest), or the manifest
      object itself. -Version: when given, the manifest must be for that version (else 'feature').
    #>
    param([AllowNull()][object]$Verified, [AllowEmptyString()][string]$Version = '')
    if ($null -eq $Verified) { return 'feature' }
    $m = $Verified
    if ($Verified -is [System.Collections.IDictionary]) {
        if ($Verified.Contains('ok') -and -not [bool]$Verified['ok']) { return 'feature' }
        if ($Verified.Contains('manifest')) { $m = $Verified['manifest'] }
    }
    if ($null -eq $m -or $m -is [string] -or $m -is [ValueType]) { return 'feature' }
    if ("$Version".Trim() -and "$(Get-PimUpdateNowField $m 'version')".Trim() -ne "$Version".Trim()) { return 'feature' }
    $lv = Get-PimUpdateNowField $m (Get-PimUpdateLaneField)
    if ($lv -is [string] -and "$lv".Trim() -ieq (Get-PimUpdateSecurityLane)) { return 'security' }
    return 'feature'
}

function Get-PimUpdateSwitchGatesStamp {
    <#
      PURE. The fingerprint of the STORED switches (pim.Settings 'FeatureGates' as stored: { gates: {...} } or flat; JSON text or an
      object): every stored key with its value, sorted, hashed (16 hex). A mark carries the fingerprint of the FeatureGates its save
      wrote; ANY later write of FeatureGates by another writer (a deploy, a baseline, the import's pause, a converge) changes it, so an
      old person's mark never covers a later automatic value (data-quality review 3.1.97). '' = nothing stored / not readable.
    #>
    param([AllowNull()][object]$Gates)
    $g = $Gates
    if ($g -is [string]) { if (-not "$g".Trim()) { return '' }; try { $g = $g | ConvertFrom-Json } catch { return '' } }
    if ($null -eq $g -or $g -is [ValueType] -or $g -is [array]) { return '' }
    $inner = Get-PimUpdateNowField $g 'gates'; if ($null -ne $inner) { $g = $inner }
    $pairs = if ($g -is [System.Collections.IDictionary]) { @($g.Keys | ForEach-Object { @{ k = "$_"; v = $g[$_] } }) } else { @($g.PSObject.Properties | ForEach-Object { @{ k = "$($_.Name)"; v = $_.Value } }) }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($p in $pairs) {
        $v = "$($p.v)".Trim()
        $nv = if ($v -match '^(?i)(true|1)$') { 'true' } elseif ($v -match '^(?i)(false|0)$') { 'false' } else { $v }
        $lines.Add("$($p.k)=$nv")
    }
    $arr = $lines.ToArray(); [Array]::Sort($arr, [StringComparer]::Ordinal)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($arr -join ';'))) } finally { $sha.Dispose() }
    return (($h[0..7] | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Test-PimUpdateSwitchMarked {
    <#
      PURE. Was -Key's OFF set by a person under the current text, and is it still what is stored? -Marks = the stored
      'UpdateSwitchMarks' (object or JSON); -Stored = the stored 'FeatureGates' (object or JSON). It fits only when the mark is OFF,
      of the current text, AND carries the fingerprint of the FeatureGates stored now (Get-PimUpdateSwitchGatesStamp): a write of
      FeatureGates by any other writer since then = not marked.
    #>
    param([AllowNull()][object]$Marks, [Parameter(Mandatory)][string]$Key, [AllowNull()][object]$Stored)
    if ($Marks -is [string]) { if (-not "$Marks".Trim()) { return $false }; try { $Marks = $Marks | ConvertFrom-Json } catch { return $false } }
    $k = Get-PimUpdateNowField (Get-PimUpdateNowField $Marks 'keys') $Key
    if ($null -eq $k) { return $false }
    $tv = 0; [void][int]::TryParse("$(Get-PimUpdateNowField $k 'setUnderText')", [ref]$tv)
    $v = Get-PimUpdateNowField $k 'value'
    $st = "$(Get-PimUpdateNowField $k 'gatesStamp')".Trim()
    $now = Get-PimUpdateSwitchGatesStamp $Stored
    return ($tv -ge (Get-PimUpdateSwitchTextVersion) -and "$v".Trim() -match '^(?i)(false|0)$' -and $st -and $now -and $st -ceq $now)
}

function New-PimUpdateSwitchMarks {
    <#
      PURE. PIM Manager's save of the switches -> the new 'UpdateSwitchMarks' row. A key is MARKED when a person set it in this save:
      its saved value differs from the value before, or the page sent it in -Confirm (a switch a person touched whose setter was
      not known). The mark records the value set, the text version, who, when, and the fingerprint of the FeatureGates
      this save writes (-StoredAfter). A mark that was VALID before this save (its fingerprint = the FeatureGates stored before,
      -StoredBefore) and whose switch this save does not change is carried on with the new fingerprint (a person's save of another
      switch keeps it); a mark that was already stale stays stale. -> @{ changed ($true = write the row); marks; keys (marked now) }.
      -Before / -After: key -> bool (the switches as resolved before and after the save).
    #>
    param([AllowNull()][object]$Stored, [AllowNull()][System.Collections.IDictionary]$Before, [AllowNull()][System.Collections.IDictionary]$After,
          [AllowNull()][object]$StoredBefore, [AllowNull()][object]$StoredAfter,
          [string[]]$Confirm = @(), [AllowEmptyString()][string]$By = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if ($Stored -is [string]) { if ("$Stored".Trim()) { try { $Stored = $Stored | ConvertFrom-Json } catch { $Stored = $null } } else { $Stored = $null } }
    $stampB = Get-PimUpdateSwitchGatesStamp $StoredBefore; $stampA = Get-PimUpdateSwitchGatesStamp $StoredAfter
    $keys = [ordered]@{}
    $old = Get-PimUpdateNowField $Stored 'keys'
    if ($null -ne $old) {
        $pairs = if ($old -is [System.Collections.IDictionary]) { @($old.Keys | ForEach-Object { @{ k = "$_"; v = $old[$_] } }) } else { @($old.PSObject.Properties | ForEach-Object { @{ k = "$($_.Name)"; v = $_.Value } }) }
        foreach ($p in $pairs) { if ((Get-PimUpdateSwitchMarkKeys) -contains $p.k) { $keys[$p.k] = $p.v } }
    }
    $now = @(); $carried = $false
    foreach ($k in (Get-PimUpdateSwitchMarkKeys)) {
        if ($null -eq $After -or -not $After.Contains($k)) { continue }
        $a = [bool]$After[$k]
        $hadB = ($null -ne $Before -and $Before.Contains($k))
        $set = (@($Confirm) -contains $k) -or -not $hadB -or ([bool]$Before[$k] -ne $a)
        if ($set) {
            $keys[$k] = [ordered]@{ value = $a; setUnderText = (Get-PimUpdateSwitchTextVersion); by = "$By"; atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); gatesStamp = $stampA }
            $now += $k; continue
        }
        if ($keys.Contains($k) -and $stampB -and $stampA -and $stampA -cne $stampB) {
            $om = $keys[$k]; $oa = Get-PimUpdateNowField $om 'atUtc'
            if ("$(Get-PimUpdateNowField $om 'gatesStamp')".Trim() -ceq $stampB) {
                $keys[$k] = [ordered]@{ value = (Get-PimUpdateNowField $om 'value'); setUnderText = (Get-PimUpdateNowField $om 'setUnderText'); by = "$(Get-PimUpdateNowField $om 'by')"; atUtc = $(if ($oa -is [datetime]) { $oa.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { "$oa" }); gatesStamp = $stampA }
                $carried = $true
            }
        }
    }
    return @{ changed = [bool]($now.Count -or $carried); keys = @($now); marks = [ordered]@{ keys = $keys } }
}

function Get-PimUpdateSwitchState {
    <#
      The two switches as STORED (pim.Settings 'FeatureGates'). -Read { } returns the raw value; asked twice before it counts as not read.
      -> @{ read; off = @(keys); reason }. read $false = not off AND not on (fail safe: no new version in this run).
      off = stored as off BY SOMEBODY. A key nobody stored is not "switched off": 'scheduler.jobs' is off in the catalog until the
      deployment turns it on, and an installation is never frozen by a value that was never set. THE ONE READER, for a forced update
      too. (For the jobs themselves a missing 'scheduler.jobs' stays what the catalog says: off.) PIM Manager stores a person's OFF as
      false (ConvertTo-PimFeatureGateOverrides).
      Every stored OFF counts, whenever and by whomever it was stored (UPDATE-1, Invardia ruling 2026-12-19). -ReadMarks { } returns the
      stored 'UpdateSwitchMarks': a key with a valid mark (Test-PimUpdateSwitchMarked) is in setBy (who, when); one without, or with
      marks that cannot be read, is in unmarked = not known who set it. It counts all the same.
      -> @{ read; off; unmarked = @(keys); setBy = @{ key = @{ by; atUtc } }; reason }.
    #>
    param([AllowNull()][scriptblock]$Read, [AllowNull()][scriptblock]$ReadMarks, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $out = @{ read = $false; off = @(); unmarked = @(); setBy = @{}; reason = '' }
    if (-not $Read) { $out.reason = 'no store'; return $out }
    $raw = $null
    foreach ($try in 1, 2) {
        try { $raw = & $Read; $out.read = $true; $out.reason = ''; break }
        catch { $out.reason = ((("$($_.Exception.Message)") -split "`n")[0]).Trim(); if ($try -eq 1) { & $Sleep 5 } }
    }
    if (-not $out.read) { return $out }
    if ($raw -is [string]) {
        if (-not "$raw".Trim()) { return $out }
        try { $raw = $raw | ConvertFrom-Json } catch { $out.read = $false; $out.reason = 'the stored feature switches are not readable'; return $out }
    }
    if ($null -eq $raw) { return $out }
    if ($raw -is [string] -or $raw -is [ValueType] -or $raw -is [array]) { $out.read = $false; $out.reason = 'the stored feature switches are not readable'; return $out }
    $g = Get-PimUpdateNowField $raw 'gates'; if ($null -eq $g) { $g = $raw }
    foreach ($k in 'updates.invardia', 'scheduler.jobs') {
        $v = Get-PimUpdateNowField $g $k
        if ($null -eq $v) { continue }
        if ("$v".Trim() -match '^(?i)(false|0)$') { $out.off += $k }
        elseif ("$v".Trim() -notmatch '^(?i)(true|1)$') { $out.read = $false; $out.off = @(); $out.reason = "the stored value of '$k' is not readable"; return $out }
    }
    if (-not @($out.off).Count) { return $out }
    # UPDATE-1 (Invardia ruling 2026-12-19): EVERY stored off counts. The marks only say who set it; not marked, or the marks not
    # readable, = not known who. They never change what counts.
    $marks = $null
    if ($ReadMarks) { foreach ($try in 1, 2) { try { $marks = & $ReadMarks; break } catch { $marks = $null; if ($try -eq 1) { & $Sleep 5 } } } }
    foreach ($k in @($out.off)) {
        if (-not (Test-PimUpdateSwitchMarked -Marks $marks -Key $k -Stored $raw)) { $out.unmarked += $k; continue }
        $mo = $marks; if ($mo -is [string]) { $mo = $mo | ConvertFrom-Json }
        $mk = Get-PimUpdateNowField (Get-PimUpdateNowField $mo 'keys') $k; $at = Get-PimUpdateNowField $mk 'atUtc'
        $out.setBy[$k] = @{ by = "$(Get-PimUpdateNowField $mk 'by')".Trim(); atUtc = $(if ($at -is [datetime]) { $at.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { "$at" }) }
    }
    return $out
}

function Get-PimUpdateCodeVersion {
    <# PURE. The code part x.y.z of a version or tag ('' = none): a Microsoft image under the same code is not another code version. #>
    param([AllowNull()][AllowEmptyString()][string]$Version = '')
    if ("$Version".Trim().TrimStart('v', 'V') -match '^(\d+\.\d+\.\d+)(\.\d+)?$') { return $Matches[1] }
    return ''
}

function Get-PimSecurityTakenSetting { <# PURE. LITERAL. The setting that names the versions this installation took as security releases: { versions: [ { version; sequence; atUtc } ] }, newest first, at most five. #> return 'SecurityReleaseTaken' }
function Get-PimSecurityTakenVersion {
    <# PURE. The versions in that setting as stored (text, or already an object), newest first; none, or not readable = nothing: then
       nothing passes on it. #>
    param([AllowNull()][object]$Stored)
    $o = $Stored; if ($o -is [string]) { if (-not $o.Trim()) { return }; try { $o = $o | ConvertFrom-Json } catch { return } }
    if ($null -eq $o -or $o -is [string]) { return }
    foreach ($x in @(Get-PimUpdateNowField $o 'versions')) { if ($null -ne $x -and $x -isnot [string]) { $c = Get-PimUpdateCodeVersion "$(Get-PimUpdateNowField $x 'version')"; if ($c) { $c } } }
}
function Add-PimSecurityTakenVersion {
    <# PURE. That setting with -Version in front (once, at most five) -> the JSON to store; a stored value that cannot be read starts anew. #>
    param([AllowNull()][object]$Stored, [Parameter(Mandatory)][string]$Version, [int]$Sequence = 0, [datetime]$NowUtc = [datetime]::UtcNow)
    $c = Get-PimUpdateCodeVersion $Version; $o = $Stored; if ($o -is [string]) { try { $o = $o | ConvertFrom-Json } catch { $o = $null } }
    $old = @(@($(if ($null -ne $o -and $o -isnot [string]) { Get-PimUpdateNowField $o 'versions' })) | Where-Object { $null -ne $_ -and $_ -isnot [string] -and (Get-PimUpdateCodeVersion "$(Get-PimUpdateNowField $_ 'version')") -and (Get-PimUpdateCodeVersion "$(Get-PimUpdateNowField $_ 'version')") -ne $c })
    $all = @(@([pscustomobject][ordered]@{ version = $c; sequence = $Sequence; atUtc = $NowUtc.ToUniversalTime().ToString('o') }) + $old | Select-Object -First 5)
    return (ConvertTo-Json -InputObject ([ordered]@{ versions = $all }) -Depth 4 -Compress)
}
# ---- UPDATE-GOES-ON-1 -- AN UPDATE THAT WAS STOPPED HALFWAY IS FINISHED BY THE NEXT 15-MINUTE CHECK -------------------------------------
# A run that moves a version writes down that it is busy before its first step, and clears it when it records how it ended. A run that is
# stopped from outside leaves the note behind. UpdateBegun stays what it was: the database step had started (the updates switch reads it).
function Get-PimUpdateOpenRunSetting { <# PURE. LITERAL. { version; sequence; runs; startedUtc; execution; step; told; memory }: version '' = no update is open #> return 'UpdateRunOpen' }
function Get-PimUpdateOpenRunMax { <# PURE. LITERAL. After this many runs of one version that never ended, only the nightly run tries it. #> return 3 }
function Get-PimUpdateOpenRunMaxAgeHours { <# PURE. LITERAL. A note older than this counts for nothing (as UpdateBegun). #> return 48 }
function ConvertFrom-PimUpdateOpenRun {
    <# PURE. That note as stored (JSON text or an object) -> a hashtable with all its fields and read ($false = stored, but not readable). #>
    param([AllowNull()][object]$Stored)
    $r = @{ read = $true; version = ''; sequence = 0; runs = 0; startedUtc = ''; execution = ''; step = ''; told = $false; memory = $null }
    if ($null -eq $Stored -or ($Stored -is [string] -and -not $Stored.Trim())) { return $r }
    $o = ConvertFrom-PimUpdateNowStored $Stored
    if ($null -eq $o -or $null -eq (Get-PimUpdateNowField $o 'version')) { $r.read = $false; return $r }
    foreach ($k in 'version', 'execution', 'step') { $r[$k] = "$(Get-PimUpdateNowField $o $k)".Trim() }
    $r.told = ("$(Get-PimUpdateNowField $o 'told')" -eq 'True'); $r.memory = Get-PimUpdateNowField $o 'memory'
    foreach ($k in 'sequence', 'runs') { $n = 0; if ([int]::TryParse("$(Get-PimUpdateNowField $o $k)", [ref]$n)) { $r[$k] = $n } }
    $d = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $o 'startedUtc'); if ($null -ne $d) { $r.startedUtc = ([datetime]$d).ToString('o') }
    return $r
}
function Test-PimUpdateOpenRunFresh {
    <# PURE. Does that note still count? Under 48 hours old; a time ahead of now counts for nothing (five minutes for a clock that differs). #>
    param([Parameter(Mandatory)][hashtable]$Record, [datetime]$NowUtc = [datetime]::UtcNow)
    $at = ConvertTo-PimUpdateNowUtc $Record.startedUtc
    if (-not $Record.version -or $null -eq $at) { return $false }
    $h = ($NowUtc.ToUniversalTime() - $at).TotalHours
    return ($h -ge (-5 / 60) -and $h -lt (Get-PimUpdateOpenRunMaxAgeHours))
}
function ConvertFrom-PimUpdateOpenRunOutcome {
    <# PURE. The recorded outcome of the last update run (UpdateState, as stored) -> @{ read; version; utc; outcome }. version '' = no run has recorded one; read $false = not readable. #>
    param([AllowNull()][object]$Stored)
    $r = @{ read = $true; version = ''; utc = $null; outcome = '' }
    if ($null -eq $Stored -or ($Stored -is [string] -and -not $Stored.Trim())) { return $r }
    $o = ConvertFrom-PimUpdateNowStored $Stored
    if ($null -eq $o -or $o -is [string]) { $r.read = $false; return $r }
    $k = "$(Get-PimUpdateNowField $o 'kind')".Trim(); $oc = "$(Get-PimUpdateNowField $o 'outcome')".Trim()
    if (($k -and $k -ne 'run') -or -not $oc) { return $r }
    $r.utc = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $o 'tsUtc')
    if ($null -eq $r.utc) { $r.read = $false; return $r }
    # a run that put a version on names the whole image
    $r.version = (("$(Get-PimUpdateNowField $o 'targetVersion')".Trim()) -split ':')[-1]; $r.outcome = $oc
    return $r
}
function Get-PimUpdateOpenRunEnded {
    <#
      PURE. Did the run that left this note end by itself, and could it only not clear the note? 'yes' | 'no' | 'unread'.
      yes = Azure's list says that run succeeded, or an outcome of that version (good or failed) was recorded at or after its start. After
      -Told the failed outcome is the one that told it, so that one proves no end.
    #>
    param([AllowEmptyString()][string]$Version = '', [AllowNull()][object]$StartedUtc = $null, [AllowEmptyString()][string]$Execution = '', [bool]$Told = $false,
          [Parameter(Mandatory)][hashtable]$Outcome, [AllowNull()][object[]]$Executions = $null)
    if ($Execution -and @($Executions | Where-Object { $null -ne $_ -and "$($_.name)" -eq $Execution -and "$($_.status)" -eq 'Succeeded' }).Count) { return 'yes' }
    if (-not $Outcome.read) { return 'unread' }
    $at = ConvertTo-PimUpdateNowUtc $StartedUtc; $v = Get-PimUpdateCodeVersion $Version
    if ($null -eq $at -or -not $v -or (Get-PimUpdateCodeVersion $Outcome.version) -ne $v) { return 'no' }
    if ($Outcome.utc.AddSeconds(1) -le $at) { return 'no' }   # the record can hold whole seconds
    if ($Told -and $Outcome.outcome -eq 'failed') { return 'no' }
    return 'yes'
}
function Add-PimUpdateOpenRun {
    <# PURE. That note when a run of -Version starts: the same version again counts on, another one (or the same one released again) starts at one.
       -Ended: Get-PimUpdateOpenRunEnded's answer about the run before: one that ended starts at one, one that is not known to have been stopped is not added. #>
    param([Parameter(Mandatory)][hashtable]$Record, [Parameter(Mandatory)][string]$Version, [int]$Sequence = 0, [ValidateSet('yes', 'no', 'unread')][string]$Ended = 'no',
          [AllowEmptyString()][string]$Execution = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $same = ($Ended -ne 'yes' -and $Record.read -and (Test-PimUpdateOpenRunFresh -Record $Record -NowUtc $NowUtc) -and (Get-PimUpdateCodeVersion $Record.version) -eq (Get-PimUpdateCodeVersion $Version) -and
             ($Record.sequence -eq $Sequence -or $Record.sequence -eq 0 -or $Sequence -eq 0))
    return @{ read = $true; version = $Version; sequence = $(if ($Sequence) { $Sequence } elseif ($same) { [int]$Record.sequence } else { 0 }); runs = $(if ($same -and $Ended -eq 'unread') { [math]::Max(1, [int]$Record.runs) } elseif ($same) { [int]$Record.runs + 1 } else { 1 })
              startedUtc = $NowUtc.ToUniversalTime().ToString('o'); execution = $Execution; step = ''; told = [bool]($same -and $Record.told); memory = $null }
}
function ConvertTo-PimUpdateOpenRunJson {
    <# PURE. That note -> the JSON to store. -Ended: no update is open any more; the highest memory of the run stays. #>
    param([Parameter(Mandatory)][hashtable]$Record, [switch]$Ended)
    if ($Ended) { return (ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ version = ''; memory = $Record.memory })) }
    $o = [ordered]@{}; foreach ($k in 'version', 'sequence', 'runs', 'startedUtc', 'execution', 'step', 'told', 'memory') { $o[$k] = $Record[$k] }
    return (ConvertTo-Json -Compress -Depth 4 -InputObject $o)
}
function Get-PimUpdateOpenRunDecision {
    <#
      PURE. An update was stopped before it could record its end: does THIS 15-minute check finish it?
        -Record        ConvertFrom-PimUpdateOpenRun's
        -BegunVersion  the version whose database step had started (already judged by its age) and when (-BegunUtc); counts when there is no such note
        -Outcome       ConvertFrom-PimUpdateOpenRunOutcome's: a run that recorded its end was not stopped, also when its note is still there
        -Executions    Azure's list of runs of the update job (ConvertTo-PimUpdateNowExecutions); $null = not readable. -OwnExecution: this run
        -Broken        ConvertFrom-PimUpdateBroken's;  -FirstStart  ConvertFrom-PimUpdateFirstStart's
        -UpdatesOff    $true = switched off at this installation, or not readable
        -ApprovedVersion  what the ring's signed release approves now; $null = not asked yet -> reason 'ask'
      -> @{ go; reason; line; version; runs; spent; tell }. spent = no 15-minute check runs a whole update for it any more, the nightly run does;
      tell = that has not been said yet.
      reason: none | unreadable | old | busy | unreadable-runs | ended (the caller clears the note) | unread-outcome | broken | spent | went-back | off | hold | major | ask | not-approved | go
    #>
    param([Parameter(Mandatory)][hashtable]$Record, [AllowEmptyString()][string]$BegunVersion = '', [AllowNull()][object]$BegunUtc = $null, [AllowEmptyString()][string]$RunningVersion = '',
          [Parameter(Mandatory)][hashtable]$Outcome, [AllowNull()][object[]]$Executions = $null, [AllowEmptyString()][string]$OwnExecution = '',
          [Parameter(Mandatory)][hashtable]$Broken, [Parameter(Mandatory)][hashtable]$FirstStart, [bool]$UpdatesOff = $false, [bool]$Hold = $false,
          [AllowNull()][object]$ApprovedVersion = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $r = @{ go = $false; reason = 'none'; line = ''; version = ''; runs = 0; spent = $false; tell = $false }
    if (-not $Record.read) { $r.reason = 'unreadable'; return $r }
    if ($Record.version) {
        if (-not (Test-PimUpdateOpenRunFresh -Record $Record -NowUtc $NowUtc)) { $r.reason = 'old'; return $r }
        $r.version = $Record.version; $r.runs = [math]::Max(1, [int]$Record.runs)
    } elseif ("$BegunVersion".Trim()) { $r.version = "$BegunVersion".Trim(); $r.runs = 1 }
    else { return $r }
    $to = Get-PimUpdateCodeVersion $r.version; $run = Get-PimUpdateCodeVersion $RunningVersion; $max = Get-PimUpdateOpenRunMax
    if (-not $to -or -not $run) { $r.reason = 'unreadable'; return $r }
    # a run that still works has not been stopped: any other run in the list counts, whoever started it, whoever was first and however long it works
    if ($null -eq $Executions) { $r.reason = 'unreadable-runs'; return $r }
    $busy = @($Executions | Where-Object { $null -ne $_ -and "$($_.name)" -ne $OwnExecution -and "$($_.status)" -match '^(?i)(Running|Processing|Unknown)$' })
    if ($busy.Count) { $r.reason = 'busy'; return $r }
    # a run that ended and could only not clear its note: nothing to finish, nothing to count, nothing to tell
    $end = Get-PimUpdateOpenRunEnded -Version $r.version -StartedUtc $(if ($Record.version) { $Record.startedUtc } else { $BegunUtc }) -Execution "$($Record.execution)" -Told ([bool]$Record.told) -Outcome $Outcome -Executions $Executions
    if ($end -eq 'yes') { $r.reason = 'ended'; return $r }
    if ($end -eq 'unread') { $r.reason = 'unread-outcome'; $r.line = "the update to version $to has left a note, and how the last run ended could not be read -- this check does not go on with it"; return $r }
    # a version that stopped working here is not taken again, and an installation that went back stays there
    if (-not $Broken.read -or ($Broken.version -and (Get-PimUpdateCodeVersion $Broken.version) -eq $to)) { $r.reason = 'broken'; return $r }
    if ($r.runs -ge $max) { $r.spent = $true; $r.tell = -not [bool]$Record.told; $r.reason = 'spent'; return $r }
    $pre = "the update to version $to was stopped before it ended"
    # it was being put on and another version runs: the version before is back, or the new one never came. The nightly run decides
    if (-not $FirstStart.read -or ($FirstStart.trying -and (Get-PimUpdateCodeVersion $FirstStart.version) -eq $to -and $run -ne $to)) { $r.reason = 'went-back'; $r.line = "$pre and version $run runs -- the nightly run takes it"; return $r }
    if ($UpdatesOff) { $r.reason = 'off'; $r.line = "$pre -- updates are switched off here or the switch could not be read, so this check does not go on with it"; return $r }
    if ($Hold) { $r.reason = 'hold'; $r.line = "$pre -- this installation is held, so this check does not go on with it"; return $r }
    if (($to -split '\.')[0] -ne ($run -split '\.')[0]) { $r.reason = 'major'; $r.line = "$pre -- it is another major version, the nightly run takes it"; return $r }
    if ($null -eq $ApprovedVersion) { $r.reason = 'ask'; return $r }
    if ((Get-PimUpdateCodeVersion "$ApprovedVersion") -ne $to) { $r.reason = 'not-approved'; $r.line = "$pre -- the signed release of this ring does not name it now or could not be read, so this check does not go on with it"; return $r }
    $r.go = $true; $r.reason = 'go'; $r.line = "$pre -- this check goes on with it (run $($r.runs + 1) of $max)"
    return $r
}
function Get-PimUpdateOpenRunText {
    <# PURE. What is said when an update was stopped too often: on the page, in the mail and to Invardia. #>
    # -UpdatesOff: $true also when the switch could not be read. -ApprovedVersion: what the signed release of the ring names now, '' = nothing. -Broken: the version that stopped working here
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][int]$Runs, [AllowEmptyString()][string]$Step = '', [AllowEmptyString()][string]$RunningVersion = '',
          [bool]$Hold = $false, [bool]$UpdatesOff = $false, [Parameter(Mandatory)][AllowEmptyString()][string]$ApprovedVersion, [hashtable]$Broken = @{ read = $true; version = '' })
    $same = ((Get-PimUpdateCodeVersion $Version) -eq (Get-PimUpdateCodeVersion $RunningVersion))
    $now = Get-PimUpdateCodeVersion $ApprovedVersion; $run = Get-PimUpdateCodeVersion $RunningVersion
    # the night takes another version only when it is newer than the one that runs, of the same major version, and did not stop working here
    $takes = ((Compare-PimUpdateNowVersion -A $now -B $run) -eq 1 -and ($now -split '\.')[0] -eq ($run -split '\.')[0] -and $Broken.read -and (Get-PimUpdateCodeVersion "$($Broken.version)") -ne $now)
    $next = if ($Hold) { 'This installation is held, so it is not tried again until Invardia ends the hold.' }
            elseif ($UpdatesOff) { 'Updates are switched off here, or the switch could not be read: the nightly update tries it again only when they are on, or when it is a security release.' }
            elseif ($now -and $now -eq (Get-PimUpdateCodeVersion $Version)) { 'The nightly update tries it again.' }
            elseif ($takes) { "Invardia offers version $now now, so the nightly update takes that one." }
            else { 'Invardia does not offer this version now, or that could not be read. The nightly update tries it again only when Invardia offers it.' }
    return "The update to version $Version could not be finished: it was stopped $Runs times before it ended$(if ("$Step".Trim()) { ", the last time at '$("$Step".Trim())'" }). " +
           $(if ($same) { "PIM Manager runs version $RunningVersion, and some of its jobs can still be on the version before." } else { "PIM Manager runs version $RunningVersion." }) + " $next"
}
function Get-PimUpdateSwitchDecision {
    <#
      PURE. May THIS run move the installation to the code version -TargetVersion?
        -State         Get-PimUpdateSwitchState's answer
        -Forced        the owner's forced update: judged at the switches before it started (Get-PimUpdateNowForceDecision) -- not again
        -Rollback      a signed (or the operator's) step down to an older version
        -BegunVersion  an update to that version had started on the database here and its run never ended
        -Lane          'security' | 'feature' (Get-PimUpdateManifestLane, from the VERIFIED manifest of -TargetVersion only)
      -> @{ stop; reason ('' | 'off' | 'unreadable'); begun; line; text }
        -SignedRollback  the VERIFIED manifest of -TargetVersion carries "rollback": true (never the operator's own step down)
        -SecurityTaken   the versions this installation took as security releases (pim.Settings SecurityReleaseTaken; none = none known)
      Never stopped: a security release (-Lane security, UPDATES-SWITCH-SECURITY-1), the SIGNED step back from a security release that runs
      here (UPDATE-1.6 (g): what came past the switch must be able to go back past it), the same code (the rest of an update already
      rolled, a follow-up run, a Microsoft image, an image-only x.y.z.N), an older version (the caller's 'ahead' rule), an update
      already begun. Begun = its database step had started; only built or only approved is not begun, and a run that ended failed or
      was rolled back is over.
    #>
    param([Parameter(Mandatory)][hashtable]$State, [AllowEmptyString()][string]$TargetVersion = '', [AllowEmptyString()][string]$RunningVersion = '',
          [bool]$Forced = $false, [bool]$Rollback = $false, [AllowEmptyString()][string]$BegunVersion = '', [AllowEmptyString()][string]$Lane = '',
          [bool]$SignedRollback = $false, [AllowEmptyCollection()][string[]]$SecurityTaken = @())
    $out = @{ stop = $false; reason = ''; begun = $false; line = ''; text = '' }
    $tv = "$TargetVersion".Trim()
    if (-not $tv -or $Forced) { return $out }
    if ("$Lane".Trim() -ieq (Get-PimUpdateSecurityLane)) { $out.line = "version $tv is a security release -- the updates switch never stops it"; return $out }
    $tc = Get-PimUpdateCodeVersion $tv; $rc = Get-PimUpdateCodeVersion $RunningVersion
    if ($tc -and $rc) {
        if ($tc -eq $rc) { return $out }
        $down = ((Compare-PimUpdateNowVersion -A $tc -B $rc) -lt 0)
        if ($down -and -not $Rollback) { return $out }
        if ($down -and $SignedRollback -and @($SecurityTaken | ForEach-Object { Get-PimUpdateCodeVersion $_ }) -ccontains $rc) { $out.line = "version $tc is the signed step back from the security release $rc -- the updates switch never stops it"; return $out }
    }
    if ($State.read -and -not @($State.off).Count) { return $out }
    if ($tc) { $tv = $tc }   # the text names the release, never a Microsoft image's own number
    if ($tc -and $tc -eq (Get-PimUpdateCodeVersion $BegunVersion)) {
        $out.begun = $true; $out.line = "updates are switched off at this installation, but the update to $tv had already started on the database -- it is finished"
        return $out
    }
    $out.stop = $true
    if ($State.read) {
        $out.reason = 'off'; $out.text = "version $tv is available, updates are switched off at this installation"
        $out.line = "$($out.text) ($(@($State.off) -join ', '))"
    } else {
        $out.reason = 'unreadable'; $out.text = "version $tv is available, but this installation's update switches could not be read -- no new version in this run, the next run tries again"
        $out.line = "$($out.text)$(if ("$($State.reason)") { " ($($State.reason))" })"
    }
    return $out
}

function Add-PimUpdateNowAudit {
    <#
      UPDATE-NOW-AUDIT-1: ONE audit row for each 'update now' and each forced update, with who and why as Invardia sent it -- written when
      this installation acts on it or refuses it at a switch, whichever comes first. Once per order: the orders already written are kept
      in pim.Settings 'UpdateNowAudited' (their times only). A failed write is said and tried again at the next check. Never throws.
      -Write { param($Record) }; -GetSeen { }; -SetSeen { param($Object) }. -> @{ first; written; line }.
    #>
    param([AllowNull()][hashtable]$Signal, [Parameter(Mandatory)][ValidateSet('started', 'refused')][string]$Outcome, [string[]]$Switches = @(), [AllowEmptyString()][string]$RunningVersion = '',
          [scriptblock]$GetSeen, [scriptblock]$SetSeen, [scriptblock]$Write)
    $out = @{ first = $false; written = $false; line = '' }
    try {
        if ($null -eq $Signal -or $null -eq $Signal.raisedAt) { $out.line = 'no order time'; return $out }
        $key = "$(([datetime]$Signal.raisedAt).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture))|$(if ($Signal.force) { 'forced' } else { 'now' })|$($Signal.version)"
        $seen = @(); if ($GetSeen) { $s = ConvertFrom-PimUpdateNowStored (& $GetSeen); $seen = @(Get-PimUpdateNowField $s 'orders' | Where-Object { "$_".Trim() } | ForEach-Object { "$_" }) }
        if ($seen -contains $key) { return $out }
        $out.first = $true
        $why = if ($Signal.force) { "$($Signal.forceReason)" } else { "$($Signal.reason)" }
        $rec = [pscustomobject][ordered]@{
            action = $(if ($Signal.force) { 'update.forced' } else { 'update.now' }); version = "$($Signal.version)"; runningVersion = "$RunningVersion"; raisedUtc = ($key -split '\|')[0]
            scope = "$($Signal.scope)"; askedBy = $(if ("$($Signal.by)".Trim()) { "$($Signal.by)".Trim() } else { 'Invardia (no name sent)' }); reason = $(if ($why.Trim()) { $why.Trim() } else { '(no reason sent)' })
            outcome = $Outcome; switchesOff = @($Switches | Where-Object { $_ }) }
        if ($Write) { & $Write $rec; $out.written = $true }
        if ($SetSeen) { & $SetSeen ([pscustomobject]@{ orders = @(@($key) + $seen | Select-Object -First 30) }) }
    } catch { $out.line = "the audit record of this order could not be written ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return $out
}

function Get-PimUpdateNowForceDecision {
    <#
      PURE. UPDATE-NOW-FORCE-1 (framework UPDATE-NOW, owner 2026-11-29 "yes, add it to framework now"; point 6 + boundary,
      Invardia 2026-11-30). What does a FORCED environment signal do here?
        -Signal          the parsed /signal (force, forceReason, raisedAt, version)
        -UpdatesFeatureOn  feature 'updates.invardia' (Pro updates from Invardia) -- a CUSTOMER switch
        -JobsFeatureOn     feature 'scheduler.jobs' (Scheduled jobs = the jobs master switch) -- a CUSTOMER switch
        -UpdaterDisabled   the updater job is disabled -- a CUSTOMER switch
        -Hold              PIM_UPDATE_HOLD=1 -- PIM's own / staff hold, NOT the customer's: a force goes past it, the report names it
        -ReportedRaisedAt  the raisedAt this install last reported a refusal for (once per raisedAt)
      -> @{ force; act ('update' | 'refuse' | 'none'); reportNow; line; overriddenHold; setting }
         refuse = a customer switch is off: NOT updated, and the line is reported AT ONCE, once per raisedAt -- never silent.
    #>
    param([AllowNull()][hashtable]$Signal, [bool]$UpdatesFeatureOn = $true, [bool]$JobsFeatureOn = $true, [bool]$UpdaterDisabled = $false,
          [bool]$Hold = $false, [AllowNull()][object]$ReportedRaisedAt = $null)
    $out = @{ force = $false; act = 'none'; reportNow = $false; line = ''; overriddenHold = $false; setting = '' }
    if ($null -eq $Signal -or -not $Signal.force) { return $out }
    $out.force = $true
    $why = $(if ("$($Signal.forceReason)".Trim()) { "forced by the owner: $("$($Signal.forceReason)".Trim())" } else { 'forced by the owner' })
    $off = @()
    if (-not $UpdatesFeatureOn) { $off += "feature 'updates.invardia' (Pro updates from Invardia) is off" }
    if (-not $JobsFeatureOn)    { $off += "feature 'scheduler.jobs' (Scheduled jobs) is off" }
    if ($UpdaterDisabled)       { $off += 'the updater job is disabled' }
    if ($off.Count) {
        $out.act = 'refuse'; $out.setting = ($off -join '; ')
        $out.line = "NOT updated: updates are switched off at this install ($($out.setting)) -- $why ($($Signal.version))"
        $rep = ConvertTo-PimUpdateNowUtc $ReportedRaisedAt
        $out.reportNow = -not ($null -ne $rep -and $null -ne $Signal.raisedAt -and $rep -eq $Signal.raisedAt)
        return $out
    }
    $out.act = 'update'; $out.overriddenHold = [bool]$Hold
    $out.line = "update now: $why -- $($Signal.version) is installed now$(if ($Hold) { ', past the update hold (PIM_UPDATE_HOLD)' })"
    return $out
}

function Get-PimUpdateNowForceWaitSeconds {
    <# PURE. LITERAL. How long a FORCED update waits for running PIM runs to end: the bound of a 15-minute retry's quiesce
       (Get-PimUpdateRetryQuiesceWaitMinutes), so a force never holds the slot longer than a retry and the next check is the next try. #>
    return ((Get-PimUpdateRetryQuiesceWaitMinutes) * 60)
}

function Wait-PimUpdateNowForceRuns {
    <#
      UPDATE-NOW v4 (Invardia 2026-12-23; owner: "running jobs will continue to run, as we rip and replace the image"): an
      update, forced or not, NEVER stops a running run. The old force answer (stop the runs, then update) is gone. A FORCED
      update skips the window and goes first, then WAITS here for the running PIM runs of -JobIds to end: the executions are read
      every -PollSeconds until none is Running / Processing, bounded by -MaxWaitSeconds (default Get-PimUpdateNowForceWaitSeconds).
      Nothing is ever stopped or cancelled: -Arm is only ever called with GET. Still running at the end of the bound = ok $false
      and the line "NOT updated: <job> still running" -- the update is not started and the next check tries again.
      A job that does not exist (404) is not here; runs that cannot be read = NOT ok (fail closed). Never the updater's own job
      (the caller leaves it out). Never throws.
      -Arm param($Method, $Path) -> the list's items. -Sleep param($s).
      Returns @{ ok; waited (seconds); hadRunning; stillRunning[] (job names); line }.
    #>
    param([string[]]$JobIds = @(), [Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [int]$MaxWaitSeconds = -1, [int]$PollSeconds = 15, [string]$ApiVersion = '2025-01-01')
    $out = @{ ok = $false; waited = 0; hadRunning = $false; stillRunning = @(); line = '' }
    if ($MaxWaitSeconds -lt 0) { $MaxWaitSeconds = Get-PimUpdateNowForceWaitSeconds }
    if ($PollSeconds -lt 1) { $PollSeconds = 1 }
    $ids = @($JobIds | Where-Object { "$_".Trim() })
    $live = { param($jid)
        $l = @(& $Arm 'GET' "$jid/executions?api-version=$ApiVersion")
        @(foreach ($x in $l) { if ($x -and $x.PSObject.Properties['value']) { @($x.value) } elseif ($x) { $x } }) |
            Where-Object { $_ -and "$($_.properties.status)".Trim() -match '^(?i)(Running|Processing)$' -and "$($_.name)".Trim() } }
    try {
        $waited = 0; $still = @(); $readOk = $true
        while ($true) {
            $still = @(); $readOk = $true
            foreach ($jid in $ids) {
                try { if (@(& $live $jid).Count) { $still += "$(("$jid" -split '/')[-1])" } }
                catch { if ("$($_.Exception.Message)" -notmatch '(?i)\b404\b|NotFound|ResourceNotFound') { $readOk = $false } }
            }
            if ($still.Count) { $out.hadRunning = $true }
            if ($readOk -and -not $still.Count) { break }
            if ($waited -ge $MaxWaitSeconds) { break }
            & $Sleep $PollSeconds; $waited += $PollSeconds
        }
        $out.waited = $waited; $out.stillRunning = @($still | Select-Object -Unique)
        if (-not $readOk) { $out.line = 'NOT updated: the running jobs could not be read -- nothing was stopped; the next check tries again'; return $out }
        if ($still.Count) { $out.line = "NOT updated: $($out.stillRunning -join ', ') still running -- the update waited $([int][math]::Ceiling($waited / 60)) min and does not stop it; the next check tries again"; return $out }
        $out.ok = $true
        $out.line = $(if ($out.hadRunning) { "force: the running job run(s) ended after $waited s -- nothing was stopped; the update starts" } else { 'force: no PIM run was running' })
    } catch { $out.line = "NOT updated: the running jobs could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next check tries again" }
    return $out
}

function Set-PimUpdateNowLastResult {
    <#
      The update-now state keeps every field and gets -Line as its lastResult (the "NOT updated: <job> still running" of a forced
      update that waited). The force outcome stays as the quick check stored it (not-started), so the next check tries again.
      Returns $true when stored. Never throws.
    #>
    param([scriptblock]$GetState, [Parameter(Mandatory)][scriptblock]$SetState, [string]$Line, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $st = $null; if ($GetState) { try { $st = ConvertFrom-PimUpdateNowStored (& $GetState) } catch { $st = $null } }
        $o = [ordered]@{}
        if ($null -ne $st) { foreach ($p in $st.PSObject.Properties) { $o[$p.Name] = $p.Value } }
        $o['lastResult'] = "$Line"; $o['changedUtc'] = $NowUtc.ToUniversalTime().ToString('o')
        & $SetState ([pscustomobject]$o)
        return $true
    } catch { return $false }
}

function Get-PimUpdateNowQueuedRunTypes { <# PURE. LITERAL. The run types a forced update takes out of the queue: engine runs. The full run it queues afterwards covers them all. #> return @('engine-delta', 'engine-full') }

function Clear-PimUpdateNowQueuedRuns {
    <#
      UPDATE-NOW 2(a): a forced update empties the queue of waiting engine runs (pim.Settings SchedulerTriggers), so none of them
      starts the moment the running one is stopped. Only the types above: a licence request, an emergency stop or a customer pull
      in the same list stays, and is held by the schema hold like every new run. Compare-and-set on the stored text, as
      Add-PimUpdateNowFullRunTrigger. A list that cannot be read is left as it is (ok = $false). Never throws.
      Seams as there. Returns @{ ok; removed[] ('type scope'); line }.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetRaw, [Parameter(Mandatory)][scriptblock]$SetIfUnchanged, [int]$Attempts = 6)
    $out = @{ ok = $false; removed = @(); line = '' }
    try {
        for ($i = 0; $i -lt $Attempts; $i++) {
            $raw = & $GetRaw
            $cur = @()
            if ("$raw".Trim()) { try { $p = "$raw" | ConvertFrom-Json; if ($p -is [string]) { $p = $p | ConvertFrom-Json }; $cur = @($p | Where-Object { $null -ne $_ }) } catch { $out.line = 'force: the queued runs could not be read -- left as they are'; return $out } }
            $gone = @($cur | Where-Object { "$($_.type)" -in (Get-PimUpdateNowQueuedRunTypes) })
            if (-not $gone.Count) { $out.ok = $true; $out.line = 'force: no engine run is queued'; return $out }
            $keep = @($cur | Where-Object { "$($_.type)" -notin (Get-PimUpdateNowQueuedRunTypes) })
            $n = 0; try { $n = [int](& $SetIfUnchanged (ConvertTo-Json -InputObject @($keep) -Depth 6 -Compress) $raw) } catch { $n = 0 }
            if ($n -ge 1) {
                $out.ok = $true; $out.removed = @($gone | ForEach-Object { "$($_.type) $($_.scope)".Trim() })
                $out.line = "force: $($gone.Count) queued run(s) taken out of the queue ($($out.removed -join ', ')) -- one full run is queued when this update is over"
                return $out
            }
            Start-Sleep -Milliseconds (40 * ($i + 1))
        }
        $out.line = "force: the queue changed under every one of $Attempts attempts -- the queued runs are left as they are"
    } catch { $out.line = "force: the queued runs were not taken out ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return $out
}
function Add-PimUpdateNowFullRunTrigger {
    <#
      UPDATE-NOW-FORCE-1 step 3 ("start a full run"): queue ONE full run -- the same SchedulerTriggers record a "Run now" on
      the full-reconcile job writes (type engine-full, scope All, job full-reconcile; PIM-Scheduler.ps1 Add-PimJobTrigger), so
      the engine's next tick runs it under the job's own name. Compare-and-set on the stored text (a tick draining the list
      at the same moment is never overwritten); an equal pending trigger = nothing written. Never throws.
      Seams: -GetRaw { } -> the stored text or $null; -SetIfUnchanged { param($New, $Expected) } -> rows written (1 = won).
      Returns @{ ok; queued; line }.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetRaw, [Parameter(Mandatory)][scriptblock]$SetIfUnchanged, [string]$Reason = 'forced update', [datetime]$NowUtc = [datetime]::UtcNow, [int]$Attempts = 6)
    $out = @{ ok = $false; queued = $false; line = '' }
    try {
        for ($i = 0; $i -lt $Attempts; $i++) {
            $raw = & $GetRaw
            $cur = @(); if ("$raw".Trim()) { try { $p = "$raw" | ConvertFrom-Json; if ($p -is [string]) { $p = $p | ConvertFrom-Json }; $cur = @($p | Where-Object { $null -ne $_ }) } catch { $out.line = 'full run: the queued runs could not be read -- not queued (the next scheduled full run takes it)'; return $out } }
            if (@($cur | Where-Object { "$($_.type)" -eq 'engine-full' -and "$($_.scope)" -eq 'All' }).Count) { $out.ok = $true; $out.line = 'full run: already queued'; return $out }
            $new = @($cur) + @([pscustomobject][ordered]@{ type = 'engine-full'; scope = 'All'; reason = "$Reason"; requestedUtc = $NowUtc.ToUniversalTime().ToString('o'); job = 'full-reconcile' })
            $json = ConvertTo-Json -InputObject @($new) -Depth 6 -Compress
            $n = 0; try { $n = [int](& $SetIfUnchanged $json $raw) } catch { $n = 0 }
            if ($n -ge 1) { $out.ok = $true; $out.queued = $true; $out.line = 'full run: queued (full-reconcile; the engine''s next tick runs it)'; return $out }
            Start-Sleep -Milliseconds (40 * ($i + 1))
        }
        $out.line = "full run: the queue changed under every one of $Attempts attempts -- not queued (the next scheduled full run takes it)"
    } catch { $out.line = "full run: not queued ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return $out
}

function Test-PimUpdateNowImageOnly {
    <#
      PURE. IMAGE-30MIN-1 / SEC-LANE-1 G5 (Invardia decision 2026-11-24, the same rule as EPS 2.1.64 and SI): is -Target a NEWER
      image-only build (<x.y.z>.N) of the x.y.z this install runs? Then the 15-minute quick check applies it at once, without an
      expedite mark and without waiting for the nightly slot. The SAME rule as Get-PimImageOnlyUpdateDecision
      (PIM-UpdateLifecycle.ps1, loaded only later in the updater) -- Test-PimUpdateNow proves the two agree.
    #>
    param([AllowEmptyString()][string]$Running = '', [AllowEmptyString()][string]$Target = '')
    $tm = [regex]::Match("$Target".Trim(), '^(\d+\.\d+\.\d+)\.(\d+)$'); if (-not $tm.Success) { return $false }
    $rm = [regex]::Match("$Running".Trim(), '^(\d+\.\d+\.\d+)(?:\.(\d+))?$'); if (-not $rm.Success) { return $false }
    if ($tm.Groups[1].Value -ne $rm.Groups[1].Value) { return $false }
    $rN = $(if ($rm.Groups[2].Success) { [int]$rm.Groups[2].Value } else { 0 })
    return ([int]$tm.Groups[2].Value -gt $rN)
}

function Get-PimHeldSecurityPatchDecision {
    <#
      PURE. SEC-LANE-HOLD-1 (framework SEC-LANE-1 v2, owner-approved: "the security update is its OWN channel ... it never waits
      for, rides with or is held by a feature release ..."). PIM_UPDATE_HOLD=1 (PIM's own / staff freeze of one environment) holds
      FEATURE / CODE releases only: an image-only patch of the RUNNING version (Test-PimUpdateNowImageOnly -- the one rule, never a
      second) is applied even when held.
        -Hold          PIM_UPDATE_HOLD=1
        -RunningVersion the version this install runs
        -HeadVersion   the ring's head version ('' = not known)
        -PatchVersion  an image-only patch offered BESIDE the ring's head (/head imagePatch.version; '' = none)
        -HeadRead      $false = the ring's head could not be read this run (FAIL SAFE: held, nothing moves)
      Returns @{ held; apply; version; line }:
        held  = -Hold;  apply = the hold lets THIS version through (only ever an image-only patch of the running version)
        line  = '' without a hold; else the one plain line to say.
    #>
    param([bool]$Hold = $false, [AllowEmptyString()][string]$RunningVersion = '', [AllowEmptyString()][string]$HeadVersion = '',
          [AllowEmptyString()][string]$PatchVersion = '', [bool]$HeadRead = $true)
    $res = @{ held = [bool]$Hold; apply = $false; version = ''; line = '' }
    if (-not $Hold) { return $res }
    $pre = 'this environment is HELD (PIM_UPDATE_HOLD=1)'
    $hv = "$HeadVersion".Trim(); $pv = "$PatchVersion".Trim(); $rv = "$RunningVersion".Trim()
    $pick = ''
    if ($HeadRead) {
        if ($hv -and (Test-PimUpdateNowImageOnly -Running $rv -Target $hv)) { $pick = $hv }
        elseif ($pv -and (Test-PimUpdateNowImageOnly -Running $rv -Target $pv)) { $pick = $pv }
    }
    if ($pick) {
        $res.apply = $true; $res.version = $pick
        $res.line = "$pre -- the security patch $pick is applied anyway; feature releases stay held"
        return $res
    }
    if (-not $HeadRead -or (-not $hv -and -not $pv)) {
        $res.line = "$pre -- the ring's head could not be read, so nothing moves (a security patch of the running version is applied once it can be read)"
        return $res
    }
    $named = $(if ($hv) { $hv } else { $pv })
    $res.line = "$pre -- $named is not an image-only security patch of the running $(if ($rv) { $rv } else { '(unknown)' }); feature releases stay held, nothing moves"
    return $res
}

function ConvertTo-PimUpdateNowHeadSignal {
    <#
      PURE. A parsed /head answer as the quick check's signal (the shape ConvertFrom-PimUpdateNowSignal returns, source
      'head'). updateNow = an expedite (now|window) for a named version. raisedAt = the first time THIS updater saw this
      expedite (key = version#sequence#apply): taken from -Previous (the stored signal) when the key is the same, else
      -NowUtc -- so "at most once per raisedAt" holds for /head too, and an unchanged answer writes nothing.
    #>
    param([Parameter(Mandatory)][hashtable]$Head, [AllowNull()][object]$Previous, [datetime]$NowUtc = [datetime]::UtcNow)
    $upd = [bool]($Head.apply -and $Head.version)
    $key = $(if ($upd) { "$($Head.version)#$($Head.sequence)#$($Head.apply)" } else { '' })
    $raised = $null
    if ($upd) {
        $pp = $null; if ($null -ne $Previous) { $pp = ConvertFrom-PimUpdateNowSignal -Body $Previous }
        if ($pp -and $pp.ok -and $pp.source -eq 'head' -and $pp.key -eq $key -and $null -ne $pp.raisedAt) { $raised = $pp.raisedAt }
        else { $n = $NowUtc.ToUniversalTime(); $raised = New-Object datetime ($n.Year, $n.Month, $n.Day, $n.Hour, $n.Minute, $n.Second, [DateTimeKind]::Utc) }
    }
    return @{ ok = $true; updateNow = $upd; version = "$($Head.version)"; raisedAt = $raised; scope = 'ring'; by = ''
              source = 'head'; apply = $(if ($upd) { "$($Head.apply)" } else { '' }); until = $(if ($upd) { $Head.until } else { $null })
              sequence = [int64]$Head.sequence; key = $key; reason = "$($Head.reason)" }
}

function Get-PimUpdateNowRefusalLine {
    <#
      PURE. The ONE line for a refused /head (401 / 403 / 404 / 422). The code comes from the answer's 'error' (else a one-word
      'reason'); a 403 licence is said as a licence refusal -- never as "no route". Never echoes the key or the licence.
    #>
    param([int]$Status, [AllowNull()][object]$Body)
    $b = ConvertFrom-PimUpdateNowStored $Body
    $code = ''
    foreach ($f in 'error', 'code', 'reason') {
        $c = "$(Get-PimUpdateNowField $b $f)".Trim()
        if ($c -match '^[A-Za-z][A-Za-z0-9_.-]{0,39}$') { $code = $c; break }
    }
    $tail = '-- nothing checked; the nightly run reports it'
    switch ($Status) {
        401 { return "update now: Invardia refused the install key (401) $tail" }
        403 {
            switch -Regex ($code) {
                '^(?i)licen[cs]e' { return "update now: Invardia refused the licence (403 licence) $tail" }
                '^(?i)installKeyBound$' { return "update now: Invardia refused the install key as bound to another install (403 installKeyBound) $tail" }
                '^(?i)ring$' { return "update now: Invardia refused this environment's ring (403 ring) $tail" }
            }
            if ($code) { return "update now: Invardia refused the quick check (403 $code) $tail" }
            return "update now: Invardia refused the quick check (403: the licence, the install key's binding or the ring) $tail"
        }
        404 { return "update now: Invardia refused the quick check (404$(if ($code) { " $code" })) -- a refusal: nothing else is asked $tail" }
        422 { return "update now: Invardia refused the quick check as invalid (422$(if ($code) { " $code" })) $tail" }
    }
    return "update now: Invardia answered HTTP $Status $tail"
}

function Invoke-PimUpdateNowQuickCheck {
    <#
      The quick execution's whole check, every seam injected. Never throws. Returns @{ run; line; signal; stateSaved }:
        run = $true  -> the caller runs the normal update in this execution (after Get-PimUpdateNowApprovalDecision and
                        Set-PimUpdateNowHandled); signal = the parsed signal
        run = $false -> the caller says -line and exits 0
      Gates, in order (the cheap ones first; the network only when it can matter):
        no install key (community / Invardia-less: NO call) -> no ring -> the signal (404 / 0 / 5xx =
        no signal, quietly; 304 = the stored one) -> updateNow false -> older than 24 h -> already acted on (raisedAt) ->
        not newer than the installed version -> PIM_UPDATE_HOLD -> another updater execution running (guard Strict mode is
        NEVER a gate: owner 2026-11-09 "strict mode can never block an update")
        (unreadable = not started).
        -Enabled $false (PIM_UPDATE_NOW=0) = SECURITY ONLY (SEC-PATCH-PIPELINE-1 pt 9): the same one call is made, and an
        update-now / expedite for anything but a newer image-only build of the running release is not started here (it
        waits for the nightly window) -- securityOnly = $true in the result.
      Seams: -Head { } -> @{ status; body; error }  (UPDATE-NOW-HEAD: POST /head; the seam holds the key + licence, this
                                                       function never sees the licence)
             -Signal { param($ETag) } -> @{ status; body; etag }   (the old GET /signal: only when -Head is not given, or
                                                       /head named a FORCE; a /head 404 is a refusal, never a fallback)
             -GetState { } -> the stored state   -SetState { param($o) }   -IsRunning { } -> $true | $false | $null
             -OtherGoesFirst { } -> the same three: must this run leave the update to the other one (not given = -IsRunning's answer)
      -UpdateWindow (PIM_UPDATE_WINDOW) / -NightlyUtc: the window an apply='window' expedite waits for (Get-PimUpdateWindowState).
      No retry inside one execution: the next 15-minute slot is the retry.
    #>
    param([bool]$Enabled = $false, [AllowEmptyString()][string]$InstallKey = '', [AllowEmptyString()][string]$Ring = '',
          [AllowEmptyString()][string]$RunningVersion = '', [bool]$Hold = $false, [bool]$StrictActive = $false, [AllowEmptyString()][string]$StrictUntil = '',
          [scriptblock]$Head, [scriptblock]$Signal, [scriptblock]$GetState, [scriptblock]$SetState, [scriptblock]$IsRunning, [scriptblock]$OtherGoesFirst,
          [AllowEmptyString()][string]$UpdateWindow = '', [AllowEmptyString()][string]$NightlyUtc = '', [datetime]$NowUtc = [datetime]::UtcNow,
          # UPDATE-NOW-FORCE-1: the customer's own switches (a force never overrides them; it reports instead)
          [bool]$UpdatesFeatureOn = $true, [bool]$JobsFeatureOn = $true, [bool]$UpdaterDisabled = $false,
          # read ONLY when a force arrives: -> @{ updates = bool; jobs = bool; updaterDisabled = bool } (overrides the three above)
          [scriptblock]$Switches,
          # SEC-LANE-OFFER-2: -Head told Invardia that updates are switched off here. Its answer then names a security release only and
          # carries no order when none waits, so a FORCE is looked for in GET /signal: one that is not done here must be answered
          # (UPDATE-NOW point 6: "NOT updated: updates are switched off", once per order), never missed in silence.
          [bool]$ToldUpdatesOff = $false)
    $res = @{ run = $false; line = ''; signal = $null; stateSaved = $false; source = ''; imageOnly = $false; securityOnly = $false
              force = $false; forceReason = ''; forceRefused = $false; forceReport = $false; overriddenHold = $false; forceFailed = $false
              # IPRC-HEAD-FAST-1: the run was let through by the /head answer's imagePatch (the caller approves it with
              # Get-PimUpdateNowPatchDecision and rolls ONLY that verified patch, image-only)
              imagePatch = $false; patchOf = ''; patchNote = ''
              # SEC-LANE-HOLD-1: held (PIM_UPDATE_HOLD=1), but the signal is an image-only patch of the running version -> it runs
              heldSecurityPatch = $false
              # HB-TRUTH-1 (review 3.1.99): $true ONLY when Invardia gave a READABLE answer (200 / 204, or /signal's 304 with a
              # stored signal) that really says there is nothing new for this install now. A refusal, a 5xx / 429, no answer,
              # an unreadable body, a question never asked (no install key, no ring, no licence), a hold, a busy or unreadable
              # updater = $false: the caller then never records the check as the updater's "nothing-to-do" sign of life.
              nothingNew = $false }
    try {
        $now = $NowUtc.ToUniversalTime()
        $ringN = -1; [void][int]::TryParse("$Ring".Trim(), [ref]$ringN)
        # SEC-PATCH-PIPELINE-1 pt 9 (Invardia 2026-11-27; SEC-LANE-1 G5 / IMAGE-30MIN-1): security is not something an operator
        # opts out of -- with UPDATE NOW OFF the check still runs (the same one /head call); only an image-only release of the
        # running build may start an update then (gate below). (Was: off -> "nothing checked", no call.)
        $res.securityOnly = (-not $Enabled)
        if (-not "$InstallKey".Trim()) { $res.line = 'update now: this install has no install key -- no signal is asked for'; return $res }
        if ($ringN -lt 0 -or $ringN -gt 3) { $res.line = "update now: this environment has no update ring ('$Ring') -- nothing checked"; return $res }

        $st = $null; if ($GetState) { try { $st = ConvertFrom-PimUpdateNowStored (& $GetState) } catch { $st = $null } }
        $prevEtag = "$(Get-PimUpdateNowField $st 'etag')"
        $prevSig = Get-PimUpdateNowField $st 'signal'
        $newEtag = $prevEtag; $sig = $null; $sigNote = ''
        $forceRep = ConvertTo-PimUpdateNowIso (Get-PimUpdateNowField $st 'forceReportedRaisedAt')
        # UPDATE-NOW-FORCE-1: the last force's outcome, CLOSED values only (the heartbeat's UpdatePending carries it):
        #   { raisedAt; outcome 'refused' | 'starting'; switches [updates.invardia | scheduler.jobs | updater-disabled]; overriddenHold }
        $forceNorm = {
            # the stored force object in ONE form (PowerShell 7 reads raisedAt back as a [datetime]; compared raw, an unchanged
            # state would be written again every slot)
            param($f)
            if ($null -eq $f) { return $null }
            [ordered]@{ raisedAt = (ConvertTo-PimUpdateNowIso (Get-PimUpdateNowField $f 'raisedAt')); outcome = "$(Get-PimUpdateNowField $f 'outcome')"
                        switches = @(@(Get-PimUpdateNowField $f 'switches') | Where-Object { "$_".Trim() } | ForEach-Object { "$_" }); overriddenHold = [bool](Get-PimUpdateNowField $f 'overriddenHold') }
        }
        $forceInfo = & $forceNorm (Get-PimUpdateNowField $st 'force')

        $save = {
            param($line)
            $res.line = $line
            # the stored signal NORMALISED the same way (PowerShell 7's ConvertFrom-Json turns raisedAt into a [datetime],
            # which serialises differently -- compared raw, every unchanged check would write the store again)
            $prevNorm = $(if ($null -ne $prevSig) { $pp = ConvertFrom-PimUpdateNowSignal -Body $prevSig; if ($pp.ok) { ConvertTo-PimUpdateNowSignalRecord -Signal $pp } else { $prevSig } } else { $null })
            $o = [ordered]@{ etag = $newEtag; signal = $(if ($null -ne $sig) { ConvertTo-PimUpdateNowSignalRecord -Signal $sig } else { $prevNorm })
                             handledRaisedAt = (ConvertTo-PimUpdateNowIso (Get-PimUpdateNowField $st 'handledRaisedAt')); handledVersion = "$(Get-PimUpdateNowField $st 'handledVersion')"
                             startedUtc = (ConvertTo-PimUpdateNowIso (Get-PimUpdateNowField $st 'startedUtc')); lastResult = "$line"; changedUtc = $now.ToString('o')
                             forceReportedRaisedAt = "$forceRep"; force = $(if ($null -ne $forceInfo) { [pscustomobject](& $forceNorm $forceInfo) } else { $null }) }
            $a = ConvertTo-Json -InputObject ([ordered]@{ e = $o.etag; s = $o.signal; r = $o.lastResult; f = $o.forceReportedRaisedAt; fo = (& $forceNorm $o.force) }) -Depth 4 -Compress
            $b = ConvertTo-Json -InputObject ([ordered]@{ e = $prevEtag; s = $prevNorm; r = "$(Get-PimUpdateNowField $st 'lastResult')"; f = (ConvertTo-PimUpdateNowIso (Get-PimUpdateNowField $st 'forceReportedRaisedAt')); fo = (& $forceNorm (Get-PimUpdateNowField $st 'force')) }) -Depth 4 -Compress
            if ($a -ne $b -and $SetState) { try { & $SetState ([pscustomobject]$o); $res.stateSaved = $true } catch { } }
        }

        # ---- UPDATE-NOW-HEAD: POST /head. RING-AUTHORITY-1 4(c): a 401 / 403 / 404 / 422 is a REFUSAL -- never a reason to
        # ask anything else (the old "404 = an older Invardia -> GET /signal" fallback is gone).
        # GET /signal is read only for a FORCE that /head named, or when no -Head seam is given at all (the old callers).
        $useSignal = (-not $Head)
        if ($Head) {
            $hAns = $null; try { $hAns = & $Head } catch { $hAns = $null }
            $hCode = 0; try { $hCode = [int](Get-PimUpdateNowField $hAns 'status') } catch { $hCode = 0 }
                $res.source = 'head'
                if ($hCode -eq 200 -or $hCode -eq 204) {
                    $hp = $(if ($hCode -eq 200) { ConvertFrom-PimUpdateNowHead -Body (Get-PimUpdateNowField $hAns 'body') } else { @{ ok = $true; version = ''; sequence = [int64]0; wave = ''; apply = ''; until = $null; reason = '' } })
                    # IMAGE-30MIN-1 (SEC-LANE-1 G5): a newer image-only build of the running release needs no expedite mark --
                    # it is applied in THIS slot (once per version: the signal key is version#sequence#now). A code release
                    # still waits for an expedite or the nightly slot. Running jobs are never stopped (images only).
                    # UPDATE NOW off (security only): an image-only release is applied now even when Invardia marked it 'window'.
                    if ($hp.ok -and (-not $hp.apply -or -not $Enabled) -and (Test-PimUpdateNowImageOnly -Running $RunningVersion -Target "$($hp.version)")) {
                        $hp.apply = 'now'; $hp.reason = 'image-only security release'; $res.imageOnly = $true
                    }
                    # IPRC-HEAD-FAST-1 (framework IMAGE-PATCH-FOR-RUNNING-CODE-1 "served from the next 15-minute call"): the ring
                    # serves another version, and /head names an image-only patch of EXACTLY the running version beside it ->
                    # this slot starts the update for THAT patch (once per patch version: key version#sequence#now). The caller
                    # takes it only after the install's own check of the signed patch (Get-PimUpdateNowPatchDecision) and rolls
                    # nothing else -- never the ring's code release. Same conditions as IMAGE-30MIN-1 (no expedite, or UPDATE NOW off).
                    if ($hp.ok -and -not $res.imageOnly -and (-not $hp.apply -or -not $Enabled) -and $null -ne $hp.imagePatch) {
                        $hpp = Test-PimUpdateNowHeadPatch -Patch $hp.imagePatch -RunningVersion $RunningVersion
                        if ($hpp.ok) {
                            $hp.version = "$($hp.imagePatch.version)"; $hp.sequence = [int64]$hp.imagePatch.sequence; $hp.apply = 'now'; $hp.until = $null
                            $hp.reason = 'image-only patch of the running code'; $hp.force = $false
                            $res.imageOnly = $true; $res.imagePatch = $true; $res.patchOf = "$($hp.imagePatch.patchOf)"
                        } else { $res.patchNote = $hpp.reason }
                    }
                    if ($hp.ok) { $sig = ConvertTo-PimUpdateNowHeadSignal -Head $hp -Previous $prevSig -NowUtc $now }
                    else { $sigNote = 'the quick-check answer could not be read' }
                    # UPDATE-NOW-FORCE-1: /head says a live FORCE is on this install's environment signal -> read GET /signal once
                    # (fresh, no ETag) for force / forceReason / version / raisedAt; only an environment signal with force:true
                    # counts. Unreadable = no force this slot (the expedite still goes the normal way; the next slot reads again).
                    if ($hp.ok -and ($hp.force -or ($ToldUpdatesOff -and -not $hp.version)) -and $Signal) {
                        $fAns = $null; try { $fAns = & $Signal '' } catch { $fAns = $null }
                        $fCode = 0; try { $fCode = [int](Get-PimUpdateNowField $fAns 'status') } catch { $fCode = 0 }
                        if ($fCode -eq 200) {
                            $fp = ConvertFrom-PimUpdateNowSignal -Body (Get-PimUpdateNowField $fAns 'body')
                            if ($fp.ok -and $fp.force -and $fp.updateNow) { $fp.source = 'signal-force'; $sig = $fp; $newEtag = "$(Get-PimUpdateNowField $fAns 'etag')".Trim() }
                        }
                    }
                } elseif ($hCode -in @(401, 403, 404, 422)) {
                    & $save (Get-PimUpdateNowRefusalLine -Status $hCode -Body (Get-PimUpdateNowField $hAns 'body')); return $res
                } else {
                    $hErr = "$(Get-PimUpdateNowField $hAns 'error')".Trim()
                    $sigNote = $(if ($hCode -eq 0 -and $hErr -eq 'no licence') { 'no licence in the store -- the quick check needs it, so it was not asked' }
                                 elseif ($hCode -eq 0 -and $hErr -like 'ring check: *') { $hErr }   # RING-AUTHORITY-1 4(c) B4: a doubtful ring check is not used
                                 elseif ($hCode -eq 0) { 'Invardia could not be reached' }
                                 elseif ($hCode -eq 429) { 'Invardia asked to wait (429)' }
                                 else { "Invardia answered HTTP $hCode" })
                }
        }
        if ($useSignal) {
            if (-not $res.source) { $res.source = 'signal' }
            $ans = $null; try { if ($Signal) { $ans = & $Signal $prevEtag } } catch { $ans = $null }
            $code = 0; try { $code = [int](Get-PimUpdateNowField $ans 'status') } catch { $code = 0 }
            if ($code -eq 200) {
                $p = ConvertFrom-PimUpdateNowSignal -Body (Get-PimUpdateNowField $ans 'body')
                if ($p.ok) { $sig = $p; $newEtag = "$(Get-PimUpdateNowField $ans 'etag')".Trim() } else { $sigNote = 'the signal answer could not be read' }
            } elseif ($code -eq 304) {
                if ($null -ne $prevSig) { $sig = ConvertFrom-PimUpdateNowSignal -Body $prevSig }
                else { $sigNote = 'unchanged (304) and nothing stored' }
            } elseif ($code -eq 204) { $sig = @{ ok = $true; updateNow = $false; version = ''; raisedAt = $null; scope = ''; by = '' }; $newEtag = '' }
            else { $sigNote = $(if ($code -eq 404) { 'Invardia has no signal route yet (404)' } elseif ($code -eq 0) { 'Invardia could not be reached' } else { "Invardia answered HTTP $code" }) }
        }
        $isHead = [bool]($null -ne $sig -and "$($sig.source)" -eq 'head')

        if ($null -eq $sig) { & $save "update now: no signal ($sigNote) -- nothing to do"; return $res }
        $res.signal = $sig
        if (-not $sig.updateNow) {
            $res.nothingNew = $true   # a readable answer: no expedite / no update-now signal
            if ($isHead) {
                $hv = "$($sig.version)"
                $pn = $(if ($res.patchNote) { " ($($res.patchNote))" } else { '' })
                & $save $(if ($hv) { "update now: Invardia's head for ring $ringN is $hv with no expedite -- nothing to do (the nightly run covers it)$pn" } else { "update now: Invardia's head for ring $ringN names no version -- nothing to do$pn" })
            } else { & $save 'update now: no update-now signal for this environment -- nothing to do' }
            return $res
        }
        # UPDATE-NOW-FORCE-1: a forced environment signal. A CUSTOMER switch that is off wins: not updated, reported once per
        # raisedAt (never silent). Otherwise the force goes past PIM's own hold and the update window (it applies now); the
        # age, once-per-raisedAt, version and another-updater-running gates below still hold.
        # a force for a version this install already runs (or newer) is no force here -- the normal gates below say
        # "nothing to do"; never a "NOT updated" refusal for an install that is already up to date
        if ($sig.force) { $fCmp = Compare-PimUpdateNowVersion -A $sig.version -B $RunningVersion; if ($null -ne $fCmp -and $fCmp -le 0) { $sig.force = $false } }
        if ($sig.force) {
            if ($Switches) {
                $sw = $null; $swErr = ''; try { $sw = & $Switches } catch { $sw = $null; $swErr = "$((("$($_.Exception.Message)") -split "`n")[0])" }
                if ($null -eq $sw) {
                    # FAIL CLOSED -- the customer's switches could not be read, so a force cannot know it may go:
                    # not started (no run stopped), the line says why; the next 15-minute slot reads them again
                    $res.force = $true; $res.forceReason = "$($sig.forceReason)"
                    $forceInfo = [pscustomobject]@{ raisedAt = $(if ($null -ne $sig.raisedAt) { ([datetime]$sig.raisedAt).ToString('o') } else { '' }); outcome = 'not-started'; switches = @(); overriddenHold = $false }
                    & $save "update now: a FORCED update for $($sig.version), but this install's own update switches could not be read$(if ($swErr) { " ($swErr)" }) -- not started (a force never goes past the customer's switches unread; tried again next slot)"
                    return $res
                }
                if ($null -ne $sw.updates) { $UpdatesFeatureOn = [bool]$sw.updates }
                if ($null -ne $sw.jobs) { $JobsFeatureOn = [bool]$sw.jobs }
                if ($null -ne $sw.updaterDisabled) { $UpdaterDisabled = [bool]$sw.updaterDisabled }
            }
            $fd = Get-PimUpdateNowForceDecision -Signal $sig -UpdatesFeatureOn $UpdatesFeatureOn -JobsFeatureOn $JobsFeatureOn -UpdaterDisabled $UpdaterDisabled -Hold $Hold -ReportedRaisedAt $forceRep
            $res.force = $true; $res.forceReason = "$($sig.forceReason)"
            $fSw = @(); if (-not $UpdatesFeatureOn) { $fSw += 'updates.invardia' }; if (-not $JobsFeatureOn) { $fSw += 'scheduler.jobs' }; if ($UpdaterDisabled) { $fSw += 'updater-disabled' }
            $fRaised = $(if ($null -ne $sig.raisedAt) { ([datetime]$sig.raisedAt).ToString('o') } else { '' })
            # a force this install ALREADY acted on (handledRaisedAt = this raisedAt) keeps its recorded outcome
            # ('starting' / 'updated') -- the gates below say "acted on", and the next slot never turns 'updated' back into 'not-started'
            $fHandled = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $st 'handledRaisedAt')
            $fActed = [bool]($null -ne $fHandled -and $null -ne $sig.raisedAt -and $fHandled -eq $sig.raisedAt)
            # a forced signal WITHOUT raisedAt cannot be reported "once" -- it is not reported at once (the
            # line + the hourly heartbeat carry it), never every 15 minutes
            if ($null -eq $sig.raisedAt) { $fd.reportNow = $false }
            # a force this install acted on whose update did not land (outcome still 'starting', no updater running
            # now, the install still older than the forced version) FAILED -- outcome 'failed', reported AT ONCE, once (the
            # stored 'failed' is never turned back); the gates below then say "acted on" (the nightly run retries the update)
            if ($fActed -and $null -ne $forceInfo -and "$($forceInfo.outcome)" -eq 'starting') {
                $fRun = $null; if ($IsRunning) { try { $fRun = & $IsRunning } catch { $fRun = $null } }
                if ($fRun -is [bool] -and -not $fRun) {
                    $forceInfo = [pscustomobject]@{ raisedAt = $fRaised; outcome = 'failed'; switches = @(); overriddenHold = [bool]$fd.overriddenHold }
                    $res.forceFailed = $true
                }
            }
            if ($fd.act -eq 'refuse') {
                $res.forceRefused = $true; $res.forceReport = [bool]$fd.reportNow; $res['forceSwitches'] = @($fSw)
                if ($fd.reportNow -and $fRaised) { $forceRep = $fRaised }
                $forceInfo = [pscustomobject]@{ raisedAt = $fRaised; outcome = 'refused'; switches = @($fSw); overriddenHold = $false }
                & $save $fd.line; return $res
            }
            $res.overriddenHold = [bool]$fd.overriddenHold
            # 'not-started' until every gate below passed (a later gate's line says why); 'starting' is set with run = $true
            if (-not $fActed) { $forceInfo = [pscustomobject]@{ raisedAt = $fRaised; outcome = 'not-started'; switches = @(); overriddenHold = [bool]$fd.overriddenHold } }
        }
        if (-not $Enabled -and -not $res.force) {
            # security only: a code release (an expedite, or the old /signal for a non-image-only version) waits for the nightly
            # window, exactly as before; an image-only build of the running release goes on through every gate below.
            if (-not $isHead -and (Test-PimUpdateNowImageOnly -Running $RunningVersion -Target "$($sig.version)")) { $res.imageOnly = $true }
            if (-not $res.imageOnly) {
                $res.nothingNew = $true   # a readable answer: a code release that waits for the nightly window -- nothing for this slot
                & $save "update now: off for ring $ringN (PIM_UPDATE_NOW) -- the security check ran; $($sig.version) is a code release, not an image-only one of $RunningVersion -- it waits for the nightly window"
                return $res
            }
        }
        $raised = $sig.raisedAt
        if ($null -eq $raised) { & $save 'update now: a signal without raisedAt -- ignored'; return $res }
        if (($now - $raised).TotalHours -ge (Get-PimUpdateNowMaxAgeHours)) { $res.nothingNew = $true; & $save ("update now: the signal raised {0:u} is older than 24 h -- ignored (the nightly run takes it)" -f $raised); return $res }
        if ($isHead -and $null -ne $sig.until -and $now -ge $sig.until) {
            $res.nothingNew = $true
            & $save ("update now: the expedite ($($sig.apply)) for $($sig.version) ran out at {0:u} -- nothing to do (the nightly run covers it)" -f $sig.until); return $res
        }
        $handled = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $st 'handledRaisedAt')
        if ($null -ne $handled -and $handled -eq $raised) {
            $res.nothingNew = $true
            & $save ("update now: this signal (raised {0:u}) was acted on at {1} -- not again (a failed update is retried by the nightly run)" -f $raised, "$(Get-PimUpdateNowField $st 'startedUtc')"); return $res
        }
        $who = $(if ($isHead -and $res.imagePatch) { "ring $ringN (image-only patch of the running $($res.patchOf), applied at once)" } elseif ($isHead -and $res.imageOnly) { "ring $ringN (image-only security release, applied at once)" } elseif ($isHead) { "ring $ringN (expedite $($sig.apply))" } elseif ($sig.scope -eq 'environment') { 'this environment' } else { "ring $ringN" })
        $cmp = Compare-PimUpdateNowVersion -A $sig.version -B $RunningVersion
        if ($null -eq $cmp) { & $save "update now: signal for $who, but the version ('$($sig.version)') or the installed version ('$RunningVersion') cannot be read -- not started"; return $res }
        if ($cmp -le 0) { $res.nothingNew = $true; & $save "update now: signal for $who names $($sig.version); this environment already runs $RunningVersion -- nothing to do"; return $res }
        if ($isHead -and $sig.apply -eq 'window') {
            $ws = Get-PimUpdateWindowState -Window $UpdateWindow -NightlyUtc $NightlyUtc -NowUtc $now
            $wn = $(if ($ws.note) { " ($($ws.note))" } else { '' })
            if (-not $ws.open) {
                & $save ("update now: signal for $who names $($sig.version), but {0:HH:mm} UTC is outside this install's update window $($ws.text) UTC ($($ws.source))$wn -- not started (checked again next slot)" -f $now); return $res
            }
        }
        # SEC-LANE-HOLD-1: the hold stops feature / code releases only -- an image-only patch of the running version goes on
        $hsTag = ''
        if ($Hold -and -not $res.force) {
            $hsd = Get-PimHeldSecurityPatchDecision -Hold $true -RunningVersion $RunningVersion -HeadVersion "$($sig.version)"
            if (-not $hsd.apply) { & $save "update now: signal for $who ($($sig.version)), but this environment is HELD (PIM_UPDATE_HOLD=1) -- not started"; return $res }
            $res.heldSecurityPatch = $true; $hsTag = " -- $($hsd.line)"
        }
        # OWNER 2026-11-09: "we have no guards anywhere that blocks updates. strict mode lowers guards in the solution" --
        # -StrictActive is accepted for older callers and IGNORED: guard Strict mode never holds an update.
        $running = $null; $goesFirst = $(if ($OtherGoesFirst) { $OtherGoesFirst } else { $IsRunning }); if ($goesFirst) { try { $running = & $goesFirst } catch { $running = $null } }
        if ($running -is [bool] -and $running) { & $save "update now: signal for $who ($($sig.version)), but another updater execution is running -- not started"; return $res }
        if (-not ($running -is [bool])) { & $save "update now: signal for $who ($($sig.version)), but the updater's executions could not be read -- not started"; return $res }
        $res.run = $true
        # L-F14: the quick check leaves 'not-started' -- 'starting' is written only by the handled
        # mark (Set-PimUpdateNowHandled -ForceStarting), i.e. after the ring approved the version AND the running runs ENDED by themselves (UPDATE-NOW v4: never stopped)
        $fTag =$(if ($res.force) { " -- FORCED ($(if ($res.forceReason) { "by the owner: $($res.forceReason)" } else { 'by the owner' }))$(if ($res.overriddenHold) { ', past the update hold' })" } else { '' })
        & $save ("update now: signal for $who (raised {0:u}) names $($sig.version), installed $RunningVersion$fTag$hsTag -- $(if ($res.imagePatch) { 'checking the signed patch (the install''s own check)' } else { 'checking the ring''s approval' })" -f $raised)
        return $res
    } catch {
        $res.run = $false; $res.nothingNew = $false; $res.line = "update now: the check failed quietly ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing started"
        return $res
    }
}

function Test-PimUpdaterCheckTimeDue {
    <#
      PURE. HB-TRUTH-1 (review 3.1.99): may this 15-minute check write its time as the updater's sign of life
      (UpdateState.lastCheckUtc -> the heartbeat's Update.lastUpdaterRunUtc with lastUpdaterResult 'nothing-to-do')?
      Only when the quick check started no update AND Invardia's answer was readable and said nothing new (-Quick.nothingNew)
      AND the install's own nightly-days state was readable. A refused (401/403/404/422), failed (5xx / 429), unanswered or
      never asked check, an unreadable answer or an unreadable PIM_UPDATE_NIGHTLY_DAYS = $false: the old time stays.
    #>
    param([AllowNull()][object]$Quick, [AllowEmptyString()][string]$DaysState = '')
    if ($null -eq $Quick) { return $false }
    $qr = $null; $qn = $null
    if ($Quick -is [System.Collections.IDictionary]) { $qr = $Quick['run']; $qn = $Quick['nothingNew'] }
    else { try { $qr = $Quick.run; $qn = $Quick.nothingNew } catch { return $false } }
    if ([bool]$qr) { return $false }
    if (-not ($qn -is [bool]) -or -not $qn) { return $false }
    if ("$DaysState".Trim() -ieq 'unreadable') { return $false }
    return $true
}

# ---- ROLL-RETRY-1 (found 2026-11-11): a roll HELD by the schema quiesce is retried by the next 15-minute run ----------------
# A nightly roll that the quiesce deferred (a PIM job still running at the bound) records UpdateState { action 'schema';
# outcome 'waiting' }. Before this, every following 15-minute check said "nothing to do (the nightly run covers it)" and the
# install waited 24 h. Now a quick run whose recorded state is that hold, and whose ring head is AHEAD of the running version,
# runs the normal update in this execution -- the same path as the nightly, the same quiesce rule (waits for no PIM job
# running, never stops anything; a SHORTER wait, Get-PimUpdateRetryQuiesceWaitMinutes, and no long-job extension, so runs do
# not pile up), never a major jump, the same health check / rollback. At most one attempt per 15-minute run; never while
# another updater execution runs. An expedite (Update now) keeps its own path.
function Get-PimUpdateRetryQuiesceWaitMinutes { <# PURE. LITERAL. The quiesce bound of a RETRY run (the nightly's is 20 min). #> return 5 }
function Get-PimUpdateRetryMaxAgeHours        { <# PURE. LITERAL. A hold recorded longer ago than this is not retried (the nightly run takes it). #> return 26 }

# ---- BUILD-TRANSIENT-1 (2026-11-17): a build that failed on a passing registry fault is retried by the next update run -----
# The build of the new image failed on a fault that goes away by itself (a base-image pull timeout, a reset, a registry 5xx, a
# 429, an ARM 409 -- Get-PimAcrBuildTransientCause) and failed again on the in-run retry. The run records it in UpdateState
# with Invardia's TRANSIENT-RETRY-1 statement (retry = { transient, willRetry, cause, attempt, priorVersion, priorHealthy });
# the uplink sends it on the updater's run report (Retry), and Invardia holds its alert while transient, willRetry is not
# false and attempt < 3. The next 15-minute run retries the build by the same path as a held roll (Get-PimUpdateRetryDecision:
# never two updater executions at once, never a major jump, the ring's approval stays the authority). Attempts 1 and 2 say
# willRetry true; the 3rd failing attempt says willRetry false -- a real failure, alerted as before. A success clears it (a
# record without retry). The running install is never touched by a failed build.
function Get-PimUpdateBuildRetryMaxAttempts { <# PURE. LITERAL. Invardia's TRANSIENT_REPEAT_RUNS: the attempt that says willRetry false. #> return 3 }

function Get-PimUpdateBuildRetryState {
    <#
      PURE. The TRANSIENT-RETRY-1 statement of a recorded build failure, or $null: the record is a run record with action
      'built', outcome 'failed' and a retry whose transient is $true. Returns @{ attempt; willRetry; cause; targetVersion; tsUtc }.
    #>
    param([AllowNull()][object]$State)
    $st = ConvertFrom-PimUpdateNowStored $State
    if ($null -eq $st) { return $null }
    $kind = "$(Get-PimUpdateNowField $st 'kind')".Trim()
    if ($kind -and $kind -ne 'run') { return $null }
    if ("$(Get-PimUpdateNowField $st 'action')".Trim() -ne 'built' -or "$(Get-PimUpdateNowField $st 'outcome')".Trim() -ne 'failed') { return $null }
    $rt = Get-PimUpdateNowField $st 'retry'
    if ($null -eq $rt -or $rt -is [string]) { return $null }
    $tf = Get-PimUpdateNowField $rt 'transient'
    if (-not ($tf -is [bool]) -or -not $tf) { return $null }
    $at = 0; [void][int]::TryParse("$(Get-PimUpdateNowField $rt 'attempt')", [ref]$at); if ($at -lt 1) { $at = 1 }
    $wr = Get-PimUpdateNowField $rt 'willRetry'
    return @{ attempt = $at; willRetry = [bool]($wr -is [bool] -and $wr); cause = "$(Get-PimUpdateNowField $rt 'cause')".Trim()
              targetVersion = "$(Get-PimUpdateNowField $st 'targetVersion')".Trim(); tsUtc = (ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $st 'tsUtc')) }
}

function New-PimUpdateBuildRetryInfo {
    <#
      PURE. THIS run's TRANSIENT-RETRY-1 statement for a build that failed on a passing fault (Invardia uplink.ts RetryInfo):
        [ordered]@{ transient = $true; willRetry; cause; attempt; priorVersion; priorHealthy }
      attempt = 1, or the previous record's attempt + 1 when that record is a transient build failure of the SAME target
      version recorded less than Get-PimUpdateRetryMaxAgeHours ago. willRetry = attempt < Get-PimUpdateBuildRetryMaxAttempts.
      A cause outside Invardia's list -> 'other'. priorHealthy: $true / $false, or $null when the running Manager was not read.
      -QuickRuns $false = this install has no 15-minute update runs (the updater runs only nightly): nothing retries it soon,
      so willRetry is false at once -- an alert is never held for days.
    #>
    param([AllowNull()][object]$Previous, [AllowEmptyString()][string]$Cause = '', [AllowEmptyString()][string]$TargetVersion = '',
          [AllowEmptyString()][string]$PriorVersion = '', [AllowNull()][object]$PriorHealthy = $null, [bool]$QuickRuns = $true,
          [datetime]$NowUtc = [datetime]::UtcNow)
    $known = @('arm-409', 'image-pull-timeout', 'queue-start-timeout', 'request-timeout', 'throttled', 'server-error', 'other')
    $c = "$Cause".Trim().ToLowerInvariant(); if ($known -notcontains $c) { $c = 'other' }
    $attempt = 1
    $pv = Get-PimUpdateBuildRetryState -State $Previous
    if ($pv -and $pv.targetVersion -and $pv.targetVersion -eq "$TargetVersion".Trim() -and $null -ne $pv.tsUtc -and
        ($NowUtc.ToUniversalTime() - $pv.tsUtc).TotalHours -lt (Get-PimUpdateRetryMaxAgeHours)) { $attempt = [int]$pv.attempt + 1 }
    $ph = $null; if ($PriorHealthy -is [bool]) { $ph = [bool]$PriorHealthy }
    $wr = [bool]($QuickRuns -and $attempt -lt (Get-PimUpdateBuildRetryMaxAttempts))
    $o = [ordered]@{ transient = $true; willRetry = $wr; cause = $c; attempt = [int]$attempt
                     priorVersion = "$PriorVersion".Trim(); priorHealthy = $ph
                     # TELEMETRY-LIVE-1219 / TRANSIENT-RETRY-1 v2 (3.1.103): how many tries in all (RETRY-TRY-1 'of') ...
                     of = [int](Get-PimUpdateBuildRetryMaxAttempts) }
    # ... and when the next one is due (RETRY-NEXTTRY-1 nextTryUtc): the next 15-minute update run -- only when it WILL retry
    if ($wr) { $o['nextTryUtc'] = $NowUtc.ToUniversalTime().AddMinutes(15).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    return $o
}

# ---- R5-06 (review round 1): a PARTIAL roll is retried by the next 15-minute run, at most 3 times per release ----------------
# The Manager rolled to the new version but a job or app stayed on the previous build ("NOT FULLY UPDATED"). That run records
# UpdateState { action 'rolled'; outcome 'failed' } with rollRetry = { attempt; targetVersion }. Before, only the nightly run tried
# again -- a weekly install could run half on the old build for a week. Now the next 15-minute run rolls again by the normal path
# (the same guards as a held roll). The ATTEMPT COUNTER is what bounds it: every failing retry re-stamps the record's time, so a
# job that can never roll would otherwise be retried every 15 minutes for ever. After Get-PimUpdateRollRetryMaxAttempts tries of
# the SAME target version the quick runs stop and the scheduled run takes it. A success (any other record) clears it.
function Get-PimUpdateRollRetryMaxAttempts { <# PURE. LITERAL. Tries of one release's partial roll before the quick runs stop. #> return 3 }

function Get-PimUpdateRollRetryState {
    <# PURE. The partial-roll statement of a recorded run, or $null: kind run, action 'rolled', outcome 'failed' and a rollRetry
       { attempt; targetVersion }. Returns @{ attempt; targetVersion; tsUtc }. #>
    param([AllowNull()][object]$State)
    $st = ConvertFrom-PimUpdateNowStored $State
    if ($null -eq $st) { return $null }
    $kind = "$(Get-PimUpdateNowField $st 'kind')".Trim()
    if ($kind -and $kind -ne 'run') { return $null }
    if ("$(Get-PimUpdateNowField $st 'action')".Trim() -ne 'rolled' -or "$(Get-PimUpdateNowField $st 'outcome')".Trim() -ne 'failed') { return $null }
    $rr = Get-PimUpdateNowField $st 'rollRetry'
    if ($null -eq $rr -or $rr -is [string]) { return $null }
    $at = 0; [void][int]::TryParse("$(Get-PimUpdateNowField $rr 'attempt')", [ref]$at); if ($at -lt 1) { $at = 1 }
    $tv = "$(Get-PimUpdateNowField $rr 'targetVersion')".Trim(); if (-not $tv) { $tv = "$(Get-PimUpdateNowField $st 'targetVersion')".Trim() }
    return @{ attempt = $at; targetVersion = $tv; tsUtc = (ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $st 'tsUtc')) }
}

function New-PimUpdateRollRetryInfo {
    <# PURE. THIS run's partial-roll statement, [ordered]@{ attempt; targetVersion }: attempt 1, or the previous record's attempt + 1
       when that record is a partial roll of the SAME target version recorded less than Get-PimUpdateRetryMaxAgeHours ago. #>
    param([AllowNull()][object]$Previous, [AllowEmptyString()][string]$TargetVersion = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $attempt = 1
    $pv = Get-PimUpdateRollRetryState -State $Previous
    if ($pv -and $pv.targetVersion -and $pv.targetVersion -eq "$TargetVersion".Trim() -and $null -ne $pv.tsUtc -and
        ($NowUtc.ToUniversalTime() - $pv.tsUtc).TotalHours -lt (Get-PimUpdateRetryMaxAgeHours)) { $attempt = [int]$pv.attempt + 1 }
    return [ordered]@{ attempt = [int]$attempt; targetVersion = "$TargetVersion".Trim() }
}

function Get-PimUpdateRetryDecision {
    <#
      PURE. Should THIS 15-minute (quick) run retry a roll the schema quiesce held?
        -State          the recorded UpdateState (pim.Settings 'UpdateState': object, hashtable or JSON text; $null = none)
        -RunningVersion the Manager version running now
        -HeadVersion    Invardia's head for this install's ring ('' = not known this run)
        -Expedite       an expedite / update-now signal is set (its own path decides; never a retry here)
        -Hold           PIM_UPDATE_HOLD=1 (SEC-LANE-HOLD-1: holds feature releases only -- a head that is an image-only patch
                        of the running version is retried anyway, Get-PimHeldSecurityPatchDecision)
        -OtherRunning   another updater execution is running: $true / $false / $null (not readable)
      Returns @{ retry; reason; line; heldUtc; headVersion; waitMinutes }:
        reason  expedite | not-held | stale | no-head | unreadable | not-ahead | major | hold | busy | unreadable-runs | retry
                BUILD-TRANSIENT-1, for a recorded transient build failure: retry-spent | build-retry (and the guards above)
                for a recorded PARTIAL roll (rollRetry): roll-retry-spent | roll-partial (and the guards above)
        line    '' when the recorded state is NOT a quiesce hold (the caller says its usual line); else the one line to say.
        attempt BUILD-TRANSIENT-1: the attempt a build retry makes (the recorded attempt + 1); 0 otherwise.
    #>
    param([AllowNull()][object]$State, [AllowEmptyString()][string]$RunningVersion = '', [AllowEmptyString()][string]$HeadVersion = '',
          [bool]$Expedite = $false, [bool]$Hold = $false, [AllowNull()][object]$OtherRunning = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    $res = @{ retry = $false; reason = 'not-held'; line = ''; heldUtc = $null; headVersion = "$HeadVersion".Trim(); waitMinutes = (Get-PimUpdateRetryQuiesceWaitMinutes); attempt = 0 }
    if ($Expedite) { $res.reason = 'expedite'; return $res }
    $st = ConvertFrom-PimUpdateNowStored $State
    if ($null -eq $st) { return $res }
    $kind = "$(Get-PimUpdateNowField $st 'kind')".Trim()
    if ($kind -and $kind -ne 'run') { return $res }
    # BUILD-TRANSIENT-1: a build that failed on a passing registry fault (and said it will be retried) is retried here, by the
    # same rules as a held roll: the ring's head ahead of the running version, never a major jump, never held, never two at once.
    $bt = Get-PimUpdateBuildRetryState -State $st
    if ($bt) {
        $now = $NowUtc.ToUniversalTime()
        $res.heldUtc = $bt.tsUtc
        $at = $(if ($null -ne $bt.tsUtc) { $bt.tsUtc.ToString('yyyy-MM-dd HH:mm:ss') + 'Z' } else { 'an unknown time' })
        $max = Get-PimUpdateBuildRetryMaxAttempts
        $pre = "update retry: the build that failed at $at on a passing registry fault ($($bt.cause); attempt $($bt.attempt) of $max)"
        if (-not $bt.willRetry) { $res.reason = 'retry-spent'; $res.line = "$pre was the last retry -- not retried here (the nightly run takes it)"; return $res }
        if ($null -eq $bt.tsUtc -or ($now - $bt.tsUtc).TotalHours -ge (Get-PimUpdateRetryMaxAgeHours)) {
            $res.reason = 'stale'; $res.line = "$pre is older than $(Get-PimUpdateRetryMaxAgeHours) h -- not retried here (the nightly run takes it)"; return $res
        }
        $hv = "$HeadVersion".Trim()
        if (-not $hv) { $res.reason = 'no-head'; $res.line = "$pre -- the ring's head is not known this run, so it is not retried now (the next 15-minute run asks again)"; return $res }
        $cmp = Compare-PimUpdateNowVersion -A $hv -B $RunningVersion
        if ($null -eq $cmp) { $res.reason = 'unreadable'; $res.line = "$pre -- the head ('$hv') or the running version ('$RunningVersion') cannot be read; not retried"; return $res }
        if ($cmp -le 0) { $res.reason = 'not-ahead'; $res.line = "$pre -- the ring's head $hv is not ahead of the running $RunningVersion; nothing to do"; return $res }
        $rm = -1; $tm = -1
        if ("$RunningVersion".Trim().TrimStart('v', 'V') -match '^(\d+)\.') { $rm = [int]$Matches[1] }
        if ($hv.TrimStart('v', 'V') -match '^(\d+)\.') { $tm = [int]$Matches[1] }
        if ($rm -ge 0 -and $tm -gt $rm) { $res.reason = 'major'; $res.line = "$pre -- $RunningVersion -> $hv is a MAJOR jump; a retry never takes one (the nightly run decides)"; return $res }
        # SEC-LANE-HOLD-1: a hold stops feature releases only; an image-only patch of the running version is retried anyway
        $hsd = Get-PimHeldSecurityPatchDecision -Hold $Hold -RunningVersion $RunningVersion -HeadVersion $hv
        if ($Hold -and -not $hsd.apply) { $res.reason = 'hold'; $res.line = "$pre -- this environment is HELD (PIM_UPDATE_HOLD=1); not retried"; return $res }
        if ($OtherRunning -is [bool] -and $OtherRunning) { $res.reason = 'busy'; $res.line = "$pre -- another updater execution is running; not retried now (never two at once)"; return $res }
        if (-not ($OtherRunning -is [bool])) { $res.reason = 'unreadable-runs'; $res.line = "$pre -- the updater's executions could not be read; not retried now (never two at once)"; return $res }
        $res.retry = $true; $res.reason = 'build-retry'; $res.attempt = [int]$bt.attempt + 1
        $res.line = "update retry: building again -- the build failed at $at on a passing registry fault ($($bt.cause)); this is attempt $($res.attempt) of $max (ring head $hv, running $RunningVersion; the running version stays as it is until a build succeeds)"
        if ($hsd.apply) { $res.line = "$($res.line) -- $($hsd.line)" }
        return $res
    }
    # A PARTIAL roll (the Manager rolled, a job or app stayed on the previous build): rolled again here, at most
    # Get-PimUpdateRollRetryMaxAttempts times per release -- the counter, not the record's time, stops it.
    $pr = Get-PimUpdateRollRetryState -State $st
    if ($pr) {
        $now = $NowUtc.ToUniversalTime()
        $res.heldUtc = $pr.tsUtc
        $at = $(if ($null -ne $pr.tsUtc) { $pr.tsUtc.ToString('yyyy-MM-dd HH:mm:ss') + 'Z' } else { 'an unknown time' })
        $max = Get-PimUpdateRollRetryMaxAttempts
        $pre = "update retry: the roll at $at left part of this install on the previous build (try $($pr.attempt) of $max)"
        if ($pr.attempt -ge $max) { $res.reason = 'roll-retry-spent'; $res.line = "$pre -- no more 15-minute retries for this release; the next scheduled run takes it"; return $res }
        if ($null -eq $pr.tsUtc -or ($now - $pr.tsUtc).TotalHours -ge (Get-PimUpdateRetryMaxAgeHours)) {
            $res.reason = 'stale'; $res.line = "$pre is older than $(Get-PimUpdateRetryMaxAgeHours) h -- not retried here (the next scheduled run takes it)"; return $res
        }
        $hv = "$HeadVersion".Trim()
        if (-not $hv) { $res.reason = 'no-head'; $res.line = "$pre -- the ring's head is not known this run, so it is not retried now (the next 15-minute run asks again)"; return $res }
        $cmp = Compare-PimUpdateNowVersion -A $hv -B $RunningVersion
        if ($null -eq $cmp) { $res.reason = 'unreadable'; $res.line = "$pre -- the head ('$hv') or the running version ('$RunningVersion') cannot be read; not retried"; return $res }
        # The Manager already runs the release (head == running is the normal case here); a head BELOW it is not this roll.
        if ($cmp -lt 0) { $res.reason = 'not-ahead'; $res.line = "$pre -- the ring's head $hv is older than the running $RunningVersion; nothing to do"; return $res }
        $rm = -1; $tm = -1
        if ("$RunningVersion".Trim().TrimStart('v', 'V') -match '^(\d+)\.') { $rm = [int]$Matches[1] }
        if ($hv.TrimStart('v', 'V') -match '^(\d+)\.') { $tm = [int]$Matches[1] }
        if ($rm -ge 0 -and $tm -gt $rm) { $res.reason = 'major'; $res.line = "$pre -- $RunningVersion -> $hv is a MAJOR jump; a retry never takes one (the nightly run decides)"; return $res }
        $hsd = Get-PimHeldSecurityPatchDecision -Hold $Hold -RunningVersion $RunningVersion -HeadVersion $hv
        if ($Hold -and -not $hsd.apply) { $res.reason = 'hold'; $res.line = "$pre -- this environment is HELD (PIM_UPDATE_HOLD=1); not retried"; return $res }
        if ($OtherRunning -is [bool] -and $OtherRunning) { $res.reason = 'busy'; $res.line = "$pre -- another updater execution is running; not retried now (never two at once)"; return $res }
        if (-not ($OtherRunning -is [bool])) { $res.reason = 'unreadable-runs'; $res.line = "$pre -- the updater's executions could not be read; not retried now (never two at once)"; return $res }
        $res.retry = $true; $res.reason = 'roll-partial'; $res.attempt = [int]$pr.attempt + 1
        $res.line = "update retry: rolling again -- the roll at $at left part of this install on the previous build; this is try $($res.attempt) of $max (ring head $hv, running $RunningVersion)"
        if ($hsd.apply) { $res.line = "$($res.line) -- $($hsd.line)" }
        return $res
    }
    if ("$(Get-PimUpdateNowField $st 'outcome')".Trim() -ne 'waiting' -or "$(Get-PimUpdateNowField $st 'action')".Trim() -ne 'schema') { return $res }
    $held = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $st 'tsUtc')
    $res.heldUtc = $held
    $now = $NowUtc.ToUniversalTime()
    $at = $(if ($null -ne $held) { $held.ToString('yyyy-MM-dd HH:mm:ss') + 'Z' } else { 'an unknown time' })
    $pre = "update retry: the roll held at $at by a running job"
    if ($null -eq $held -or ($now - $held).TotalHours -ge (Get-PimUpdateRetryMaxAgeHours)) {
        $res.reason = 'stale'; $res.line = "$pre is older than $(Get-PimUpdateRetryMaxAgeHours) h -- not retried here (the nightly run takes it)"; return $res
    }
    $hv = "$HeadVersion".Trim()
    if (-not $hv) { $res.reason = 'no-head'; $res.line = "$pre -- the ring's head is not known this run, so it is not retried now (the next 15-minute run asks again)"; return $res }
    $cmp = Compare-PimUpdateNowVersion -A $hv -B $RunningVersion
    if ($null -eq $cmp) { $res.reason = 'unreadable'; $res.line = "$pre -- the head ('$hv') or the running version ('$RunningVersion') cannot be read; not retried"; return $res }
    if ($cmp -lt 0) { $res.reason = 'not-ahead'; $res.line = "$pre -- the ring's head $hv is not ahead of the running $RunningVersion; nothing to do"; return $res }
    # SCHEMA-FOLLOWUP-1 (2026-11-16, 3.1.40 at ring 0): the held run can be the FOLLOW-UP run on the SAME version -- the run the
    # new updater makes so ITS code applies ITS schema (the roll's own schema step ran with the previous updater's code, which
    # does not know the new tables). Head == running is then NOT "nothing to do": the new schema is still missing (measured:
    # pim.DirectoryPrincipal absent, the people picker failed until a later run). Retry it: the same path, the same quiesce.
    $schemaOnly = ($cmp -eq 0)
    $rm = -1; $tm = -1
    if ("$RunningVersion".Trim().TrimStart('v', 'V') -match '^(\d+)\.') { $rm = [int]$Matches[1] }
    if ($hv.TrimStart('v', 'V') -match '^(\d+)\.') { $tm = [int]$Matches[1] }
    if ($rm -ge 0 -and $tm -gt $rm) { $res.reason = 'major'; $res.line = "$pre -- $RunningVersion -> $hv is a MAJOR jump; a retry never takes one (the nightly run decides)"; return $res }
    # SEC-LANE-HOLD-1: a hold stops feature releases only; an image-only patch of the running version is retried anyway
    $hsd = Get-PimHeldSecurityPatchDecision -Hold $Hold -RunningVersion $RunningVersion -HeadVersion $hv
    if ($Hold -and -not $hsd.apply) { $res.reason = 'hold'; $res.line = "$pre -- this environment is HELD (PIM_UPDATE_HOLD=1); not retried"; return $res }
    if ($OtherRunning -is [bool] -and $OtherRunning) { $res.reason = 'busy'; $res.line = "$pre -- another updater execution is running; not retried now (never two at once)"; return $res }
    if (-not ($OtherRunning -is [bool])) { $res.reason = 'unreadable-runs'; $res.line = "$pre -- the updater's executions could not be read; not retried now (never two at once)"; return $res }
    $res.retry = $true
    if ($schemaOnly) {
        $res.reason = 'schema-pending'
        $res.line = "update retry: retrying the schema step held at $at by a running job -- running $RunningVersion is the ring head, its own schema step still has to run (the same quiesce rule: waits up to $($res.waitMinutes) min for no PIM job running, nothing is stopped)"
        return $res
    }
    $res.reason = 'retry'
    $res.line = "update retry: retrying the roll held at $at by a running job -- ring head $hv, running $RunningVersion (the same quiesce rule: waits up to $($res.waitMinutes) min for no PIM job running, nothing is stopped)"
    if ($hsd.apply) { $res.line = "$($res.line) -- $($hsd.line)" }
    return $res
}

function Get-PimUpdateNowApprovalDecision {
    <#
      PURE. The ring stays the authority: the signal says NOW, never WHICH version. @{ ok; line }:
        the ring approves nothing / an unreadable version  -> not ok
        the ring approves a version OLDER than the signal's -> not ok (not approved for this ring yet)
        the ring's version is not newer than the installed  -> not ok
        else ok (the update runs; it installs what the RING approves)
      -ImageOnly = the run was let through by an IMAGE-ONLY signal (IMAGE-30MIN-1, also the
      security-only slot of SEC-PATCH-PIPELINE-1 pt 9). Then it may start ONLY when the ring-approved version is itself an
      image-only build of the RUNNING version (Test-PimUpdateNowImageOnly); a code release the ring approves is not rolled
      by it -- not ok, "waits for the nightly window", nothing changed. This holds with UPDATE NOW on as well.
    #>
    param([AllowEmptyString()][string]$SignalVersion = '', [AllowEmptyString()][string]$ApprovedVersion = '', [AllowEmptyString()][string]$RunningVersion = '', [AllowEmptyString()][string]$Ring = '',
          [bool]$ImageOnly = $false)
    $a = "$ApprovedVersion".Trim()
    if (-not $a) { return @{ ok = $false; line = "update now: ring $Ring approves no version -- the signal's $SignalVersion is not approved for this ring; nothing started" } }
    if ($ImageOnly -and -not (Test-PimUpdateNowImageOnly -Running $RunningVersion -Target $a)) {
        return @{ ok = $false; line = "update now: the image-only security release $SignalVersion let this slot through, but ring $Ring approves $a -- not an image-only build of the running $RunningVersion; it waits for the nightly window (nothing changed)" }
    }
    $c1 = Compare-PimUpdateNowVersion -A $a -B $SignalVersion
    if ($null -eq $c1) { return @{ ok = $false; line = "update now: the ring's version ('$a') or the signal's ('$SignalVersion') cannot be read -- nothing started" } }
    if ($c1 -lt 0) { return @{ ok = $false; line = "update now: ring $Ring approves $a, older than the signal's $SignalVersion -- not approved for this ring yet; nothing started" } }
    $c2 = Compare-PimUpdateNowVersion -A $a -B $RunningVersion
    if ($null -ne $c2 -and $c2 -le 0) { return @{ ok = $false; line = "update now: ring $Ring approves $a and this environment runs $RunningVersion -- nothing to do" } }
    return @{ ok = $true; line = "update now: ring $Ring approves $a -- updating now" }
}

function Set-PimUpdateNowHandled {
    <#
      Mark the signal as acted on BEFORE the update starts (at most ONE update per raisedAt, whatever happens next).
      Returns $true when the mark was stored; $false = the caller must NOT start (it could not promise "once").
    #>
    param([scriptblock]$GetState, [Parameter(Mandatory)][scriptblock]$SetState, [AllowNull()][hashtable]$Signal, [datetime]$NowUtc = [datetime]::UtcNow,
          # L-F14: a FORCED update: the stored force outcome becomes 'starting' with the mark (the running runs have ended by then: the force waits for them, never stops them -- UPDATE-NOW v4)
          [switch]$ForceStarting)
    try {
        if ($null -eq $Signal -or $null -eq $Signal.raisedAt) { return $false }
        $st = $null; if ($GetState) { try { $st = ConvertFrom-PimUpdateNowStored (& $GetState) } catch { $st = $null } }
        $o = [ordered]@{ etag = "$(Get-PimUpdateNowField $st 'etag')"; signal = (ConvertTo-PimUpdateNowSignalRecord -Signal $Signal)
                         handledRaisedAt = ([datetime]$Signal.raisedAt).ToString('o'); handledVersion = "$($Signal.version)"; startedUtc = $NowUtc.ToUniversalTime().ToString('o')
                         lastResult = "update now: the update started for the signal raised $(([datetime]$Signal.raisedAt).ToString('u'))"; changedUtc = $NowUtc.ToUniversalTime().ToString('o') }
        # UPDATE-NOW-FORCE-1: the force fields the quick check wrote are KEPT (the heartbeat reports them)
        $fk = Get-PimUpdateNowField $st 'forceReportedRaisedAt'; if ($null -ne $fk) { $o['forceReportedRaisedAt'] = "$fk" }
        $fo = Get-PimUpdateNowField $st 'force'
        if ($null -ne $fo) {
            if ($ForceStarting) {
                $fo = [pscustomobject][ordered]@{ raisedAt = (ConvertTo-PimUpdateNowIso (Get-PimUpdateNowField $fo 'raisedAt')); outcome = 'starting'
                                                  switches = @(@(Get-PimUpdateNowField $fo 'switches') | Where-Object { "$_".Trim() } | ForEach-Object { "$_" }); overriddenHold = [bool](Get-PimUpdateNowField $fo 'overriddenHold') }
            }
            $o['force'] = $fo
        }
        & $SetState ([pscustomobject]$o)
        return $true
    } catch { return $false }
}

function New-PimUpdateNowPendingFields {
    <#
      PURE. The three UpdatePending fields (ON by default; PIM_UPLINK_UPDATENOWFIELDS=0 switches them off):
        signal      'none' | 'ring' | 'environment'  -- an update-now signal that is set and younger than 24 h, by its scope
        raisedAt    when it was raised (ISO UTC), or $null
        startedUtc  when the updater started the update for THAT signal (ISO UTC), or $null
      No name, no version text, no reason -- closed values and times only.
    #>
    param([AllowNull()][object]$State, [datetime]$NowUtc = [datetime]::UtcNow)
    $st = ConvertFrom-PimUpdateNowStored $State
    $out = [ordered]@{ signal = 'none'; raisedAt = $null; startedUtc = $null }
    if ($null -eq $st) { return $out }
    # UPDATE-NOW-FORCE-1: the last force's outcome -- closed values only (raisedAt; refused | not-started | starting; the
    # customer switch keys that refused it; overriddenHold). Younger than 24 h only.
    $fo = Get-PimUpdateNowField $st 'force'
    if ($null -ne $fo) {
        $fRa = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $fo 'raisedAt')
        $fOc = "$(Get-PimUpdateNowField $fo 'outcome')"
        if ($null -ne $fRa -and ($NowUtc.ToUniversalTime() - $fRa).TotalHours -lt (Get-PimUpdateNowMaxAgeHours) -and $fOc -in @('refused', 'not-started', 'starting', 'updated', 'failed')) {
            $out['force'] = [ordered]@{ raisedAt = $fRa.ToString('o'); outcome = $fOc
                                        switches = @(@(Get-PimUpdateNowField $fo 'switches') | Where-Object { "$_" -in @('updates.invardia', 'scheduler.jobs', 'updater-disabled') } | ForEach-Object { "$_" })
                                        overriddenHold = [bool](Get-PimUpdateNowField $fo 'overriddenHold') }
        }
    }
    $sg = Get-PimUpdateNowField $st 'signal'
    if ($null -eq $sg) { return $out }
    $p = ConvertFrom-PimUpdateNowSignal -Body $sg
    if (-not $p.ok -or -not $p.updateNow -or $null -eq $p.raisedAt) { return $out }
    if (($NowUtc.ToUniversalTime() - $p.raisedAt).TotalHours -ge (Get-PimUpdateNowMaxAgeHours)) { return $out }
    $out.signal = $p.scope
    $out.raisedAt = $p.raisedAt.ToString('o')
    $h = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $st 'handledRaisedAt')
    $s = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $st 'startedUtc')
    if ($null -ne $h -and $h -eq $p.raisedAt -and $null -ne $s) { $out.startedUtc = $s.ToString('o') }
    return $out
}

function Invoke-PimUpdateNowSelfCronUpdate {
    <#
      The UPDATER's own job: its cron (and PIM_UPDATE_NIGHTLY_UTC) follow the UPDATE NOW switch -- Get-PimUpdateNowSelfCronPlan.
      This is how an EXISTING install gets the 15-minute cron: its next full run (the nightly one) writes it, with the right
      the updater already holds (Contributor on its resource group -- the same right that stamps its own image and records
      PIM_UPDATE_LAST_BUILT on itself). No new role, no person (framework 12.23 P9).
      ONE PATCH: the configuration WITHOUT secrets (a GET returns them without values; sending them back would blank them),
      the schedule's cron replaced, the template as read with PIM_UPDATE_NIGHTLY_UTC set; busy is waited out
      (Invoke-PimArmBusyRetry), then the cron is READ BACK. Never throws. Returns @{ ok; changed; action; detail }.
      -Arm { param($Method, $Path, $Body) }   (the path carries its api-version)
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$JobName,
          [Parameter(Mandatory)][scriptblock]$Arm, [bool]$Enabled = $false, [string]$ApiVersion = '2025-01-01',
          [int[]]$BusyWaits = @(20, 20, 20), [scriptblock]$Sleep)
    $res = @{ ok = $true; changed = $false; action = 'none'; detail = '' }
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName`?api-version=$ApiVersion"
    $envOf = { param($jo, $n)
        foreach ($c in @($jo.properties.template.containers)) { foreach ($v in @($c.env)) { if ($v -and "$($v.name)" -eq $n) { return "$($v.value)" } } }
        return '' }
    try {
        $j = & $Arm 'GET' $path $null
        if (-not $j) { $res.ok = $false; $res.detail = "update now: the updater's own job '$JobName' could not be read -- its cron is left as it is"; return $res }
        $cur = "$($j.properties.configuration.scheduleTriggerConfig.cronExpression)"
        $plan = Get-PimUpdateNowSelfCronPlan -CurrentCron $cur -NightlyUtc (& $envOf $j 'PIM_UPDATE_NIGHTLY_UTC') -Enabled $Enabled -NightlyDays (& $envOf $j 'PIM_UPDATE_NIGHTLY_DAYS')
        $res.action = $plan.action
        if ($plan.action -eq 'none') { $res.detail = "update now: cron '$cur' -- $($plan.reason)"; return $res }
        $want = "$($plan.cron)"; $nightly = "$($plan.nightlyUtc)"
        # the CODE day pattern rides along -- PIM_UPDATE_NIGHTLY_DAYS set for a weekly / monthly cron, left
        # off (removed) for every day
        $days = "$($plan.nightlyDays)".Trim(); $daysEvery = (-not $days -or $days -eq (Get-PimUpdateNowEveryDay))
        [void](Invoke-PimArmBusyRetry -Waits $BusyWaits -Sleep $Sleep -Write {
            $jw = & $Arm 'GET' $path $null
            if (-not $jw) { throw "job '$JobName' not found" }
            $cfg = [ordered]@{}
            foreach ($p in @($jw.properties.configuration.PSObject.Properties)) { if ($p.Name -ne 'secrets') { $cfg[$p.Name] = $p.Value } }
            $stc = [ordered]@{ cronExpression = $want; parallelism = 1; replicaCompletionCount = 1 }
            $old = $jw.properties.configuration.scheduleTriggerConfig
            if ($old) { foreach ($k in 'parallelism', 'replicaCompletionCount') { if ($old.PSObject.Properties[$k] -and $null -ne $old.$k) { $stc[$k] = $old.$k } } }
            $cfg['scheduleTriggerConfig'] = $stc
            $tpl = $jw.properties.template
            if ($nightly) {
                $cs = @($tpl.containers)
                $target = if ($cs.Count -eq 1) { $cs[0] } else { @($cs | Where-Object { "$($_.name)" -eq $JobName }) | Select-Object -First 1 }
                if ($target) {
                    $envList = New-Object System.Collections.Generic.List[object]
                    foreach ($v in @($target.env)) { if ($v -and "$($v.name)" -notin @('PIM_UPDATE_NIGHTLY_UTC', 'PIM_UPDATE_NIGHTLY_DAYS')) { $envList.Add($v) | Out-Null } }
                    $envList.Add([pscustomobject]@{ name = 'PIM_UPDATE_NIGHTLY_UTC'; value = $nightly }) | Out-Null
                    if (-not $daysEvery) { $envList.Add([pscustomobject]@{ name = 'PIM_UPDATE_NIGHTLY_DAYS'; value = $days }) | Out-Null }
                    $target | Add-Member -NotePropertyName 'env' -NotePropertyValue @($envList.ToArray()) -Force
                }
            }
            & $Arm 'PATCH' $path @{ properties = @{ configuration = $cfg; template = $tpl } } })
        $back = & $Arm 'GET' $path $null
        $got = "$($back.properties.configuration.scheduleTriggerConfig.cronExpression)"
        if ($got -ne $want) { $res.ok = $false; $res.detail = "update now: wrote cron '$want' but read back '$got' -- the next full run tries again"; return $res }
        if ($nightly -and (& $envOf $back 'PIM_UPDATE_NIGHTLY_UTC') -ne $nightly) { $res.ok = $false; $res.detail = "update now: cron '$want' written, but PIM_UPDATE_NIGHTLY_UTC did not read back -- the next full run tries again"; return $res }
        if ($nightly -and -not $daysEvery -and (& $envOf $back 'PIM_UPDATE_NIGHTLY_DAYS') -ne $days) { $res.ok = $false; $res.detail = "update now: cron '$want' written, but PIM_UPDATE_NIGHTLY_DAYS did not read back -- the next full run tries again"; return $res }
        $res.changed = $true
        $res.detail = "update now: the updater's cron '$cur' -> '$want' ($($plan.reason)); it takes effect from the next slot"
        return $res
    } catch {
        $m = (("$($_.Exception.Message)") -split "`n")[0]
        $res.ok = $false
        $res.detail = $(if ($m -match '(?i)OperationInProgress|active provisioning operation') { "update now: the updater's job is busy -- its cron is set on the next full run" } else { "update now: the updater's cron was not changed ($m) -- the next full run tries again" })
        return $res
    }
}

# ---- UPDATE-WAY-BACK-1 (decided by Invardia 2026-12-29): the version that stopped working here ------------------------------------
function Get-PimUpdateBrokenSetting { <# PURE. LITERAL. { version; sequence; wentBackTo; why; retry; triedUtc; noticeKey; noticeUtc } #> return 'UpdateBrokenHere' }
function ConvertFrom-PimUpdateBroken {
    <# PURE. That setting as stored (JSON text or an object) -> a hashtable with all its fields and read ($false = stored, but not readable). #>
    param([AllowNull()][object]$Stored)
    $r = @{ read = $true; version = ''; sequence = 0; wentBackTo = ''; why = ''; retry = $false; triedUtc = ''; noticeKey = ''; noticeUtc = '' }
    $o = $Stored
    foreach ($n in 1, 2) { if ($o -is [string]) { if (-not $o.Trim()) { return $r }; try { $o = $o | ConvertFrom-Json -ErrorAction Stop } catch { $r.read = $false; return $r } } }
    if ($null -eq $o) { return $r }
    if ($null -eq (Get-PimUpdateNowField $o 'version')) { $r.read = $false; return $r }
    foreach ($k in 'version', 'wentBackTo', 'why', 'noticeKey') { $r[$k] = "$(Get-PimUpdateNowField $o $k)".Trim() }
    foreach ($k in 'triedUtc', 'noticeUtc') { $d = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $o $k); if ($null -ne $d) { $r[$k] = ([datetime]$d).ToString('o') } }
    $n = 0; if ([int]::TryParse("$(Get-PimUpdateNowField $o 'sequence')", [ref]$n)) { $r.sequence = $n }
    $r.retry = ("$(Get-PimUpdateNowField $o 'retry')" -eq 'True')
    return $r
}
function Get-PimUpdateBrokenHold {
    <# PURE. Is -TargetVersion the version that stopped working here, so that it is not taken again by itself? -> @{ hold; text }. It is taken again
       when Invardia releases it again (a higher -Sequence) or a person asks for it (-Asked). -Record: ConvertFrom-PimUpdateBroken's. #>
    param([Parameter(Mandatory)][hashtable]$Record, [AllowEmptyString()][string]$TargetVersion = '', [int]$Sequence = 0, [AllowEmptyString()][string]$RunningVersion = '', [bool]$Asked = $false)
    $r = @{ hold = $false; text = '' }; $to = "$TargetVersion".Trim(); $run = "$RunningVersion".Trim()
    if (-not $to -or $Asked -or $to -eq $run -or ((Get-PimUpdateCodeVersion $to) -and (Get-PimUpdateCodeVersion $to) -eq (Get-PimUpdateCodeVersion $run) -and $to -notmatch '^\d+\.\d+\.\d+\.\d+$')) { return $r }
    if (-not $Record.read) {
        $r.hold = $true; $r.text = "Version $to is not installed now: which version stopped working here before could not be read, so it is not known whether it is this one. PIM Manager stays on $run and looks again at the next update."
        return $r
    }
    if (-not $Record.version -or $Record.version -cne $to -or $Sequence -gt $Record.sequence) { return $r }
    $r.hold = $true; $r.text = "Version $to $(if ($Record.why -like 'it did not start*') { "did not start here $(Get-PimUpdateFirstStartMax) times in a row" } else { 'stopped working here' }), so it is not installed again by itself. PIM Manager runs version $run. The next newer version is installed as usual."
    return $r
}
function Get-PimUpdateFirstStartSetting { <# PURE. LITERAL. { version; sequence; failed; cameUp } #> return 'UpdateFirstStart' }
function Get-PimUpdateFirstStartMax { <# PURE. LITERAL. A new version that did not start this many times in a row is not tried again by itself. #> return 3 }
function ConvertFrom-PimUpdateFirstStart {
    <# PURE. How the newest version started here, as stored (JSON text or an object). cameUp = its page answered healthy at least once. trying = it was being put on and the run has not said yet how that ended. read $false = stored, but not readable. #>
    param([AllowNull()][object]$Stored)
    $r = @{ read = $true; version = ''; sequence = 0; failed = 0; cameUp = $false; trying = $false }
    if ($null -eq $Stored -or ($Stored -is [string] -and -not $Stored.Trim())) { return $r }
    $o = ConvertFrom-PimUpdateNowStored $Stored
    if ($null -eq $o -or $null -eq (Get-PimUpdateNowField $o 'version')) { $r.read = $false; return $r }
    $r.version = "$(Get-PimUpdateNowField $o 'version')".Trim(); $r.cameUp = ("$(Get-PimUpdateNowField $o 'cameUp')" -eq 'True'); $r.trying = ("$(Get-PimUpdateNowField $o 'trying')" -eq 'True')
    foreach ($k in 'sequence', 'failed') { $n = 0; if ([int]::TryParse("$(Get-PimUpdateNowField $o $k)", [ref]$n)) { $r[$k] = $n } }
    return $r
}
function Add-PimUpdateFirstStart {
    <# PURE. That note after one more try of -Version (-CameUp: its page answered healthy; -Trying: it is about to be put on, so the count stays as it is). The count is of one release: another version, or the same one released again, starts at one. #>
    param([Parameter(Mandatory)][hashtable]$Record, [Parameter(Mandatory)][string]$Version, [int]$Sequence = 0, [switch]$CameUp, [switch]$Trying)
    $same = ($Record.read -and $Record.version -ceq $Version -and $Record.sequence -eq $Sequence)
    if ($Trying) { return [ordered]@{ version = $Version; sequence = $Sequence; failed = $(if ($same) { [int]$Record.failed } else { 0 }); cameUp = $false; trying = $true } }
    return [ordered]@{ version = $Version; sequence = $Sequence; failed = $(if ($CameUp) { 0 } elseif ($same) { [int]$Record.failed + 1 } else { 1 }); cameUp = [bool]$CameUp }
}
function Get-PimUpdateWorkedImagesSetting { <# PURE. LITERAL. { "<version>": { digest; utc } }: the image of each version that worked here, by its fingerprint #> return 'ImagesThatWorked' }
function Add-PimUpdateWorkedImage {
    <# PURE. That list with -Version in it -> the JSON to store, '' = nothing new. The newest eight stay. -Fresh: the version was put on in this run, so its image is
       the one that counts; else the one that was noted first stays: a name in the registry can be given to another image. #>
    param([AllowNull()][object]$Stored, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][AllowEmptyString()][string]$Digest, [switch]$Fresh, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($Digest -notmatch '^sha256:[0-9a-f]{64}$') { return '' }
    $all = [ordered]@{}; $o = ConvertFrom-PimUpdateNowStored $Stored
    if ($o -is [System.Management.Automation.PSCustomObject]) { foreach ($p in $o.PSObject.Properties) { $all[$p.Name] = [ordered]@{ digest = "$($p.Value.digest)"; utc = $(if ($p.Value.utc -is [datetime]) { $p.Value.utc.ToUniversalTime().ToString('o') } else { "$($p.Value.utc)" }) } } }
    if ($all.Contains($Version) -and (-not $Fresh -or $all[$Version].digest -ceq $Digest)) { return '' }
    $all[$Version] = [ordered]@{ digest = $Digest; utc = $NowUtc.ToUniversalTime().ToString('o') }
    $keep = [ordered]@{}; foreach ($k in @($all.Keys | Sort-Object { $all[$_].utc } -Descending | Select-Object -First 8)) { $keep[$k] = $all[$k] }
    return (ConvertTo-Json -InputObject $keep -Depth 4 -Compress)
}
function Test-PimUpdateWorkedImage {
    <# PURE. Is -Digest the image of -Version that worked here? Not noted, not readable or another one = $false. #>
    param([AllowNull()][object]$Stored, [Parameter(Mandatory)][string]$Version, [AllowEmptyString()][string]$Digest = '')
    $o = ConvertFrom-PimUpdateNowStored $Stored
    if ($o -isnot [System.Management.Automation.PSCustomObject] -or -not $Digest) { return $false }
    $p = $o.PSObject.Properties[$Version]
    return [bool]($p -and "$($p.Value.digest)" -ceq $Digest)
}
function Get-PimUpdateWayBackRetry {
    <# PURE. Must this 15-minute check run the whole update, because the version before could not be put back yet? At most once in 50 minutes. -> @{ retry; line } #>
    param([Parameter(Mandatory)][hashtable]$Record, [AllowNull()][object]$OtherRunning = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $r = @{ retry = $false; line = '' }
    if (-not $Record.read -or -not $Record.retry -or $OtherRunning -ne $false) { return $r }
    $at = ConvertTo-PimUpdateNowUtc $Record.triedUtc
    if ($null -ne $at -and ($NowUtc.ToUniversalTime() - $at).TotalMinutes -ge 0 -and ($NowUtc.ToUniversalTime() - $at).TotalMinutes -lt 50) { return $r }
    $r.retry = $true; $r.line = "version $($Record.version) does not work here and the version before it is not back yet -- tried again now"
    return $r
}
