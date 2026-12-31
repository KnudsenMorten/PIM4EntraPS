# ---------------------------------------------------------------------------
# IMP-02 -- ONE locale-safe way to read a UTC timestamp this product wrote.
#
# §22 requires "locale-safe date parsing (US dates on da-DK)", and Ensure-DateTime
# (PIM-Functions.psm1) implements it properly for USER-SUPPLIED dates. But 26 sites
# read MACHINE-written stamps with a bare [datetime]::TryParse / ::Parse, which uses
# the AMBIENT culture. Every one of those stamps is written with ToString('o'), so
# the correct reading is INVARIANT -- a da-DK host could otherwise fail to read a
# stamp it had written itself. BUG-02 was exactly that class: a lease whose expiry
# could not be parsed was treated as free, letting two schedulers run at once.
#
# Two rules this helper exists to enforce:
#   1. Parse INVARIANTLY first (these are 'o'/ISO-8601 round-trip stamps).
#   2. NEVER throw. PIM-CommitBackup used unguarded [datetime]::Parse inside the
#      commit-backup path, so a malformed stamp threw instead of degrading.
#
# Returns a UTC [datetime], or $null when the value cannot be understood. Callers
# decide what "cannot be understood" means for them -- and must choose the SAFE
# direction explicitly rather than inheriting whatever a failed parse left behind.
# ---------------------------------------------------------------------------

function Get-PimTimeSortKey {
    <#
      PURE. YEAR-END-ORDER-1 (3.1.97): a time as text that SORTS as a time ('yyyy-MM-ddTHH:mm:ss.fffffff', UTC); '' when it is
      none. Use it wherever times are sorted, compared or pruned. A time read back from the store is a [datetime]
      (PowerShell 7's ConvertFrom-Json), and "$(...)" of that is MM/dd/yyyy: on 1 January every time of December sorted as
      newer, and a full run history threw the new year's runs away. Reads every form the stores hold -- a [datetime], ISO text,
      and that MM/dd/yyyy text -- so nothing stored has to be rewritten.
    #>
    param([AllowNull()][object]$Value)
    $t = Get-PimUtcStamp $Value
    if ($null -eq $t) { return '' }
    return $t.ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-PimReviewTimeKey {
    <#
      PURE. YEAR-END-ORDER-1 (3.1.99): where one access review belongs in time, as a Get-PimTimeSortKey text: its own start, else
      its closing, else its due date. '' when none of the three can be read. -Found: then the moment the review job found it that
      way (noDateFoundUtc), so a review that started after that decides again.
    #>
    param([AllowNull()][object]$Review, [switch]$Found)
    if ($null -eq $Review) { return '' }
    foreach ($n in @('startedUtc', 'closedUtc', 'dueUtc') + $(if ($Found) { @('noDateFoundUtc') } else { @() })) {
        $v = if ($Review -is [System.Collections.IDictionary]) { if ($Review.Contains($n)) { $Review[$n] } else { $null } } elseif ($Review.PSObject.Properties[$n]) { $Review.PSObject.Properties[$n].Value } else { $null }
        $k = Get-PimTimeSortKey $v
        if ($k) { return $k }
    }
    return ''
}

function Get-PimUtcStamp {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)][AllowNull()][object]$Value)
    process {
        # A [datetime] (pwsh 7's ConvertFrom-Json turns every ISO stamp read back from pim.Settings into one, Kind=Local):
        # "$Value" would drop the zone and AssumeUniversal below would then read LOCAL time as UTC -- off by the host's UTC
        # offset (seen 2026-10-08 on the test VM: a 5-minute-old run read as in the future). Unspecified keeps the old reading.
        if ($Value -is [datetime]) {
            if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
            return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
        }
        $s = "$Value".Trim()
        if (-not $s) { return $null }
        $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
        $d = [datetime]::MinValue
        # 1. invariant -- what ToString('o') produces, and what almost every stamp is
        if ([datetime]::TryParse($s, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { return $d.ToUniversalTime() }
        # 2. current culture -- a value typed by an operator in their own locale
        if ([datetime]::TryParse($s, [System.Globalization.CultureInfo]::CurrentCulture, $styles, [ref]$d)) { return $d.ToUniversalTime() }
        # 3. the project's full locale-safe ladder, when the big module is loaded
        if (Get-Command Ensure-DateTime -ErrorAction SilentlyContinue) {
            try { $alt = Ensure-DateTime $s; if ($alt -is [datetime]) { return $alt.ToUniversalTime() } } catch { }
        }
        return $null
    }
}

function Get-PimConvergenceGraceMinutes {
    <# PURE. LITERAL. How long something may be missing in the tenant before it counts as a finding: the convergence check
       (Get-PimConvergenceVerdict) and a person Microsoft Entra ID does not know (PERSON-NOT-FOUND-1). The one place for this number. #>
    return 60
}

function Test-PimWithinConvergenceGrace {
    <# PURE. $true = first seen at -Since, and that is less than Get-PimConvergenceGraceMinutes ago. A -Since that cannot be read = $false. #>
    param([AllowNull()][object]$Since, [datetime]$NowUtc = [datetime]::UtcNow)
    $at = Get-PimUtcStamp $Since
    return ($null -ne $at -and ($NowUtc.ToUniversalTime() - $at).TotalMinutes -lt (Get-PimConvergenceGraceMinutes))
}

# ===========================================================================
# ADMIN-SEEN-1 -- the record of what PIM read about each admin account in Entra (on, off, not found) and when.
# One entry per account: object id, or 'name:<upn>' for an account Microsoft says is not there -> { upn; state; atUtc; by }.
# state = on | off | gone. by = 'read' (read from Entra), 'pim' (PIM switched it, and Microsoft accepted that) or
# 'outside' (off, and it was not PIM that did it). An id 'ad:<name>' = an account in the company's own Active Directory.
# These three functions are PURE. The record is for the Admin accounts page: nothing in the engine may use it for a decision.
# ===========================================================================
function ConvertFrom-PimAdminSeenRecord {
    # The stored record (JSON text, object or $null) -> its usable entries. An entry with an unknown state, no readable time or
    # a time that has not come yet is left out. Text that is no JSON THROWS.
    param([AllowNull()][object]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = $Value
    if ($o -is [string]) { $o = if ($o.Trim()) { $o | ConvertFrom-Json -ErrorAction Stop } else { $null } }
    if ($null -eq $o) { return }
    # objects, not pairs in an array: a record with ONE account would be unrolled into its two halves and read as empty
    $pairs = @(if ($o -is [System.Collections.IDictionary]) { foreach ($k in @($o.Keys)) { [pscustomobject]@{ key = "$k"; value = $o[$k] } } } else { foreach ($q in $o.PSObject.Properties) { [pscustomobject]@{ key = "$($q.Name)"; value = $q.Value } } })
    foreach ($p in $pairs) {
        $v = $p.value; if ($null -eq $v) { continue }
        ConvertTo-PimAdminSeenEntry -Id $(if ($p.key -like 'name:*') { '' } else { $p.key }) -Upn "$($v.upn)" -State "$($v.state)" -AtUtc $v.atUtc -By "$($v.by)" -NowUtc $NowUtc
    }
}

function ConvertTo-PimAdminSeenEntry {
    # One reading in its stored form, or nothing when it says nothing usable.
    param([string]$Id, [string]$Upn, [string]$State, [AllowNull()][object]$AtUtc, [string]$By, [datetime]$NowUtc = [datetime]::UtcNow)
    $u = $Upn.Trim().ToLowerInvariant(); $i = $Id.Trim().ToLowerInvariant(); $s = $State.Trim().ToLowerInvariant()
    if (-not $u -or @('on', 'off', 'gone') -notcontains $s) { return }
    $at = Get-PimUtcStamp $AtUtc
    if ($null -eq $at -or $at -gt $NowUtc.AddMinutes(10) -or $at -lt $NowUtc.AddDays(-180)) { return }
    if ($s -eq 'gone') { $i = '' } elseif (-not $i) { return }
    [pscustomobject]@{ id = $i; upn = $u; state = $s; atUtc = $at; by = $(if ($By -in 'pim', 'outside') { $By } else { 'read' }) }
}

function Merge-PimAdminSeen {
    # The stored record + new readings -> the record to store. The newest reading of an account wins, whoever saves last; and a
    # name belongs to the account that was read last, so one that is made again never carries the reading of the one before it.
    param([AllowNull()][object]$Stored, [object[]]$Readings = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @(ConvertFrom-PimAdminSeenRecord -Value $Stored -NowUtc $NowUtc)) { if ($e) { $all.Add($e) } }
    foreach ($r in @($Readings)) {
        if ($null -eq $r) { continue }
        $e = ConvertTo-PimAdminSeenEntry -Id "$($r.id)" -Upn "$($r.upn)" -State "$($r.state)" -AtUtc $r.atUtc -By "$($r.by)" -NowUtc $NowUtc
        if ($e) { $all.Add($e) }
    }
    $n = 0; $order = @($all.ToArray() | ForEach-Object { [pscustomobject]@{ e = $_; n = ($n++) } } | Sort-Object @{ Expression = { $_.e.atUtc.Ticks } }, @{ Expression = { $_.n } })
    $out = @{}; $byUpn = @{}
    foreach ($x in $order) {
        $e = $x.e; $k = if ($e.id) { $e.id } else { "name:$($e.upn)" }
        # an account of the company's own directory: what the worker read there says more than what Microsoft has under that name
        $was = if ($byUpn.ContainsKey($e.upn)) { "$($byUpn[$e.upn])" } else { '' }
        if ($was -like 'ad:*' -and $k -notlike 'ad:*' -and (Get-PimUtcStamp $out[$was].atUtc) -gt $e.atUtc.AddDays(-2)) { continue }
        if ($byUpn.ContainsKey($e.upn) -and $byUpn[$e.upn] -ne $k) { $out.Remove($byUpn[$e.upn]) }
        if ($out.ContainsKey($k) -and $out[$k].upn -ne $e.upn) { $byUpn.Remove($out[$k].upn) }
        $out[$k] = @{ upn = $e.upn; state = $e.state; atUtc = $e.atUtc.ToString('o'); by = $e.by }
        $byUpn[$e.upn] = $k
    }
    return $out
}

function ConvertTo-PimAdminSeenIndex {
    # The stored record -> UPN (lower case) -> its newest entry. No record = an empty index.
    param([AllowNull()][object]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    $ix = @{}
    foreach ($e in @(ConvertFrom-PimAdminSeenRecord -Value $Value -NowUtc $NowUtc)) {
        if ($e -and (-not $ix.ContainsKey($e.upn) -or $ix[$e.upn].atUtc -lt $e.atUtc)) { $ix[$e.upn] = $e }
    }
    return $ix
}

function Get-PimAdminSeenView {
    # What the page says about ONE account: { state = on | off | gone | unknown | unread; atUtc; by }.
    # unknown = nothing is recorded about it. unread = the record itself could not be read (-Index $null).
    param([AllowNull()][object]$Index, [string]$Upn)
    if ($null -eq $Index) { return [pscustomobject]@{ state = 'unread'; atUtc = ''; by = '' } }
    $k = $Upn.Trim().ToLowerInvariant()
    if (-not $k -or -not $Index.ContainsKey($k)) { return [pscustomobject]@{ state = 'unknown'; atUtc = ''; by = '' } }
    $e = $Index[$k]
    return [pscustomobject]@{ state = $e.state; atUtc = $e.atUtc.ToString("yyyy-MM-ddTHH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture); by = $e.by }
}

# ===========================================================================
# 🔴 71.23 -- AutoDisableDate: the ONE date column that disables an admin account.
#
# Operator, 2026-09-16: "flow 2 i need to have this field on the admin overview so i cna
# devine an AutoDisableDate (instead of OffboardDate). As we will not offboard but disable
# only for now. maybe i will add delete, but i dont feel comfortable with that for now".
#
# `OffboardDate` was the wrong name for what the column does now. "Offboard" reads as "remove
# the person", and the sweep behind it used to end in a DELETE. It no longer does (71.21): the
# sweep disables the account, revokes its sessions, removes its memberships and eligibilities,
# mails the notice -- and STOPS. `AutoDisableDate` says exactly that.
#
# MIGRATION -- how an existing row moves, and what is never guessed:
#   * READ: this resolver accepts BOTH names, so every row that exists today keeps working
#     with no migration step at all. AutoDisableDate wins when only it is set; OffboardDate
#     is read as legacy when only IT is set (and says so, so the surface can nudge a rename).
#   * STORE: the schema preflight (PIM-SchemaConformance.ps1) adds AutoDisableDate, copies
#     OffboardDate into it when AutoDisableDate is blank, and then drops OffboardDate. One
#     idempotent pass migrates a whole store, and afterwards the both-set state cannot arise
#     from the store at all.
#   * BOTH SET AND DIFFERENT -> the EARLIEST counts, and it is said (END-DATES-1, 2026-12-29). Until 3.1.120 such a row was
#     refused, and the access never ended. It is still named with both values (validator PIM-OFF-002, engine warning, page), so
#     that somebody clears the wrong one. One of the two that nobody can read: the other one counts.
#     Both set to the SAME value is not a conflict.
#
# Returns @{ value; source ('auto'|'legacy'|'none'); legacy; conflict; reason }.
if (-not (Get-Command ConvertTo-PimWallUtc -ErrorAction SilentlyContinue) -and $PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-DateExpression.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-DateExpression.ps1') }

function Get-PimCompanyZone {
    # END-OF-DAY-1. The time zone of the company: the setting the mails use (TimeZone). Not set = the clock of this machine (UTC in Azure), on which
    # the page shows an end date too. A name this machine does not know is said once, and then its own clock counts.
    $id = if (Get-Command Get-PimMailTimeZoneId -ErrorAction SilentlyContinue) { "$(Get-PimMailTimeZoneId)".Trim() } elseif ($global:PIM_NamingConventions -is [System.Collections.IDictionary]) { "$($global:PIM_NamingConventions['TimeZone'])".Trim() } else { '' }
    if (-not $id) { return [System.TimeZoneInfo]::Local }
    try { return [System.TimeZoneInfo]::FindSystemTimeZoneById($id) } catch {
        if ($global:PIM_ZoneNotKnown -ne $id) { $global:PIM_ZoneNotKnown = $id; Write-Warning "The time zone '$id' from the settings is not known on this machine. End dates are read on its own clock ($([System.TimeZoneInfo]::Local.Id))." }
        return [System.TimeZoneInfo]::Local
    }
}

function ConvertTo-PimEndDateUtc {
    # END-OF-DAY-1: THE one reading of an end date, for the page, the engine, the offboarding, the reminders and the company's own directory. An end date as
    # it stands on a line (a date, a date expression, or a moment) -> the moment in UTC at which the access is over, or $null when nobody can read it.
    # A date without a time counts until the end of that day in the company's time zone; with a time it is that time there; a moment with its own zone stays.
    # Give it the untouched cell (.raw): a moment that went through text has lost its zone.
    param([AllowNull()][object]$Value)
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return (ConvertTo-PimWallUtc -Wall $Value -Zone (Get-PimCompanyZone)) }; return $Value.ToUniversalTime() }
    $t = "$Value".Trim(); if (-not $t) { return $null }
    $zone = Get-PimCompanyZone
    try { return ([datetime](Resolve-PimDateExpression -Expression $t -EndZone $zone)).ToUniversalTime() } catch { }
    $d = Get-PimUtcStamp $t   # a date as somebody writes it in this country
    if ($null -eq $d) { return $null }
    if ($t -notmatch ':' -and $d -eq $d.Date) { return (ConvertTo-PimWallUtc -Wall $d.AddDays(1).AddSeconds(-1) -Zone $zone) }
    return $d
}

function Get-PimEndDateDay {
    # The last day of an end date as people read it (yyyy-MM-dd in the company's time zone); '' when there is none or nobody can read it.
    param([AllowNull()][object]$Value)
    $u = ConvertTo-PimEndDateUtc -Value $Value; if ($null -eq $u) { return '' }
    return [System.TimeZoneInfo]::ConvertTimeFromUtc($u, (Get-PimCompanyZone)).ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-PimAdminEndDateFault {
    # END-DATES-1. '' = the end date of this line is one clear date, or there is none. Else what is wrong with it, for the run, the page and the mail.
    param([AllowNull()][object]$Row)
    $p = Get-PimAdminAutoDisableDate -Row $Row
    if ("$($p.value)".Trim() -and $null -eq (ConvertTo-PimEndDateUtc -Value $p.raw)) { return "the end date '$($p.value)' can't be read, so the access does not end by itself. Write a date, for example 2026-09-30." }
    if ($p.conflict) { return $p.reason }
    return ''
}

function Get-PimAdminAutoDisableDate {
    [CmdletBinding()] param([AllowNull()][object]$Row)
    # 🪤 `raw` is the UNTOUCHED cell value, and it matters. pwsh 7's ConvertFrom-Json hands a date
    # over as a [datetime], and "$dt" renders it in the HOST's culture -- so a resolver that only
    # returned a string would silently turn an ISO-8601 stamp into '01-10-2026 08:00:00' on a
    # Danish box the moment it passed through here. Callers that WRITE the value on (the downlink
    # bundle) must use .raw; callers that compare or parse it use .value.
    $get = {
        param($name)
        if ($null -eq $Row) { return $null }
        if ($Row -is [System.Collections.IDictionary]) {
            foreach ($k in @($Row.Keys)) { if ("$k" -ieq $name) { return $Row[$k] } }
            return $null
        }
        $p = $Row.PSObject.Properties | Where-Object { "$($_.Name)" -ieq $name } | Select-Object -First 1
        if ($p) { return $p.Value }
        return $null
    }
    $newRaw = & $get 'AutoDisableDate'
    $oldRaw = & $get 'OffboardDate'
    $new = "$newRaw".Trim()
    $old = "$oldRaw".Trim()
    if ($new -and $old -and ($new -ne $old)) {
        $newAt = ConvertTo-PimEndDateUtc -Value $newRaw; $oldAt = ConvertTo-PimEndDateUtc -Value $oldRaw
        $useOld = ($null -ne $oldAt -and ($null -eq $newAt -or $oldAt -lt $newAt))
        return [pscustomobject]@{
            pair = (@($newRaw, $oldRaw | ForEach-Object { if ($_ -is [datetime]) { $_.ToUniversalTime().ToString('o') } else { "$_".Trim() } }) -join '|')   # these two dates, to remember what was said about them
            value = $(if ($useOld) { $old } else { $new }); raw = $(if ($useOld) { $oldRaw } else { $newRaw }); source = $(if ($useOld) { 'legacy' } else { 'auto' }); legacy = $true; conflict = $true
            reason = "this line has two different end dates: AutoDisableDate '$new' and OffboardDate '$old' (the old column). '$(if ($useOld) { $old } else { $new })' counts, the earliest one that can be read. Clear the wrong one."
        }
    }
    if ($new) { return [pscustomobject]@{ value = $new; raw = $newRaw; source = 'auto'; legacy = [bool]$old; conflict = $false; reason = '' } }
    if ($old) {
        return [pscustomobject]@{
            value = $old; raw = $oldRaw; source = 'legacy'; legacy = $true; conflict = $false
            reason = "read from the legacy column OffboardDate. Rename it to AutoDisableDate -- the sweep only disables the account (it never deletes an account)."
        }
    }
    return [pscustomobject]@{ value = ''; raw = ''; source = 'none'; legacy = $false; conflict = $false; reason = '' }
}
