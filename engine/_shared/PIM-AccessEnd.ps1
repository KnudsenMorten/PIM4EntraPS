<#
  PIM-AccessEnd.ps1 -- DENY-ENDS-ACCESS-1 (3.1.98, security): access whose extension a PERSON denied stays ended.

  THE FAULT: only the extension read the Deny. Microsoft ended the access on its date, the line still said Assign, the access was not
  in the tenant -- so the next run CREATED it again for a whole new period.

  THE RULE, only for an explicit Deny (a line with AutoExtend = No, or a blank one, is NOT judged here: see REQUIREMENTS):
    * after the denied end date the engine does not create that access again;
    * taken away BEFORE that date it is given again, but only until that date (a group owner: not at all);
    * it comes back only when a PERSON says so: "Give access again" on the page (who and when are kept), or the line was set to Remove /
      taken away after the Deny and a person made it again. Editing the line, a bulk edit, an import over it, an undo, a restored backup
      or PIM's own writes do not bring it back; PIM never gives a denied access back by itself;
    * seen live in the tenant past the denied date, the Deny is used up: it was for that one end.

  THE ENGINE'S OWN RECORD: pim.Settings 'AccessEndState' = { v; items = { <line key> = note } } -- ONLY denied ends, so a Deny still counts
  when the decision is gone, aged out, or a setting was restored (a configuration backup never holds or restores this name). Nothing here
  ages out. A note = @{ deniedUtc; by; reason; endDate; givenUtc; givenBy; spentUtc; heldUtc + who / what for the page }.
  Damaged or missing as a whole, it is made again from the decisions and the append-only audit trail. One damaged note holds one line.
  Nothing readable after three tries (the database does not answer): no time-limited access is created in that run, and the run says so.

  Free (both editions). ASCII only; Windows PowerShell 5.1 and 7.
#>
Set-StrictMode -Off

$script:PimAccessEndCache = $null
$script:PimAccessEndSeen  = @{}     # key -> @{ end; permanent }: live access this run evaluated (Get-PimAssignmentMaintenance)

function Get-PimAccessEndSettingName { 'AccessEndState' }
function Get-PimAccessEndScopes { <# PURE. The engine scopes whose access has an end date. #> @('EntraRoles', 'RolesAUs', 'EntraRolesDirect', 'AdminMembers', 'GroupMembers', 'AzRes', 'GroupOwners') }
function Test-PimAccessEndActive { <# PURE. Does this note still hold its line? #> param([AllowNull()]$Note) return [bool]($Note -and -not "$($Note.givenUtc)".Trim() -and -not "$($Note.spentUtc)".Trim()) }

function ConvertTo-PimAccessEndText {
    # PURE. A time as ISO UTC text: pwsh 7 hands a stored time back as [datetime], and its text would be another one.
    param([AllowNull()]$Value)
    $d = if ($null -ne $Value -and "$Value".Trim()) { Get-PimUtcStamp $Value } else { $null }
    if ($null -eq $d) { return '' }
    return $d.ToUniversalTime().ToString('o')
}

function ConvertTo-PimAccessEndNotes {
    <# PURE. The stored text -> @{ ok; notes }. ok = $false: the text as a whole cannot be read. A note without a readable Deny time or end date: bad = $true. #>
    param([AllowNull()][string]$Text)
    $out = @{ ok = $true; notes = @{} }
    if (-not "$Text".Trim()) { return $out }
    $v = $null; try { $v = $Text | ConvertFrom-Json } catch { $v = $null }
    $items = if ($null -ne $v) { Get-PimAutoExtendField $v 'items' } else { $null }
    if ($null -eq $items -or $items -is [string]) { $out.ok = $false; return $out }
    foreach ($p in @($items.PSObject.Properties)) {
        $n = @{ bad = $false }
        foreach ($f in 'by', 'reason', 'givenBy', 'principal', 'target', 'type', 'department', 'kind') { $n[$f] = "$(Get-PimAutoExtendField $p.Value $f)" }
        foreach ($f in 'deniedUtc', 'givenUtc', 'spentUtc', 'heldUtc') { $n[$f] = ConvertTo-PimAccessEndText (Get-PimAutoExtendField $p.Value $f) }
        $e = Get-PimAutoExtendField $p.Value 'endDate'; $n.endDate = $(if ($e -is [datetime]) { $e.ToString('yyyy-MM-dd') } else { "$e".Trim() })
        if (-not $n.deniedUtc -or $n.endDate -notmatch '^\d{4}-\d{2}-\d{2}$') { $n.bad = $true }
        $out.notes["$($p.Name)".ToLowerInvariant()] = $n
    }
    return $out
}

function Add-PimAccessEndDecision {
    <# PURE. One decision (deny | anything that lifts it) into -Notes, when it is newer than what the note says. #>
    param([Parameter(Mandatory)][hashtable]$Notes, [string]$Key, [string]$Decision, [AllowNull()]$Utc, [string]$By, [string]$Reason, [string]$EndDate, [AllowNull()]$About)
    $k = "$Key".Trim().ToLowerInvariant(); $t = ConvertTo-PimAccessEndText $Utc
    if (-not $k -or -not $t) { return }
    $old = $Notes[$k]
    if ($Decision -eq 'deny') {
        if ($old -and -not $old.bad -and $old.deniedUtc -ge $t) { return }
        if ($EndDate -notmatch '^\d{4}-\d{2}-\d{2}$') { return }
        $n = @{ bad = $false; deniedUtc = $t; by = $By; reason = $Reason; endDate = $EndDate; givenUtc = ''; givenBy = ''; spentUtc = ''; heldUtc = '' }
        foreach ($f in 'principal', 'target', 'type', 'department', 'kind') { $x = "$(Get-PimAutoExtendField $About $f)"; $n[$f] = $(if ($x) { $x } elseif ($old) { "$($old[$f])" } else { '' }) }
        $Notes[$k] = $n
    } elseif ($old -and (Test-PimAccessEndActive $old) -and $t -gt $old.deniedUtc) { $old.givenUtc = $t; $old.givenBy = $By }
}

function ConvertTo-PimAccessEndJson {
    # PURE. Sorted, so the same notes are the same text (an unchanged record is not written).
    param([hashtable]$Notes = @{})
    $items = [ordered]@{}
    foreach ($k in @($Notes.Keys | Sort-Object)) {
        $o = [ordered]@{}; foreach ($f in 'deniedUtc', 'endDate', 'by', 'reason', 'givenUtc', 'givenBy', 'spentUtc', 'heldUtc', 'kind', 'principal', 'target', 'type', 'department') { $o[$f] = "$($Notes[$k][$f])" }
        $items[$k] = $o
    }
    return (ConvertTo-Json -InputObject ([ordered]@{ v = 1; items = $items }) -Depth 5 -Compress)
}

function Read-PimAccessEndNotes {
    <# The notes as they are now: own record + decisions; the audit trail when one of the two is missing or damaged as a whole. THROWS when the store does not answer. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $raw = "$(Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimAccessEndSettingName))"
    $decRaw = "$(Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name 'AutoExtendDecisions')"
    $own = ConvertTo-PimAccessEndNotes $raw
    $notes = $own.notes
    $decObj = ConvertTo-PimAutoExtendObject $decRaw
    if (-not $raw.Trim() -or -not $own.ok -or ($decRaw.Trim() -and $null -eq $decObj)) {
        foreach ($e in @(Get-PimSqlAuditEvents -ConnectionString $ConnectionString -Top 5000 -Actions @('autoextend.deny', 'autoextend.approve', 'autoextend.clear', 'autoextend.give') | Where-Object { $_ -and "$($_.result)" -eq 'ok' } | Sort-Object { ConvertTo-PimAccessEndText $_.ts })) {
            $a = ConvertTo-PimAutoExtendObject $e.after
            Add-PimAccessEndDecision -Notes $notes -Key "$(if (Get-PimAutoExtendField $a 'key') { Get-PimAutoExtendField $a 'key' } else { $e.target })" -Decision ("$($e.action)" -replace '^autoextend\.', '') -Utc $e.ts -By "$(Get-PimAutoExtendField $a 'by')" -Reason "$(Get-PimAutoExtendField $a 'reason')" -EndDate "$(Get-PimAutoExtendField $a 'endDate')" -About $a
        }
    }
    $dec = ConvertTo-PimAutoExtendDecisions $decRaw
    foreach ($k in @($dec.Keys)) { $d = $dec[$k]; Add-PimAccessEndDecision -Notes $notes -Key $k -Decision $d.decision -Utc $d.utc -By $d.by -Reason $d.reason -EndDate $d.endDate -About $null }
    return @{ raw = $raw; notes = $notes }
}

function Get-PimAccessEndStore {
    <# @{ ok; notes; why } for this process (cached as long as the auto-extend context). Three tries. Without a store at all: ok, no notes. #>
    param([switch]$Refresh, [int[]]$WaitSeconds = @(1, 3))
    $c = $script:PimAccessEndCache
    if (-not $Refresh -and $c -and (([datetime]::UtcNow - $c.at).TotalSeconds -lt 120)) { return $c.st }
    $cs = Get-PimAccessEndConnection
    $st = @{ ok = $true; notes = @{}; why = ''; dirty = $false }
    if ($cs) {
        for ($i = 0; $true; $i++) {
            try { $r = Read-PimAccessEndNotes -ConnectionString $cs; $st.notes = $r.notes; $st.dirty = ((ConvertTo-PimAccessEndJson -Notes $r.notes) -cne $r.raw); $st.ok = $true; $st.why = ''; break }
            catch { $st.ok = $false; $st.why = "$($_.Exception.Message)"; if ($i -ge @($WaitSeconds).Count) { break }; Start-Sleep -Seconds $WaitSeconds[$i] }
        }
    }
    $script:PimAccessEndCache = @{ at = [datetime]::UtcNow; st = $st }
    return $st
}

function Get-PimAccessEndConnection {
    $cs = ''
    if ("$($global:PIM_SqlConnectionString)".Trim()) { $cs = "$($global:PIM_SqlConnectionString)" }
    elseif (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { try { $cs = "$(Get-PimSqlSettingsConnectionString)" } catch { $cs = '' } }
    if ($cs.Trim() -and (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue) -and (Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue) -and (Get-Command Get-PimSqlAuditEvents -ErrorAction SilentlyContinue)) { return $cs }
    return ''
}

function Save-PimAccessEndNotes {
    <# Reads the record again, adds -Patch (@{ key = @{ field = value } }) and writes it when it differs (compare-and-set). $false = not saved. THROWS when the store does not answer. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$Patch = @{})
    for ($i = 0; $i -lt 6; $i++) {
        $cur = Read-PimAccessEndNotes -ConnectionString $ConnectionString
        foreach ($k in @($Patch.Keys)) { if ($cur.notes[$k]) { foreach ($f in @($Patch[$k].Keys)) { $cur.notes[$k][$f] = $Patch[$k][$f] } } }
        $json = ConvertTo-PimAccessEndJson -Notes $cur.notes
        if ($json -ceq $cur.raw -or [int](Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimAccessEndSettingName) -NewValueJson $json -ExpectedValueJson $(if ($cur.raw) { $cur.raw } else { $null })) -ge 1) {
            $script:PimAccessEndCache = @{ at = [datetime]::UtcNow; st = @{ ok = $true; notes = $cur.notes; why = ''; dirty = $false } }
            return $true
        }
        Start-Sleep -Milliseconds (40 * ($i + 1))
    }
    return $false
}

function Find-PimAccessEndNewLine {
    <#
      Was the line set to Remove (or taken away) after the Deny, and then made again by a PERSON? From the append-only change journal.
      Returns @{ by; utc } or $null. THROWS when the journal cannot be read. -Owner: the line is a group definition and the access is this
      owner's: "there" = the name is in its Owners.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Refs = @(), [Parameter(Mandatory)][string]$DeniedUtc, [string]$Owner = '')
    $want = @($Refs | Where-Object { $_ -and "$($_.entity)" -and "$($_.key)" } | ForEach-Object { [ordered]@{ e = "$($_.entity)"; k = "$($_.key)" } })
    if (-not $want.Count) { return $null }
    $rows = @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $want -Compress -Depth 3); t = (Get-PimUtcStamp $DeniedUtc).ToUniversalTime() } -Sql @"
SELECT c.Id, c.CommittedUtc, c.InitiatedBy, c.Source, c.AfterJson FROM pim.CommitJournal c
JOIN OPENJSON(@j) WITH (e NVARCHAR(100) '$.e', k NVARCHAR(400) '$.k') w ON c.Entity = w.e AND c.[Key] = w.k
WHERE c.CommittedUtc > @t ORDER BY c.Id
"@)
    $gone = $false
    foreach ($r in $rows) {
        $a = ConvertTo-PimAutoExtendObject "$($r.AfterJson)"
        $there = ($null -ne $a)
        if ($there -and $Owner) { $there = (@("$(Get-PimAutoExtendField $a 'Owners')" -split '[|;,\s]+' | Where-Object { $_ -ieq $Owner }).Count -gt 0) }
        elseif ($there) { $there = ("$(Get-PimAutoExtendField $a 'Action')".Trim() -ine 'Remove') }
        if (-not $there) { $gone = $true; continue }
        if ($gone -and "$($r.Source)".Trim() -in @('gui', 'owner', 'queue')) { return @{ by = "$($r.InitiatedBy)"; utc = (ConvertTo-PimAccessEndText $r.CommittedUtc) } }
        $gone = $false   # put back by a restore, an undo or PIM itself: that is not a person's new line
    }
    return $null
}

# ---- P2-LICENCE-1 (3.1.121): the end dates, for when the company's Entra ID P2 licence was away and is back ----
# pim.Settings 'AccessEndsKnown' = { v; gaps = { <scope> = since }; ends = { <line key> = end } }, PIM Manager's own record. ends = the end of each
# time-limited access as it was last seen. gaps = the scopes Microsoft refused because the licence is missing. In the first runs after that, what
# is given again ends when it ended before, and access that lost its end at Microsoft gets it back.
$script:PimKnownEnds = $null; $script:PimKnownEndsScope = ''; $script:PimEndsPutBack = @{}

function Read-PimKnownEnds {
    <# @{ raw; gaps; ends }. THROWS when the store does not answer. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $raw = "$(Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name 'AccessEndsKnown')"; $o = ConvertTo-PimAutoExtendObject $raw
    $out = @{ raw = $raw; gaps = @{}; ends = @{} }
    foreach ($part in 'gaps', 'ends') {
        $v = Get-PimAutoExtendField $o $part
        if ($null -ne $v -and $v -isnot [string]) { foreach ($p in @($v.PSObject.Properties)) { $t = ConvertTo-PimAccessEndText $p.Value; if ($t) { $out[$part]["$($p.Name)"] = $t } } }
    }
    return $out
}

function Get-PimKnownEnds {
    <# The record for this process, read at most every two minutes. Not readable: no gap is known in this run, and the log says so. #>
    if ($script:PimKnownEnds -and ([datetime]::UtcNow - $script:PimKnownEnds.at).TotalSeconds -lt 120) { return $script:PimKnownEnds.rec }
    $rec = @{ raw = ''; gaps = @{}; ends = @{} }; $cs = Get-PimAccessEndConnection
    if ($cs) { try { $rec = Read-PimKnownEnds -ConnectionString $cs } catch { Write-Warning "[auto-extend] the record of end dates could not be read ($($_.Exception.Message)) -- the next run reads it again." } }
    $script:PimKnownEnds = @{ at = [datetime]::UtcNow; rec = $rec }
    return $rec
}

function Save-PimKnownEnds {
    <# Reads the record again, lets -Change { param($rec) } change it and writes it when it differs. Never throws: the next run saves it. #>
    param([Parameter(Mandatory)][scriptblock]$Change)
    $script:PimKnownEnds = $null; $cs = Get-PimAccessEndConnection; if (-not $cs) { return }
    try {
        for ($i = 0; $i -lt 6; $i++) {
            $rec = Read-PimKnownEnds -ConnectionString $cs; & $Change $rec
            $o = [ordered]@{ v = 1; gaps = [ordered]@{}; ends = [ordered]@{} }
            foreach ($part in 'gaps', 'ends') { foreach ($k in @($rec[$part].Keys | Sort-Object)) { $o[$part][$k] = $rec[$part][$k] } }
            $json = ConvertTo-Json -InputObject $o -Depth 4 -Compress
            if ($json -ceq $rec.raw -or (-not $rec.raw -and -not $rec.gaps.Count -and -not $rec.ends.Count)) { return }
            if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $cs -Name 'AccessEndsKnown' -NewValueJson $json -ExpectedValueJson $(if ($rec.raw) { $rec.raw } else { $null })) -ge 1) { return }
            Start-Sleep -Milliseconds (40 * ($i + 1))
        }
        Write-Warning '[auto-extend] the record of end dates changed under every attempt -- the next run saves it.'
    } catch { Write-Warning "[auto-extend] the record of end dates was not saved (the next run saves it): $($_.Exception.Message)" }
}

function Start-PimKnownEnds { <# A pass over -Scope starts. #> param([string]$Scope) $script:PimKnownEndsScope = $Scope; $script:PimEndsPutBack = @{} }

function Save-PimLicenceGap {
    <# Microsoft refused this scope because the Entra ID P2 licence is missing: from now on until it is back. #>
    param([Parameter(Mandatory)][string]$Scope)
    if ($Scope -notin (Get-PimAccessEndScopes)) { return }
    if ((Get-PimKnownEnds).gaps[$Scope]) { return }
    $since = [datetime]::UtcNow.ToString('o')
    Save-PimKnownEnds -Change { param($rec) if (-not $rec.gaps[$Scope]) { $rec.gaps[$Scope] = $since } }
}

function Get-PimEndFromBeforeGap {
    <# The end this access had before the licence went, while that gap is not worked off yet; else $null. #>
    param([Parameter(Mandatory)][string]$Key)
    if (-not $script:PimKnownEndsScope) { return $null }
    $rec = Get-PimKnownEnds
    if (-not $rec.gaps[$script:PimKnownEndsScope] -or -not $rec.ends[$Key]) { return $null }
    return (Get-PimUtcStamp $rec.ends[$Key]).ToUniversalTime()
}

function Get-PimDaysToOldEnd { <# PURE. Whole days until -EndUtc, never beyond it; 0 = it has passed (or is less than a day away). #> param([datetime]$EndUtc, [datetime]$NowUtc) return [int][math]::Max(0, [math]::Floor(($EndUtc - $NowUtc.ToUniversalTime()).TotalDays)) }

function Complete-PimKnownEnds {
    <#
      Called with what this run saw live and is about to give. Keeps the ends for later. After a gap: what is given again gets the end it had, and the
      text for the page. The gap is over when a full look finds nothing to put back any more. Returns @{ create; said }.
    #>
    param([Parameter(Mandatory)][string]$Scope, [object[]]$Create = @(), [hashtable]$Seen = @{}, [switch]$WhatIf, [switch]$Partial, [datetime]$NowUtc = [datetime]::UtcNow)
    $rec = Get-PimKnownEnds; $gap = [bool]$rec.gaps[$Scope]; $old = 0; $said = ''; $out = @($Create)
    if ($gap -and $Scope -ne 'GroupOwners') {
        $out = @(foreach ($i in $out) {
            if (-not $i) { continue }
            $end = if ((Get-PimAssignmentIntent -Row $i.desired).permanent) { $null } else { Get-PimEndFromBeforeGap -Key (Get-PimAutoExtendRowKey -Row $i.desired).ToLowerInvariant() }
            $left = if ($end) { Get-PimDaysToOldEnd -EndUtc $end -NowUtc $NowUtc } else { 0 }
            if ($left -lt 1 -or $left -ge (Get-PimAssignmentIntent -Row $i.desired).days) { $i; continue }
            $d = $i.desired | Select-Object *; $d | Add-Member -NotePropertyName NumOfDaysWhenExpire -NotePropertyValue "$left" -Force
            $c = $i | Select-Object *; $c.desired = $d; $old++; $c
        })
    }
    $back = $script:PimEndsPutBack.Count
    if ($gap -and ($out.Count -or $back)) { $said = "the Microsoft Entra ID P2 licence is back: $($out.Count) missing access(es) are given again$(if ($old) { " ($old of them until the end date they had)" }) and $back end date(s) are put back" }
    if (-not $WhatIf) {
        $done = $gap -and -not $Partial -and -not $old -and -not $back; $seenNow = @{}; foreach ($k in @($Seen.Keys)) { $seenNow[$k] = $Seen[$k] }
        $changed = $done -or @($seenNow.Keys | Where-Object { $s = $seenNow[$_]; if ($s.permanent) { $rec.ends[$_] -and (-not $gap -or $done) } else { $rec.ends[$_] -ne (ConvertTo-PimAccessEndText $s.end) } }).Count
        if ($changed) {
            Save-PimKnownEnds -Change { param($r)
                if ($done) { $r.gaps.Remove($Scope) }
                foreach ($k in @($seenNow.Keys)) { if (-not $seenNow[$k].permanent) { $r.ends[$k] = ConvertTo-PimAccessEndText $seenNow[$k].end } elseif (-not $gap -or $done) { $r.ends.Remove($k) } }
                if (-not $r.gaps.Count) { foreach ($k in @($r.ends.Keys)) { if ((Get-PimUtcStamp $r.ends[$k]) -lt $NowUtc.ToUniversalTime()) { $r.ends.Remove($k) } } }
            }
        }
    }
    return @{ create = $out; said = $said }
}

function Split-PimAccessEndCreates {
    <#
      Called by the engine between the diff and the writes, for the scopes whose access has an end date. Takes out of -Create (and, for a
      group owner, -Update) what a person's Deny has ended. Returns @{ create; update; held = @(@{ item; reason }); unreadable }.
    #>
    param([Parameter(Mandatory)][string]$Scope, [string]$Entity = '', [object[]]$Create = @(), [object[]]$Update = @(), [switch]$WhatIf, [switch]$Partial, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{ create = @($Create); update = @($Update); held = @(); unreadable = ''; licenceBack = '' }
    if ($Scope -notin (Get-PimAccessEndScopes)) { return $out }
    $now = $NowUtc.ToUniversalTime(); $today = $now.ToString('yyyy-MM-dd'); $patch = @{}
    $st = Get-PimAccessEndStore
    $cs = Get-PimAccessEndConnection
    # live past the denied date: that Deny is used up
    foreach ($k in @($script:PimAccessEndSeen.Keys)) {
        $n = $st.notes[$k]; $s = $script:PimAccessEndSeen[$k]
        if ($n -and -not $n.bad -and (Test-PimAccessEndActive $n) -and ($s.permanent -or $s.end.ToString('yyyy-MM-dd') -gt ([datetime]::ParseExact($n.endDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)).AddDays(1).ToString('yyyy-MM-dd'))) { $n.spentUtc = $now.ToString('o'); $patch[$k] = @{ spentUtc = $n.spentUtc } }
    }
    $seen = $script:PimAccessEndSeen; $script:PimAccessEndSeen = @{}; $script:__aeOutlook = $null
    $held = [System.Collections.Generic.List[object]]::new()
    $judge = { param($item)
        $d = $item.desired; $owner = ''
        if ($Scope -eq 'GroupOwners') {
            if ((Get-PimGroupOwnerMode -Desired $d -Live $(if ($item.PSObject.Properties['live']) { $item.live } else { $null }) -EligibleOn (Test-PimGroupOwnersEligibleEnabled)) -ne 'eligible') { return $item }
            $row = New-PimGroupOwnerMaintenanceRow -Desired $d -Days (Get-PimGroupOwnerEligibleDays); $owner = "$($row.UserPrincipalName)"
        } else { $row = $d }
        $hold = { param($why) $held.Add(@{ item = $item; reason = $why }); return $null }
        $k = (Get-PimAutoExtendRowKey -Row $row).ToLowerInvariant()
        if (-not $st.ok) { if ((Get-PimAssignmentIntent -Row $row).permanent) { return $item }; return (& $hold 'the decisions about ended access could not be read, so time-limited access is not given in this run') }
        $n = $st.notes[$k]
        if (-not $n) { return $item }
        if ($n.bad) { return (& $hold 'the decision about this access could not be read, so it is not given: press Deny or Give access again for it') }
        if (-not (Test-PimAccessEndActive $n)) { return $item }
        $end = [datetime]::ParseExact($n.endDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        # the last list of upcoming ends (kept by older versions too) knows it alive past that date: that Deny was for an earlier end
        if ($null -eq $script:__aeOutlook) { $script:__aeOutlook = @{}; if ($cs) { try { foreach ($o in @(Get-PimAutoExtendField (ConvertTo-PimAutoExtendObject (Get-PimSqlSettingRaw -ConnectionString $cs -Name 'AutoExtendOutlook')) 'items')) { if ($o) { $script:__aeOutlook["$(Get-PimAutoExtendField $o 'key')".ToLowerInvariant()] = "$(Get-PimAutoExtendField $o 'endDate')" } } } catch { } } }
        if ("$($script:__aeOutlook[$k])" -gt $end.AddDays(1).ToString('yyyy-MM-dd')) { $n.spentUtc = $now.ToString('o'); $patch[$k] = @{ spentUtc = $n.spentUtc }; return $item }
        if ((Resolve-PimAutoExtendDecision -Row $row -EndUtc $end).source -eq 'review-keep') { return $item }   # an access review that keeps the person wins over a Deny, as for the extension
        if ($cs) {
            $refs = @(Get-PimEngineItemStoreRefs -Entity $Entity -Row $d); if ($owner) { $refs = @(Get-PimEngineItemDerivedOrigins -Row $d) }
            try { $new = Find-PimAccessEndNewLine -ConnectionString $cs -Refs $refs -DeniedUtc $n.deniedUtc -Owner $owner }
            catch { $out.unreadable = "$($_.Exception.Message)"; return (& $hold "denied by $($n.by); whether the line was made again since could not be read, so it is not given in this run") }
            if ($new) { $n.givenUtc = $new.utc; $n.givenBy = $new.by; $patch[$k] = @{ givenUtc = $new.utc; givenBy = $new.by }; return $item }
        }
        if ($n.endDate -gt $today -and -not $owner) {
            # taken away before its date: given back, until that date and not a day longer
            $c = $d | Select-Object *; $c | Add-Member -NotePropertyName NumOfDaysWhenExpire -NotePropertyValue "$([int]($end - [datetime]::ParseExact($today, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)).TotalDays)" -Force
            $c | Add-Member -NotePropertyName Permanent -NotePropertyValue 'FALSE' -Force
            $i2 = $item | Select-Object *; $i2.desired = $c; return $i2
        }
        if (-not $n.heldUtc -or ($now - (Get-PimUtcStamp $n.heldUtc)).TotalHours -ge 20) {
            $lab = Get-PimAutoExtendRowLabel -Row $row
            $p = @{ heldUtc = $now.ToString('o'); kind = $lab.kind; type = $lab.type; principal = $(if ($owner) { $owner } else { $lab.principal }); target = $(if ($owner) { "owner of $($d.GroupName)" } else { $lab.target }); department = "$(Get-PimAutoExtendRowDepartment -Row $row -Context (Get-PimAutoExtendContext))" }
            foreach ($f in @($p.Keys)) { $n[$f] = $p[$f] }; if ($patch[$k]) { foreach ($f in @($p.Keys)) { $patch[$k][$f] = $p[$f] } } else { $patch[$k] = $p }
        }
        return (& $hold "ended on $($n.endDate), denied by $($n.by)") }
    $out.create = @(foreach ($c in @($Create)) { if ($c) { $x = & $judge $c; if ($null -ne $x) { $x } } })
    if ($Scope -eq 'GroupOwners') { $out.update = @(foreach ($u in @($Update)) { if ($u) { if ($u.live -and $u.live.PSObject.Properties['eligible'] -and $u.live.eligible) { $u } else { $x = & $judge $u; if ($null -ne $x) { $x } } } }) }
    $out.held = $held.ToArray()
    $known = Complete-PimKnownEnds -Scope $Scope -Create @($out.create) -Seen $seen -WhatIf:$WhatIf -Partial:$Partial -NowUtc $now   # P2-LICENCE-1
    $out.create = @($known.create); $out.licenceBack = $known.said
    if (-not $st.ok) { $out.unreadable = $(if ($out.held.Count) { $st.why } else { '' }) }
    elseif ($cs -and -not $WhatIf -and ($patch.Count -or $st.dirty)) {
        try { if (-not (Save-PimAccessEndNotes -ConnectionString $cs -Patch $patch)) { Write-Warning '[auto-extend] the record of denied access changed under every attempt -- the next run saves it.' } }
        catch { Write-Warning "[auto-extend] the record of denied access was not saved (the next run saves it): $($_.Exception.Message)" }
    }
    return $out
}

function Get-PimAccessEndedList {
    <# PURE. What the page and the report show: access a Deny has ended and a line still asks for (seen by the engine in the last 3 days). -Departments (lower case) limits it; empty = all. #>
    param([hashtable]$Notes = @{}, [string[]]$Departments = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    # an administrator's "every department" passes no list -- or $null, and @($null).Count is 1: only real names limit it
    $want = @(@($Departments) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    return @(foreach ($k in @($Notes.Keys | Sort-Object)) {
        $n = $Notes[$k]
        if ($n.bad -or -not (Test-PimAccessEndActive $n) -or -not $n.heldUtc -or ($NowUtc.ToUniversalTime() - (Get-PimUtcStamp $n.heldUtc)).TotalDays -gt 3) { continue }
        if ($want.Count -and "$($n.department)".Trim().ToLowerInvariant() -notin $want) { continue }
        [pscustomobject][ordered]@{ key = $k; kind = $n.kind; principal = $n.principal; target = $n.target; type = $n.type; department = $n.department; endDate = $n.endDate; deniedBy = $n.by; reason = $n.reason }
    })
}
