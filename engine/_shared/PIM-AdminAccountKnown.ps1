#Requires -Version 5.1
<#
  PIM-AdminAccountKnown.ps1 -- what PIM Manager knows about the account behind each admin line: WHICH account it is (its id) and WHO switched it
  off. One record for every run and for the page (pim.Settings 'AdminAccountKnown'), so one rule holds on every road:

    ADMIN-OFF-BY-HAND-1 (owner 2026-12-29: "Yes, leave it off"): an account that somebody switched off outside PIM Manager stays off, also when
      its line says Enabled, until a SuperAdmin presses "Switch on again" or the line is set to Disabled first. An account PIM Manager
      switched off itself comes on again when its line is set back to Enabled.
    ADMIN-SAME-NAME-1: a sign-in name that now belongs to another account gives that account nothing by itself.
    HYBRID-LEAVER-1 / HYBRID-PASSWORD-1: the same record for the accounts in the company's own Active Directory (key 'ad:<account name>').
    WORKER-OWN-LIST-1: these stand in a record of their own (pim.Settings 'AdminAccountKnownAd') from the first time the server worker saves them the
      new way. That record says something about 'ad:' accounts only: whatever else stands in it is not read. Per account the entry with the newer time
      counts, of the two records: an earlier version writes the shared one only, before the update and after a way back. The engine keeps the shared
      one equal (Sync-PimAdminKnownShared), so an earlier version finds what is known now.

    END-DATES-1: what was said about the end date of a line, and when (key 'end:<name of the line>'): { upn; pair; dateFault; seenUtc; endsUtc; noMail; said }.

  An entry: { id; on = on|off|''; by = pim|outside|''; utc; wants; askUtc; askBy; otherId; said; pw = owed|'' ; upn, at = last change (own directory only) }.
  In the worker's own record also { gone = yes; at }: no line has that name any more, and the shared record still has it.
  Not readable = nothing is switched on and nothing is given, and the run says so. No store wired at all (a plan on a desk) = no record.
#>

function Get-PimAdminKnownCs {
    if (Get-Command Get-PimAdminLifecycleStoreCs -ErrorAction SilentlyContinue) { $v = "$(Get-PimAdminLifecycleStoreCs)".Trim(); if ($v) { return $v } }
    foreach ($v in $global:PIM_EngineSqlCs, $global:PIM_SqlConnectionString) { if ("$v".Trim()) { return "$v".Trim() } }
    if (Get-Command Get-PimManagerStoreCs -ErrorAction SilentlyContinue) { try { return "$(Get-PimManagerStoreCs)".Trim() } catch { } }
    return ''
}

function ConvertFrom-PimAdminKnownText {
    # PURE. The stored text -> key -> entry (a hashtable of texts). Text that is no JSON throws.
    param([AllowNull()][object]$Text)
    $out = @{}
    $o = if ($Text -is [string]) { if ($Text.Trim()) { $Text | ConvertFrom-Json -ErrorAction Stop } else { $null } } else { $Text }
    if ($null -eq $o) { return $out }
    foreach ($p in $o.PSObject.Properties) {
        $e = @{}
        if ($null -ne $p.Value) { foreach ($q in $p.Value.PSObject.Properties) { $e[$q.Name] = if ($q.Value -is [datetime]) { $q.Value.ToUniversalTime().ToString('o') } else { "$($q.Value)" } } }
        $out[$p.Name.ToLowerInvariant()] = $e
    }
    return $out
}

function Get-PimAdminKnownPart { <# PURE. Which part of the record an entry belongs to: ad (the company's own directory) or cloud (Entra, and the end dates). #> param([string]$Key) if ("$Key" -like 'ad:*') { 'ad' } else { 'cloud' } }

function Get-PimAdminKnownTime {
    # PURE. The newest time in an entry (changed, switched, asked), in ticks; 0 = none. A time more than an hour ahead is none.
    param([AllowNull()][hashtable]$Entry, [datetime]$NowUtc = [datetime]::UtcNow)
    $t = 0L; if (-not $Entry) { return $t }
    foreach ($f in 'at', 'utc', 'askUtc') {
        $d = [datetimeoffset]::MinValue
        if ("$($Entry[$f])" -and [datetimeoffset]::TryParse("$($Entry[$f])", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d) -and $d.UtcDateTime -le $NowUtc.ToUniversalTime().AddHours(1) -and $d.UtcTicks -gt $t) { $t = $d.UtcTicks }
    }
    return $t
}

function Select-PimAdminKnownEntry {
    <#
      PURE. Two entries about one account -> the one that counts: the newer by its own time; one without a time never before one with a time. The same time,
      or no time in both: the one that leaves the account as it is -- "somebody switched it off" before "on" before the rest -- else the first.
    #>
    param([AllowNull()][hashtable]$One, [AllowNull()][hashtable]$Two, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $One) { return $Two }; if (-not $Two) { return $One }
    $a = Get-PimAdminKnownTime -Entry $One -NowUtc $NowUtc; $b = Get-PimAdminKnownTime -Entry $Two -NowUtc $NowUtc
    if ($a -ne $b) { return $(if ($a -gt $b) { $One } else { $Two }) }
    $rank = { param($e) if ($e['on'] -eq 'off' -and $e['by'] -eq 'outside') { 2 } elseif ($e['on'] -eq 'on') { 1 } else { 0 } }
    return $(if ((& $rank $Two) -gt (& $rank $One)) { $Two } else { $One })
}

function Join-PimAdminKnown {
    # PURE. The two stored texts -> one map: from the worker's own record only the 'ad:' entries, and per account the one that counts (Select-PimAdminKnownEntry).
    param([AllowNull()][object]$Shared, [AllowNull()][object]$Own, [datetime]$NowUtc = [datetime]::UtcNow)
    $map = ConvertFrom-PimAdminKnownText -Text $Shared
    if (-not "$Own".Trim()) { return $map }
    $o = ConvertFrom-PimAdminKnownText -Text $Own
    foreach ($k in @($o.Keys)) { if ((Get-PimAdminKnownPart $k) -eq 'ad') { $map[$k] = Select-PimAdminKnownEntry -One $o[$k] -Two $map[$k] -NowUtc $NowUtc } }
    foreach ($k in @($map.Keys)) { if ($map[$k]['gone'] -and (Get-PimAdminKnownPart $k) -eq 'ad') { $map.Remove($k) } }
    return $map
}

function Get-PimAdminKnown {
    # The record: @{ wired; ok; map; raw; rawAd; reason }. wired = there is a store at all. ok = $false: it could not be read.
    param([string]$ConnectionString = '')
    $cs = if ($ConnectionString) { $ConnectionString } else { Get-PimAdminKnownCs }
    if (-not $cs -or -not (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ wired = $false; ok = $true; map = @{}; raw = $null; rawAd = $null; reason = '' } }
    try {
        $raw = Get-PimSqlSettingRaw -ConnectionString $cs -Name 'AdminAccountKnown'; $rawAd = Get-PimSqlSettingRaw -ConnectionString $cs -Name 'AdminAccountKnownAd'
        return [pscustomobject]@{ wired = $true; ok = $true; map = (Join-PimAdminKnown -Shared $raw -Own $rawAd); raw = $raw; rawAd = $rawAd; reason = '' }
    } catch { return [pscustomobject]@{ wired = $true; ok = $false; map = @{}; raw = $null; rawAd = $null; reason = "what PIM Manager knows about the admin accounts could not be read: $($_.Exception.Message)" } }
}

function Edit-PimAdminKnown {
    # Change the record: -Change { param($Map) } changes the map it gets. Several runs and the page write it, so it is read again when another one
    # was first. $true = saved, or there was nothing to save. Never throws.
    # -Part: only the entries of that part are saved (Get-PimAdminKnownPart); the map has them all.
    # -Change sees the names of this function too: no $k here, the callers' account stands in a $k of their own.
    param([Parameter(Mandatory)][scriptblock]$Change, [string]$ConnectionString = '', [ValidateSet('cloud', 'ad')][string]$Part = 'cloud')
    $cs = if ($ConnectionString) { $ConnectionString } else { Get-PimAdminKnownCs }
    $global:PIM_AdminEndNotes = $null
    $flat = { param($m, $only) $s = [ordered]@{}; foreach ($k in @($m.Keys | Where-Object { -not $only -or (Get-PimAdminKnownPart $_) -eq $only } | Sort-Object)) { $e = [ordered]@{}; foreach ($f in @($m[$k].Keys | Sort-Object)) { if ("$($m[$k][$f])") { $e[$f] = "$($m[$k][$f])" } }; $s[$k] = $e }; ConvertTo-Json -InputObject $s -Depth 4 -Compress }
    try {
        foreach ($try in 1..6) {
            $now = Get-PimAdminKnown -ConnectionString $cs
            if (-not $now.wired) { return $true }
            if (-not $now.ok) { throw $now.reason }
            $before = & $flat $now.map $Part
            $each = @{}; if ($Part -eq 'ad') { foreach ($name in @($now.map.Keys)) { $each[$name] = & $flat @{ $name = $now.map[$name] } } }
            [void](& $Change $now.map)
            $after = & $flat $now.map $Part
            if ($after -ceq $before) { return $true }
            if ($Part -eq 'ad') { foreach ($name in @($now.map.Keys)) { if ((Get-PimAdminKnownPart $name) -eq 'ad' -and "$($each[$name])" -cne (& $flat @{ $name = $now.map[$name] })) { $now.map[$name]['at'] = [datetime]::UtcNow.ToString('o') } } }
            # the 'ad:' entries go to their own record: the worker when it goes the new way, every other process where that record is there
            $worker = (Get-Command Test-PimSqlWorkerProcess -ErrorAction SilentlyContinue) -and (Test-PimSqlWorkerProcess)
            if ($Part -eq 'ad' -and $(if ($worker) { Test-PimWorkerOwnRecords -ConnectionString $cs } else { "$($now.rawAd)".Trim() })) {
                # what the shared record still has and the map has no more is noted as gone, else it would come back from there
                $had = ConvertFrom-PimAdminKnownText -Text $now.rawAd; $was = ConvertFrom-PimAdminKnownText -Text $now.raw
                foreach ($name in @($was.Keys)) { if ((Get-PimAdminKnownPart $name) -eq 'ad' -and -not $now.map.ContainsKey($name)) { $now.map[$name] = $(if ($had[$name] -and $had[$name]['gone']) { $had[$name] } else { @{ gone = 'yes'; at = [datetime]::UtcNow.ToString('o') } }) } }
                if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $cs -Name 'AdminAccountKnownAd' -NewValueJson (& $flat $now.map 'ad') -ExpectedValueJson $now.rawAd)) { return $true }
                continue
            }
            $both = ConvertFrom-PimAdminKnownText -Text $now.raw   # the other part of the shared record stays as it is stored
            foreach ($name in @($both.Keys)) { if ((Get-PimAdminKnownPart $name) -eq $Part) { $both.Remove($name) } }
            foreach ($name in @($now.map.Keys)) { if ((Get-PimAdminKnownPart $name) -eq $Part) { $both[$name] = $now.map[$name] } }
            if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $cs -Name 'AdminAccountKnown' -NewValueJson (& $flat $both '') -ExpectedValueJson $now.raw)) { return $true }
        }
        throw 'other runs saved at the same time'
    } catch { Write-Warning "  [admins] what PIM Manager knows about the admin accounts was not saved: $($_.Exception.Message)"; return $false }
}

function Sync-PimAdminKnownShared {
    <#
      The engine, at its tick: the 'ad:' entries of the shared record become what counts now (Join-PimAdminKnown), so an earlier version that comes back
      knows who switched an account off. $true = it wrote. NEVER throws; no record of the worker = nothing to do.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $now = Get-PimAdminKnown -ConnectionString $ConnectionString
        if (-not $now.ok -or -not "$($now.rawAd)".Trim()) { return $false }
        $text = { param($m) $s = [ordered]@{}; foreach ($k in @($m.Keys | Sort-Object)) { $e = [ordered]@{}; foreach ($f in @($m[$k].Keys | Sort-Object)) { if ("$($m[$k][$f])") { $e[$f] = "$($m[$k][$f])" } }; $s[$k] = $e }; ConvertTo-Json -InputObject $s -Depth 4 -Compress }
        $new = & $text $now.map
        if ($new -ceq (& $text (ConvertFrom-PimAdminKnownText -Text $now.raw))) { return $false }
        return [bool][int](Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name 'AdminAccountKnown' -NewValueJson $new -ExpectedValueJson $now.raw)
    } catch { Write-Warning "  [admins] what is known about the accounts in the own directory was not kept for an earlier version: $($_.Exception.Message)"; return $false }
}

function Set-PimAdminKnownState {
    # PIM Manager itself switched this account on or off, or made it: from now on that is what is known, also about which account it is.
    param([Parameter(Mandatory)][string]$Key, [string]$Id = '', [ValidateSet('on', 'off')][string]$State, [string]$By = 'pim', [hashtable]$Also = @{})
    $k = $Key.Trim().ToLowerInvariant(); if (-not $k) { return $false }
    return (Edit-PimAdminKnown -Part (Get-PimAdminKnownPart $k) -Change {
            param($m)
            if (-not $m.ContainsKey($k)) { $m[$k] = @{} }
            $e = $m[$k]
            if ($Id) { $e['id'] = $Id; $e['otherId'] = '' }
            if ($e['on'] -ne $State -or $e['by'] -ne $By) { $e['on'] = $State; $e['by'] = $By; $e['utc'] = [datetime]::UtcNow.ToString('o'); $e['said'] = '' }
            if ($State -eq 'on') { $e['askUtc'] = ''; $e['askBy'] = '' }
            foreach ($f in $Also.Keys) { $e[$f] = "$($Also[$f])" }
        })
}

function Test-PimAdminKnownOther {
    <#
      ADMIN-SAME-NAME-1. '' = this account is the one PIM Manager knows under this sign-in name, or nothing is known about the name yet (then it is
      remembered). Else why it gets nothing: the name belongs to another account now. An account PIM Manager made itself is always the right one.
    #>
    param([string]$Upn, [string]$Id)
    $k = "$Upn".Trim().ToLowerInvariant(); $i = "$Id".Trim().ToLowerInvariant()
    if (-not $k -or -not $i -or $k -notmatch '@') { return '' }
    if ($global:PIM_AdminKnownRun -isnot [hashtable]) { $global:PIM_AdminKnownRun = @{ known = $null; at = [datetime]::MinValue; ids = @{}; other = @{} } }
    $run = $global:PIM_AdminKnownRun
    if (([datetime]::UtcNow - $run.at).TotalMinutes -gt 5) { $run.known = Get-PimAdminKnown; $run.at = [datetime]::UtcNow }   # a program that lives for days (the page) does not work with an old answer
    if (-not $run.known.ok) { return $run.known.reason }
    $was = if ($run.known.map.ContainsKey($k)) { "$($run.known.map[$k]['id'])".ToLowerInvariant() } else { '' }
    if (-not $was -or $was -eq $i) { $run.ids[$k] = $i; return '' }
    $made = if (Get-Command Get-PimAdminCreatedByPimMap -ErrorAction SilentlyContinue) { (Get-PimAdminCreatedByPimMap)[$k] } else { $null }
    if ($made -and "$($made['id'])".Trim() -ieq $i) { $run.ids[$k] = $i; [void]$run.other.Remove($k); return '' }
    $run.other[$k] = $i
    return "the sign-in name $k belongs to another account than before. It gets no access until a SuperAdmin says on Admin accounts that it is the same person"
}

function Get-PimAdminKnownLastOff {
    # Who switched these accounts off, from the history: sign-in name -> the moment PIM Manager did it last, and did not switch it on again since. Throws when it cannot be read.
    # A line of the server worker ('worker: ...', pim.usp_WorkerAuditAdd) is about an account in the company's own directory, never about this one.
    param([string[]]$Upn = @())
    $out = @{}; $cs = Get-PimAdminKnownCs; $all = @($Upn | Where-Object { $_ })
    for ($n = 0; $n -lt $all.Count; $n += 500) {
        $p = @{}; $names = @(); $c = 0
        foreach ($u in @($all[$n..([Math]::Min($n + 499, $all.Count - 1))])) { $p["u$c"] = "$u"; $names += "@u$c"; $c++ }
        $seen = @{}
        foreach ($r in @(Invoke-PimSqlQuery -ConnectionString $cs -Parameters $p -Sql ("SELECT Target, CASE WHEN Action = 'account.enable' THEN 1 ELSE 0 END AS IsOn, MAX(Ts) AS Ts FROM pim.AuditEvents WHERE Action IN ('account.disable','account.offboard.disable','account.enable') AND Result = 'ok' AND WhatIf = 0 AND ISNULL(ActorSource, N'') NOT LIKE N'worker:%' AND Target IN ($($names -join ',')) GROUP BY Target, CASE WHEN Action = 'account.enable' THEN 1 ELSE 0 END"))) {
            if ($r) { $seen["$($r.Target)".ToLowerInvariant() + "|$($r.IsOn)"] = [datetime]::SpecifyKind([datetime]$r.Ts, [DateTimeKind]::Utc) }
        }
        foreach ($k in @($seen.Keys | Where-Object { $_ -like '*|0' })) { $u = $k.Substring(0, $k.Length - 2); if (-not $seen.ContainsKey("$u|1") -or $seen[$k] -gt $seen["$u|1"]) { $out[$u] = $seen[$k] } }
    }
    return $out
}

function Get-PimAdminEndWait {
    <#
      END-DATES-1: nobody is switched off by a date that was not told first. A line with two different end dates of which the earliest has passed goes
      on until at least 24 hours after a run stored the notice that the page shows; a mail that does not work does not hold up the end. Nothing back = it
      does not wait: one date, a date to come, stored long enough ago, or seen by a run before the date came. Else { text; endsUtc ('' = not stored yet) }. -Due: the caller already found that the date has passed.
    #>
    param([AllowNull()][object]$Row, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Due)
    $p = Get-PimAdminAutoDisableDate -Row $Row
    if (-not $p.conflict) { return }
    $at = ConvertTo-PimEndDateUtc -Value $p.raw; $now = $NowUtc.ToUniversalTime()
    if ($null -eq $at -or (-not $Due -and $at -gt $now)) { return }
    $cs = Get-PimAdminKnownCs; if (-not $cs) { return }   # a plan on a desk
    $c = $global:PIM_AdminEndNotes
    if ($c -isnot [hashtable] -or $c.cs -ne $cs -or ([datetime]::UtcNow - $c.at).TotalSeconds -gt 60) {
        $c = @{ cs = $cs; at = [datetime]::UtcNow; known = (Get-PimAdminKnown -ConnectionString $cs) }
        if ($c.known.ok -and $c.known.wired) { $global:PIM_AdminEndNotes = $c }
    }
    $goesOn = 'That day has passed, but the access goes on'
    if (-not $c.known.ok -or -not $c.known.wired) { return [pscustomobject]@{ endsUtc = ''; text = "$goesOn, because it could not be read when this was said." } }
    $e = $c.known.map["end:$(Get-PimAdminEndKey -Row $Row)"]
    if ($e -and $e['pair'] -ceq $p.pair) {
        $seen = Get-PimUtcStamp $e['seenUtc']; if ($null -ne $seen -and $seen -lt $at) { return }
        $ends = Get-PimUtcStamp $e['endsUtc']
        if ($null -ne $ends) { if ($now -ge $ends) { return }; return [pscustomobject]@{ endsUtc = $e['endsUtc']; text = "$(Get-PimAdminEndNotice -EndsUtc $ends)$(if ($e['noMail']) { ' Nobody could be mailed about it yet.' })" } }
    }
    return [pscustomobject]@{ endsUtc = ''; text = "$goesOn until at least 24 hours after a run has noted this. No run did that yet." }
}

function Get-PimAdminEndKey {
    # The name of a line, as the Admins job has it (Get-PimAdminRowKey), also where that job is not loaded.
    # SAME-NAME-1: the line of a shared administrator has the whole address, so it never shares a note with an own person of that name.
    param([AllowNull()][object]$Row)
    $central = "$(if ($Row -is [System.Collections.IDictionary]) { $Row['AdminSource'] } elseif ($Row) { $Row.AdminSource })".Trim() -ieq 'central'
    foreach ($n in 'UserPrincipalName', 'UPN', 'UserName', 'Username') { $v = if ($Row -is [System.Collections.IDictionary]) { "$($Row[$n])" } elseif ($Row) { "$($Row.$n)" } else { '' }; if ($v.Trim()) { return $(if ($central) { $v.Trim() } else { ($v.Trim() -split '@')[0] }).ToLowerInvariant() } }
    return ''
}

function Get-PimAdminEndNotice { <# PURE. #> param([datetime]$EndsUtc) $(if ($EndsUtc -le [datetime]::UtcNow) { 'That day has passed, and the time to correct the line ended at {0:yyyy-MM-dd HH:mm} UTC. The access ends.' } else { "That day has passed, so the access ends at the first run after {0:yyyy-MM-dd HH:mm} UTC. Correct the line before then to prevent it." }) -f $EndsUtc }

function Get-PimAdminEndText {
    # What a run and the page say about the end date of a line: '' = one clear date, or none.
    param([AllowNull()][object]$Row, [datetime]$NowUtc = [datetime]::UtcNow)
    $f = Get-PimAdminEndDateFault -Row $Row; if (-not $f) { return '' }
    $w = Get-PimAdminEndWait -Row $Row -NowUtc $NowUtc
    if ($w) { return "$f $($w.text)" }
    return $f
}

function Update-PimAdminEndNotes {
    # Inside Edit-PimAdminKnown: the lines (-Rows) whose end date needs a word get an entry; another pair of dates begins again; a corrected line
    # leaves. -All: every line was read. A line that is off already needs no word. -Started gets the names of the entries whose 24 hours begin now.
    param([Parameter(Mandatory)][hashtable]$Map, [object[]]$Rows = @(), [switch]$All, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Started)
    $have = @{}
    foreach ($r in @($Rows)) {
        $n = Get-PimAdminEndKey -Row $r; if (-not $n) { continue }
        $f = Get-PimAdminEndDateFault -Row $r
        if (-not $f -or "$($r.AccountStatus)".Trim() -match '(?i)^(disabled|revoked|removed|deleted)$') { if (-not $All) { $Map.Remove("end:$n") }; continue }
        $k = "end:$n"; $have[$k] = $true; $p = Get-PimAdminAutoDisableDate -Row $r; $pair = if ($p.conflict) { $p.pair } else { "$($p.value)" }
        if (-not $Map.ContainsKey($k) -or $Map[$k]['pair'] -cne $pair) { $Map[$k] = @{ pair = $pair; seenUtc = [datetime]::UtcNow.ToString('o') } }
        $Map[$k]['upn'] = "$(if ("$($r.UserPrincipalName)".Trim()) { $r.UserPrincipalName } else { $n })".Trim().ToLowerInvariant(); $Map[$k]['dateFault'] = $f
        $at = if ($p.conflict) { ConvertTo-PimEndDateUtc -Value $p.raw } else { $null }
        if (-not $Map[$k]['endsUtc'] -and $null -ne $at -and $at -le [datetime]::UtcNow -and (Get-PimUtcStamp $Map[$k]['seenUtc']) -ge $at) {
            $Map[$k]['endsUtc'] = [datetime]::UtcNow.AddHours(24).AddMinutes(5).ToString('o'); $Map[$k]['noMail'] = 'yes'; $Started.Add($k)   # noMail goes when a receiver took the mail
        }
        $said = Get-PimUtcStamp $Map[$k]['said']
        if ($Map[$k]['noMail'] -and $null -ne $said -and $said -lt [datetime]::UtcNow.AddHours(-1)) { $Map[$k]['said'] = '' }   # a run that was stopped between the mail and this note: told once more
    }
    if ($All) { foreach ($k in @($Map.Keys | Where-Object { $_ -like 'end:*' })) { if (-not $have[$k]) { $Map.Remove($k) } } }
}

function Update-PimAdminKnown {
    <#
      Once per Admins pass, on what was just read. Leaves out an account that has the sign-in name of another one (Context 'adminsOther': key -> why),
      and marks an account that stays off although its line says Enabled (__pimStaysOff: why). Keeps the record. Returns the accounts the pass works with.
    #>
    param([Parameter(Mandatory)][hashtable]$Context, [object[]]$Live = @())
    $Context['adminsOther'] = @{}
    $rec = Get-PimAdminKnown; if (-not $rec.wired) { return $Live }
    $rows = @{}; foreach ($d in @($Context['adminsDesiredAll'])) { if ($null -ne $d -and -not (Test-PimAdminIsExistingAccount -Row $d)) { $k = Get-PimAdminRowKey -Row $d; if ($k) { $rows[$k] = $d } } }
    $keep = [System.Collections.Generic.List[object]]::new(); $mine = [System.Collections.Generic.List[object]]::new()
    foreach ($l in @($Live)) {
        if ($null -eq $l) { continue }
        $k = Get-PimAdminRowKey -Row $l; $d = $rows[$k]
        if (-not $d) { $keep.Add($l); continue }
        $why = if ($rec.ok) { Test-PimAdminKnownOther -Upn "$($l.userPrincipalName)" -Id "$($l.id)" } else { '' }   # not readable never keeps the account of a leaver on
        if ($why) { $Context['adminsOther'][$k] = $why; Write-Warning "    [admins] $($l.userPrincipalName): $why."; continue }
        $keep.Add($l); $mine.Add([pscustomobject]@{ upn = "$($l.userPrincipalName)".Trim().ToLowerInvariant(); live = $l; dec = (Get-PimAdminStatusDecision -Row $d); on = (Test-PimAdminValueTrue $l.accountEnabled) })
    }
    $new = @{}; $ask = @()
    foreach ($x in $mine) {
        $e = if ($rec.map.ContainsKey($x.upn)) { $rec.map[$x.upn] } else { @{} }
        $by = ''
        if (-not $x.on) {
            $by = if ($x.dec.disable -or ($e['on'] -eq 'off' -and $e['by'] -eq 'pim')) { 'pim' } elseif ($e['on'] -eq 'off' -and $e['by'] -eq 'outside') { 'outside' } else { '?' }   # its own line says off = as good as switched off by us
            if ($by -eq '?') { $ask += $x.upn }
        }
        $new[$x.upn] = @{ on = $(if ($x.on) { 'on' } else { 'off' }); by = $by; wants = $(if ($x.dec.desiredEnabled -eq $true -and $x.dec.mayEnable) { 'on' } else { '' }) }
    }
    $unread = $rec.reason
    if ($ask.Count -and -not $unread) {
        try {
            $last = Get-PimAdminKnownLastOff -Upn $ask
            foreach ($u in $ask) {
                $seenOn = if ($rec.map.ContainsKey($u) -and $rec.map[$u]['on'] -eq 'on') { Get-PimUtcStamp $rec.map[$u]['utc'] } else { $null }
                $new[$u].by = if ($last.ContainsKey($u) -and ($null -eq $seenOn -or $last[$u] -ge $seenOn.AddMinutes(-1))) { 'pim' } else { 'outside' }
            }
        } catch { $unread = "it could not be read who switched it off: $($_.Exception.Message)" }
    }
    $outside = [System.Collections.Generic.List[object]]::new()
    foreach ($x in $mine) {
        if ($x.on -or $x.dec.desiredEnabled -ne $true -or -not $x.dec.mayEnable) { continue }
        $e = if ($rec.map.ContainsKey($x.upn)) { $rec.map[$x.upn] } else { @{} }
        $by = $new[$x.upn].by
        if ($by -eq 'pim' -or ($by -eq 'outside' -and $e['askUtc'])) { continue }
        $why = if ($by -eq 'outside') { $outside.Add($x); 'switched off outside PIM Manager, so it stays off. A SuperAdmin can press "Switch on again" on Admin accounts' } else { "it stays off in this run, because $unread" }
        Add-Member -InputObject $x.live -NotePropertyName '__pimStaysOff' -NotePropertyValue $why -Force
        Write-Host "    [admins] $($x.live.userPrincipalName): $why." -ForegroundColor Yellow
    }
    if ($Context['__pimWhatIf']) { return $keep.ToArray() }
    if ($outside.Count) { Save-PimAdminSeen -Context $Context -Readings @($outside | ForEach-Object { @{ id = "$($_.live.id)"; upn = $_.upn; state = 'off'; atUtc = [datetime]::UtcNow; by = 'outside' } }) }
    if ($rec.ok) {
        [void](Edit-PimAdminKnown -Change {
                param($m)
                foreach ($u in $new.Keys) {
                    $n = $new[$u]; if ($n.by -eq '?') { continue }   # not known: nothing is written down
                    if (-not $m.ContainsKey($u)) { $m[$u] = @{} }
                    $e = $m[$u]
                    if ($e['on'] -ne $n.on -or ($n.on -eq 'off' -and $e['by'] -ne $n.by)) { $e['on'] = $n.on; $e['by'] = $n.by; $e['utc'] = [datetime]::UtcNow.ToString('o'); $e['said'] = '' }
                    if ($n.on -eq 'on') { $e['askUtc'] = ''; $e['askBy'] = '' }
                    $e['wants'] = $n.wants
                }
            })
    }
    return $keep.ToArray()
}

function Get-PimAdminKnownNeeds {
    # PURE. What somebody has to look at for one entry, in plain words: list of { kind; text }.
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][hashtable]$Entry)
    $who = if ($Entry['upn']) { $Entry['upn'] } else { $Key }
    if ($Entry['on'] -eq 'off' -and $Entry['by'] -eq 'outside' -and $Entry['wants'] -eq 'on' -and -not $Entry['askUtc']) { [pscustomobject]@{ kind = 'switched-off-outside'; text = "$who was switched off outside PIM Manager. It stays off." } }
    if ($Entry['otherId']) { [pscustomobject]@{ kind = 'other-account'; text = "The sign-in name $who belongs to another account than before. It gets no access from PIM Manager." } }
    if ($Key -like 'end:*' -and $Entry['dateFault']) { [pscustomobject]@{ kind = 'end-date'; text = "${who}: $($Entry['dateFault'])$(if ($Entry['endsUtc']) { " $(Get-PimAdminEndNotice -EndsUtc (Get-PimUtcStamp $Entry['endsUtc']))" })" } }
}

function Save-PimAdminKnownRun {
    <#
      End of a real run: the accounts that were looked up in it are remembered by id, a name that belongs to another account is written down, names no
      line has any more leave the record, and what is new to look at goes to the SuperAdmins in ONE mail (each thing once). Never throws.
      Back: one sentence for each line whose end-date notice could not be stored (END-DATES-1); such a run is not in order.
    #>
    param([scriptblock]$SendMail = $null)
    $run = $global:PIM_AdminKnownRun; $global:PIM_AdminKnownRun = $null
    try {
        if (-not (Get-PimAdminKnown).wired) { return }
        $names = @{}; $all = $true; $lines = [System.Collections.Generic.List[object]]::new()
        $before = $global:PIM_DesiredReadErrors; $global:PIM_DesiredReadErrors = @{}   # what fails here says nothing about the scope that ran
        try {
            foreach ($n in 'Account-Definitions-Admins', 'PIM-Assignments-Admins', 'PIM-Assignments-Roles-Direct') {
                foreach ($r in @(Get-PimDesiredRows -Entity $n)) { if ($r) { if ($n -eq 'Account-Definitions-Admins') { $lines.Add($r) }; foreach ($c in 'UserPrincipalName', 'Username', 'UPN') { $v = "$(Get-PimRowProp -Row $r -Names @($c))".Trim().ToLowerInvariant(); if ($v) { $names[$v] = $true } } } }
            }
            if ($global:PIM_DesiredReadErrors.Count) { $all = $false }
        } catch { $all = $false } finally { $global:PIM_DesiredReadErrors = $before }
        $named = { param($u) $names.ContainsKey($u) -or $names.ContainsKey(($u -split '@')[0]) }
        $mailed = [System.Collections.Generic.List[string]]::new(); $begun = [System.Collections.Generic.List[string]]::new()
        $ok = Edit-PimAdminKnown -Change {
            param($m)
            $mailed.Clear(); $begun.Clear()
            if ($run) {
                foreach ($u in @($run.ids.Keys)) { if (& $named $u) { if (-not $m.ContainsKey($u)) { $m[$u] = @{} }; if (-not $run.other.ContainsKey($u)) { $m[$u]['id'] = $run.ids[$u]; $m[$u]['otherId'] = '' } } }
                foreach ($u in @($run.other.Keys)) { if ($m.ContainsKey($u) -and $m[$u]['id'] -ine $run.other[$u] -and $m[$u]['otherId'] -ne $run.other[$u]) { $m[$u]['otherId'] = $run.other[$u]; $m[$u]['said'] = '' } }
            }
            if ($all -and $names.Count) { foreach ($u in @($m.Keys)) { if ($u -notlike 'ad:*' -and $u -notlike 'end:*' -and -not (& $named $u)) { $m.Remove($u) } } }
            Update-PimAdminEndNotes -Map $m -Rows $lines.ToArray() -All:$all -Started $begun
            foreach ($u in @($m.Keys)) { if ((Get-PimAdminKnownPart $u) -eq 'cloud' -and -not $m[$u]['said']) { $t = @(Get-PimAdminKnownNeeds -Key $u -Entry $m[$u]); if ($t.Count) { $m[$u]['said'] = [datetime]::UtcNow.ToString('o'); foreach ($x in $t) { $mailed.Add("$u|$($x.text)") } } } }   # said first, sent after: of two runs only one sends
        }
        $mailedAd = [System.Collections.Generic.List[string]]::new()   # the same for the accounts in the company's own directory
        if (-not (Edit-PimAdminKnown -Part ad -Change {
                    param($m)
                    $mailedAd.Clear()
                    foreach ($u in @($m.Keys)) { if ((Get-PimAdminKnownPart $u) -eq 'ad' -and -not $m[$u]['said']) { $t = @(Get-PimAdminKnownNeeds -Key $u -Entry $m[$u]); if ($t.Count) { $m[$u]['said'] = [datetime]::UtcNow.ToString('o'); foreach ($x in $t) { $mailedAd.Add("$u|$($x.text)") } } } }
                })) { $mailedAd.Clear() }   # not noted = not sent, the next run does both
        foreach ($x in $mailedAd) { $mailed.Add($x) }
        if (-not $ok) {
            foreach ($r in $lines) { $w = Get-PimAdminEndWait -Row $r; if ($w -and -not $w.endsUtc) { "The notice about the two end dates of $(if ("$($r.UserPrincipalName)".Trim()) { $r.UserPrincipalName } else { $r.UserName }) could not be stored. The access goes on, and the 24 hours before it ends have not begun. The next run tries again." } }
            return
        }
        if (Get-Command Write-PimAdminLifecycleAudit -ErrorAction SilentlyContinue) { foreach ($x in $mailed) { $u, $t = $x -split '\|', 2; if ($begun -contains $u) { [void](Write-PimAdminLifecycleAudit -Action 'account.enddate.told' -Target $u.Substring(4) -After @{ text = $t }) } } }
        if (-not $mailed.Count) { return }
        if (-not $SendMail) {
            $SendMail = {
                param($a)
                foreach ($c in 'Send-PimSafetyAlert', 'Get-PimPendingReminderSuperAdmins') { if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { return $false } }
                $a.AlsoTo = @(Get-PimPendingReminderSuperAdmins); return ("$((Send-PimSafetyAlert @a).status)" -in 'sent', 'partial')
            }
        }
        $texts = @($mailed | ForEach-Object { $_.Substring($_.IndexOf('|') + 1) } | Sort-Object); $one = $texts.Count -eq 1
        $title = if ($one) { 'An admin account needs a look' } else { "$($texts.Count) admin accounts need a look" }
        $sent = & $SendMail @{ Title = $title; Headline = "$title."; Tab = 'accounts'; DebounceMinutes = 0; SwallowScope = 'admin-known-mail'
            Detail = (@($texts | Select-Object -First 25 | ForEach-Object { [System.Net.WebUtility]::HtmlEncode($_) }) -join '<br>') + $(if ($texts.Count -gt 25) { "<br>and $($texts.Count - 25) more" })
            Action = 'Open PIM Manager, Admin accounts: there stands what you can do for each of them.'; Who = 'Customer'; Status = "Needs customer's action"; Problem = $title; Todo = 'Look at the account on Admin accounts' }
        $about = @($mailed | ForEach-Object { $_.Substring(0, $_.IndexOf('|')) } | Select-Object -Unique)
        # Not sent: the next run tries again, until one receiver took it. The 24 hours of END-DATES-1 go on: the page has said it.
        foreach ($pt in 'cloud', 'ad') {
            $of = @($about | Where-Object { (Get-PimAdminKnownPart $_) -eq $pt }); if (-not $of.Count) { continue }
            [void](Edit-PimAdminKnown -Part $pt -Change { param($m) foreach ($u in $of) { if (-not $m.ContainsKey($u)) { continue }; if (-not $sent) { $m[$u]['said'] = '' } else { $m[$u]['noMail'] = '' } } })
        }
        foreach ($t in $texts) { Write-Host "    [admins] $(if ($sent) { 'told to the SuperAdmins' } else { 'only on the page' }): $t" -ForegroundColor Yellow }
        if (-not $sent) { Write-Warning "  [admins] nobody could be mailed about $($texts.Count) admin account(s). It stands on Home and Admin accounts, and the next run tries the mail again." }
    } catch { Write-Warning "  [admins] what is new about the admin accounts was not handled ($($_.Exception.Message)); the next run tries again." }
}

function Set-PimAdminKnownAnswer {
    # The page: a SuperAdmin says "switch on again" or "it is the same person". Returns { ok; status; text }. The caller checks the role and writes the history.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Upn, [Parameter(Mandatory)][string]$What, [string]$ObjectId = '', [string]$By = '')
    $k = $Upn.Trim().ToLowerInvariant(); $id = $ObjectId.Trim()
    $said = @{ ok = $false; text = 'Nothing waits for an answer for this account any more. Load the page again.' }
    $saved = Edit-PimAdminKnown -ConnectionString $ConnectionString -Part (Get-PimAdminKnownPart $k) -Change {
        param($m)
        $said.ok = $false
        if (-not $m.ContainsKey($k)) { return }
        $e = $m[$k]
        if ($What -eq 'switch-on' -and $e['on'] -eq 'off' -and $e['by'] -eq 'outside') { $e['askUtc'] = [datetime]::UtcNow.ToString('o'); $e['askBy'] = $By; $said.ok = $true; $said.text = 'The next run switches the account on.' }
        if ($What -eq 'same-person' -and $id -and $e['otherId'] -ieq $id) { $e['id'] = $id; $e['otherId'] = ''; $e['on'] = ''; $e['by'] = ''; $said.ok = $true; $said.text = 'The next run gives this account what its lines say.' }
    }
    if (-not $saved) { return [pscustomobject]@{ ok = $false; status = 503; text = 'It could not be saved. Try again.' } }
    return [pscustomobject]@{ ok = [bool]$said.ok; status = $(if ($said.ok) { 200 } else { 409 }); text = $said.text }
}

# ---- SAME-NAME-1: a shared administrator who gets nothing here, because this company has an administrator of its own with that name ----------------
# One note, pim.Settings 'SharedPeopleNotGiven' = { people = { <name> = { name; text } }; mailed; sentUtc }. The fetch writes who it is, Home shows it,
# the engine sends the one mail and takes out who has another name since.

function Get-PimOwnAdminNames {
    # The names of the company's OWN administrators (lower case -> $true), without those the managing company shares. THROWS when the list cannot be read.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$SharedBy = 'MSP')
    $out = @{}
    foreach ($o in @(Get-PimSqlRows -ConnectionString $ConnectionString -Entity 'Account-Definitions-Admins')) {
        if ($null -eq $o -or "$($o.Owner)" -eq $SharedBy) { continue }
        foreach ($n in "$($o.UserName)", "$($o.UserPrincipalName)") { $n = ($n -split '@')[0].Trim().ToLowerInvariant(); if ($n) { $out[$n] = $true } }
    }
    return $out
}

function Get-PimSharedPeopleNote {
    # The note as stored: @{ raw; people (name in lower case -> { name; text }); mailed; sentUtc }. THROWS when it cannot be read.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name 'SharedPeopleNotGiven'
    $o = if ("$raw".Trim()) { "$raw" | ConvertFrom-Json -ErrorAction Stop } else { $null }
    $people = [ordered]@{}
    if ($o -and $o.people) { foreach ($p in @($o.people.PSObject.Properties | Sort-Object Name)) { $people[$p.Name] = [ordered]@{ name = "$($p.Value.name)"; text = "$($p.Value.text)" } } }
    $at = if ($o -and $o.sentUtc -is [datetime]) { $o.sentUtc.ToUniversalTime().ToString('o') } elseif ($o) { "$($o.sentUtc)" } else { '' }
    return @{ raw = $raw; people = $people; mailed = @($(if ($o) { $o.mailed }) | Where-Object { $_ }); sentUtc = $at }
}

function Save-PimSharedPeopleNote {
    # Saves it when it is still what was read. $true = saved, or nothing to save.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][hashtable]$Note)
    $json = ConvertTo-Json -InputObject ([ordered]@{ people = $Note.people; mailed = @($Note.mailed); sentUtc = "$($Note.sentUtc)" }) -Depth 5 -Compress
    if ($json -ceq "$($Note.raw)" -or (-not "$($Note.raw)".Trim() -and -not $Note.people.Count)) { return $true }
    if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name 'SharedPeopleNotGiven' -NewValueJson $json -ExpectedValueJson $Note.raw) -ne 1) { return $false }
    $Note.raw = $json; return $true
}

function Get-PimSharedPeopleWaiting {
    # The names of the note that this company still has an administrator of its own with: they wait for another name. THROWS when it cannot be read.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $names = @((Get-PimSharedPeopleNote -ConnectionString $ConnectionString).people.Keys); if (-not $names.Count) { return @() }
    $own = Get-PimOwnAdminNames -ConnectionString $ConnectionString
    return @($names | Where-Object { $own[("$_" -split '@')[0]] })
}

function Set-PimSharedPeopleNotGiven {
    # The fetch: who gets nothing here now (-NotGiven: "<name> in <group tag>", one for each right). Who is not in it any more leaves the note. It never stops the fetch.
    param([Parameter(Mandatory)][string]$ConnectionString, [AllowEmptyCollection()][string[]]$NotGiven = @())
    try {
        $who = [ordered]@{}
        foreach ($x in @($NotGiven | Where-Object { "$_".Trim() } | Sort-Object)) { $n, $tag = "$x" -split ' in ', 2; $k = $n.Trim().ToLowerInvariant(); if (-not $who.Contains($k)) { $who[$k] = @{ name = $n.Trim(); rights = @() } }; $who[$k].rights += "$tag".Trim() }
        foreach ($try in 1..5) {
            $note = Get-PimSharedPeopleNote -ConnectionString $ConnectionString; $note.people = [ordered]@{}
            foreach ($k in $who.Keys) {
                $n = $who[$k].name; $all = @($who[$k].rights)
                $note.people[$k] = [ordered]@{ name = $n; text = "The administrator $n of the managing company gets nothing here, because your company has its own administrator with the same name. The rights are meant for the person of the managing company, not for yours: $(@($all | Select-Object -First 5) -join ', ')$(if ($all.Count -gt 5) { " and $($all.Count - 5) more" }). What to do: give one of the two another name. Change the name of your own administrator, or ask the managing company to change theirs. The rights then come by themselves" }
            }
            if (Save-PimSharedPeopleNote -ConnectionString $ConnectionString -Note $note) { return }
        }
        throw 'other runs saved at the same time'
    } catch { Write-Warning "[downlink] who gets nothing here because of the same name could not be written down for Home: $($_.Exception.Message)" }
}

function Send-PimSharedPeopleNotGiven {
    <#
      End of a real run. Who has another name since leaves the note, so it leaves Home. Somebody new is mailed to the SuperAdmins, each name once and at most
      one mail a day (Get-PimLeaverHoldMailPlan). Said first and sent after, so of two runs only one sends; not sent = the next run tries again. Never throws.
    #>
    try {
        $cs = Get-PimAdminKnownCs
        foreach ($c in 'Get-PimSqlSettingRaw', 'Set-PimSqlSettingIfUnchanged', 'Get-PimLeaverHoldMailPlan') { if (-not $cs -or -not (Get-Command $c -ErrorAction SilentlyContinue)) { return } }
        $note = Get-PimSharedPeopleNote -ConnectionString $cs
        if (-not $note.people.Count -and -not $note.mailed.Count) { return }
        $wait = @(Get-PimSharedPeopleWaiting -ConnectionString $cs)
        foreach ($k in @($note.people.Keys)) { if ($wait -notcontains $k) { $note.people.Remove($k) } }
        $was = @{ mailed = $note.mailed; sentUtc = $note.sentUtc }
        $plan = Get-PimLeaverHoldMailPlan -Names @($note.people.Keys) -StateText $note.raw
        # a run that does not know the SuperAdmins (the engine started by the fetch) leaves the mail to the next planned run
        $sa = if ($plan.send -and (Get-Command Get-PimPendingReminderSuperAdmins -ErrorAction SilentlyContinue)) { @(Get-PimPendingReminderSuperAdmins | Where-Object { "$_" -match '@' -and (-not (Get-Command Test-PimCustomerRecipient -ErrorAction SilentlyContinue) -or (Test-PimCustomerRecipient $_)) }) } else { @() }
        $can = $plan.send -and $sa.Count -and "$($global:PIM_SettingsReadState)" -ne 'failed' -and (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)
        if ($can) { $note.mailed = @($plan.state.mailed); $note.sentUtc = "$($plan.state.sentUtc)" } else { $note.mailed = @($note.mailed | Where-Object { $note.people.Contains("$_") }) }
        if (-not (Save-PimSharedPeopleNote -ConnectionString $cs -Note $note) -or -not $can) { return }
        $all = @($note.people.Values); $say = if ($all.Count -eq 1) { "$($all[0].name) of the managing company gets nothing here: the same name twice" } else { "$($all.Count) administrators of the managing company get nothing here: the same name twice" }
        $detail = (@($all | Select-Object -First 25 | ForEach-Object { [System.Net.WebUtility]::HtmlEncode("$($_.text).") }) -join '<br><br>') + $(if ($all.Count -gt 25) { "<br><br>and $($all.Count - 25) more" })
        $st = "$((Send-PimSafetyAlert -Title $say -Headline "$say." -Detail $detail -Action 'One of the two needs another name. It stands on Home until that is done.' -Tab 'accounts' -DebounceMinutes 0 -SwallowScope 'same-name-mail' `
            -AlsoTo $sa -Who 'Customer' -Status "Needs customer's action" -Problem $say -Todo 'Give one of the two another name' -Changed 'No. Nothing was given and nothing was taken away.').status)"
        if ($st -notin 'sent', 'partial') { $note.mailed = @($was.mailed | Where-Object { $note.people.Contains("$_") }); $note.sentUtc = $was.sentUtc; [void](Save-PimSharedPeopleNote -ConnectionString $cs -Note $note) }
    } catch { Write-Warning "  [admins] the shared administrators who get nothing here were not handled ($($_.Exception.Message)); the next run tries again." }
}
