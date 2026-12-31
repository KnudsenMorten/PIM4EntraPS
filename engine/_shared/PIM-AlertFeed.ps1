# IMP-02: the locale-safe stamp reader. Loaded defensively so this file stays correct
# when a test dot-sources it on its own (PIM-Functions.psm1 also loads it up front).
if (-not (Get-Command Get-PimTimeSortKey -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-DateSafe.ps1') }
<#
  PIM4EntraPS -- ALERT FEED + recorded-send proof (§26c / §28 [H2] +
  the [M5] residual: "stays open until the notify path proves a recorded send").

  The PUSH side of the dashboard. Two things were missing under the alerting work:
    (1) no persisted, queryable FEED of what alerts fired (when / which event / who
        was notified / whether the send was actually recorded) -- so a break-glass
        "owners notified" claim was unverifiable; and
    (2) the 'expiring-access' event was in the catalog but NOTHING dispatched it.

  This file is the PURE, offline-testable core for both. NO network here:
    - New-PimAlertRecord     : a fired-alert + recorded-send-proof record (the proof).
    - Get-PimAlertDedupeKey  : a stable key for debouncing repeat alerts.
    - Test-PimAlertDebounced : has an identical alert fired inside the debounce window?
    - Add-PimAlertToFeed     : append a record to a feed array, newest-first, bounded.
    - Select-PimAlertFeed    : filter (event/since/sentOnly) + page a feed.
    - Get-PimAlertFeedSummary: counts for the Home tile (total / unsent / per-event).
    - Get-PimExpiringAccessAlert : PURE evaluation -- expiring rows + now + window ->
                                   { fire; count; detail; items } (no I/O).
    - Read-/Write-PimAlertFeedSql  : the SQL adapter (pim.Settings['AlertFeed']) -- the only
                                   I/O; there is no feed FILE (SQL-only). The pure core above
                                   is storage-agnostic.

  The actual mail send stays in the existing channel layer (Send-PimNotifyMail /
  Send-PimManagerAlert). This core RECORDS the outcome that layer returns, so the
  feed is the durable proof of WOULD-SEND / DID-SEND -- it never sends anything
  itself. PS 5.1-safe (no ?./??, no RSA.ImportFromPem; .ToArray() not @() on
  List[object]; Set-Content not used for JSONL -- UTF8 no-BOM via .NET).
#>
Set-StrictMode -Off

# Canonical event types the feed understands (mirrors the Manager's
# $script:PimAlertEventCatalog -- kept here so the engine/scheduler can validate
# an event name without loading the Manager).
$script:PimAlertFeedEventCatalog = @('engine-failure','drift','expiring-access','break-glass','coverage','target-missing','pending-uncommitted','customer-ca-cert','sign-in-proof','database-job')   # 'customer-ca-cert': CUSTOMER-TRUST-LAYER-1; 'coverage': REQ-I + REQ-U; 'target-missing': §79.1

function Get-PimAlertFeedField {
    # Read a field from a hashtable OR a PSObject, returning '' when absent. (Same
    # helper shape as PIM-Notifications so a record round-trips through JSON cleanly.)
    param([Parameter(Mandatory)][object]$Item, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Item) { return '' }
    if ($Item -is [System.Collections.IDictionary]) { if ($Item.Contains($Name)) { return "$($Item[$Name])" }; return '' }
    $p = $Item.PSObject.Properties[$Name]; if ($p) { return "$($p.Value)" }
    return ''
}

function New-PimAlertRecord {
    # PURE: build one fired-alert + recorded-send-proof record. $SendResult is the
    # hashtable Send-PimManagerAlert returns (@{ fired; sent; recipients; reason }) --
    # we fold its outcome in so the record IS the durable proof of whether the alert
    # was delivered, rendered-only (dry-run / no sender), or suppressed. The record
    # carries NO capability -- it is data only.
    #   sendState: 'sent'      -> at least one recipient mail was recorded as sent
    #              'rendered'  -> prepared but not delivered (dry-run / no sender / no recipient)
    #              'suppressed'-> event disabled or no recipients configured (never fired)
    param(
        [Parameter(Mandatory)][string]$Event,
        [string]$Title,
        [string]$Detail,
        [string]$LinkTab,
        [object]$SendResult,
        [string]$TenantName = '',
        [string]$Instance = '',
        [bool]$WhatIf = $false,
        [datetime]$NowUtc = [datetime]::UtcNow
    )
    $ev = "$Event".Trim()
    $fired = $false; $sent = 0; $recipients = @(); $reason = ''; $failed = $false; $toAdmins = $false; $refused = @()
    if ($null -ne $SendResult) {
        # 'fired' is read as text (a record may round-trip through JSON), so "False"/""
        # are NOT truthy -- only an explicit true/1/yes counts as fired.
        $fired = ("$(Get-PimAlertFeedField -Item $SendResult -Name 'fired')".Trim().ToLowerInvariant() -in @('true','1','yes'))
        $sRaw = (Get-PimAlertFeedField -Item $SendResult -Name 'sent')
        if ("$sRaw".Trim() -match '^\d+$') { $sent = [int]$sRaw }
        $reason = (Get-PimAlertFeedField -Item $SendResult -Name 'reason')
        # The send was TRIED and nothing was delivered for a real fault (not a deliberate hold). Such a record is
        # proof of the attempt only: the debounce must not count it, or a failed alert is never sent again.
        $failed = ("$(Get-PimAlertFeedField -Item $SendResult -Name 'failed')".Trim().ToLowerInvariant() -in @('true','1','yes')) -and $sent -eq 0
        $rc = $null
        if ($SendResult -is [System.Collections.IDictionary]) { if ($SendResult.Contains('recipients')) { $rc = $SendResult['recipients'] } }
        elseif ($SendResult.PSObject.Properties['recipients']) { $rc = $SendResult.PSObject.Properties['recipients'].Value }
        if ($rc) { $recipients = @($rc | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
        # who the mail could not be delivered to, and whether the SuperAdmins got it because nobody else did (ALERT-FINDS-SOMEBODY-1)
        $toAdmins = ("$(Get-PimAlertFeedField -Item $SendResult -Name 'toSuperAdmins')".Trim() -eq 'True')
        $rf = $null; if ($SendResult -is [System.Collections.IDictionary]) { $rf = $SendResult['refused'] } elseif ($SendResult.PSObject.Properties['refused']) { $rf = $SendResult.refused }
        $refused = @(@($rf) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    }
    $sendState = if ($sent -gt 0) { 'sent' } elseif ($fired) { 'rendered' } else { 'suppressed' }
    [pscustomobject]@{
        id          = [guid]::NewGuid().ToString()
        ts          = $NowUtc.ToUniversalTime().ToString('o')
        event       = $ev
        title       = "$Title"
        detail      = "$Detail"
        linkTab     = "$LinkTab"
        fired       = [bool]$fired
        sent        = [int]$sent
        recipients  = @($recipients)
        sendState   = $sendState
        reason      = "$reason"
        failed      = [bool]$failed
        refused     = @($refused)
        toSuperAdmins = [bool]$toAdmins
        whatIf      = [bool]$WhatIf
        tenantName  = "$TenantName"
        instance    = "$Instance"
    }
}

function Get-PimAlertDedupeKey {
    # PURE: a stable key for an alert so identical repeats can be debounced. Built
    # from event + a normalised title + detail (lower/trim, whitespace collapsed) --
    # NOT the timestamp, so the same condition firing twice hashes the same.
    param([Parameter(Mandatory)][string]$Event, [string]$Title, [string]$Detail)
    $norm = {
        param([string]$s)
        ("$s" -replace '\s+', ' ').Trim().ToLowerInvariant()
    }
    return ("{0}|{1}|{2}" -f "$Event".Trim().ToLowerInvariant(), (& $norm $Title), (& $norm $Detail))
}

function Test-PimAlertDebounced {
    # PURE: is an alert with this dedupe key already in the feed within the debounce
    # window ending at NowUtc? Used so a recurring condition (e.g. the same drift on
    # every reconcile) does not spam -- the caller skips the send when this is $true.
    # DebounceMinutes <= 0 disables debouncing (always $false).
    param(
        [Parameter(Mandatory)][object[]]$Feed,
        [Parameter(Mandatory)][string]$DedupeKey,
        [datetime]$NowUtc = [datetime]::UtcNow,
        [int]$DebounceMinutes = 60
    )
    if ($DebounceMinutes -le 0) { return $false }
    $cutoff = $NowUtc.ToUniversalTime().AddMinutes(-1 * $DebounceMinutes); $day = $NowUtc.ToUniversalTime().AddDays(-1)
    foreach ($r in @($Feed)) {
        if ($null -eq $r) { continue }
        $ev = (Get-PimAlertFeedField -Item $r -Name 'event')
        $ti = (Get-PimAlertFeedField -Item $r -Name 'title')
        $de = (Get-PimAlertFeedField -Item $r -Name 'detail')
        $k = Get-PimAlertDedupeKey -Event $ev -Title $ti -Detail $de
        if ($k -ne $DedupeKey) { continue }
        # A send that FAILED is not "already alerted": skip it so the next tick tries again.
        if ("$(Get-PimAlertFeedField -Item $r -Name 'failed')".Trim().ToLowerInvariant() -in @('true','1','yes')) { continue }
        $tsRaw = (Get-PimAlertFeedField -Item $r -Name 'ts')
        $ts = Get-PimUtcStamp $tsRaw   # IMP-02
        if ($null -eq $ts) { continue }
        if ($ts -ge $cutoff) { return $true }
        # ALERT-FINDS-SOMEBODY-1: the SuperAdmins, who get it because nobody else does, get the same alert once a day
        if ($ts -ge $day -and "$(Get-PimAlertFeedField -Item $r -Name 'toSuperAdmins')".Trim() -eq 'True') { return $true }
    }
    return $false
}

function Get-PimAlertRefusedReceivers {
    # PURE: -Set = the people who are set for alerts. Those for whom the newest alert that was meant for them could not be delivered.
    param([object[]]$Feed = @(), [string[]]$Set = @())
    $rows = @(Select-PimAlertFeed -Feed $Feed -Take 0)
    return @(foreach ($a in @($Set)) {
        # one that only waits on the list says nothing yet
        $last = @($rows | Where-Object { @($_.recipients) -contains $a -and $_.PSObject.Properties['refused'] -and ([int]$_.sent -gt 0 -or @($_.refused | Where-Object { $_ }).Count) })[0]
        if ($last -and @($last.refused) -contains $a) { $a }
    })
}

function Add-PimAlertToFeed {
    # PURE: prepend a record to a feed array (newest-first) and clamp to MaxKeep.
    # Returns the new array. Never mutates the input.
    param(
        [Parameter(Mandatory)][object]$Record,
        [object[]]$Feed = @(),
        [int]$MaxKeep = 500
    )
    $list = New-Object System.Collections.Generic.List[object]
    $list.Add($Record)
    foreach ($r in @($Feed)) { if ($null -ne $r) { $list.Add($r) } }
    if ($MaxKeep -gt 0 -and $list.Count -gt $MaxKeep) {
        $trimmed = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $MaxKeep; $i++) { $trimmed.Add($list[$i]) }
        return $trimmed.ToArray()
    }
    return $list.ToArray()
}

function Select-PimAlertFeed {
    # PURE: filter + page a feed for display. Filters: -Event (one type), -SinceUtc
    # (only newer), -SentOnly (only records that were actually delivered). Always
    # returns newest-first. -Take 0 = all.
    param(
        [object[]]$Feed = @(),
        [string]$Event,
        [Nullable[datetime]]$SinceUtc,
        [switch]$SentOnly,
        [int]$Take = 100
    )
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Feed)) {
        if ($null -eq $r) { continue }
        if ($Event -and (Get-PimAlertFeedField -Item $r -Name 'event') -ne $Event) { continue }
        if ($SentOnly) {
            $sRaw = (Get-PimAlertFeedField -Item $r -Name 'sent'); $s = 0
            if ("$sRaw".Trim() -match '^\d+$') { $s = [int]$sRaw }
            if ($s -le 0) { continue }
        }
        if ($SinceUtc) {
            $tsRaw = (Get-PimAlertFeedField -Item $r -Name 'ts')   # IMP-02
            $ts = Get-PimUtcStamp $tsRaw
            if ($null -eq $ts) { continue }
            if ($ts -lt ([datetime]$SinceUtc).ToUniversalTime()) { continue }
        }
        $rows.Add($r)
    }
    # IMP-02: an unreadable stamp sorts as MinValue (oldest), never as "now".
    $sorted = @($rows.ToArray() | Sort-Object { $t = Get-PimUtcStamp (Get-PimAlertFeedField -Item $_ -Name 'ts'); if ($null -eq $t) { [datetime]::MinValue } else { $t } } -Descending)
    if ($Take -gt 0 -and $sorted.Count -gt $Take) { $sorted = @($sorted[0..($Take - 1)]) }
    return @($sorted)
}

function Get-PimAlertFeedSummary {
    # PURE: roll a feed into the Home-tile shape -- total, how many were actually
    # delivered vs rendered-only/suppressed (the proof headline), per-event counts,
    # and the most recent record. $WindowHours bounds "recent" (0 = whole feed).
    param([object[]]$Feed = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$WindowHours = 168)
    $since = if ($WindowHours -gt 0) { $NowUtc.ToUniversalTime().AddHours(-1 * $WindowHours) } else { [datetime]::MinValue }
    $recent = @(Select-PimAlertFeed -Feed $Feed -SinceUtc $since -Take 0)
    $byEvent = [ordered]@{}
    foreach ($e in $script:PimAlertFeedEventCatalog) { $byEvent[$e] = 0 }
    $sent = 0; $unsent = 0
    foreach ($r in $recent) {
        $ev = (Get-PimAlertFeedField -Item $r -Name 'event')
        if ($byEvent.Contains($ev)) { $byEvent[$ev] = [int]$byEvent[$ev] + 1 } else { $byEvent[$ev] = 1 }
        $sRaw = (Get-PimAlertFeedField -Item $r -Name 'sent'); $s = 0
        if ("$sRaw".Trim() -match '^\d+$') { $s = [int]$sRaw }
        if ($s -gt 0) { $sent++ } else { $unsent++ }
    }
    $latest = if ($recent.Count -gt 0) { $recent[0] } else { $null }
    [ordered]@{
        total       = $recent.Count
        sent        = $sent           # records with a recorded delivery (the proof)
        unsent      = $unsent         # fired-but-rendered-only or suppressed
        byEvent     = $byEvent
        windowHours = $WindowHours
        latest      = $(if ($latest) { [ordered]@{ ts = (Get-PimAlertFeedField -Item $latest -Name 'ts'); event = (Get-PimAlertFeedField -Item $latest -Name 'event'); title = (Get-PimAlertFeedField -Item $latest -Name 'title'); sendState = (Get-PimAlertFeedField -Item $latest -Name 'sendState') } } else { $null })
    }
}

function Get-PimExpiringAccessAlert {
    # PURE: decide whether the 'expiring-access' alert should fire, from a set of
    # active-assignment rows (each with a principal/role/end). An assignment counts
    # when its end is in [NowUtc, NowUtc + WindowDays]. Returns
    #   @{ fire; count; windowDays; detail; items }.
    # No I/O -- the caller fetches rows (Get-PimActiveAssignmentsCached) and, when
    # fire is $true and not debounced, calls Send-PimManagerAlert with the detail.
    param(
        [object[]]$Rows = @(),
        [datetime]$NowUtc = [datetime]::UtcNow,
        [int]$WindowDays = 14,
        [int]$MaxItems = 12
    )
    $now = $NowUtc.ToUniversalTime()
    $soon = $now.AddDays([math]::Max(1, $WindowDays))
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $endRaw = (Get-PimAlertFeedField -Item $r -Name 'end')
        if (-not "$endRaw".Trim()) { continue }
        $end = Get-PimUtcStamp $endRaw   # IMP-02
        if ($null -eq $end) { continue }
        if ($end -lt $now -or $end -gt $soon) { continue }
        $hits.Add([pscustomobject]@{
            principal = (Get-PimAlertFeedField -Item $r -Name 'principal')
            role      = (Get-PimAlertFeedField -Item $r -Name 'role')
            endUtc    = $end.ToString('o')
            type      = (Get-PimAlertFeedField -Item $r -Name 'type')
        })
    }
    $ordered = @($hits.ToArray() | Sort-Object { [datetime]$_.endUtc })
    $count = $ordered.Count
    $items = if ($MaxItems -gt 0 -and $count -gt $MaxItems) { @($ordered[0..($MaxItems - 1)]) } else { $ordered }
    $detail = if ($count -gt 0) {
        $first = @($items | ForEach-Object { "$($_.principal) -> $($_.role) ($([datetime]$_.endUtc).ToString('yyyy-MM-dd'))" }) -join '; '
        "{0} active assignment(s) expire within {1} day(s): {2}" -f $count, $WindowDays, $first
    } else { '' }
    [ordered]@{
        fire       = ($count -gt 0)
        count      = $count
        windowDays = $WindowDays
        detail     = $detail
        items      = @($items)
    }
}

# ---------------------------------------------------------------------------
# SQL adapter (§36 phase 4). The feed is the recorded-send PROOF: it is what
# says an operator WAS notified that break-glass fired, or that a drift alert
# went out. That is evidence, not telemetry -- and on a hosted deployment it
# was being appended to a container filesystem with no persistent volume, so
# every revision roll destroyed the proof while leaving the alerts themselves
# looking fine.
#
# Stored as ONE bounded JSON document in pim.Settings rather than a table: the
# pure core above already filters, pages and summarises an in-memory array, and
# Add-PimAlertToFeed clamps the feed to MaxKeep (500). A table would mean
# reimplementing Select-PimAlertFeed in SQL for no behavioural gain.
# ---------------------------------------------------------------------------
function Get-PimAlertFeedStoreName { 'AlertFeed' }

function Read-PimAlertFeedSql {
    # Returns @() when there is no store, no value, or the value is unreadable.
    # NEVER throws: the alert feed is a display + proof surface, and a feed read
    # that takes down the Home tile would be a worse failure than a short feed.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = Get-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimAlertFeedStoreName)
    return @(ConvertFrom-PimAlertFeedValue -Value $v)
}

function ConvertFrom-PimAlertFeedValue {
    # PURE: the stored value of the feed as its records, newest first. Nothing there, or not readable = none.
    param([AllowNull()][object]$Value)
    $v = $Value
    if (-not $v) { return @() }
    if ($v -is [string]) { try { $v = $v | ConvertFrom-Json } catch { return @() } }
    $inner = $null
    if ($v -is [System.Collections.IDictionary]) {
        if ($v.Contains('alerts')) { $inner = $v['alerts'] }
    } elseif ($v.PSObject -and $v.PSObject.Properties['alerts']) {
        $inner = $v.alerts
    }
    if ($null -eq $inner) { return @() }
    return @(Select-PimAlertFeed -Feed @($inner) -Take 0)
}

function Write-PimAlertFeedSql {
    # Prepend one record and persist the clamped feed. The page and every job write this list: it is saved only when nobody else saved in
    # between, else it is read again and done again, so no alert falls out of it. THROWS when it could not be saved.
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][object]$Record,
        [int]$MaxKeep = 500
    )
    if ((Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue) -and (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue)) {
        foreach ($try in 1..40) {
            $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimAlertFeedStoreName)
            $next = @(Add-PimAlertToFeed -Record $Record -Feed @(ConvertFrom-PimAlertFeedValue -Value $raw) -MaxKeep $MaxKeep)
            $json = ConvertTo-Json -InputObject @{ alerts = $next } -Depth 12 -Compress
            if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimAlertFeedStoreName) -NewValueJson $json -ExpectedValueJson "$raw") -eq 1) { return $next.Count }
            Start-Sleep -Milliseconds (Get-Random -Minimum 5 -Maximum 60)
        }
        throw 'the list of alerts was changed by others again and again'
    }
    $cur  = @(Read-PimAlertFeedSql -ConnectionString $ConnectionString)
    $next = @(Add-PimAlertToFeed -Record $Record -Feed $cur -MaxKeep $MaxKeep)
    Set-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimAlertFeedStoreName) -Value @{ alerts = $next }
    return $next.Count
}

# ALERT-NOT-TWICE-1. Who got this alert already. The list of alerts says it as soon as the alert is in it. Until then, and when it could not
# be put in it, pim.Settings 'AlertReceipts' = { "<hash of the alert>": { "<address>": "<state>|<time>" } } says it, written around each mail:
#   asked = the mail is being sent (still so after ten minutes: that run was stopped, nobody knows)    open = not known whether it went out
#   got   = it went out                                                                               no   = refused: it is tried again
function Get-PimAlertReceiptHash {
    # PURE: a short name for an alert.
    param([Parameter(Mandatory)][string]$Key)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Key))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function Set-PimAlertReceipt {
    # Writes down what is known about the mails of one alert (-Say: address -> state). -Done: the alert is in the list of alerts, so this note goes.
    # NEVER throws: what cannot be stored is kept in this process, and the alert itself still goes out.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Key, [hashtable]$Say = @{}, [switch]$Done)
    $h = Get-PimAlertReceiptHash -Key $Key; $now = [datetime]::UtcNow
    if (-not ($script:PimAlertReceiptsHere -is [hashtable])) { $script:PimAlertReceiptsHere = @{} }
    if ($Done) { $script:PimAlertReceiptsHere.Remove($h) }
    try {
        [void](Edit-PimSqlSetting -ConnectionString $ConnectionString -Name 'AlertReceipts' -Change {
                param($cur)
                $all = [ordered]@{}
                foreach ($p in @(if ($cur) { $cur.PSObject.Properties })) {
                    $one = [ordered]@{}
                    foreach ($q in @($p.Value.PSObject.Properties)) { $t = Get-PimUtcStamp (("$($q.Value)" -split '\|', 2)[1]); if ($null -ne $t -and $t -ge $now.AddDays(-1)) { $one[$q.Name] = "$($q.Value)" } }
                    if ($one.Count) { $all[$p.Name] = $one }
                }
                if ($Done) { if ($all.Contains($h)) { $all.Remove($h) } }
                else { if (-not $all.Contains($h)) { $all[$h] = [ordered]@{} }; foreach ($a in $Say.Keys) { $all[$h]["$a".ToLowerInvariant()] = "$($Say[$a])|$($now.ToString('o'))" } }
                [pscustomobject]$all
            })
    } catch {
        Write-Verbose "[alerts] who got the alert was not stored: $($_.Exception.Message)"
        if (-not $Done) { if (-not $script:PimAlertReceiptsHere[$h]) { $script:PimAlertReceiptsHere[$h] = @{} }; foreach ($a in $Say.Keys) { $script:PimAlertReceiptsHere[$h]["$a".ToLowerInvariant()] = "$($Say[$a])|$($now.ToString('o'))" } }
    }
}

function Get-PimAlertTurn {
    <#
      ALERT-NOT-TWICE-1. An alert is raised (again) for -To: who gets a mail now? @{ to; had; tell; recorded; nothing }.
        to        never got it, for certain: a first time, or refused before
        had       has it (only filled when the list of alerts does not say so yet)
        tell      nobody knows whether this person has it: no second mail by itself, and that is said in the list of alerts
        recorded  this alert is in the list of alerts, within -DebounceMinutes     nothing = no mail and nothing to write down
      After -DebounceMinutes the same alert goes to everybody again. THROWS when the list of alerts could not be read.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Key, [string[]]$To = @(), [int]$DebounceMinutes = 60)
    $now = [datetime]::UtcNow; $cut = $now.AddMinutes(-1 * $DebounceMinutes)
    $feed = @(Read-PimAlertFeedSql -ConnectionString $ConnectionString)
    $recorded = [bool]($feed.Count -and (Test-PimAlertDebounced -Feed $feed -DedupeKey $Key -NowUtc $now -DebounceMinutes $DebounceMinutes))
    $cand = @($To)
    if ($recorded) {
        # only those the list names as not reached, and that no later line says have it. Went to the SuperAdmins instead = that was the answer.
        $no = @{}; $yes = @{}
        foreach ($r in $feed) {
            if ($null -eq $r -or (Get-PimAlertDedupeKey -Event "$($r.event)" -Title "$($r.title)" -Detail "$($r.detail)") -ne $Key) { continue }
            $ts = Get-PimUtcStamp (Get-PimAlertFeedField -Item $r -Name 'ts')
            if ($null -eq $ts -or $ts -lt $cut -or (Get-PimAlertFeedField -Item $r -Name 'failed') -eq 'True' -or (Get-PimAlertFeedField -Item $r -Name 'toSuperAdmins') -eq 'True') { continue }
            $ref = @(@($r.refused) | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
            foreach ($a in @(@($r.recipients) | Where-Object { $_ })) { $a = "$a".ToLowerInvariant(); if ($ref -contains $a) { $no[$a] = $true } else { $yes[$a] = $true } }
        }
        $cand = @($To | Where-Object { $no["$_".ToLowerInvariant()] -and -not $yes["$_".ToLowerInvariant()] })
    }
    $note = @{}; $h = Get-PimAlertReceiptHash -Key $Key
    try {
        $all = Get-PimSqlSetting -ConnectionString $ConnectionString -Name 'AlertReceipts'
        if ($all -is [string] -and $all.Trim()) { $all = $all | ConvertFrom-Json }
        $p = $(if ($all) { $all.PSObject.Properties[$h] }); if ($p) { foreach ($q in @($p.Value.PSObject.Properties)) { $note[$q.Name] = "$($q.Value)" } }
    } catch { Write-Verbose "[alerts] who got the alert was not read: $($_.Exception.Message)" }
    if ($script:PimAlertReceiptsHere -is [hashtable] -and $script:PimAlertReceiptsHere[$h]) { foreach ($a in $script:PimAlertReceiptsHere[$h].Keys) { $note[$a] = $script:PimAlertReceiptsHere[$h][$a] } }
    $mail = @(); $had = @(); $tell = @(); $busy = $false
    foreach ($a in $cand) {
        $s = "$($note["$a".ToLowerInvariant()])" -split '\|', 2; $ts = $(if ($s.Count -eq 2) { Get-PimUtcStamp $s[1] })
        if ($null -eq $ts -or $ts -lt $cut -or $s[0] -eq 'no') { $mail += $a }
        elseif ($s[0] -eq 'got') { $had += $a }
        elseif ($s[0] -eq 'asked' -and $ts -gt $now.AddMinutes(-10)) { $busy = $true }   # another run is at it now
        else { $tell += $a }
    }
    return @{ to = $mail; had = $had; tell = $tell; recorded = $recorded; nothing = (-not $mail.Count -and ($busy -or (-not $had.Count -and -not $tell.Count))) }
}

# The JSONL file adapter (Read-/Write-PimAlertFeedFile over output/alerts/pim-alerts.jsonl) was removed
# 2026-09-13: PIM v2 is SQL-only, and the feed is the recorded-send PROOF -- it lives in
# pim.Settings['AlertFeed'] (the SQL adapter above) and nowhere else.
