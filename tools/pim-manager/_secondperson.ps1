<#
  _secondperson.ps1 -- SECOND-PERSON-OPTIONAL-1 in the Manager: the setting "a second person must approve"
  (engine/_shared/PIM-SecondPerson.ps1 holds the rule), its page routes, the mail to every SuperAdmin, and the audit words.
  Dot-sourced by Open-PimManager.ps1 before the first request; a missing file stops the Manager (fail closed).

    GET  /api/settings/second-person                          any role: the state; a SuperAdmin also gets who could decide
    PUT  /api/settings/second-person { enabled, confirmAlone?, justification? }     a SuperAdmin in person
    POST /api/settings/second-person/request/(approve|reject|cancel) { requestId, note? }  a SuperAdmin in person
  An application is refused on every write here (and none of these routes is on its list). Support cannot switch it off.
#>
Set-StrictMode -Off

function Get-PimManagerSecondPerson {
    <# THE answer for this install: Resolve-PimSecondPersonNeeded over the stored settings. NEVER throws; not readable = needed (.on). #>
    $cs = ''; try { $cs = "$(Get-PimManagerSettingCs)" } catch { $cs = '' }
    return (Get-PimSecondPersonState -ConnectionString $cs)
}

function Test-PimManagerSecondPersonNeeded {
    <# Must somebody else approve what THIS caller asks for? An application never approves, so for it the answer is always yes. #>
    if ($script:CurrentRequestApp) { return $true }
    try { return [bool](Get-PimManagerSecondPerson).on } catch { return $true }
}

function Test-PimManagerRequestSecondPerson {
    <#
      Must ANOTHER person decide a waiting request of this kind? The setting decides, with two kinds that never follow it:
        admin-delete   a sponsor proposes it because he may not do it himself
        app-change     (-AppChange) an application or Invardia support proposes it
      The rule 'Second-approver on sensitive changes' (makerchecker) keeps its own meaning: while it is on, or cannot be read, the
      requests it asks for (authoring, offboard, disable) still need another person. An install that allowed self-approval by hand
      before this setting existed keeps that for 'authoring'.
    #>
    param([string]$Action = '', [switch]$AppChange)
    $a = "$Action".Trim().ToLowerInvariant()
    if ($AppChange -or $a -eq 'admin-delete' -or $script:CurrentRequestApp) { return $true }
    try {
        $st = Get-PimManagerSecondPerson
        if ($st.on) { return $true }
        if ($a -in @('authoring', 'offboard', 'disable')) {
            $mc = $(if (Get-Command Get-PimSecondApproverState -ErrorAction SilentlyContinue) { Get-PimSecondApproverState } else { 'unread' })
            if ($mc -ne 'off' -and -not ($a -eq 'authoring' -and $st.legacySelfApprove)) { return $true }
        }
        return $false
    } catch { return $true }
}

function Get-PimManagerHeldText {
    <#
      HELD-REQUEST-REASON-1 (owner 2026-12-28). PURE. In plain words why a waiting request is held and who can release it.
        -PersonOnly  a proposal only a SuperAdmin decides    -HasRows  a revoke that carries its assignments (else a SuperAdmin decides)
        -NotYou      why the person who looks cannot approve it ('' = he can, or it was not asked)
      -> @{ why; who; notYou }. It decides nothing: the routes do.
    #>
    param([string]$Action = '', [string]$Requestor = '', [bool]$SecondPerson = $true, [bool]$AppChange = $false, [bool]$PersonOnly = $false,
          [bool]$HasRows = $false, [bool]$Expired = $false, [AllowNull()][AllowEmptyString()][string]$NotYou = '')
    if ($Expired) { return [ordered]@{ why = 'It has expired. Nobody can approve it any more; ask for it again if it is still needed.'; who = ''; notYou = '' } }
    $a = "$Action".Trim().ToLowerInvariant()
    $why = $(if ($AppChange) { 'An application or Invardia support proposed this change. It is carried out only after a person has approved it.' }
        else { switch ($a) {
            'offboard'      { 'It ends the access of an administrator.' }
            'disable'       { 'It switches off the account of an administrator.' }
            'delete'        { 'It deletes the account of an administrator.' }
            'admin-delete'  { 'A sponsor proposed to delete this account. A sponsor cannot do that alone.' }
            'revoke'        { 'It takes access away from people.' }
            'make-eligible' { 'It changes standing access into access that people must activate first.' }
            'authoring'     { 'It is a sensitive change to who has access.' }
            default         { 'This kind of change needs an approval.' }
        } })
    $who = $(if ($PersonOnly -or $a -eq 'make-eligible' -or ($a -eq 'revoke' -and -not $HasRows -and -not $AppChange)) { 'A SuperAdmin' }
        elseif (-not $AppChange -and $a -in @('offboard', 'disable', 'delete', 'admin-delete', 'revoke')) { 'An Admin with permission over the target, or a SuperAdmin' }
        else { 'An Admin or a SuperAdmin' })
    $req = "$Requestor".Trim()
    $who += $(if ($AppChange) { '.' }
        elseif ($SecondPerson) { $(if ($req) { ", but not $req, who asked for it." } else { ', but not the person who asked for it.' }) }
        else { '. The person who asked may approve it too, with that same right.' })
    return [ordered]@{ why = $why; who = $who; notYou = "$NotYou".Trim() }
}

function Test-PimManagerBulkConfirm {
    <#
      PURE. One person confirms a large change alone: he typed the number of rows he saw, and the page sends the hash of the plan he saw
      with it. Both must match the plan the server counted NOW. Returns { ok; code; reason }: code no-number | wrong-number | no-plan |
      plan-changed. A number without the plan's hash is never enough.
    #>
    param([AllowNull()][object]$ConfirmCount, [int]$Count, [AllowEmptyString()][AllowNull()][string]$PlanHash, [string]$CurrentHash, [string]$What = 'change')
    $no = { param($c, $r) [pscustomobject]@{ ok = $false; code = $c; reason = $r } }
    if (-not "$PlanHash".Trim()) { return (& $no 'no-plan' "Look at the list first: this $What covers $Count item(s), and the answer does not say which list you saw. Nothing was changed.") }
    if (-not "$CurrentHash".Trim() -or "$PlanHash".Trim() -cne "$CurrentHash".Trim()) { return (& $no 'plan-changed' "The list has changed since you saw it. It now covers $Count item(s). Look at it again. Nothing was changed.") }
    if ($null -eq $ConfirmCount -or "$ConfirmCount" -notmatch '^\d+$') { return (& $no 'no-number' "This $What covers $Count item(s). Type the number to go on. Nothing was changed.") }
    if ([int]$ConfirmCount -ne $Count) { return (& $no 'wrong-number' "You typed $ConfirmCount, but this $What covers $Count item(s). Nothing was changed.") }
    return [pscustomobject]@{ ok = $true; code = ''; reason = '' }
}

function Get-PimManagerRequestMultifactor {
    <# 'shown' | 'not shown' | 'not known': what THIS sign-in's own verified token says about multifactor authentication. A word for the
       audit. It refuses nothing and proves nothing. NEVER throws. #>
    param([AllowNull()][object]$Request = $null)
    $words = New-Object System.Collections.Generic.List[string]
    try {
        $tokens = New-Object System.Collections.Generic.List[string]
        if ("$script:CurrentRequestToken".Trim()) { $tokens.Add("$script:CurrentRequestToken".Trim()) }
        if ($null -ne $Request) { try { $ev = Get-PimManagerIdTokenEvidence -Request $Request; if ($ev.ok) { $tokens.Add("$($ev.token)") } } catch { } }
        foreach ($t in $tokens) { $words.Add((ConvertTo-PimMultifactorWord -Claims (ConvertFrom-PimJwtClaims -Token $t))) }
    } catch { return 'not known' }
    if ($words -contains 'shown') { return 'shown' }
    if ($words -contains 'not shown') { return 'not shown' }
    return 'not known'
}

function Get-PimManagerSuperAdminAddresses {
    <# Every active SuperAdmin of the access table: @{ ok; people; addresses; without }. A read that fails = ok $false. #>
    $o = @{ ok = $false; people = 0; addresses = @(); without = @(); error = '' }
    $a = New-Object System.Collections.Generic.List[string]; $w = New-Object System.Collections.Generic.List[string]
    try {
        $off = 0
        while ($true) {
            $pg = Get-PimAccessGrantPage -ConnectionString "$($script:PimSqlCs)" -Role 'SuperAdmin' -ActiveOnly -Offset $off -Top 500
            if (-not $pg.ok) { $o.error = "$($pg.error)"; return $o }
            foreach ($r in @($pg.rows)) {
                $o.people++
                $m = "$($r.DisplayName)".Trim()
                if ($m -match '^[^@\s]+@[^@\s]+$') { if ($a -notcontains $m.ToLowerInvariant()) { $a.Add($m.ToLowerInvariant()) } } else { $w.Add($(if ($m) { $m } else { 'a SuperAdmin without a name' })) }
            }
            $off += 500
            if (@($pg.rows).Count -lt 500) { break }
        }
    } catch { $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])"; return $o }
    $o.ok = $true; $o.addresses = $a.ToArray(); $o.without = $w.ToArray()
    return $o
}

function Get-PimManagerMailBlock {
    <# '' when PIM Manager can hand a mail to the engine; else why no mail goes out at all. NEVER throws. #>
    try { $ec = Get-PimManagerEmailControlsStored; if ($ec -and -not $ec.readFailed -and [bool]$ec.killSwitch) { return 'all mail is switched off in PIM Manager' } } catch { }
    try {
        $m = Get-PimManagerMailState -NoChecks
        if ($m) { if ([bool]$m.off) { return 'mail is switched off in PIM Manager' }; if (-not "$($m.sender)".Trim() -and -not [bool]$m.done) { return 'no mail sender is set up' } }
    } catch { }
    return ''
}

function Send-PimManagerSuperAdminNotice {
    <#
      Tells EVERY SuperAdmin by mail that one of them changed something the others should know. The web app sends no mail itself: it
      queues ONE request and the engine sends it. NEVER throws: the change stands, and the answer says who was told.
      Returns { told; recipients; without; queueId; note } -- note = the sentence the page shows.
    #>
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Detail, [string]$Headline = '', [string]$Tab = 'settings')
    $no = { param($why) [ordered]@{ told = $false; recipients = 0; without = @(); queueId = ''; note = "Nobody was told by mail: $why. Tell the other SuperAdmins yourself." } }
    try {
        $sa = Get-PimManagerSuperAdminAddresses
        if (-not $sa.ok) { return (& $no 'the list of SuperAdmins could not be read') }
        if (-not @($sa.addresses).Count) { return (& $no 'no SuperAdmin has a mail address in PIM Manager') }
        $block = Get-PimManagerMailBlock
        if ($block) { return (& $no $block) }
        $tc = $null; try { $tc = Get-PimManagerTenantContext } catch { $tc = $null }
        $tokens = @{
            AlertTitle = $Title; AlertEvent = 'setting-change'; AlertDetail = $Detail; AlertTab = $Tab
            TenantName = "$(if ($tc) { $tc.tenantName })"; Instance = "$($script:PimInstanceName)"
            AlertHeadline = $(if ("$Headline".Trim()) { $Headline } else { $Title }); AlertAction = 'Check that this was intended. It is in the audit trail.'
            WhenUtc = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
            AlertWho = 'Customer'; AlertStatus = 'Warning'; AlertProblem = $Detail; AlertTodo = 'Check that this was intended.'; AlertFindings = @()
        }
        $q = Add-PimManagerNotifyRequest -MailType 'alert-notice' -Tokens $tokens -Recipients @($sa.addresses) -Event 'setting-change'
        if (-not $q -or -not $q.queued) { return (& $no 'the mail could not be handed to the engine') }
        $n = @($sa.addresses).Count
        $note = $(if ($n -eq 1) { 'The engine mails the SuperAdmin about it' } else { "The engine mails all $n SuperAdmins about it" }) + ', within a few minutes.'
        $det = Get-PimManagerMailDetour; if ($det) { $note += " But $det." }
        if (@($sa.without).Count) { $note += " Not told, no mail address: $(@($sa.without) -join ', ')." }
        return [ordered]@{ told = $true; recipients = $n; without = @($sa.without); queueId = "$($q.id)"; note = $note }
    } catch { return (& $no 'the mail could not be made') }
}

function Get-PimManagerMailDetour {
    <# '' when a mail reaches the person it is addressed to; else why it may not (mail is redirected, or an allow list is set).
       NEVER throws; mail settings that cannot be read say nothing here. #>
    try {
        $ec = Get-PimManagerEmailControlsStored
        if ($ec -and -not $ec.readFailed) {
            if ("$($ec.redirectAllTo)".Trim()) { return 'PIM Manager sends all mail to one other address, so the SuperAdmins may not get it' }
            if (@($ec.allowlist).Count) { return 'PIM Manager mails only the addresses on its allow list, so some SuperAdmins may not get it' }
        }
    } catch { }
    return ''
}

function ConvertTo-PimManagerNoticeState {
    <#
      PURE. What became of the mail about a change, from the queue entry the engine sends it from. Returns { state; text; attention }:
        waiting   queued, not sent (attention once it has waited an hour)
        sent      the engine sent it to every address (-Detour: it may have gone elsewhere -> attention)
        partly    some addresses got it
        failed    nobody was told: it was never queued (-NoticeNote), or the engine did not send it
        unknown   the entry is gone or cannot be read, or the engine stopped in the middle
      $null when nothing was noted about the mail (a change of an earlier version). Never "sent" for a mail that is only queued.
      -Row: { Status; LastError; EnqueuedUtc; LastAttemptUtc } or $null. -ReadOk $false = the queue could not be read.
    #>
    param([string]$NoticeId = '', [string]$NoticeNote = '', [AllowNull()][object]$Row = $null, [bool]$ReadOk = $true, [string]$Detour = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $r = { param($s, $t, $a) [ordered]@{ state = $s; text = $t; attention = [bool]$a } }
    $tell = 'Tell the other SuperAdmins yourself.'
    if (-not "$NoticeId".Trim()) {
        if (-not "$NoticeNote".Trim()) { return $null }
        return (& $r 'failed' ("$NoticeNote".Trim() -replace '^Nobody was told by mail:', 'Nobody was told by mail about the last change:') $true)
    }
    $dontKnow = 'PIM Manager does not know whether the mail about the last change was sent. ' + $tell
    if (-not $ReadOk -or $null -eq $Row) { return (& $r 'unknown' $dontKnow $true) }
    $hours = { param($v)
        if ($null -eq $v -or $v -is [DBNull] -or -not "$v".Trim()) { return 0.0 }
        # SQL gives a time without a zone; it is UTC
        $d = $(if ($v -is [datetime]) { [datetime]::SpecifyKind([datetime]$v, [DateTimeKind]::Utc) } else { [datetimeoffset]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime })
        return ($NowUtc.ToUniversalTime() - $d).TotalHours }
    $st = "$($Row.Status)".Trim().ToLowerInvariant(); $said = "$($Row.LastError)"
    if ($st -eq 'applying' -and (& $hours $Row.LastAttemptUtc) -ge 1) { return (& $r 'unknown' $dontKnow $true) }
    if ($st -in @('pending', 'committed', 'applying')) {
        if ((& $hours $Row.EnqueuedUtc) -ge 1) { return (& $r 'waiting' "The mail about the last change has waited for more than an hour, so nobody is told yet. $tell" $true) }
        return (& $r 'waiting' 'The mail about the last change is not sent yet. The engine sends it within a few minutes.' $false)
    }
    if ($st -eq 'applied') {
        if ($said -match 'sent by the engine to (\d+) recipient') {
            $n = [int]$Matches[1]
            if ("$Detour".Trim()) { return (& $r 'sent' "The mail about the last change was sent, but $("$Detour".Trim()). $tell" $true) }
            return (& $r 'sent' $(if ($n -eq 1) { 'The mail about the last change was sent to 1 SuperAdmin.' } else { "The mail about the last change was sent to $n SuperAdmins." }) $false)
        }
        return (& $r 'unknown' $dontKnow $true)
    }
    if ($st -eq 'failed' -and $said -match 'sent to (\d+) of (\d+) recipient' -and [int]$Matches[1] -gt 0) {
        return (& $r 'partly' "The mail about the last change was sent to only $($Matches[1]) of $($Matches[2]) SuperAdmins. $tell" $true)
    }
    if ($st -in @('failed', 'discarded')) { return (& $r 'failed' "The mail about the last change was not sent, so nobody was told. $tell" $true) }
    return (& $r 'unknown' $dontKnow $true)
}

function Get-PimManagerNoticeState {
    <# The same, for a stored change (the record of the emergency accounts or of the API applications): reads the one queue entry its
       mail was put in. Only an applied change has a mail. $null = nothing to say. NEVER throws. #>
    param([AllowNull()][object]$Record)
    if ($null -eq $Record -or "$($Record.status)" -ne 'applied') { return $null }
    $id = "$($Record.noticeId)".Trim(); $row = $null; $ok = $true; $g = [guid]::Empty
    if ($id) {
        try {
            if (-not [guid]::TryParse($id, [ref]$g)) { throw 'not a queue entry' }
            $row = @(Invoke-PimSqlQuery -ConnectionString "$($script:PimSqlCs)" -Sql 'SELECT Status, LastError, EnqueuedUtc, LastAttemptUtc FROM pim.ChangeQueue WHERE Id = @id' -Parameters @{ id = $g }) | Select-Object -First 1
        } catch { $row = $null; $ok = $false }
    }
    try { return (ConvertTo-PimManagerNoticeState -NoticeId $id -NoticeNote "$($Record.noticeNote)" -Row $row -ReadOk $ok -Detour (Get-PimManagerMailDetour)) }
    catch { return [ordered]@{ state = 'unknown'; text = 'PIM Manager does not know whether the mail about the last change was sent. Tell the other SuperAdmins yourself.'; attention = $true } }
}

function Save-PimManagerNoticeNote {
    <# Notes on the stored change which mail tells about it (-Save { param($nId, $nNote) } -> $true when it was noted), so the page can
       show later whether it was sent. Returns the sentence for the answer: the notice's own, plus one when the note failed.
       NEVER throws: the change stands. #>
    param([Parameter(Mandatory)][object]$Tell, [Parameter(Mandatory)][scriptblock]$Save)
    $sentence = "$($Tell.note)"; $kept = $false
    try { $kept = [bool](& $Save "$($Tell.queueId)" $(if ($Tell.told) { '' } else { $sentence })) } catch { $kept = $false }
    if ($Tell.told -and -not $kept) { $sentence += ' This page cannot show later whether it was sent.' }
    return $sentence
}

function Get-PimManagerSecondPersonOpenRequest {
    <# The open request to switch the second person off, as THIS caller sees it, or $null when there is none (also when a second
       person is not needed). THROWS when it cannot be read. #>
    if (-not (Get-PimManagerSecondPerson).on) { return $null }
    $q = (Get-PimSecondPersonChange -ConnectionString (Get-PimManagerSettingCs)).request
    if (-not (Test-PimSecondPersonChangeOpen -Request $q)) { return $null }
    $mine = Test-PimSecondPersonSamePerson -A "$((Get-PimManagerRole).identity)" -AOid "$script:CurrentRequestOid" -B $q.maker -BOid $q.makerOid
    return [ordered]@{ id = $q.id; maker = $q.maker; justification = $q.justification; createdUtc = $q.createdUtc; expiresUtc = $q.expiresUtc; isMaker = [bool]$mine; canDecide = [bool](-not $mine); canCancel = [bool]$mine }
}

function Get-PimManagerRecentSuperAdmins {
    <# How many people were SuperAdmin in the last 72 hours: @{ ok; count; error }. Only the access table counts, so while the old access
       list still applies beside it the number is not known (ok = $false = a second person is needed). #>
    $ph = $null; try { $ph = Get-PimManagerAccessPhase } catch { $ph = $null }
    if ($null -eq $ph -or "$($ph.phase)" -ne 'table') { return @{ ok = $false; count = 0; error = 'the access table does not decide alone yet' } }
    return (Get-PimSecondPersonSuperAdminCount -ConnectionString "$($script:PimSqlCs)")
}

function Test-PimManagerPersonSuperAdmin {
    <# The caller is a signed-in PERSON with the SuperAdmin role, never an application. #>
    if ($script:CurrentRequestApp) { return $false }
    if (-not (Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin')) { return $false }
    $i = "$((Get-PimManagerRole).identity)".Trim()
    return [bool]($i -and $i -ne '<unauthenticated>' -and $i -notlike 'app:*')
}

function Get-PimManagerSecondPersonView {
    <# What the card shows. THROWS nothing: a part that cannot be read is said (requestError, superAdmins = $null). #>
    $st = Get-PimManagerSecondPerson
    $person = [bool](Test-PimManagerPersonSuperAdmin)
    $o = [ordered]@{ enabled = [bool]$st.on; known = [bool]$st.known; source = "$($st.source)"; by = "$($st.by)"; atUtc = "$($st.atUtc)"; canWrite = $person
                     superAdmins = $null; offAlone = $false; request = $null; requestError = '' }
    if (-not $person) { return $o }
    try { $c = Get-PimAccessGrantCounts -ConnectionString "$($script:PimSqlCs)"; if ($c.ok) { $o.superAdmins = [int]$c.SuperAdmin } } catch { }
    if ($st.on) { $o.offAlone = [bool]($st.known -and (Test-PimSecondPersonLoneSuperAdmin -Count (Get-PimManagerRecentSuperAdmins))) }
    try { $o.request = Get-PimManagerSecondPersonOpenRequest } catch { $o.requestError = 'The request to switch it off could not be read.' }
    return $o
}

function Invoke-PimManagerSecondPersonSet {
    <# The one way the setting is written from the page (and from the earlier route /api/settings/approval-self-approve). Returns
       @{ status; body }. -Enable is a real boolean: the caller has checked it. #>
    param([Parameter(Mandatory)][bool]$Enable, [switch]$ConfirmAlone, [string]$Justification = '', [AllowNull()][object]$Request = $null)
    $ans = { param([int]$s, $b) @{ status = $s; body = $b } }
    if (-not (Test-PimManagerPersonSuperAdmin)) { return (& $ans 403 ([ordered]@{ ok = $false; error = 'Only a signed-in SuperAdmin can change this.' })) }
    $me = "$((Get-PimManagerRole).identity)".Trim(); $before = Get-PimManagerSecondPerson
    if ($Enable -and -not ($before.on -and $before.source -eq 'setting') -and -not $ConfirmAlone) {
        $n = $null; try { $c = Get-PimAccessGrantCounts -ConnectionString "$($script:PimSqlCs)"; if ($c.ok) { $n = [int]$c.SuperAdmin } } catch { }
        if ($n -eq 1) {
            return (& $ans 409 ([ordered]@{ ok = $false; confirmRequired = $true; superAdmins = 1
                error = 'You are the only SuperAdmin. With this on, nobody can approve what you ask for until there is another one. Add a second SuperAdmin first, or switch it on anyway.' }))
        }
    }
    $mfa = Get-PimManagerRequestMultifactor -Request $Request
    try {
        $recent = $null; if (-not $Enable) { $recent = Get-PimManagerRecentSuperAdmins }
        $r = Invoke-PimSecondPersonSwitch -ConnectionString (Get-PimManagerSettingCs) -Enable $Enable -By $me -ByOid "$script:CurrentRequestOid" -Justification $Justification -RecentSuperAdmins $recent
    } catch {
        Write-PimManagerAuditEvent -Action 'settings.second-person' -Target 'SecondPersonApproval' -After ([ordered]@{ asked = $(if ($Enable) { 'on' } else { 'off' }); by = $me; error = "$($_.Exception.Message)" }) -Result 'error'
        return (& $ans 503 ([ordered]@{ ok = $false; error = 'The setting could not be read or saved just now. Nothing was changed. Try again in a few minutes.' }))
    }
    $aud = [ordered]@{ asked = $(if ($Enable) { 'on' } else { 'off' }); by = $me; outcome = "$($r.code)"; reason = "$($r.reason)"; justification = $Justification; multifactor = $mfa }
    $was = [ordered]@{ on = [bool]$before.on; source = "$($before.source)"; by = "$($before.by)"; atUtc = "$($before.atUtc)" }
    if (-not $r.ok) {
        Write-PimManagerAuditEvent -Action 'settings.second-person' -Target 'SecondPersonApproval' -Before $was -After $aud -Result 'refused'
        return (& $ans 409 ([ordered]@{ ok = $false; code = "$($r.code)"; error = "$($r.reason)" }))
    }
    if ($r.code -eq 'no-change') { return (& $ans 200 ([ordered]@{ ok = $true; code = 'no-change'; enabled = [bool]$before.on; note = "$($r.reason)" })) }
    if ($r.code -eq 'request-raised') {
        $aud['requestId'] = "$($r.request.id)"
        Write-PimManagerAuditEvent -Action 'settings.second-person.request' -Target 'SecondPersonApproval' -Before $was -After $aud -Result 'ok'
        $tell = Send-PimManagerSuperAdminNotice -Title 'Someone asks to switch the second person off' -Detail "$me asks that one person can approve alone in PIM Manager. Another SuperAdmin approves or rejects it before $($r.request.expiresUtc)."
        return (& $ans 202 ([ordered]@{ ok = $true; pending = $true; code = 'request-raised'; enabled = $true; requestId = "$($r.request.id)"; told = [bool]$tell.told
            note = "Nothing has changed yet. $($r.reason) $($tell.note)" }))
    }
    if (-not $Enable) { $aud['selfApproved'] = $true; $aud['approvedAlone'] = $true }
    Write-PimManagerAuditEvent -Action 'settings.second-person' -Target 'SecondPersonApproval' -Before $was -After $aud -Result 'ok'
    $tell = Send-PimManagerSuperAdminNotice -Title $(if ($Enable) { 'A second person must now approve' } else { 'One person can now approve alone' }) `
        -Detail $(if ($Enable) { "$me switched it on: in PIM Manager a second person must now approve." } else { "$me switched it off: in PIM Manager one person can now approve alone." })
    return (& $ans 200 ([ordered]@{ ok = $true; code = 'saved'; enabled = $Enable; told = [bool]$tell.told
        note = $(if ($Enable) { 'Saved. A second person must now approve.' } else { 'Saved. One person can approve alone, and every such approval is marked in the audit.' }) + $(if (-not $r.oldRow) { ' The setting of earlier versions could not be updated, so an earlier version may use its own.' } else { '' }) + " $($tell.note)" }))
}

function Invoke-PimManagerSecondPersonDecide {
    <# approve | reject | cancel the request to switch it off. Returns @{ status; body }. #>
    param([Parameter(Mandatory)][ValidateSet('approve', 'reject', 'cancel')][string]$Decision, [string]$RequestId = '', [string]$Note = '', [AllowNull()][object]$Request = $null)
    $ans = { param([int]$s, $b) @{ status = $s; body = $b } }
    if (-not (Test-PimManagerPersonSuperAdmin)) { return (& $ans 403 ([ordered]@{ ok = $false; error = 'Only a signed-in SuperAdmin can decide this.' })) }
    if (-not "$RequestId".Trim()) { return (& $ans 400 ([ordered]@{ ok = $false; error = 'requestId is required' })) }
    $me = "$((Get-PimManagerRole).identity)".Trim(); $mfa = Get-PimManagerRequestMultifactor -Request $Request
    try { $r = Invoke-PimSecondPersonChangeDecision -ConnectionString (Get-PimManagerSettingCs) -RequestId $RequestId -Actor $me -ActorOid "$script:CurrentRequestOid" -Decision $Decision -Note $Note }
    catch {
        Write-PimManagerAuditEvent -Action "settings.second-person.$Decision" -Target 'SecondPersonApproval' -After ([ordered]@{ requestId = $RequestId; by = $me; error = "$($_.Exception.Message)" }) -Result 'error'
        return (& $ans 503 ([ordered]@{ ok = $false; error = 'The request could not be decided just now. A second person is still needed. Try again in a few minutes.' }))
    }
    $aud = [ordered]@{ requestId = $RequestId; maker = "$(if ($r.request) { $r.request.maker })"; by = $me; outcome = "$($r.code)"; reason = "$($r.reason)"; note = $Note; selfApproved = $false; approvedAlone = $false; multifactor = $mfa }
    Write-PimManagerAuditEvent -Action "settings.second-person.$Decision" -Target 'SecondPersonApproval' -After $aud -Result $(if ($r.ok) { 'ok' } else { 'refused' })
    if (-not $r.ok) {
        $st = switch ("$($r.code)") { 'same-person' { 403 } 'not-maker' { 403 } 'not-found' { 404 } default { 409 } }
        return (& $ans $st ([ordered]@{ ok = $false; code = "$($r.code)"; error = "$($r.reason)" }))
    }
    $note2 = "$($r.reason)"; $told = $null
    if ($Decision -eq 'approve') {
        $tell = Send-PimManagerSuperAdminNotice -Title 'One person can now approve alone' -Detail "$($r.request.maker) asked for it and $me approved it: in PIM Manager one person can now approve alone."
        $told = [bool]$tell.told; $note2 += " $($tell.note)"
        if (-not $r.oldRow) { $note2 += ' The setting of earlier versions could not be updated, so an earlier version may use its own.' }
    }
    return (& $ans 200 ([ordered]@{ ok = $true; code = "$($r.code)"; told = $told; note = $note2 }))
}

function Invoke-PimManagerSecondPersonRoute {
    # The routes of this file. Returns the HTTP status, or nothing when the path is not one of them.
    param($path, $req, $resp, $method)
    if ("$path" -notlike '/api/settings/second-person*') { return }
    $script:lastHeartbeat = Get-Date
    if ($path -eq '/api/settings/second-person' -and $method -eq 'GET') { Write-JsonResponse -Response $resp -Status 200 -Body (Get-PimManagerSecondPersonView); return 200 }
    $a = $null
    if ($path -eq '/api/settings/second-person' -and $method -eq 'PUT') {
        $body = Read-RequestJson -Request $req
        # only a real true / false: the text "false" would read as true
        if ($null -eq $body -or -not $body.PSObject.Properties['enabled'] -or $body.enabled -isnot [bool]) { $a = @{ status = 400; body = @{ ok = $false; error = 'enabled (true or false) is required' } } }
        else {
            $alone = [bool]($body.PSObject.Properties['confirmAlone'] -and $body.confirmAlone -is [bool] -and $body.confirmAlone)
            $a = Invoke-PimManagerSecondPersonSet -Enable $body.enabled -ConfirmAlone:$alone -Justification "$(if ($body.PSObject.Properties['justification']) { $body.justification })".Trim() -Request $req
        }
    } elseif ($path -match '^/api/settings/second-person/request/(approve|reject|cancel)$' -and $method -eq 'POST') {
        $act = $Matches[1]; $body = Read-RequestJson -Request $req
        $a = Invoke-PimManagerSecondPersonDecide -Decision $act -RequestId "$(if ($body) { $body.requestId })".Trim() -Note "$(if ($body -and $body.PSObject.Properties['note']) { $body.note })".Trim() -Request $req
    }
    if ($null -eq $a) { return }
    Write-JsonResponse -Response $resp -Status ([int]$a.status) -Body $a.body
    return [int]$a.status
}
