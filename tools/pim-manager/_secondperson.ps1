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

function Get-PimManagerAskerStop {
    <#
      GUARD-ASKER-1: at the second yes, is the person who asked still a SuperAdmin? Read now, not from memory. '' = yes; else the sentence
      that refuses. Matched on the object id; a record without one (an earlier version) on the sign-in name, and no match there tells nothing about the
      person. An access table that is proven not to be made yet holds nobody, as in Get-PimManagerRole. NEVER throws: not readable = refused.
    #>
    param([AllowEmptyString()][string]$Name = '', [AllowEmptyString()][string]$ObjectId = '')
    $who = $(if ("$Name".Trim()) { "$Name".Trim() } else { 'the person' })
    $unread = "it could not be read whether $who, who asked for this, is still a SuperAdmin. Nothing was released or changed. Try again in a few minutes."
    try {
        $ph = Get-PimManagerAccessPhase; $phase = "$($ph.phase)"
        if ($phase -notin 'table', 'transition') { return $unread }
        $noTable = ($phase -eq 'transition' -and $ph.tableAbsent)
        $script:PimTransitionSourceCache = $null   # the old access list is read again now too
        $super = $false; $inTable = $false
        if ("$ObjectId".Trim()) {
            $g = Find-PimAccessGrant -ConnectionString "$($script:PimSqlCs)" -ObjectId $ObjectId -TenantId (Get-PimManagerInstallTenantId)
            if (-not $g.ok -and -not $noTable) { return $unread }
            $inTable = [bool]$g.found; $super = ($g.found -and "$($g.role)" -eq 'SuperAdmin')
        } else {
            $all = Get-PimManagerSuperAdminAddresses
            if (-not $all.ok -and -not $noTable) { return $unread }
            $super = ("$Name".Trim() -and (@($all.addresses) + @($all.without)) -contains "$Name".Trim())
        }
        if (-not $inTable -and -not $super -and $phase -eq 'transition') {   # a grant in the table decides first
            $t = Get-PimManagerTransitionRole -Identity $Name -ObjectId $ObjectId
            if (-not $t.ok) { return $unread }
            $super = ($t.found -and "$($t.role)" -eq 'SuperAdmin')
        }
        if ($super) { return '' }
    } catch { return $unread }
    $then = 'Nothing was released or changed. Revoke or reject it here, and ask for it yourself if it is still needed.'
    if (-not "$ObjectId".Trim()) { return "this was asked in an earlier version, and the record does not tell for certain which account asked$(if ("$Name".Trim()) { " (it says $who)" }). $then" }
    return "$who, who asked for this, is not a SuperAdmin any more. $then"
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
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Detail, [string]$Headline = '', [string]$Tab = 'settings', [string]$Except = '',   # -Except: the one who did it
          # ADMIN-TAKEOVER-1: where all mail goes was changed. -Before = Get-PimManagerMailRoute from before it: this mail goes that way,
          # to each person's own address. It is handed over, not sent yet: told stays $false, the engine records the rest.
          [AllowNull()][hashtable]$Before = $null)
    $no = { param($why) [ordered]@{ told = $false; recipients = 0; without = @(); queueId = ''; note = "Nobody was told by mail: $why. Tell the other SuperAdmins yourself." } }
    try {
        $sa = Get-PimManagerSuperAdminAddresses
        if (-not $sa.ok) { return (& $no 'the list of SuperAdmins could not be read') }
        if ("$Except".Trim()) { $sa.addresses = @(@($sa.addresses) | Where-Object { $_ -ne "$Except".Trim() }) }
        if (-not @($sa.addresses).Count) { return (& $no "no $(if ("$Except".Trim()) { 'other ' })SuperAdmin has a mail address in PIM Manager") }
        $block = $(if ($Before) { Get-PimManagerMailWayBlock -Way $Before.way } else { Get-PimManagerMailBlock })
        if ($block) { return (& $no $block) }
        $tc = $null; try { $tc = Get-PimManagerTenantContext } catch { $tc = $null }
        $tokens = @{
            AlertTitle = $Title; AlertEvent = 'setting-change'; AlertDetail = $Detail; AlertTab = $Tab
            TenantName = "$(if ($tc) { $tc.tenantName })"; Instance = "$($script:PimInstanceName)"
            AlertHeadline = $(if ("$Headline".Trim()) { $Headline } else { $Title }); AlertAction = 'Check that this was intended. It is in the audit trail.'
            WhenUtc = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
            AlertWho = 'Customer'; AlertStatus = 'Warning'; AlertProblem = $Detail; AlertTodo = 'Check that this was intended.'; AlertFindings = @()
        }
        $q = Add-PimManagerNotifyRequest -MailType 'alert-notice' -Tokens $tokens -Recipients @($sa.addresses) -Event $(if ($Before) { 'mail-route-change' } else { 'setting-change' }) -Route $(if ($Before) { @{ before = $Before.way } } else { $null })
        if (-not $q -or -not $q.queued) { return (& $no 'the mail could not be handed to the engine') }
        $n = @($sa.addresses).Count
        if ($Before) {
            $note = "A mail to the other SuperAdmin$(if ($n -gt 1) { 's' }), each at their own address, is handed over to the engine. It goes out the way mail was sent before this change, within a few minutes."
            if (@($Before.way.allowlist).Count) { $note += ' But PIM Manager mailed only the addresses on its allow list, so some may not get it.' }
            if (@($sa.without).Count) { $note += " Not told, no mail address: $(@($sa.without) -join ', ')." }
            return [ordered]@{ told = $false; handedOver = $true; recipients = $n; without = @($sa.without); queueId = "$($q.id)"; note = $note }
        }
        $note = $(if ("$Except".Trim()) { "The engine mails the other SuperAdmin$(if ($n -gt 1) { 's' }) about it" } elseif ($n -eq 1) { 'The engine mails the SuperAdmin about it' } else { "The engine mails all $n SuperAdmins about it" }) + ', within a few minutes.'
        $det = Get-PimManagerMailDetour; if ($det) { $note += " But $det." }
        if (@($sa.without).Count) { $note += " Not told, no mail address: $(@($sa.without) -join ', ')." }
        return [ordered]@{ told = $true; recipients = $n; without = @($sa.without); queueId = "$($q.id)"; note = $note }
    } catch { return (& $no 'the mail could not be made') }
}

function Send-PimManagerCompanyNotice {
    <#
      GUARD-CHANGE-SECOND-1: one mail to the company's own addresses: the alert recipients (Alerting > Recipients), and when none is set the Support e-mail.
      Handed to the engine like every mail of the page. NEVER throws. Returns { handedOver; to; queueId; note } -- note = the sentence the page shows.
    #>
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Detail)
    $no = { param($why) [ordered]@{ handedOver = $false; to = @(); queueId = ''; note = "No mail could be sent: $why." } }
    try {
        $list = @((Get-PimManagerSettingObject -Name 'Alerting').recipients); $set = @($list | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^[^@\s]+@[^@\s]+$' } | Sort-Object -Unique)
        if (-not $set.Count) { $set = @("$(Get-PimSetting -Name 'SupportEmail')".Trim().Trim('"') | Where-Object { $_ -match '^[^@\s]+@[^@\s]+$' }) }
        if (-not $set.Count) { return (& $no 'the company has no address in PIM Manager (Alerting > Recipients)') }
        $block = Get-PimManagerMailBlock
        if ($block) { return (& $no $block) }
        $tc = $null; try { $tc = Get-PimManagerTenantContext } catch { $tc = $null }
        $tokens = @{
            AlertTitle = $Title; AlertEvent = 'setting-change'; AlertDetail = $Detail; AlertTab = 'guards'
            TenantName = "$(if ($tc) { $tc.tenantName })"; Instance = "$($script:PimInstanceName)"
            AlertHeadline = $Title; AlertAction = 'Check that this was intended. It is in the audit trail.'
            WhenUtc = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
            AlertWho = 'Customer'; AlertStatus = 'Warning'; AlertProblem = $Detail; AlertTodo = 'Check that this was intended.'; AlertFindings = @()
        }
        $q = Add-PimManagerNotifyRequest -MailType 'alert-notice' -Tokens $tokens -Recipients $set -Event 'setting-change'
        if (-not $q -or -not $q.queued) { return (& $no 'the mail could not be handed to the engine') }
        $note = "The engine mails $($set -join ', ') about it, within a few minutes."
        $det = Get-PimManagerMailDetour; if ($det) { $note += " But $det." }
        return [ordered]@{ handedOver = $true; to = $set; queueId = "$($q.id)"; note = $note }
    } catch { return (& $no 'the mail could not be made') }
}

function Get-PimManagerSuperAdminPeople {
    <# GUARD-CHANGE-SECOND-1: how many people count as SuperAdmin (now or in the last 72 hours), the one who asks included: @{ ok; count; until; error }. While the old access list still applies
       beside the access table the number is not known. NEVER throws. #>
    try {
        if ("$((Get-PimManagerAccessPhase).phase)" -ne 'table') { return @{ ok = $false; count = 0; error = 'the move to the new access list is not finished; the next update run does that' } }
        $me = Get-PimManagerRole
        return (Get-PimSecondPersonPeople -ConnectionString "$($script:PimSqlCs)" -TenantId (Get-PimManagerInstallTenantId) -MeName "$($me.identity)" -MeOid "$($me.objectId)")
    } catch { return @{ ok = $false; count = 0; error = "$(("$($_.Exception.Message)" -split "`n")[0])" } }
}

function Set-PimManagerGuardSecondPerson {
    <# The setting GuardReleaseSecondPerson, written and audited here only. THROWS = not saved. GUARD-CHANGE-SECOND-1: from on to off only with -ApprovedBy (the second
       SuperAdmin), or with -Alone = why one person was enough. #>
    param([Parameter(Mandatory)][bool]$Enabled, [Parameter(Mandatory)][string]$By, [string]$ApprovedBy = '', [string]$ReleaseId = '', [string]$Alone = '')
    $isOn = Test-PimGuardReleaseSecondPersonOn
    if (-not $Enabled -and $isOn -and -not $ApprovedBy -and -not $Alone) { throw 'SECOND-PERSON -- a second SuperAdmin must approve this. Nothing was changed.' }
    if ($ApprovedBy -and -not $isOn) { throw 'REFUSED -- the second person for a release is off already. Nothing was changed.' }
    $before = $null; try { $before = Get-PimManagerSettingObject -Name 'GuardReleaseSecondPerson' } catch { $before = $null }
    $val = [ordered]@{ enabled = $Enabled; by = $By; atUtc = [datetime]::UtcNow.ToString('o') }
    Set-PimManagerSettingObject -Name 'GuardReleaseSecondPerson' -Value $val
    $after = [ordered]@{}; foreach ($k in $val.Keys) { $after[$k] = $val[$k] }
    if ($ApprovedBy) { $after['approvedBy'] = $ApprovedBy }; if ($ReleaseId) { $after['releaseId'] = $ReleaseId }
    if ($Alone) { $after['doneAlone'] = $true; $after['whyAllowed'] = $Alone }
    Write-PimManagerAuditEvent -Action 'settings.guard-release-second-person' -Target 'GuardReleaseSecondPerson' -Before $before -After $after -Result 'ok'
}

function Send-PimManagerMailMovedNotice {
    <#
      ADMIN-TAKEOVER-1: mail about an administrator (a new one-time pass too) now goes to other addresses. Tells the people who got
      it before, and every SuperAdmin, each at their own address (never "all mail to one address"). Never the pass. The engine sends it
      and records whether the mail server took it. NEVER throws. Returns { told = $false; handedOver; queueId; note }.
    #>
    param([string[]]$People = @(), [string[]]$OldReceivers = @(), [string[]]$NewReceivers = @(), [string]$By = '')
    $no = { param($why) @{ told = $false; queueId = ''; note = "Nobody was told by mail: $why. Tell the people who got this mail before, and a SuperAdmin, yourself." } }
    try {
        $sa = Get-PimManagerSuperAdminAddresses
        $to = @(@(@($OldReceivers) + @($sa.addresses)) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Sort-Object -Unique)
        if (-not $to.Count) { return (& $no $(if ($sa.ok) { 'there was no address before, and no SuperAdmin has one in PIM Manager' } else { 'there was no address before, and the list of SuperAdmins could not be read' })) }
        $block = Get-PimManagerMailBlock
        if ($block) { return (& $no $block) }
        $h = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
        $new = @(@($NewReceivers) | Where-Object { "$_".Trim() })
        $tokens = @{
            People = (& $h (@($People) -join ', ')); ChangedBy = (& $h $By); PortalTab = 'accounts'
            NewReceivers = (& $h $(if ($new.Count) { $new -join ', ' } else { 'nobody (no address is set)' }))
            WhenUtc = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
        }
        $q = Add-PimManagerNotifyRequest -MailType 'mail-receiver-change' -Tokens $tokens -Recipients $to -Event 'mail-receiver-change' -Route @{ before = $null }
        if (-not $q -or -not $q.queued) { return (& $no 'the mail could not be handed to the engine') }
        $note = 'A mail about the new address is handed over to the engine for ' + $(if (@($OldReceivers).Count) { 'the people who got this mail before' + $(if (@($sa.addresses).Count) { ' and the SuperAdmins' } else { '' }) } else { 'the SuperAdmins' }) + ', each at their own address. It goes out within a few minutes.'
        if (-not $sa.ok) { $note += ' The SuperAdmins were not told: their list could not be read.' }
        try { if (@((Get-PimManagerEmailControlsStored).allowlist).Count) { $note += ' But PIM Manager mails only the addresses on its allow list, so some may not get it.' } } catch { }
        if (@($sa.without).Count) { $note += " Not told, no mail address: $(@($sa.without) -join ', ')." }
        return @{ told = $false; handedOver = $true; queueId = "$($q.id)"; note = $note }
    } catch { return (& $no 'the mail could not be made') }
}

# ---- ADMIN-TAKEOVER-1, second part: who changes where ALL mail goes -----------------------------------------------------------
# The sender, "all mail to one address" and the templates that carry a pass or a sign-in link are a SuperAdmin's. Each change is
# in the audit and the other SuperAdmins get a mail. A value from before the update is shown once to a SuperAdmin, on Home.
function Get-PimManagerSuperAdminTemplates {
    # The credential mails, the mails with a link to sign in with, and the warning that somebody's mail goes elsewhere.
    return @(@(Get-PimNotifyCredentialMailTypes) + @('rfa-notice', 'approval-request', 'approval-escalation', 'access-review-reminder', 'mail-receiver-change'))
}

function Test-PimManagerIsSuperAdmin {
    # The signed-in person's own role. An application with the Admin role passes the ordinary role check on a settings page, not this one.
    try { return ("$((Get-PimManagerRole).role)" -eq 'SuperAdmin') } catch { return $false }
}

function Get-PimManagerMailRouteWhy { 'Only a SuperAdmin can change this, because it decides who gets one-time passes and sign-in links.' }

function Write-PimManagerMailRouteRefusal {
    # Answers 403 and records it. Returns the status.
    param([Parameter(Mandatory)][object]$Response, [Parameter(Mandatory)][string]$What)
    $why = "$(Get-PimManagerMailRouteWhy) Nothing was saved."
    try { Write-PimManagerAuditEvent -Action 'mail.route.refused' -Target $What -Result 'refused' -After ([ordered]@{ role = "$((Get-PimManagerRole).role)"; reason = $why }) }
    catch { Write-Warning "[mail] the refusal could not be audited: $($_.Exception.Message)" }
    Write-JsonResponse -Response $Response -Status 403 -Body ([ordered]@{ ok = $false; error = $why; superAdminRequired = $true })
    return 403
}

function Get-PimManagerMailRoute {
    <# Where all mail goes now, as stored: @{ ok; mode; sender; relay; redirect; templates = @{ type -> hash }; way }. ok = $false when any
       of it could not be read (never "nothing is set"). way = what the engine needs to send a mail exactly so later, or $null; never a
       password, only the name of its place. NEVER throws. #>
    $o = @{ ok = $false; mode = ''; sender = ''; relay = ''; redirect = ''; templates = @{}; way = $null }
    try {
        $o.mode = "$(ConvertTo-PimMailMode -Value (Get-PimManagerSetting -Name 'MailMode'))"
        $o.sender = "$(Get-PimManagerSetting -Name 'MailSender')".Trim().Trim('"')
        $raw = Get-PimManagerSetting -Name 'SmtpRelay'
        $rc = $null
        if ($raw) { $rc = (ConvertTo-PimSmtpRelayConfig -Value $raw).config; $o.relay = "$($rc.host):$($rc.port)$(if ("$($rc.from)".Trim()) { " as $($rc.from)" })" }
        $pend = ConvertTo-PimSmtpFromPending -Value (Get-PimManagerSetting -Name (Get-PimSmtpFromPendingSettingName))
        if ($pend -and "$($pend.from)".Trim()) { $o.relay += ", new address waiting for its test mail: $($pend.from)" }
        $ec = Get-PimManagerEmailControlsStored
        if ($ec.readFailed) { return $o }
        $o.redirect = "$($ec.redirectAllTo)".Trim()
        $wm = $o.mode; if (-not $wm) { $wm = "$(ConvertTo-PimMailMode -Value $env:PIM_MailMode)" }; if (-not $wm) { $wm = 'sharedMailbox' }
        $o.way = @{ mode = $wm; sender = $(if ($o.sender) { $o.sender } else { "$($global:PIM_MailSender)".Trim() }); relay = $rc
                    allowlist = @(@($ec.allowlist) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
        $doc = ConvertTo-PimMailTemplateStoreDocument (Get-PimManagerSetting -Name (Get-PimMailTemplateStoreName))
        foreach ($t in Get-PimManagerSuperAdminTemplates) {
            $e = Get-PimMailTemplateEffective -Type $t -Document $doc -TemplateDir (Join-Path $solutionRoot 'templates/mail')
            $o.templates[$t] = $(if ($e) { Get-PimMailTemplateHash -Text "$($e.text)" } else { '' })
        }
        $o.ok = $true
    } catch { $o.ok = $false }
    return $o
}

function Get-PimManagerMailWayBlock {
    # '' when a mail can still go out the way mail was sent before a change; else why not.
    param([AllowNull()][hashtable]$Way = $null)
    try { $ec = Get-PimManagerEmailControlsStored; if ($ec -and -not $ec.readFailed -and [bool]$ec.killSwitch) { return 'all mail is switched off in PIM Manager' } } catch { }
    if (-not $Way) { return 'the mail settings from before this change could not be read' }
    if ($Way.mode -eq 'none') { return 'mail was switched off before this change' }
    if ($Way.mode -eq 'smtp') {
        $c = ConvertTo-PimSmtpRelayConfig -Value $Way.relay
        if (-not $c.ok) { return 'the mail server from before this change was not set up completely' }
        if (-not "$(Get-PimSmtpFromAddress -MailSender $Way.sender -Config $c.config)".Trim()) { return 'no mail sender was set up before this change' }
        return ''
    }
    if (-not "$($Way.sender)".Trim()) { return 'no mail sender was set up before this change' }
    return ''
}

function Compare-PimManagerMailRoute {
    # PURE. What changed, in words for a mail and the record: @( @{ what; before; after } ).
    param([Parameter(Mandatory)][hashtable]$Before, [Parameter(Mandatory)][hashtable]$After)
    $say = { param($v, $none) if ("$v".Trim()) { "$v" } else { $none } }
    if ($Before.mode -ne $After.mode) { @{ what = 'How mail is sent'; before = (& $say $Before.mode 'not set'); after = (& $say $After.mode 'not set') } }
    if ($Before.sender -ne $After.sender) { @{ what = 'The sender'; before = (& $say $Before.sender 'not set'); after = (& $say $After.sender 'not set') } }
    if ($Before.relay -ne $After.relay) { @{ what = 'The mail server'; before = (& $say $Before.relay 'not set'); after = (& $say $After.relay 'not set') } }
    if ($Before.redirect -ne $After.redirect) { @{ what = 'Where all mail goes'; before = (& $say $Before.redirect 'to each person'); after = (& $say $After.redirect 'to each person') } }
    foreach ($t in @($After.templates.Keys | Sort-Object)) { if ("$($Before.templates[$t])" -ne "$($After.templates[$t])") { @{ what = "The text of the mail '$t'"; before = 'the earlier text'; after = 'a new text' } } }
}

function Send-PimManagerMailRouteNotice {
    <# After a save: when where all mail goes has changed, tells the OTHER SuperAdmins, the way mail was sent before the change, and
       records it (told = $false: the engine's own record says whether the mail server took it). Returns the sentence for the page
       ('' = nothing changed). NEVER throws: the change stays saved. #>
    param([Parameter(Mandatory)][hashtable]$Before, [string]$Road = '')
    try {
        $now = Get-PimManagerMailRoute
        $list = @()
        if ($Before.ok -and $now.ok) { $list = @(Compare-PimManagerMailRoute -Before $Before -After $now); if (-not $list.Count) { return '' } }
        else { $list = @(@{ what = 'The mail settings'; before = 'could not be read'; after = 'saved again' }) }
        $by = Get-PimManagerActorName
        $detail = "$by changed how PIM Manager sends mail. " + (@($list | ForEach-Object { "$($_.what): from $($_.before) to $($_.after)." }) -join ' ') + ' One-time passes and sign-in links go this way too.'
        $me = ''; try { $me = "$((Get-PimManagerRole).identity)" } catch { }
        $n = Send-PimManagerSuperAdminNotice -Title 'How PIM Manager sends mail was changed' -Detail $detail -Except $me -Before $Before
        Write-PimManagerAuditEvent -Action 'mail.route.changed' -Target 'mail' -Result 'ok' -Before ([ordered]@{ changes = @($list | ForEach-Object { "$($_.what): $($_.before)" }) }) `
            -After ([ordered]@{ changes = @($list | ForEach-Object { "$($_.what): $($_.after)" }); by = $by; road = $Road; told = [bool]$n.told; handedOver = [bool]$n.handedOver; queueId = "$($n.queueId)"; note = "$($n.note)" })
        return "$($n.note)"
    } catch {
        Write-Warning "[mail] the other SuperAdmins were not told: $($_.Exception.Message)"
        return 'It is not known whether the other SuperAdmins were told by mail. Tell them yourself.'
    }
}

function Get-PimManagerMailImportRefusals {
    # The items of a settings import that would change where all mail goes: @( @{ name; reason } ). Asked when the caller is not a SuperAdmin.
    param([AllowNull()][AllowEmptyCollection()][object[]]$Items = @())
    foreach ($it in @($Items)) {
        if ($null -eq $it -or "$($it.state)" -eq 'same') { continue }
        $hit = $false
        if ("$($it.name)" -eq 'EmailControls') {
            $hit = "$(Get-PimFeatureCatalogValue -Object $it.current -Key 'redirectAllTo')".Trim() -ne "$(Get-PimFeatureCatalogValue -Object $it.value -Key 'redirectAllTo')".Trim()
        } elseif ("$($it.name)" -eq 'MailTemplates') {
            $a = ConvertTo-PimMailTemplateStoreDocument $it.current; $b = ConvertTo-PimMailTemplateStoreDocument $it.value
            foreach ($t in Get-PimManagerSuperAdminTemplates) {
                $x = $a.templates[$t]; $y = $b.templates[$t]
                if ((Get-PimMailTemplateHash -Text "$(if ($x) { $x.body })") -ne (Get-PimMailTemplateHash -Text "$(if ($y) { $y.body })")) { $hit = $true }
            }
        } elseif ("$($it.name)" -in @('MailMode', 'MailSender', 'MailSenderAddress', 'SmtpRelay', 'MailboxSetup')) { $hit = $true }
        if ($hit) { [pscustomobject]@{ name = "$($it.name)"; reason = (Get-PimManagerMailRouteWhy) } }
    }
}

function Get-PimManagerMailRouteView {
    # GET /api/mail-route: shown once, to the first SuperAdmin after the update. Unreadable = shown, said, and shown again next time.
    if (-not (Test-PimManagerIsSuperAdmin)) { return [ordered]@{ ok = $true; shown = $false } }
    $seen = $null
    try { $seen = Get-PimManagerSetting -Name 'MailRouteSeen' } catch { return [ordered]@{ ok = $true; shown = $true; known = $false; text = 'Where PIM Manager sends all mail could not be read. It is shown again next time.' } }
    if ($seen -and "$($seen.by)".Trim()) { return [ordered]@{ ok = $true; shown = $false } }
    $r = Get-PimManagerMailRoute
    if (-not $r.ok) { return [ordered]@{ ok = $true; shown = $true; known = $false; text = 'Where PIM Manager sends all mail could not be read. It is shown again next time.' } }
    return [ordered]@{ ok = $true; shown = $true; known = $true; mode = $r.mode; sender = $r.sender; relay = $r.relay; redirect = $r.redirect
        text = $(if ($r.redirect) { "All mail goes to one address: $($r.redirect)." } else { 'All mail goes to each person it is for.' }) }
}

function Set-PimManagerMailRouteSeen {
    # POST /api/mail-route/seen { sender; relay; redirect } = what the person saw. Returns @{ status; body }.
    param([AllowNull()][object]$Body)
    if (-not (Test-PimManagerIsSuperAdmin)) { return @{ status = 403; body = @{ ok = $false; error = 'Only a SuperAdmin can confirm this.' } } }
    $r = Get-PimManagerMailRoute
    if (-not $r.ok) { return @{ status = 503; body = @{ ok = $false; error = 'Where all mail goes could not be read just now. It is shown again next time.' } } }
    if ("$($Body.sender)".Trim() -ne $r.sender -or "$($Body.relay)".Trim() -ne "$($r.relay)".Trim() -or "$($Body.redirect)".Trim() -ne $r.redirect) { return @{ status = 409; body = @{ ok = $false; error = 'This has changed since you saw it. Look at it again.' } } }
    $by = Get-PimManagerActorName
    Set-PimManagerSetting -Name 'MailRouteSeen' -Value ([ordered]@{ by = $by; atUtc = [datetime]::UtcNow.ToString('o'); sender = $r.sender; relay = $r.relay; redirect = $r.redirect })
    Write-PimManagerAuditEvent -Action 'mail.route.seen' -Target 'mail' -Result 'ok' -After ([ordered]@{ by = $by; sender = $r.sender; relay = $r.relay; redirect = $r.redirect })
    return @{ status = 200; body = @{ ok = $true } }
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
    if ($st -eq 'failed' -and (Test-PimMailNotKnown -Reason $said)) { return (& $r 'unknown' $dontKnow $true) }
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

function Get-PimManagerCallerOid {
    # The object id of the person who asks or decides now, by the same rule as on the record of a guard (Add-PimManagerAskerId). '' = not known.
    if ($script:PimHosted) { return "$script:CurrentRequestOid".Trim().ToLowerInvariant() }
    if (-not (Get-Command Get-PimManagerLocalAccessKey -ErrorAction SilentlyContinue)) { return '' }
    return "$((Get-PimManagerLocalAccessKey).oid)".Trim().ToLowerInvariant()
}

function Get-PimManagerSecondPersonOpenRequest {
    <# The open request to switch the second person off, as THIS caller sees it, or $null when there is none (also when a second
       person is not needed). THROWS when it cannot be read. #>
    if (-not (Get-PimManagerSecondPerson).on) { return $null }
    $q = (Get-PimSecondPersonChange -ConnectionString (Get-PimManagerSettingCs)).request
    if (-not (Test-PimSecondPersonChangeOpen -Request $q)) { return $null }
    $mine = Test-PimSecondPersonSamePerson -A "$((Get-PimManagerRole).identity)" -AOid (Get-PimManagerCallerOid) -B $q.maker -BOid $q.makerOid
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
        $r = Invoke-PimSecondPersonSwitch -ConnectionString (Get-PimManagerSettingCs) -Enable $Enable -By $me -ByOid (Get-PimManagerCallerOid) -Justification $Justification -RecentSuperAdmins $recent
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
    try { $r = Invoke-PimSecondPersonChangeDecision -ConnectionString (Get-PimManagerSettingCs) -RequestId $RequestId -Actor $me -ActorOid (Get-PimManagerCallerOid) -Decision $Decision -Note $Note -AskerStop { param($q) Get-PimManagerAskerStop -Name "$($q.maker)" -ObjectId "$($q.makerOid)" } }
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
