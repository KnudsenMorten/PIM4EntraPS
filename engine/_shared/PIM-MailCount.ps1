<#
  PIM-MailCount.ps1 -- MAIL-COUNT-TRUE-1 (3.1.99): a job counts the mails that really went out.

  Send-PimJobAlertViaNotify answers $true once it HANDLED an alert: also when every send was refused, when every recipient switched
  it off, and when the same alert was raised a moment ago. Jobs counted that as "sent", so a run was green while nobody got the mail.
  The sender now leaves what really happened in $global:PIM_LastJobAlertResult; its boolean is unchanged for every other caller.

    Send-PimJobAlertCounted     sends one alert and answers with numbers: sent / held / failed / off / repeat + the reason
    Get-PimMailSendOutcome      PURE. one answer of Send-PimNotifyMail -> sent | held | failed + the reason
    Complete-PimJobMailResult   the job's own result with those numbers in it: nobody got it because sends were refused = the run
                                FAILS; held back (mail is off, no sender, not on the allow list, no recipients) or only some got it
                                = the run is a WARNING (amber on the Jobs page, one alert a day)
    Get-PimMailReasonKind       PURE. the free reason text -> one of a fixed set
    Get-PimMailWarning          PURE. the warning's sentence and class, from that fixed set only (MAIL-REASON-SAID-1)
  held = what Test-PimMailHoldReason calls a deliberate state, plus "nobody is set to receive it". off = the event is switched off on
  the Alerting page, or every recipient switched it off: their choice, never a warning; the same for an installation that is set to send
  no mail (mail mode none). The reason text can hold an address or a server's answer: it stays in the job's own detail. ASCII only; Windows PowerShell 5.1 and 7.
#>
Set-StrictMode -Off

function Get-PimMailSendOutcome {
    <# PURE. @{ state = sent | held | failed; reason }. No answer at all is a failure: nothing shows that a mail went out. #>
    param([AllowNull()][object]$Answer)
    if ($null -eq $Answer) { return @{ state = 'failed'; reason = 'the mail sender gave no answer' } }
    $ok = $false; $why = ''
    if ($Answer -is [System.Collections.IDictionary]) { $ok = [bool]$Answer['sent']; $why = "$($Answer['reason'])" }
    else { if ($Answer.PSObject.Properties['sent']) { $ok = [bool]$Answer.sent }; if ($Answer.PSObject.Properties['reason']) { $why = "$($Answer.reason)" } }
    if ($ok) { return @{ state = 'sent'; reason = '' } }
    # R6-01: MailMode none answers off = $true -- not sent by setting, held, never a failure
    $off = $false; if ($Answer -is [System.Collections.IDictionary]) { $off = [bool]$Answer['off'] } elseif ($Answer.PSObject.Properties['off']) { $off = [bool]$Answer.off }
    if ($off) { return @{ state = 'held'; reason = $(if ($why.Trim()) { $why } else { 'mail is switched off on purpose' }) } }
    if ((Get-Command Test-PimMailHoldReason -ErrorAction SilentlyContinue) -and (Test-PimMailHoldReason -Reason $why)) { return @{ state = 'held'; reason = $why } }
    return @{ state = 'failed'; reason = $(if ($why.Trim()) { $why } else { 'no reason given' }) }
}

function New-PimMailCount { <# PURE. #> @{ sent = 0; held = 0; failed = 0; off = 0; repeat = 0; reason = '' } }

function Add-PimMailCount {
    <# Adds -More to -Count (changed in place). The last reason that is not empty stays; the reason of a mail that was switched off never takes the place of another. #>
    param([Parameter(Mandatory)][hashtable]$Count, [AllowNull()][hashtable]$More)
    if ($null -eq $More) { return }
    foreach ($k in 'sent', 'held', 'failed', 'off', 'repeat') { $Count[$k] = [int]$Count[$k] + [int]$More[$k] }
    if ("$($More['reason'])".Trim() -and ([int]$More['held'] -or [int]$More['failed'] -or -not "$($Count['reason'])".Trim())) { $Count['reason'] = "$($More['reason'])" }
}

function Add-PimMailOutcome {
    <# Adds one answer of Send-PimNotifyMail to -Count (changed in place) and returns its outcome. #>
    param([Parameter(Mandatory)][hashtable]$Count, [AllowNull()][object]$Answer)
    $o = Get-PimMailSendOutcome -Answer $Answer
    $Count[$o.state] = [int]$Count[$o.state] + 1
    if ($o.reason) { $Count['reason'] = $o.reason }
    return $o
}

function Send-PimJobAlertCounted {
    <# Send-PimJobAlertViaNotify with -Alert (its parameters) -> New-PimMailCount's shape. NEVER throws: an exception is failed = 1. #>
    param([Parameter(Mandatory)][hashtable]$Alert)
    $c = New-PimMailCount
    if (-not (Get-Command Send-PimJobAlertViaNotify -ErrorAction SilentlyContinue)) { $c.failed = 1; $c.reason = 'the alert sender is not loaded'; return $c }
    $global:PIM_LastJobAlertResult = $null
    $handled = $false
    try { $handled = [bool](@(Send-PimJobAlertViaNotify @Alert) | Select-Object -Last 1) } catch { $c.failed = 1; $c.reason = "$($_.Exception.Message)"; return $c }
    $r = $global:PIM_LastJobAlertResult; $global:PIM_LastJobAlertResult = $null
    if ($r -is [hashtable]) { Add-PimMailCount -Count $c -More $r; return $c }
    # a sender that says no more than yes or no
    if ($handled) { $c.sent = 1 } else { $c.off = 1; $c.reason = 'the event is switched off, or nobody is set to receive it' }
    return $c
}

function Get-PimMailCountText {
    <# PURE. What did not go out, in one line; '' when everything did (or was switched off by the people it is for). #>
    param([Parameter(Mandatory)][hashtable]$Count)
    $bits = @()
    if ([int]$Count.failed) { $bits += "$([int]$Count.failed) mail(s) NOT sent" }
    if ([int]$Count.held) { $bits += "$([int]$Count.held) mail(s) held back" }
    if (-not $bits.Count) { return '' }
    return (($bits -join ', ') + $(if ("$($Count.reason)".Trim()) { " ($($Count.reason))" } else { '' }))
}

function Get-PimMailReasonKind {
    <#
      PURE. MAIL-REASON-SAID-1. The reason text of a mail that did not go out -> no-sender | off | off-on-purpose | nobody | other-account | refused | unknown.
      Keep in step with the reasons of Send-PimNotifyMail, Send-PimSmtpMail and Send-PimJobAlertViaNotify; any other text is unknown.
    #>
    param([AllowEmptyString()][string]$Reason = '')
    $t = ("$Reason" -replace '^\s*the same mail was refused earlier:', '').Trim()
    if ($t -match '^mail is switched off on purpose') { return 'off-on-purpose' }
    if ($t -in @('email kill switch on', 'email feature disabled')) { return 'off' }
    if ($t -eq 'no sender' -or $t -match '^(no From address: |the SMTP relay is not configured correctly|the SMTP relay password )' -or $t -match '^not sent: .*Get Started > Mail sender shows the fix') { return 'no-sender' }
    if ($t -eq 'the address belongs to another account now') { return 'other-account' }
    if ($t -in @('nobody is set to receive alerts', 'no recipient', 'recipient not on allowlist')) { return 'nobody' }
    if ($t -match '^(mail send DENIED as |SMTP relay .+ refused or failed: )' -or $t -match '\b(HTTP|Graph) ?[45]\d\d\b') { return 'refused' }
    return 'unknown'
}

function Get-PimMailWarning {
    <#
      PURE. MAIL-REASON-SAID-1. @{ summary; kind; class } of a run whose mail did not reach everybody. Every sentence is fixed: the reason text itself
      is never in it. MAIL-HELD-BACK = a mail setting an administrator can change; MAIL-NOT-SENT = everything else.
    #>
    param([Parameter(Mandatory)][hashtable]$Count)
    $why = switch (Get-PimMailReasonKind -Reason "$($Count.reason)") {
        'no-sender' { @('No working mail sender is set up. An administrator sets it up in PIM Manager: Get Started > Mail sender.', $true) }
        'off'       { @('Sending mail is switched off. An administrator can switch it on in PIM Manager: Settings > Mail & alerting.', $true) }
        'nobody'    { @('Nobody is set to receive it, or the address is not on the list of allowed addresses. An administrator sets this in PIM Manager: Settings > Mail & alerting.', $true) }
        'other-account' { @('The address of an owner belongs to another account now than when that owner was chosen. An administrator confirms the owner in PIM Manager: Reviews & controls > Departments & owners.', $true) }
        'refused'   { @('The mail service refused it or could not be reached.', $false) }
        default     { @('The reason is not known. The job''s own text in PIM Manager can say more.', $false) }
    }
    $what = if ([int]$Count.sent) { 'A mail of this job did not reach everybody.' } elseif ([int]$Count.failed) { 'A mail of this job could not be sent, so nobody got it.' } else { 'A mail of this job was held back, so nobody got it.' }
    # a kind that starts with 'customer' = the customer acts (Get-PimUplinkOutcomeAction)
    return @{ summary = "$what $($why[0])"; kind = $(if ($why[1]) { 'customer-mail-setting' } else { 'mail-not-sent' }); class = $(if ($why[1]) { 'MAIL-HELD-BACK' } else { 'MAIL-NOT-SENT' }) }
}

function Complete-PimJobMailResult {
    <#
      The job's result with the truth about its mails. -Result: what the job returns (changed in place and returned). Throws when
      sends were refused and nobody got the mail, so the run is recorded as failed -- call it LAST, after everything is saved.
      -WarnOnly: that is a warning too (a check whose findings are stored and shown whether or not the mail goes out).
    #>
    param([Parameter(Mandatory)][object]$Result, [Parameter(Mandatory)][hashtable]$Count, [Parameter(Mandatory)][string]$Job, [switch]$WarnOnly)
    $txt = Get-PimMailCountText -Count $Count
    if (-not $txt) { return $Result }
    $detail = "$($Result.detail); $txt"
    if ([int]$Count.failed -and -not [int]$Count.sent -and -not $WarnOnly) { throw "[$Job] $detail" }
    $had = $Result.PSObject.Properties['warning'] -and $Result.warning   # its own warning keeps its own words
    $offOk = -not [int]$Count.failed -and (Get-PimMailReasonKind -Reason "$($Count.reason)") -eq 'off-on-purpose'   # set to send no mail: said in the detail, no warning
    $set = @(, @('detail', $detail)); if (-not $had -and -not $offOk) { $w = Get-PimMailWarning -Count $Count; $set += @(@('warning', $true), @('warningKind', $w.kind), @('warningClass', $w.class), @('warningSummary', $w.summary)) }
    foreach ($p in $set) { $Result | Add-Member -NotePropertyName $p[0] -NotePropertyValue $p[1] -Force }
    return $Result
}
