<#
.SYNOPSIS
  INSTALL-HARDEN-1 (PIM §99, owner 2026-10-08) -- the PURE parts of the END-OF-INSTALL VERIFY and of the
  alert-recipient default. Offline-tested in tests/Test-PimInstallVerify.ps1.

.DESCRIPTION
  Owner: "make sure to [update the] install script with findings from today so it will not happen again. make sure that
  customers requesting a trial version will not have these issues". The 2026-10-08 installs ended "done" with no
  SuperAdmin (a build interrupted inside 'hosting' and resumed after it), no updater, no alert recipients and a mail
  sender only one of the two sending identities could use. Each was a step that had run -- or had been skipped -- without
  anything checking the RESULT. So every install path (single tenant, managing + managed tenant, the guided/trial install)
  ends with ONE verify that reads the result back, repairs what it can, prints one table and refuses "done" when a REQUIRED
  line fails.

  This file decides; Confirm-PimInstall.ps1 gathers (az / Graph / SQL / Exchange) and repairs. Nothing here touches Azure.

  A line is @{ id; title; required; state = ok | repaired | warning | waiting | failed | info; detail; fix }.
  The install is 'done' only when no REQUIRED line is 'failed'. 'warning' never blocks (it carries the exact next step);
  'waiting' never blocks either -- something OUTSIDE this install finishes it by itself (PIM 100.74: an ENROLLED managed
  tenant waits for its managing tenant to allow its network; the pull job retries every 5 minutes) -- it is a follow-up.
#>
#Requires -Version 5.1

# The stable line ids (support tickets and Invardia's status page refer to them), in table order, with the title shown.
$script:PimInstallVerifyLines = [ordered]@{
    'superadmins'        = 'SuperAdmins in the PIM Manager store'
    'updater'            = 'Updater job + update ring'
    'licence'            = 'Licence registered (+ install key)'
    'mailsender'         = 'Mail sender + every sending identity in scope'
    'alerting'           = 'Alert recipients'
    'engine-graph'       = 'Engine Microsoft Graph permissions'
    'engine-root-reader' = 'Engine Reader at the tenant root'
    'manager-rg-reader'  = 'Manager Reader on the PIM resource group'
    'engine-first-run'   = 'Engine first run'
    'scheduler'          = 'Scheduled jobs on + the tick has run'
    'telemetry'          = 'Invardia support link delivered'
    'engine-size'        = 'Engine job sized for the tenant'
    'easyauth'           = 'Sign-in (sign-in front or Easy Auth) + SuperAdmins allowed'
    'schema-owner'       = 'PIM''s database schemas belong to dbo'
    'support-sql'        = 'Invardia support: database access'
    'sql-host-rule'      = 'SQL setup host rule closed'
    'msp-registered'     = 'Registered on the managing tenant'
    'msp-subnet'         = 'Pull subnet allowed on the managing tenant'
    'msp-first-pull'     = 'First pull from the managing tenant'
}

function Get-PimInstallVerifyNetworkWaitText {
    # PURE. PIM 100.74: the ONE sentence an enrolled managed tenant shows while its managing tenant has not allowed its network.
    return 'waiting for the managing tenant to allow this network (usually within 5 minutes)'
}

function Get-PimInstallVerifyLineIds {
    <# PURE. The line ids a role checks, in order. Single + Master: the common lines. Slave (managed tenant): + the three MSP lines.
       PIM 100.75 (a managed-tenant install 2026-10-11): + 'scheduler' and 'telemetry' for EVERY role -- never required (a warning at most).
       PIM 100.116 (framework 4.1b): + 'support-sql' for EVERY role, BEFORE 'sql-host-rule' (it reads the database, and the
       rule's own line closes the window) -- never required: "in place" only on evidence, else a warning or "not named".
       SCHEMA-OWNER-1 (3.1.109): + 'schema-owner' for EVERY role, REQUIRED: a setup is not finished while a schema of PIM is not dbo's,
       or that cannot be read. (A private database: the setup's own database job makes the same check and fails.) #>
    param([ValidateSet('Single', 'Master', 'Slave')][string]$Role = 'Single')
    $ids = @('superadmins', 'updater', 'licence', 'mailsender', 'alerting', 'engine-graph', 'engine-root-reader', 'manager-rg-reader', 'engine-first-run', 'scheduler', 'telemetry', 'engine-size', 'easyauth', 'schema-owner', 'support-sql', 'sql-host-rule')
    if ($Role -eq 'Slave') { $ids += @('msp-registered', 'msp-subnet', 'msp-first-pull') }
    return $ids
}

function New-PimInstallVerifyRow {
    param([string]$Id, [string]$State, [string]$Detail = '', [string]$Fix = '', [bool]$Required = $true)
    $t = if ($script:PimInstallVerifyLines.Contains($Id)) { $script:PimInstallVerifyLines[$Id] } else { $Id }
    [pscustomobject][ordered]@{ id = $Id; title = $t; required = $Required; state = $State; detail = "$Detail"; fix = "$Fix" }
}

function Get-PimInstallLicenceKnockText {
    # PURE. INSTALL-LICENCE-KNOCK-1: the licence line's tail for a trial / Pro install without a licence -- whether the engine
    # has SENT the licence request to Invardia (LicenceRequestState.requestedUtc) or it is QUEUED (a 'licence-request' trigger).
    # '' when neither is known (the engine asks on its own 30-minute interval).
    param([AllowNull()]$Fact)
    $at = "$(Get-PimFactValue $Fact 'knockSentUtc')".Trim()
    if ($at) { $st = "$(Get-PimFactValue $Fact 'knockStatus')".Trim(); return "; the licence request was sent to Invardia at $at$(if ($st) { " (status: $st)" })" }
    if ([bool](Get-PimFactValue $Fact 'knockQueued')) { return '; the licence request is queued -- the engine sends it to Invardia on its next run (about 5 minutes)' }
    return ''
}

function Get-PimFactValue {
    # PURE. A field of a fact that may be a hashtable or an object; $null when absent.
    param([AllowNull()]$Fact, [string]$Name)
    if ($null -eq $Fact) { return $null }
    if ($Fact -is [System.Collections.IDictionary]) { if ($Fact.Contains($Name)) { return $Fact[$Name] }; return $null }
    $p = $Fact.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function Get-PimManagerAccessGap {
    <#
      PURE. Which of the wanted SuperAdmins are NOT a SuperAdmin in pim.Settings['ManagerAccess'] (case-insensitive).
      -Stored: the managerAccess entries (@{ identity; role }). Returns the missing UPNs (empty = all present).
    #>
    param([object[]]$Stored = @(), [string[]]$Want = @(), [switch]$BoundOnly)
    # -BoundOnly (FIRST-SUPERADMIN-1, Invardia 2026-11-20): only a SuperAdmin BOUND to an object id counts; a name-only entry
    # is never trusted as "the SuperAdmin is there" (Get-PimManagerAccessNameOnly reports it).
    $have = @{}
    foreach ($e in @($Stored | Where-Object { $_ })) {
        if ("$(Get-PimFactValue $e 'role')".Trim() -ne 'SuperAdmin') { continue }
        if ($BoundOnly -and -not (Test-PimManagerAccessEntryBound $e)) { continue }
        $have["$(Get-PimFactValue $e 'identity')".Trim().ToLowerInvariant()] = $true
    }
    return @(@($Want | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) | Where-Object { -not $have.ContainsKey($_.ToLowerInvariant()) })
}

function Test-PimManagerAccessEntryBound {
    # PURE. Is this ManagerAccess entry bound to an Entra object id (a GUID objectId)?
    param([AllowNull()]$Entry)
    return ("$(Get-PimFactValue $Entry 'objectId')".Trim() -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
}

function Get-PimManagerAccessNameOnly {
    <#
      PURE. FIRST-SUPERADMIN-1 (Invardia 2026-11-20, "the install check's repair by name goes"): the SuperAdmin entries of
      pim.Settings['ManagerAccess'] that carry NO object id -- a name only. They are REPORTED (a finding with the name), never
      trusted as an administrator by the install check and never rewritten by it. Returns their names.
    #>
    param([object[]]$Stored = @())
    return @(@($Stored | Where-Object { $_ -and "$(Get-PimFactValue $_ 'role')".Trim() -eq 'SuperAdmin' -and -not (Test-PimManagerAccessEntryBound $_) }) |
             ForEach-Object { "$(Get-PimFactValue $_ 'identity')".Trim() } | Where-Object { $_ })
}

function Resolve-PimAlertRecipientsPlan {
    <#
      PURE. INSTALL-HARDEN-1 item 5 -- who gets the alerts after an install. "Alert recipients EMPTY after install (no alert
      reached anyone)": nothing ever wrote pim.Settings['Alerting'].recipients, so every alert rendered and went nowhere.
        * the stored list is NOT empty            -> 'keep' (an install never overwrites what an administrator chose)
        * -Explicit (alertRecipients / -AlertRecipients; the trial: the requester's address) -> 'set' those
        * else the SuperAdmins' MAIL addresses   -> 'set' (resolved UPN -> mail by the caller; one without a mailbox is skipped)
        * nothing usable                          -> 'none' (a warning with the GUI path, never a guess)
      -SuperAdminMail: @(@{ upn; mail }) -- mail '' = no mailbox (skipped, named in the reason).
      Returns @{ action = keep|set|none; recipients[]; skipped[]; reason }.
    #>
    param([string[]]$Current = @(), [string[]]$Explicit = @(), [object[]]$SuperAdminMail = @())
    $isMail = { param($s) "$s" -match '^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$' }
    $cur = @(@($Current) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if ($cur.Count) { return @{ action = 'keep'; recipients = $cur; skipped = @(); reason = "already set ($($cur -join ', ')) -- left as it is" } }
    $exp = @(@($Explicit) | ForEach-Object { "$_" -split '[,;]' } | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $badExp = @($exp | Where-Object { -not (& $isMail $_) })
    $exp = @($exp | Where-Object { & $isMail $_ } | Select-Object -Unique)
    if ($exp.Count) { return @{ action = 'set'; recipients = $exp; skipped = $badExp; reason = "from the install's alert recipients: $($exp -join ', ')" } }
    $rec = New-Object System.Collections.Generic.List[string]; $skipped = New-Object System.Collections.Generic.List[string]
    foreach ($s in @($SuperAdminMail | Where-Object { $_ })) {
        $m = "$(Get-PimFactValue $s 'mail')".Trim(); $u = "$(Get-PimFactValue $s 'upn')".Trim()
        if ($m -and (& $isMail $m)) { if (-not $rec.Contains($m)) { $rec.Add($m) } } elseif ($u) { $skipped.Add($u) }
    }
    if ($rec.Count) { return @{ action = 'set'; recipients = @($rec); skipped = @($skipped); reason = "the SuperAdmins' mailboxes: $(@($rec) -join ', ')$(if ($skipped.Count) { " (no mailbox, skipped: $(@($skipped) -join ', '))" })" } }
    return @{ action = 'none'; recipients = @(); skipped = @($skipped)
              reason = $(if ($skipped.Count) { "no SuperAdmin has a mailbox ($(@($skipped) -join ', ')) and no alert recipients were given" } else { 'no alert recipients were given and no SuperAdmin is known' }) }
}

function ConvertTo-PimAlertingValue {
    <#
      PURE. The pim.Settings['Alerting'] value with -Recipients, in EXACTLY the shape the Manager's PUT /api/alerting writes
      (Open-PimManager.ps1 Set-PimAlertingConfig): recipients, digestRecipients, tierReportRecipients, events, webhookUrl,
      webhookKind. Everything already stored (the per-report lists, the event switches, the webhook) is KEPT; a missing
      event defaults ON, as the Manager does.
    #>
    param([AllowNull()]$Current, [string[]]$Recipients = @(),
          [string[]]$EventCatalog = @('engine-failure', 'drift', 'expiring-access', 'break-glass', 'sessions-revoked', 'coverage', 'target-missing', 'pending-uncommitted', 'customer-ca-cert', 'sign-in-proof', 'database-job'))
    $cur = $Current
    if ($cur -is [string]) { try { $cur = $cur | ConvertFrom-Json } catch { $cur = $null } }
    $list = { param($v) @(@($v) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
    $ev = [ordered]@{}
    $curEv = Get-PimFactValue $cur 'events'
    # 100.40 (f) / framework 12.16: a row in the person-set form (marker defaultsModel = 'person-set-1') holds ONLY the
    # switches a person set -- they are kept exactly as stored (never filled in, which would freeze today's defaults) and
    # the marker is kept. An older whole row keeps its shape (the readers' migration rule resolves it).
    $personSet = ("$(Get-PimFactValue $cur 'defaultsModel')" -eq 'person-set-1')
    if ($personSet) {
        if ($curEv -is [System.Collections.IDictionary]) { foreach ($k in @($curEv.Keys)) { if ($null -ne $curEv[$k]) { $ev["$k"] = [bool]$curEv[$k] } } }
        elseif ($null -ne $curEv) { foreach ($p in @($curEv.PSObject.Properties)) { if ($null -ne $p.Value) { $ev["$($p.Name)"] = [bool]$p.Value } } }
    } else {
        foreach ($e in $EventCatalog) {
            $v = Get-PimFactValue $curEv $e
            $ev[$e] = $(if ($null -ne $v) { [bool]$v } else { $true })
        }
    }
    $kind = "$(Get-PimFactValue $cur 'webhookKind')".Trim().ToLowerInvariant(); if ($kind -notin 'teams', 'generic') { $kind = 'generic' }
    $out = [ordered]@{}
    if ($personSet) { $out['defaultsModel'] = 'person-set-1' }
    $out['recipients']           = @(& $list $Recipients)
    $out['digestRecipients']     = @(& $list (Get-PimFactValue $cur 'digestRecipients'))
    $out['tierReportRecipients'] = @(& $list (Get-PimFactValue $cur 'tierReportRecipients'))
    $out['events']               = $ev
    $out['webhookUrl']           = "$(Get-PimFactValue $cur 'webhookUrl')".Trim()
    $out['webhookKind']          = $kind
    # a field this script does not know (e.g. throttledAfterRuns / throttledAfterHours) is KEPT, never dropped
    $known = @('defaultsModel', 'recipients', 'digestRecipients', 'tierReportRecipients', 'events', 'webhookUrl', 'webhookKind')
    if ($cur -is [System.Collections.IDictionary]) { foreach ($k in @($cur.Keys)) { if ("$k" -notin $known) { $out["$k"] = $cur[$k] } } }
    elseif ($cur -is [System.Management.Automation.PSCustomObject]) { foreach ($p in @($cur.PSObject.Properties)) { if ("$($p.Name)" -notin $known) { $out["$($p.Name)"] = $p.Value } } }
    $out
}

function Get-PimManagerSignInRegistration {
    <#
      PURE. GUIDED-INSTALL-FRONT (2026-10-21): which sign-in protects the PIM Manager, and which application decides who may
      sign in -- read from the RUNNING app (-App, the container app) and its auth config (-Auth = authConfigs/current .properties).
        a 'signin-front' container            -> layer 'signin-front', appId = its SIGNIN_CLIENT_ID; missing[] = the front's
                                                 state / access-token settings that are not set (SIGNIN_SQL_SERVER,
                                                 SIGNIN_SQL_DATABASE, SIGNIN_KEYVAULT_KEY_ID, SIGNIN_UPSTREAM_SCOPE), and
                                                 'Easy Auth still on' when both are on
        else Easy Auth on                      -> layer 'easyauth', appId = its registration's client id
        else                                   -> layer 'none' (the PIM Manager would answer without a sign-in)
      @{ layer; appId; missing[]; reason }.
    #>
    param([AllowNull()][object]$App, [AllowNull()][object]$Auth)
    $eaOn = $false; if ($Auth -and $Auth.platform -and $Auth.platform.PSObject.Properties['enabled']) { $eaOn = [bool]$Auth.platform.enabled }
    $fr = $null
    if ($App -and $App.properties -and $App.properties.template) { $fr = @(@($App.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'signin-front' }) | Select-Object -First 1 }
    if ($fr) {
        $envOf = { param($n) "$(@(@($fr.env) | Where-Object { $_ -and "$($_.name)" -eq $n } | ForEach-Object { $_.value }) | Select-Object -First 1)".Trim() }
        $miss = @('SIGNIN_SQL_SERVER', 'SIGNIN_SQL_DATABASE', 'SIGNIN_KEYVAULT_KEY_ID', 'SIGNIN_UPSTREAM_SCOPE' | Where-Object { -not (& $envOf $_) })
        if ($eaOn) { $miss += 'Easy Auth still on' }
        return @{ layer = 'signin-front'; appId = (& $envOf 'SIGNIN_CLIENT_ID'); missing = @($miss); reason = $(if ($miss.Count) { "the sign-in front lacks: $($miss -join ', ')" } else { 'the sign-in front (state in the database, Key Vault-wrapped keys, access token)' }) }
    }
    if ($eaOn) {
        $id = ''; if ($Auth.identityProviders -and $Auth.identityProviders.azureActiveDirectory -and $Auth.identityProviders.azureActiveDirectory.registration) { $id = "$($Auth.identityProviders.azureActiveDirectory.registration.clientId)".Trim() }
        return @{ layer = 'easyauth'; appId = $id; missing = @(); reason = 'Easy Auth' }
    }
    return @{ layer = 'none'; appId = ''; missing = @(); reason = 'neither the sign-in front nor Easy Auth protects the PIM Manager -- it would answer without a sign-in' }
}

function Test-PimEasyAuthSignInAllowed {
    <#
      PURE. May every SuperAdmin sign in to the Manager?
        -Enabled            : the Container App's authConfig platform.enabled
        -AssignmentRequired : the Easy Auth application's appRoleAssignmentRequired (false = every member account may)
        -AssignedPrincipalIds : the principal ids in its appRoleAssignedTo (users and groups)
        -SuperAdmins        : @(@{ upn; id; groupIds[] }) -- id '' = not found in the directory
      Returns @{ ok; enabled; notAllowed[]; reason }.
    #>
    param([bool]$Enabled, [bool]$AssignmentRequired, [string[]]$AssignedPrincipalIds = @(), [object[]]$SuperAdmins = @())
    if (-not $Enabled) { return @{ ok = $false; enabled = $false; notAllowed = @(); reason = 'Easy Auth is NOT enabled on the PIM Manager -- it would answer without a sign-in' } }
    $assigned = @{}; foreach ($i in @($AssignedPrincipalIds)) { if ("$i".Trim()) { $assigned["$i".Trim().ToLowerInvariant()] = $true } }
    $no = New-Object System.Collections.Generic.List[string]
    foreach ($s in @($SuperAdmins | Where-Object { $_ })) {
        $upn = "$(Get-PimFactValue $s 'upn')".Trim(); $id = "$(Get-PimFactValue $s 'id')".Trim()
        if (-not $id) { $no.Add("$upn (not found in the directory)"); continue }
        if (-not $AssignmentRequired) { continue }
        $hit = $assigned.ContainsKey($id.ToLowerInvariant())
        if (-not $hit) { foreach ($g in @(Get-PimFactValue $s 'groupIds')) { if ($assigned.ContainsKey("$g".Trim().ToLowerInvariant())) { $hit = $true; break } } }
        if (-not $hit) { $no.Add($upn) }
    }
    if ($no.Count) { return @{ ok = $false; enabled = $true; notAllowed = @($no); reason = "may NOT sign in: $(@($no) -join ', ')" } }
    return @{ ok = $true; enabled = $true; notAllowed = @(); reason = $(if ($AssignmentRequired) { 'enabled; every SuperAdmin is assigned (directly or through a group)' } else { 'enabled; every member account of the tenant may sign in' }) }
}

function Test-PimSupportAppIsSqlAdmin {
    <#
      PURE. SUPPORT-APP-DB-1: is the SQL server's Microsoft Entra administrator (-AdminSid) the Invardia Support app itself?
      Azure stores an application there by its client id OR by its service principal's object id, so BOTH are compared. An empty
      id never matches.
    #>
    param([AllowEmptyString()][string]$AdminSid = '', [AllowEmptyString()][string]$SupportAppId = '', [AllowEmptyString()][string]$SupportObjectId = '')
    $sid = "$AdminSid".Trim()
    if (-not $sid) { return $false }
    return [bool](@(@("$SupportAppId".Trim(), "$SupportObjectId".Trim()) | Where-Object { $_ -and $_ -ieq $sid }).Count)
}

function Get-PimInstallVerifyRows {
    <#
      PURE. One row per line of -Role, from the gathered -Facts (keyed by line id; a missing fact = could not be read).
      -Fix: a hashtable of line id -> the exact fix command (built by the gatherer with this environment's values).
      -LicenceExpected: Pro / trial / MSP (the licence line is REQUIRED); otherwise it is 'info' (free edition).
      -LicenceLater: a trial / Pro install deployed WITHOUT a licence (ONE-LINE-INSTALL, owner 2026-11-02): the administrator
       adds it in PIM Manager > Settings > Licence after the install, so every licence problem is a WARNING (never a stop).
      -EnrollmentWait: an ENROLLED managed tenant (PIM 100.74, framework 8.15 ENROLL-SIGNAL). Its managing tenant allows the
       pull subnet BY ITSELF within minutes of the install, so a subnet not allowed yet and a first pull refused (403) are
       'waiting' (a follow-up, never a failure). The pull job retries on its own 5-minute trigger.
    #>
    param([ValidateSet('Single', 'Master', 'Slave')][string]$Role = 'Single', [hashtable]$Facts = @{}, [hashtable]$Fix = @{}, [bool]$LicenceExpected = $false,
          [bool]$EnrollmentWait = $false, [bool]$LicenceLater = $false)
    $waitText = Get-PimInstallVerifyNetworkWaitText
    $rows = New-Object System.Collections.Generic.List[object]
    $fx = { param($id) if ($Fix.ContainsKey($id)) { "$($Fix[$id])" } else { '' } }
    foreach ($id in (Get-PimInstallVerifyLineIds -Role $Role)) {
        $f = if ($Facts.ContainsKey($id)) { $Facts[$id] } else { $null }
        $repaired = [bool](Get-PimFactValue $f 'repaired')
        $okState = if ($repaired) { 'repaired' } else { 'ok' }
        $readable = ($null -ne $f) -and ((Get-PimFactValue $f 'readable') -ne $false)
        $readErr = "$(Get-PimFactValue $f 'error')".Trim()
        # a STORE read that failed (Confirm-PimInstall marks it store = $true) is worded as unreadable -- "not checked (could
        # not read the store: <reason>)" -- never as the thing being missing; a required line stays not-done (fail closed).
        $unread = if ($null -ne $f -and [bool](Get-PimFactValue $f 'store')) { "not checked (could not read the store$(if ($readErr) { ": $readErr" }))" }
                  else { "could not be read$(if ($readErr) { ": $readErr" })" }
        switch ($id) {
            'superadmins' {
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'failed' $unread (& $fx $id))); break }
                # FIRST-SUPERADMIN-1 (Invardia 2026-11-20): only a SuperAdmin BOUND to an object id counts; a name-only
                # SuperAdmin entry is REPORTED by name (never trusted, never rewritten by the check)
                $want = @(Get-PimFactValue $f 'want' | Where-Object { "$_".Trim() })
                $stAll = @(Get-PimFactValue $f 'stored')
                $nameOnly = @(Get-PimManagerAccessNameOnly -Stored $stAll)
                $noTxt = $(if ($nameOnly.Count) { "; name-only SuperAdmin entr$(if ($nameOnly.Count -eq 1) { 'y' } else { 'ies' }) (no object id -- NOT trusted and not repaired by this check): $($nameOnly -join ', ')" } else { '' })
                $bound = @($stAll | Where-Object { $_ -and "$(Get-PimFactValue $_ 'role')".Trim() -eq 'SuperAdmin' -and (Test-PimManagerAccessEntryBound $_) })
                if (-not $want.Count) {
                    if ($bound.Count) { $rows.Add((New-PimInstallVerifyRow $id $(if ($nameOnly.Count) { 'warning' } else { $okState }) "SuperAdmin (bound to an object id): $(@($bound | ForEach-Object { "$(Get-PimFactValue $_ 'identity')" }) -join ', ')$noTxt" (& $fx $id))) }
                    else { $rows.Add((New-PimInstallVerifyRow $id 'failed' "no SuperAdmin was named for this install -- nobody can administer it$noTxt" (& $fx $id))) }
                    break
                }
                $miss = @(Get-PimManagerAccessGap -Stored $stAll -Want $want -BoundOnly)
                if ($miss.Count) { $rows.Add((New-PimInstallVerifyRow $id 'failed' "NOT a SuperAdmin bound to an object id: $($miss -join ', ')$noTxt" (& $fx $id))) }
                elseif ($nameOnly.Count) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "SuperAdmin: $($want -join ', ')$noTxt" (& $fx $id))) }
                else { $rows.Add((New-PimInstallVerifyRow $id $okState "SuperAdmin: $($want -join ', ')$(if ($repaired) { ' (written by the verify)' })")) }
            }
            'updater' {
                if ([bool](Get-PimFactValue $f 'notApplicable')) { $rows.Add((New-PimInstallVerifyRow $id 'info' "$(Get-PimFactValue $f 'reason')" '' $false)); break }
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'failed' $unread (& $fx $id))); break }
                if (-not [bool](Get-PimFactValue $f 'jobExists')) { $rows.Add((New-PimInstallVerifyRow $id 'failed' 'the updater job does not exist -- this environment will never update itself' (& $fx $id))); break }
                $ring = "$(Get-PimFactValue $f 'ringEnv')".Trim(); $want = "$(Get-PimFactValue $f 'wantRing')".Trim()
                if (-not $ring) { $rows.Add((New-PimInstallVerifyRow $id 'failed' 'the updater job carries no PIM_UPDATE_RING -- the ring gate refuses every roll' (& $fx $id))); break }
                if ($want -and $ring -ne $want) { $rows.Add((New-PimInstallVerifyRow $id 'failed' "the updater job is on ring $ring, the install asked for ring $want" (& $fx $id))); break }
                if ([bool](Get-PimFactValue $f 'seedSupported')) {
                    $sr = "$(Get-PimFactValue $f 'stateRing')".Trim()
                    if (-not $sr) { $rows.Add((New-PimInstallVerifyRow $id 'failed' "job ring $ring, but the store has no update-state record (the Manager shows 'not recorded')" (& $fx $id))); break }
                }
                $rows.Add((New-PimInstallVerifyRow $id $okState "job exists, ring $ring read back$(if ([bool](Get-PimFactValue $f 'seedSupported')) { '; update-state record present' })$(if ($repaired) { ' (re-installed by the verify)' })"))
            }
            'licence' {
                if (-not $LicenceExpected -and -not $LicenceLater) { $rows.Add((New-PimInstallVerifyRow $id 'info' 'free edition -- no licence expected' '' $false)); break }
                # LicenceLater: the licence is added after the install -- each problem below is a reminder, never a stop
                $bad = if ($LicenceLater) { 'warning' } else { 'failed' }; $req = -not $LicenceLater
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id $bad $unread (& $fx $id) $req)); break }
                if (-not [bool](Get-PimFactValue $f 'present')) {
                    if ($LicenceLater) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "no licence yet -- sign in to PIM Manager and add your licence in Settings > Licence; the Pro features switch on with it$(Get-PimInstallLicenceKnockText -Fact $f)" (& $fx $id) $false)); break }
                    $rows.Add((New-PimInstallVerifyRow $id 'failed' 'no licence is registered -- the Pro features are off' (& $fx $id))); break
                }
                $st = "$(Get-PimFactValue $f 'status')".Trim()
                $why = "$(Get-PimFactValue $f 'reason')".Trim()
                if ($st -and $st -notin 'Valid', 'Grace') { $rows.Add((New-PimInstallVerifyRow $id $bad "the licence is $st$(if ($why) { " ($why)" })" (& $fx $id) $req)); break }
                if ([bool](Get-PimFactValue $f 'installKey')) { $rows.Add((New-PimInstallVerifyRow $id 'ok' 'registered; install key stored')); break }
                if ([bool](Get-PimFactValue $f 'claimQueued')) { $rows.Add((New-PimInstallVerifyRow $id 'warning' 'registered; the install key claim is queued -- the engine claims it on its next run (about 5 minutes)' (& $fx $id))); break }
                $rows.Add((New-PimInstallVerifyRow $id $bad 'registered, but no install key is stored or queued -- Pro updates cannot be pulled' (& $fx $id) $req))
            }
            'mailsender' {
                # Owner 2026-10-08: "mail is optional" -- an incomplete mail setup is ALWAYS a warning with the exact fix (Get Started >
                # Mail sender shows each prerequisite), never a failed install.
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'warning' $unread (& $fx $id) $false)); break }
                $sender = "$(Get-PimFactValue $f 'sender')".Trim()
                $deferred = "$(Get-PimFactValue $f 'deferredReason')".Trim()
                if (-not $sender) {
                    if ($deferred) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "no mail sender yet ($deferred) -- the environment is MAIL-MUTE until it is set" (& $fx $id))) }
                    else { $rows.Add((New-PimInstallVerifyRow $id 'warning' 'no mail sender is set -- TAPs and alerts are rendered and delivered nowhere' (& $fx $id))) }
                    break
                }
                # INSTALL-FIX (100.25 item 4): MailSender is the mailbox's UPN on purpose (BUG-296: Graph sends by UPN), often on the
                # initial domain -- but the customer chose the PRIMARY SMTP address (name@their domain). Show that one, the UPN as detail.
                $addr = "$(Get-PimFactValue $f 'address')".Trim()
                if ($addr -and $addr -ine $sender) { $sender = "$addr (mailbox UPN $sender)" }
                if (-not [bool](Get-PimFactValue $f 'exoReachable')) {
                    $rows.Add((New-PimInstallVerifyRow $id 'warning' "sender $sender set; Exchange is not reachable for the installer, so the send rights could not be tested$(if ("$(Get-PimFactValue $f 'exoError')".Trim()) { " ($(Get-PimFactValue $f 'exoError'))" })" (& $fx $id))); break
                }
                $ids = @(Get-PimFactValue $f 'identities' | Where-Object { $_ })
                if (-not $ids.Count) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "sender $sender set, but no sending identity (engine job, Manager) was found" (& $fx $id))); break }
                $out = @($ids | Where-Object { (Get-PimFactValue $_ 'inScope') -ne $true } | ForEach-Object { "$(Get-PimFactValue $_ 'label')" })
                if ($out.Count) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "sender ${sender}: NOT in scope for $($out -join ', ') -- Exchange refuses their mail" (& $fx $id))) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'ok' "sender $sender; in scope for $(@($ids | ForEach-Object { "$(Get-PimFactValue $_ 'label')" }) -join ', ')")) }
            }
            'alerting' {
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'failed' $unread (& $fx $id))); break }
                $r = @(Get-PimFactValue $f 'recipients' | Where-Object { "$_".Trim() })
                if ($r.Count) { $rows.Add((New-PimInstallVerifyRow $id $okState "$($r -join ', ')$(if ($repaired) { ' (set by the verify)' })")) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'failed' "EMPTY -- no alert reaches anyone$(if ("$(Get-PimFactValue $f 'reason')".Trim()) { " ($(Get-PimFactValue $f 'reason'))" })" (& $fx $id))) }
            }
            'engine-graph' {
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'failed' $unread (& $fx $id))); break }
                $miss = @(Get-PimFactValue $f 'missing' | Where-Object { "$_".Trim() })
                $n = [int](Get-PimFactValue $f 'required')
                # ADMIN-DISABLE-PROTECTED-1 (b): the engine's Entra role Privileged Authentication Administrator is part of this
                # line. Only a fact that READ the roles (dirRolesReadable) can report it missing; an older / unread fact never does.
                $dirRead = ((Get-PimFactValue $f 'dirRolesReadable') -eq $true)
                $dirMiss = @(if ($dirRead) { @(Get-PimFactValue $f 'dirRolesMissing' | Where-Object { "$_".Trim() }) })
                $dirText = if ($dirMiss.Count) { "the Entra role $($dirMiss -join ', ') is missing -- PIM cannot disable or re-enable an admin that is a member of a role-assignable group" } else { '' }
                if ($miss.Count) { $rows.Add((New-PimInstallVerifyRow $id 'failed' ("$($miss.Count) of $n missing: $($miss -join ', ')" + $(if ($dirText) { "; $dirText" })) (& $fx $id))) }
                elseif ($dirMiss.Count) { $rows.Add((New-PimInstallVerifyRow $id 'failed' "all $n required app roles held, but $dirText" (& $fx $id))) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'ok' ("all $n required app roles held" + $(if ($dirRead) { '; the Entra role Privileged Authentication Administrator is held' })))) }
            }
            'engine-root-reader' {
                if (-not $readable -and -not [bool](Get-PimFactValue $f 'refused')) { $rows.Add((New-PimInstallVerifyRow $id 'failed' $unread (& $fx $id))); break }
                if ((Get-PimFactValue $f 'reader') -eq $true) { $rows.Add((New-PimInstallVerifyRow $id $okState "Reader at $(Get-PimFactValue $f 'scope')$(if ($repaired) { ' (granted by the verify)' })")) }
                elseif ([bool](Get-PimFactValue $f 'refused')) {
                    # §97 (owner 2026-10-08): the root grant NEVER stops an install -- assigning at the tenant root needs a
                    # right there the installer often does not hold. The grant was attempted and refused: a WARNING with the
                    # exact command for a Global Administrator (Get Started > Engine permissions shows the same).
                    $rows.Add((New-PimInstallVerifyRow $id 'warning' 'NO Reader at the tenant root, and the installer may not grant it there -- Discovery cannot see management groups or subscriptions until a Global Administrator runs the command' (& $fx $id)))
                }
                # owner 2026-10-08 ("rgr 1"): the root Reader follows the mail pattern -- a WARNING with the exact command, never a stop.
                else { $rows.Add((New-PimInstallVerifyRow $id 'warning' 'NO Reader at the tenant root -- Discovery cannot see management groups or subscriptions until a Global Administrator runs the command' (& $fx $id))) }
            }
            'manager-rg-reader' {
                # PIM 100.22 (b) (owner 2026-10-09): the Manager's Reader on the PIM resource group ONLY -- the System Documentation
                # reads the architecture with it. Never a stop (a report, not the engine): missing after the one repair attempt =
                # a WARNING with the exact command; not readable = a WARNING too.
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'warning' $unread (& $fx $id) $false)); break }
                if ((Get-PimFactValue $f 'reader') -eq $true) { $rows.Add((New-PimInstallVerifyRow $id $okState "Reader at $(Get-PimFactValue $f 'scope')$(if ($repaired) { ' (granted by the verify)' })" '' $false)) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'warning' 'NO Reader on the PIM resource group -- the System Documentation cannot read the architecture until it is granted (resource group only, never wider)' (& $fx $id) $false)) }
            }
            'engine-first-run' {
                # Informational follow-up, never a stop: right after an install the tick may simply not have run yet (5 min).
                $st = "$(Get-PimFactValue $f 'status')".Trim()
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'warning' $unread (& $fx $id) $false)); break }
                if ($st -eq 'Succeeded') { $rows.Add((New-PimInstallVerifyRow $id 'ok' "the engine job's latest run succeeded$(if ("$(Get-PimFactValue $f 'at')".Trim()) { " ($(Get-PimFactValue $f 'at'))" })" '' $false)) }
                elseif (-not $st) { $rows.Add((New-PimInstallVerifyRow $id 'warning' 'the engine job has not run yet -- it starts within 5 minutes; check the PIM Manager Home page' (& $fx $id) $false)) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'warning' "the engine job's latest run: $st -- open the PIM Manager Home page for the reason" (& $fx $id) $false)) }
            }
            'scheduler' {
                # PIM 100.75 (a managed-tenant install 2026-10-11): the scheduler is what runs EVERY job (engine, telemetry, licence
                # request, install key) -- an install that ends with 'scheduler.jobs' off, or a tick that never ran, looks "done"
                # and does nothing. Never a stop: a WARNING with the next step (right after an install the tick may not have run).
                # Fact: { readable; schedulerOn; lastTickUtc; tickStatus; tickAt }.
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'warning' $unread (& $fx $id) $false)); break }
                if ((Get-PimFactValue $f 'schedulerOn') -eq $false) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "the feature 'scheduler.jobs' is OFF -- no job runs here (no engine run, no Invardia support link, no licence request)" (& $fx $id) $false)); break }
                $lt = "$(Get-PimFactValue $f 'lastTickUtc')".Trim(); $ts = "$(Get-PimFactValue $f 'tickStatus')".Trim(); $ta = "$(Get-PimFactValue $f 'tickAt')".Trim()
                if ($lt) { $rows.Add((New-PimInstallVerifyRow $id 'ok' "scheduled jobs on; the tick last ran a job at $lt" '' $false)); break }
                if ($ts -eq 'Succeeded') { $rows.Add((New-PimInstallVerifyRow $id 'ok' "scheduled jobs on; the tick's latest execution succeeded$(if ($ta) { " ($ta)" })" '' $false)); break }
                if ($ts) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "scheduled jobs on, but the tick's latest execution: $ts$(if ($ta) { " ($ta)" }) -- open the PIM Manager Home page for the reason" (& $fx $id) $false)); break }
                $rows.Add((New-PimInstallVerifyRow $id 'warning' 'scheduled jobs on; the tick has not run since the install yet -- it starts within 5 minutes' (& $fx $id) $false))
            }
            'telemetry' {
                # PIM 100.75: a managed-tenant install sent NO telemetry and nobody could see why. Read back what the uplink job recorded
                # (pim.Settings 'UplinkState': mode, lastResult, lastFailed) and the switch. NEVER a failed install (framework
                # 12.18 / 12.21): every problem is a WARNING with its reason; "not run yet" is a warning naming when it is due.
                # Fact: { readable; uplinkOn; schedulerOn; mode; lastResult; lastCycleUtc; lastFailed; keyStored; keyValid }.
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'warning' $unread (& $fx $id) $false)); break }
                if ((Get-PimFactValue $f 'uplinkOn') -eq $false) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "the Invardia support link is switched OFF (feature 'telemetry.uplink') -- Invardia support cannot see this environment" (& $fx $id) $false)); break }
                if ((Get-PimFactValue $f 'schedulerOn') -eq $false) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "the Invardia support link cannot run: the feature 'scheduler.jobs' is off" (& $fx $id) $false)); break }
                $mode = "$(Get-PimFactValue $f 'mode')".Trim().ToLowerInvariant(); $last = "$(Get-PimFactValue $f 'lastResult')".Trim(); $at = "$(Get-PimFactValue $f 'lastCycleUtc')".Trim()
                if (-not $at -or -not $mode) { $rows.Add((New-PimInstallVerifyRow $id 'warning' 'Invardia support link not confirmed yet (first report due within 60 min)' (& $fx $id) $false)); break }
                $lf = Get-PimFactValue $f 'lastFailed'; $nf = 0
                if ($null -ne $lf -and "$lf" -ne '') { [void][int]::TryParse("$lf", [ref]$nf) } elseif ($last -match ',\s*(\d+)\s+failed\b') { $nf = [int]$Matches[1] }
                if ($mode -eq 'disabled') { $rows.Add((New-PimInstallVerifyRow $id 'warning' "the Invardia support link is switched OFF ($last)" (& $fx $id) $false)); break }
                if ($nf -gt 0) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "Invardia support link not delivered: $last (last report $at)" (& $fx $id) $false)); break }
                $kStored = [bool](Get-PimFactValue $f 'keyStored'); $kValid = [bool](Get-PimFactValue $f 'keyValid')
                if ($mode -ne 'identified') {
                    if ($kStored -and -not $kValid) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "an install key is stored but it is not a valid Invardia install key -- the Invardia support link is anonymous (last report $at)" (& $fx $id) $false)); break }
                    if ($kValid) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "an install key is stored, but the last report ($at) went anonymous -- the next hourly report is identified; if it stays anonymous the key is not read" (& $fx $id) $false)); break }
                    if ($LicenceExpected) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "no install key stored -- the Invardia support link is anonymous; the engine claims one every 6 h (last report $at)" (& $fx $id) $false)); break }
                    $rows.Add((New-PimInstallVerifyRow $id 'ok' "anonymous (no licence -- the community report); last report $at" '' $false)); break
                }
                $rows.Add((New-PimInstallVerifyRow $id 'ok' "identified; last report $at$(if ($last) { ": $last" })" '' $false))
            }
            'engine-size' {
                # 100.31 / framework 12.15: a WARNING (never a stop) when the engine job is below the size its RECORDED tenant
                # count needs, with the az command for THAT tier. Fact: { readable; undersized; reason; command } from
                # Test-PimJobUndersized (engine/_shared/PIM-TenantSizing.ps1). The updater raises it too, on its next run.
                # PIM 100.114 (owner 2026-10-12): the SAME line also shows and checks the Manager web app against the product
                # size (4 CPU / 8 GiB) and the database against the product tier (S3) -- optional sub-facts 'manager'
                # { readable; undersized; reason; fix } and 'database' { readable; below; reason; fix } (Test-PimManagerAppUndersized /
                # Test-PimSqlTierBelowDefault). Below either = the same WARNING (never a stop); absent sub-facts change nothing.
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'warning' $unread '' $false)); break }
                $cmd = "$(Get-PimFactValue $f 'command')".Trim()
                $mgrF = Get-PimFactValue $f 'manager'; $dbF = Get-PimFactValue $f 'database'
                $more = @(); $low = @(); $fixes = @()
                if ($null -ne $mgrF) {
                    $more += "$(Get-PimFactValue $mgrF 'reason')"
                    if ([bool](Get-PimFactValue $mgrF 'undersized')) { $low += "$(Get-PimFactValue $mgrF 'reason')"; if ("$(Get-PimFactValue $mgrF 'fix')".Trim()) { $fixes += "$(Get-PimFactValue $mgrF 'fix')" } }
                }
                if ($null -ne $dbF) {
                    $more += "$(Get-PimFactValue $dbF 'reason')"
                    if ([bool](Get-PimFactValue $dbF 'below')) { $low += "$(Get-PimFactValue $dbF 'reason')"; if ("$(Get-PimFactValue $dbF 'fix')".Trim()) { $fixes += "$(Get-PimFactValue $dbF 'fix')" } }
                }
                $tail = $(if ($more.Count) { '; ' + ($more -join '; ') } else { '' })
                if ([bool](Get-PimFactValue $f 'undersized')) {
                    $jobFix = $(if ($cmd) { $cmd } else { & $fx $id })
                    $rows.Add((New-PimInstallVerifyRow $id 'warning' "UNDERSIZED: $(Get-PimFactValue $f 'reason') -- it can run out of memory (the next update raises it by itself)$tail" ((@($jobFix) + $fixes | Where-Object { "$_".Trim() }) -join "`n") $false))
                } elseif ($low.Count) {
                    $rows.Add((New-PimInstallVerifyRow $id 'warning' "BELOW THE PRODUCT SIZE: $($low -join '; ') (the next update raises what is not pinned) -- engine job: $(Get-PimFactValue $f 'reason')" ($fixes -join "`n") $false))
                } else { $rows.Add((New-PimInstallVerifyRow $id 'ok' "$(Get-PimFactValue $f 'reason')$tail" '' $false)) }
            }
            'easyauth' {
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'failed' $unread (& $fx $id))); break }
                if ([bool](Get-PimFactValue $f 'ok')) { $rows.Add((New-PimInstallVerifyRow $id 'ok' "$(Get-PimFactValue $f 'reason')")) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'failed' "$(Get-PimFactValue $f 'reason')" (& $fx $id))) }
            }
            'schema-owner' {
                $soA = "$(Get-PimFactValue $f 'answer')".Trim()
                if (-not $readable -or -not $soA) { $rows.Add((New-PimInstallVerifyRow $id 'failed' $(if ($readable) { 'could not be read: no answer' } else { $unread }) (& $fx $id))) }
                elseif ($soA -ceq 'ok') { $rows.Add((New-PimInstallVerifyRow $id $okState 'every schema of PIM belongs to dbo')) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'failed' $soA (& $fx $id))) }
            }
            'support-sql' {
                # PIM 100.116 (framework 4.1b item 3: PROVEN, never assumed). Fact: { notApplicable; reason } when no Support
                # app was named; else { readable; userName; inRole; role; signedInAsSupport ($true = THIS check's own database
                # sign-in was the Support app's; $false = the run is somebody else; $null = not known) }.
                # "in place" ONLY on evidence: a database user with the Support app's id, in the role, read from the
                # database. Anything else is a WARNING with the reason and the next step -- never ok on no evidence, and
                # never a failed install (the line is not required).
                # SUPPORT-APP-DB-1: the fact's serverAdmin = { state; group; reason }: clear | server-admin (the Support app IS the SQL
                # server's administrator) | group-member (it is in the administrator group) | unread. Only 'clear' can be ok; no
                # answer at all = could not be checked.
                if ($null -eq $f) { $rows.Add((New-PimInstallVerifyRow $id 'warning' 'could not be checked: this check was not told whether an Invardia Support app was named' (& $fx $id) $false)); break }
                if ([bool](Get-PimFactValue $f 'notApplicable')) { $rows.Add((New-PimInstallVerifyRow $id 'info' "$(Get-PimFactValue $f 'reason')" '' $false)); break }
                $supState = 'warning'; $supText = ''; $supFix = (& $fx $id)
                # OPEN-01 (framework SECAUDIT-1a): the role is the READ role pim_support_read; the same user ALSO in db_owner
                # (a standing administrator right from an earlier grant) is never "in place" -- a WARNING that says so
                $sqlUser = "$(Get-PimFactValue $f 'userName')".Trim(); $sqlRole = "$(Get-PimFactValue $f 'role')".Trim(); if (-not $sqlRole) { $sqlRole = 'pim_support_read' }
                if (-not $readable) {
                    $supText = "could not be checked: $(if ("$(Get-PimFactValue $f 'error')".Trim()) { "$(Get-PimFactValue $f 'error')".Trim() } else { 'the database could not be read' })"
                } elseif ($sqlUser -and (Get-PimFactValue $f 'inRole') -eq $true -and (Get-PimFactValue $f 'standingOwner') -eq $true) {
                    $supText = "the database user [$sqlUser] has the Support app's id and is in $sqlRole, and ALSO in db_owner as a standing right (an earlier grant) -- read-only is the agreed standing access; the command below with -Remove takes it all back, the same command without -Remove gives the read-only access again"
                } elseif ($sqlUser -and (Get-PimFactValue $f 'inRole') -eq $true) {
                    $asSup = Get-PimFactValue $f 'signedInAsSupport'
                    $proof = if ($asSup -eq $true) { 'and this check read it in a database sign-in AS the Support app' }
                             elseif ($asSup -eq $false) { 'a sign-in as the Support app was not tried (this check ran as another identity)' }
                             else { 'a sign-in as the Support app was not tried or could not be told from this run' }
                    $supState = 'ok'; $supFix = ''
                    $supText = "in place: the database user [$sqlUser] has the Support app's id and is in $sqlRole (read from the database); $proof"
                } elseif ($sqlUser) {
                    $supText = "NOT in place: the Support app's database user [$sqlUser] is not in $sqlRole"
                } else {
                    $supText = 'NOT in place: no database user has the Support app''s id'
                }
                $admF = Get-PimFactValue $f 'serverAdmin'
                $admState = "$(Get-PimFactValue $admF 'state')".Trim(); $admWhy = "$(Get-PimFactValue $admF 'reason')".Trim(); $admGroup = "$(Get-PimFactValue $admF 'group')".Trim()
                $admFix = ''
                if ($admState -eq 'clear') {
                    if ($supState -eq 'ok') { $supText = "$supText; it is not the SQL server's administrator and not in the administrator group" }
                } elseif ($admState -eq 'server-admin') {
                    $supState = 'warning'; $admFix = & $fx 'support-sql-admin'
                    $supText = "the Invardia Support app is the SQL server's administrator, so it has full rights to every database on the server; read-only is the agreed standing access. Its own database access: $supText"
                } elseif ($admState -eq 'group-member') {
                    $supState = 'warning'; $admFix = & $fx 'support-sql-group'
                    $supText = "the Invardia Support app is in the SQL server's administrator group$(if ($admGroup) { " '$admGroup'" }) (directly or through another group), so it has full rights to every database on the server; read-only is the agreed standing access. Its own database access: $supText"
                } else {
                    $supState = 'warning'; $admFix = & $fx 'support-sql-unread'
                    $supText = "$supText; whether the Invardia Support app is the SQL server's administrator or in the administrator group could not be checked$(if ($admWhy) { ": $admWhy" })"
                }
                $rows.Add((New-PimInstallVerifyRow $id $supState $supText ((@($admFix, $supFix) | Where-Object { "$_".Trim() }) -join "`n") $false))
            }
            'sql-host-rule' {
                if ([bool](Get-PimFactValue $f 'notApplicable')) { $rows.Add((New-PimInstallVerifyRow $id 'info' "$(Get-PimFactValue $f 'reason')" '' $false)); break }
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'failed' $unread (& $fx $id))); break }
                if ([bool](Get-PimFactValue $f 'present')) {
                    if ("$(Get-PimFactValue $f 'owner')" -eq 'caller') { $rows.Add((New-PimInstallVerifyRow $id 'ok' "open for this build; its last step '$(Get-PimFactValue $f 'closingStep')' removes it and reads it back (the build fails if it stays)")) }
                    else { $rows.Add((New-PimInstallVerifyRow $id 'failed' "'AllowSetupHost' is still on the SQL server -- the installing host keeps SQL network access" (& $fx $id))) }
                } else { $rows.Add((New-PimInstallVerifyRow $id $okState "no 'AllowSetupHost' rule$(if ($repaired) { ' (removed by the verify, read back)' })")) }
            }
            { $_ -in 'msp-registered', 'msp-subnet' } {
                $v = Get-PimFactValue $f 'value'
                if ($EnrollmentWait -and $id -eq 'msp-subnet' -and $v -ne $true) { $rows.Add((New-PimInstallVerifyRow $id 'waiting' $waitText '' $false)); break }
                if (-not $readable -or $null -eq $v) { $rows.Add((New-PimInstallVerifyRow $id 'warning' "the managing tenant cannot be read from this tenant -- $(Get-PimFactValue $f 'step')" (& $fx $id))); break }
                if ($v -eq $true) { $rows.Add((New-PimInstallVerifyRow $id 'ok' "$(Get-PimFactValue $f 'detail')")) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'failed' "$(Get-PimFactValue $f 'detail')" (& $fx $id))) }
            }
            'msp-first-pull' {
                $st = "$(Get-PimFactValue $f 'status')".Trim()
                if ($EnrollmentWait -and $st -ne 'Succeeded') { $rows.Add((New-PimInstallVerifyRow $id 'waiting' "$waitText -- the pull job retries every 5 minutes$(if ($st) { " (latest run: $st)" })" '' $false)); break }
                if (-not $readable) { $rows.Add((New-PimInstallVerifyRow $id 'warning' $unread (& $fx $id))); break }
                if ($st -eq 'Succeeded') { $rows.Add((New-PimInstallVerifyRow $id 'ok' "the pull job's latest run succeeded$(if ("$(Get-PimFactValue $f 'at')".Trim()) { " ($(Get-PimFactValue $f 'at'))" })")) }
                elseif (-not $st) { $rows.Add((New-PimInstallVerifyRow $id 'warning' 'the pull job has not run yet -- it pulls once the managing tenant allows this subnet' (& $fx $id))) }
                else { $rows.Add((New-PimInstallVerifyRow $id 'warning' "the pull job's latest run: $st -- usually the managing tenant has not allowed this subnet yet" (& $fx $id))) }
            }
        }
    }
    return @($rows.ToArray())
}

function Get-PimInstallVerifyVerdict {
    <# PURE. @{ done; failed[]; warnings[]; sentence }. done = no REQUIRED line failed. #>
    param([object[]]$Rows = @())
    $failed = @(@($Rows) | Where-Object { $_.required -and $_.state -eq 'failed' } | ForEach-Object { $_.id })
    $warn = @(@($Rows) | Where-Object { $_.state -in 'warning', 'waiting' } | ForEach-Object { $_.id })
    $sentence = if ($failed.Count) { "The installation is NOT done: $($failed.Count) required check(s) failed ($($failed -join ', ')). Run the fix shown for each, then run the verify again." }
                elseif ($warn.Count) { "The installation is done, with $($warn.Count) follow-up(s): $($warn -join ', ')." }
                else { 'The installation is done: every check passed.' }
    return @{ done = (-not $failed.Count); failed = $failed; warnings = $warn; sentence = $sentence }
}

function Format-PimInstallVerifyTable {
    <# PURE. The ONE table the verify prints (lines of text): state, check, detail; the fix under each line that has one. #>
    param([object[]]$Rows = @())
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add(('  {0,-9} {1,-46} {2}' -f 'STATE', 'CHECK', 'DETAIL'))
    $out.Add(('  {0,-9} {1,-46} {2}' -f '-----', '-----', '------'))
    foreach ($r in @($Rows)) {
        $st = "$($r.state)".ToUpperInvariant(); if (-not $r.required -and $r.state -eq 'info') { $st = 'INFO' }
        $out.Add(('  {0,-9} {1,-46} {2}' -f $st, "$($r.title)", "$($r.detail)"))
        if ("$($r.fix)".Trim() -and $r.state -in 'failed', 'warning') { foreach ($l in ("$($r.fix)" -split "`r?`n")) { $out.Add("              fix: $l") } }
    }
    return @($out.ToArray())
}
