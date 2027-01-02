# PIM4EntraPS -- queued DIRECTORY ACTIONS (§65).
# Dot-sourced by PIM-Functions.psm1 and standalone by the scheduler.
#
# WHY THIS FILE EXISTS
# --------------------
# The Manager must be READ-ONLY (operator, 2026-09-12: *"remember to reduce the pim manager
# permissions to read only"* / *"as the engine/queue must do the actual change"*). So the five
# places the GUI wrote straight to Graph now ENQUEUE, and the ENGINE performs the change -- using
# the engine's own identity, auth and logging.
#
# 🔑 THE SEPARATION THAT MATTERS. pim.ChangeQueue carries two Kinds (§65.2):
#     DesiredState -> the payload IS a pim.Rows row      -> drained by Invoke-PimSqlCommit
#     Action       -> an imperative directory operation  -> drained HERE, never written to pim.Rows
# A revoke/TAP/session-revoke is not desired state; inventing a row for it was the trap that made an
# earlier draft of this design wrong.
#
# 🪤 EVERY ACTION MUST BE IDEMPOTENT. §65.8 requires retries, so an action WILL be re-run after a
# partial failure. "Already gone" is SUCCESS for a removal, never an error -- otherwise the first
# retry of a half-applied batch turns a recovered state into a permanent 'failed'.

Set-StrictMode -Off
# CODE REVIEW 2 (2026-10-13): the group-delete hold needs the guard holds in every host that drains the queue.
if (-not (Get-Command Invoke-PimGuardHoldOrRelease -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-GuardRelease.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-GuardRelease.ps1') }

# 🔒 The ONE break-glass reader (pim.Settings['BreakGlassAccounts'] unioned with the legacy global/env).
# The drain re-checks every revoke / session revoke against it at EXECUTION time (see
# Get-PimQueueActionBreakGlassRefusal) -- so it must be loaded wherever this file is, not only in the Manager.
if (-not (Get-Command Get-PimBreakGlassAccountStatus -ErrorAction SilentlyContinue)) {
    $__qaBgLib = Join-Path $PSScriptRoot 'PIM-BreakGlassAccounts.ps1'
    if (Test-Path -LiteralPath $__qaBgLib) { . $__qaBgLib }
}

if (-not (Get-Command Get-PimRestObjectFault -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-Rest.ps1') }   # what counts as not read

# The last Global Administrator: a removal from the waiting list asks the same question as a run (Enter-PimLastGaAction).
if (-not (Get-Command Enter-PimLastGaAction -ErrorAction SilentlyContinue)) {
    $__qaLpLib = Join-Path $PSScriptRoot 'PIM-LastPrivileged.ps1'
    if (Test-Path -LiteralPath $__qaLpLib) { . $__qaLpLib }
}

# MAKE-ELIGIBLE-1 (3.1.104): standing access made eligible -- the planner and the engine applier (Invoke-PimQueueMakeEligible).
# Without the library a 'make-eligible' entry is refused (terminal), never applied half.
if (-not (Get-Command Invoke-PimQueueMakeEligible -ErrorAction SilentlyContinue)) {
    $__qaMeLib = Join-Path $PSScriptRoot 'PIM-MakeEligible.ps1'
    if (Test-Path -LiteralPath $__qaMeLib) { . $__qaMeLib }
}

# SUPPORT-CHANGE-SIGNED-1 point 6: a support request is verified by the engine before it is carried out; without the library it is refused.
if (-not (Get-Command Invoke-PimQueueSupportRequest -ErrorAction SilentlyContinue)) {
    $__qaScLib = Join-Path $PSScriptRoot 'PIM-SupportChangeEngine.ps1'
    if (Test-Path -LiteralPath $__qaScLib) { . $__qaScLib }
}

# ---------------------------------------------------------------------------
# The action catalog. One entry per thing the Manager can ask the engine to do.
#
# 🔑 `verifiable` IS A CONTRACT, NOT A CONVENIENCE. §65.8 says "applied" means re-read and
# confirmed. (session-revoke was once declared unverifiable here; BUG-252 found its post-state:
# the user's signInSessionsValidFromDateTime.) For an action that truly has none, pretending otherwise
# would mean either (a) reporting an unverified action as verified, or (b) retrying it forever because
# verification never passes.
# Both are worse than saying so. An unverifiable action is recorded `applied` with
# verification='none', and that fact is RETAINED on the entry so a reader can see which actions
# carry proof and which carry only an API acknowledgement.
# ---------------------------------------------------------------------------
function Get-PimQueueActionCatalog {
    @(
        @{ type='entra-role-revoke'
           description='Remove an Entra directory role assignment (ACTIVE; ELIGIBLE when the payload says assignmentType=Eligible)'
           verifiable=$true }
        @{ type='group-assignment-revoke'
           description='Remove a PIM-for-Groups assignment (ACTIVE; ELIGIBLE when the payload says assignmentType=Eligible)'
           verifiable=$true }
        @{ type='azure-rbac-revoke'
           description='Remove an Azure RBAC role assignment (ACTIVE by assignment id; ELIGIBLE PIM assignment when the payload says assignmentType=Eligible)'
           verifiable=$true }
        @{ type='tap-reset'
           description='Replace a Temporary Access Pass (delivered by mail, never shown in the GUI)'
           verifiable=$true }
        @{ type='session-revoke'
           description='Revoke all sign-in sessions for an account (verified by the user''s signInSessionsValidFromDateTime)'
           # BUG-252: verifiable after all -- the revoke moves signInSessionsValidFromDateTime to its own moment.
           verifiable=$true }
        # BUG-203 (§33.28): the Manager QUEUES a B2B guest invitation (New-PimGuestInviteAction); the engine sends it.
        @{ type='guest-invite'
           description='Invite an external person as a B2B guest (POST /invitations; verified by the invited user object)'
           verifiable=$true }
        # SEC-79-1 (operator 2026-09-25, "through the engine queue"): the Manager is READ-ONLY (§65.4); access-review
        # writes it used to make itself are queued and carried out by the engine identity (AccessReview.ReadWrite.All).
        @{ type='access-review-decision'
           description='Record an access-review decision (Approve / Deny / DontKnow, with the justification; verified by reading the decision back)'
           verifiable=$true }
        @{ type='access-review-reviewers'
           description='Set who reviews an access-review definition (verified by reading the definition''s reviewers back)'
           verifiable=$true }
        # 🔒 PIM 100.22 (d) (owner 2026-10-09: "delete must go into the queue with extra commit" / "queue + own commit, then
        # delete"): Delete of a whole EXTRA group on the Drift page. An explicit per-item delete intent -- committed ON ITS OWN --
        # so it acts even with group retirement switched off; every other guard still applies (Invoke-PimQueueGroupDelete).
        @{ type='group-delete'
           description='Delete ONE Entra group the Drift page listed as an extra (its own commit; prefix, unique name, not defined in PIM, no break-glass member, removal budget; verified by the group being gone)'
           verifiable=$true }
        # SECURE-WEB-1 (3.1.26): the web app sends no mail (its identity holds no Exchange send right). An alert / notice it
        # raises is queued here and the ENGINE sends it as its own identity (Invoke-PimQueueNotifyMail). Sent ONCE -- never
        # retried, so a recipient never gets it twice; a send acknowledgement is all there is (no read-back of a mailbox).
        @{ type='notify-mail'
           description='Send a mail the web app raised (an alert, a notice) through the engine''s mail sender, once'
           verifiable=$false }
        # owner 2026-11-16 "Support creates them on a ticket" (SUPPORT-FIX-API-1, framework 12.30): the ONE exception to "PIM
        # never creates a Defender role" -- queued only by the Support fix 'create-defender-role' for a DEFENDER-ROLE-MISSING
        # failure; the engine creates it as ITS OWN identity (Invoke-PimQueueDefenderRoleCreate). The engine's runs never do.
        @{ type='defender-role-create'
           description='Create ONE missing Defender XDR custom role with exactly the name and permissions PIM''s definition lists (a Support fix on a ticket; verified by reading the role back)'
           verifiable=$true }
        # NEW-SUPERADMIN-SIGNIN product part (owner 2026-11-10): a person made SuperAdmin in PIM Manager is assigned to the Manager's own
        # sign-in application (assignment required -- Entra refuses them otherwise). The web app holds no Graph right, so the
        # ENGINE does it as its own identity (AppRoleAssignment.ReadWrite.All, an approved engine right). Adds ONE assignment
        # for that person, reads it back; never removes or changes anyone else's (Invoke-PimQueueManagerSigninAssign).
        # SUPPORT-CHANGE-SIGNED-1 point 6: what Invardia support asked for in PIM Manager itself -- a setting on the owner's closed list
        # (SUPPORT-SETTABLE-1) or a person added on the Access page (SUPPORT-ADD-PERSON-1). The entry names the signed request only;
        # the engine verifies it and reads from it what to do (Invoke-PimQueueSupportRequest).
        @{ type='support-request'
           description='Carry out ONE request signed by Invardia: a setting support may change, or a person added (or raised) on the Access page; verified by the engine first'
           verifiable=$true }
        # MAKE-ELIGIBLE-1 (3.1.104): standing access PIM does not define becomes eligible -- the eligible one is created and READ
        # BACK first, the standing one is removed after it through the revoke path (Invoke-PimQueueMakeEligible).
        @{ type='make-eligible'
           description='Make ONE standing (active) Entra role, Azure role or PIM for Groups assignment eligible: the eligible assignment is created and read back first, then the standing one is removed (revoke path, read back)'
           verifiable=$true }
        # Invardia ruling 2026-12-19 (3): the undo of ONE applied make-eligible, within 30 days (Invoke-PimQueueMakeEligibleUndo).
        @{ type='make-eligible-undo'
           description='Undo ONE make-eligible within 30 days: the standing assignment again with the same scope and end date (read back), then the eligible one it made is removed'
           verifiable=$true }
        @{ type='manager-signin-assign'
           description='Assign ONE new SuperAdmin to the PIM Manager sign-in application (assignment required); verified by reading the assignment back; never removes anyone'
           verifiable=$true }
    ) | ForEach-Object { [pscustomobject]$_ }
}

function Invoke-PimQueueDefenderRoleCreate {
    <#
      The ENGINE half of the Support fix 'create-defender-role'. Creates ONE Defender XDR custom role with EXACTLY the payload's
      name + permissions (allowedResourceActions) and PIM's managed-role description marker -- nothing else -- then reads it back.
        a role of that name already exists      -> ok, nothing created (idempotent)
        Defender refuses (e.g. Data Operations without Sentinel: "not a valid permission for storage") -> terminal, the refusal
                                                   in plain words (Get-PimDefenderRoleWriteErrorText), nothing created
        a successful POST answered with an insecure redirect (measured live) -> read back by name
      -Graph: test seam param($Method, $Path, $Body) (Graph BETA). Returns the queue's @{ ok; terminal; verification; detail }.
    #>
    param([Parameter(Mandatory)][object]$Payload, [scriptblock]$Graph)
    $g = { param($n) if ($Payload -is [System.Collections.IDictionary]) { $Payload[$n] } elseif ($Payload.PSObject.Properties[$n]) { $Payload.$n } else { $null } }
    $no = { param($why) [pscustomobject]@{ ok = $false; terminal = $true; verification = 'none'; detail = "defender-role-create NOT done -- nothing was created: $why" } }
    $name = "$(& $g 'name')".Trim()
    $acts = @(@(& $g 'actions') | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
    $ticket = "$(& $g 'ticket')".Trim()
    if (-not $name -or $name -match '\{|\}') { return (& $no 'the role name is missing') }
    if (-not $acts.Count) { return (& $no 'no permissions are listed') }
    $badA = @($acts | Where-Object { $_ -notmatch '^microsoft\.xdr/[A-Za-z0-9_\-\*/\.]+$' })
    if ($badA.Count) { return (& $no "not Defender XDR permissions: $($badA -join ', ')") }
    if ($ticket -notmatch '^SUP-\d{4}-\d{5}$') { return (& $no 'the request carries no support ticket id') }
    $marker = if (Get-Command Get-PimDefenderManagedRoleDescription -ErrorAction SilentlyContinue) { Get-PimDefenderManagedRoleDescription } else { 'Managed by PIM4EntraPS: the custom Defender XDR role of the permission group of the same name.' }
    $call = if ($Graph) { $Graph } else { { param($m, $p, $b) if ($m -eq 'GET') { Invoke-PimGraph -Beta -All -Path $p } else { Invoke-PimGraph -Beta -Method $m -Path $p -Body $b } } }
    $findByName = { @(@(& $call 'GET' '/roleManagement/defender/roleDefinitions' $null) | Where-Object { $_ -and "$($_.displayName)" -ieq $name }) }
    $existing = @(); try { $existing = @(& $findByName) } catch { return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = "defender-role-create: the Defender XDR roles could not be read ($($_.Exception.Message)) -- retried, nothing created" } }
    if ($existing.Count) { return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "the Defender XDR role '$name' already exists -- nothing created (ticket $ticket)" } }
    $body = [ordered]@{ displayName = $name; description = $marker; rolePermissions = @([ordered]@{ allowedResourceActions = @($acts) }) }
    $redirected = $false
    try { [void](& $call 'POST' '/roleManagement/defender/roleDefinitions' $body) }
    catch {
        $m = "$($_.Exception.Message)$(if ($_.ErrorDetails) { ' ' + $_.ErrorDetails.Message })"
        if ($m -match '(?i)insecure redirection') { $redirected = $true }
        else {
            $plain = if (Get-Command Get-PimDefenderRoleWriteErrorText -ErrorAction SilentlyContinue) { Get-PimDefenderRoleWriteErrorText -Name $name -Actions @($acts) -Message $m } else { "Defender XDR refused to create the role '$name': $m" }
            return (& $no $plain)
        }
    }
    $back = @(); for ($i = 0; $i -lt 4 -and -not $back.Count; $i++) { if ($i) { Start-Sleep -Seconds 3 }; try { $back = @(& $findByName) } catch { $back = @() } }
    if (-not $back.Count) { return [pscustomobject]@{ ok = $false; terminal = $true; verification = 'indeterminate'; detail = "defender-role-create: the role '$name' was sent$(if ($redirected) { ' (answered with a redirect)' }) but is not there on read-back -- not retried (ticket $ticket)" } }
    return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "the Defender XDR role '$name' was created by the engine with exactly [$($acts -join '; ')] (ticket $ticket; read back)" }
}

function Get-PimManagerSigninDeniedText {
    <# PURE. NEW-SUPERADMIN-SIGNIN: the plain reason when the engine may not assign people to the sign-in application. #>
    param([string]$Who = '', [string]$AppName = '')
    $app = if ("$AppName".Trim()) { "'$AppName'" } else { 'the PIM Manager sign-in application' }
    return ("PIM could not give {0} access to {1}: the engine identity is not allowed to assign people to enterprise applications " +
            "(it needs the Microsoft Graph permission AppRoleAssignment.ReadWrite.All). Nothing was changed. Until that permission is " +
            "granted, an administrator assigns them in Microsoft Entra admin center > Enterprise applications > {1} > Users and groups.") -f $(if ("$Who".Trim()) { $Who } else { 'the new SuperAdmin' }), $app
}

function Invoke-PimQueueManagerSigninAssign {
    <#
      NEW-SUPERADMIN-SIGNIN product part (owner 2026-11-10, "a new SuperAdmin is not assigned to the sign-in app"): the ENGINE half. A person made
      SuperAdmin in PIM Manager (PUT /api/access-map queues one 'manager-signin-assign' per NEW SuperAdmin) is assigned to the
      Manager's sign-in application (the enterprise application whose appId the web app signs people in with), with the default
      access role -- the same assignment setup makes (Set-PimManagerEasyAuth) -- and READ BACK. The web identity holds no Graph
      right; the engine does it as its own identity (AppRoleAssignment.ReadWrite.All).
        already assigned directly, or through a group that is assigned -> ok, nothing written
        the application does not require assignment                   -> ok, nothing written (every user may sign in)
        the engine may not read / assign (403)                        -> terminal, the plain reason (Get-PimManagerSigninDeniedText)
        the person / the application is not found                     -> terminal, said plainly, nothing written
      🔒 Only ever ADDS this one person's assignment: never a DELETE, never another principal, never an app role change.
      -Graph: test seam param($Method, $Path, $Body, $All) (the queue's GraphInvoker shape). -ReadBackDelaySec: test seam.
      Returns the queue's @{ ok; terminal; verification; detail }.
    #>
    param([Parameter(Mandatory)][object]$Payload, [scriptblock]$Graph, [int]$ReadBackDelaySec = 3,
          # 🔒 the TRUST ANCHOR (review 2026-11-20): the queued request is NOT believed. The engine re-reads the stored Manager
          # access map itself and acts only for a person who IS a SuperAdmin there now (by the bound object id when the entry
          # has one). -AccessMap: test seam / the map as read; $null = read it from the store (-ConnectionString).
          [AllowNull()][object]$AccessMap = $null, [string]$ConnectionString = '')
    $g = { param($n) if ($Payload -is [System.Collections.IDictionary]) { $Payload[$n] } elseif ($Payload.PSObject.Properties[$n]) { $Payload.$n } else { $null } }
    $who = "$(& $g 'identity')".Trim(); $oid = "$(& $g 'objectId')".Trim(); $appId = "$(& $g 'appId')".Trim().ToLowerInvariant()
    $guidRx = '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$'
    $no = { param($why, $v) [pscustomobject]@{ ok = $false; terminal = $true; verification = $(if ($v) { $v } else { 'none' }); detail = "manager-signin-assign NOT done -- $why" } }
    if (-not $who -and -not $oid) { return (& $no 'the request names no person' $null) }
    if ($appId -notmatch $guidRx) { return (& $no 'the request names no sign-in application (this install has no built-in sign-in application id)' $null) }
    if ($oid -and $oid -notmatch $guidRx) { $oid = '' }
    # 0. the person must be a SuperAdmin in the STORED access map now -- never on the request's word
    $map = $AccessMap
    if ($null -eq $map) {
        try {
            $cs = "$ConnectionString".Trim()
            if (-not $cs -and (Get-Command Resolve-PimBreakGlassStore -ErrorAction SilentlyContinue)) { $cs = "$((Resolve-PimBreakGlassStore).cs)".Trim() }
            if (-not $cs) { return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = 'manager-signin-assign: the store (Manager access) could not be read -- retried, nothing written' } }
            # DATA-PIM-001: the person must hold an ACTIVE SuperAdmin grant in pim.AccessGrant (by object id) -- never a settings row
            if (-not (Get-Command Get-PimAccessGrantModel -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-AccessGrant.ps1') }
            $map = Get-PimAccessGrantModel -ConnectionString $cs
        } catch { return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = "manager-signin-assign: the store (Manager access) could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- retried, nothing written" } }
    }
    $mv = $map; if ($mv -is [string]) { try { $mv = $mv | ConvertFrom-Json } catch { $mv = $null } }
    if ($mv -and -not ($mv -is [array]) -and $mv.PSObject.Properties['managerAccess']) { $mv = $mv.managerAccess }
    $sa = @(@($mv) | Where-Object { $_ -and "$($_.role)".Trim() -eq 'SuperAdmin' })
    # DATA-PIM-001: matched on the OBJECT ID when the request carries one (a grant always has one); the name only finds the grant
    $hit = @(if ($oid) { $sa | Where-Object { "$($_.objectId)".Trim() -ieq $oid } } else { $sa | Where-Object { $who -and "$($_.identity)".Trim() -ieq $who } })
    # ACCESS-UPGRADE-GAP-1: nobody found while Manager access is not copied into the access table yet is no final answer
    if (-not $hit.Count -and $null -eq $AccessMap -and (Get-Command Get-PimAccessGrantStorePhase -ErrorAction SilentlyContinue) -and "$((Get-PimAccessGrantStorePhase -ConnectionString $cs).phase)" -ne 'table') {
        return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = 'manager-signin-assign: Manager access is not copied into the access table yet -- retried, nothing written' }
    }
    if (-not $hit.Count) { return (& $no "'$(if ($who) { $who } else { $oid })' is not a SuperAdmin in the stored Manager access -- nothing written" $null) }
    $boundOid = "$($hit[0].objectId)".Trim().ToLowerInvariant()
    if ($boundOid -match $guidRx) {
        if ($oid -and $oid.ToLowerInvariant() -ne $boundOid) { return (& $no "the request's object id is not the one bound to '$($hit[0].identity)' in the stored Manager access -- nothing written" $null) }
        $oid = $boundOid
    }
    if (-not $who) { $who = "$($hit[0].identity)".Trim() }
    $call = if ($Graph) { $Graph } else { { param($m, $p, $b, $all) if ($all) { Invoke-PimGraph -All -Path $p } elseif ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } } }
    $denied = { param($m) "$m" -match '(?i)\b403\b|Authorization_RequestDenied|Insufficient privileges|Forbidden' }
    $notFound = { param($m) "$m" -match '(?i)\b404\b|Request_ResourceNotFound|does not exist|NotFound' }
    $label = if ($who) { $who } else { $oid }
    # 1. the sign-in application's service principal (by its appId -- never by a name)
    $sp = $null
    try { $sp = & $call 'GET' "/servicePrincipals(appId='$appId')?`$select=id,appId,displayName,appRoleAssignmentRequired" $null $false }
    catch {
        if (& $denied $_.Exception.Message) { return (& $no (Get-PimManagerSigninDeniedText -Who $label) $null) }
        if (& $notFound $_.Exception.Message) { return (& $no "the sign-in application $appId has no enterprise application (service principal) in this tenant" $null) }
        return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = "manager-signin-assign: the sign-in application could not be read ($($_.Exception.Message)) -- retried, nothing written" }
    }
    if (-not $sp -or -not "$($sp.id)".Trim()) { return (& $no "the sign-in application $appId has no enterprise application (service principal) in this tenant" $null) }
    $spId = "$($sp.id)"; $appName = "$($sp.displayName)"
    # 🔒 only PIM Manager's OWN sign-in application (the product names, Invardia 2026-11-07, incl. the install label and the
    # earlier product name) -- a request naming any other enterprise application is refused, never assigned
    if ($appName.Trim() -notmatch '^(?i)(PIM Manager|PIM4EntraPS Manager|PIM4EntraPS-Manager)( \([^()]{1,80}\))?$') {
        return (& $no "the application $appId ('$appName') is not PIM Manager's sign-in application -- nothing written" $null)
    }
    if ("$($sp.appRoleAssignmentRequired)" -notmatch '^(?i)true$') {
        return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "the sign-in application '$appName' does not require an assignment -- $label can sign in already; nothing was written" }
    }
    # 2. the person (the object id the Manager bound, else the sign-in name)
    if (-not $oid) {
        try { $u = & $call 'GET' "/users/$([uri]::EscapeDataString($who))?`$select=id,userPrincipalName" $null $false; $oid = "$($u.id)".Trim() }
        catch {
            if (& $denied $_.Exception.Message) { return (& $no (Get-PimManagerSigninDeniedText -Who $label -AppName $appName) $null) }
            if (& $notFound $_.Exception.Message) { return (& $no "no user '$who' was found in this tenant -- check the sign-in name in Manager access" $null) }
            return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = "manager-signin-assign: '$who' could not be read ($($_.Exception.Message)) -- retried, nothing written" }
        }
        if (-not $oid) { return (& $no "no user '$who' was found in this tenant -- check the sign-in name in Manager access" $null) }
    }
    $readAssigned = { @(@(& $call 'GET' "/servicePrincipals/$spId/appRoleAssignedTo?`$select=id,principalId,principalType&`$top=999" $null $true) | Where-Object { $_ } | ForEach-Object { "$($_.principalId)".ToLowerInvariant() }) }
    $assigned = @()
    try { $assigned = @(& $readAssigned) }
    catch {
        if (& $denied $_.Exception.Message) { return (& $no (Get-PimManagerSigninDeniedText -Who $label -AppName $appName) $null) }
        return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = "manager-signin-assign: the assignments of '$appName' could not be read ($($_.Exception.Message)) -- retried, nothing written" }
    }
    if ($assigned -contains $oid.ToLowerInvariant()) { return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "$label is already assigned to '$appName' -- nothing was written" } }
    # admitted through a group that is assigned: nothing to add (best effort -- a failed read just assigns the person directly)
    try {
        $grp = @(@(& $call 'GET' "/users/$oid/transitiveMemberOf/microsoft.graph.group?`$select=id" $null $true) | Where-Object { $_ } | ForEach-Object { "$($_.id)".ToLowerInvariant() })
        $via = @($grp | Where-Object { $assigned -contains $_ })
        if ($via.Count) { return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "$label can sign in to '$appName' already through an assigned group -- nothing was written" } }
    } catch { }
    # 3. the ONE assignment: the default access role (all zeros), as setup makes it
    try { [void](& $call 'POST' "/servicePrincipals/$spId/appRoleAssignedTo" ([ordered]@{ principalId = $oid; resourceId = $spId; appRoleId = '00000000-0000-0000-0000-000000000000' }) $false) }
    catch {
        if (& $denied $_.Exception.Message) { return (& $no (Get-PimManagerSigninDeniedText -Who $label -AppName $appName) $null) }
        if ("$($_.Exception.Message)" -notmatch '(?i)already exists|Permission being assigned already exists') {
            return (& $no "Microsoft Entra refused the assignment of $label to '$appName': $(("$($_.Exception.Message)" -split "`n")[0])" $null)
        }
    }
    # 4. read back
    $ok = $false
    for ($i = 0; $i -lt 4 -and -not $ok; $i++) {
        if ($i -and $ReadBackDelaySec -gt 0) { Start-Sleep -Seconds $ReadBackDelaySec }
        try { $ok = (@(& $readAssigned) -contains $oid.ToLowerInvariant()) } catch { $ok = $false }
    }
    if (-not $ok) { return (& $no "$label was sent to '$appName' but the assignment is not there on read-back -- assign them in Microsoft Entra admin center > Enterprise applications > '$appName' > Users and groups" 'indeterminate') }
    return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "$label was assigned to the sign-in application '$appName' by the engine (read back) -- they can sign in to PIM Manager now" }
}

function Get-PimQueueActionType {
    param([Parameter(Mandatory)][string]$Type)
    return @(Get-PimQueueActionCatalog | Where-Object { $_.type -eq $Type })[0]
}

# ---------------------------------------------------------------------------
# Apply ONE action. Pure dispatch over injected invokers so the whole matrix is testable offline
# (the house pattern -- a default invoker in production, a fake in the gates).
#
# Returns @{ ok; verification (verified|none|indeterminate); detail }.
#   ok=$false                      -> retryable failure, the entry goes back on the queue
#   verification='indeterminate'   -> the CALL looked fine but the read-back could not be done.
#                                     🪤 NEVER collapse this into success: "cannot answer" reported
#                                     as "all good" is the exact conflation behind BUG-134 (§61.7).
# ---------------------------------------------------------------------------

function Get-PimQueuedTapVerdict {
    <#
      ADMIN-TAKEOVER-1 (Invardia 2026-12-29: "no line, no pass"): may the engine make this pass NOW? Asked before the old pass is
      touched, from the rows as they are now: the person has one line (ONE-LINE-PER-ACCOUNT-1) and it is switched on, and an emergency account only when a
      SuperAdmin asked for the pass or committed it (payload.bySuperAdmin). What cannot be read refuses. Changes nothing.
      PASS-ONLY-FOR-OURS-1: an account of which it is not written down, nor in the history, that PIM Manager made it, needs that SuperAdmin too.
      PASS-AS-ORDERED-1: the receiver is one the order names (payload.recipient) who can get it now; nobody left = no pass.
      Returns @{ ok; reason; recipient } -- recipient = who gets the mail ('' = nobody).
    #>
    param([Parameter(Mandatory)][object]$Payload, [string]$ConnectionString = '', [scriptblock]$Graph)
    $no = { param($why) @{ ok = $false; reason = $why; recipient = '' } }
    $upn = "$($Payload.userPrincipalName)".Trim()
    if (-not $upn) { return (& $no 'the request does not say for which administrator it is') }
    $read = {
        param($entity)
        if ("$ConnectionString".Trim()) { return @(Get-PimSqlRows -ConnectionString $ConnectionString -Entity $entity) }
        $r = @(Get-PimDesiredRowsFromStore -Entity $entity -AbsentIsResolved:($entity -like '*-Central'))
        if (-not $global:PIM_DesiredResolved[$entity]) { throw 'the list could not be read' }
        return $r
    }
    try {
        $list = @(@(& $read 'Account-Definitions-Admins') + @(& $read 'Account-Definitions-Admins-Central'))
        $rows = @(Select-PimAdminSameAccountLines -Rows $list -Name $upn)
        if (-not $rows.Count) { $rows = @($list | Where-Object { $null -ne $_ -and "$($_.UserPrincipalName)".Trim() -ieq $upn } | Select-Object -First 1) }   # a line for AD alone
        $departments = @(& $read 'PIM-Definitions-Departments')   # unread departments would send the mail to somebody else
    } catch {
        Write-Warning "  [queue] tap-reset ${upn}: the list of administrators could not be read: $($_.Exception.Message)"
        return (& $no 'the list of administrators could not be read')
    }
    if ($rows.Count -gt 1) { return (& $no (Get-PimAdminManyLinesPassText).TrimEnd('.')) }
    if (-not $rows.Count -or "$($rows[0].UserPrincipalName)".Trim() -ine $upn) { return (& $no "'$upn' is no longer on the list of administrators") }
    try { $off = (Get-PimAdminStatusDecision -Row $rows[0]).blocksCreate -or (Test-PimAdminOffboarded -Row $rows[0]).offboard }
    catch { return (& $no "it could not be read whether '$upn' is switched on") }
    if ($off) { return (& $no "'$upn' is switched off or removed") }
    if ("$($Payload.bySuperAdmin)" -ne 'True') {
        $bg = Get-PimQueueActionBreakGlassRefusal -Payload $Payload -ConnectionString $ConnectionString -Graph $Graph -AnyType
        if ($bg -and $bg.terminal) { return (& $no "'$upn' is an emergency account. Only a SuperAdmin can have a new pass made for it") }
        if ($bg) { return (& $no "the list of emergency accounts could not be read, so it is not known whether '$upn' is one. A SuperAdmin can ask for the pass") }
        # an account that is not ours, and one of which that is not known yet, have their own answer later (Get-PimQueueActionExistingAccountRefusal)
        $made = Get-PimAdminCreatedByPimMap
        $o = Get-PimAdminAccountOrigin -Row $rows[0] -Upn $upn -CreatedByPim $made
        if ($o.how -in 'name', 'old') {
            $o = Get-PimAdminAccountOrigin -Row $rows[0] -Upn $upn -CreatedByPim $made -NotByName
            if ($o.how -eq 'not-known') { return (& $no "$($o.why). A SuperAdmin can order this pass") }
            if ($o.how -notin 'made', 'history') { return (& $no "it is not written down that PIM Manager made the account '$upn'. A SuperAdmin has to order this pass, or commit it") }
        }
    }
    # PASS-RIGHT-PERSON-1: an owner who left, is switched off or is written as a name gets no pass; nobody left to get it = the old one stays.
    $owners = ConvertTo-PimDepartmentOwnerIndex -Rows $departments
    $asked = if ($Graph) { @{ Reader = { param($path) & $Graph 'GET' $path $null $true } } } else { @{} }
    $to = Get-PimPassRecipientPlan -Row $rows[0] -DepartmentOwners $owners -AccountState { param($a) Get-PimMailAccountState -Address $a @asked }
    if ($to.held) { return (& $no "$($to.reason)") }
    # only somebody the order names, and who can get it now: a receiver who came later, in whatever way, gets nothing
    $ordered = @(Split-PimMailRecipients "$($Payload.recipient)")
    $sendTo = @($to.recipients | Where-Object { $ordered -contains "$_".Trim() })[0]
    if (-not $sendTo) {
        # the page does not ask Microsoft: when it would name only people who can not get it, a new order does not help
        $page = Get-PimPassRecipientPlan -Row $rows[0] -DepartmentOwners $owners
        if (-not @($to.recipients | Where-Object { @($page.recipients) -contains $_ }).Count) { return (& $no 'no owner in the order can get it any more. Correct the owners of the department, then order it again') }
        return (& $no 'the receiver has changed since this was ordered. Order it again')
    }
    return @{ ok = $true; reason = ''; recipient = "$sendTo".Trim() }
}

function Send-PimTapMail {
    <#
      Delivers a TAP minted by the queued 'tap-reset' action through the SAME template and send path
      the AdminTap provider uses (tap-delivery via Send-PimNotifyMail).
      🔴 This function did not exist. Invoke-PimQueueAction called it behind a Get-Command gate, so the
      gate was always false, $mailed stayed $false, and EVERY queued TAP reset deleted the old pass,
      minted a new one and then failed as "could NOT be mailed" -- a lockout manufactured by a missing
      name (found 2026-09-12). Returns $true ONLY when the send reports sent=true.
    #>
    param([Parameter(Mandatory)][object]$Payload, [Parameter(Mandatory)][object]$Tap, [string]$Recipient = '')
    if (-not (Get-Command Send-PimNotifyMail -ErrorAction SilentlyContinue)) {
        Write-Warning "  [queue] tap-reset: the mail library (PIM-Notify.ps1) is not loaded in this host -- the TAP cannot be delivered."
        return $false
    }
    $rcpt = "$Recipient".Trim()
    if (-not $rcpt) { Write-Warning "  [queue] tap-reset $($Payload.userPrincipalName): no recipient (office user email / manager)."; return $false }
    $mins = 0; [void][int]::TryParse("$($Tap.lifetimeInMinutes)", [ref]$mins)
    $start = $null
    if ("$($Tap.startDateTime)".Trim()) {
        try { $start = [datetime]::Parse("$($Tap.startDateTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { $start = $null }
    }
    if (-not $start) { $start = [datetime]::UtcNow }
    $expires = if ($mins -gt 0) { $start.AddMinutes($mins).ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' } else { '' }
    $toks = @{ UserPrincipalName = "$($Payload.userPrincipalName)"; TapCode = "$($Tap.temporaryAccessPass)"
               TapStartLocal = "$($Tap.startDateTime)"; TapStartUtc = "$($Tap.startDateTime)"
               TapLifetimeMinutes = "$($Tap.lifetimeInMinutes)"; TapExpiresUtc = $expires }
    $res = $null
    try { $res = Send-PimNotifyMail -Type 'tap-delivery' -Tokens $toks -Recipient $rcpt } catch { $res = @{ sent = $false; reason = "$($_.Exception.Message)" } }
    if ("$($res.sent)" -match '(?i)true') { return $true }
    Write-Warning "  [queue] tap-reset $($Payload.userPrincipalName): mail to '$rcpt' did NOT go out: $($res.reason)"
    return $false
}

function New-PimQueueNotReadResult {
    <# PURE. GONE-IS-NOT-GUESSED-1: the change was asked for, and the look afterwards brought no answer. Not done, not failed for good: the entry stays and the next run looks again. #>
    param([Parameter(Mandatory)][string]$What, [string]$Why)
    return [pscustomobject]@{ ok = $false; verification = 'indeterminate'; detail = "$What was asked to be removed, but it could not be read afterwards whether it is still there ($Why). It is looked at again at the next run" }
}
function Get-PimQueueAzureRightText {
    <# PURE. "the Azure role 'Reader' of anna@... at /subscriptions/..." from what the entry holds. #>
    param([AllowNull()][object]$Payload)
    $one = { param([string[]]$Names) foreach ($n in $Names) { $v = "$($Payload.$n)".Trim(); if ($v) { return $v } } }
    $role = & $one @('role', 'roleName'); $who = & $one @('principal', 'principalName', 'principalUpn', 'principalId'); $at = & $one @('scope')
    return "the Azure role$(if ($role) { " '$role'" })$(if ($who) { " of $who" })$(if ($at) { " at $at" })"
}

function Invoke-PimQueueEligibleRevoke {
    <#
      ELIGIBLE revoke for the three revoke types (68.6 row 27 a), with the same contract as the active
      path: issue the removal, then RE-READ and report verified / indeterminate.
        entra-role-revoke       payload: principalId, roleDefinitionId, directoryScopeId ('/' default)
        group-assignment-revoke payload: principalId, groupId, accessId ('member' default)
        azure-rbac-revoke       payload: principalId, roleDefinitionId (full id or GUID), scope
      "Already gone" on the removal call is not a failure: the read-back decides (idempotence, see the
      header of this file). A missing field is terminal -- retrying cannot supply it.
    #>
    param([Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][object]$Payload, [string]$Justification,
          [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$Arm)
    $p = $Payload
    $just = if ("$Justification".Trim()) { "$Justification" } else { 'revoked via PIM queue' }
    $isAbsent = { param($m) "$m" -match '(?i)RoleAssignmentDoesNotExist|DoesNotExist|ResourceNotFound|\b404\b|not\s*found' }
    $prin = "$($p.principalId)".Trim()
    if (-not $prin) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail="$Type (eligible) has no principalId" } }
    switch ($Type) {
        'entra-role-revoke' {
            $rid = "$($p.roleDefinitionId)".Trim(); if ($rid.Contains('/')) { $rid = $rid.Substring($rid.LastIndexOf('/') + 1) }
            if (-not $rid) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='entra-role-revoke (eligible) has no roleDefinitionId' } }
            $dsid = if ("$($p.directoryScopeId)".Trim()) { "$($p.directoryScopeId)".Trim() } else { '/' }
            $body = @{ action='adminRemove'; principalId=$prin; roleDefinitionId=$rid; directoryScopeId=$dsid; justification=$just }
            try { & $Graph 'POST' '/roleManagement/directory/roleEligibilityScheduleRequests' $body | Out-Null }
            catch { if (-not (& $isAbsent $_.Exception.Message)) { throw } }
            $still = @(& $Graph 'GET' ("/roleManagement/directory/roleEligibilitySchedules?`$filter=principalId eq '$prin' and roleDefinitionId eq '$rid'") $null $true)
            if ($null -eq $still) { return [pscustomobject]@{ ok=$true; verification='indeterminate'; detail='eligible removal issued; the read-back could not be performed' } }
            $left = @(@($still) | Where-Object { $_ -and ("$($_.directoryScopeId)".Trim() -eq '' -or "$($_.directoryScopeId)" -eq $dsid) })
            if ($left.Count -eq 0) { return [pscustomobject]@{ ok=$true; verification='verified'; detail='eligible assignment is gone' } }
            return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail='eligible assignment still present on read-back (directory may not have caught up)' }
        }
        'group-assignment-revoke' {
            $gid = "$($p.groupId)".Trim()
            if (-not $gid) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='group-assignment-revoke (eligible) has no groupId' } }
            $acc = if ("$($p.accessId)".Trim()) { "$($p.accessId)".Trim() } else { 'member' }
            $body = @{ action='adminRemove'; principalId=$prin; groupId=$gid; accessId=$acc; justification=$just }
            try { & $Graph 'POST' '/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests' $body | Out-Null }
            catch { if (-not (& $isAbsent $_.Exception.Message)) { throw } }
            $still = @(& $Graph 'GET' ("/identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=groupId eq '$gid' and principalId eq '$prin'") $null $true)
            if ($null -eq $still) { return [pscustomobject]@{ ok=$true; verification='indeterminate'; detail='eligible removal issued; the read-back could not be performed' } }
            $left = @(@($still) | Where-Object { $_ -and ("$($_.accessId)".Trim() -eq '' -or "$($_.accessId)" -ieq $acc) })
            if ($left.Count -eq 0) { return [pscustomobject]@{ ok=$true; verification='verified'; detail='eligible group assignment is gone' } }
            return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail='eligible group assignment still present on read-back' }
        }
        'azure-rbac-revoke' {
            $scope = "$($p.scope)".TrimEnd('/')
            $rdef = "$($p.roleDefinitionId)".Trim()
            if (-not $scope -or -not $rdef) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='azure-rbac-revoke (eligible) needs scope and roleDefinitionId -- cannot address the eligibility to remove' } }
            if (-not $rdef.Contains('/')) { $rdef = "$scope/providers/Microsoft.Authorization/roleDefinitions/$rdef" }
            $guidPart = $rdef.Substring($rdef.LastIndexOf('/') + 1)
            $body = @{ properties = @{ principalId=$prin; roleDefinitionId=$rdef; requestType='AdminRemove'; justification=$just } }
            try { & $Arm 'PUT' ("$scope/providers/Microsoft.Authorization/roleEligibilityScheduleRequests/$([guid]::NewGuid().ToString())?api-version=2020-10-01-preview") $body | Out-Null }
            catch { if (-not (& $isAbsent $_.Exception.Message)) { throw } }
            # every page ($All = $true): an answer without a list, or half a list, THROWS and is never an empty one
            try { $res = & $Arm 'GET' ("$scope/providers/Microsoft.Authorization/roleEligibilitySchedules?api-version=2020-10-01-preview&`$filter=principalId eq '$prin'") $null $true }
            catch { return (New-PimQueueNotReadResult -What (Get-PimQueueAzureRightText -Payload $p) -Why (("$($_.Exception.Message)" -split "`n")[0])) }
            $items = if ($null -eq $res) { @() } elseif ($res.PSObject.Properties['value']) { @($res.value) } else { @($res) }
            $left = @($items | Where-Object { $_ -and "$($_.properties.roleDefinitionId)" -match [regex]::Escape($guidPart) -and ("$($_.properties.scope)".TrimEnd('/') -eq '' -or "$($_.properties.scope)".TrimEnd('/') -ieq $scope) })
            if ($left.Count -eq 0) { return [pscustomobject]@{ ok=$true; verification='verified'; detail='eligible Azure assignment is gone' } }
            return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail='eligible Azure assignment still present on read-back' }
        }
    }
    return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail="no eligible revoke for '$Type'" }
}

function Get-PimQueueActionBreakGlassTypes {
    # The action types that take access AWAY from a principal. A break-glass account must never lose it
    # through the queue. (guest-invite removes no access, so it is not gated here; tap-reset has its own rule: only for a
    # SuperAdmin, Get-PimQueuedTapVerdict.)
    # MAKE-ELIGIBLE-1: making a break-glass account's standing access eligible takes its standing access away too.
    @('entra-role-revoke','group-assignment-revoke','azure-rbac-revoke','session-revoke','make-eligible')
}

function Get-PimQueueProtectedSqlAdminGroupNames {
    <# The install's SQL admin group name(s): the configured one (CR5 install names / PIM_SQL_ADMIN_GROUP) and the default. #>
    $n = New-Object System.Collections.Generic.List[string]
    $n.Add('grp-pim-sql-admins')
    try { if (Get-Command Get-PimInstallName -ErrorAction SilentlyContinue) { $x = "$(Get-PimInstallName -Role sqlAdminGroup)".Trim(); if ($x) { $n.Add($x) } } } catch { }
    foreach ($e in "$($env:PIM_SQL_ADMIN_GROUP)", "$($env:PIM_SqlAdminGroupName)", "$($global:PIM_SqlAdminGroupName)") { if ("$e".Trim()) { $n.Add("$e".Trim()) } }
    # 33.0 item 5 (2026-10-20): every display-name form of each (CR5 item 5: the earlier and the current release's name), so
    # a group the update renamed to its new form is still protected by the old name, and the other way round
    if (Get-Command Get-PimDisplayNameForms -ErrorAction SilentlyContinue) {
        foreach ($x in @($n.ToArray())) { try { foreach ($f in @(Get-PimDisplayNameForms -Name $x)) { if ("$f".Trim()) { $n.Add("$f".Trim()) } } } catch { } }
    }
    return @($n | Select-Object -Unique)
}

function Get-PimQueueProtectedSqlAdminGroupIds {
    <#
      33.0 item 5 (2026-10-20): the install's SQL admin group by OBJECT ID -- $env:PIM_SQL_ADMIN_GROUP_ID, else
      $global:PIM_SqlAdminGroupId (optional, a comma list allowed). The id survives a rename; the names above stay the
      protection when none is set (exactly as before). Lower-case, unique.
      And the group that IS the administrator of our own database server: the updater reads its id there and writes it down
      (pim.Settings 'ManagerRuntimeIdentity', PIM-ManagerStartSteps.ps1). THROWS when that note cannot be read.
    #>
    param([string]$ConnectionString = '')
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($e in "$($env:PIM_SQL_ADMIN_GROUP_ID)", "$($global:PIM_SqlAdminGroupId)") {
        foreach ($x in @("$e" -split '[,;\s]+')) { if ("$x".Trim()) { $ids.Add("$x".Trim().ToLowerInvariant()) } }
    }
    $cs = "$ConnectionString".Trim(); if (-not $cs) { $cs = "$($global:PIM_SqlConnectionString)".Trim() }
    if (-not $cs -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { $cs = "$(Get-PimSqlSettingsConnectionString)".Trim() }
    if ($cs -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
        $own = "$((Get-PimSqlSetting -ConnectionString $cs -Name 'ManagerRuntimeIdentity').sqlAdminGroupId)".Trim()
        if ($own) { $ids.Add($own.ToLowerInvariant()) }
    }
    return @($ids | Select-Object -Unique)
}

function Test-PimQueueProtectedSqlAdminGroup {
    <#
      PIM 100.116 / framework 4.1b: is the group this install's SQL admin group? By -GroupId against the protected ids
      (33.0 item 5, 2026-10-20: a renamed group is still protected) OR by -GroupName against the names.
      (-Names / -Ids: test seams)
    #>
    param([AllowNull()][string]$GroupName, [string[]]$Names, [AllowNull()][string]$GroupId, [string[]]$Ids)
    if ("$GroupId".Trim()) {
        if ($null -eq $Ids) { $Ids = @(Get-PimQueueProtectedSqlAdminGroupIds) }
        if (@($Ids | Where-Object { "$_".Trim() -and "$_".Trim() -ieq "$GroupId".Trim() }).Count) { return $true }
    }
    if (-not "$GroupName".Trim()) { return $false }
    if ($null -eq $Names) { $Names = @(Get-PimQueueProtectedSqlAdminGroupNames) }
    return [bool](@($Names | Where-Object { "$_".Trim() -and "$_".Trim() -ieq "$GroupName".Trim() }).Count)
}

function Get-PimQueueActionSupportAppRefusal {
    <#
      PIM 100.116 / framework 4.1b (owner 2026-10-18: nothing in PIM may remove the Invardia Support app's access): a queued
      PIM-for-Groups revoke whose principal IS the Invardia Support app (its tag 'InvardiaSupport', or a display name starting
      'Invardia Support') is REFUSED, terminal -- the customer ends that access with Grant-PimSupportAccess.ps1 -Remove.
      A principal that is not a service principal answers 404 (a person) and passes; a read that fails otherwise = refused,
      NOT terminal (it is retried). Returns $null when the action may proceed. Nothing is changed on a refusal.
    #>
    param([Parameter(Mandatory)][object]$Payload, [Parameter(Mandatory)][scriptblock]$Graph)
    $type = "$($Payload.type)".Trim()
    if ($type -ne 'group-assignment-revoke') { return $null }
    $prin = "$($Payload.principalId)".Trim()
    if (-not $prin) { return $null }
    $refuse = { param($terminal, $why) [pscustomobject]@{ ok = $false; terminal = [bool]$terminal; verification = 'none'; supportApp = $true; detail = "$type REFUSED at execution -- nothing was changed: $why" } }
    $sp = $null
    try { $sp = & $Graph 'GET' ("/servicePrincipals/$prin`?`$select=id,appId,displayName,tags") $null }
    catch {
        if ("$($_.Exception.Message)" -match '(?i)Request_ResourceNotFound|ResourceNotFound|\b404\b|does not exist') { return $null }
        return (& $refuse $false "the principal could not be proven NOT to be the Invardia Support app ($((("$($_.Exception.Message)" -split "`n")[0]).Trim())). It will be retried.")
    }
    $sp = @($sp) | Select-Object -First 1
    if ($null -ne $sp -and ((@($sp.tags) -contains 'InvardiaSupport') -or "$($sp.displayName)" -match '^(?i)Invardia Support')) {
        return (& $refuse $true 'the principal is the Invardia Support app -- PIM never removes its access (the customer ends it with Grant-PimSupportAccess.ps1 -Remove)')
    }
    return $null
}

if (-not (Get-Command Test-PimAdminIsExistingAccount -ErrorAction SilentlyContinue)) {
    $__pimExAccLibQ = Join-Path $PSScriptRoot 'PIM-AdminExistingAccount.ps1'
    if (Test-Path -LiteralPath $__pimExAccLibQ) { . $__pimExAccLibQ }
}
function Get-PimQueueActionExistingAccountRefusal {
    <#
      ADMIN-EXISTING-ACCOUNT (owner 2026-11-11): a queued TAP reset or session revoke of an EXISTING office account
      ('existing-account' admin row) is REFUSED at execution, terminal, nothing changed -- PIM manages that admin's
      delegations only, never its credentials or sessions. The Manager refuses to queue one; this covers an entry queued
      any other way. -AdminRows (test seam) = the Account-Definitions-Admins rows; default: the engine's desired rows, else
      the store at -ConnectionString. No row source in this process = $null (the Manager's queue-time check stands).
      A row source that fails = refused, NOT terminal (retried). Returns $null when the action may proceed.
    #>
    param([Parameter(Mandatory)][object]$Payload, [string]$ConnectionString = '', [object[]]$AdminRows, [switch]$AdminRowsGiven, [scriptblock]$Graph)
    $type = "$($Payload.type)".Trim()
    if ($type -notin @('tap-reset', 'session-revoke')) { return $null }
    $rows = $null
    try {
        if ($AdminRowsGiven -or $PSBoundParameters.ContainsKey('AdminRows')) { $rows = @($AdminRows) }
        elseif ("$ConnectionString".Trim() -and (Get-Command Get-PimSqlRows -ErrorAction SilentlyContinue)) { $rows = @(Get-PimSqlRows -ConnectionString $ConnectionString -Entity 'Account-Definitions-Admins') + @(Get-PimSqlRows -ConnectionString $ConnectionString -Entity 'Account-Definitions-Admins-Central') }
        elseif ($global:PIM_DesiredRows -is [System.Collections.IDictionary] -and $global:PIM_DesiredRows.Contains('Account-Definitions-Admins')) { $rows = @($global:PIM_DesiredRows['Account-Definitions-Admins']) }
    } catch {
        return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; existingAccount = $true; detail = "$type REFUSED at execution -- nothing was changed: the admin rows could not be read to rule out an existing account ($($_.Exception.Message)). It will be retried." }
    }
    if ($null -eq $rows) { return $null }
    $ex = @{}
    foreach ($r in $rows) { if (Test-PimAdminIsExistingAccount -Row $r) { $u = Get-PimExistingAccountRowUpn -Row $r; if ($u) { $ex[$u.ToLowerInvariant()] = $true } } }
    # NO-OVERWRITE (owner 2026-11-12): a NORMAL row naming an account PIM did not create (no admin name of this install, not
    # central, not in PIM's record of created accounts) -- its credentials and sessions are not PIM's to change either.
    $foreign = @{}; $shared = @{}; $open = @{}; $dom = @{}; $named = @{}   # shared: UPN -> whose account a shared administrator has (Get-PimAdminSharedOrigin); open: UPN -> why that is not known
    if (Get-Command Test-PimAdminRowAccountIsForeign -ErrorAction SilentlyContinue) {
        $created = $null; if (Get-Command Get-PimAdminCreatedByPimMap -ErrorAction SilentlyContinue) { try { $created = Get-PimAdminCreatedByPimMap } catch { $created = $null } }
        foreach ($r in $rows) {
            if ($null -eq $r -or (Test-PimAdminIsExistingAccount -Row $r)) { continue }
            $fu = ''; foreach ($n in @('UserPrincipalName', 'userPrincipalName')) { if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $fu = "$($r[$n])".Trim() } } elseif ($r.PSObject.Properties[$n]) { $fu = "$($r.$n)".Trim() }; if ($fu) { break } }
            if (-not $fu) { continue }
            # ADMIN-FULL-ADDRESS-1: a line with only a name is judged by its full address, as the Admins job does, and a request can carry both
            $full = $fu; $comp = $false; $to = @($fu)
            if ($fu -notmatch '@' -and (Get-Command Get-PimAdminRowAddress -ErrorAction SilentlyContinue)) {
                $full = Get-PimAdminRowAddress -Row $r -Context $dom
                if (-not $full) { $open[$fu.ToLowerInvariant()] = "the domain of the address of this administrator could not be read: $($dom['adminsDomain'].why)"; continue }
                $comp = Test-PimAdminAddressCompleted -Row $r -Upn $full; $to = @($fu, $full); $named[$full.ToLowerInvariant()] = $true
            }
            $o = Get-PimAdminAccountOrigin -Row $r -Upn $full -CreatedByPim $created -Completed:$comp
            if ($o.how -notin 'not-ours', 'not-known') { continue }
            $so = Get-PimAdminSharedOrigin -Row $r -Upn $full -CreatedByPim $created
            foreach ($k in $to) { $foreign[$k.ToLowerInvariant()] = $k; $shared[$k.ToLowerInvariant()] = $so; if ($o.how -eq 'not-known' -and $so -ne 'unknown') { $open[$k.ToLowerInvariant()] = $o.why } }
        }
    }
    # a shared administrator who is not sent any more has no row here, but it is still written down that the account is not ours
    foreach ($r in $rows) { if ($null -ne $r) { $named["$($r.UserPrincipalName)".Trim().ToLowerInvariant()] = $true } }
    if ($created) { foreach ($k in @($created.Keys)) { if ("$($created[$k].notOurs)" -ieq 'True' -and -not $named.ContainsKey("$k")) { $foreign["$k"] = "$k"; $shared["$k"] = 'not-ours' } } }
    if ($ex.Count -eq 0 -and $foreign.Count -eq 0 -and $open.Count -eq 0) { return $null }
    $upn = "$($Payload.userPrincipalName)".Trim()
    if (-not $upn -and "$($Payload.userId)".Trim() -and $Graph) {
        try { $uo = & $Graph 'GET' ("/users/$([uri]::EscapeDataString("$($Payload.userId)".Trim()))?`$select=id,userPrincipalName") $null; $upn = "$($uo.userPrincipalName)".Trim() } catch { $upn = '' }
        if (-not $upn) { return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; existingAccount = $true; detail = "$type REFUSED at execution -- nothing was changed: the account could not be read to rule out an existing account. It will be retried." } }
    }
    if ($upn -and $ex.ContainsKey($upn.ToLowerInvariant())) {
        $what = if ($type -eq 'tap-reset') { 'issues it no Temporary Access Pass' } else { 'never revokes its sign-in sessions' }
        return [pscustomobject]@{ ok = $false; terminal = $true; verification = 'none'; existingAccount = $true
            detail = "$type REFUSED -- nothing was changed: '$upn' is an existing account (office user). PIM manages its delegations only and $what." }
    }
    if ($upn -and "$($shared[$upn.ToLowerInvariant()])" -eq 'unknown') {
        return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; existingAccount = $true
            detail = "$type REFUSED at execution -- nothing was changed: it is not known yet whether PIM Manager made the account '$upn', or it was here before. It will be retried." }
    }
    $why = if ($upn) { "$($open[$upn.ToLowerInvariant()])" } else { '' }
    if ($upn -and -not $why -and -not $named.ContainsKey($upn.ToLowerInvariant())) { $why = "$($open[($upn.ToLowerInvariant() -split '@')[0]])" }   # the whole address of a name whose domain is not known
    if ($why) {
        return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; existingAccount = $true
            detail = "$type REFUSED at execution -- nothing was changed: '$upn': $why. It will be retried." }
    }
    if ($upn -and $foreign.ContainsKey($upn.ToLowerInvariant())) {
        return [pscustomobject]@{ ok = $false; terminal = $true; verification = 'none'; existingAccount = $true
            detail = "$type REFUSED -- $(Get-PimAdminForeignAccountText -Upn $upn -Shared:([bool]"$($shared[$upn.ToLowerInvariant()])"))" }
    }
    return $null
}

function Get-PimQueueActionBreakGlassRefusal {
    <#
      🔴 §33.28 (integration): the Manager checked break-glass only when the item was QUEUED. The engine
      executed whatever was committed -- so an account added to the break-glass list after the revoke was
      queued (the exact moment an operator reaches for that list: an incident) was still revoked, and a
      queue row written by anything other than the Manager's guarded path was never checked at all.
      This is the EXECUTION-time check, against the same SQL list the engine guards read.

      Returns $null when the action may proceed, otherwise the refusal result (the Invoke-PimQueueAction shape):
        break-glass target          -> ok=$false, terminal=$true   (retrying cannot make it safe)
        list UNREADABLE / no reader -> ok=$false, NOT terminal     (fail safe: nothing is executed; the next
                                                                    drain tries again once the list is readable)
        target's UPN unresolvable   -> ok=$false, NOT terminal     (an id-only payload against a UPN list
                                                                    cannot be proven safe)
      Nothing in the directory is changed on any refusal.
    #>
    # -AnyType: the same question for an action that is not on the list of types (Get-PimQueuedTapVerdict).
    param([Parameter(Mandatory)][object]$Payload, [string]$ConnectionString, [scriptblock]$Graph, [switch]$AnyType)
    $p = $Payload
    $type = "$($p.type)".Trim()
    if (-not $AnyType -and $type -notin (Get-PimQueueActionBreakGlassTypes)) { return $null }
    # -unread: the list itself could not be read. That is no try of this action: it waits, however long it takes, and goes on by itself when the list can be read again.
    $refuse = { param($terminal, $why, [switch]$unread) [pscustomobject]@{ ok=$false; terminal=[bool]$terminal; noAttempt=[bool]$unread; verification='none'; breakGlass=$true
        detail="$type REFUSED at execution -- nothing was changed: $why" } }

    if (-not (Get-Command Get-PimBreakGlassAccountStatus -ErrorAction SilentlyContinue)) {
        return (& $refuse $false 'the break-glass account library (PIM-BreakGlassAccounts.ps1) is not loaded in this engine, so the target cannot be proven NOT to be a break-glass account. It will be retried.')
    }
    $st = $null
    # -NoCache: an account added to the list a moment ago (mid-incident) must protect the very next drain.
    try { $st = Get-PimBreakGlassAccountStatus -ConnectionString "$ConnectionString" -NoCache } catch { $st = $null }
    if (-not $st) { return (& $refuse $false 'the break-glass account list could not be read. It will be retried.' -unread) }
    if ($st.storeConfigured -and -not $st.storeOk) {
        Write-Warning "  [queue] $type REFUSED: the break-glass account list is UNREADABLE ($($st.error)) -- nothing is revoked until it can be read."
        return (& $refuse $false "the break-glass account list is UNREADABLE ($($st.error)), so the target cannot be proven NOT to be a break-glass account. It will be retried." -unread)
    }
    $ids = @(@($st.accounts) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    if ($ids.Count -eq 0) { return $null }
    # Every identifier the payload carries for its TARGET (never the queue entry's own id).
    $cand = New-Object System.Collections.Generic.List[string]
    foreach ($k in 'principalId','userId','principal','principalUpn','principalName','userPrincipalName','upn') {
        $pp = $p.PSObject.Properties[$k]
        if (-not $pp) { continue }
        $v = "$($pp.Value)".Trim()
        if (-not $v) { continue }
        $cand.Add($v.ToLowerInvariant())
        # principalName is stored as "Display Name (upn)" -- the UPN inside the brackets is the identifier.
        if ($v -match '\(([^()\s]+@[^()\s]+)\)\s*$') { $cand.Add($Matches[1].ToLowerInvariant()) }
    }
    foreach ($c in $cand) {
        if ($ids -contains $c) {
            Write-Warning "  [queue] $type REFUSED: '$c' is a BREAK-GLASS account."
            return (& $refuse $true "'$c' is a BREAK-GLASS account (pim.Settings BreakGlassAccounts). Break-glass accounts are never revoked by PIM -- remove it from the break-glass list first if this is really intended, then queue it again.")
        }
    }

    # EMERGENCY-EVERY-ROAD-1: the account ids behind those names too -- an account that got another name is still the same one.
    # Only asked when the name alone did not settle it.
    $bgKnown = Update-PimBreakGlassAccountIds -ConnectionString "$ConnectionString" -Graph $(if ($Graph) { { param($Path, $All) & $Graph 'GET' $Path $null $All }.GetNewClosure() })
    $ids = @(@($ids) + @($bgKnown.protected) | Where-Object { "$_".Trim() } | Select-Object -Unique)
    if (-not $bgKnown.readable) { return (& $refuse $false "$($bgKnown.why), so the target cannot be proven NOT to be a break-glass account. It will be retried." -unread) }

    # The list names accounts by UPN, the payload by object id only (an entry queued before names were
    # stored, or one whose label is a display name): resolve the id's UPN before acting. A principal that
    # is not a user (a group -- 404) cannot be a break-glass ACCOUNT; any other failure cannot be proven safe.
    $guidRx = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    $listHasUpn = @($ids | Where-Object { $_ -notmatch $guidRx }).Count -gt 0; $isPerson = $false
    $haveUpn    = @($cand | Where-Object { $_ -match '@' }).Count -gt 0
    $objId = "$($p.principalId)".Trim(); if (-not $objId) { $objId = "$($p.userId)".Trim() }
    if ($listHasUpn -and -not $haveUpn -and $objId) {
        if (-not $Graph) { return (& $refuse $false "the target '$objId' carries no UPN and there is no Graph client to resolve it against the break-glass list. It will be retried.") }
        $u = $null; $notUser = $false
        try { $u = & $Graph 'GET' ("/users/$([uri]::EscapeDataString($objId))?`$select=id,userPrincipalName") $null }
        catch {
            if ("$($_.Exception.Message)" -match '(?i)Request_ResourceNotFound|ResourceNotFound|\b404\b|does not exist|not\s*found') { $notUser = $true }
            else { return (& $refuse $false "the target '$objId' could not be resolved to a UPN to check it against the break-glass list ($($_.Exception.Message)). It will be retried.") }
        }
        if (-not $notUser) {
            $upn = "$($u.userPrincipalName)".Trim().ToLowerInvariant(); $isPerson = [bool]$upn
            if (-not $upn) {
                if ($null -eq $u) { $notUser = $true }
                else { return (& $refuse $false "the target '$objId' resolved without a UPN, so it cannot be checked against the break-glass list. It will be retried.") }
            } elseif ($ids -contains $upn) {
                Write-Warning "  [queue] $type REFUSED: '$objId' is the BREAK-GLASS account '$upn'."
                return (& $refuse $true "'$upn' ($objId) is a BREAK-GLASS account (pim.Settings BreakGlassAccounts). Break-glass accounts are never revoked by PIM -- remove it from the break-glass list first if this is really intended, then queue it again.")
            }
        }
    }

    $byId = @($cand | Where-Object { $bgKnown.nameOf[$_] }) | Select-Object -First 1
    if ($byId) {
        Write-Warning "  [queue] $type REFUSED: '$byId' is the BREAK-GLASS account '$($bgKnown.nameOf[$byId])'."
        return (& $refuse $true "'$($bgKnown.nameOf[$byId])' ($byId) is a BREAK-GLASS account (pim.Settings BreakGlassAccounts). Break-glass accounts are never revoked by PIM -- remove it from the break-glass list first if this is really intended, then queue it again.")
    }

    # 🔴 R25-30 -- THE OTHER DIRECTION. The list names accounts by OBJECT ID (allowed, PIM-BreakGlassAccounts.ps1), the
    # payload by UPN only -- the downlink session revoke sends '<key>@<dom>' and nothing else. Nothing above compares a
    # UPN with an id, so a break-glass account listed by id was revoked. Resolve the UPN's id before acting; a UPN that
    # is not a user (404) cannot be a break-glass account, any other failure cannot be proven safe.
    $listHasId = @($ids | Where-Object { $_ -match $guidRx }).Count -gt 0
    $haveId    = [bool]$objId -or @($cand | Where-Object { $_ -match $guidRx }).Count -gt 0   # an id the payload carries was compared above
    $upnCand   = @($cand | Where-Object { $_ -match '^[^\s()@]+@[^\s()@]+$' }) | Select-Object -First 1
    if ($listHasId -and -not $haveId -and $upnCand) {
        if (-not $Graph) { return (& $refuse $false "the target '$upnCand' carries no object id and there is no Graph client to resolve it against the break-glass list. It will be retried.") }
        $u = $null; $notUser = $false
        try { $u = & $Graph 'GET' ("/users/$([uri]::EscapeDataString($upnCand))`?`$select=id,userPrincipalName") $null }
        catch {
            if ("$($_.Exception.Message)" -match '(?i)Request_ResourceNotFound|ResourceNotFound|\b404\b|does not exist|not\s*found') { $notUser = $true }
            else { return (& $refuse $false "the target '$upnCand' could not be resolved to an object id to check it against the break-glass list ($($_.Exception.Message)). It will be retried.") }
        }
        if (-not $notUser) {
            $rid = "$($u.id)".Trim().ToLowerInvariant()
            if (-not $rid) {
                if ($null -eq $u) { $notUser = $true }
                else { return (& $refuse $false "the target '$upnCand' resolved without an object id, so it cannot be checked against the break-glass list. It will be retried.") }
            } elseif ($ids -contains $rid) {
                Write-Warning "  [queue] $type REFUSED: '$upnCand' is the BREAK-GLASS account '$rid'."
                return (& $refuse $true "'$upnCand' ($rid) is a BREAK-GLASS account (pim.Settings BreakGlassAccounts). Break-glass accounts are never revoked by PIM -- remove it from the break-glass list first if this is really intended, then queue it again.")
            }
        }
    }
    # EMERGENCY-EVERY-ROAD-1: the access stands on a GROUP, and an emergency account is in that group (also in a group inside it).
    if ($objId -and -not $haveUpn -and -not $isPerson -and $type -in @('entra-role-revoke', 'group-assignment-revoke', 'azure-rbac-revoke', 'make-eligible')) {
        if (-not $Graph) { return (& $refuse $false "who is in '$objId' cannot be read here, so it is not known whether a break-glass account is in it. It will be retried.") }
        $gv = Get-PimEmergencyGroupVerdict -GroupId $objId -Known $bgKnown -Graph { param($Path, $All) & $Graph 'GET' $Path $null $All }.GetNewClosure()
        if ($gv.state -eq 'unread') { return (& $refuse $false "$($gv.why), so it is not known whether a break-glass account has this access through the group. It will be retried.") }
        if ($gv.state -ne 'none') {
            Write-Warning "  [queue] $type REFUSED: the BREAK-GLASS account $($gv.names -join ', ') has this access through the group '$objId'."
            return (& $refuse $true "the BREAK-GLASS account $($gv.names -join ', ') has this access through the group$(if ("$($p.principalName)".Trim()) { " '$("$($p.principalName)".Trim())'" }) ($objId). PIM never takes access away from a break-glass account. Take the account out of that group first, or a SuperAdmin takes it off the break-glass list, then queue it again.")
        }
    }
    return $null
}

function Get-PimQueueGroupDeleteEntity { 'PIM-Action-GroupDelete' }

function Test-PimQueueEntryNeedsOwnCommit {
    <#
      PURE. PIM 100.22 (d): a queue entry that must be committed ON ITS OWN -- the explicit Delete of a whole group from the
      Drift page. The Manager's bulk commits skip it (and say so); only its own explicit commit (one id, deleteCommit) moves it.
    #>
    param([AllowNull()][object]$Entry)
    if ($null -eq $Entry) { return $false }
    $ent = if ($Entry -is [System.Collections.IDictionary]) { "$($Entry['entity'])" } else { "$($Entry.entity)" }
    if ($ent -eq (Get-PimQueueGroupDeleteEntity)) { return $true }
    $p = if ($Entry -is [System.Collections.IDictionary]) { $Entry['payload'] } else { $Entry.payload }
    $t = if ($null -eq $p) { '' } elseif ($p -is [System.Collections.IDictionary]) { "$($p['type'])" } elseif ($p.PSObject.Properties['type']) { "$($p.type)" } else { '' }
    return ($t -eq 'group-delete')
}

function Get-PimQueueGroupDeleteDefinedNames {
    <#
      🔒 100.122 F2 (audit 2026-10-13) -- the names of every group PIM Manager DEFINES (retired rows included), for the
      queued delete's guard 6, read FAIL CLOSED: @{ ok; names; reason; entities }.
      ok = $true ONLY when
        * the group-definition reader is loaded and did not throw, AND
        * it read at least one definition entity, AND
        * EVERY entity it read is flagged positively resolved ($global:PIM_DesiredResolved[<entity>] = $true -- the flag
          Get-PimDesiredRowsFromStore sets: $true after a store read that answered, $false after one that failed or
          when there is no store to read).
      Anything else is ok = $false with the reason, and the caller deletes nothing (retried on the next drain).
      How the entities are known without a second copy of the list: the flags are collected in a fresh table for the
      duration of this one read, then merged back into the process's table (other readers see the newest flags).
    #>
    $out = [ordered]@{ ok = $false; names = @(); reason = ''; entities = @() }
    if (-not (Get-Command Get-PimGroupDefinitionRows -ErrorAction SilentlyContinue)) {
        $out.reason = 'the group definition reader (PIM-EngineProviders.ps1) is not loaded in this engine'
        return [pscustomobject]$out
    }
    $saved = $global:PIM_DesiredResolved
    $probe = @{}
    $rows = @(); $err = ''
    $global:PIM_DesiredResolved = $probe
    try { $rows = @(Get-PimGroupDefinitionRows -IncludeRetired) }
    catch { $err = "$($_.Exception.Message)" }
    finally {
        # the reader may have replaced the table (it does when the variable is not a hashtable): read what is there now
        $now = $global:PIM_DesiredResolved
        if (($now -is [hashtable]) -and -not [object]::ReferenceEquals($now, $probe)) { foreach ($k in @($now.Keys)) { $probe[$k] = $now[$k] } }
        if ($saved -is [hashtable]) { foreach ($k in @($probe.Keys)) { $saved[$k] = $probe[$k] }; $global:PIM_DesiredResolved = $saved }
        else { $global:PIM_DesiredResolved = $probe }
    }
    $out.entities = @($probe.Keys | Sort-Object)
    if ($err) { $out.reason = "the read failed: $err"; return [pscustomobject]$out }
    $bad = @($probe.Keys | Where-Object { -not [bool]$probe[$_] } | Sort-Object)
    if ($bad.Count) { $out.reason = "the definitions '$($bad -join "', '")' could not be read from the store"; return [pscustomobject]$out }
    if (-not $probe.Count) { $out.reason = 'no definition entity was positively read (the store did not confirm a single read)'; return [pscustomobject]$out }
    $out.ok = $true
    $out.names = @($rows | Where-Object { $null -ne $_ } | ForEach-Object { "$($_.GroupName)" } | Where-Object { "$_".Trim() })
    return [pscustomobject]$out
}

function Invoke-PimQueueGroupDelete {
    <#
      🔒 PIM 100.22 (d) (owner 2026-10-09) -- the ENGINE half of Drift > Delete of a whole extra group.
      The entry is an explicit per-item delete intent: an administrator typed DELETE (tier-0 warning shown), it went into
      the change queue as ONE red DELETE item, and it was committed ON ITS OWN. That -- not the global EnableGroupRetirement
      switch -- is the authority, so it acts even with group retirement switched off. Every other guard still applies, and
      each is checked BEFORE the first directory write (a refusal changes nothing):
        1. the payload names the group (id + name) and says it was staged by the Drift page   -> else terminal
        2. the removal budget (G4) over the group deletes of this drain                        -> trip = terminal, mailed
        3. the name carries the tenant's naming prefix (Get-PimManagedGroupPrefixes)            -> else terminal
        4. the group id still exists (404 = already gone = verified) and still carries that name -> else terminal
        5. the name is UNIQUE live (SEC-86: never delete one of two same-named groups)          -> else terminal
        6. no PIM definition names it now (an Import after the Delete wins: never delete a defined group) -> else terminal
        7. no break-glass account is a (transitive) member; an unreadable list refuses           -> terminal / retried
        8. it is not the way of the last Global Administrator to that role (-LastAdmin, the caller's question) -> its answer
      Then the retirement steps (the group's directory role assignments, its members, the group) and a READ-BACK.
      Seams for tests: -Budget, -Prefixes, -DefinedGroupNames, -BreakGlassAccounts.
      Returns the action shape @{ ok; terminal; verification; detail }.
    #>
    param(
        [Parameter(Mandatory)][object]$Entry,
        [Parameter(Mandatory)][scriptblock]$Graph,
        [string]$ConnectionString = '',
        [object]$Budget,
        [string[]]$Prefixes,
        [scriptblock]$DefinedGroupNames,
        [string[]]$BreakGlassAccounts,
        [scriptblock]$LastAdmin
    )
    $p = $Entry.payload
    $refuse = { param($terminal, $why, [switch]$unread) [pscustomobject]@{ ok = $false; terminal = [bool]$terminal; noAttempt = [bool]$unread; verification = 'none'; detail = "group-delete REFUSED -- nothing was changed: $why" } }
    $gid = "$($p.groupId)".Trim(); $gn = "$($p.groupName)".Trim()
    if (-not $gid -or -not $gn) { return (& $refuse $true 'the entry does not name the group (groupId + groupName) -- queue the Delete again from the Drift page') }
    if ("$($p.stagedFrom)".Trim() -ne 'drift-extra') { return (& $refuse $true "the entry was not staged by the Drift page's Delete (stagedFrom='$($p.stagedFrom)') -- PIM deletes only a group it staged for deletion") }
    # PIM 100.116 / framework 4.1b: the SQL admin group holds the Invardia Support app's standing access (and the database's
    # administrators) -- PIM never deletes it, whatever its prefix.
    try { $ownerIds = @(Get-PimQueueProtectedSqlAdminGroupIds -ConnectionString $ConnectionString) }
    catch { return (& $refuse $false "it could not be read which group is the administrator of the database server ($($_.Exception.Message)), so it is not known whether '$gn' is that group. It will be retried." -unread) }
    if (Test-PimQueueProtectedSqlAdminGroup -GroupName $gn -GroupId $gid -Ids $ownerIds) { return (& $refuse $true "'$gn' is the SQL admin group of this installation (the database's administrators and the Invardia Support app's standing access) -- PIM never deletes it") }

    # 2. the removal budget (computed over the whole drain by Invoke-PimQueueActionDrain)
    if ($null -eq $Budget) {
        if (Get-Command Test-PimRemoveBudgetAllowed -ErrorAction SilentlyContinue) { $Budget = Test-PimRemoveBudgetAllowed -ToRemove 1 -Scope 'GroupDelete' -Scanned 1 -Operation 'delete group' }
        else { return (& $refuse $false 'the removal budget (PIM-DisableGuard.ps1) is not loaded in this engine -- refusing to delete a group (fail closed). It will be retried.') }
    }
    if (-not [bool]$Budget.allowed) { return (& $refuse $true "removal budget: $($Budget.reason)") }

    # 3. the naming prefix
    if ($null -eq $Prefixes) {
        if (Get-Command Get-PimManagedGroupPrefixes -ErrorAction SilentlyContinue) { $Prefixes = @(Get-PimManagedGroupPrefixes) }
        else { return (& $refuse $false 'the group naming prefix cannot be read in this engine (PIM-EngineProviders.ps1 not loaded). It will be retried.') }
    }
    $Prefixes = @($Prefixes | Where-Object { "$_".Trim() })
    if (-not $Prefixes.Count) { return (& $refuse $true "the tenant's group naming pattern has no literal prefix, so PIM cannot prove by name that '$gn' is in its naming space -- set GroupPrefix (pim.Settings) to the prefix your groups carry, then queue the Delete again") }
    if (-not @($Prefixes | Where-Object { $gn.StartsWith("$_", [System.StringComparison]::OrdinalIgnoreCase) }).Count) {
        return (& $refuse $true "'$gn' does not carry the engine naming prefix ($($Prefixes -join ', ')) -- PIM never deletes a group outside its naming space")
    }

    # 4. the group by id: gone = done; another name = not the group that was staged
    $g = $null
    try { $g = & $Graph 'GET' ("/groups/$gid`?`$select=id,displayName,isAssignableToRole") $null }
    catch {
        if ("$($_.Exception.Message)" -match '(?i)Request_ResourceNotFound|ResourceNotFound|\b404\b|does not exist') {
            return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "the group '$gn' ($gid) no longer exists -- nothing left to delete" }
        }
        throw
    }
    if (-not $g -or "$($g.id)".Trim() -ne $gid) { return (& $refuse $false "the group $gid could not be read back. It will be retried.") }
    if ("$($g.displayName)".Trim() -ine $gn) { return (& $refuse $true "the group $gid is now named '$($g.displayName)', not '$gn' as when the Delete was staged -- queue the Delete again from the Drift page if it should go") }

    # 5. unique live name
    $q = $gn.Replace("'", "''")
    $same = @(@(& $Graph 'GET' ("/groups?`$filter=displayName eq '$([uri]::EscapeDataString($q))'&`$select=id") $null $true) | Where-Object { $_ -and "$($_.id)".Trim() })
    if ($same.Count -gt 1) { return (& $refuse $true ("{0} live groups are named '{1}' (ids {2}) -- PIM cannot prove which one was staged, so it deletes none. Rename or delete the other group first." -f $same.Count, $gn, (@($same | ForEach-Object { "$($_.id)" }) -join ', '))) }

    # 6. defined in PIM now (an Import into PIM after the Delete wins)
    # 🔒 100.122 F2: the read must be PROVEN, not merely "did not throw". A failed store read of a definition entity does
    #    not throw -- it answers an empty list and flags the entity unresolved (Get-PimDesiredRowsFromStore) -- so a
    #    DEFINED group would pass this guard as "not defined" exactly while the store is unreadable (the same partial read
    #    that listed it as an extra on the Drift page). Get-PimQueueGroupDeleteDefinedNames refuses unless every entity
    #    the read touched is positively resolved. (-DefinedGroupNames is the test seam and is taken as given.)
    $defined = $null
    if (-not $DefinedGroupNames) {
        $dn = Get-PimQueueGroupDeleteDefinedNames
        if (-not $dn.ok) { return (& $refuse $false "the PIM group definitions could not be read completely ($($dn.reason)) -- never delete on a guess. It will be retried.") }
        $defined = @($dn.names)
    } else {
        try { $defined = @(& $DefinedGroupNames) } catch { return (& $refuse $false "the PIM group definitions could not be read ($($_.Exception.Message)) -- never delete on a guess. It will be retried.") }
    }
    if (@($defined | Where-Object { "$_".Trim() -ieq $gn }).Count) { return (& $refuse $true "'$gn' is now DEFINED in PIM (imported after the Delete was queued) -- PIM never deletes a group it defines. Discard this entry, or remove the definition first.") }

    # 7. break-glass: no break-glass account may lose this group's access with it
    $bgKnown = $null
    if ($null -eq $BreakGlassAccounts) {
        if (-not (Get-Command Get-PimBreakGlassAccountStatus -ErrorAction SilentlyContinue)) { return (& $refuse $false 'the break-glass account library is not loaded in this engine, so the members cannot be proven NOT to include a break-glass account. It will be retried.') }
        $st = $null
        try { $st = Get-PimBreakGlassAccountStatus -ConnectionString "$ConnectionString" -NoCache } catch { $st = $null }
        if (-not $st) { return (& $refuse $false 'the break-glass account list could not be read. It will be retried.' -unread) }
        if ($st.storeConfigured -and -not $st.storeOk) { return (& $refuse $false "the break-glass account list is UNREADABLE ($($st.error)). It will be retried." -unread) }
        $BreakGlassAccounts = @($st.accounts)
        if ($BreakGlassAccounts.Count) {   # the account ids behind the names, and who is in the group in any way (also as eligible member)
            $bgGraph = { param($Path, $All) & $Graph 'GET' $Path $null $All }.GetNewClosure()
            $bgKnown = Update-PimBreakGlassAccountIds -ConnectionString "$ConnectionString" -Graph $bgGraph
            $BreakGlassAccounts = @($bgKnown.protected)
        }
    }
    $bg = @($BreakGlassAccounts | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    $tm = @(@(& $Graph 'GET' ("/groups/$gid/transitiveMembers?`$select=id,userPrincipalName") $null $true) | Where-Object { $_ })
    $hit = @($tm | Where-Object { ($bg -contains "$($_.id)".Trim().ToLowerInvariant()) -or ("$($_.userPrincipalName)".Trim() -and ($bg -contains "$($_.userPrincipalName)".Trim().ToLowerInvariant())) })
    if ($hit.Count) { return (& $refuse $true ("a BREAK-GLASS account is a member of '{0}' ({1}) -- PIM never takes access away from a break-glass account. Remove it from the group first (or from the break-glass list, if that is really intended), then queue the Delete again." -f $gn, (@($hit | ForEach-Object { if ("$($_.userPrincipalName)") { "$($_.userPrincipalName)" } else { "$($_.id)" } }) -join ', '))) }
    if ($bgKnown) {
        $gv = Get-PimEmergencyGroupVerdict -GroupId $gid -Known $bgKnown -Graph $bgGraph
        if ($gv.state -eq 'unread') { return (& $refuse $false "$($gv.why), so it is not known whether a break-glass account is in the group. It will be retried.") }
        if ($gv.state -ne 'none') { return (& $refuse $true ("a BREAK-GLASS account can use '{0}' ({1}) -- PIM never takes access away from a break-glass account. Take it out of the group first (or from the break-glass list, if that is really intended), then queue the Delete again." -f $gn, ($gv.names -join ', '))) }
    }

    if ($LastAdmin) { $lastNo = & $LastAdmin; if ($lastNo) { return $lastNo } }

    # --- every guard passed: the retirement steps (the same order as the GroupRetirement provider), then read back
    $warn = New-Object System.Collections.Generic.List[string]
    $nRa = 0; $nMem = 0
    try {
        foreach ($ra in @(& $Graph 'GET' ("/roleManagement/directory/roleAssignments?`$filter=principalId eq '$gid'") $null $true)) {
            if ($null -eq $ra -or "$($ra.principalId)" -ne $gid -or -not "$($ra.id)") { continue }
            try { & $Graph 'DELETE' ("/roleManagement/directory/roleAssignments/$($ra.id)") $null | Out-Null; $nRa++ } catch { [void]$warn.Add("role assignment $($ra.id): $($_.Exception.Message)") }
        }
    } catch { [void]$warn.Add("role assignment read: $($_.Exception.Message)") }
    try {
        foreach ($m in @(& $Graph 'GET' ("/groups/$gid/members?`$select=id") $null $true)) {
            if ($null -eq $m -or -not "$($m.id)") { continue }
            try { & $Graph 'DELETE' ("/groups/$gid/members/$($m.id)/`$ref") $null | Out-Null; $nMem++ } catch { [void]$warn.Add("member $($m.id): $($_.Exception.Message)") }
        }
    } catch { [void]$warn.Add("member read: $($_.Exception.Message)") }
    & $Graph 'DELETE' ("/groups/$gid") $null | Out-Null
    # gone = Microsoft says 404 for this group. No answer, or one without the group = not read: the entry stays.
    $isGone = $false; $unread = ''
    try { $unread = Get-PimRestObjectFault -Answer (& $Graph 'GET' ("/groups/$gid`?`$select=id") $null) }
    catch { if ("$($_.Exception.Message)" -match '(?i)Request_ResourceNotFound|ResourceNotFound|\b404\b|does not exist') { $isGone = $true } else { $unread = ("$($_.Exception.Message)" -split "`n")[0] } }
    $what = "'$gn' ($gid) DELETED from Entra ID: $nRa directory role assignment(s) and $nMem member(s) removed first$(if ($warn.Count) { "; $($warn.Count) warning(s): $(@($warn | Select-Object -First 3) -join '; ')" })"
    if ($unread) { return (New-PimQueueNotReadResult -What "the group '$gn' ($gid)" -Why $unread) }
    if ($isGone) { return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "$what -- the group is gone (read back)" } }
    return [pscustomobject]@{ ok = $false; verification = 'indeterminate'; detail = "$what, but the group is still present on read-back (directory may not have caught up) -- retried" }
}

# ---------------------------------------------------------------------------
# SECURE-WEB-1 (3.1.26, framework): the internet-facing web app sends NO mail and reads / writes NO Key Vault secret. A mail
# it raises (an alert, a notice) becomes ONE queued 'notify-mail' action -- committed at once, the tick started -- and the
# engine sends it here, as its own identity, through the one mail chokepoint (Send-PimNotifyMail: kill switch, redirect,
# allowlist, template, frame). Credential mails (TAP, first password) are never queued. The payload is built by
# New-PimNotifyMailAction (PIM-Notify.ps1: loaded by the web app too).
# ---------------------------------------------------------------------------
function Invoke-PimQueueAlertNotice {
    <#
      ACCESS-ALERT-QUEUE-1: the engine sends ONE queued alert to the alert recipients set now, through the one alert sender
      (Send-PimSafetyAlert: the alert feed records it). Tried again (not terminal) ONLY while nothing was sent and the reason is
      ours: the recipients could not be read, or no sender is loaded. No recipient set = done, and said. Seams: -AlertSender
      { param($Tokens, $Event) -> @{ status; detail } }, -ReadAlerting (throws when the recipients cannot be read).
    #>
    param([Parameter(Mandatory)][string]$MailType, [string]$Event = '', [Parameter(Mandatory)][hashtable]$Tokens, [scriptblock]$AlertSender, [scriptblock]$ReadAlerting)
    $a = { param($ok, $terminal, $why) [pscustomobject]@{ ok = $ok; terminal = $terminal; verification = 'none'; detail = "notify-mail '$MailType' ($Event): $why" } }
    if ($MailType -cne 'alert-notice') { return (& $a $false $true 'NOT sent: only an alert goes to the alert recipients') }
    if (-not $AlertSender) {
        if (-not (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)) { return (& $a $false $false 'not sent yet: the alert sender is not loaded in this process') }
        $AlertSender = { param($Tokens, $Event) Send-PimSafetyAlert -Title "$($Tokens['AlertTitle'])" -Detail "$($Tokens['AlertDetail'])" -Event $Event -Tab "$($Tokens['AlertTab'])" -DebounceMinutes 0 `
                -Headline "$($Tokens['AlertHeadline'])" -Action "$($Tokens['AlertAction'])" -Who "$($Tokens['AlertWho'])" -Status "$($Tokens['AlertStatus'])" -Problem "$($Tokens['AlertProblem'])" -Todo "$($Tokens['AlertTodo'])" }
    }
    # the recipient read answers "nobody" also when the database is away: prove the read first, or the alert would be lost
    if (-not $ReadAlerting) { $ReadAlerting = { $raCs = "$(Get-PimSqlSettingsConnectionString)"; if (-not $raCs.Trim()) { throw 'no database connection' }; [void](Get-PimSqlSettingRaw -ConnectionString $raCs -Name 'Alerting') } }
    try { [void](& $ReadAlerting) } catch { return (& $a $false $false "not sent yet: the alert recipients could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))") }
    try { $r = & $AlertSender $Tokens $Event } catch { return (& $a $false $true "NOT sent: $((("$($_.Exception.Message)") -split "`n")[0])") }
    switch ("$($r.status)") {
        'sent' { return (& $a $true $true "sent by the engine to $($r.sent) recipient(s)") }
        'no-recipient' { return (& $a $true $true 'no alert recipient is set in PIM Manager -- nobody was mailed; the change is in the audit trail') }
        'no-mailer' { return (& $a $false $false 'not sent yet: the mail sender is not loaded in this process') }
        { $_ -eq 'failed' -and $r.unread } { return (& $a $false $false "not sent yet: $($r.detail)") }
        default { return (& $a $false $true "NOT sent to everybody ($($r.status); not retried, so nobody gets it twice): $($r.detail)") }
    }
}

function Invoke-PimQueueNotifyMail {
    <#
      The ENGINE half of a queued notify request: one Send-PimNotifyMail per recipient, as this process's identity.
      Returns the queue's @{ ok; terminal; verification = 'none'; detail }. ALWAYS terminal when not every recipient got it
      (sent ONCE: a retry would mail the others twice). Refused, nothing sent: a credential mail kind, a request older than
      -MaxAgeHours (24; an alert days late misleads), or a process that is itself the web app ($global:PIM_NotifyMailQueue).
      -Sender: test seam param($MailType, $Tokens, $Recipient, $Attachments) -> @{ sent; reason }.
      ACCESS-ALERT-QUEUE-1: recipientsFrom = 'alerting' = an alert raised by a process that knows no recipient; the engine sends it
      to the alert recipients set NOW (Invoke-PimQueueAlertNotice). It names its own time, so it may be up to 7 days old.
    #>
    param([Parameter(Mandatory)][object]$Payload, [scriptblock]$Sender, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeHours = 24, [scriptblock]$AlertSender, [scriptblock]$ReadAlerting)
    $g = { param($n) if ($Payload -is [System.Collections.IDictionary]) { $Payload[$n] } elseif ($Payload.PSObject.Properties[$n]) { $Payload.$n } else { $null } }
    $no = { param($why) [pscustomobject]@{ ok = $false; terminal = $true; verification = 'none'; detail = "notify-mail NOT sent: $why" } }
    $type = "$(& $g 'mailType')".Trim()
    if (-not $type) { return (& $no 'the request names no mail kind') }
    $cred = if (Get-Command Get-PimNotifyCredentialMailTypes -ErrorAction SilentlyContinue) { @(Get-PimNotifyCredentialMailTypes) } else { @('tap-delivery', 'ad-password-delivery') }
    if ($cred -contains $type) { return (& $no "a '$type' mail carries a credential and is never sent from a queued request") }
    if ($global:PIM_NotifyMailQueue -is [scriptblock] -and -not $Sender) { return (& $no 'this process is the web app, which sends no mail (the engine drains this queue)') }
    $toAlerting = ("$(& $g 'recipientsFrom')" -ceq 'alerting')
    if ($toAlerting -and $MaxAgeHours -lt 168) { $MaxAgeHours = 168 }
    $raised = $null; $d = [datetime]::MinValue; $rawRaised = & $g 'raisedUtc'
    # ConvertFrom-Json (pwsh 7) may already have turned the ISO stamp into a [datetime]: never round-trip it through text
    if ($rawRaised -is [datetime]) { $raised = $rawRaised.ToUniversalTime() }
    elseif ([datetime]::TryParse("$rawRaised", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { $raised = $d.ToUniversalTime() }
    if ($raised -and ($NowUtc.ToUniversalTime() - $raised).TotalHours -gt $MaxAgeHours) { return (& $no "the request is older than $MaxAgeHours h (raised $(& $g 'raisedUtc')) -- a late alert would mislead") }
    $tok = @{}
    $src = & $g 'tokens'
    if ($src -is [System.Collections.IDictionary]) { foreach ($k in @($src.Keys)) { $tok["$k"] = $src[$k] } }
    elseif ($src) { foreach ($pp in @($src.PSObject.Properties)) { $tok[$pp.Name] = $pp.Value } }
    if ($toAlerting) { return (Invoke-PimQueueAlertNotice -MailType $type -Event "$(& $g 'event')" -Tokens $tok -AlertSender $AlertSender -ReadAlerting $ReadAlerting) }
    $att = @(@(& $g 'attachments') | Where-Object { $_ -and "$($_.base64)".Trim() } | ForEach-Object { @{ name = "$($_.name)"; contentType = "$($_.contentType)"; bytes = [Convert]::FromBase64String("$($_.base64)") } })
    $to = @(@(& $g 'recipients') | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if (-not $to.Count) { return [pscustomobject]@{ ok = $true; verification = 'none'; detail = "notify-mail '$type': no recipient -- nothing to send" } }
    # ADMIN-TAKEOVER-1: a warning that mail goes elsewhere now goes to each person's own address, by the setting from before the change
    $way = $null; if (Get-Command ConvertTo-PimNotifyMailWay -ErrorAction SilentlyContinue) { $way = ConvertTo-PimNotifyMailWay -MailType $type -Event "$(& $g 'event')".Trim() -Route (& $g 'route') }
    $send = if ($Sender) { $Sender } else { { param($t, $k, $r, $a, $w) $x = @{}; if ($w) { $x['Way'] = $w }; Send-PimNotifyMail -Type $t -Tokens $k -Recipient $r -Attachments @($a) @x } }
    $ok = 0; $fails = New-Object System.Collections.Generic.List[string]
    foreach ($r in $to) {
        $res = $null
        try { $res = & $send $type $tok $r $att $way } catch { $res = @{ sent = $false; reason = "$($_.Exception.Message)" } }
        $sent = $false; $why = ''
        if ($res -is [System.Collections.IDictionary]) { $sent = ("$($res['sent'])" -match '(?i)^true$'); $why = "$($res['reason'])" }
        elseif ($res -and $res.PSObject.Properties['sent']) { $sent = ("$($res.sent)" -match '(?i)^true$'); $why = "$($res.reason)" }
        if ($sent) { $ok++ } else { $fails.Add("${r}: $(if ($why) { $why } else { 'not sent' })") }
    }
    $evt = "$(& $g 'event')".Trim()
    $what = "notify-mail '$type'$(if ($evt) { " ($evt)" })"
    # MAIL-WAITS-1: nobody has it, that is certain, and nobody chose it: it keeps waiting and goes out when mail works again. The age above ends
    # it. As soon as one person has it, or nobody knows whether one has it, it is not sent again: that would be the second mail.
    $open = @($fails | Where-Object { $w = "$_" -replace '^[^:]*:\s*', ''
            ((Get-Command Test-PimMailHoldReason -ErrorAction SilentlyContinue) -and (Test-PimMailHoldReason -Reason $w)) -or ((Get-Command Test-PimMailNotKnown -ErrorAction SilentlyContinue) -and (Test-PimMailNotKnown -Reason $w)) })
    if ($ok -eq 0 -and $fails.Count -and -not $open.Count) {
        # ALERT-FINDS-SOMEBODY-1: a serious alert and everybody who is set was refused = the SuperAdmins get it, and that is in the list of alerts
        if ($type -ceq 'alert-notice' -and (Get-Command Get-PimAlertSuperAdmins -ErrorAction SilentlyContinue) -and $evt -in @(Get-PimAlertSeriousEvents)) {
            $aCs = $null; try { $aCs = Get-PimSqlSettingsConnectionString } catch { $aCs = $null }
            $got = @(foreach ($a in @((Get-PimAlertSuperAdmins -ConnectionString "$aCs" -Except $to).to)) { try { if ("$((& $send $type $tok $a $att $way).sent)" -eq 'True') { $a } } catch { Write-Verbose "the alert did not reach a SuperAdmin: $($_.Exception.Message)" } })
            if ($got.Count) {
                $said = "not delivered to $($to -join ', '), so it went to the SuperAdmins: $($fails -join '; ')"
                try { [void](Write-PimAlertFeedSql -ConnectionString $aCs -Record (New-PimAlertRecord -Event $evt -Title "$($tok['AlertTitle'])" -Detail "$($tok['AlertDetail'])" -LinkTab "$($tok['AlertTab'])" -SendResult @{ fired = $true; sent = $got.Count; recipients = @($to) + $got; refused = @($to); toSuperAdmins = $true; reason = $said } -Instance 'engine')) }
                catch { Write-Warning "[queue] the alert went to the SuperAdmins, but that is not in the list of alerts ($($_.Exception.Message))." }
                return [pscustomobject]@{ ok = $true; verification = 'none'; told = $true; detail = "$what $said" }
            }
        }
        return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; waits = $true; told = $false; detail = "$what is not sent yet, nobody has it. It is tried again at the next run, until it is $MaxAgeHours hours old: $($fails -join '; ')" }
    }
    # told: every mail was accepted by the mail server (the drain writes it in the audit)
    if (-not $fails.Count) { return [pscustomobject]@{ ok = $true; verification = 'none'; told = $true; detail = "$what sent by the engine to $ok recipient(s)" } }
    return [pscustomobject]@{ ok = $false; terminal = $true; verification = 'none'; told = $false; detail = "$what sent to $ok of $($to.Count) recipient(s) (not retried, so nobody gets it twice): $($fails -join '; ')" }
}

function Get-PimQueueRemovalTypes {
    <# PURE. LITERAL. The queued actions that take a right away. Once somebody confirmed one it always goes on: a licence that has ended or jobs that are off never leave a person with the access. #>
    return @('entra-role-revoke', 'azure-rbac-revoke', 'group-assignment-revoke')
}

function Invoke-PimQueueAction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Entry,
        [scriptblock]$GraphInvoker,
        [scriptblock]$ArmInvoker,
        [scriptblock]$MailInvoker,
        # The store the break-glass list is read from (the drain passes its own). Empty = the process's
        # configured store (Resolve-PimBreakGlassStore), which is what a bare call gets.
        [string]$ConnectionString = '',
        # PIM 100.22 (d): the removal-budget decision over this drain's group deletes (Invoke-PimQueueActionDrain computes it)
        [object]$GroupDeleteBudget,
        # EMERGENCY-UNNAMED-1: the notebook of this turn of the queue (who waits because no emergency account is named)
        [hashtable]$UnnamedRun = @{}
    )
    $p = $Entry.payload
    $type = "$($p.type)".Trim()
    # ADMIN-FULL-ADDRESS-1: a pass is for the account at a full address. A name alone is not looked up: it is refused before anything is asked.
    if ($type -eq 'tap-reset' -and "$($p.userPrincipalName)".Trim() -and "$($p.userPrincipalName)" -notmatch '@') {
        return [pscustomobject]@{ ok = $false; terminal = $true; verification = 'none'; detail = "tap-reset REFUSED: no new pass was made and the old one was not touched. $(Get-PimAdminNoAddressPassText)" }
    }
    # ONE-LINE-PER-ACCOUNT-1: nor for an address with a sign Microsoft doesn't take; the line can be there from before the check at the save.
    if ($type -eq 'tap-reset' -and "$($p.userPrincipalName)".Trim() -and -not (Test-PimAdminAddressSigns -Name "$($p.userPrincipalName)")) {
        return [pscustomobject]@{ ok = $false; terminal = $true; verification = 'none'; detail = "tap-reset REFUSED: no new pass was made and the old one was not touched. $(Get-PimAdminAddressSignsText)" }
    }
    $meta = Get-PimQueueActionType -Type $type
    if (-not $meta) {
        # 🔴 An unknown action type is a CONFIGURATION error, and it must not look like an empty
        # result -- that is BUG-134 exactly (an unserved scope returned "nothing to do"). It is also
        # not retryable: waiting cannot teach the engine a type it does not implement.
        return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'
            detail="unknown action type '$type' -- no applier is registered for it" }
    }
    # SECURE-WEB-1 (3.1.26): a mail the web app raised -- no directory call, so none of the directory guards below apply.
    if ($type -eq 'notify-mail') { return (Invoke-PimQueueNotifyMail -Payload $p) }
    # owner 2026-11-16: the Support fix 'create-defender-role' -- a Defender role, no principal, so none of the guards below apply
    if ($type -eq 'defender-role-create') {
        $scD = Test-PimSupportDefenderRoleAction -Entry $Entry -ConnectionString $ConnectionString
        if ($scD -and -not $scD.ok) { return [pscustomobject]@{ ok = $false; terminal = (-not $scD.retry); verification = 'none'; detail = "defender-role-create NOT done -- nothing was created: PIM could not confirm Invardia support's request ($($scD.reason))" } }
        return (Invoke-PimQueueDefenderRoleCreate -Payload $p)   # Graph BETA as the engine identity
    }
    if ($type -eq 'support-request') { return (Invoke-PimQueueSupportRequest -Payload $p -Graph $GraphInvoker -ConnectionString $ConnectionString) }
    # NEW-SUPERADMIN-SIGNIN: a new SuperAdmin -> the Manager's sign-in application (an ADD of one person's access; nothing is removed)
    if ($type -eq 'manager-signin-assign') { return (Invoke-PimQueueManagerSigninAssign -Payload $p -Graph $GraphInvoker -ConnectionString $ConnectionString) }

    # REQ-Y (operator 2026-09-19: "revoke is pro"): the Manager refuses to QUEUE a revoke without a Pro licence. One that was
    # confirmed while there was a licence is carried out (R8 12, 2026-12-29): refusing it here left the person with the access.
    # make-eligible and its undo also GIVE something, so they are still refused before any directory call, and terminal: waiting
    # does not produce a licence; re-queue once licensed.

    if ($type -in @('entra-role-revoke', 'azure-rbac-revoke', 'group-assignment-revoke', 'make-eligible', 'make-eligible-undo') -and (Get-Command Test-PimFeatureProLicence -ErrorAction SilentlyContinue)) {
        $plRev = $null; $plWhy = ''
        try { $plRev = Test-PimFeatureProLicence -Key 'revoke.current' } catch { $plWhy = "$($_.Exception.Message)" }
        # UNREAD-IS-NOT-NONE-1: a licence that could not be read is no answer: the action stays queued and this try does not count
        # as an attempt (noAttempt, read by the drain).
        if ($plRev -and $plRev.required -and -not $plRev.ok -and $plRev.PSObject.Properties['unread'] -and $plRev.unread) {
            return [pscustomobject]@{ ok=$false; terminal=$false; noAttempt=$true; verification='none'
                detail="$type waits -- nothing was changed: the licence could not be read just now. It is tried again at the next run." }
        }
        if ($type -in @(Get-PimQueueRemovalTypes)) { $plRev = [pscustomobject]@{ required = $false; ok = $true } }   # it was confirmed: it goes on
        # a check that is not loaded or broke is a defect: every try counts, so it ends as 'failed', where a person sees it
        if (-not $plRev -or ($plRev.required -and -not $plRev.ok -and $plRev.PSObject.Properties['fault'] -and $plRev.fault)) {
            if (-not $plWhy) { $plWhy = if ($plRev) { "$($plRev.reason)" } else { 'it gave no answer' } }
            return [pscustomobject]@{ ok=$false; terminal=$false; verification='none'
                detail="$type NOT done -- nothing was changed: the licence check could not run ($plWhy). This is a fault in PIM Manager, not a missing licence." }
        }
        if ($plRev.required -and -not $plRev.ok) {
            return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; licence=$true
                detail="$type REFUSED -- nothing was changed: $($plRev.message)" }
        }
    }

    # 🪤 THE 4th PARAMETER IS `-All`, AND IT IS NOT COSMETIC (carried from BUG-66's gate). A paged
    # Graph read without -All can return a WRAPPER that counts as one item, which reads as "there
    # is exactly one TAP" on a user who has none. Every LIST read below passes $true.
    $graph = if ($GraphInvoker) { $GraphInvoker } else {
        {
            param($m,$path,$body,$all)
            if ($all)      { Invoke-PimGraph -All -Path $path }
            elseif ($body) { Invoke-PimGraph -Method $m -Path $path -Body $body }
            else           { Invoke-PimGraph -Method $m -Path $path }
        }
    }
    # review 3.1.103 D6: $all = read every page (make-eligible reads its ARM lists whole); no caller passed it before, so unchanged for them
    $arm   = if ($ArmInvoker)   { $ArmInvoker }   else { { param($m,$path,$body,$all) Invoke-PimArm -Method $m -Path $path -Body $body -All:([bool]$all) } }

    # 🔒 BREAK-GLASS, RE-CHECKED AT EXECUTION (the Manager's check at queue time is not enough -- see
    # Get-PimQueueActionBreakGlassRefusal). Before ANY directory call; a refusal changes nothing.
    $bgRefusal = $null
    try { $bgRefusal = Get-PimQueueActionBreakGlassRefusal -Payload $p -ConnectionString $ConnectionString -Graph $graph }
    catch { $bgRefusal = [pscustomobject]@{ ok=$false; terminal=$false; verification='none'; breakGlass=$true
                detail="$type REFUSED at execution -- nothing was changed: the break-glass check itself failed ($($_.Exception.Message)). It will be retried." } }
    if ($bgRefusal) { return $bgRefusal }
    # ADMIN-TAKEOVER-1: a new pass only for somebody who may have one now. Before any other look at the account: nothing is changed.
    $tapNow = $null
    if ($type -eq 'tap-reset') {
        try { $tapNow = Get-PimQueuedTapVerdict -Payload $p -ConnectionString $ConnectionString -Graph $graph }
        catch { $tapNow = @{ ok = $false; reason = "it could not be checked who this pass is for ($($_.Exception.Message))" } }
        if (-not $tapNow.ok) {
            return [pscustomobject]@{ ok=$false; terminal=$true; refused=$true; verification='none'
                detail="REFUSED: no new pass was made and the old one was not touched. The reason: $($tapNow.reason)." }
        }
    }
    # PIM 100.116 / framework 4.1b: the Invardia Support app's access is never revoked by PIM (both halves: Active + Eligible).
    $supRefusal = $null
    try { $supRefusal = Get-PimQueueActionSupportAppRefusal -Payload $p -Graph $graph }
    catch { $supRefusal = [pscustomobject]@{ ok=$false; terminal=$false; verification='none'; supportApp=$true; detail="$type REFUSED at execution -- nothing was changed: the Support-app check failed ($($_.Exception.Message)). It will be retried." } }
    if ($supRefusal) { return $supRefusal }
    # ADMIN-EXISTING-ACCOUNT: no TAP / session revoke for an existing office account (before any directory call).
    $exRefusal = $null
    try { $exRefusal = Get-PimQueueActionExistingAccountRefusal -Payload $p -ConnectionString $ConnectionString -Graph $graph }
    catch { $exRefusal = [pscustomobject]@{ ok=$false; terminal=$false; verification='none'; existingAccount=$true; detail="$type REFUSED at execution -- nothing was changed: the existing-account check failed ($($_.Exception.Message)). It will be retried." } }
    if ($exRefusal) { return $exRefusal }

    # MAKE-ELIGIBLE-1 (3.1.104): the eligible assignment first (created + read back), then the standing one through the revoke
    # path below -- a synthetic '<kind>-revoke' entry, so its own guards (break-glass, licence, Support app) run again.
    # (Distinct variable names: the remover is called from inside Invoke-PimQueueMakeEligible and reads them by scope.)
    if ($type -eq 'make-eligible') {
        if (-not (Get-Command Invoke-PimQueueMakeEligible -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='make-eligible NOT done -- nothing was changed: the make-eligible library (PIM-MakeEligible.ps1) is not loaded in this engine' }
        }
        $__meGraph = $graph; $__meArm = $arm; $__meEntry = $Entry; $__meCs = $ConnectionString
        # EMERGENCY-UNNAMED-1: asked before the eligible one is made, so nobody is left half done
        if (Get-Command Get-PimUnnamedActionWait -ErrorAction SilentlyContinue) {
            $unGet = if ($GraphInvoker) { { param($path) & $graph 'GET' $path $null ($path -notmatch '^/(directoryObjects|users)/[^/?]+(\?|$)') } } else { $null }
            try { $unNo = Get-PimUnnamedActionWait -Payload $p -EntryId "$($Entry.id)" -Run $UnnamedRun -Get $unGet }
            catch { $unNo = [pscustomobject]@{ ok=$false; terminal=$false; noAttempt=$true; verification='none'; detail="This change waits, nothing was changed: it could not be checked whether this is the emergency account ($($_.Exception.Message)). It is tried again at the next run." } }
            if ($unNo) { return $unNo }
        }
        $__meRun = $UnnamedRun
        $__meRemove = { param($rp)
            if ($__meEntry.payload.ordinary) { $rp | Add-Member -NotePropertyName ordinary -NotePropertyValue $__meEntry.payload.ordinary -Force }   # the answer counts for both halves
            Invoke-PimQueueAction -Entry ([pscustomobject]@{ id = "$($__meEntry.id)"; payload = $rp; justification = "$($__meEntry.justification)" }) -GraphInvoker $__meGraph -ArmInvoker $__meArm -ConnectionString $__meCs -UnnamedRun $__meRun }
        # self-review 3.1.103 point 13: what a try made is recorded in THIS entry (payload.meState) before its read-back
        $__meSave = { param($st) [void](Save-PimMakeEligibleActionState -ConnectionString $__meCs -EntryId "$($__meEntry.id)" -State $st) }
        try { return (Invoke-PimQueueMakeEligible -Payload $p -Justification "$($Entry.justification)" -Graph $graph -Arm $arm -RemoveActive $__meRemove -ConnectionString $ConnectionString -SaveState $__meSave) }
        catch { return [pscustomobject]@{ ok=$false; verification='none'; detail="make-eligible: $($_.Exception.Message)" } }
    }
    # Invardia ruling 2026-12-19 (3): the UNDO -- active again first (read back), the eligible one the action made removed after it.
    if ($type -eq 'make-eligible-undo') {
        if (-not (Get-Command Invoke-PimQueueMakeEligibleUndo -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='make-eligible-undo NOT done -- nothing was changed: the make-eligible library (PIM-MakeEligible.ps1) is not loaded in this engine' }
        }
        $__meGraph = $graph; $__meArm = $arm; $__meEntry = $Entry; $__meCs = $ConnectionString
        $__meRemove = { param($rp) Invoke-PimQueueAction -Entry ([pscustomobject]@{ id = "$($__meEntry.id)"; payload = $rp; justification = "$($__meEntry.justification)" }) -GraphInvoker $__meGraph -ArmInvoker $__meArm -ConnectionString $__meCs }
        $__meSave = { param($st) [void](Save-PimMakeEligibleActionState -ConnectionString $__meCs -EntryId "$($__meEntry.id)" -State $st) }
        try { return (Invoke-PimQueueMakeEligibleUndo -Payload $p -Justification "$($Entry.justification)" -Graph $graph -Arm $arm -RemoveEligible $__meRemove -SaveState $__meSave) }
        catch { return [pscustomobject]@{ ok=$false; verification='none'; detail="make-eligible-undo: $($_.Exception.Message)" } }
    }

    # 68.6 row 27 (a): v1's revoker removed ELIGIBLE and ACTIVE assignments for Entra roles, Azure
    # resources and PIM for Groups (engine/PIM-Assignment-Revoker/PIM-Assignment-Revoker.ps1:623-781).
    # The queue only had the ACTIVE half. `assignmentType` on the payload selects the half; absent
    # means Active, so every entry queued before this change is applied exactly as before.
    $revokeType = "$($p.assignmentType)".Trim()
    if (-not $revokeType) { $revokeType = "$($p.memberType)".Trim() }
    $eligible = ($revokeType -ieq 'Eligible' -or $revokeType -ieq 'Eligibility')

    # §70.10: a queued revoke changes live assignments behind the engine's read caches (the group-membership cache
    # now lives 20 minutes in a tick). Drop the affected entries so a later scope in the SAME process reads the
    # tenant, not what was there before the revoke. Nothing in this function reads those caches.
    if (Get-Command Reset-PimAssignmentLiveCaches -ErrorAction SilentlyContinue) { Reset-PimAssignmentLiveCaches -GroupId "$($p.groupId)" }

    # QUEUE-LAST-GA-1: would anybody be left as Global Administrator? Asked for an active and for an eligible right, for a place in a group and for a
    # whole group (there after its own guards), right before the change. The lock it takes is kept until the change is made (finally below).
    $lastGaCtx = @{}
    $askLastGa = {
        if (-not (Get-Command Enter-PimLastGaAction -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ok=$false; terminal=$false; noAttempt=$true; verification='none'
                detail="$type waits, nothing was changed: the check for the last Global Administrator is missing in this installation (PIM-LastPrivileged.ps1). It is tried again at the next run." }
        }
        $get = if ($GraphInvoker) { { param($path) & $graph 'GET' $path $null ($path -notmatch '^/(directoryObjects|users)/[^/?]+(\?|$)') } } else { $null }
        return (Enter-PimLastGaAction -Payload $p -Context $lastGaCtx -Get $get -Run $UnnamedRun -EntryId "$($Entry.id)")
    }

    try {
        if ($type -in @('entra-role-revoke', 'group-assignment-revoke')) { $lastNo = & $askLastGa; if ($lastNo) { return $lastNo } }
        switch ($type) {

            'group-delete' {
                # PIM 100.22 (d): every guard + the deletion + the read-back live in Invoke-PimQueueGroupDelete.
                return (Invoke-PimQueueGroupDelete -Entry $Entry -Graph $graph -ConnectionString $ConnectionString -Budget $GroupDeleteBudget -LastAdmin $askLastGa)
            }

            { $eligible -and $_ -in @('entra-role-revoke','group-assignment-revoke','azure-rbac-revoke') } {
                $r = Invoke-PimQueueEligibleRevoke -Type $type -Payload $p -Justification "$($Entry.justification)" -Graph $graph -Arm $arm
                return $r
            }

            'entra-role-revoke' {
                # 🔴 REVOKE FIX (operator 2026-09-19, a test tenant: "revoke is not working, remember to differ if delegated with pim or
                # permanent (legacy)"). This always POSTed a PIM adminRemove at the payload's scope (or '/'). That removes ONLY
                # a PIM-managed assignment at exactly that scope; a PERMANENT assignment made outside PIM (v1 / portal / the
                # legacy roleAssignments API) has no PIM schedule to remove, and Graph answers 404 RoleAssignmentDoesNotExist
                # -- the queue entry failed while the Exchange Administrator grant stayed. So READ what is live first:
                #   * held through a GROUP (memberType Inherited/Group)  -> refused: revoke the group membership instead;
                #   * an ACTIVATION of an eligible assignment            -> refused: revoke the eligibility (Eligible) instead;
                #   * PIM-managed, Assigned                              -> adminRemove at its REAL scope;
                #   * and when PIM says it does not exist (permanent / legacy) -> DELETE /roleAssignments/{id}.
                # The detail names the path taken, so the queue shows WHICH kind of assignment it was.
                $pid_ = "$($p.principalId)".Trim(); $rid = "$($p.roleDefinitionId)".Trim()
                $wantScope = "$($p.directoryScopeId)".Trim()
                # BUG-254 (§78 live GUI, 2026-09-24): the Revoke screen lists a CACHED snapshot, so it can offer an assignment
                # whose principal has since been DELETED. The removal then 404s, the legacy path's roleAssignments query 404s
                # on the missing principal ("Resource '<id>' does not exist"), and the entry FAILED after three attempts. A
                # principal that no longer exists holds no role: that is the revoke's goal, reached -- verified, not failed.
                # Fail CLOSED: the 404 alone is not proof (a principal created minutes ago can 404 on replication lag, BUG-253),
                # so the directory object itself must answer 404 too before "gone" is believed.
                $principalGone = {
                    param($m)
                    if (-not ("$m" -match 'Request_ResourceNotFound' -and "$m" -match [regex]::Escape($pid_))) { return $false }
                    try { & $graph 'GET' ("/directoryObjects/$pid_`?`$select=id") $null | Out-Null; return $false }
                    catch { return ("$($_.Exception.Message)" -match 'Request_ResourceNotFound|HTTP 404') }
                }
                $readAssignments = {
                    try { return @(@(& $graph 'GET' ("/roleManagement/directory/roleAssignments?`$filter=principalId eq '$pid_' and roleDefinitionId eq '$rid'") $null $true) | Where-Object { $_ }) }
                    catch { if (& $principalGone $_.Exception.Message) { return 'PRINCIPAL-GONE' }; throw }
                }
                $inst = @(@(& $graph 'GET' ("/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=principalId eq '$pid_' and roleDefinitionId eq '$rid'") $null $true) | Where-Object { $_ })
                if ($wantScope) { $inst = @($inst | Where-Object { "$($_.directoryScopeId)" -eq $wantScope }) }
                $viaGroup = @($inst | Where-Object { "$($_.memberType)" -in @('Inherited','Group') })
                if ($inst.Count -and $viaGroup.Count -eq $inst.Count) {
                    return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'
                        detail='NOT revoked -- nothing was changed: this principal holds the role THROUGH A GROUP (inherited). Revoke its membership of that group, or the group''s own role assignment.' }
                }
                # LEFT-THROUGH-GROUP-1: the direct one goes, the one through a group stays: the result says so
                $leftText = if ($viaGroup.Count) { '. The person still has this role through a group: take the person out of that group to end it' } else { '' }
                $activated = @($inst | Where-Object { "$($_.assignmentType)" -eq 'Activated' -and "$($_.memberType)" -notin @('Inherited','Group') })
                if ($inst.Count -and $activated.Count -eq $inst.Count) {
                    return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'
                        detail='NOT revoked -- nothing was changed: this Active role is an ACTIVATION of an eligible PIM assignment. Revoke the eligibility (queue the Eligible half), and the activation ends with it.' }
                }
                $scope = if ($wantScope) { $wantScope } else { "$(@($inst | Where-Object { "$($_.assignmentType)" -ne 'Activated' })[0].directoryScopeId)".Trim() }
                if (-not $scope) { $scope = '/' }
                $path = 'pim'
                try {
                    $body = @{ action='adminRemove'; principalId=$pid_; roleDefinitionId=$rid; directoryScopeId=$scope
                               justification=$(if ("$($Entry.justification)".Trim()) { "$($Entry.justification)" } else { 'revoked via PIM queue' }) }
                    & $graph 'POST' '/roleManagement/directory/roleAssignmentScheduleRequests' $body | Out-Null
                } catch {
                    $em = "$($_.Exception.Message)"
                    if ($em -notmatch 'RoleAssignmentDoesNotExist|HTTP 404') { throw }
                    # PERMANENT (legacy) -- not a PIM schedule. Delete the assignment object itself, at the same scope only.
                    $path = 'legacy'
                    $la0 = & $readAssignments
                    if ("$la0" -eq 'PRINCIPAL-GONE') {
                        return [pscustomobject]@{ ok=$true; verification='verified'; detail="the principal $pid_ no longer exists in the directory, so it holds no role -- nothing left to revoke" }
                    }
                    $legacy = @(@($la0) | Where-Object { $_ -and (-not "$($_.directoryScopeId)" -or "$($_.directoryScopeId)" -eq $scope) })
                    if (-not $legacy.Count) {
                        return [pscustomobject]@{ ok=$true; verification='verified'; detail="assignment is gone (neither a PIM schedule nor a permanent assignment exists at scope $scope)$leftText" }
                    }
                    foreach ($la in $legacy) { & $graph 'DELETE' ("/roleManagement/directory/roleAssignments/$($la.id)") $null | Out-Null }
                }
                $how = if ($path -eq 'legacy') { 'PERMANENT (legacy, not PIM-managed) assignment deleted' } else { 'PIM-managed assignment removed (adminRemove)' }
                $st0 = & $readAssignments
                if ("$st0" -eq 'PRINCIPAL-GONE') { return [pscustomobject]@{ ok=$true; verification='verified'; detail="$how -- and the principal no longer exists, so it holds no role" } }
                $still = @(@($st0) | Where-Object { $_ -and (-not "$($_.directoryScopeId)" -or "$($_.directoryScopeId)" -eq $scope) })
                if ($null -eq $still) { return [pscustomobject]@{ ok=$true; verification='indeterminate'; detail="$how; the read-back could not be performed$leftText" } }
                if (@($still).Count -eq 0) { return [pscustomobject]@{ ok=$true; verification='verified'; detail="$how -- assignment is gone$leftText" } }
                return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail="$how, but it is still present on read-back (directory may not have caught up)" }
            }

            'group-assignment-revoke' {
                $body = @{ action='adminRemove'; principalId="$($p.principalId)"; groupId="$($p.groupId)"
                           accessId=$(if ("$($p.accessId)".Trim()) { "$($p.accessId)" } else { 'member' })
                           justification=$(if ("$($Entry.justification)".Trim()) { "$($Entry.justification)" } else { 'revoked via PIM queue' }) }
                & $graph 'POST' '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests' $body | Out-Null
                $still = @(& $graph 'GET' ("/identityGovernance/privilegedAccess/group/assignmentSchedules?`$filter=groupId eq '$($p.groupId)' and principalId eq '$($p.principalId)'") $null $true)
                if ($null -eq $still) { return [pscustomobject]@{ ok=$true; verification='indeterminate'; detail='removal issued; the read-back could not be performed' } }
                if (@($still).Count -eq 0) { return [pscustomobject]@{ ok=$true; verification='verified'; detail='group assignment is gone' } }
                return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail='group assignment still present on read-back' }
            }

            'azure-rbac-revoke' {
                $id = "$($p.roleAssignmentId)".Trim()
                if (-not $id) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='azure-rbac-revoke has no roleAssignmentId' } }
                # 🔴 "ALREADY GONE" IS SUCCESS -- AND THE INVOKER THROWS IT (measured live on a test tenant,
                # 2026-09-22: four Cleanup revokes recorded FAILED, each with
                # "HTTP 404 : RoleAssignmentNotFound -- The role assignment '<id>' is not found").
                # The read-back below was written for an invoker that returns $null on 404; the real
                # ARM invoker RAISES it, so a revoke whose target no longer exists -- the ordinary
                # outcome of a re-run, or of somebody removing it in the portal first -- was reported
                # as a failure the operator had to chase. Both calls now read a 404 as "it is gone".
                $absent = { param($m) "$m" -match '(?i)RoleAssignmentNotFound|ResourceNotFound|DoesNotExist|\b404\b|not\s*found' }
                try { & $arm 'DELETE' ("$id`?api-version=2022-04-01") $null | Out-Null }
                catch {
                    if (-not (& $absent $_.Exception.Message)) { throw }
                    return [pscustomobject]@{ ok=$true; verification='verified'; detail='role assignment was already gone -- nothing to remove' }
                }
                $isGone = $false; $unread = ''
                try { $unread = Get-PimRestObjectFault -Answer (& $arm 'GET' ("$id`?api-version=2022-04-01") $null) }
                catch {
                    if (-not (& $absent $_.Exception.Message)) { throw }
                    $isGone = $true
                }
                # 🔑 A 404 on the read-back is the SUCCESS case here. "Already gone" is success for a
                # removal -- see the idempotence note at the top: a retry must not turn a completed
                # revoke into a failure. GONE-IS-NOT-GUESSED-1: an answer without content is no 404 --
                # the right can still be there, so the entry stays and it is looked at again.
                if ($unread) { return (New-PimQueueNotReadResult -What (Get-PimQueueAzureRightText -Payload $p) -Why $unread) }
                if ($isGone) { return [pscustomobject]@{ ok=$true; verification='verified'; detail='role assignment is gone' } }
                return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail='role assignment still present on read-back' }
            }

            'tap-reset' {
                $uid = "$($p.userId)".Trim()
                # GRAPH-PICKER: the web app queues the UPN alone when PIM's SQL does not hold the account's object id yet (it
                # reads no Graph) -- Graph takes a UPN wherever it takes an id, as 'session-revoke' already does (§79.6).
                if (-not $uid) { $uid = "$($p.userPrincipalName)".Trim() }
                if (-not $uid) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='tap-reset has no userId or userPrincipalName' } }
                # 🔴 REFUSE BEFORE DESTROYING (the AdminTap provider's BUG-66 guard, which this path
                # never had). The old pass is deleted two lines below; if the new one then cannot be
                # mailed, the account is locked out. So when the real mail path is in use, prove the
                # mail can be delivered FIRST -- a refusal here changes nothing in the directory.
                if (-not $MailInvoker -and (Get-Command Test-PimTapMailReady -ErrorAction SilentlyContinue)) {
                    $ready = Test-PimTapMailReady -Recipient $tapNow.recipient
                    if (-not $ready.ok) {
                        return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'
                            detail="TAP NOT reset -- nothing was changed, the existing pass is untouched: the new pass could not be mailed ($($ready.reason)). Fix mail delivery, then queue the reset again." }
                    }
                }
                # ONE-LINE-PER-ACCOUNT-1: the account has the address of the order; from here on only the id Microsoft gave back
                $acc = Get-PimPassAccount -Account $uid -Address "$($p.userPrincipalName)" -Read { param($path) & $graph 'GET' $path $null }
                if (-not $acc.ok) {
                    Write-Host "  [queue] tap-reset $($p.userPrincipalName): no pass was made. $($acc.reason)$(if ($acc.upn) { " (Microsoft: $($acc.upn))" })" -ForegroundColor DarkYellow
                    return [pscustomobject]@{ ok=$false; terminal=(-not $acc.again); verification='none'; detail="tap-reset REFUSED: no new pass was made and the old one was not touched. $($acc.reason)" }
                }
                $uid = $acc.id
                # Entra allows exactly ONE TAP per user, so the existing one must go first (BUG-66).
                $existing = @(& $graph 'GET' "/users/$uid/authentication/temporaryAccessPassMethods" $null $true)
                foreach ($e in @($existing)) {
                    if ("$($e.id)".Trim()) { & $graph 'DELETE' "/users/$uid/authentication/temporaryAccessPassMethods/$($e.id)" $null | Out-Null }
                }
                $hrs = [int]"$(if ($p.lifetimeHours) { $p.lifetimeHours } else { 0 })"; $__tapMins = if ($hrs -gt 0) { $hrs*60 } else { -1 }   # 2026-09-21: none set = the tenant maximum
                # s68.6 #21 (2026-09-12): the body follows the TENANT'S TAP POLICY (PIM-TapPolicy.ps1, Invoke-PimTapCreate) -- a one-time-only tenant answered 400 to isUsableOnce=false.
                $tap = if (Get-Command Invoke-PimTapCreate -ErrorAction SilentlyContinue) { Invoke-PimTapCreate -LifetimeMinutes $__tapMins -UserLabel "$($p.userPrincipalName)" -PolicyReader { & $graph 'GET' '/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/TemporaryAccessPass' $null } -Poster { param($b) & $graph 'POST' "/users/$uid/authentication/temporaryAccessPassMethods" $b } } else { & $graph 'POST' "/users/$uid/authentication/temporaryAccessPassMethods" @{ isUsableOnce=$false; lifetimeInMinutes=$(if ($hrs -gt 0) { $hrs*60 } else { 480 }) } }
                if (-not "$($tap.temporaryAccessPass)".Trim()) {
                    return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail='TAP create returned no pass' }
                }
                # 🔒 §65.3 -- THE CODE IS DELIVERED BY MAIL ONLY and never returned to a caller or
                # written to the queue row. A time-boxed credential must not sit in the store (or in
                # a log line) where the whole point is that only the recipient sees it.
                $mailed = $false
                if ($MailInvoker) {
                    try { $mailed = [bool](& $MailInvoker $p $tap) } catch { $mailed = $false }
                } else {
                    # No Get-Command gate: a gate on a name that did not exist is exactly how this
                    # silently failed every reset. Send-PimTapMail is defined in THIS file.
                    try { $mailed = [bool](Send-PimTapMail -Payload $p -Tap $tap -Recipient $tapNow.recipient) } catch { $mailed = $false }
                }
                if (-not $mailed) {
                    # 🔴 A TAP THAT WAS ISSUED BUT NOT DELIVERED IS WORSE THAN ONE NEVER ISSUED: the
                    # old TAP is already destroyed, so the account is locked out and nobody was told.
                    # Reported as a failure so it surfaces -- NOT retried blindly, because retrying
                    # would mint a second pass and destroy this one too.
                    return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'
                        detail='TAP was created but could NOT be mailed -- the previous pass is already gone, so this account needs manual attention' }
                }
                return [pscustomobject]@{ ok=$true; verification='verified'; detail="TAP replaced and mailed (valid ${hrs}h)" }
            }

            'session-revoke' {
                $uid = "$($p.userId)".Trim()
                # §79.6: a revoke a MANAGED tenant queues from the managing tenant's signed intent knows the account by its UPN only
                # (<UserName>@<this tenant's admin domain>). Graph takes a UPN wherever it takes an id, read-back included.
                if (-not $uid) { $uid = "$($p.userPrincipalName)".Trim() }
                if (-not $uid) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='session-revoke has no userId or userPrincipalName' } }
                $uid = [uri]::EscapeDataString($uid)   # in the path of both requests about the sessions
                $callUtc = [datetime]::UtcNow
                & $graph 'POST' "/users/$uid/revokeSignInSessions" @{} | Out-Null
                # BUG-252 (§78 live E2E, 2026-09-24): this was declared UNVERIFIABLE ("Graph exposes no read-back"). It
                # does: revokeSignInSessions resets the user's signInSessionsValidFromDateTime to the moment of the
                # revoke -- every session and refresh token issued before it is invalid. Read it back:
                #   at/after the call (5 min clock tolerance)  -> verified
                #   still BEFORE the call                      -> not taken yet: retry (the directory may be catching up)
                #   unreadable                                 -> ok, indeterminate (never collapsed into "verified")
                $u = $null
                try { $u = & $graph 'GET' "/users/$($uid)?`$select=id,signInSessionsValidFromDateTime" $null } catch { $u = $null }
                $rawVal = if ($null -eq $u) { $null } elseif ($u -is [System.Collections.IDictionary]) { $u['signInSessionsValidFromDateTime'] } else { $u.signInSessionsValidFromDateTime }
                $vf = $null
                # pwsh 7 returns an ISO string from Graph as a [datetime] already: take it AS a date (a Local one converted),
                # never through text -- text re-parsed as local is the two-hour shift BUG-251 was about.
                if ($rawVal -is [datetime]) { $vf = if ($rawVal.Kind -eq [DateTimeKind]::Local) { $rawVal.ToUniversalTime() } else { [datetime]::SpecifyKind($rawVal, [DateTimeKind]::Utc) } }
                elseif ("$rawVal".Trim()) {
                    try { $vf = [datetime]::Parse("$rawVal", [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)) } catch { $vf = $null }
                }
                if (-not $vf) { return [pscustomobject]@{ ok=$true; verification='indeterminate'; detail='sign-in sessions revoked; the read-back (signInSessionsValidFromDateTime) could not be read' } }
                if ($vf -ge $callUtc.AddMinutes(-5)) { return [pscustomobject]@{ ok=$true; verification='verified'; detail=("sign-in sessions revoked: sessions issued before {0:yyyy-MM-dd HH:mm:ss} UTC are invalid (signInSessionsValidFromDateTime)" -f $vf) } }
                return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail=("signInSessionsValidFromDateTime is still {0:yyyy-MM-dd HH:mm:ss} UTC, before the revoke -- the directory may not have caught up; retried" -f $vf) }
            }

            'access-review-decision' {
                # SEC-79-1: queued by the Manager (read-only), carried out here by the engine identity. Idempotent: the
                # decision is read first and an already-recorded one is success; after the PATCH it is read back.
                $d = "$($p.definitionId)".Trim(); $i = "$($p.instanceId)".Trim(); $x = "$($p.decisionId)".Trim()
                $outcome = "$($p.outcome)".Trim(); $just = "$($p.justification)".Trim()
                if (-not $d -or -not $i -or -not $x -or -not $outcome -or -not $just) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='access-review-decision needs definitionId, instanceId, decisionId, outcome and justification' } }
                # Pro (access reviews): loaded only when present; without it the action is terminal
                if (-not (Get-Command New-PimReviewDecisionPatch -ErrorAction SilentlyContinue)) { $arLib = Join-Path $PSScriptRoot '..\access-reviews\PIM-AccessReviews.ps1'; if (Test-Path -LiteralPath $arLib) { . $arLib } else { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='access reviews are part of the Pro edition, and its code is not installed in this environment' } } }
                $patch = New-PimReviewDecisionPatch -Outcome $outcome -Justification $just -NowUtc ([datetime]::UtcNow) -DecidedBy "$($p.decidedBy)"
                $want = "$($patch.body.decision)"
                $path = "/identityGovernance/accessReviews/definitions/$d/instances/$i/decisions/$x"
                $cur = $null; try { $cur = & $graph 'GET' "$path`?`$select=id,decision" $null } catch { $cur = $null }
                if ($cur -and "$($cur.decision)" -eq $want) { return [pscustomobject]@{ ok=$true; verification='verified'; detail="decision $x already '$want' -- nothing to change" } }
                & $graph 'PATCH' $path $patch.body | Out-Null
                $back = $null; try { $back = & $graph 'GET' "$path`?`$select=id,decision" $null } catch { $back = $null }
                if ($back -and "$($back.decision)" -eq $want) { return [pscustomobject]@{ ok=$true; verification='verified'; detail="decision $x recorded as '$want' (read back)" } }
                if ($null -eq $back) { return [pscustomobject]@{ ok=$true; verification='indeterminate'; detail="decision $x sent as '$want'; the read-back could not be read" } }
                return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail="decision $x still reads '$($back.decision)' after recording '$want' -- retried" }
            }

            'access-review-reviewers' {
                $d = "$($p.definitionId)".Trim(); $rv = @(@($p.reviewers) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
                if (-not $d -or -not $rv.Count) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='access-review-reviewers needs a definitionId and at least one reviewer' } }
                # Pro (access reviews): loaded only when present; without it the action is terminal
                if (-not (Get-Command New-PimReviewerAssignmentPatch -ErrorAction SilentlyContinue)) { $arLib = Join-Path $PSScriptRoot '..\access-reviews\PIM-AccessReviews.ps1'; if (Test-Path -LiteralPath $arLib) { . $arLib } else { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='access reviews are part of the Pro edition, and its code is not installed in this environment' } } }
                $patch = New-PimReviewerAssignmentPatch -Reviewers $rv -NowUtc ([datetime]::UtcNow) -AssignedBy "$($p.assignedBy)"
                $path = "/identityGovernance/accessReviews/definitions/$d"
                # PUT with the WHOLE definition: PATCH is 404 on a definition (verified live 2026-09-25; live E2E 9b stayed
                # 'retrying' on it). ConvertTo-PimReviewDefinitionPut copies what was read and replaces only the reviewers.
                $full = & $graph 'GET' $path $null
                if (-not $full) { return [pscustomobject]@{ ok=$false; verification='none'; detail="access-review definition $d could not be read -- retried" } }
                & $graph 'PUT' $path (ConvertTo-PimReviewDefinitionPut -Definition $full -Reviewers $patch.body.reviewers) | Out-Null
                $back = $null; try { $back = & $graph 'GET' "$path`?`$select=id,reviewers" $null } catch { $back = $null }
                $want = @($patch.body.reviewers).Count
                if ($back -and @($back.reviewers).Count -eq $want) { return [pscustomobject]@{ ok=$true; verification='verified'; detail="reviewers of $d set ($want, read back)" } }
                if ($null -eq $back) { return [pscustomobject]@{ ok=$true; verification='indeterminate'; detail="reviewers of $d sent ($want); the read-back could not be read" } }
                return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail="definition $d reads $(@($back.reviewers).Count) reviewer(s) after setting $want -- retried" }
            }

            'guest-invite' {
                # 🔴 BUG-203 (§33.28) -- guest onboarding had no sender at all: the Manager returned the
                # invitation body and nothing POSTed it. The Manager now QUEUES it; this is the engine half.
                # IDEMPOTENT (§65.8): a retry -- or an operator re-queueing the same person -- must not send a
                # second invitation or turn "the guest already exists" into a failure. So the directory is
                # asked FIRST; an existing account with that mail address is success, and nothing is sent.
                # NEVER CLAIMS UNVERIFIED SUCCESS: success means Graph returned the invited user's object id
                # (and, when the directory has caught up, a read of that user).
                $email = "$($p.invitedUserEmailAddress)".Trim()
                $inv = $p.invitation
                if (-not $email -and $inv) { $email = "$($inv.invitedUserEmailAddress)".Trim() }
                if (-not $email) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail='guest-invite has no invitedUserEmailAddress' } }
                if (-not $inv) { return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail="guest-invite for '$email' carries no invitation body -- re-queue it from the Manager" } }
                if ("$($inv.invitedUserEmailAddress)".Trim() -and "$($inv.invitedUserEmailAddress)".Trim() -ine $email) {
                    return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'; detail="guest-invite payload is inconsistent: '$email' vs invitation '$($inv.invitedUserEmailAddress)' -- nothing sent" }
                }
                $q = [uri]::EscapeDataString($email.Replace("'", "''"))
                $lookup = { @(& $graph 'GET' ("/users?`$filter=mail eq '$q'&`$select=id,userPrincipalName,userType,mail") $null $true) }
                $existing = $null
                # GUEST-LOOK-FIRST-1: no answer is not "not there". Without the answer nothing is sent, also when an earlier try may have sent it already.
                try { $existing = & $lookup }
                catch {
                    return [pscustomobject]@{ ok=$false; terminal=$false; waits=$true; verification='none'
                        detail="'$email' is not invited yet: PIM Manager could not look up whether this guest is there already, so nothing was sent. It is tried again at the next run. The reason: $((("$($_.Exception.Message)") -split "`n")[0])" }
                }
                $hit = @($existing | Where-Object { $_ -and "$($_.id)".Trim() }) | Select-Object -First 1
                if ($hit) {
                    return [pscustomobject]@{ ok=$true; verification='verified'
                        detail="'$email' already exists in the directory as $("$($hit.userType)".Trim()) $("$($hit.userPrincipalName)".Trim()) (id $($hit.id)) -- no second invitation was sent" }
                }
                # BUG-258 (§78 live run 7, 2026-09-24): a tenant whose External collaboration settings allow NO invitations
                # answers 403 "Guest invitations not allowed for your company". That is a TENANT DECISION, not a transient
                # fault -- it was retried three times and then read as an unexplained failure. Terminal, and say where to look.
                try { $resp = & $graph 'POST' '/invitations' $inv }
                catch {
                    if ("$($_.Exception.Message)" -match '(?i)invitations? (are )?not allowed|Guest invitations not allowed') {
                        return [pscustomobject]@{ ok=$false; terminal=$true; verification='none'
                            detail="NOT invited -- nothing was changed: this tenant does not allow guest invitations (Entra ID > External Identities > External collaboration settings > Guest invite settings). Allow invitations there, then re-queue the invitation for '$email'." }
                    }
                    throw
                }
                $uid = ''
                if ($resp -and $resp.invitedUser) { $uid = "$($resp.invitedUser.id)".Trim() }
                if (-not $uid) {
                    # Retryable: the next attempt looks the user up first, so it cannot double-invite.
                    return [pscustomobject]@{ ok=$false; verification='indeterminate'; detail="the invitation for '$email' returned no invited user id -- not confirmed; retrying looks the user up first" }
                }
                $readBack = $null
                try { $readBack = & $graph 'GET' ("/users/$uid`?`$select=id,userType,mail,externalUserState") $null } catch { $readBack = $null }
                if ($readBack -and "$($readBack.id)".Trim() -eq $uid) {
                    return [pscustomobject]@{ ok=$true; verification='verified'; detail="guest invited: '$email' is user $uid ($("$($readBack.userType)".Trim()), $("$($readBack.externalUserState)".Trim()))" }
                }
                # Graph CREATED the user (it returned the object id) but a read-back is not visible yet (§64.7:
                # the directory is eventually consistent). The id itself is Graph's confirmation, so this is
                # verified by the invitation response -- and says the read-back is pending.
                return [pscustomobject]@{ ok=$true; verification='verified'; detail="guest invited: '$email' is user $uid (confirmed by the invitation response; directory read-back not visible yet)" }
            }
        }
    } catch {
        return [pscustomobject]@{ ok=$false; verification='none'; detail="$($_.Exception.Message)" }
    } finally { if (Get-Command Exit-PimLastGaLock -ErrorAction SilentlyContinue) { Exit-PimLastGaLock -Context $lastGaCtx } }
}

# ---------------------------------------------------------------------------
# Drain the committed ACTION entries. Mirrors Invoke-PimSqlCommit's contract exactly (§65.8):
# per-entry outcome, conditional claim, bounded retries, failures retained and surfaced.
# ---------------------------------------------------------------------------
function Get-PimQueueActionLabel {
    # PURE. One action in the words of the job's own line: what it is and for whom.
    param([AllowNull()][object]$Payload)
    $first = { param($names) foreach ($n in $names) { $v = if ($Payload -and $Payload.PSObject.Properties[$n]) { "$($Payload.$n)".Trim() } else { '' }; if ($v) { return $v } }; return '' }
    $type = & $first @('type'); if (-not $type) { $type = 'an action without a type' }
    $who = & $first @('principalUpn', 'userPrincipalName', 'upn', 'principalName', 'invitedUserEmailAddress', 'principalId', 'userId')
    $on = & $first @('groupName', 'roleName', 'roleDefinitionName', 'mailType', 'name', 'scope')
    return ($type + $(if ($who) { " for $who" }) + $(if ($on) { " ($on)" }))
}

function Get-PimStoppedQueueAction {
    <#
      STOPPED-HALFWAY-1. The actions that are marked as being carried out while nobody does: the engine stopped in the middle (an update, a
      full memory, a killed job). An action takes minutes at most, so after an hour nothing works on it any more. Returns the entries.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$OnlyRemovals)
    $old = @{}
    foreach ($r in @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql "SELECT Id, CASE WHEN LastAttemptUtc < DATEADD(hour, -24, SYSUTCDATETIME()) OR LastAttemptUtc IS NULL THEN 1 ELSE 0 END AS TooOld FROM pim.ChangeQueue WHERE Kind = 'Action' AND Status = 'applying' AND (LastAttemptUtc IS NULL OR LastAttemptUtc < DATEADD(minute, -60, SYSUTCDATETIME()))")) {
        if ($null -ne $r) { $old["$($r.Id)".ToLowerInvariant()] = [bool][int]$r.TooOld }
    }
    if (-not $old.Count) { return @() }
    return @(foreach ($e in @(Get-PimSqlQueue -ConnectionString $ConnectionString -Status 'applying' -Kind 'Action')) {
        if ($null -eq $e -or -not $old.ContainsKey("$($e.id)".ToLowerInvariant())) { continue }
        if ($OnlyRemovals -and "$($e.payload.type)".Trim() -notin @(Get-PimQueueRemovalTypes)) { continue }
        $e | Add-Member -NotePropertyName tooOld -NotePropertyValue $old["$($e.id)".ToLowerInvariant()] -Force -PassThru
    })
}

function Restore-PimStoppedQueueAction {
    <#
      STOPPED-HALFWAY-1. What was stopped in the middle goes back on the waiting list and is carried out in this same run: every action looks
      first at what is there. It ends as 'failed', with what a person can do, when that is not safe: a new pass (the first one may be with the
      person already), an action that has had all its tries, and one of more than a day ago (what it asked for may be wrong by now, and
      nothing of long ago is carried out all at once after an update). A mail that was stopped in the middle is never sent again by itself: it is not known
      whether it went out, and a person can send it again on the page (Set-PimSqlQueueMailAgain). Returns the results of those that ended.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$MaxAttempts = 3, [switch]$OnlyRemovals)
    foreach ($e in @(Get-PimStoppedQueueAction -ConnectionString $ConnectionString -OnlyRemovals:$OnlyRemovals)) {
        $type = "$($e.payload.type)".Trim(); $what = Get-PimQueueActionLabel -Payload $e.payload
        $again = -not $e.tooOld -and $type -notin 'tap-reset', 'notify-mail' -and [int]$e.attempts -lt $MaxAttempts
        $text = 'PIM Manager stopped while it was carrying this out'
        $text += if ($again) { ', and it carries it out again.' } else { ', so it is not known whether it was done. Look whether it was, and ask for it again if it is still needed.' }
        if ($type -eq 'notify-mail') { $text = "PIM Manager stopped while it was sending this mail: $(Get-PimMailNotKnownText) by itself. If nobody got it, press 'Send again' on the page Pending changes." }
        $n = Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql @"
UPDATE pim.ChangeQueue SET Status=@st, LastError=@e
 WHERE Id=@id AND Status='applying' AND (LastAttemptUtc IS NULL OR LastAttemptUtc < DATEADD(minute, -60, SYSUTCDATETIME()));
"@ -Parameters @{ st = $(if ($again) { 'committed' } else { 'failed' }); e = $text; id = [guid]"$($e.id)" }
        if ([int]$n -ne 1) { continue }   # somebody else was first
        Write-Warning "  [queue] ${what}: $text"
        if (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue) {
            try { Write-PimSqlAuditEvent -ConnectionString $ConnectionString -Actor 'engine' -ActorSource 'engine' -Action "queue.action.$type.stopped" -Target $what -After ([ordered]@{ queueId = "$($e.id)"; again = $again; attempt = [int]$e.attempts; detail = $text }) -Result 'error' -CorrelationId "$($global:PIM_JobCorrelationId)" }
            catch { Write-Warning "  [audit] the stopped action $($e.id) was NOT recorded: $($_.Exception.Message)" }
        }
        if (-not $again) { [pscustomobject]@{ id = "$($e.id)"; type = $type; what = $what; outcome = 'failed'; verification = 'none'; detail = $text } }
    }
}

function Get-PimQueueGoesOnTypes {
    <# PURE. LITERAL. RECORD-FIRST-1. What is done also when its record cannot be written: taking access away, ending sign-ins, and a warning.
       Everything else gives or changes something and is not done without its record. #>
    return @(@(Get-PimQueueRemovalTypes) + @('session-revoke', 'notify-mail'))
}

function Get-PimQueueRecordOwedText { <# PURE. LITERAL. Stands behind the result of an action whose record is still to be written. #> return ' (The record of this in the history could not be written yet. It follows at the next turn.)' }

function Write-PimQueueActionRecord {
    <# The audit row of one action: who asked, who confirmed, what was done to whom, how it was verified. -Word: started | applied | refused | failed.
       $true = it is written. NEVER throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object]$Entry, [Parameter(Mandatory)][string]$Word,
          [string]$Verification = '', [string]$Detail = '', [int]$Attempt = 0, [AllowNull()][object]$Told = $null, [string]$DoneUtc = '')
    $e = $Entry; $pa = $e.payload; $type = "$($pa.type)".Trim()
    try {
        $what = @('principalUpn','principalName','upn','userPrincipalName','groupName','roleName','roleDefinitionName','scope','directoryScopeId','assignmentType') |
            ForEach-Object { $v = if ($pa -and $pa.PSObject.Properties[$_]) { "$($pa.$_)".Trim() } else { '' }; if ($v) { "$_=$v" } }
        $after = [ordered]@{ queueId = "$($e.id)"; told = $Told; requestedBy = $(if ("$($e.requestedBy)$($e.enqueuedBy)".Trim()) { "$($e.requestedBy)$($e.enqueuedBy)" } else { "$($e.by)" }); justification = "$($e.justification)"
                             # PIM 100.22 (d): who authorised it and when (a group delete is its own commit)
                             committedBy = "$($e.committedBy)"; committedUtc = "$($e.committedUtc)"; enqueuedUtc = "$($e.enqueuedUtc)"
                             payload = $pa; verification = $Verification; detail = $Detail; attempt = $Attempt }
        if ($DoneUtc) { $after['doneUtc'] = $DoneUtc }   # written later than the action
        Write-PimSqlAuditEvent -ConnectionString $ConnectionString -Actor 'engine' -ActorSource 'engine' -Action "queue.action.$type.$Word" -Target ("${type}: " + (@($what) -join ', ')) -After $after `
            -Result $(switch ($Word) { 'applied' { 'ok' } 'failed' { 'error' } default { $Word } }) -CorrelationId "$($global:PIM_JobCorrelationId)"
        return $true
    } catch { Write-Warning "  [audit] queued action $($e.id) was NOT recorded: $($_.Exception.Message)"; return $false }
}

function Complete-PimQueueOwedRecords {
    <# RECORD-FIRST-1. An action that was done while its record could not be written says so in its own result; its record is written now, with
       the time of the action. Not written again = it stays owed. NEVER throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $owed = Get-PimQueueRecordOwedText
    try {
        $rows = @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql "SELECT Id, Status FROM pim.ChangeQueue WHERE Kind = 'Action' AND Status IN ('applied', 'failed', 'committed') AND RIGHT(LastError, LEN(@t)) = @t" -Parameters @{ t = $owed } | Where-Object { $_ })
        foreach ($g in @($rows | Group-Object { "$($_.Status)" })) {
            $ids = @($g.Group | ForEach-Object { "$($_.Id)" })
            foreach ($e in @(Get-PimSqlQueue -ConnectionString $ConnectionString -Status $g.Name -Kind 'Action' | Where-Object { $_ -and "$($_.id)" -in $ids })) {
                $text = "$($e.lastError)"; $text = $text.Substring(0, [math]::Max(0, $text.Length - $owed.Length))
                if (-not (Write-PimQueueActionRecord -ConnectionString $ConnectionString -Entry $e -Word $(if ($g.Name -eq 'applied') { 'applied' } else { 'failed' }) -Detail $text -Attempt ([int]$e.attempts) -DoneUtc "$($e.lastAttemptUtc)")) { return }
                [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql 'UPDATE pim.ChangeQueue SET LastError=@v WHERE Id=@id AND LastError=@o;' -Parameters @{ v = $text; o = "$($e.lastError)"; id = [guid]"$($e.id)" })
            }
        }
    } catch { Write-Warning "  [audit] the records that are still to be written could not be looked up: $($_.Exception.Message)" }
}

function Get-PimQueueBudgetDecision {
    <# The removal budget over everything of one kind that waits in the queue, decided once before the first of them: over it none is done
       (never a part), it is mailed, and a SuperAdmin releases exactly this list on Operations > Guards. -> @{ budget (allowed, reason); held }. #>
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$Operation, [string[]]$Keys = @(), [int]$Count = 0)
    if (-not (Get-Command Test-PimRemoveBudgetAllowed -ErrorAction SilentlyContinue)) {
        return @{ held = $false; budget = [pscustomobject]@{ allowed = $false; reason = "the removal budget (PIM-DisableGuard.ps1) is not loaded in this engine -- refusing to $Operation (fail closed)" } }
    }
    $held = $false
    $b = Test-PimRemoveBudgetAllowed -ToRemove $Count -Scope $Scope -Scanned $Count -Operation $Operation
    # CODE REVIEW 2 FIXES 2026-10-13 (owner decision 60: "every hold gets a SuperAdmin release"): over the budget it is a REAL hold
    # (engine.remove-budget, exactly this list) that a SuperAdmin releases on Operations > Guards -- and the held entries STAY in the queue
    # (committed, not claimed, not failed), so the drain after the release applies exactly them. They used to be refused as TERMINAL
    # failures, which no release could ever bring back.
    if (Get-Command Invoke-PimGuardHoldOrRelease -ErrorAction SilentlyContinue) {
        if (-not $b.allowed) {
            $g = Invoke-PimGuardHoldOrRelease -GuardId 'engine.remove-budget' -Scope $Scope -Keys $Keys -Count @($Keys).Count -RunKind 'queue' -Measured @{ toRemove = $Count; budget = [int]$b.budget }
            if ($g.released -and @($Keys).Count -le [int]$g.release.raiseTo) {
                Write-Host ("  [queue] {0}: the released plan goes ahead -- exactly these {1}" -f $Scope, @($Keys).Count) -ForegroundColor Magenta
                $b = [pscustomobject]@{ allowed = $true; abort = $false; tripped = $null; reason = 'released for this drain'; toRemove = $Count; budget = [int]$b.budget; scope = $Scope; operation = $Operation; scanned = $Count }
            } else { $held = $true }
        } elseif (Get-Command Clear-PimGuardHold -ErrorAction SilentlyContinue) { [void](Clear-PimGuardHold -GuardId 'engine.remove-budget' -Scope $Scope -RunKind 'queue') }
    }
    if (-not $b.allowed -and (Get-Command Write-PimRemoveBudgetAlert -ErrorAction SilentlyContinue)) { try { Write-PimRemoveBudgetAlert -Decision $b } catch { Write-Warning "  [queue] the removal-budget alert could not be sent: $($_.Exception.Message)" } }
    return @{ held = $held; budget = $b }
}

function Get-PimQueueTakeBackOverLimit {
    <#
      PURE. TAKE-BACK-LIMIT-1. The waiting actions that take rights away from more PEOPLE than -Budget, while one person confirmed them. All rights
      of one person count as one (somebody who leaves has many). What was confirmed as a whole on the page, with the number typed in or by a second
      person (payload.bulkConfirmed), does not count, as long as there are not more of it than was confirmed. -> @{ entries; people }.
    #>
    param([AllowNull()][object[]]$Entries = @(), [int]$Budget = 5)
    $all = @(@($Entries) | Where-Object { $_ -and "$($_.payload.type)".Trim() -in @(Get-PimQueueRemovalTypes) })
    $plan = { param($e) if ($e.payload.PSObject.Properties['bulkConfirmed'] -and $e.payload.bulkConfirmed) { "$($e.payload.bulkConfirmed.plan)".Trim() } else { '' } }
    $sure = @{}
    foreach ($g in @($all | Where-Object { & $plan $_ } | Group-Object { & $plan $_ })) {
        $n = 0; [void][int]::TryParse("$($g.Group[0].payload.bulkConfirmed.count)", [ref]$n); if ($g.Count -le $n) { $sure[$g.Name] = $true }
    }
    $who = { param($e) foreach ($n in 'principalId', 'principalUpn', 'principal') { if ($e.payload.PSObject.Properties[$n] -and "$($e.payload.$n)".Trim()) { return "$($e.payload.$n)".Trim().ToLowerInvariant() } }; return "$($e.id)" }
    $over = @(); $people = 0
    foreach ($g in @($all | Where-Object { -not $sure.ContainsKey((& $plan $_)) } | Group-Object { if ("$($_.committedBy)".Trim()) { "$($_.committedBy)".Trim().ToLowerInvariant() } else { "$($_.by)".Trim().ToLowerInvariant() } })) {
        $n = @($g.Group | ForEach-Object { & $who $_ } | Select-Object -Unique).Count
        if ($n -gt $Budget) { $over += @($g.Group); $people += $n }
    }
    return @{ entries = $over; people = $people }
}

function Remove-PimQueueTakenLine {
    <#
      TAKE-BACK-STAYS-1. A right was taken back on the page and is gone at Microsoft. Does a line in PIM Manager still give this person exactly that right
      (the role itself, or the place in the group, in the same kind), the line goes too: else the next run gives it again, and the two go on for ever.
      TAKEN-BACK-HERE-1. A line the managing company shares would come again with its next package: that right is written down first ('TakenBackHere').
      Only a line that names the person. A right a group has is given by the line of the group: that one stays. A line that already says Remove stays:
      the engine ends that one itself. In the history of changes as made by the engine ('take-back'): who asked stands with the order. Naming a person
      here would count as a change by that person without a signed request (Measure-PimSignedProofGaps).
      Returns the names of the lines that went. THROWS when it could not be looked up or was changed in between: the order is then tried again.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object]$Entry, [Parameter(Mandatory)][scriptblock]$Graph)
    $p = $Entry.payload; $person = "$($p.principalId)".Trim(); $list = ''
    if ("$($p.type)" -eq 'entra-role-revoke' -and "$($p.directoryScopeId)".Trim() -in '', '/') { $list = 'PIM-Assignments-Roles-Direct' }
    if ("$($p.type)" -eq 'group-assignment-revoke' -and "$($p.accessId)".Trim() -in '', 'member') { $list = 'PIM-Assignments-Admins' }
    if (-not $list -or -not $person) { return @() }
    $kind = "$($p.assignmentType)".Trim(); if (-not $kind) { $kind = "$($p.memberType)".Trim() }
    $kind = if ($kind -in 'Eligible', 'Eligibility') { 'Eligible' } else { 'Active' }
    $first = { param($Row, [string[]]$Names) foreach ($n in $Names) { $v = "$($Row.$n)".Trim(); if ($v) { return $v } }; return '' }
    $read = { param($Where) foreach ($r in @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql "SELECT [Key], DataJson FROM pim.Rows WHERE $Where" -Parameters @{ e = $list })) { if ($r) { [pscustomobject]@{ key = "$($r.Key)"; text = "$($r.DataJson)"; row = ("$($r.DataJson)" | ConvertFrom-Json) } } } }
    # no kind on the line = eligible, as when it is given
    $lines = @(& $read 'Entity = @e' | Where-Object { $t = & $first $_.row 'AssignmentType'; "$($_.row.Action)".Trim() -ine 'Remove' -and $(if ($t) { $t } else { 'Eligible' }) -ieq $kind })
    if (-not $lines.Count) { return @() }
    $ask = { param($Path) try { & $Graph 'GET' $Path $null } catch { if ("$($_.Exception.Message)" -notmatch 'Request_ResourceNotFound|HTTP 404') { throw } } }   # not there (any more), or not a person
    $u = & $ask "/users/$person`?`$select=id,userPrincipalName"; $upn = "$($u.userPrincipalName)".Trim(); if (-not $upn) { return @() }
    # a line may also name the person by the short name: only when that name is this account and nobody else
    $names = @($upn) + @(& $read "Entity IN ('Account-Definitions-Admins', 'Account-Definitions-Admins-Central') AND @e = @e" | Where-Object { "$($_.row.UserName)".Trim() } | Group-Object { "$($_.row.UserName)".Trim().ToLowerInvariant() } |
            Where-Object { -not @($_.Group | Where-Object { "$($_.row.UserPrincipalName)".Trim() -ine $upn }).Count } | ForEach-Object Name)
    $lines = @($lines | Where-Object { (& $first $_.row 'UserPrincipalName', 'Username', 'UserName', 'UPN') -in $names })
    if (-not $lines.Count) { return @() }
    if ($list -eq 'PIM-Assignments-Roles-Direct') {
        $role = "$((& $ask "/roleManagement/directory/roleDefinitions/$(("$($p.roleDefinitionId)".Trim() -split '/')[-1])?`$select=id,displayName").displayName)".Trim()
        $lines = @($lines | Where-Object { $role -and (& $first $_.row 'RoleDefinitionName', 'RoleName') -ieq $role })
    } else {
        $group = "$((& $ask "/groups/$("$($p.groupId)".Trim())?`$select=id,displayName").displayName)".Trim()
        $tags = @(& $read "Entity LIKE 'PIM-Definitions-%' AND @e = @e" | Where-Object { $group -and "$($_.row.GroupName)".Trim() -ieq $group } | ForEach-Object { "$($_.row.GroupTag)".Trim() } | Where-Object { $_ })
        $lines = @($lines | Where-Object { "$($_.row.GroupTag)".Trim() -in $tags })
    }
    if (-not $lines.Count) { return @() }
    $theirs = @(if ($list -eq 'PIM-Assignments-Admins') { $lines | Where-Object { "$($_.row.Owner)".Trim() -ieq 'MSP' } })
    if ($theirs.Count) {
        $noted = "$(Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name 'TakenBackHere')".Trim()
        if ($noted -and -not $noted.StartsWith('{')) { throw 'the list of rights that were taken back here is damaged' }
        [void](Edit-PimSqlSetting -ConnectionString $ConnectionString -Name 'TakenBackHere' -Change { param($Stored)
            $new = [ordered]@{}; if ($null -ne $Stored) { foreach ($q in @($Stored.PSObject.Properties)) { $new[$q.Name] = $q.Value } }
            foreach ($l in $theirs) { $right = "$(& $first $l.row 'Username', 'UserName')|$("$($l.row.GroupTag)".Trim())"; $new[$right.ToLowerInvariant()] = [ordered]@{ right = $right; utc = [datetime]::UtcNow.ToString('o') } }
            return $new })
    }
    $was = Set-PimCommitJournalContext -Context (New-PimCommitJournalContext -Source 'take-back')
    try {
        foreach ($l in $lines) {
            if (-not (Invoke-PimSqlJournaledRowWrite -ConnectionString $ConnectionString -Entity $list -Key $l.key -Remove -IfStored $l.text)) { throw "the line '$($l.key)' was changed at the same moment" }
            "$($l.key)$(if ($theirs -contains $l) { ' (shared by the managing company: not given again here until that company takes it back itself and gives it anew)' })"
        }
    } finally { [void](Set-PimCommitJournalContext -Context $was) }
}

function Invoke-PimQueueActionDrain {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [int]$MaxAttempts = 3,
        [string]$AppliedBy = '',
        [scriptblock]$GraphInvoker,
        [scriptblock]$ArmInvoker,
        [scriptblock]$MailInvoker,
        [switch]$OnlyRemovals      # 'Scheduled jobs' is off: the confirmed removals go on, everything else keeps waiting
    )
    $stopped = @(Restore-PimStoppedQueueAction -ConnectionString $ConnectionString -MaxAttempts $MaxAttempts -OnlyRemovals:$OnlyRemovals)
    Complete-PimQueueOwedRecords -ConnectionString $ConnectionString
    $committed = @(Get-PimSqlQueue -ConnectionString $ConnectionString -Status 'committed' -Kind 'Action')
    if ($OnlyRemovals) { $committed = @($committed | Where-Object { "$($_.payload.type)".Trim() -in @(Get-PimQueueRemovalTypes) }) }
    $unRun = @{}   # EMERGENCY-UNNAMED-1: who waits in this turn because no emergency account is named
    if ($committed.Count -eq 0) {
        if (Get-Command Complete-PimUnnamedQueue -ErrorAction SilentlyContinue) { Complete-PimUnnamedQueue -Run $unRun -Idle -Part:$OnlyRemovals }
        return [pscustomobject]@{ applied=0; failed=$stopped.Count; retrying=0; results=$stopped }
    }
    # EMERGENCY-UNNAMED-1: this can be the first thing the engine does after an update
    if (Get-Command Confirm-PimEmergencyListRecord -ErrorAction SilentlyContinue) { Confirm-PimEmergencyListRecord -ConnectionString $ConnectionString }
    $who = if ("$AppliedBy".Trim()) { "$AppliedBy" } else { "$env:COMPUTERNAME" }
    # EMERGENCY-UNNAMED-1: who waits because no emergency account is named is known before anything is counted, claimed or written in the history. All
    # over one read. Such an order does not count in the limits below until it may go, and its text and time are written, not a row in the history.
    $unWaits = @{}; $unUnread = @{}; $unLater = $false
    if (Get-Command Get-PimUnnamedQueueWaits -ErrorAction SilentlyContinue) {
        $unGet = if ($GraphInvoker) { { param($path) & $GraphInvoker 'GET' $path $null ($path -notmatch '^/(directoryObjects|users)/[^/?]+(\?|$)') } } else { $null }
        $unAll = Get-PimUnnamedQueueWaits -Entries $committed -Run $unRun -Get $unGet
        $unWaits = $unAll.waits; $unUnread = $unAll.unread; $unLater = $unAll.later
        foreach ($e in $committed) {
            if ($unWaits.ContainsKey("$($e.id)")) {
                if (-not $unLater) { [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql "UPDATE pim.ChangeQueue SET LastError=@e, LastAttemptUtc=SYSUTCDATETIME() WHERE Id=@id AND Status='committed';" -Parameters @{ e="$($unWaits["$($e.id)"].detail)"; id=[guid]"$($e.id)" }) }
            } elseif (Test-PimUnnamedOrderWaits -Entry $e) {   # it may go: the old reason leaves
                [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql "UPDATE pim.ChangeQueue SET LastError=NULL WHERE Id=@id AND Status='committed';" -Parameters @{ id=[guid]"$($e.id)" })
            }
        }
    }
    $counted = @($committed | Where-Object { -not $unWaits.ContainsKey("$($_.id)") })
    $results = New-Object System.Collections.Generic.List[object]; foreach ($s in $stopped) { $results.Add($s) }
    $applied = 0; $failedN = $stopped.Count; $retrying = 0
    # 🔒 PIM 100.22 (d): the removal budget (G4) over EVERY group delete this drain would carry out -- decided once, before the
    # first one, so a batch over the budget deletes NONE (never a partial mass-deletion) and the trip is mailed.
    $gdN = @($counted | Where-Object { "$($_.payload.type)".Trim() -eq 'group-delete' }).Count
    $gdBudget = $null; $gdHeld = $false
    if (@($committed | Where-Object { "$($_.payload.type)".Trim() -eq 'group-delete' }).Count) {   # also when all of them wait: then an earlier hold of the limit goes
        $gdKeys = @($counted | Where-Object { "$($_.payload.type)".Trim() -eq 'group-delete' } | ForEach-Object { "delete-group|$("$($_.payload.groupName)".Trim().ToLowerInvariant())|$("$($_.payload.groupId)".Trim().ToLowerInvariant())" })
        $gd = Get-PimQueueBudgetDecision -Scope 'GroupDelete' -Operation 'delete group' -Keys $gdKeys -Count $gdN
        $gdBudget = $gd.budget; $gdHeld = $gd.held
    }
    # TAKE-BACK-LIMIT-1: the same for the rights of far more people than one person confirmed. They wait, nobody is left half done.
    $tbHeld = @{}; $tbBudget = $null
    if (@($committed | Where-Object { "$($_.payload.type)".Trim() -in @(Get-PimQueueRemovalTypes) }).Count) {
        $tbLimit = if (Get-Command Get-PimRemoveBudget -ErrorAction SilentlyContinue) { [math]::Max(1, [int](Get-PimRemoveBudget)) } else { 5 }   # what one person confirmed for one person always goes on
        $tb = Get-PimQueueTakeBackOverLimit -Entries $counted -Budget $tbLimit
        $tbKeys = @($tb.entries | ForEach-Object { "take-back|$(Get-PimQueueActionLabel -Payload $_.payload)|$("$($_.key)".Trim().ToLowerInvariant())" })
        $tbD = Get-PimQueueBudgetDecision -Scope 'TakeBack' -Operation 'take rights back of' -Keys $tbKeys -Count ([int]$tb.people)
        if (@($tb.entries).Count -and -not $tbD.budget.allowed) { $tbBudget = $tbD.budget; foreach ($x in $tb.entries) { $tbHeld["$($x.id)"] = $true } }
    }

    foreach ($e in @($committed | Sort-Object { "$($_.enqueuedUtc)" })) {
        $id = [guid]"$($e.id)"
        if ($unWaits.ContainsKey("$($e.id)")) {
            $results.Add([pscustomobject]@{ id="$($e.id)"; type="$($e.payload.type)"; what=(Get-PimQueueActionLabel -Payload $e.payload); outcome='held'; verification='none'; detail="$($unWaits["$($e.id)"].detail)" })
            continue
        }
        # CODE REVIEW 2: a HELD group delete is not claimed and not failed -- it waits, committed, for the SuperAdmin's release.
        if ($gdHeld -and "$($e.payload.type)".Trim() -eq 'group-delete') {
            $results.Add([pscustomobject]@{ id="$($e.id)"; what=(Get-PimQueueActionLabel -Payload $e.payload); outcome='held'; detail="group-delete HELD by the removal budget ($($gdBudget.reason)) -- nothing was changed; it stays queued$(if (-not $gdBudget.PSObject.Properties['settingsUnread']) { ' until a SuperAdmin releases exactly this list on Operations > Guards (scope GroupDelete)' })" })
            continue
        }
        if ($tbHeld.ContainsKey("$($e.id)")) {
            $results.Add([pscustomobject]@{ id="$($e.id)"; what=(Get-PimQueueActionLabel -Payload $e.payload); outcome='held'; detail="HELD by the removal budget: one person confirmed taking rights back of $($tb.people) people, more than the limit of $tbLimit ($($tbBudget.reason)) -- nothing was changed; it stays queued$(if (-not $tbBudget.PSObject.Properties['settingsUnread']) { ' until a SuperAdmin releases exactly this list on Operations > Guards (scope TakeBack)' })" })
            continue
        }
        # EMERGENCY-UNNAMED-1: it could not be read who is Global Administrator. A removal asks that itself, right before it is made; what would be
        # written in the history first waits here, with no try counted.
        if ($unUnread.ContainsKey("$($e.id)") -and "$($e.payload.type)".Trim() -notin @(Get-PimQueueGoesOnTypes)) {
            $unWhy = "$($unUnread["$($e.id)"].detail)"
            [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql "UPDATE pim.ChangeQueue SET LastError=@e WHERE Id=@id AND Status='committed';" -Parameters @{ e=$unWhy; id=$id })
            $retrying++
            $results.Add([pscustomobject]@{ id="$($e.id)"; type="$($e.payload.type)"; what=(Get-PimQueueActionLabel -Payload $e.payload); outcome='committed'; verification='none'; detail=$unWhy })
            continue
        }
        # 🔒 CLAIM BEFORE ACTING. A directory action is not rollback-able, so the claim cannot live
        # in the same transaction as the effect the way a pim.Rows write can. Claiming FIRST means a
        # crash mid-action leaves the entry 'applying' (Restore-PimStoppedQueueAction picks it up) instead of
        # letting a second drain issue the same revoke concurrently.
        $claimed = Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql @"
UPDATE pim.ChangeQueue
   SET Status='applying', Attempts=Attempts+1, LastAttemptUtc=SYSUTCDATETIME(), AppliedBy=@who
 WHERE Id=@id AND Status='committed';
"@ -Parameters @{ id=$id; who=$who }
        if ([int]$claimed -ne 1) {
            $results.Add([pscustomobject]@{ id="$($e.id)"; outcome='skipped'; detail='claimed by another drain' })
            continue
        }

        # RECORD-FIRST-1: what gives or changes something is written down before it is done. Not written = not done, and no attempt counted.
        if ("$($e.payload.type)".Trim() -notin @(Get-PimQueueGoesOnTypes) -and -not (Write-PimQueueActionRecord -ConnectionString $ConnectionString -Entry $e -Word 'started' -Attempt ([int]$e.attempts + 1))) {
            $noRecord = 'Not done yet: PIM Manager could not write its record in the history first. It is tried again at the next turn.'
            [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql "UPDATE pim.ChangeQueue SET Status='committed', Attempts=@n, LastError=@e WHERE Id=@id AND Status='applying';" -Parameters @{ n=[int]$e.attempts; e=$noRecord; id=$id })
            $retrying++
            $results.Add([pscustomobject]@{ id="$($e.id)"; type="$($e.payload.type)"; what=(Get-PimQueueActionLabel -Payload $e.payload); outcome='committed'; verification='none'; detail=$noRecord })
            continue
        }

        $r = Invoke-PimQueueAction -Entry $e -GraphInvoker $GraphInvoker -ArmInvoker $ArmInvoker -MailInvoker $MailInvoker -ConnectionString $ConnectionString -GroupDeleteBudget $gdBudget -UnnamedRun $unRun
        if ($r.PSObject.Properties['noAttempt'] -and $r.noAttempt) {
            # nothing was tried: back in the queue with the attempts it had, and no audit row for an action that did not run
            [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql @"
UPDATE pim.ChangeQueue SET Status='committed', Attempts=@n, LastError=@e WHERE Id=@id AND Status='applying';
"@ -Parameters @{ n=[int]$e.attempts; e="$($r.detail)"; id=$id })
            $retrying++
            $results.Add([pscustomobject]@{ id="$($e.id)"; type="$($e.payload.type)"; what=(Get-PimQueueActionLabel -Payload $e.payload); outcome='committed'; verification='none'; detail="$($r.detail)" })
            continue
        }
        # TAKE-BACK-STAYS-1: it is gone at Microsoft; the line that gives it goes too, before the order is called done
        if ($r.ok -and "$($e.payload.type)".Trim() -in @(Get-PimQueueRemovalTypes)) {
            $ask = if ($GraphInvoker) { $GraphInvoker } else { { param($m, $path, $body) Invoke-PimGraph -Method $m -Path $path } }
            try {
                $lines = @(Remove-PimQueueTakenLine -ConnectionString $ConnectionString -Entry $e -Graph $ask)
                if ($lines.Count) { $r.detail = "$($r.detail). The line that gave it is taken out too, so it is not given again: $($lines -join '; ')" }
            } catch {
                $r = [pscustomobject]@{ ok = $false; verification = "$($r.verification)"; detail = "$($r.detail). But a line in PIM Manager may still give it, and that could not be looked up or changed ($("$($_.Exception.Message)" -replace '\s+', ' ')). Look at the line: while it says Assign, the right is given again" }
            }
        }
        $attempts = [int]$e.attempts + 1
        $waits = [bool]($r.PSObject.Properties['waits'] -and $r.waits)   # MAIL-WAITS-1: no last try, and one row in the history for all its tries
        # 🔴 §70.15 LOG-03: the Manager audited only the REQUEST ("revoke.active-assignment" ok = QUEUED); the revoke,
        # TAP reset or session revoke the engine then EXECUTED left no audit event at all. One row per executed
        # action: who asked, what was done to whom, how it was verified, and the outcome.
        $word = if ($r.ok) { 'applied' } elseif ($r.PSObject.Properties['refused'] -and $r.refused) { 'refused' } else { 'failed' }
        # RECORD-FIRST-1: it is done and its record is not there: the result says so, and the next turn writes it (Complete-PimQueueOwedRecords)
        $owed = if ($waits -and $attempts -gt 1) { '' } elseif (Write-PimQueueActionRecord -ConnectionString $ConnectionString -Entry $e -Word $word -Verification "$($r.verification)" -Detail "$($r.detail)" -Attempt $attempts -Told $(if ($r.PSObject.Properties['told']) { [bool]$r.told } else { $null })) { '' } else { Get-PimQueueRecordOwedText }

        if ($r.ok) {
            [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql @"
UPDATE pim.ChangeQueue
   SET Status='applied', AppliedUtc=SYSUTCDATETIME(), LastError=@v
 WHERE Id=@id AND Status='applying';
"@ -Parameters @{ id=$id; v="verification=$($r.verification): $($r.detail)$owed" })
            $applied++
            # `type` lets the scheduler react to WHAT was applied (§70.1b: an applied revoke queues an active-assignments refresh).
            # `kind` (MAKE-ELIGIBLE-1): a make-eligible says which assignment kind it changed (an Azure one refreshes the Azure read).
            $results.Add([pscustomobject]@{ id="$($e.id)"; type="$($e.payload.type)"; kind="$($e.payload.kind)"; outcome='applied'; verification="$($r.verification)"; detail="$($r.detail)" })
        } else {
            # `terminal` = retrying cannot help (unknown type, missing field, a TAP that was minted
            # but not delivered). Those go straight to 'failed' rather than burning attempts and
            # delaying the moment a human sees them.
            $next = if ($r.terminal -or $attempts -ge $MaxAttempts) { 'failed' } else { 'committed' }
            if ($waits) { $next = 'committed' }
            [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql @"
UPDATE pim.ChangeQueue SET Status=@st, LastError=@e WHERE Id=@id AND Status='applying';
"@ -Parameters @{ st=$next; e="$($r.detail)$owed"; id=$id })
            if ($next -eq 'failed') { $failedN++ } else { $retrying++ }
            $results.Add([pscustomobject]@{ id="$($e.id)"; type="$($e.payload.type)"; what=(Get-PimQueueActionLabel -Payload $e.payload); outcome=$next; verification="$($r.verification)"; detail="$($r.detail)" })
        }
    }
    if (Get-Command Complete-PimUnnamedQueue -ErrorAction SilentlyContinue) { Complete-PimUnnamedQueue -Run $unRun -Part:($OnlyRemovals -or $unLater) }
    return [pscustomobject]@{ applied=$applied; failed=$failedN; retrying=$retrying; results=@($results.ToArray()) }
}
