<#
  _appapi.ps1 -- PIM Manager: what an API APPLICATION does beyond the page's own handlers (functions only, dot-sourced by
  Open-PimManager.ps1; a missing file stops the Manager -- fail closed).

    SETTINGS-API-1   (framework 12.31, owner 2026-11-16 "it should be possible to manage settings using code, not only gui")
                     Invoke-PimManagerAppSettingsExport / -Import   the settings as ONE JSON (no secret value; person-only
                                                                    settings read-only, refused on import with the list)
                     Invoke-PimManagerAppCommit                     a tier-1 commit through the SAME commit path and guards
    PEOPLE-API-APPROVAL-1 (owner 2026-11-16 "customer ask me to adjust people and roles", "Code + approver")
                     Invoke-PimManagerAppSubmit                     an Admin app PROPOSES a tier-2 change -> the approval queue
                     Test-PimManagerAppChangeApprover / Invoke-PimManagerAppChangeExecute   a PERSON approves; it runs
                                                                    through the normal commit path as that person
    SUPPORT-FIX-API-1 (framework 12.30) + SUPPORT-DIRECT-GRANT-1 (owner 2026-11-16 "Support applies directly")
                     Invoke-PimManagerSupportRoute                  POST /api/support/fix | /api/support/change, Support role
                                                                    only, on a SUP-YYYY-NNNNN ticket, mailed + rate limited
  The tier decisions are the PURE literal map in engine/_shared/PIM-ManagerApiApps.ps1 (Get-PimManagerAppTierMap). Every
  application call is audited api.app.call by the server loop; the functions here add what changed (api.app.* / support.*).
  PS 5.1-safe. ASCII only.
#>
Set-StrictMode -Off

function Get-PimManagerAppBodyProp {
    param($Body, [string]$Name)
    if ($null -eq $Body) { return $null }
    if ($Body -is [System.Collections.IDictionary]) { if ($Body.Contains($Name)) { return $Body[$Name] }; return $null }
    $p = $Body.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function Get-PimManagerAppDictEntries {
    # the name / value pairs of an ordered dictionary OR an object (PSObject.Properties does not list dictionary keys)
    param($Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [System.Collections.IDictionary]) { return @($Value.Keys | ForEach-Object { [pscustomobject]@{ Name = "$_"; Value = $Value[$_] } }) }
    return @($Value.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = $_.Value } })
}

function Get-PimManagerAppActor {
    $a = $script:CurrentRequestApp
    if (-not $a) { return [ordered]@{ appId = ''; name = ''; role = '' } }
    return [ordered]@{ appId = "$($a.appId)"; name = "$($a.name)"; role = "$($a.role)" }
}

# ---- SETTINGS-API-1: export / import ------------------------------------------------------------------------------------
function Invoke-PimManagerAppSettingsExport {
    param([Parameter(Mandatory)]$Request, [Parameter(Mandatory)]$Response)
    if (-not (Get-Command New-PimSettingsExport -ErrorAction SilentlyContinue)) { Write-JsonResponse -Response $Response -Status 501 -Body @{ error = 'the settings library is not loaded in this Manager' }; return 501 }
    $script:lastHeartbeat = Get-Date
    $reader = { param($n) Get-PimManagerSetting -Name $n }
    try {
        $doc = New-PimSettingsExport -Sections @() -Reader $reader -ProductVersion "$(if (Get-Command Get-PimShownSolutionVersion -ErrorAction SilentlyContinue) { Get-PimShownSolutionVersion } else { Get-PimSolutionVersion })" -Source "$($script:PimInstanceName)"
        $po = Get-PimManagerAppPersonOnlySettings
        $secs = [ordered]@{}; $poIn = New-Object System.Collections.Generic.List[string]
        foreach ($sp in @(Get-PimManagerAppDictEntries $doc.sections)) {
            $vals = [ordered]@{}
            foreach ($np in @(Get-PimManagerAppDictEntries $sp.Value)) {
                $vals[$np.Name] = ConvertTo-PimManagerAppRedactedValue -Value $np.Value
                if ($po.Contains($np.Name)) { $poIn.Add($np.Name) }
            }
            $secs[$sp.Name] = [pscustomobject]$vals
        }
        $ro = [ordered]@{}
        foreach ($n in @(Get-PimManagerAppExportReadOnlyNames)) {
            $v = $null; try { $v = & $reader $n } catch { $v = $null }
            if ($null -eq $v) { continue }
            $ro[$n] = [ordered]@{ value = (ConvertTo-PimManagerAppRedactedValue -Value (ConvertTo-PimSettingsTransferValue -Value $v)); readOnly = $true
                                  personOnly = [bool]$po.Contains($n); reason = $(if ($po.Contains($n)) { "person only: $($po[$n])" } else { 'shown for reference; change it with its own route' }) }
        }
        $out = [ordered]@{
            format = "$($doc.format)"; formatVersion = $doc.formatVersion; productVersion = "$($doc.productVersion)"; source = "$($doc.source)"; exportedUtc = "$($doc.exportedUtc)"
            sections = [pscustomobject]$secs; readOnly = [pscustomobject]$ro; withheld = @($doc.withheld)
            personOnly = @($poIn.ToArray() | Select-Object -Unique); secretsWithheld = (Get-PimManagerAppSecretMarker)
            note = 'Every setting is here; secret values are withheld. Person-only settings are listed under personOnly / readOnly and an import refuses to change them.'
        }
        Write-PimManagerAuditEvent -Action 'settings.export' -Target 'settings' -After ([ordered]@{ via = 'api-app'; app = (Get-PimManagerAppActor); sections = @($secs.Keys) }) -Result 'ok'
        Write-JsonResponse -Response $Response -Status 200 -Body $out
        return 200
    } catch { Write-JsonResponse -Response $Response -Status 500 -Body @{ error = "settings export failed: $($_.Exception.Message)" }; return 500 }
}

function Get-PimManagerAppImportItems {
    # The import plan with each secret marker put back to the stored value and the state worked out again.
    param([object[]]$Items = @())
    @(@($Items) | Where-Object { $_ } | ForEach-Object {
        $val = Restore-PimManagerAppRedactedValue -Incoming $_.value -Current $_.current
        $diff = @(Get-PimSettingsTransferDiff -Current $_.current -Incoming $val)
        $state = if ($null -eq $_.current) { 'new' } elseif ($diff.Count) { 'changed' } else { 'same' }
        [pscustomobject]@{ section = "$($_.section)"; name = "$($_.name)"; state = $state; changedKeys = $diff; current = $_.current; value = $val }
    })
}

function Invoke-PimManagerAppSettingsImport {
    param([Parameter(Mandatory)]$Request, [Parameter(Mandatory)]$Response)
    if (-not (Get-Command Get-PimSettingsImportPlan -ErrorAction SilentlyContinue)) { Write-JsonResponse -Response $Response -Status 501 -Body @{ error = 'the settings library is not loaded in this Manager' }; return 501 }
    if (-not (Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin')) { Write-JsonResponse -Response $Response -Status 403 -Body @{ error = 'An Admin application imports settings.' }; return 403 }
    $script:lastHeartbeat = Get-Date
    $body = $null; try { $body = Read-RequestJson -Request $Request } catch { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = 'the request is not JSON' }; return 400 }
    $docIn = Get-PimManagerAppBodyProp $body 'document'; if ($null -eq $docIn -and (Get-PimManagerAppBodyProp $body 'format')) { $docIn = $body }
    $preview = ("$($Request.QueryString['preview'])" -in @('1', 'true')) -or ((Get-PimManagerAppBodyProp $body 'dryRun') -eq $true)
    $reader = { param($n) Get-PimManagerSetting -Name $n }
    $plan = Get-PimSettingsImportPlan -Document $docIn -Reader $reader
    if (-not $plan.ok) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "$($plan.error)" }; return 400 }
    $items = @(Get-PimManagerAppImportItems -Items @($plan.items))
    $ro = if ($docIn) { Get-PimManagerAppBodyProp $docIn 'readOnly' } else { $null }
    $ref = Get-PimManagerAppImportRefusal -Items $items -ReadOnlyIncoming $ro -Reader $reader
    # ADMIN-TAKEOVER-1: where all mail goes is a SuperAdmin's, also in an import
    $mailRef = @(Get-PimManagerMailImportRefusals -Items $items)
    if ($mailRef.Count) { $ref = [pscustomobject]@{ refused = @(@($ref.refused) + $mailRef); any = $true } }
    $apply = @(Get-PimManagerAppBodyProp $body 'apply' | Where-Object { "$_".Trim() } | ForEach-Object { "$_" })
    $po = Get-PimManagerAppPersonOnlySettings
    # the direction rule per setting (owner 2026-11-16): a weakening of a tier-1 setting is HELD for a SuperAdmin
    $heldMap = @{}
    foreach ($it in @($items | Where-Object { $_.state -ne 'same' -and -not $po.Contains($_.name) })) {
        $dv = Test-PimManagerAppSettingDirection -Body $it.value -Current $it.current -Entry (Get-PimManagerAppSettingDirectionEntryBySetting -Name $it.name)
        if ($dv.held) { $heldMap[$it.name] = @($dv.reasons) }
    }
    $diffOut = @($items | ForEach-Object { [ordered]@{ section = $_.section; name = $_.name; state = $_.state; changedKeys = @($_.changedKeys); personOnly = [bool]$po.Contains($_.name); held = @($(if ($heldMap.ContainsKey($_.name)) { $heldMap[$_.name] } else { @() }))
        current = (ConvertTo-PimManagerAppRedactedValue -Value $_.current); incoming = (ConvertTo-PimManagerAppRedactedValue -Value $_.value) } })
    if ($preview) {
        Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; preview = $true; items = $diffOut; refused = @($ref.refused)
            note = $(if ($ref.any) { 'The person-only settings listed under refused would make the import fail: leave them as they are.' } else { 'Nothing was written.' }) })
        return 200
    }
    if ($ref.any) {
        Write-PimManagerAuditEvent -Action 'settings.import' -Target 'settings' -After ([ordered]@{ via = 'api-app'; app = (Get-PimManagerAppActor); refused = @($ref.refused | ForEach-Object { $_.name }) }) -Result 'denied'
        Write-JsonResponse -Response $Response -Status 403 -Body ([ordered]@{ ok = $false; error = 'The import changes person-only settings -- an application cannot change them. Nothing was written.'; personOnly = @($ref.refused) })
        return 403
    }
    $heldApply = @($heldMap.Keys | Where-Object { -not $apply.Count -or $_ -in $apply })
    if ($heldApply.Count) {
        Write-PimManagerAuditEvent -Action 'settings.import' -Target 'settings' -After ([ordered]@{ via = 'api-app'; app = (Get-PimManagerAppActor); held = @($heldApply) }) -Result 'held'
        Write-JsonResponse -Response $Response -Status 409 -Body ([ordered]@{ ok = $false; gate = 'weakening-held'; superAdminRequired = $true
            error = 'Held: the import weakens a protection in the settings listed, so a SuperAdmin makes those changes in PIM Manager. Nothing was written.'
            held = @($heldApply | ForEach-Object { [ordered]@{ name = $_; reasons = @($heldMap[$_]) } }) })
        return 409
    }
    $written = New-Object System.Collections.Generic.List[string]; $errors = New-Object System.Collections.Generic.List[string]
    $come = @($items | Where-Object { $_.state -ne 'same' -and (-not $apply.Count -or $_.name -in $apply) })
    try { Save-PimManagerImportedSettings -Items $come } catch {
        $why = "$($_.Exception.Message)"
        Write-PimManagerAuditEvent -Action 'settings.import' -Target 'settings' -After ([ordered]@{ via = 'api-app'; app = (Get-PimManagerAppActor); settings = @($come | ForEach-Object { $_.name }); error = $why }) -Result 'failed'
        Write-JsonResponse -Response $Response -Status 500 -Body ([ordered]@{ ok = $false; error = "Nothing was imported, all settings are as they were. This one could not be saved: $why"; written = @(); errors = @($why); items = $diffOut })
        return 500
    }
    foreach ($it in $come) {
        try {
            Write-PimManagerAuditEvent -Action 'settings.import' -Target "settings:$($it.name)" -Before @{ value = (ConvertTo-PimManagerAppRedactedValue -Value $it.current) } -After @{ value = (ConvertTo-PimManagerAppRedactedValue -Value $it.value); via = 'api-app'; app = (Get-PimManagerAppActor); source = "$($plan.source)" } -Result 'ok'
            $written.Add($it.name)
        } catch { $errors.Add("$($it.name): $($_.Exception.Message)") }
    }
    $st = if ($errors.Count) { 500 } else { 200 }
    Write-JsonResponse -Response $Response -Status $st -Body ([ordered]@{ ok = (-not $errors.Count); written = $written.ToArray(); errors = $errors.ToArray(); items = $diffOut })
    return $st
}

# ---- SETTINGS-API-1: a tier-1 commit by an Admin application ------------------------------------------------------------
function Invoke-PimManagerAppCommit {
    param([Parameter(Mandatory)][string]$Base, [Parameter(Mandatory)]$Spec, [Parameter(Mandatory)]$Response, $Body)
    $actor = Get-PimManagerAppActor
    $t = Get-PimManagerAppEntityTier -Entity $Base
    if ($t.tier -ne 1 -or "$($actor.role)" -cne 'Admin') { Write-JsonResponse -Response $Response -Status 403 -Body @{ ok = $false; error = "An application commits only a tier-1 entity; $Base is not one (propose it through /api/app/approvals/app-submit/$Base)." }; return 403 }
    foreach ($k in @('guardApproval', 'source', 'restoreFrom')) {
        if ($null -ne (Get-PimManagerAppBodyProp $Body $k)) { Write-JsonResponse -Response $Response -Status 403 -Body @{ ok = $false; error = "An application can never approve what a guard stops or claim a restore ('$k'). Nothing was saved." }; return 403 }
    }
    if (-not "$(Get-PimManagerAppBodyProp $Body 'baseRowsHash')".Trim()) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "An application commit carries baseRowsHash (the rowsHash of GET /api/app/csv/$Base). Nothing was saved." }; return 400 }
    $st = Invoke-PimManagerCsvPut -base $Base -spec $Spec -resp $Response -PutBody $Body
    try { Write-PimManagerAuditEvent -Action 'api.app.commit' -Target $Base -Result $(if ([int]$st -ge 200 -and [int]$st -lt 300) { 'ok' } elseif ([int]$st -in @(202, 409)) { 'held' } else { 'denied' }) -After ([ordered]@{ app = $actor; base = $Base; status = [int]$st; committedBy = "app:$($actor.appId)" }) } catch { }
    return [int]$st
}

# ---- PEOPLE-API-APPROVAL-1: an Admin application proposes, a person approves ---------------------------------------------
function Get-PimManagerAppRowKeyOf {
    # the entity's natural key (Get-PimStoreRowKey). Built as text (no GetNewClosure: a closure runs in its own module and
    # would not see the Manager's functions); the name is a known entity name ([\w.-] only), quoted.
    param([Parameter(Mandatory)][string]$Base)
    if ($Base -notmatch '^[\w\.-]+$') { throw "not an entity name: $Base" }
    return [scriptblock]::Create("param(`$r) Get-PimStoreRowKey -Base '$Base' -Row `$r")
}

function Invoke-PimManagerAppSubmit {
    param([Parameter(Mandatory)][string]$Base, [Parameter(Mandatory)]$Request, [Parameter(Mandatory)]$Response)
    $actor = Get-PimManagerAppActor
    if (-not $script:CurrentRequestApp -or "$($actor.role)" -cne 'Admin') { Write-JsonResponse -Response $Response -Status 403 -Body @{ ok = $false; error = 'Only an Admin application proposes a change here.' }; return 403 }
    $t = Get-PimManagerAppEntityTier -Entity $Base
    if ($t.tier -ne 2 -or -not (Get-PimCsvSpec -BaseName $Base)) { Write-JsonResponse -Response $Response -Status 403 -Body @{ ok = $false; error = "$Base cannot be proposed by an application." }; return 403 }
    # owner 2026-11-16 "Queue always on for app proposals": NOT behind the Governance preview Approvals switch (that switch keeps
    # governing people's own requests); a person sees and decides it under /api/app-proposals.
    if (-not (Get-Command Add-PimApprovalRequest -ErrorAction SilentlyContinue)) { Write-JsonResponse -Response $Response -Status 500 -Body @{ error = 'approval-gate library not loaded' }; return 500 }
    $body = $null; try { $body = Read-RequestJson -Request $Request } catch { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = 'the request is not JSON' }; return 400 }
    # an empty list is a list (a pipeline return would unroll it to nothing): presence is read from the body itself
    $hasRows = [bool](Get-PimManagerAppDictEntries $body | Where-Object { $_.Name -ceq 'rows' })
    $rows = @(Get-PimManagerAppBodyProp $body 'rows')
    $just = "$(Get-PimManagerAppBodyProp $body 'justification')".Trim(); $ticket = "$(Get-PimManagerAppBodyProp $body 'ticket')".Trim()
    $bh = "$(Get-PimManagerAppBodyProp $body 'baseRowsHash')".Trim().ToLowerInvariant()
    if (-not $hasRows) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "send { rows: [the whole set of $Base as it should be], baseRowsHash, justification }" }; return 400 }
    if (-not $just) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = 'a justification is required -- the approver reads it' }; return 400 }
    if (-not $bh) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "baseRowsHash is required (the rowsHash of GET /api/app/csv/$Base)" }; return 400 }
    $cur = @(Get-PimSqlRows -ConnectionString $script:PimSqlCs -Entity $Base)
    if ($bh -ne (Get-PimRowsHash -Rows $cur)) { Write-JsonResponse -Response $Response -Status 409 -Body @{ ok = $false; gate = 'concurrency'; error = "$Base changed since it was read -- read it again and propose again. Nothing was proposed." }; return 409 }
    $ch = Get-PimManagerAppRowChanges -Before $cur -After @(@($rows) | ForEach-Object { ConvertTo-OrderedRow $_ } | Where-Object { $null -ne $_ }) -KeyOf (Get-PimManagerAppRowKeyOf -Base $Base)
    if (-not $ch.ok) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "$($ch.reason)" }; return 400 }
    if (-not @($ch.changes).Count) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = 'the rows are the rows already saved -- there is nothing to approve' }; return 400 }
    if (@($ch.changes).Count -gt 200) { Write-JsonResponse -Response $Response -Status 413 -Body @{ ok = $false; error = 'at most 200 changed rows per proposal' }; return 413 }
    # TYPED-OWNER-1: a person approves only what can be saved; the save checks it again and ties the owner to the account
    $ownNo = Get-PimManagerOwnerChangeRefusal -CheckOnly -Base $Base -Diff (Compare-PimRowSets -Before $cur -After @(@($rows) | ForEach-Object { ConvertTo-OrderedRow $_ } | Where-Object { $null -ne $_ }) -Base $Base)
    if ($ownNo) { Write-JsonResponse -Response $Response -Status 409 -Body @{ ok = $false; gate = 'owner-unknown'; error = ($ownNo -replace '^Nothing was saved\.', 'Nothing was proposed.') }; return 409 }
    if ($Base -eq 'Account-Definitions-Admins') {   # EMERGENCY-NEVER-ASKED-1: nobody is asked about a change that can never be saved
        $emHolds = @((Get-PimAdminDisableHolds -Before $cur -After @(@($rows) | ForEach-Object { ConvertTo-OrderedRow $_ } | Where-Object { $null -ne $_ }) -Base $Base).holds)
        $em = $(if ($emHolds.Count) { Get-PimManagerSaveEmergency -Holds $emHolds -Before $cur -Base $Base -BreakGlass @(Get-PimBreakGlassIdentifiers) })
        if ($em) { Write-JsonResponse -Response $Response -Status $em.status -Body ([ordered]@{ ok = $false; gate = "$($em.gate)"; error = "$($em.error) Nothing was proposed." }); return $em.status }
    }
    $lines = @(Get-PimManagerAppChangeLines -Changes @($ch.changes) -Base $Base)
    $detail = [ordered]@{ kind = 'app-commit'; base = $Base; changes = @($ch.changes); items = $lines; itemCount = $lines.Count; maker = $actor; tier = 2 }
    try {
        $rec = Add-PimApprovalRequest -Requestor "app:$($actor.appId)" -Action 'authoring' -Target ("app-change:{0}:{1}" -f $Base, [guid]::NewGuid().ToString('N').Substring(0, 12)) -Justification $just -Ticket $ticket -Detail $detail
        Write-PimManagerAuditEvent -Action 'api.app.change.submitted' -Target $Base -After ([ordered]@{ id = "$($rec.id)"; maker = $actor; changes = @($ch.changes).Count; items = $lines }) -Result 'ok'
        Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; id = "$($rec.id)"; status = "$($rec.status)"; changes = @($ch.changes).Count
            note = 'Proposed (Pending). Nothing was changed: a person approves it in PIM Manager (Approvals), and it is then saved through the normal commit and its guards.' })
        return 200
    } catch { Write-JsonResponse -Response $Response -Status 500 -Body @{ ok = $false; error = "$($_.Exception.Message)" }; return 500 }
}

function Get-PimManagerPersonOnlyChangeKind {
    <# PURE. LITERAL. The stored kind of a proposal that only a SuperAdmin may approve. Its own kind on purpose: a version before
       3.1.97 (a rollback) knows nothing of personOnly and would let an Admin approve it; it does not know this kind, so there
       nobody can approve or execute it. #>
    return 'app-commit-superadmin'
}

function Get-PimManagerPersonOnlyDefenderKind { <# PURE. LITERAL. The same for a proposal to create a Defender role that concerns a break-glass group. #> return 'support-defender-role-superadmin' }

function Get-PimManagerSupportAccessAddKind {
    <# PURE. LITERAL. The stored kind of Invardia support's proposal to add a person on the Access page or raise a role (Invardia ruling
       2026-12-18, 3.1.99 security review S6-2). It decides who has a right in PIM Manager: a SuperAdmin approves it, always. A version
       before 3.1.99 (a rollback) does not know this kind, so there nobody can approve or execute it. #>
    return 'support-access-add-superadmin'
}

function Test-PimManagerAppChangeRequest {
    # PURE. Is this approval request an application's proposed change (PEOPLE-API-APPROVAL-1)?
    param([AllowNull()][object]$Request)
    if ($null -eq $Request -or $null -eq $Request.detail) { return $false }
    $k = $null; try { $k = $Request.detail.kind } catch { $k = $null }
    return ("$k" -in @('app-commit', (Get-PimManagerPersonOnlyChangeKind), 'support-defender-role', (Get-PimManagerPersonOnlyDefenderKind), (Get-PimManagerSupportAccessAddKind)) -and "$($Request.requestor)" -like 'app:*')
}

function Test-PimManagerSupportAccessAddProposal {
    <#
      Invardia ruling 2026-12-18 (3.1.99 security review S6-2): a support proposal to add a person is checked again at the moment a
      person approves it and again when it is carried out: the person on it is one account, a user, with Reader / Admin / SuperAdmin
      and scope 'all' and the signed request it names (the engine reads the account in this tenant and verifies the signature before it
      writes; the web app reads no directory, WEB-GRAPH-MIN-1), the support level is setup and a support session of that level is open
      NOW for the same ticket (Test-PimSupportAccessAddRecheck, the engine's own check). -> @{ ok; status; code; reason }. Never throws.
    #>
    param([AllowNull()][object]$Request, [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($c, $w) @{ ok = $false; status = 409; code = $c; reason = $w } }
    try {
        $p = $Request.detail.payload; $tk = "$($Request.detail.ticket)".Trim(); if (-not $tk) { $tk = "$($Request.ticket)".Trim() }
        if (-not (Test-PimGuidText "$($p.requestId)".Trim())) { return (& $no 'proof' 'the proposal names no signed request from Invardia') }
        if (-not "$($p.principal)".Trim() -or "$($p.principalType)" -cne 'User' -or "$($p.role)" -cnotin @('Reader', 'Admin', 'SuperAdmin') -or "$($p.scope)" -cne 'all') { return (& $no 'target' 'the proposal is not one person with Reader, Admin or SuperAdmin and the scope all') }
        $rc = Test-PimSupportAccessAddRecheck -Record (Get-PimManagerSetting -Name 'SupportConsentState') -Ticket $tk -NowUtc $NowUtc -SupportState (Read-PimSupportChangeState -ConnectionString "$script:PimSqlCs")
        if (-not $rc.ok) { return (& $no $rc.code $rc.reason) }
        return @{ ok = $true; status = 200; code = ''; reason = '' }
    } catch { return (& $no 'error' "the check could not run ($((("$($_.Exception.Message)") -split "`n")[0]))") }
}

function Test-PimManagerAppChangeApprover {
    <#
      PURE. Who may approve / execute an application's proposed change: a signed-in PERSON (never an application), Admin or
      SuperAdmin, never the maker (an application is never its own approver; self-approval never applies here).
      -> @{ allowed; status; reason }.
    #>
    param([AllowNull()][object]$Request, [string]$Identity = '', [string]$Role = '', [bool]$IsApp = $false)
    $no = { param($s, $w) [pscustomobject]@{ allowed = $false; status = $s; reason = $w } }
    if ($IsApp -or "$Identity" -like 'app:*') { return (& $no 403 'An application can never approve or execute a request.') }
    if (-not "$Identity".Trim() -or "$Identity" -eq '<unauthenticated>') { return (& $no 403 'Only a signed-in person approves this.') }
    if ("$Role" -notin @('Admin', 'SuperAdmin')) { return (& $no 403 'An Admin or a SuperAdmin approves a proposed change.') }
    # a support proposal that only a person may decide (Test-PimManagerAppSupportFieldChange): a SuperAdmin only
    $po = $false; try { $po = ([bool]($Request.detail.personOnly) -or "$($Request.detail.kind)" -in @((Get-PimManagerPersonOnlyChangeKind), (Get-PimManagerPersonOnlyDefenderKind), (Get-PimManagerSupportAccessAddKind))) } catch { $po = $false }
    if ($po -and "$Role" -ne 'SuperAdmin') { return (& $no 403 'Only a SuperAdmin approves this change: it decides who has a right in PIM Manager, who may approve, who receives an access pass or a notice, or it touches a break-glass account.') }
    if ($Request -and (Test-PimSamePerson -A "$($Request.requestor)" -B $Identity)) { return (& $no 403 'The maker of a request never approves it.') }
    return [pscustomobject]@{ allowed = $true; status = 200; reason = '' }
}

function Get-PimManagerAppNotSavedText {
    # PURE. An approved proposal that was not saved: why, and what to press.
    param([AllowNull()][object]$Commit)
    $why = $(if ($Commit -and $Commit.PSObject.Properties['error']) { "$($Commit.error)".Trim() } else { '' })
    if ($Commit -and $Commit.PSObject.Properties['waits'] -and $Commit.waits) { return "Approved. $why" }
    if ($why.Contains((Get-PimManagerNewYesText)) -or ($Commit -and $Commit.PSObject.Properties['outcomeUnknown'] -and $Commit.outcomeUnknown)) { return $why }   # the yes is used, or may be: pressing again is no help
    return "Approved, but not saved.$(if ($why) { " $why" }) Press Save it now at the proposal to try again."
}

function Get-PimManagerProposalYes {
    # ONE-YES-ONE-CHANGE-1: takes the yes of a proposal BEFORE its action goes to the engine's queue. Of two people who press at the same moment
    # one gets it. -> @{ taken (the request, for Set-PimApprovalRequestUnused); status; error }; an error = nothing was changed.
    param([Parameter(Mandatory)][string]$Id)
    try { $t = Set-PimApprovalRequestExecuted -Id $Id }
    catch { return @{ taken = $null; status = 503; error = 'The yes could not be marked as used just now, so nothing was changed. Try again.' } }
    if (-not $t.ok) { return @{ taken = $null; status = 409; error = "This yes cannot be used any more: it was used or taken back a moment ago. $(Get-PimManagerNewYesText)" } }
    return @{ taken = $t.request; status = 200; error = '' }
}

function Get-PimManagerProposalYesAfterFault {
    # The action did not reach the queue, or that is not known. -Nothing: it is certain that nothing was changed, so the yes is given back.
    # Returns the sentence for the person.
    param([Parameter(Mandatory)][object]$Taken, [bool]$Nothing)
    if ($Nothing -and (Set-PimApprovalRequestUnused -Taken $Taken)) { return 'Nothing was changed.' }
    return "$(if ($Nothing) { 'Nothing was changed' } else { 'It is not known whether the change was made' }), and the yes counts as used. $(Get-PimManagerNewYesText)"
}

function Invoke-PimManagerAppChangeExecute {
    <#
      Runs an APPROVED application proposal through the normal commit path (Invoke-PimManagerCsvPut) as the signed-in
      person, every guard included (-GuardApproval = that person's own SuperAdmin answer to a guard, as in the page). The stored
      changes are applied to the CURRENT rows; a row changed since the proposal = stale (409), nothing saved. Its yes is used once
      (ONE-YES-ONE-CHANGE-1): in the transaction of the save, or before its action goes to the engine's queue. -> @{ status; bodyText }.
    #>
    param([Parameter(Mandatory)][string]$Id, [AllowNull()][object]$GuardApproval)
    $mk = { param($s, $o) [pscustomobject]@{ status = [int]$s; bodyText = (ConvertTo-Json -InputObject $o -Depth 8 -Compress) } }
    $req = @(@(Get-PimApprovalRequests) | Where-Object { "$($_.id)" -eq $Id }) | Select-Object -First 1
    if (-not $req -or -not (Test-PimManagerAppChangeRequest -Request $req)) { return (& $mk 404 @{ ok = $false; error = "no proposed change '$Id'" }) }
    if ("$($req.status)" -ne 'Approved') { return (& $mk 409 @{ ok = $false; error = "the proposed change is $($req.status), not Approved -- nothing was saved.$(if ("$($req.status)" -eq 'Executed') { " $(Get-PimManagerNewYesText)" })" }) }
    if ((Get-Command Test-PimApprovalApprovedFor -ErrorAction SilentlyContinue) -and -not (Test-PimApprovalApprovedFor -Requests @($req) -Action 'authoring' -Target "$($req.target)")) {
        return (& $mk 409 @{ ok = $false; error = 'the approval is too old to be used -- the application proposes again; nothing was saved' })
    }
    $me = Get-PimManagerRole
    $chk = Test-PimManagerAppChangeApprover -Request $req -Identity "$($me.identity)" -Role "$($me.role)" -IsApp ([bool]$script:CurrentRequestApp)
    if (-not $chk.allowed) { return (& $mk $chk.status @{ ok = $false; error = $chk.reason }) }
    if ("$($req.detail.kind)" -eq (Get-PimManagerSupportAccessAddKind)) {
        # an approved support proposal to add a person (Invardia ruling 2026-12-18, S6-2): checked AGAIN now, then the engine action
        # 'support-request' is queued -- the engine verifies the signature, reads the account and checks the session once more
        $p = $req.detail.payload; $rid = "$($p.requestId)".Trim().ToLowerInvariant()
        $rc = Test-PimManagerSupportAccessAddProposal -Request $req
        if (-not $rc.ok) {
            try { Write-PimManagerAuditEvent -Action 'api.app.change.executed' -Target 'ManagerAccess' -Result 'denied' -After ([ordered]@{ id = $Id; maker = "$($req.requestor)"; approver = "$($me.identity)"; ticket = "$($req.ticket)"; requestId = $rid; code = $rc.code; reason = $rc.reason }) } catch { }
            return (& $mk $rc.status @{ ok = $false; code = $rc.code; error = "$($rc.reason): nothing was changed" })
        }
        $qp = [pscustomobject][ordered]@{ type = 'support-request'; requestId = $rid; signinAppId = (Get-PimManagerSigninAppId); approvedBy = "$($me.identity)"; proposalId = $Id }
        $yes = Get-PimManagerProposalYes -Id $Id
        if ($yes.error) { return (& $mk $yes.status @{ ok = $false; error = $yes.error }) }
        # SUPPORT-APPROVED-VERIFIED-1: when it was approved -- the engine's 24 hours count from here, not from the end of the signed request
        try { Save-PimSupportChangeEvidence -ConnectionString "$script:PimSqlCs" -CommitId (Get-PimSupportApprovedCommitId -RequestId $rid) -Evidence (New-PimSupportChangeApprovalEvidence -RequestId $rid -ApproverObjectId "$($me.objectId)") }
        catch { return (& $mk 500 @{ ok = $false; error = "The approval could not be recorded ($(("$($_.Exception.Message)" -split "`n")[0])). $(Get-PimManagerProposalYesAfterFault -Taken $yes.taken -Nothing $true)" }) }
        $qa = $null
        try { $qa = Add-PimManagerCommittedAction -Entity 'PIM-Action-SupportRequest' -Key "support-request|$rid" -Payload $qp -By "$($me.identity)" -Justification "support ticket $($req.ticket), approved proposal ${Id}: add $($p.principal) as $($p.role)" }
        catch { return (& $mk 500 @{ ok = $false; error = "The engine action could not be queued ($((("$($_.Exception.Message)") -split "`n")[0])). $(Get-PimManagerProposalYesAfterFault -Taken $yes.taken -Nothing ([bool]$_.Exception.Data['PimNothingQueued']))" }) }
        try { Write-PimManagerAuditEvent -Action 'api.app.change.executed' -Target 'ManagerAccess' -Result 'ok' -After ([ordered]@{ id = $Id; maker = "$($req.requestor)"; approver = "$($me.identity)"; ticket = "$($req.ticket)"; requestId = $rid; principal = "$($p.principal)"; role = "$($p.role)"; queueId = "$($qa.id)" }) } catch { }
        $resA = @{ ok = $true; queued = $true; queueId = "$($qa.id)"; note = 'approved: the engine adds the person at its next run, within about 5 minutes, after it has checked the support session again' }
        return (& $mk 202 $resA)
    }
    # SUPPORT-APPROVED-VERIFIED-1: every other change support asked for names the signed request it came from; the engine verifies that one
    $supRid = ''
    if ($req.detail.support -eq $true) {
        $supRid = "$($req.detail.requestId)".Trim().ToLowerInvariant()
        if ($supRid -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') { return (& $mk 409 @{ ok = $false; gate = 'support-request'; error = 'This change was asked for before PIM Manager was updated, so its signature cannot be checked. Nothing was changed. Ask Invardia support to send it again.' }) }
        if (-not (Test-PimGuidText "$($me.objectId)")) { return (& $mk 409 @{ ok = $false; gate = 'support-request'; error = 'Your account id is not known in this sign-in, so your approval cannot be recorded. Nothing was changed. Sign out, sign in again and approve it once more.' }) }
    }
    if ("$($req.detail.kind)" -in @('support-defender-role', (Get-PimManagerPersonOnlyDefenderKind))) {
        if (-not $supRid) { return (& $mk 409 @{ ok = $false; gate = 'support-request'; error = 'This change names no signed request from Invardia. Nothing was changed. Ask Invardia support to send it again.' }) }
        $yes = Get-PimManagerProposalYes -Id $Id
        if ($yes.error) { return (& $mk $yes.status @{ ok = $false; error = $yes.error }) }
        try {
            Save-PimSupportChangeEvidence -ConnectionString "$script:PimSqlCs" -CommitId (Get-PimSupportApprovedCommitId -RequestId $supRid) -Evidence (New-PimSupportChangeApprovalEvidence -RequestId $supRid -ApproverObjectId "$($me.objectId)")
            $req.detail.payload | Add-Member -NotePropertyName requestId -NotePropertyValue $supRid -Force
        } catch { return (& $mk 500 @{ ok = $false; error = "The approval could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0])). $(Get-PimManagerProposalYesAfterFault -Taken $yes.taken -Nothing $true)" }) }
        # an approved Support proposal to create a Defender XDR role: the ENGINE action is queued now (its own identity)
        $qd = Add-PimManagerDefenderRoleCreateAction -Payload $req.detail.payload
        if (-not $qd.ok) { return (& $mk 500 @{ ok = $false; error = "The engine action could not be queued ($($qd.reason)). $(Get-PimManagerProposalYesAfterFault -Taken $yes.taken -Nothing ([bool]$qd.nothing))" }) }
        try { Write-PimManagerAuditEvent -Action 'api.app.change.executed' -Target 'DefenderXdrRoles' -Result 'ok' -After ([ordered]@{ id = $Id; maker = "$($req.requestor)"; approver = "$($me.identity)"; ticket = "$($req.ticket)"; queueId = "$($qd.id)" }) } catch { }
        $res202 = @{ ok = $true; queued = $true; queueId = "$($qd.id)"; note = 'approved: the engine creates the role now' }
        return (& $mk 202 $res202)
    }
    $base = "$($req.detail.base)"
    $spec = Get-PimCsvSpec -BaseName $base
    if (-not $spec -or (Get-PimManagerAppEntityTier -Entity $base).tier -ge 3) { return (& $mk 409 @{ ok = $false; error = "$base is not an entity a proposed change applies to" }) }
    $cur = @(Get-PimSqlRows -ConnectionString $script:PimSqlCs -Entity $base)
    $m = Merge-PimManagerAppRowChanges -Current $cur -Changes @($req.detail.changes) -KeyOf (Get-PimManagerAppRowKeyOf -Base $base)
    if (-not $m.ok) { return (& $mk 409 @{ ok = $false; gate = 'stale'; stale = @($m.stale); error = "rows of $base changed since the change was proposed ($(@($m.stale) -join ', ')) -- nothing was saved; the application proposes again" }) }
    # no clientCommitId: a held commit (409) must be retryable; a second apply is stale by construction (Merge-PimManagerAppRowChanges)
    $body = [pscustomobject]@{ rows = @($m.rows); baseRowsHash = (Get-PimRowsHash -Rows $cur)
                               justification = "approved proposal $Id from $($req.requestor): $($req.justification)"; ticket = "$($req.ticket)" }
    if ($null -ne $GuardApproval) { $body | Add-Member -NotePropertyName guardApproval -NotePropertyValue $GuardApproval }
    $cap = New-PimManagerResponseCapture
    $st = 500
    $script:CurrentApprovedSupportRequest = $supRid; $script:CurrentApprovedSupportBy = "$($me.objectId)"; $script:CurrentAppProposalId = $Id
    try { $st = Invoke-PimManagerCsvPut -base $base -spec $spec -resp $cap -PutBody $body } catch { Write-JsonResponse -Response $cap -Status 500 -Body @{ ok = $false; error = "$($_.Exception.Message)" }; $st = 500 }
    finally { $script:CurrentApprovedSupportRequest = ''; $script:CurrentApprovedSupportBy = ''; $script:CurrentAppProposalId = '' }
    $txt = [System.Text.Encoding]::UTF8.GetString($cap.OutputStream.ToArray())
    try { Write-PimManagerAuditEvent -Action 'api.app.change.executed' -Target $base -Result $(if ([int]$st -eq 200) { 'ok' } elseif ([int]$st -in @(202, 409)) { 'held' } else { 'denied' }) -After ([ordered]@{ id = $Id; maker = "$($req.requestor)"; makerApp = $req.detail.maker; approver = "$($me.identity)"; status = [int]$st }) } catch { }
    return [pscustomobject]@{ status = [int]$st; bodyText = $txt }
}

# ---- SUPPORT-FIX-API-1 + SUPPORT-DIRECT-GRANT-1: the Support role ------------------------------------------------------
function Get-PimManagerSupportLedgerName { 'SupportChangeLedger' }

function Get-PimManagerSupportFixMode {
    # SUPPORT-FIX-APPROVE-1 (owner 2026-11-24 via Invardia, "Customer approves first"): pim.Settings SupportFixMode =
    # 'approve' (DEFAULT) | 'auto'. Only a value a SuperAdmin explicitly saved as 'auto' applies fixes directly; a value never
    # set (every install that never chose) is 'approve'. Person only (tier 3: "who may act without approval"). An unreadable
    # value is 'approve' (fail closed: a person decides). Was: unset = 'auto' (owner 2026-11-16).
    try {
        $v = Get-PimManagerSetting -Name 'SupportFixMode'
        if ($null -eq $v) { return 'approve' }
        $s = if ($v -is [string]) { $v } elseif ($v.PSObject.Properties['mode']) { "$($v.mode)" } else { "$v" }
        $s = "$s".Trim().Trim('"').ToLowerInvariant()
        if ($s -eq 'auto') { return 'auto' }
        return 'approve'
    } catch { return 'approve' }
}

function Get-PimManagerSupportLedger {
    # THROWS when it is not read: the ledger says what was done already and how much this hour, and every change writes it back.
    $ledger = @()
    try { $lv = Get-PimManagerSetting -Name (Get-PimManagerSupportLedgerName) }
    catch { throw "The list of changes support made could not be read just now. Nothing was changed. Try again in a few minutes. ($($_.Exception.Message))" }
    try { if ($lv) { $tmp = if ($lv -is [string]) { $lv | ConvertFrom-Json } else { $lv }; $ledger = @($tmp) } } catch { $ledger = @() }
    return @($ledger | Where-Object { $_ })
}

function Get-PimManagerSupportRemovedRows {
    # The assignments that support itself removed in the last 24 hours: @( { atUtc; id; <the columns that matter> } ). $null = the
    # record cannot be read (then every added assignment waits for a person). THROWS never.
    try {
        $v = Get-PimManagerSetting -Name 'SupportRemovedRows'; if (-not $v) { return , @() }
        $list = if ($v -is [string]) { $v | ConvertFrom-Json } else { $v }; $now = [datetime]::UtcNow
        return , @(@($list) | Where-Object { $_ } | Where-Object { $t = ConvertTo-PimManagerApiAppUtcText $_.atUtc; -not $t -or ($now - [datetime]::Parse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()).TotalHours -lt 24 })
    } catch { return $null }
}

function Add-PimManagerSupportRemovedRows {
    # Recorded BEFORE the removal is saved: without the record a second request could add the same assignment back with more. THROWS
    # when it cannot be written.
    param([Parameter(Mandatory)][string]$Base, [object[]]$Rows = @(), [hashtable]$UpnOf = @{})
    $old = Get-PimManagerSupportRemovedRows; if ($null -eq $old) { throw 'the record of removed assignments cannot be read' }
    $cols = @('GroupTag', 'RoleDefinitionName', 'AdministrativeUnitTag', 'AzScope', 'AzScopePermission', 'AssignmentType', 'NumOfDaysWhenExpire', 'Permanent', 'AutoExtend', 'ApproverUpns', 'Approvers', 'PolicyTemplate')
    $new = @(foreach ($r in @($Rows | Where-Object { $_ })) { $o = [ordered]@{ atUtc = [datetime]::UtcNow.ToString('o'); id = (Get-PimManagerAppAssignmentId -Entity $Base -Row $r -UpnOf $UpnOf) }; foreach ($c in $cols) { $o[$c] = (Get-PimManagerAppRowField $r $c) }; [pscustomobject]$o })
    Set-PimManagerSetting -Name 'SupportRemovedRows' -Value (ConvertTo-Json -InputObject @(@($old) + $new) -Depth 4 -Compress)
}

function Add-PimManagerSupportLedgerEntry {
    # The Support role's ledger: the hourly rate (tier-2 rows) and the idempotency keys (ticket + fix), kept 30 days.
    param([object[]]$Ledger = @(), [int]$Rows = 0, [int]$Tier = 2, [string]$Ticket = '', [string]$Base = '', [string]$Key = '')
    $now = [datetime]::UtcNow
    $keep = @(@($Ledger) | Where-Object { $_ -and "$(ConvertTo-PimManagerApiAppUtcText $_.atUtc)" -and ([datetime]::Parse((ConvertTo-PimManagerApiAppUtcText $_.atUtc), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() -gt $now.AddDays(-30)) })
    $keep += [pscustomobject]@{ atUtc = $now.ToString('o'); rows = $Rows; tier = $Tier; ticket = $Ticket; base = $Base; key = $Key }
    try { Set-PimManagerSetting -Name (Get-PimManagerSupportLedgerName) -Value (ConvertTo-Json -InputObject @($keep) -Depth 4 -Compress) } catch { Write-Warning "[support] the ledger was not written: $($_.Exception.Message)" }
}

function Send-PimManagerSupportChangeMail {
    <#
      SUPPORT-DIRECT-GRANT-1 (a): every Support change is mailed to the install's alert recipients -- ONE queued notify request
      ('alert-notice', the engine sends it). A compensating control: no event switch or per-person opt-out applies. Never throws.
      A change that WAITS for approval is mailed by the engine instead, also to the SuperAdmins (Get-PimManagerSupportProposalMail).
    #>
    param([string]$Base, [string]$Ticket, [string[]]$Lines = @(), [int]$Count = 0, [string]$Mode = '')
    try {
        $cfg = Get-PimAlertingConfig
        $rc = @(@($cfg.recipients) | Where-Object { "$_".Trim() })
        if (-not $rc.Count) { return [pscustomobject]@{ queued = $false; recipients = 0; reason = 'no alert recipients are configured (Settings > Alerting) -- the change is in the audit trail' } }
        $tc = try { Get-PimManagerTenantContext } catch { @{ tenantName = '' } }
        $tokens = @{
            AlertTitle = "Invardia support changed $Base (ticket $Ticket)"
            AlertEvent = 'support-change'; AlertDetail = (@($Lines) -join "`n"); AlertTab = 'audit'
            TenantName = "$($tc.tenantName)"; Instance = "$($script:PimInstanceName)"
            AlertHeadline = "Invardia support made the change asked for on support ticket $Ticket."
            AlertAction = 'Open PIM Manager > Audit to see every row that changed. Reply to the support ticket if this change was not asked for.'
            WhenUtc = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
            AlertWho = 'Invardia support'; AlertStatus = 'Changed'
            AlertProblem = "$Count row(s) of $Base ($Mode) on ticket $Ticket"; AlertTodo = 'Nothing, if you asked for it.'; AlertFindings = @()
        }
        $q = Add-PimManagerNotifyRequest -MailType 'alert-notice' -Tokens $tokens -Recipients $rc -Event 'support-change'
        return [pscustomobject]@{ queued = [bool]$q.queued; recipients = $rc.Count; reason = "$($q.reason)" }
    } catch { return [pscustomobject]@{ queued = $false; recipients = 0; reason = "$($_.Exception.Message)" } }
}

function Get-PimManagerSupportNoSuperAdminMailText { <# PURE. LITERAL. #> return 'No SuperAdmin has a mail address in PIM Manager, so no SuperAdmin got a mail about this request.' }

function Get-PimManagerSupportProposalMail {
    <#
      Who the engine mails about a waiting support proposal (Invoke-PimSupportProposalMail, at its next run): the SuperAdmins and
      the alert recipients. -> @{ queued; recipients; superAdmins; reason }; no SuperAdmin with a mail address is said in reason
      -- it is the answer support gets. Never throws.
    #>
    try {
        $to = Get-PimSupportProposalRecipients -SuperAdmins @(Get-PimPendingReminderSuperAdmins) -AlertRecipients @((Get-PimAlertingConfig).recipients)
        return [pscustomobject]@{ queued = [bool]@($to.all).Count; recipients = @($to.all).Count; superAdmins = @($to.superAdmins).Count
            reason = $(if (@($to.superAdmins).Count) { '' } else { Get-PimManagerSupportNoSuperAdminMailText }) }
    } catch { return [pscustomobject]@{ queued = $false; recipients = 0; superAdmins = 0; reason = "the mail recipients could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function New-PimManagerSupportProposal {
    <#
      SupportFixMode = approve, or a change only a person decides (-PersonOnly, in every mode): the Support call lands in the
      approval queue as a proposal (maker = the Support app, the ticket on it); an Admin / SuperAdmin person of this install
      approves, a -PersonOnly one a SuperAdmin only (POST /api/app-proposals/decide). The engine mails the SuperAdmins at its next
      run, several proposals in one mail. The same request again while it still waits is the SAME proposal (its id): no second
      one, no second mail.
    #>
    param([Parameter(Mandatory)][string]$Base, [Parameter(Mandatory)][object]$Detail, [Parameter(Mandatory)][string]$Ticket, [string]$Reason = '', [string[]]$Lines = @(), [int]$Count = 0, [string]$Mode = '', [string]$PersonOnly = '', [string]$Line = '', [Parameter(Mandatory)]$Response)
    $actor = Get-PimManagerAppActor
    $mail = Get-PimManagerSupportProposalMail
    $answer = {
        param($r, $m)
        $ab = [ordered]@{ ok = $true; queued = $true; id = "$($r.id)"; ticket = $Ticket; adminMail = $m; personOnly = [bool]$PersonOnly
            note = $(if ($PersonOnly) { "$PersonOnly Waits for approval at the customer: a SuperAdmin of this install approves or rejects it in PIM Manager. Nothing was changed." } else { 'Waits for approval at the customer: queued for your approval (SupportFixMode = approve), an Admin or SuperAdmin of this install approves it in PIM Manager. Nothing was changed.' }) }
        if ($Line) { $ab['result'] = 'proposed'; $ab['line'] = $Line }   # SUPPORT-ADD-PERSON-1: the intake SUPPORT-CHANGE line of a proposal
        Write-JsonResponse -Response $Response -Status 202 -Body $ab
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $print = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(("$Ticket|$Base|$([bool]$PersonOnly)|" + (@($Lines) -join "`n") + '|' + (ConvertTo-Json -InputObject $(if ($Detail.Contains('changes')) { @($Detail['changes']) } else { $Detail['payload'] }) -Depth 8 -Compress))))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    $open = @(@(Get-PimApprovalRequests) | Where-Object { $_ -and "$($_.status)" -eq 'Pending' -and (Test-PimManagerAppChangeRequest -Request $_) -and "$($_.detail.fingerprint)" -ceq $print -and "$($_.detail.requestId)".Trim() } |
        Where-Object { -not ((Get-Command Test-PimApprovalRequestExpired -ErrorAction SilentlyContinue) -and (Test-PimApprovalRequestExpired -Request $_)) }) | Select-Object -First 1
    if ($open) { & $answer $open $mail; return 202 }
    $Detail['fingerprint'] = $print
    if ($PersonOnly -and "$($Detail['kind'])" -eq 'app-commit') { $Detail['kind'] = (Get-PimManagerPersonOnlyChangeKind); $Detail['personOnly'] = $true }
    if ($PersonOnly -and "$($Detail['kind'])" -eq 'support-defender-role') { $Detail['kind'] = (Get-PimManagerPersonOnlyDefenderKind); $Detail['personOnly'] = $true }
    # SUPPORT-APPROVED-VERIFIED-1: the signed request is kept NOW, as it arrived. Whoever approves the proposal, the engine verifies this one before it acts.
    try {
        if (-not "$script:CurrentSupportRequestId".Trim() -or $null -eq $script:CurrentSupportEvidence) { throw 'the signed request is not at hand' }
        # 'add a person' kept it already, before its audit row
        if ("$($Detail.payload.requestId)" -ine $script:CurrentSupportRequestId) {
            Save-PimSupportChangeEvidence -ConnectionString "$script:PimSqlCs" -CommitId (Get-PimSupportActionCommitId -RequestId $script:CurrentSupportRequestId) -Evidence $script:CurrentSupportEvidence
        }
        $Detail['requestId'] = $script:CurrentSupportRequestId
    } catch {
        $kw = (("$($_.Exception.Message)") -split "`n")[0]
        Write-PimManagerAuditEvent -Action 'support.change.queued' -Target $Base -After ([ordered]@{ app = $actor; ticket = $Ticket; reason = "the signed request could not be kept: $kw" }) -Result 'denied'
        Write-JsonResponse -Response $Response -Status 500 -Body @{ ok = $false; error = "The signed request could not be kept ($kw). Nothing was proposed or changed." }; return 500
    }
    $rec = Add-PimApprovalRequest -Requestor "app:$($actor.appId)" -Action 'authoring' -Target ("support-change:{0}:{1}" -f $Base, [guid]::NewGuid().ToString('N').Substring(0, 12)) -Justification "support ticket $Ticket -- $Reason" -Ticket $Ticket -Detail $Detail
    Write-PimManagerAuditEvent -Action 'support.change.queued' -Target $Base -After ([ordered]@{ app = $actor; ticket = $Ticket; id = "$($rec.id)"; mode = $Mode; rows = $Count; items = @($Lines); fixMode = (Get-PimManagerSupportFixMode); personOnly = [bool]$PersonOnly; mailTo = $mail.recipients; mailSuperAdmins = $mail.superAdmins }) -Result 'ok'
    & $answer $rec $mail
    return 202
}

function Get-PimManagerSupportConfig {
    # The whole stored configuration that a support change is judged by: @{ entity = rows }. The lists support may change AND every
    # list the engine gives access from (Get-PimManagerAppReachLists), also one that support cannot change. THROWS when unreadable.
    $ents = @(@((Get-PimManagerAppEntityTierMap).Keys) + @((Get-PimManagerAppReachLists).Keys) | ForEach-Object { "$_" } | Select-Object -Unique); $cfg = @{}
    if (Get-Command Get-PimManagerEntityRowsBulk -ErrorAction SilentlyContinue) { $cfg = Get-PimManagerEntityRowsBulk -Entities $ents } else { foreach ($e in $ents) { $cfg[$e] = @(Get-PimSqlRows -ConnectionString $script:PimSqlCs -Entity $e) } }
    return $cfg
}

function Get-PimManagerSupportBreakGlass {
    # What belongs to the break-glass accounts (Get-PimManagerAppBreakGlassScope) in -Config; -Rows = the rows the change is about.
    # $null = it could not be read: the caller counts every change as break-glass.
    param([AllowNull()][hashtable]$Config, [object[]]$Rows = @())
    $bg = $null   # unreadable = every change counts as break-glass
    try {
        if (-not $Config) { throw 'the configuration could not be read' }
        $rowsOf = { param($e) @($Config[$e]) }
        $bgIds = @(Get-PimBreakGlassIdentifiers)
        $bgRows = @{}; foreach ($e in 'Account-Definitions-Admins', 'PIM-Assignments-Admins', 'PIM-Assignments-Groups') { $bgRows[$e] = @(& $rowsOf $e) }
        $dir = @()
        $guids = @($bgIds | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-' })
        if ($guids.Count) {   # only then: the object ids PIM knows (pim.DirectoryPrincipal, filled by the engine) -- one SQL read, no Graph call
            $upns = @(@($bgRows['Account-Definitions-Admins']) + @($bgRows['PIM-Assignments-Admins']) + @($Rows) | Where-Object { $_ } |
                ForEach-Object { Get-PimManagerAppRowField $_ 'UserPrincipalName'; Get-PimManagerAppRowField $_ 'Username' } | Where-Object { $_ -match '@' })
            try { $dir = @(Get-PimDirectoryUserIds -ConnectionString $script:PimSqlCs -Ids $guids -Upns $upns) } catch { $dir = @() }   # unreadable = no id is known
        }
        $bg = Get-PimManagerAppBreakGlassScope -Identifiers $bgIds -Admins $bgRows['Account-Definitions-Admins'] -AdminAssignments $bgRows['PIM-Assignments-Admins'] -Nestings $bgRows['PIM-Assignments-Groups'] -Directory $dir -Definitions @(Get-PimManagerAppGroupDefinitionEntities | ForEach-Object { $Config[$_] } | ForEach-Object { $_ })
    } catch { $bg = $null }
    return $bg
}

function Invoke-PimManagerSupportCommit {
    <#
      The Support role's write: -AfterRows of -Base through the normal commit path (Invoke-PimManagerCsvPut) with the Support app
      ranked Admin for THIS commit only (never SuperAdmin: a guard holds a mass / weakening change for a SuperAdmin). Tier 3 is
      refused; the same ticket + fix again = "already applied" (nothing written); SupportFixMode = approve = a proposal in the
      queue; a tier-2 change counts against the hourly rate limit (over it = held); a saved change is mailed and audited.
    #>
    param([Parameter(Mandatory)][string]$Base, [object[]]$AfterRows = @(), [object[]]$Current = @(), [Parameter(Mandatory)][string]$Ticket, [string]$Reason = '',
          [string]$Mode = 'change', [string]$FixId = '', [string]$IdemKey = '', [Parameter(Mandatory)]$Response)
    $actor = Get-PimManagerAppActor
    $spec = Get-PimCsvSpec -BaseName $Base
    $tier = (Get-PimManagerAppEntityTier -Entity $Base).tier
    if (-not $spec -or $tier -ge 3) { Write-JsonResponse -Response $Response -Status 403 -Body @{ ok = $false; error = "$Base is person only -- support cannot change it." }; return 403 }
    $ledger = @(Get-PimManagerSupportLedger)
    if ($IdemKey -and @($ledger | Where-Object { "$($_.key)" -ceq $IdemKey }).Count) {
        Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; alreadyApplied = $true; ticket = $Ticket; note = 'already applied -- nothing was written' }); return 200
    }
    $ch = Get-PimManagerAppRowChanges -Before $Current -After $AfterRows -KeyOf (Get-PimManagerAppRowKeyOf -Base $Base)
    if (-not $ch.ok) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "$($ch.reason)" }; return 400 }
    $n = @($ch.changes).Count
    if (-not $n) { Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; alreadyApplied = $true; ticket = $Ticket; note = 'already applied -- the rows are already as asked; nothing was written' }); return 200 }
    if ($n -gt 200) { Write-JsonResponse -Response $Response -Status 413 -Body @{ ok = $false; error = 'at most 200 changed rows per request. Nothing was changed.' }; return 413 }   # the limit of an application's own proposal
    # who has a right in PIM Manager, who may approve, who receives an access pass, who is told that a role was used, and
    # everything about a break-glass account: a person decides. Such a change is never saved here, whatever SupportFixMode says -- it waits as a proposal that only a SuperAdmin approves.
    $pMap = $null; $pDef = $null
    try { $pMap = ConvertTo-PimPolicyTemplateMap -Value (Get-PimManagerSetting -Name 'PolicyTemplates'); $pDef = Get-PimPolicyTemplateTypeDefaults -Setting (Get-PimManagerSetting -Name 'PolicyTemplateDefaults') -Map $pMap } catch { $pMap = $null; $pDef = $null }   # unreadable = judged as less strict
    # the whole configuration as it is NOW and as it would be
    $cfg = $null; $cfgAfter = $null
    try {
        $cfg = Get-PimManagerSupportConfig
        $cfg[$Base] = @($Current); $cfgAfter = @{}; foreach ($e in @($cfg.Keys)) { $cfgAfter[$e] = $cfg[$e] }; $cfgAfter[$Base] = @($AfterRows)
    } catch { $cfg = $null; $cfgAfter = $null }   # unreadable = a person decides
    if ($cfgAfter) {
        $dupName = Get-PimManagerAppDuplicateGroup -Entity $Base -Changes @($ch.changes) -After $cfgAfter
        if ($dupName) {
            Write-PimManagerAuditEvent -Action 'support.change' -Target $Base -After ([ordered]@{ app = $actor; ticket = $Ticket; reason = $dupName; gate = 'duplicate-group' }) -Result 'denied'
            Write-JsonResponse -Response $Response -Status 409 -Body ([ordered]@{ ok = $false; gate = 'duplicate-group'; error = "Refused: $dupName. Nothing was changed." }); return 409
        }
    }
    $bg = Get-PimManagerSupportBreakGlass -Config $cfg -Rows @($ch.changes | ForEach-Object { $_.before; $_.row })   # $null = unreadable = every change counts as break-glass
    $po = Test-PimManagerAppSupportFieldChange -Entity $Base -Changes @($ch.changes) -PolicyMap $pMap -PolicyDefaults $pDef -BreakGlass $bg -Rows @($Current)
    if ($po.ok) { $po = Test-PimManagerAppSupportShape -Entity $Base -Changes @($ch.changes) }
    # the hourly limit comes before the costly part
    if ($po.ok -and $tier -eq 2 -and (Get-PimManagerSupportFixMode) -ne 'approve') {
        $rate = Test-PimManagerAppSupportRate -Ledger $ledger -Rows $n
        if (-not $rate.allowed) {
            Write-PimManagerAuditEvent -Action 'support.change.held' -Target $Base -After ([ordered]@{ app = $actor; ticket = $Ticket; rows = $n; used = $rate.used; limit = $rate.limit }) -Result 'held'
            Write-JsonResponse -Response $Response -Status 409 -Body ([ordered]@{ ok = $false; gate = 'support-rate-limit'; superAdminRequired = $true; used = $rate.used; limit = $rate.limit; rows = $n
                error = "Held: support may change at most $($rate.limit) access rows per hour on this install ($($rate.used) used). A SuperAdmin makes this change in PIM Manager. Nothing was saved." })
            return 409
        }
    }
    if ($po.ok) {
        # an added assignment is judged like a changed one, and the result of the whole configuration is the net under it
        try {
            $maxDur = 'P365D'; if (Get-Command ConvertTo-PimNormalizedOperationalPolicy -ErrorAction SilentlyContinue) { $maxDur = "$((ConvertTo-PimNormalizedOperationalPolicy -Raw (Get-PimManagerSetting -Name 'OperationalPolicy')).value.expiry.maxEligibilityDuration)" }
            $po = Test-PimManagerAppSupportAddedRow -Entity $Base -Changes @($ch.changes) -Before $cfg -Removed (Get-PimManagerSupportRemovedRows) -CustomerMax $maxDur -PolicyMap $pMap -PolicyDefaults $pDef
            if ($po.ok) { $gain = Get-PimManagerAppReachGain -Before $cfg -After $cfgAfter; if ($gain.field) { $po = @{ ok = $false; field = $gain.field; key = $gain.what; reason = (Get-PimManagerAppSupportPersonOnlyText) + $gain.why } } }
        } catch { $po = @{ ok = $false; field = 'result'; key = ''; reason = (Get-PimManagerAppSupportPersonOnlyText) + ' PIM Manager could not work out who would get what.' } }
    }
    $lines = @(Get-PimManagerAppChangeLines -Changes @($ch.changes) -Base $Base)
    if (-not $po.ok -or (Get-PimManagerSupportFixMode) -eq 'approve') {
        $detail = [ordered]@{ kind = 'app-commit'; base = $Base; changes = @($ch.changes); items = $lines; itemCount = $lines.Count; maker = $actor; tier = $tier; support = $true; ticket = $Ticket; idemKey = $IdemKey; personOnly = (-not $po.ok); personOnlyField = "$($po.field)" }
        return (New-PimManagerSupportProposal -Base $Base -Detail $detail -Ticket $Ticket -Reason $Reason -Lines $lines -Count $n -Mode $Mode -PersonOnly "$($po.reason)" -Response $Response)
    }
    $goneRows = @($ch.changes | Where-Object { "$($_.op)" -eq 'remove' } | ForEach-Object { $_.before })
    if ($Base -like 'PIM-Assignments-*' -and $goneRows.Count) {
        try { Add-PimManagerSupportRemovedRows -Base $Base -Rows $goneRows -UpnOf (Get-PimManagerAppUpnMap -Admins @($cfg['Account-Definitions-Admins'])) } catch { Write-JsonResponse -Response $Response -Status 500 -Body @{ ok = $false; error = "the removal could not be recorded, so nothing was changed: $((("$($_.Exception.Message)") -split "`n")[0])" }; return 500 }
    }
    $body = [pscustomobject]@{ rows = @($AfterRows); baseRowsHash = (Get-PimRowsHash -Rows $Current); justification = "support ticket $Ticket -- $Reason"; ticket = $Ticket }
    $cap = New-PimManagerResponseCapture
    $st = 500
    $script:CurrentRequestApp.supportCommit = $true
    try { $st = Invoke-PimManagerCsvPut -base $Base -spec $spec -resp $cap -PutBody $body }
    catch { Write-JsonResponse -Response $cap -Status 500 -Body @{ ok = $false; error = "$($_.Exception.Message)" }; $st = 500 }
    finally { $script:CurrentRequestApp.supportCommit = $false }
    $txt = [System.Text.Encoding]::UTF8.GetString($cap.OutputStream.ToArray())
    $saved = ([int]$st -eq 200)
    $mail = $null
    if ($saved) {
        Add-PimManagerSupportLedgerEntry -Ledger $ledger -Rows $n -Tier $tier -Ticket $Ticket -Base $Base -Key $IdemKey
        $mail = Send-PimManagerSupportChangeMail -Base $Base -Ticket $Ticket -Lines $lines -Count $n -Mode $Mode
    }
    try { Write-PimManagerAuditEvent -Action 'support.change' -Target $Base -Result $(if ($saved) { 'ok' } elseif ([int]$st -in @(202, 409)) { 'held' } else { 'denied' }) -After ([ordered]@{ app = $actor; ticket = $Ticket; reason = $Reason; mode = $Mode; fixId = $FixId; tier = $tier; rows = $n; items = $lines; status = [int]$st; mailQueued = $(if ($mail) { [bool]$mail.queued } else { $false }) }) } catch { }
    $out = $null; try { $out = $txt | ConvertFrom-Json } catch { $out = $null }
    if ($null -eq $out) { $out = [pscustomobject]@{ ok = $saved } }
    $out | Add-Member -NotePropertyName ticket -NotePropertyValue $Ticket -Force
    $out | Add-Member -NotePropertyName supportMode -NotePropertyValue $Mode -Force
    if ($mail) { $out | Add-Member -NotePropertyName adminMail -NotePropertyValue $mail -Force }
    Write-JsonResponse -Response $Response -Status ([int]$st) -Body $out
    return [int]$st
}

function Invoke-PimManagerSupportDefenderRole {
    <#
      owner 2026-11-16 "Support creates them on a ticket": the ONE Support exception to "PIM never creates a Defender role" (the
      engine's own runs never do). The role PIM's DEFINITION lists for a DEFENDER-ROLE-MISSING failure -- exactly its name and its
      permissions (Resolve-PimManagerAppDefenderRoleFix) -- is created by the ENGINE identity through ONE queued engine action
      ('defender-role-create', Invoke-PimQueueDefenderRoleCreate), never with the Support app's token. Counted in the hourly limit
      (1 row), mailed, audited; SupportFixMode = approve = a proposal; the same ticket + failure again = "already applied".
    #>
    param([Parameter(Mandatory)][object]$Spec, [Parameter(Mandatory)][string]$Ticket, [string]$Reason = '', [string]$IdemKey = '', [string]$RequestId = '', [Parameter(Mandatory)]$Response)
    $actor = Get-PimManagerAppActor
    $ledger = @(Get-PimManagerSupportLedger)
    if ($IdemKey -and @($ledger | Where-Object { "$($_.key)" -ceq $IdemKey }).Count) {
        Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; alreadyApplied = $true; ticket = $Ticket; note = 'already applied -- nothing was written' }); return 200
    }
    $payload = New-PimManagerDefenderRoleCreatePayload -Name "$($Spec.name)" -Actions @($Spec.actions) -Ticket $Ticket -RequestedBy "app:$($actor.appId)"
    $line = "create Defender XDR role '$($Spec.name)' with [$(@($Spec.actions) -join '; ')]"
    # the role of a break-glass group: a SuperAdmin decides. Judged by every stored row that waits for a role of this name, not by the failure alone.
    $bgWhy = ''
    $cfgD = $null; try { $cfgD = Get-PimManagerSupportConfig } catch { $cfgD = $null }
    $rowsD = @($Spec.row | Where-Object { $_ })
    if ($cfgD) {
        $nameOfTag = @{}; foreach ($r in @(Get-PimManagerAppGroupDefinitionEntities | ForEach-Object { $cfgD[$_] } | ForEach-Object { $_ } | Where-Object { $_ })) { $nameOfTag[(Get-PimManagerAppRowField $r 'GroupTag').ToLowerInvariant()] = Get-PimManagerAppRowField $r 'GroupName' }
        foreach ($r in @(@($cfgD['PIM-Assignments-Workloads']) + @($cfgD['PIM-Assignments-Defender']) | Where-Object { $_ })) {
            $rn = (Get-PimManagerAppRoleName $r) -replace '(?i)\{GroupName\}', "$($nameOfTag[(Get-PimManagerAppRowField $r 'GroupTag').ToLowerInvariant()])".Replace('$', '$$')
            if ($rn -ieq "$($Spec.name)") { $rowsD += $r }
        }
    }
    $bgD = Get-PimManagerSupportBreakGlass -Config $cfgD -Rows $rowsD
    if ($null -eq $bgD -or @($rowsD | Where-Object { Test-PimManagerAppBreakGlassRow -Row $_ -Scope $bgD }).Count) { $bgWhy = (Get-PimManagerAppSupportPersonOnlyText) + ' The role belongs to a break-glass group, or PIM Manager cannot rule that out.' }
    if ($bgWhy -or (Get-PimManagerSupportFixMode) -eq 'approve') {
        $detail = [ordered]@{ kind = 'support-defender-role'; base = 'DefenderXdrRoles'; payload = $payload; items = @($line); itemCount = 1; maker = $actor; tier = 2; support = $true; ticket = $Ticket; idemKey = $IdemKey }
        return (New-PimManagerSupportProposal -Base 'Defender XDR roles' -Detail $detail -Ticket $Ticket -Reason $Reason -Lines @($line) -Count 1 -Mode 'fix create-defender-role' -PersonOnly $bgWhy -Response $Response)
    }
    $rate = Test-PimManagerAppSupportRate -Ledger $ledger -Rows 1
    if (-not $rate.allowed) {
        Write-PimManagerAuditEvent -Action 'support.change.held' -Target 'DefenderXdrRoles' -After ([ordered]@{ app = $actor; ticket = $Ticket; rows = 1; used = $rate.used; limit = $rate.limit }) -Result 'held'
        Write-JsonResponse -Response $Response -Status 409 -Body ([ordered]@{ ok = $false; gate = 'support-rate-limit'; superAdminRequired = $true; used = $rate.used; limit = $rate.limit
            error = "Held: support may change at most $($rate.limit) access rows per hour on this install ($($rate.used) used). Nothing was created." })
        return 409
    }
    # point 6: the engine verifies the signed request itself and works the role out again from it (an approved proposal too: its signed request was kept when it arrived)
    $keptWhy = ''
    try { Save-PimSupportChangeEvidence -ConnectionString "$script:PimSqlCs" -CommitId (Get-PimSupportActionCommitId -RequestId $RequestId) -Evidence $script:CurrentSupportEvidence; $payload['requestId'] = $RequestId } catch { $keptWhy = (("$($_.Exception.Message)") -split "`n")[0] }
    $q = if ($keptWhy) { [pscustomobject]@{ ok = $false; id = ''; reason = "the signed request could not be kept: $keptWhy" } } else { Add-PimManagerDefenderRoleCreateAction -Payload $payload }
    if (-not $q.ok) { Write-JsonResponse -Response $Response -Status 500 -Body @{ ok = $false; error = "the engine action could not be queued: $($q.reason) -- nothing was created" }; return 500 }
    Add-PimManagerSupportLedgerEntry -Ledger $ledger -Rows 1 -Tier 2 -Ticket $Ticket -Base 'DefenderXdrRoles' -Key $IdemKey
    $mail = Send-PimManagerSupportChangeMail -Base 'Defender XDR roles' -Ticket $Ticket -Lines @($line) -Count 1 -Mode 'fix create-defender-role'
    Write-PimManagerAuditEvent -Action 'support.change' -Target 'DefenderXdrRoles' -After ([ordered]@{ app = $actor; ticket = $Ticket; reason = $Reason; mode = 'fix create-defender-role'; fixId = 'create-defender-role'; tier = 2; rows = 1; items = @($line); queueId = "$($q.id)"; mailQueued = [bool]$mail.queued }) -Result 'ok'
    Write-JsonResponse -Response $Response -Status 202 -Body ([ordered]@{ ok = $true; queued = $true; queueId = "$($q.id)"; ticket = $Ticket; role = "$($Spec.name)"; permissions = @($Spec.actions); adminMail = $mail
        note = 'The engine creates the role now (its own identity). If Defender XDR refuses a permission, nothing is created and the refusal is in the queue entry and the audit trail.' })
    return 202
}

function New-PimManagerDefenderRoleCreatePayload {
    # PURE. The engine action's payload: EXACTLY the name and the permissions, the managed-role marker, the ticket.
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string[]]$Actions, [string]$Ticket = '', [string]$RequestedBy = '')
    $marker = if (Get-Command Get-PimDefenderManagedRoleDescription -ErrorAction SilentlyContinue) { Get-PimDefenderManagedRoleDescription } else { 'Managed by PIM4EntraPS: the custom Defender XDR role of the permission group of the same name.' }
    return [ordered]@{ type = 'defender-role-create'; name = "$Name"; actions = @($Actions); description = $marker; ticket = "$Ticket"; requestedBy = "$RequestedBy" }
}

function Add-PimManagerDefenderRoleCreateAction {
    # Queue ONE engine action (pim.ChangeQueue, Kind Action) and start the tick -- the web app writes nothing to Defender itself.
    param([Parameter(Mandatory)][object]$Payload)
    try {
        $by = "$(try { Get-PimManagerActorName } catch { '' })"; if (-not $by.Trim()) { $by = 'Invardia support' }
        $qa = Add-PimManagerCommittedAction -Entity 'PIM-Action-DefenderRoleCreate' -Key ("defender-role-create|{0}" -f "$($Payload.name)".ToLowerInvariant()) -Payload ([pscustomobject]$Payload) -By $by -Justification ("support ticket {0}: create the Defender XDR role '{1}' PIM's definition lists" -f "$($Payload.ticket)", "$($Payload.name)")
        return [pscustomobject]@{ ok = $true; id = "$($qa.id)"; reason = ''; nothing = $false }
    } catch { return [pscustomobject]@{ ok = $false; id = ''; reason = "$(("$($_.Exception.Message)" -split "`n")[0])"; nothing = [bool]$_.Exception.Data['PimNothingQueued'] } }   # nothing: certainly not queued
}

function Test-PimSupportChangeSignedRequest {
    <#
      SUPPORT-CHANGE-SIGNED-1 (owner decision 500b88c4, 2026-12-10) + SECURE-WEB-1 point 2: an APPLICATION caller's change runs
      only on an Invardia-signed request PIM verifies itself -- in every signed-request mode (there is no observe for app
      callers). Gathers this install's facts and calls the verifier (engine/_shared/PIM-SupportChangeSigned.ps1,
      Test-PimSupportChangeRequest): the header, the EXACT body bytes the gate read, this install's product / environment /
      install ids (pim.Settings InvardiaEnvironmentId + InstallId), the support level (the signed state procedure
      [pimsupport].[usp_SupportState], i.e. [pimsupport].[Consent]; Invardia ruling 2026-12-23 -- never pim.Settings) and the nonce store (3.1.92:
      pim.SignedTokenUse, one atomic claim per nonce / requestId -- Request-PimSupportChangeNonceClaim).
      -> @{ ok; code (the fixed code the caller gets); reason (the full reason: the audit row only); requestId; requestedBy;
      ticket; keyId }. Fails closed: no verifier loaded = refused.
    #>
    param([AllowNull()]$Request, [string]$Mode = '', [string]$Action = '', [AllowNull()][System.Collections.IDictionary]$Target = @{}, [string]$BodyTicket = '',
          [switch]$HeaderOnly)   # -HeaderOnly: only "is a signed request present" (the route asks it before the body is read)
    $hdr = ''
    try { if ($null -ne $Request -and $null -ne $Request.Headers) { $hdr = "$($Request.Headers['X-Invardia-Signed-Request'])".Trim() } } catch { $hdr = '' }
    if (-not $hdr) {
        return @{ ok = $false; code = 'signed-request-required'; reason = "support $Mode refused: no X-Invardia-Signed-Request -- an application change runs only on an Invardia-signed request; nothing was queued" }
    }
    if ($HeaderOnly) { return @{ ok = $true; code = ''; reason = '' } }
    if (-not (Get-Command Test-PimSupportChangeRequest -ErrorAction SilentlyContinue)) {
        return @{ ok = $false; code = 'signed-request-unverifiable'; reason = "support $Mode refused: the signed-request verifier is not loaded (fails closed); nothing was queued" }
    }
    $sv = { param($n) $v = $null; try { $v = Get-PimManagerSetting -Name $n } catch { $v = $null }; $v }
    # the support level from the signed state procedure ([pimsupport].[Consent], written only by the owner-level support step) --
    # never pim.Settings SupportConsentState (the runtime identities can write it); not readable = not known = refused 'consent'
    $lvl = Get-PimSupportChangeStateLevel -State (Read-PimSupportChangeState -ConnectionString "$script:PimSqlCs")
    $inst = @{ product = (Get-PimSupportChangeProduct); environmentId = "$(& $sv 'InvardiaEnvironmentId')".Trim(); installId = "$(& $sv 'InstallId')".Trim() }
    $bytes = if ($script:CurrentRequestAppBodyBytes -is [byte[]]) { [byte[]]$script:CurrentRequestAppBodyBytes } else { [byte[]]@() }
    # the nonce + requestId are claimed in ONE SQL statement each (pim.SignedTokenUse, primary key) --
    # never a read-modify-write of a pim.Settings list (two replicas could both have "claimed" it). A store that cannot take
    # it throws -> the verifier refuses 'replay' (fails closed).
    $claim = {
        param($nonce, $requestId, $expiresAtUtc)
        return [bool](Request-PimSupportChangeNonceClaim -ConnectionString "$script:PimSqlCs" -Nonce $nonce -RequestId $requestId -ExpiresAtUtc $expiresAtUtc)
    }
    $v = Test-PimSupportChangeRequest -Header $hdr -BodyBytes $bytes -Action $Action -Target $Target -Install $inst -ConsentLevel $lvl -BodyTicket $BodyTicket -ClaimNonce $claim
    return $v
}

function Invoke-PimManagerSupportSetting {
    <#
      SUPPORT-SETTABLE-1 (owner decision 371072cf, 2026-12-08). Called by the Support route AFTER the signed request verified
      (SUPPORT-CHANGE-SIGNED-1: action setting, target name = -Name; the customer's level troubleshoot or above). Then, in order
      (the first failure answers, nothing is written):
        1. -Name on the closed code-literal list (Get-PimManagerAppSupportSettableList) -- anything else 403, even when signed;
        2. a support session open NOW (the updater's record) -- else 403;
        3. SupportFixMode = auto -- 'approve' (the default) holds it for a person (409; settings have no proposal queue);
        4. the value inside the setting's rule (tightening only; AdminDomain a verified domain of this tenant);
      then the request goes to the ENGINE (SUPPORT-CHANGE-SIGNED-1 point 6), which verifies the signature itself, stores the same
      shape the person's route writes, audits it (support.setting.applied) and mails the alert recipients.
    #>
    param([Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Value, [Parameter(Mandatory)][string]$Ticket, [string]$Reason = '',
          [AllowNull()][object]$Signed, [Parameter(Mandatory)]$Response)
    $actor = Get-PimManagerAppActor
    $deny = {
        param([int]$st, [string]$why, [string]$gate)
        try { $null = Write-PimManagerAuditEvent -Action 'support.setting' -Target $Name -After ([ordered]@{ app = $actor; ticket = $Ticket; reason = $why; gate = $gate; requestId = "$(if ($Signed) { $Signed.requestId })" }) -Result $(if ($st -eq 409) { 'held' } else { 'denied' }) } catch { }
        $null = Write-JsonResponse -Response $Response -Status $st -Body ([ordered]@{ ok = $false; gate = $gate; error = "$why. Nothing was changed." })
        return $st
    }
    $list = Get-PimManagerAppSupportSettableList
    if (-not $list.Contains($Name)) { return (& $deny 403 "'$Name' is not a setting support may change -- a person of this install changes it" 'not-settable') }
    $sess = Test-PimManagerAppSupportSessionOpen -Record (Get-PimManagerSetting -Name 'SupportConsentState')
    if (-not $sess.open) { return (& $deny 403 "Support may change this setting only inside an open support session ($($sess.reason))" 'support-session') }
    if ((Get-PimManagerSupportFixMode) -ne 'auto') { return (& $deny 409 "This install has Invardia support changes approved by a person (SupportFixMode approve) -- an Admin or SuperAdmin makes this setting change in PIM Manager" 'support-fix-mode') }
    $cur = $null
    if ($Name -eq 'PendingSecondApprover') { $cur = "$(Get-PimManagerSetting -Name 'PendingSecondApprover')".Trim() }
    $chk = Test-PimManagerAppSupportSettable -Name $Name -Value $Value -Current $cur
    if (-not $chk.ok) { return (& $deny ([int]$chk.status) "$($chk.reason)" 'support-settable') }
    if ($Name -eq 'AdminDomain' -and "$($chk.value)") {
        $doms = Get-PimManagerTenantDomains
        if (-not $doms.known) { return (& $deny 409 "This tenant's verified domains could not be read, so '$($chk.value)' cannot be checked" 'admin-domain') }
        if (-not (@($doms.domains) | Where-Object { "$($_.id)" -ieq "$($chk.value)" })) { return (& $deny 400 "'$($chk.value)' is not a verified domain of this tenant" 'admin-domain') }
    }
    # SUPPORT-CHANGE-SIGNED-1 point 6: the ENGINE verifies the signed request itself and sets it (Invoke-PimQueueSupportRequest)
    $q = Add-PimManagerSupportRequestAction -Signed $Signed -Ticket $Ticket -What "set $Name"
    if (-not $q.ok) { return (& $deny 500 "The setting was not sent to the engine ($($q.reason))" 'queue') }
    Write-PimManagerAuditEvent -Action 'support.setting' -Target $Name -After ([ordered]@{ app = $actor; ticket = $Ticket; reason = $Reason; value = $chk.value; tier = 3; settable = 'on the list of settings support may change'
        session = "open until $($sess.untilUtc)"; requestId = "$(if ($Signed) { $Signed.requestId })"; requestedBy = "$(if ($Signed) { $Signed.requestedBy })"; queueId = $q.id }) -Result 'ok'
    Write-JsonResponse -Response $Response -Status 202 -Body ([ordered]@{ ok = $true; queued = $true; setting = $Name; value = $chk.value; ticket = $Ticket; requestId = "$($Signed.requestId)"; queueId = $q.id
        note = "The engine checks Invardia's signature and sets it at its next run, within about 5 minutes. Its result is in the audit trail." })
    return 202
}

function Add-PimManagerSupportRequestAction {
    <#
      SUPPORT-CHANGE-SIGNED-1 point 6: a support request that changes PIM Manager itself goes to the engine. First the evidence (the
      signed request + the exact body, pim.SupportChangeRequests), then ONE queued action that names the request and nothing to do: the
      engine reads that from the signed body. -> @{ ok; id; reason }. Never throws.
    #>
    param([AllowNull()][object]$Signed, [Parameter(Mandatory)][string]$Ticket, [string]$What = '')
    try {
        $rid = "$(if ($Signed) { $Signed.requestId })".Trim().ToLowerInvariant()
        if (-not $rid -or $null -eq $script:CurrentSupportEvidence) { throw 'the signed request is not at hand' }
        Save-PimSupportChangeEvidence -ConnectionString "$script:PimSqlCs" -CommitId (Get-PimSupportActionCommitId -RequestId $rid) -Evidence $script:CurrentSupportEvidence
        $p = [pscustomobject][ordered]@{ type = 'support-request'; requestId = $rid; signinAppId = (Get-PimManagerSigninAppId) }
        $qa = Add-PimManagerCommittedAction -Entity 'PIM-Action-SupportRequest' -Key "support-request|$rid" -Payload $p -By "$(Get-PimManagerActorName)" -Justification "support ticket ${Ticket}: $What"
        return [pscustomobject]@{ ok = $true; id = "$($qa.id)"; reason = '' }
    } catch { return [pscustomobject]@{ ok = $false; id = ''; reason = "$(("$($_.Exception.Message)" -split "`n")[0])" } }
}

function Invoke-PimManagerSupportAccessAdd {
    <#
      SUPPORT-ADD-PERSON-1 (owner decision 5fc9dae0, 2026-12-16), after the signed request verified (action access-add, the customer's
      level 'setup'): a support session of that level must be open NOW for the SAME ticket. Then it goes to the engine, which verifies the
      signature itself, reads the account in this tenant, and adds it or raises its role -- never lowers, never removes
      (Invoke-PimQueueSupportRequest). Invardia ruling 2026-12-18 (3.1.99 security review S6-2): access-add honours the customer's
      SupportFixMode 'approve'; on the default it becomes a proposal (Get-PimManagerSupportAccessAddKind) that a SuperAdmin approves, checked
      again when approved and when carried out (Test-PimManagerSupportAccessAddProposal), and once more by the engine before it writes.
      With 'auto' it goes to the engine at once. The answer carries the SUPPORT-CHANGE line of this step; the engine writes the final one.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Target, [AllowNull()][object]$Signed, [Parameter(Mandatory)]$Response)
    $actor = Get-PimManagerAppActor; $rid = "$($Signed.requestId)"; $tk = "$($Signed.ticket)"; $who = "$($Target['principal'])"; $role = "$($Target['role'])"
    $line = { param($r) Format-PimSupportChangeLine -Stage intake -Action 'access-add' -RequestId $rid -Result $r -Principal $who -Role $role }
    $deny = {
        param([int]$st, [string]$why, [string]$res)
        Write-Host "  [support-change] $why"; Write-Host (& $line $res)
        $null = Write-PimManagerAuditEvent -Action 'support.access-add' -Target $who -After ([ordered]@{ app = $actor; ticket = $tk; role = $role; reason = $why; requestId = $rid; requestedBy = "$($Signed.requestedBy)" }) -Result 'denied'
        $null = Write-JsonResponse -Response $Response -Status $st -Body ([ordered]@{ ok = $false; result = $res; error = "$why. Nothing was changed."; line = (& $line $res) })
        return $st
    }
    if ("$($Target['principalType'])" -cne 'User') { return (& $deny 409 "PIM Manager's Access page holds people only, so a group cannot be added" 'group') }
    if ($role -cnotin @('Reader', 'Admin', 'SuperAdmin') -or "$($Target['scope'])" -cne 'all') { return (& $deny 400 "The role is Reader, Admin or SuperAdmin and the scope is 'all'" 'refused') }
    $sess = Test-PimManagerAppSupportSessionOpen -Record (Get-PimManagerSetting -Name 'SupportConsentState') -Ticket $tk -Level 'setup'
    if (-not $sess.open) { return (& $deny 403 "Support may add a person only inside an open support session for the same ticket ($($sess.reason))" 'session') }
    if ((Get-PimManagerSupportFixMode) -eq 'approve') {
        # S6-2 ruling: the default 'approve' = a proposal a SuperAdmin of the install approves; the signed request is kept now, the engine
        # action is queued only when it is approved (Invoke-PimManagerAppChangeExecute)
        try { Save-PimSupportChangeEvidence -ConnectionString "$script:PimSqlCs" -CommitId (Get-PimSupportActionCommitId -RequestId $rid) -Evidence $script:CurrentSupportEvidence }
        catch { return (& $deny 500 "The signed request could not be kept ($((("$($_.Exception.Message)") -split "`n")[0]))" 'error') }
        $ln = "Invardia support asks to add $who as $role in PIM Manager"
        $pl = [ordered]@{ type = 'support-request'; requestId = "$rid".Trim().ToLowerInvariant(); principal = $who; principalType = "$($Target['principalType'])"; role = $role; scope = "$($Target['scope'])" }
        $dt = [ordered]@{ kind = (Get-PimManagerSupportAccessAddKind); base = 'ManagerAccess'; payload = $pl; items = @($ln); itemCount = 1; maker = $actor; tier = 3; support = $true; ticket = $tk; personOnly = $true }
        $null = Write-PimManagerAuditEvent -Action 'support.access-add' -Target $who -After ([ordered]@{ app = $actor; ticket = $tk; role = $role; requestId = $rid; requestedBy = "$($Signed.requestedBy)"; session = "open until $($sess.untilUtc)"; fixMode = 'approve'; result = 'proposed' }) -Result 'ok'
        Write-Host (& $line 'proposed')
        return (New-PimManagerSupportProposal -Base 'PIM Manager access' -Detail $dt -Ticket $tk -Reason "add $who as $role" -Lines @($ln) -Count 1 -Mode 'access-add' -PersonOnly (Get-PimManagerAppSupportPersonOnlyText) -Line (& $line 'proposed') -Response $Response)
    }
    $q = Add-PimManagerSupportRequestAction -Signed $Signed -Ticket $tk -What "add $who as $role"
    if (-not $q.ok) { return (& $deny 500 "The request was not sent to the engine ($($q.reason))" 'error') }
    $null = Write-PimManagerAuditEvent -Action 'support.access-add' -Target $who -After ([ordered]@{ app = $actor; ticket = $tk; role = $role; requestId = $rid; requestedBy = "$($Signed.requestedBy)"; session = "open until $($sess.untilUtc)"; queueId = $q.id }) -Result 'ok'
    Write-Host (& $line 'accepted')
    Write-JsonResponse -Response $Response -Status 202 -Body ([ordered]@{ ok = $true; queued = $true; result = 'accepted'; ticket = $tk; requestId = $rid; queueId = $q.id; line = (& $line 'accepted')
        note = 'The engine adds the person at its next run, within about 5 minutes, and writes the final SUPPORT-CHANGE line.' })
    return 202
}

function Invoke-PimManagerSupportRoute {
    <#
      POST /api/support/fix    { failureId | itemKey, fixId, reason }   SUPPORT-FIX-API-1 (12.30): a fix the failure catalog
                                                                       offers for THAT failure (Get-PimManagerAppSupportFixCatalog)
      POST /api/support/change { entity, rows, baseRowsHash, reason }  SUPPORT-DIRECT-GRANT-1: a tier-1 / tier-2 change
      POST /api/support/change { setting, value, reason }               SUPPORT-SETTABLE-1: a setting on the closed list only
      POST /api/support/access-add { principal, principalType, role, scope }  SUPPORT-ADD-PERSON-1: add a person on the Access page
      Every call carries X-Invardia-Signed-Request (SUPPORT-CHANGE-SIGNED-1), verified against THIS call before anything is read.
      What it changes is carried out by the engine, which verifies the kept request itself (point 6, PIM-SupportChangeEngine.ps1).
      The Support role only (the tag-discovered support app, enrolled by the updater). reason carries SUP-YYYY-NNNNN, else 400.
      SupportFixMode = approve: every call becomes a proposal a person of the install approves (access-add too: Invardia ruling 2026-12-18).
    #>
    param([Parameter(Mandatory)][ValidateSet('fix', 'change', 'access-add')][string]$Mode, [Parameter(Mandatory)]$Request, [Parameter(Mandatory)]$Response)
    $a = $script:CurrentRequestApp; $script:CurrentSupportEvidence = $null; $script:CurrentSupportRequestId = ''
    if (-not $a -or "$($a.role)" -cne 'Support') { Write-JsonResponse -Response $Response -Status 403 -Body @{ ok = $false; error = 'This route is for the support application only.' }; return 403 }
    # SUPPORT-CHANGE-SIGNED-1: no signed request = refused before the body is read (nothing queued, nothing changed).
    $refuseSigned = {
        param($sg)
        try { Write-PimManagerAuditEvent -Action "support.$Mode" -Target 'support-change-signed' -After ([ordered]@{ app = (Get-PimManagerAppActor); code = "$($sg.code)"; reason = "$($sg.reason)"; requestId = "$($sg.requestId)"; requestedBy = "$($sg.requestedBy)"; ticket = "$($sg.ticket)" }) -Result 'denied' } catch { }
        Write-JsonResponse -Response $Response -Status 403 -Body ([ordered]@{ ok = $false; code = "$($sg.code)"; error = 'Refused: a support change needs a request signed by Invardia. Nothing was changed.' })
    }
    $sg0 = Test-PimSupportChangeSignedRequest -Request $Request -Mode $Mode -HeaderOnly
    if (-not $sg0.ok) { & $refuseSigned $sg0; return 403 }
    $script:lastHeartbeat = Get-Date
    $body = $null; try { $body = Read-RequestJson -Request $Request } catch { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = 'the request is not JSON' }; return 400 }
    # framework 12.32 T30: a strict schema -- an unknown field is refused, never ignored
    $bodyKeys = @(Get-PimManagerAppDictEntries $body | ForEach-Object { $_.Name })
    $isSetting = ($Mode -eq 'change' -and $bodyKeys -ccontains 'setting')   # SUPPORT-SETTABLE-1: { setting, value, reason }
    $allowedKeys = @(Get-PimManagerAppSupportBodyKeys -Path ("/api/support/" + $Mode + $(if ($isSetting) { ':setting' } else { '' })))
    if ($null -eq $body -or $body -is [string] -or $body -is [array] -or @($bodyKeys | Where-Object { $_ -cnotin $allowedKeys }).Count) {
        Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "the body may carry only: $($allowedKeys -join ', '). Nothing was changed." }; return 400
    }
    $reason = "$(Get-PimManagerAppBodyProp $body 'reason')".Trim()
    $ticket = Test-PimManagerAppSupportTicket -Reason $reason
    # SUPPORT-CHANGE-SIGNED-1 point 5: verify the signed request against THIS call (action + target from the body, the body's
    # bytes, its ticket) BEFORE anything is read or changed. The caller gets the fixed code only (framework 12.32); the full
    # reason goes to the audit the customer sees. A verified request is audited with requestId + requestedBy (point 7).
    $sgAction = 'fix'; $sgTarget = [ordered]@{}
    if ($Mode -eq 'fix') { $sgTarget = [ordered]@{ fixId = "$(Get-PimManagerAppBodyProp $body 'fixId')".Trim(); failureId = "$(Get-PimManagerAppBodyProp $body 'failureId')".Trim(); itemKey = "$(Get-PimManagerAppBodyProp $body 'itemKey')".Trim() } }
    elseif ($Mode -eq 'access-add') { $sgAction = 'access-add'; foreach ($k in @(Get-PimSupportChangeTargetFields -Action 'access-add')) { $sgTarget[$k] = "$(Get-PimManagerAppBodyProp $body $k)" } }
    else { $sgAction = 'setting'; $sgTarget = [ordered]@{ name = "$(Get-PimManagerAppBodyProp $body $(if ($isSetting) { 'setting' } else { 'entity' }))".Trim() } }
    $sg = Test-PimSupportChangeSignedRequest -Request $Request -Mode $Mode -Action $sgAction -Target $sgTarget -BodyTicket "$ticket"
    if (-not $sg.ok) { & $refuseSigned $sg; return 403 }
    try { Write-PimManagerAuditEvent -Action "support.$Mode.signed" -Target 'support-change-signed' -After ([ordered]@{ app = (Get-PimManagerAppActor); requestId = "$($sg.requestId)"; requestedBy = "$($sg.requestedBy)"; ticket = "$($sg.ticket)"; keyId = "$($sg.keyId)"; action = $sgAction; target = $sgTarget }) -Result 'ok' } catch { }
    # point 6: what the engine verifies it from -- the request as received and the exact body bytes, kept with the change
    $sgHeader = ''; try { $sgHeader = "$($Request.Headers[(Get-PimSupportChangeHeaderName)])" } catch { $sgHeader = '' }
    $script:CurrentSupportEvidence = New-PimSupportChangeEvidence -Header $sgHeader -BodyBytes $script:CurrentRequestAppBodyBytes -AppId "$($a.appId)"
    $script:CurrentSupportRequestId = "$($sg.requestId)".Trim().ToLowerInvariant()
    if ($Mode -eq 'access-add') {
        if (-not $script:PimSqlCs) { Write-JsonResponse -Response $Response -Status 409 -Body @{ ok = $false; error = 'no SQL store' }; return 409 }
        return (Invoke-PimManagerSupportAccessAdd -Target $sgTarget -Signed $sg -Response $Response)
    }
    if (-not $ticket) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = 'reason must carry the support ticket id (SUP-YYYY-NNNNN). Nothing was changed.' }; return 400 }
    if (-not $script:PimSqlCs) { Write-JsonResponse -Response $Response -Status 409 -Body @{ ok = $false; error = 'no SQL store' }; return 409 }
    if ($Mode -eq 'fix') {
        $key = "$(Get-PimManagerAppBodyProp $body 'failureId')".Trim(); if (-not $key) { $key = "$(Get-PimManagerAppBodyProp $body 'itemKey')".Trim() }
        $fixId = "$(Get-PimManagerAppBodyProp $body 'fixId')".Trim()
        $fxCat = @(Get-PimManagerAppSupportFixCatalog | Where-Object { $_.fixId -ceq $fixId })[0]
        if (-not $fxCat) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "'$fixId' is not a fix this route applies (see the support fix catalog). Nothing was changed." }; return 400 }
        if (-not $key) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = 'failureId (the failure key from GET /api/app/engine-failures) is required' }; return 400 }
        $idem = "fix|$ticket|$key|$fixId"
        if (@(Get-PimManagerSupportLedger | Where-Object { "$($_.key)" -ceq $idem }).Count) {
            Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; alreadyApplied = $true; ticket = $ticket; note = 'already applied -- nothing was written' }); return 200
        }
        $item = @(@(Get-PimEngineItemFailures) | Where-Object { $_ -and "$($_.key)" -ceq $key }) | Select-Object -First 1
        if (-not $item) { Write-JsonResponse -Response $Response -Status 404 -Body @{ ok = $false; error = "no current failure '$key' -- nothing was changed" }; return 404 }
        $base = "$($item.entity)"
        $cur = @(); if ($base) { try { $cur = @(Get-PimSqlRows -ConnectionString $script:PimSqlCs -Entity $base) } catch { $cur = @() } }
        if ("$($fxCat.kind)" -eq 'create-defender-role') {
            $dr = Resolve-PimManagerAppDefenderRoleFix -Item $item -FixId $fixId -Rows $cur
            if (-not $dr.ok) {
                Write-PimManagerAuditEvent -Action 'support.fix' -Target 'DefenderXdrRoles' -After ([ordered]@{ app = (Get-PimManagerAppActor); ticket = $ticket; failure = $key; fixId = $fixId; reason = "$($dr.reason)" }) -Result 'denied'
                Write-JsonResponse -Response $Response -Status ([int]$dr.status) -Body @{ ok = $false; error = "$($dr.reason) -- nothing was created" }; return [int]$dr.status
            }
            return (Invoke-PimManagerSupportDefenderRole -Spec $dr -Ticket $ticket -Reason $reason -IdemKey $idem -RequestId "$($sg.requestId)" -Response $Response)
        }
        $offered = @(); if (Get-Command Get-PimFailureCatalogFixes -ErrorAction SilentlyContinue) { $offered = @(Get-PimFailureCatalogFixes -Code "$($item.code)") }
        if (-not (Get-PimCsvSpec -BaseName $base)) { $cur = @() }
        $fx = Resolve-PimManagerAppSupportFix -Item $item -FixId $fixId -CatalogFixes $offered -Rows $cur
        if (-not $fx.ok) {
            Write-PimManagerAuditEvent -Action 'support.fix' -Target "$base" -After ([ordered]@{ app = (Get-PimManagerAppActor); ticket = $ticket; failure = $key; fixId = $fixId; reason = "$($fx.reason)" }) -Result 'denied'
            Write-JsonResponse -Response $Response -Status ([int]$fx.status) -Body @{ ok = $false; error = "$($fx.reason) -- nothing was changed" }
            return [int]$fx.status
        }
        return (Invoke-PimManagerSupportCommit -Base $base -AfterRows @($fx.afterRows) -Current $cur -Ticket $ticket -Reason $reason -Mode "fix $fixId ($($item.code))" -FixId $fixId -IdemKey $idem -Response $Response)
    }
    # /api/support/change { setting, value, reason } -- SUPPORT-SETTABLE-1 (only a setting on the owner's closed list)
    if ($isSetting) {
        return (Invoke-PimManagerSupportSetting -Name "$($sgTarget['name'])" -Value (Get-PimManagerAppBodyProp $body 'value') -Ticket $ticket -Reason $reason -Signed $sg -Response $Response)
    }
    # /api/support/change
    $base = "$(Get-PimManagerAppBodyProp $body 'entity')".Trim()
    if ($base -and (-not (Get-PimCsvSpec -BaseName $base) -or (Get-PimManagerAppEntityTier -Entity $base).tier -ge 3)) { Write-JsonResponse -Response $Response -Status 403 -Body @{ ok = $false; error = "$base is person only -- support cannot change it." }; return 403 }
    $hasRows = [bool](Get-PimManagerAppDictEntries $body | Where-Object { $_.Name -ceq 'rows' })
    $rows = @(Get-PimManagerAppBodyProp $body 'rows')
    $bh = "$(Get-PimManagerAppBodyProp $body 'baseRowsHash')".Trim().ToLowerInvariant()
    if (-not $base -or -not $hasRows -or -not $bh) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = 'send { entity, rows (the whole set as it should be), baseRowsHash, reason }' }; return 400 }
    $cur = @(Get-PimSqlRows -ConnectionString $script:PimSqlCs -Entity $base)
    $after = @(@($rows) | ForEach-Object { ConvertTo-OrderedRow $_ } | Where-Object { $null -ne $_ })
    if ($bh -ne (Get-PimRowsHash -Rows $cur)) {
        # the same change sent again (Invardia's backend retrying a ticket): the rows are already as asked = already applied
        $same = Get-PimManagerAppRowChanges -Before $cur -After $after -KeyOf (Get-PimManagerAppRowKeyOf -Base $base)
        if ($same.ok -and -not @($same.changes).Count) { Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; alreadyApplied = $true; ticket = $ticket; note = 'already applied -- nothing was written' }); return 200 }
        Write-JsonResponse -Response $Response -Status 409 -Body @{ ok = $false; gate = 'concurrency'; error = "$base changed since it was read -- nothing was changed" }; return 409
    }
    return (Invoke-PimManagerSupportCommit -Base $base -AfterRows $after -Current $cur -Ticket $ticket -Reason $reason -Mode 'change' -Response $Response)
}

# ---- PEOPLE-API-APPROVAL-1 "Queue always on for app proposals": the PERSON's view of application proposals --------------
function Get-PimManagerAppProposalView {
    # PURE. One approval request -> the row the page shows ($null when it is not an application's proposal).
    param([AllowNull()][object]$Request)
    if (-not (Test-PimManagerAppChangeRequest -Request $Request)) { return $null }
    $d = $Request.detail
    $status = "$($Request.status)"
    if ($status -eq 'Pending' -and (Get-Command Test-PimApprovalRequestExpired -ErrorAction SilentlyContinue) -and (Test-PimApprovalRequestExpired -Request $Request)) { $status = 'Expired' }
    # what is shown is made from the changes that would be saved, never from a stored text: all of them, with the true count
    $items = @($d.items); $count = [int]$d.itemCount
    if ("$($d.kind)" -in @('app-commit', (Get-PimManagerPersonOnlyChangeKind)) -and $status -in @('Pending', 'Approved')) { $chg = @($d.changes | Where-Object { $_ }); $items = @(Get-PimManagerAppChangeLines -Changes $chg -Base "$($d.base)"); $count = $chg.Count }
    return [ordered]@{ id = "$($Request.id)"; status = $status; maker = "$($Request.requestor)"; makerName = "$(if ($d.maker) { $d.maker.name })"; kind = "$($d.kind)"
        base = "$($d.base)"; items = $items; itemCount = $count; justification = "$($Request.justification)"; ticket = "$($Request.ticket)"
        requestedUtc = "$($Request.requestedUtc)"; approver = "$($Request.approver)"; decidedUtc = "$($Request.decidedUtc)"; support = [bool]$d.support; personOnly = [bool]$d.personOnly; mailNote = ''; waitNote = '' }
}

function Invoke-PimManagerAppProposalsRoute {
    <#
      GET  /api/app-proposals              the proposals of applications (Reader+ sees them, an Admin / SuperAdmin decides)
      POST /api/app-proposals/decide       { id, decision = approve | deny, note }   a PERSON (never an application, never the maker)
      POST /api/app-proposals/execute      { id, guardApproval? }                    retry an approved one through the commit
      ALWAYS ON, whatever the Governance preview Approvals switch says (owner 2026-11-16 "Queue always on for app proposals");
      that switch keeps governing people's own requests. The decisions run the same checks as POST /api/approvals/decide.
    #>
    param([Parameter(Mandatory)][ValidateSet('list', 'decide', 'execute')][string]$Mode, $Request, [Parameter(Mandatory)]$Response)
    if ($script:CurrentRequestApp) { Write-JsonResponse -Response $Response -Status 403 -Body @{ error = 'An application can never list, approve or execute proposals.' }; return 403 }
    $script:lastHeartbeat = Get-Date
    if (-not (Get-Command Get-PimApprovalRequests -ErrorAction SilentlyContinue)) { Write-JsonResponse -Response $Response -Status 500 -Body @{ error = 'approval-gate library not loaded' }; return 500 }
    if ($Mode -eq 'list') {
        if (-not (Test-PimManagerRoleAtLeast -Minimum 'Reader')) { Write-JsonResponse -Response $Response -Status 403 -Body @{ error = 'A PIM Manager role is required.' }; return 403 }
        $rows = @(@(Get-PimApprovalRequests) | ForEach-Object { Get-PimManagerAppProposalView -Request $_ } | Where-Object { $_ })
        # an approved one whose save waits for a second person says so, and what to press then
        $sw = @(if (@($rows | Where-Object { $_.status -eq 'Approved' }).Count) { Get-PimManagerSaveWaitView })
        foreach ($a in $rows) { if ($a.status -eq 'Approved') { $a.waitNote = "$(@($sw | Where-Object { $_.proposal -and $_.proposal -ceq $a.id })[0].text)" } }
        # a support request nobody could be mailed about: said where it is shown
        $wait = @($rows | Where-Object { $_.support -and $_.status -eq 'Pending' })
        if ($wait.Count) { $pm = Get-PimManagerSupportProposalMail; $ms = $null; try { $ms = Get-PimPendingReminderStoreText -Name 'SupportProposalMailState' } catch { $ms = $null }
            foreach ($w in $wait) { $w.mailNote = $(if (-not $pm.superAdmins) { "$($pm.reason)" } else { Get-PimSupportProposalMailNote -Id "$($w.id)" -State $ms }) } }
        Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; proposals = @($rows); canDecide = [bool](Test-PimManagerRoleAtLeast -Minimum 'Admin') })
        return 200
    }
    if (-not (Test-PimManagerRoleAtLeast -Minimum 'Admin')) { Write-JsonResponse -Response $Response -Status 403 -Body @{ error = 'An Admin or SuperAdmin decides a proposal.' }; return 403 }
    $body = Read-RequestJson -Request $Request
    $id = "$(Get-PimManagerAppBodyProp $body 'id')".Trim()
    $req = @(@(Get-PimApprovalRequests) | Where-Object { "$($_.id)" -eq $id }) | Select-Object -First 1
    if (-not $req -or -not (Test-PimManagerAppChangeRequest -Request $req)) { Write-JsonResponse -Response $Response -Status 404 -Body @{ ok = $false; error = "no proposal '$id'" }; return 404 }
    $me = Get-PimManagerRole
    if ($Mode -eq 'execute') {
        $ga = Get-PimManagerAppBodyProp $body 'guardApproval'
        $ex = Invoke-PimManagerAppChangeExecute -Id $id -GuardApproval $ga
        Copy-PimManagerCapturedResponse -Response $Response -Status ([int]$ex.status) -BodyText "$($ex.bodyText)"
        return [int]$ex.status
    }
    $decision = "$(Get-PimManagerAppBodyProp $body 'decision')".Trim().ToLowerInvariant()
    if ($decision -notin @('approve', 'deny')) { Write-JsonResponse -Response $Response -Status 400 -Body @{ ok = $false; error = "decision must be 'approve' or 'deny'" }; return 400 }
    if ($decision -eq 'approve') {
        $chk = Test-PimManagerAppChangeApprover -Request $req -Identity "$($me.identity)" -Role "$($me.role)" -IsApp ([bool]$script:CurrentRequestApp)
        if (-not $chk.allowed) { Write-JsonResponse -Response $Response -Status ([int]$chk.status) -Body @{ ok = $false; error = "$($chk.reason)" }; return [int]$chk.status }
        # S6-2 ruling: a support proposal to add a person is checked again at the moment it is approved (level, session of the ticket, the person)
        if ("$($req.detail.kind)" -eq (Get-PimManagerSupportAccessAddKind)) {
            $rcA = Test-PimManagerSupportAccessAddProposal -Request $req
            if (-not $rcA.ok) {
                try { Write-PimManagerAuditEvent -Action 'approval.request.refused' -Target "$($req.target)" -Result 'denied' -After ([ordered]@{ id = $id; approver = "$($me.identity)"; maker = "$($req.requestor)"; action = 'app-change'; code = $rcA.code; reason = $rcA.reason }) } catch { }
                Write-JsonResponse -Response $Response -Status ([int]$rcA.status) -Body @{ ok = $false; code = $rcA.code; error = "$($rcA.reason): it was not approved, nothing was changed" }; return [int]$rcA.status
            }
        }
    }
    $res = Set-PimApprovalDecision -Id $id -Approver "$($me.identity)" -Decision $decision -Note "$(Get-PimManagerAppBodyProp $body 'note')" -AllowSelfApprove $false
    if (-not $res.ok) { Write-JsonResponse -Response $Response -Status 409 -Body @{ ok = $false; status = "$($res.status)"; error = "$($res.reason)" }; return 409 }
    Write-PimManagerAuditEvent -Action ("approval.request." + "$($res.status)".ToLowerInvariant()) -Target "$($req.target)" -After ([ordered]@{ id = $id; approver = "$($me.identity)"; maker = "$($req.requestor)"; action = 'app-change' })
    if ($decision -eq 'deny') { Write-JsonResponse -Response $Response -Status 200 -Body ([ordered]@{ ok = $true; id = $id; status = 'Denied' }); return 200 }
    $ex2 = Invoke-PimManagerAppChangeExecute -Id $id -GuardApproval $null
    $out = $null; try { $out = $ex2.bodyText | ConvertFrom-Json } catch { $out = $null }
    $okx = ([int]$ex2.status -ge 200 -and [int]$ex2.status -lt 300)
    Write-JsonResponse -Response $Response -Status $(if ($okx) { 200 } else { [int]$ex2.status }) -Body ([ordered]@{ ok = $okx; id = $id; status = $(if ($okx) { 'Executed' } else { 'Approved' }); commit = $out
        reason = $(if ($okx) { 'approved and carried out' } else { Get-PimManagerAppNotSavedText -Commit $out }); error = $(if ($okx) { '' } else { Get-PimManagerAppNotSavedText -Commit $out }) })
    return $(if ($okx) { 200 } else { [int]$ex2.status })
}
