<#
  _savewaits.ps1 -- WAIT-WHOLE-SAVE-1. A save that needs the yes of a second person applies NOTHING until that yes is there.
  Dot-sourced by Open-PimManager.ps1 after _approvers.ps1.

  When: a second person is needed (Test-PimManagerRequestSecondPerson 'offboard'; off by default) and the save switches off an
  administrator for whom Get-PimManagerOffboardApprovalNeed asks for a second person. Not needed = nothing in this file does anything.

  How: the save is checked to the end as always. Instead of saving, ONE request of the kind 'offboard' is put on the approvals list for
  the whole save (detail.kind = 'whole-save'), bound to exactly its changes (detail.save). The changes stay prepared in the shared pending
  changes, so nobody types them again. After the yes the person who asked presses Commit all once more: the same changes are recognised
  and all of them are saved in one transaction, and the yes is used up. A no, or taking it back, takes what the person who asked had
  prepared off the pending changes; what a colleague prepared stays. A change that is not the same any more is not covered by the yes.
#>
function Test-PimManagerWholeSaveRequest {
    # PURE. Is this approval request one waiting save?
    param([AllowNull()][object]$Request)
    if ($null -eq $Request -or $null -eq $Request.detail) { return $false }
    return ("$(Get-PimDownlinkValue -Object $Request.detail -Key 'kind')" -ceq 'whole-save')
}

function Get-PimManagerSaveWaitHash {
    param([string]$Text)
    return [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
}

function Get-PimManagerSaveWaitName {
    # 'your save of 3 changes' / 'the save of anna@... (3 changes)'
    param([object]$Request, [bool]$Mine)
    $n = [int](Get-PimDownlinkValue -Object $Request.detail -Key 'changes'); $t = "$n change$(if ($n -ne 1) { 's' })"
    if ($Mine) { return "your save of $t" }
    return "the save of $($Request.requestor) ($t)"
}

function New-PimManagerSaveWait {
    <#
      What a save needs to know before it is checked. -Lists: @( @{ base; body } ), what the page sent. $null = this save cannot have to wait
      (no administrators in it, no second person needed, or not made by a signed-in person: those keep their own road).
      Otherwise @{ save; count; lines; bodies; yes = the approved request for exactly these changes, or $null; mine; unread; waits; needs }.
    #>
    param([Parameter(Mandatory)][object[]]$Lists)
    if ($script:CurrentRequestApp -or -not @($Lists | Where-Object { "$($_.base)" -eq 'Account-Definitions-Admins' }).Count) { return $null }
    $role = Get-PimManagerRole; $me = "$($role.identity)".Trim()
    if (-not $me -or $me -eq '<unauthenticated>' -or "$($role.role)" -in @('None', 'Demo')) { return $null }
    $second = $true; try { $second = [bool](Test-PimManagerRequestSecondPerson -Action 'offboard') } catch { $second = $true }
    if (-not $second) { return $null }
    $w = @{ me = $me; save = ''; count = 0; lines = @(); bases = @(); rows = @{}; changes = [System.Collections.Generic.List[object]]::new(); proposal = "$($script:CurrentAppProposalId)"; yes = $null; mine = @(); unread = ''; justification = ''; ticket = ''
        waits = [System.Collections.Generic.List[object]]::new(); needs = [System.Collections.Generic.List[object]]::new() }
    try {
        $text = [System.Collections.Generic.List[string]]::new(); $lines = [System.Collections.Generic.List[string]]::new()
        foreach ($l in @($Lists | Sort-Object { "$($_.base)" })) {
            $b = "$($l.base)"; $body = $l.body
            $rows = @(@($body.rows) | ForEach-Object { ConvertTo-OrderedRow $_ } | Where-Object { $null -ne $_ })
            $stored = @((Get-PimManagerVisibleSlice -Base $b -Rows @(Get-PimSqlRows -ConnectionString $script:PimSqlCs -Entity $b)).rows)
            $ch = Get-PimManagerAppRowChanges -Before $stored -After $rows -KeyOf (Get-PimManagerAppRowKeyOf -Base $b)
            if (-not $ch.ok) { throw "$b cannot be compared: $($ch.reason)" }
            $w.bases += $b; $w.rows[$b] = $rows; $w.count += @($ch.changes).Count
            $text.Add("list $b")
            foreach ($c in @($ch.changes | Sort-Object { "$($_.key)" })) { $text.Add("$($c.op) $($c.key)`n$(ConvertTo-PimManagerAppRowText $c.before)`n>`n$(ConvertTo-PimManagerAppRowText $c.row)") }
            foreach ($n in 'stopManaging', 'source', 'undoOf', 'restoreFrom') { if ($body.PSObject.Properties[$n]) { $text.Add("$n $(@($body.$n) -join ',')") } }
            foreach ($c in @($ch.changes)) { $w.changes.Add(@{ base = $b; change = $c }) }
            foreach ($t in @(Get-PimManagerAppChangeLines -Changes @($ch.changes) -Base $b)) { $lines.Add($t) }
            foreach ($n in 'justification', 'ticket') { if (-not $w[$n] -and $body.PSObject.Properties[$n]) { $w[$n] = "$($body.$n)".Trim() } }
        }
        $w.save = Get-PimManagerSaveWaitHash -Text ($text -join "`n--`n")
        $w.lines = @(@($lines | Where-Object { $_ -match 'Account-Definitions-Admins' }) + @($lines | Where-Object { $_ -notmatch 'Account-Definitions-Admins' }))
        $w.mine = @(Get-PimApprovalRequests | Where-Object { (Test-PimManagerWholeSaveRequest -Request $_) -and "$($_.requestor)".Trim() -ieq $me })
        foreach ($r in @($w.mine | Where-Object { "$($_.status)" -eq 'Approved' -and "$(Get-PimDownlinkValue -Object $_.detail -Key 'save')" -ceq $w.save })) {
            if (-not (Test-PimSamePerson -A "$($r.approver)" -B $me) -and (Test-PimApprovalApprovedFor -Requests @($r) -Action 'offboard' -Target "$($r.target)")) { $w.yes = $r; break }
        }
    } catch { $w.unread = "$($_.Exception.Message)" }
    return $w
}

function Get-PimManagerSaveEmergency {
    <#
      EMERGENCY-NEVER-ASKED-1. Does a save switch off or delete an emergency account? $null = no. Otherwise what to answer: @{ status; gate;
      error; admins }. Asked before anybody is asked for a yes. -Holds: Get-PimAdminDisableHolds. -BreakGlass: Get-PimBreakGlassIdentifiers,
      read for this save; a list that cannot be read counts every administrator as an emergency account, and the text says so.
    #>
    param([AllowEmptyCollection()][object[]]$Holds = @(), [AllowEmptyCollection()][object[]]$Before = @(), [string]$Base = 'Account-Definitions-Admins', [AllowEmptyCollection()][string[]]$BreakGlass = @())
    $was = @{}; foreach ($r in $Before) { $k = "$(Get-PimStoreRowKey -Base $Base -Row $r)".Trim().ToLowerInvariant(); if ($k) { $was[$k] = $r } }
    # the same account under another name: the ids of the emergency accounts, and the names the engine last read for them (one SQL read, no call to Microsoft)
    $ids = @($BreakGlass | Where-Object { "$_" -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' }); $alias = @(); $unread = $false
    if ($ids.Count -and $Holds.Count) {
        try { $alias = @(Get-PimDirectoryUserIds -ConnectionString $script:PimSqlCs -Ids $ids -Upns @($Holds | ForEach-Object { "$($_.upn)"; $r = $was["$($_.key)".Trim().ToLowerInvariant()]; if ($r) { "$(Get-PimAuthoringCell $r 'UserPrincipalName')" } }) | Where-Object { $ids -contains $_.id } | ForEach-Object { $_.upn }) }
        catch { $unread = $true; Write-Warning "  [break-glass] the accounts behind the names could not be read: $($_.Exception.Message)" }
    }
    $hit = @(foreach ($h in $Holds) {
        $r = $was["$($h.key)".Trim().ToLowerInvariant()]
        $upn = "$(if ($r) { Get-PimAuthoringCell $r 'UserPrincipalName' })".Trim()
        $names = @([pscustomobject]@{ principal = $upn; Username = "$($h.key)" }, [pscustomobject]@{ principal = "$($h.upn)"; Username = '' })
        if ($unread -or @($names | Where-Object { ($_.principal -and $alias -contains $_.principal) -or (Test-PimRowIsBreakGlass -Row $_ -Identifiers $BreakGlass) }).Count) { $(if ($upn) { $upn } else { "$($h.upn)" }) }
    })
    if (-not $hit.Count) { return $null }
    if ($unread -or $BreakGlass -contains (Get-PimBreakGlassUnreadableMarker)) {
        return @{ status = 503; gate = 'settings-unread'; admins = $hit; error = 'Nothing was saved. PIM Manager could not read the list of emergency accounts just now, so it could not check whether this switches one of them off. Try again in a few minutes.' }
    }
    return @{ status = 409; gate = 'save-waits'; admins = $hit; error = "Nothing was saved. This cannot be saved here, also not with the yes of a second person: $($hit -join ', ') (an emergency account, which is never switched off or deleted here). Take that change out and commit again." }
}

function Get-PimManagerSaveWaitSensitive {
    <#
      Every change of the save that switches off or deletes an administrator, or gives or takes high rights: one line each, whole, never cut
      and never left out. What is high is the product's own rule (Get-PimAuthoringSensitivity); a line that only names a group is high when
      that group is. THROWS when it cannot be judged: then nothing is asked and nothing is saved.
    #>
    param([Parameter(Mandatory)][hashtable]$Wait)
    $high = @{}
    foreach ($e in @((Get-PimManagerAppEntityTierMap).Keys | Where-Object { "$_" -like 'PIM-Definitions-*' }) + @('PIM-Assignments-Roles-Groups', 'PIM-Assignments-Azure-Resources')) {
        foreach ($r in @(@(Get-PimSqlRows -ConnectionString $script:PimSqlCs -Entity $e) + @($Wait.rows[$e]) | Where-Object { $null -ne $_ })) {
            if (Test-PimRowIsPrivileged -Row $r) { $t = "$(Get-PimManagerAppRowField $r 'GroupTag')".Trim().ToLowerInvariant(); if ($t) { $high[$t] = $true } }
        }
    }
    $off = @($Wait.waits | ForEach-Object { "$($_.upn)" })
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($x in $Wait.changes) {
        $c = $x.change; $sides = @(@($c.before, $c.row) | Where-Object { $null -ne $_ })
        $pv = @{ adds = @(); modifies = @(); removes = @() }
        switch ("$($c.op)") { 'add' { $pv.adds = @(@{ row = $c.row }) } 'remove' { $pv.removes = @(@{ row = $c.before }) } default { $pv.modifies = @(@{ before = $c.before; after = $c.row }) } }
        $is = [bool]((Get-PimAuthoringSensitivity -Action 'review-save' -Base $x.base -Rows $sides -Preview $pv).sensitive)
        if (-not $is) {
            foreach ($s in $sides) {
                if ($x.base -eq 'Account-Definitions-Admins' -and $off -contains "$(Get-PimManagerAppRowField $s 'UserPrincipalName')".Trim()) { $is = $true }
                foreach ($n in @(if ($s -is [System.Collections.IDictionary]) { $s.Keys } else { $s.PSObject.Properties.Name })) {
                    if ("$n" -notmatch 'Group|Tag') { continue }
                    foreach ($v in @("$(Get-PimManagerAppRowField $s $n)" -split '[,;|]')) { if ($high["$v".Trim().ToLowerInvariant()]) { $is = $true } }
                }
            }
        }
        if ($is) { foreach ($t in @(Get-PimManagerAppChangeLines -Changes @($c) -Base $x.base)) { $out.Add($t) } }
    }
    return @(@($out | Where-Object { $_ -match 'Account-Definitions-Admins' }) + @($out | Where-Object { $_ -notmatch 'Account-Definitions-Admins' }))
}

function Get-PimManagerSaveWaitAnswer {
    <#
      Asked when everything of the save was checked and nothing is saved yet. $null = go on and save. Otherwise @{ base; status; body }:
      nothing is saved. When an administrator in it needs a second person, the whole save is put on the approvals list as ONE request.
    #>
    param([AllowNull()][hashtable]$Wait)
    if (-not $Wait -or $Wait.yes) { return $null }
    if (-not $Wait.waits.Count) { if ($Wait.needs.Count) { return $Wait.needs[0] }; return $null }
    $people = 'Account-Definitions-Admins'
    $no = { param([int]$Status, [string]$Gate, [string]$Text, $More = @{}) $o = [ordered]@{ ok = $false; base = $people; gate = $Gate; error = $Text }; foreach ($k in $More.Keys) { $o[$k] = $More[$k] }; @{ base = $people; status = $Status; body = $o } }
    if ($Wait.unread) { return (& $no 503 'save-waits' "This save needs the yes of a second person, and it could not be checked whether that yes is there. Nothing was saved. Try again. ($($Wait.unread))") }
    $names = @($Wait.waits | ForEach-Object { "$($_.upn)" })
    $on = $false; try { $on = [bool](Test-PimGovernancePreviewEnabled -Resolved (Get-PimGovernancePreview) -Id 'approvalsPreview') } catch { $on = $false }
    if (-not $on) { return (& $no 409 'save-waits' 'This save needs the yes of a second person, but Approvals is switched off. Nothing was saved. Switch it on in Settings (Governance preview, Approvals) and commit again.') }
    $press = $(if ($Wait.proposal) { 'Save it now at the proposal' } else { 'Commit all' })
    # an own save and a proposal of an application wait next to each other: the one never replaces the other
    $open = @($Wait.mine | Where-Object { "$(Get-PimDownlinkValue -Object $_.detail -Key 'proposal')" -ceq $Wait.proposal } | Where-Object { "$($_.status)" -eq 'Approved' -or ("$($_.status)" -eq 'Pending' -and -not (Test-PimApprovalRequestExpired -Request $_)) })
    $same = @($open | Where-Object { "$($_.status)" -eq 'Pending' -and "$(Get-PimDownlinkValue -Object $_.detail -Key 'save')" -ceq $Wait.save }) | Select-Object -First 1
    $who = "Another administrator with rights over $($names -join ', '), or another SuperAdmin, can say yes on the Approvals page."
    if (-not $same) {
        if (-not $Wait.justification) { return (& $no 409 'offboard-justification' "This save switches off $($names -join ', '), so a second person must say yes to it. Write for that person why. Nothing was saved." @{ justificationRequired = $true; admins = $names }) }
        try {
            # which prepared changes are in this save: a no takes away what the person who asks prepared, never what a colleague did
            $drop = @(); $others = @(); $doc = (Read-PimSharedPendingStore -ConnectionString $script:PimSqlCs).doc
            foreach ($b in $Wait.bases) {
                if ($Wait.proposal -or -not $doc.bases.ContainsKey($b)) { continue }
                $all = @(@($doc.bases[$b].changes) | Where-Object { $_ })
                $left = @((Select-PimSharedPendingOutstanding -Changes $all -StoredRows @($Wait.rows[$b] | ForEach-Object { [pscustomobject]$_ }) -Base $b).changes | ForEach-Object { "$($_.key)" })
                foreach ($c in $all) { if ($left -contains "$($c.key)") { continue }; if ("$($c.by)".Trim() -ine $Wait.me) { $others += "$($c.by)".Trim() } else { $drop += [ordered]@{ base = $b; key = "$($c.key)"; sig = (Get-PimManagerSaveWaitHash -Text (Get-PimSharedPendingChangeSig $c)) } } }
            }
            $items = @($Wait.lines | Select-Object -First 200 | ForEach-Object { if ($_.Length -gt 400) { $_.Substring(0, 397) + '...' } else { $_ } })
            if ($Wait.lines.Count -gt 200) { $items = @("$($Wait.lines.Count) changes; the first 199 are shown here, all of them are on the Pending changes page") + @($items | Select-Object -First 199) }
            $detail = [ordered]@{ kind = 'whole-save'; save = $Wait.save; changes = $Wait.count; lists = @($Wait.bases); admins = $names; items = $items; itemCount = $items.Count; sensitive = @(Get-PimManagerSaveWaitSensitive -Wait $Wait); drop = @($drop); others = @($others | Sort-Object -Unique); proposal = $Wait.proposal }
            $same = Add-PimApprovalRequest -Requestor $Wait.me -Action 'offboard' -Target "$($names -join ', ') (one save of $($Wait.count) change$(if ($Wait.count -ne 1) { 's' }))" -Justification $Wait.justification -Ticket $Wait.ticket -Detail $detail
            foreach ($r in $open) { [void](Set-PimManagerSaveWaitBack -Id "$($r.id)" -By $Wait.me -Note 'replaced by a newer save') }   # one waiting save at a time: the older one is not what is prepared now
        } catch { return (& $no 500 'save-waits' "This save needs the yes of a second person, and it could not be put on the approvals list. Nothing was saved. Try again. ($($_.Exception.Message))") }
        Write-PimManagerAuditEvent -Action 'commit.waits' -Target "$($same.target)" -After ([ordered]@{ id = "$($same.id)"; by = $Wait.me; lists = @($Wait.bases); changes = $Wait.count; replaced = @($open | ForEach-Object { "$($_.id)" }) })
    }
    $first = $(if (@($open | Where-Object { "$(Get-PimDownlinkValue -Object $_.detail -Key 'save')" -cne $Wait.save }).Count) { 'Something in this save is not the same as in the one that waited before, so an earlier yes does not count for it. ' } else { '' })
    return (& $no 409 'save-waits' "${first}Nothing is saved yet: the whole save waits for a second person. $who Then press $press once more; you type nothing again." @{ waits = $true; approvalId = "$($same.id)"; admins = $names })
}

function New-PimManagerSaveWaitStep {
    # What a save needs to use up its yes in its own transaction; $null = there is none. Made before the transaction opens: finding out who
    # the person is may itself read the store. -Also: the ids of the other approvals this save goes by (ONE-YES-ONE-CHANGE-1).
    param([AllowNull()][hashtable]$Wait, [AllowNull()][AllowEmptyCollection()][string[]]$Also = @())
    $own = $(if ($Wait -and $Wait.yes) { "$($Wait.yes.id)" } else { '' })
    $more = @($Also | Where-Object { "$_".Trim() -and $_ -ne $own } | Sort-Object -Unique)
    if (-not $own -and -not $more.Count) { return $null }
    [void](Get-PimSqlSettingAudit -Name $script:PimApprovalSettingName)
    return @{ ids = @(@($own) + $more | Where-Object { $_ }); more = $more; used = @() }
}

function Invoke-PimManagerSaveWaitUsedTx {
    # The yes is used up in the transaction of the save it is for (ONE-SAVE-1): both or none. The list of requests is read and held in that
    # transaction; a yes that is used or taken back already is not used again. THROWS = nothing of the save is kept.
    param([Parameter(Mandatory)]$Connection, [Parameter(Mandatory)]$Transaction, [Parameter(Mandatory)][hashtable]$Step)
    try {
        $c = $Connection.CreateCommand(); $c.Transaction = $Transaction
        $c.CommandText = 'SELECT ValueJson FROM pim.Settings WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n'
        [void]$c.Parameters.AddWithValue('@n', $script:PimApprovalSettingName)
        $raw = $c.ExecuteScalar(); if ($raw -is [DBNull]) { $raw = $null }
        $all = @(ConvertFrom-PimApprovalStoreValue -Value $raw); $Step.used = @()
        foreach ($yesId in $Step.ids) {
            $at = -1
            for ($i = 0; $i -lt $all.Count; $i++) { if ("$($all[$i].id)" -eq $yesId) { $at = $i; break } }
            if ($at -lt 0) { throw "the request is not on the approvals list any more. $(Get-PimManagerNewYesText)" }
            if ("$($all[$at].status)" -ne 'Approved') { throw "the request is $("$($all[$at].status)".ToLowerInvariant()) now. $(Get-PimManagerNewYesText)" }
            $n = $all[$at].PSObject.Copy(); $n.status = 'Executed'
            $n | Add-Member -NotePropertyName executedUtc -NotePropertyValue ([datetime]::UtcNow.ToString('o')) -Force
            $all[$at] = $n
            if ($Step.more -contains $yesId) { $Step.used += $n }
        }
        $s = Set-PimSqlSetting -ConnectionString $script:PimSqlCs -Name $script:PimApprovalSettingName -ValueJson (ConvertTo-PimApprovalStoreText -Requests $all) -AsStatement -AuditResult 'unknown'
        $w = $Connection.CreateCommand(); $w.Transaction = $Transaction; $w.CommandText = $s.sql
        foreach ($p in $s.parameters.Keys) { [void]$w.Parameters.AddWithValue("@$p", $(if ($null -eq $s.parameters[$p]) { [DBNull]::Value } else { $s.parameters[$p] })) }
        [void]$w.ExecuteNonQuery()
    } catch { throw [System.Exception]::new("The yes of the second person could not be marked as used: $((("$($_.Exception.Message)") -split "`n")[0])", $_.Exception) }
}

function Get-PimManagerNewYesText { <# PURE. The yes is gone, so nothing can be done with it any more. #> return 'Ask for a new yes.' }

function Complete-PimManagerUsedApprovals {
    # The other approvals that were used up in the transaction of a save: their lines in the audit log. -Result as in Complete-PimManagerSaveWait.
    param([AllowNull()][hashtable]$Step, [ValidateSet('ok', 'unknown')][string]$Result = 'ok')
    if (-not $Step) { return }
    foreach ($u in @($Step.used)) { Write-PimManagerAuditEvent -Action 'approval.request.executed' -Target "$($u.target)" -After @{ id = "$($u.id)"; action = "$($u.action)" } -Result $Result }
}

function Complete-PimManagerSaveWait {
    # Everything is saved and the yes was used up with it (Invoke-PimManagerSaveWaitUsedTx): the line in the audit log.
    # -Result 'unknown': the save went through, and it could not be read back.
    param([AllowNull()][hashtable]$Wait, [ValidateSet('ok', 'unknown')][string]$Result = 'ok')
    if (-not $Wait -or -not $Wait.yes) { return }
    Write-PimManagerAuditEvent -Action 'approval.request.executed' -Target "$($Wait.yes.target)" -After @{ id = "$($Wait.yes.id)"; action = "$($Wait.yes.action)" } -Result $Result
}

function Set-PimManagerSaveWaitBack {
    # The person who asked takes the waiting save back (also after a yes that was not used yet). -> @{ ok; request; reason }
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$By, [string]$Note = '')
    return (Update-PimApprovalRequestStore -Change {
            param($all)
            $all = @($all); $at = -1
            for ($i = 0; $i -lt $all.Count; $i++) { if ("$($all[$i].id)" -eq $Id) { $at = $i; break } }
            if ($at -lt 0 -or -not (Test-PimManagerWholeSaveRequest -Request $all[$at])) { return @{ write = $false; result = [pscustomobject]@{ ok = $false; request = $null; reason = 'This waiting save is not there any more.' } } }
            $r = $all[$at]
            if ("$($r.requestor)".Trim() -ine $By.Trim()) { return @{ write = $false; result = [pscustomobject]@{ ok = $false; request = $r; reason = "Only $($r.requestor), who asked for it, can take it back. You can say no to it." } } }
            if ("$($r.status)" -notin @('Pending', 'Approved')) { return @{ write = $false; result = [pscustomobject]@{ ok = $false; request = $r; reason = 'It does not wait any more.' } } }
            $n = $r.PSObject.Copy(); $n.status = 'Withdrawn'; $n.decidedUtc = [datetime]::UtcNow.ToString('o'); $n.decisionNote = $Note
            $all[$at] = $n
            return @{ write = $true; requests = $all; result = [pscustomobject]@{ ok = $true; request = $n; reason = '' } }
        })
}

function Remove-PimManagerSaveWaitChanges {
    # After a no, or after it was taken back: what the person who asked prepared leaves the pending changes. One that was changed since, or that is a colleague's, stays. THROWS when it cannot be written.
    param([Parameter(Mandatory)][object]$Request)
    $dropSigs = @{}
    foreach ($d in @(Get-PimDownlinkValue -Object $Request.detail -Key 'drop')) { if ($null -ne $d) { $dropSigs["$($d.base)|$($d.key)|$($d.sig)"] = "$($d.base)" } }
    if (-not $dropSigs.Count) { return 0 }
    $dropRes = Update-PimSharedPendingStore -ConnectionString $script:PimSqlCs -Mutate {
        param($Doc)
        $gone = 0
        foreach ($b in @($dropSigs.Values | Select-Object -Unique)) {
            if (-not $Doc.bases.ContainsKey($b)) { continue }
            $had = @(@($Doc.bases[$b].changes) | Where-Object { $_ })
            $keep = @($had | Where-Object { "$($_.by)".Trim() -ine "$($Request.requestor)".Trim() -or -not $dropSigs.ContainsKey("$b|$($_.key)|$(Get-PimManagerSaveWaitHash -Text (Get-PimSharedPendingChangeSig $_))") })
            if ($keep.Count -eq $had.Count) { continue }
            $gone += $had.Count - $keep.Count
            $Doc.bases[$b] = @{ version = [int]$Doc.bases[$b].version + 1; changes = $keep }
        }
        $Doc['__result'] = $gone
        return ($gone -gt 0)
    }
    if (-not $dropRes.ok) { throw "$($dropRes.reason)" }
    return [int]$dropRes.result
}

function Get-PimManagerSaveWaitDropText {
    # PURE. What became of the prepared changes after a no or a take-back. -Whose: 'you', or the name of the person who asked.
    param([Parameter(Mandatory)][object]$Request, [string]$Whose = 'you', [string]$Where = 'Pending changes')
    if ("$(Get-PimDownlinkValue -Object $Request.detail -Key 'proposal')") { return $(if ("$($Request.status)" -eq 'Denied') { 'Nothing was saved, and the proposal is closed.' } else { 'Nothing was saved. The proposal is still on the Approvals page.' }) }
    $o = @(@(Get-PimDownlinkValue -Object $Request.detail -Key 'others') | Where-Object { "$_".Trim() })
    return "Nothing was saved, and the changes $Whose prepared were taken off $Where.$(if ($o.Count) { " What $($o -join ', ') prepared is still there." })"
}

function Close-PimManagerSaveWaitProposal {
    # A no to the save of an application's proposal is a no to the proposal: without this it stays approved, and asks again and again.
    param([Parameter(Mandatory)][object]$Request)
    $propId = "$(Get-PimDownlinkValue -Object $Request.detail -Key 'proposal')"; $propBy = "$($Request.approver)"
    if (-not $propId) { return }
    [void](Update-PimApprovalRequestStore -Change {
            param($all)
            $all = @($all); $hit = $false
            for ($i = 0; $i -lt $all.Count; $i++) {
                if ("$($all[$i].id)" -ne $propId -or "$($all[$i].status)" -ne 'Approved' -or -not (Test-PimManagerAppChangeRequest -Request $all[$i])) { continue }
                $n = $all[$i].PSObject.Copy(); $n.status = 'Denied'; $n.approver = $propBy; $n.decidedUtc = [datetime]::UtcNow.ToString('o'); $n.decisionNote = 'The second person said no.'
                $all[$i] = $n; $hit = $true
            }
            return @{ write = $hit; requests = $all; result = $hit }
        })
    Write-PimManagerAuditEvent -Action 'approval.request.denied' -Target "app-change $propId" -After ([ordered]@{ id = $propId; approver = $propBy; because = "$($Request.id)" })
}

function Get-PimManagerSaveWaitView {
    <#
      The lines on the Pending changes page: what waits and for whom, and what became of it. Everybody who may approve sees what waits;
      a no, a save taken back and one nobody answered are told only to the person who asked, until he asks again or the time of a
      request has passed. -> @( @{ id; state; mine; text } ). Empty while no second person is needed. Never throws.
    #>
    $out = [System.Collections.Generic.List[object]]::new()
    try {
        if (-not (Test-PimManagerRequestSecondPerson -Action 'offboard')) { return @() }
        $me = "$((Get-PimManagerRole).identity)".Trim(); $admin = Test-PimManagerRoleAtLeast -Minimum 'Admin'; $now = [datetime]::UtcNow
        $seen = @{}   # the list is newest first; one line for the own save and one for each proposal
        foreach ($r in @(Get-PimApprovalRequests | Where-Object { Test-PimManagerWholeSaveRequest -Request $_ } | Sort-Object { ConvertTo-PimGateUtc -Value $_.requestedUtc } -Descending)) {
            $mine = ("$($r.requestor)".Trim() -ieq $me)
            if (-not $mine -and -not $admin) { continue }
            $prop = "$(Get-PimDownlinkValue -Object $r.detail -Key 'proposal')"; $press = $(if ($prop) { 'Save it now at the proposal on the Approvals page' } else { 'Commit all' })
            $name = "$(Get-PimManagerSaveWaitName -Request $r -Mine $mine)$(if ($prop) { ', proposed by an application,' })"; $adm = @(Get-PimDownlinkValue -Object $r.detail -Key 'admins') -join ', '
            $st = "$($r.status)"; if ($st -eq 'Pending' -and (Test-PimApprovalRequestExpired -Request $r -NowUtc $now)) { $st = 'Expired' }
            $at = ConvertTo-PimGateUtc -Value $r.decidedUtc
            if ($st -in @('Approved', 'Denied', 'Withdrawn') -and ($null -eq $at -or ($now - $at).TotalHours -ge (Get-PimApprovalRequestTtlHours))) { if ($st -eq 'Approved') { $st = 'Expired' } else { continue } }
            $note = $(if ("$($r.decisionNote)".Trim()) { " ($("$($r.decisionNote)".Trim()))" } else { '' })
            $text = switch ($st) {
                'Pending' { "Nothing is saved yet: $name waits for a second person. Another administrator with rights over $adm, or another SuperAdmin, can say yes on the Approvals page$(if (-not $mine) { ", but not $($r.requestor)" })." }
                'Approved' { if ($mine) { "$($r.approver) said yes to $name. Press $press to save it." } else { "$($r.approver) said yes to $name. Nothing is saved until $($r.requestor) presses $press." } }
                'Denied' { "$($r.approver) said no to $name$note. $(Get-PimManagerSaveWaitDropText -Request $r -Where 'this page')" }
                'Withdrawn' { "You took back $name. $(Get-PimManagerSaveWaitDropText -Request $r -Where 'this page')" }
                'Expired' { "Nobody answered in time about $name, or the yes was not used in time. Nothing was saved. Press $press to ask again." }
                default { '' }
            }
            if ($mine) { if ($seen[$prop]) { continue }; $seen[$prop] = $true } elseif ($st -notin @('Pending', 'Approved')) { continue }
            if ($text) { $out.Add([ordered]@{ id = "$($r.id)"; state = $st; mine = $mine; proposal = $prop; text = $text.Substring(0, 1).ToUpperInvariant() + $text.Substring(1) }) }
        }
    } catch { return @([ordered]@{ id = ''; state = 'unread'; mine = $false; proposal = ''; text = 'It could not be read whether a save waits for a second person. Reload the page.' }) }
    return @($out.ToArray())
}
