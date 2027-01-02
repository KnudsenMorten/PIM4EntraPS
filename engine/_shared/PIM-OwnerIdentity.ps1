<#
  PIM-OwnerIdentity.ps1 -- TYPED-OWNER-1: an owner, sponsor or approver is ONE person, tied to the object id of the account that was
  picked or confirmed. A sign-in name can be given to somebody else later; the id can't.

    pim.Settings 'OwnerIdentities'    address (lower case) -> { id; tid; by; at }. Written by PIM Manager when an owner is accepted or
                                      confirmed. An address without a line here works as before until an administrator confirms it.
    pim.Settings 'OwnerOtherAccount'  address -> { id; at }: the engine saw that the address belongs to ANOTHER account now. That account gets
                                      nothing; the page and Check for problems name it. Gone again when it is right.
    pim.Settings 'OwnerAccountGone'   address -> { at }: the engine asked, and no account has the address. Gone again when somebody has it.

  A record made in another tenant says nothing here. A record that can't be read is never taken for "no record".
#>
Set-StrictMode -Off

function Get-PimOwnerEntryForm {
    # PURE. How an owner is written: 'id' (object id), 'address' (one name@domain and nothing else), else 'none'. 'none' stands for nobody.
    param([AllowNull()][AllowEmptyString()][string]$Entry)
    $e = "$Entry".Trim()
    if ($e -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { return 'id' }
    if ($e -match '^[^@\s|;,<>"]+@[^@\s|;,<>"]+$') { return 'address' }
    return 'none'
}

function Split-PimOwnerAddresses {
    # PURE. An owners text -> the addresses in it, lower case. A piece between | ; , is one address, or addresses with a space between them.
    # A piece with anything else in it ("Name anna@x.com") counts for nobody: the address in it is not taken out.
    param([AllowNull()][AllowEmptyString()][string]$Owners)
    foreach ($piece in @("$Owners" -split '[|;,\r\n]+')) {
        $w = @($piece -split '\s+' | Where-Object { $_ })
        if ($w.Count -and -not @($w | Where-Object { (Get-PimOwnerEntryForm $_) -ne 'address' }).Count) { $w | ForEach-Object { $_.ToLowerInvariant() } }
    }
}

function ConvertTo-PimOwnerRecordMap {
    # PURE. A stored record (JSON text, object or hashtable) -> @{ address -> @{ field -> value } }. THROWS when it is not usable.
    param([AllowNull()][object]$Value)
    $map = @{}
    if ($null -eq $Value -or ($Value -is [string] -and -not $Value.Trim())) { return $map }
    if ($Value -is [string]) { $Value = $Value | ConvertFrom-Json -ErrorAction Stop }
    $pairs = { param($o)
        if ($o -is [System.Collections.IDictionary]) { foreach ($k in @($o.Keys)) { @{ k = "$k"; v = $o[$k] } } }
        elseif ($o -is [System.Management.Automation.PSCustomObject]) { foreach ($p in @($o.PSObject.Properties)) { @{ k = $p.Name; v = $p.Value } } }
        else { throw 'the record is not in the expected form' } }
    foreach ($a in @(& $pairs $Value)) {
        $one = @{}; foreach ($f in @(& $pairs $a.v)) { $one[$f.k] = $f.v }
        $map[$a.k.Trim().ToLowerInvariant()] = $one
    }
    return $map
}

function Read-PimOwnerRecord {
    <#
      Returns @{ ok; map; reason }. No settings store in this process = there can be no record: ok with an empty map. A read that fails, or a text
      that can't be used, = not ok. Kept for half a minute (a run asks for every owner of every group); a failed read is not kept. -Read = test seam.
    #>
    param([string]$Name = 'OwnerIdentities', [switch]$Fresh, [scriptblock]$Read)
    if ($global:PIM_OwnerRecordCache -isnot [hashtable]) { $global:PIM_OwnerRecordCache = @{} }
    $kept = $global:PIM_OwnerRecordCache[$Name]
    if (-not $Fresh -and -not $Read -and $kept -and ([datetime]::UtcNow - $kept.at).TotalSeconds -lt 30) { return $kept.answer }
    if (-not $Read) {
        if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { $Read = { param($n) Get-PimSetting -Name $n } }
        else {
            $cs = if (Get-Command Get-PimAdminLifecycleStoreCs -ErrorAction SilentlyContinue) { "$(Get-PimAdminLifecycleStoreCs)" } else { "$($global:PIM_SqlConnectionString)" }
            if (-not $cs -or -not (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { return @{ ok = $true; map = @{}; reason = '' } }
            $Read = { param($n) Get-PimSqlSetting -ConnectionString $cs -Name $n }
        }
    }
    try { $answer = @{ ok = $true; map = (ConvertTo-PimOwnerRecordMap -Value (& $Read $Name)); reason = '' } }
    catch { return @{ ok = $false; map = @{}; reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
    $global:PIM_OwnerRecordCache[$Name] = @{ at = [datetime]::UtcNow; answer = $answer }
    return $answer
}

function Get-PimOwnerVerdict {
    # PURE. Is -Id the account that was chosen for -Address? 'none' (never picked or confirmed here), 'same' or 'other'.
    param([string]$Address, [string]$Id, [AllowNull()][hashtable]$Map, [string]$TenantId = '')
    $r = if ($Map) { $Map["$Address".Trim().ToLowerInvariant()] } else { $null }
    if (-not $r -or (Get-PimOwnerEntryForm "$($r.id)") -ne 'id') { return 'none' }
    if ("$TenantId".Trim() -and "$($r.tid)".Trim() -and "$($r.tid)".Trim() -ine "$TenantId".Trim()) { return 'none' }
    if ("$($r.id)".Trim() -ieq "$Id".Trim()) { return 'same' }
    return 'other'
}

function Get-PimOwnerTenant { foreach ($t in "$($global:PIM_ManagedIdentityTenantId)", "$($global:PIM_TenantId)", "$env:PIM_TenantId") { if ((Get-PimOwnerEntryForm $t) -eq 'id') { return $t.Trim() } }; return '' }

function Set-PimOwnerOtherAccount {
    # The engine's note that -Address belongs to another account (-Id) now; -Right takes the note away. Best effort, never in What if, never throws.
    # -Name 'OwnerAccountGone': the same for an address that no account has.
    param([Parameter(Mandatory)][string]$Address, [string]$Id = '', [switch]$Right, [string]$Name = 'OwnerOtherAccount')
    try {
        if ($global:WhatIfMode -or $global:PIM_EngineWhatIf -or -not (Get-Command Set-PimSetting -ErrorAction SilentlyContinue)) { return }
        $a = $Address.Trim().ToLowerInvariant()
        $now = Read-PimOwnerRecord -Name $Name; if (-not $now.ok) { return }
        if ($Right) { if (-not $now.map.ContainsKey($a)) { return } } elseif ($now.map.ContainsKey($a) -and (-not $Id -or "$($now.map[$a].id)" -ieq $Id)) { return }
        $s = Read-PimOwnerRecord -Name $Name -Fresh; if (-not $s.ok) { return }
        if ($Right) { $s.map.Remove($a) } else { $s.map[$a] = @{ id = $Id; at = [datetime]::UtcNow.ToString('o') } }
        [void](Set-PimSetting -Name $Name -Value $s.map)
    } catch { Write-Warning "  [owners] it could not be written down what became of the sign-in name '$Address': $($_.Exception.Message)" }
}

function Resolve-PimOwnerId {
    <#
      TYPED-OWNER-1: the object id of an owner, sponsor or approver, or $null. The one road for these fields (an administrator's own name goes
      through Resolve-PimPrincipalId). Nobody for sure = $global:PIM_PersonNotFound holds the name. Everything else that gives $null is a
      look-up that waits (Add-PimLookupRefused): no other person is taken instead, and what Microsoft has now stays.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Entry)
    $global:PIM_PersonNotFound = ''
    $e = "$Entry".Trim(); if (-not $e) { return $null }
    $wait = { param($why)
        $global:PIM_PersonNotFound = ''
        if (Get-Command Add-PimLookupRefused -ErrorAction SilentlyContinue) { [void](Add-PimLookupRefused 'owner' $e $why) }
        if ($global:PIM_OwnersSaid -isnot [hashtable]) { $global:PIM_OwnersSaid = @{} }
        if (-not $global:PIM_OwnersSaid["$e|$why"]) { $global:PIM_OwnersSaid["$e|$why"] = $true; Write-Warning "  [owners] '$e' counts for nobody: $why. What Microsoft has now stays." }
    }
    $form = Get-PimOwnerEntryForm $e
    if ($form -eq 'id') { return (Resolve-PimPrincipalId $e) }
    if ($form -ne 'address') { & $wait 'it is not a sign-in name; pick the person from the list'; return $null }
    $rec = Read-PimOwnerRecord
    if (-not $rec.ok) { & $wait "it could not be read who was chosen ($($rec.reason)); the next run tries again"; return $null }
    $tid = Get-PimOwnerTenant
    $id = Resolve-PimPrincipalId $e
    if ($id) {
        Set-PimOwnerOtherAccount -Name 'OwnerAccountGone' -Address $e -Right
        $v = Get-PimOwnerVerdict -Address $e -Id "$id" -Map $rec.map -TenantId $tid
        if ($v -eq 'other') { Set-PimOwnerOtherAccount -Address $e -Id "$id"; & $wait 'this sign-in name belongs to another account now than when it was chosen; confirm the owner under Reviews & controls > Departments & owners'; return $null }
        if ($v -eq 'same') { Set-PimOwnerOtherAccount -Address $e -Right }
        return $id
    }
    # nobody has this name any more: the person who was chosen can have got a new one
    if ($global:PIM_PersonNotFound -and (Get-PimOwnerVerdict -Address $e -Id '' -Map $rec.map -TenantId $tid) -eq 'other') {
        $was = "$($rec.map[$e.ToLowerInvariant()].id)"
        try { $u = Invoke-PimGraph -Path "/users/$was`?`$select=id,userPrincipalName"; if ("$($u.id)" -ieq $was) { $global:PIM_PersonNotFound = ''; return "$($u.id)" }; & $wait 'the account could not be read' }
        catch { if (-not (Test-PimGraphNotFound -Message "$($_.Exception.Message)")) { & $wait "$($_.Exception.Message)" } }
    }
    if ($global:PIM_PersonNotFound) { Set-PimOwnerOtherAccount -Name 'OwnerAccountGone' -Address $e }
    return $null
}

function Get-PimOwnerColumns {
    # LITERAL. The columns of a list that name who owns something or approves access to it.
    param([AllowEmptyString()][string]$Base)
    if ($Base -eq 'PIM-Definitions-Departments') { return @('Owners', 'DeptOwner', 'DepartmentOwner', 'ManagerEmail', 'SponsorUpn') }
    if ($Base -like 'PIM-Definitions-*') { return @('Owners', 'SponsorUpn') }
    if ($Base -in 'PIM-Assignments-Roles-Groups', 'PIM-Assignments-Roles-AUs', 'PIM-Assignments-Azure-Resources') { return @('ApproverUpns', 'Approvers') }
    if ($Base -eq 'AccessPackage') { return @('ApprovalStage1', 'ApprovalStage2', 'Reviewers') }
    return @()
}

function Get-PimOwnerChanges {
    <#
      PURE. What a change of a list (-Diff = Compare-PimRowSets) does to who owns or approves. One entry per line where that changed:
      @{ line; op = added|changed|removed; before; after (column -> text); names = the people after it; known = those that were there before }.
      A group that only got another name is one changed line. In an access package a word without @ is the tag of a group, not a person.
    #>
    param([AllowNull()][object]$Diff, [string]$Base = '', [scriptblock]$KeyOf)
    $cols = @(Get-PimOwnerColumns $Base); if (-not $cols.Count -or $null -eq $Diff) { return }
    $cell = { param($r, $c) if ($null -eq $r) { '' } elseif ($r -is [System.Collections.IDictionary]) { "$($r[$c])".Trim() } elseif ($r.PSObject.Properties[$c]) { "$($r.PSObject.Properties[$c].Value)".Trim() } else { '' } }
    $side = { param($m, $s) if ($m -is [System.Collections.IDictionary]) { $m[$s] } else { $m.$s } }
    $people = { param($r) foreach ($c in $cols) { foreach ($n in @((& $cell $r $c) -split '[|;,]')) { $n = $n.Trim(); if ($n -and ($Base -ne 'AccessPackage' -or $n -match '@')) { $n } } } }
    $name = { param($r) $k = ''; if ($KeyOf) { try { $k = "$(& $KeyOf $r)".Trim() } catch { $k = '' } }; if (-not $k) { foreach ($c in 'GroupName', 'Department', 'AccessPackageName', 'GroupTag') { $k = & $cell $r $c; if ($k) { break } } }; $k }
    $gone = [System.Collections.Generic.List[object]]::new(); foreach ($r in @($Diff.removes)) { if ($null -ne $r) { $gone.Add($r) } }
    $wasThere = @($gone.ToArray() | ForEach-Object { & $people $_ })
    $pairs = [System.Collections.Generic.List[object]]::new()
    foreach ($m in @($Diff.modifies)) { if ($null -ne $m) { $pairs.Add(@{ op = 'changed'; b = (& $side $m 'before'); a = (& $side $m 'after') }) } }
    foreach ($r in @($Diff.adds)) {
        if ($null -eq $r) { continue }
        $tag = if ($Base -like 'PIM-Definitions-*') { & $cell $r 'GroupTag' } else { '' }
        $old = @(if ($tag) { $gone.ToArray() | Where-Object { (& $cell $_ 'GroupTag') -ieq $tag } })
        if ($old.Count -eq 1) { [void]$gone.Remove($old[0]); $pairs.Add(@{ op = 'changed'; b = $old[0]; a = $r }) } else { $pairs.Add(@{ op = 'added'; b = $null; a = $r }) }
    }
    foreach ($r in $gone.ToArray()) { $pairs.Add(@{ op = 'removed'; b = $r; a = $null }) }
    foreach ($p in $pairs.ToArray()) {
        $before = [ordered]@{}; $after = [ordered]@{}
        foreach ($c in $cols) { $x = & $cell $p.b $c; $y = & $cell $p.a $c; if ($x -cne $y) { $before[$c] = $x; $after[$c] = $y } }
        if (-not $before.Count) { continue }
        [pscustomobject]@{ line = "$(& $name $(if ($null -ne $p.a) { $p.a } else { $p.b }))"; op = $p.op; before = $before; after = $after
                           names = @(& $people $p.a); known = @(if ($p.op -eq 'added') { $wasThere } else { & $people $p.b }) }
    }
}

function ConvertTo-PimOwnerChangeEvent {
    # PURE. The changes as the one line for the audit history (action 'owner.change'): what, before and after. $null = nothing changed.
    param([AllowEmptyCollection()][object[]]$Changes = @(), [string]$Base = '', [string]$Source = '')
    $all = @($Changes | Where-Object { $_ }); if (-not $all.Count) { return $null }
    $some = @($all | Select-Object -First 300)
    return @{ Action = 'owner.change'; Target = $(if ($all.Count -eq 1) { "$Base | $($all[0].line)" } else { "$Base | $($all.Count) lines" })
              Before = [ordered]@{ lines = @($some | ForEach-Object { [ordered]@{ line = $_.line; people = $_.before } }) }
              After = [ordered]@{ base = $Base; source = $Source; count = $all.Count; lines = @($some | ForEach-Object { [ordered]@{ line = $_.line; op = $_.op; people = $_.after } }) } }
}

function Complete-PimPulledOwners {
    <#
      What a managing company's package changed in who owns or approves here (-Changes: Get-PimOwnerChanges with the list as .base). A person who is
      NEW on a line and is found in THIS company's directory is tied to the account; one that is not found stays as text, works as before and is
      named. A record that is there already is never changed. Then the change is written in the audit history.
      Returns @{ tied; notFound; changed }. THROWS when it could not be written.
    #>
    param([AllowEmptyCollection()][object[]]$Changes = @(), [Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Graph, [string]$TenantId = '')
    $all = @($Changes | Where-Object { $_ }); $found = @{}; $no = 0
    foreach ($n in @($all | ForEach-Object { $c = $_; $c.names | Where-Object { $c.known -notcontains $_ } } | Where-Object { (Get-PimOwnerEntryForm $_) -eq 'address' } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)) {
        $r = Resolve-PimDobLookup -Graph $Graph -Name $n
        if ($r.ok -and "$($r.objectId)") { $found[$n] = "$($r.objectId)".ToLowerInvariant() } else { $no++ }
    }
    $tied = 0
    for ($i = 0; $found.Count; $i++) {
        $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name 'OwnerIdentities'
        $map = ConvertTo-PimOwnerRecordMap -Value $raw; $tied = 0
        foreach ($a in @($found.Keys)) { if (-not $map[$a]) { $map[$a] = @{ id = $found[$a]; tid = $TenantId; by = 'msp-downlink'; at = [datetime]::UtcNow.ToString('o') }; $tied++ } }
        if (-not $tied) { break }
        if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name 'OwnerIdentities' -NewValueJson (ConvertTo-Json -InputObject $map -Depth 4 -Compress) -ExpectedValueJson $raw)) { $global:PIM_OwnerRecordCache = @{}; break }
        if ($i -ge 4) { throw 'somebody else saves owners at the same moment' }
    }
    foreach ($g in @($all | Group-Object { "$($_.base)" })) {
        $e = ConvertTo-PimOwnerChangeEvent -Changes @($g.Group) -Base $g.Name -Source 'the managing company'
        [void](Write-PimSqlAuditEvent -ConnectionString $ConnectionString -Actor 'msp-downlink' -ActorSource 'downlink' -Action $e.Action -Target $e.Target -Before $e.Before -After $e.After -Result 'ok')
    }
    return @{ tied = $tied; notFound = $no; changed = $all.Count }
}

function Select-PimOwnerMailAddress {
    <#
      Who of -Addresses may get a mail: an address that was chosen as owner and belongs to another account now gets none. Every other address is
      returned as it is. Only an address with a record is asked about (-AccountState). An answer that can't be read: the engine's last note decides.
      -> unknown: it can't be known now, because the record or the note could not be read. The caller decides: mail goes there, a request waits.
      Returns @{ keep; dropped; unknown; why }. No address is in two of them. why = what the failed read said, '' when nothing is unknown.
    #>
    param([AllowEmptyCollection()][string[]]$Addresses = @(), [scriptblock]$AccountState)
    $keep = [System.Collections.Generic.List[string]]::new(); $dropped = [System.Collections.Generic.List[string]]::new(); $unknown = [System.Collections.Generic.List[string]]::new()
    $rec = Read-PimOwnerRecord; $note = Read-PimOwnerRecord -Name 'OwnerOtherAccount'; $tid = Get-PimOwnerTenant
    foreach ($a in @($Addresses | Where-Object { "$_".Trim() })) {
        $k = "$a".Trim().ToLowerInvariant(); $state = ''; $has = $false
        if ($rec.ok -and $AccountState -and (Get-PimOwnerVerdict -Address $k -Id '' -Map $rec.map -TenantId $tid) -eq 'other') { $has = $true; try { $state = "$((& $AccountState $a).state)" } catch { $state = '' } }
        if ($state -eq 'other' -or ($state -in '', 'unread' -and $note.ok -and $note.map.ContainsKey($k))) { $dropped.Add($a) }
        elseif (-not $rec.ok -or ($has -and $state -in '', 'unread' -and -not $note.ok)) { $unknown.Add($a) }
        else { $keep.Add($a) }
    }
    return @{ keep = $keep.ToArray(); dropped = $dropped.ToArray(); unknown = $unknown.ToArray(); why = $(if ($unknown.Count) { "$(if ($rec.ok) { $note.reason } else { $rec.reason })".Trim().TrimEnd('.') } else { '' }) }
}
