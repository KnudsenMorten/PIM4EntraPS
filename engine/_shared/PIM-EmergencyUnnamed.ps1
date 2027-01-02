<#
  PIM-EmergencyUnnamed.ps1 -- EMERGENCY-UNNAMED-1: while NO emergency account is named, a standing Global Administrator could be the emergency account
  that nobody told PIM Manager about. The engine then changes nothing by itself on such a person: it waits on Operations > Guards.

    When        only while the list of emergency accounts is on record as empty (Get-PimEmergencyListState). A list that could not be read protects
                everybody already; as soon as one account is named, nothing here does anything and what waited goes on.
    Whom        a person who holds Global Administrator for the whole tenant, active and without an end: directly, or through groups all the way.
    What        everything Invoke-PimLastGlobalAdminGuard is asked about (it is the one road of every scope that takes something from a person): switch
                off, delete, offboard, a role, a group or an access package away, an end on something that had none. Also what takes away a group
                through which the person holds the role: the role of that group, its place in another group, or the group itself.
    Asked for   a removal that somebody ordered on the page (the queue) waits too, unless the order says who called this person an ordinary administrator.
    Servers     the server worker switches accounts off in the company's own directory. It reads who holds the role from pim.Settings
                'StandingGlobalAdmins', which the engine keeps; without a list it can use, every account that would go off waits
                (Get-PimUnnamedServerHolds: a hold of its own, scope 'HybridAd', on the same line).
    Not known   who holds Global Administrator can't be read: the last-Global-Administrator guard then holds every change of its step, as always.
                Whether an account is named can't be read: the step holds what it would take away, the log says it once, and the next step asks again.
    The hold    ONE for all these accounts (guard 'engine.emergency-unnamed'), with one line on Home and one mail. A SuperAdmin lets ONE account go, for
                24 hours: whatever PIM Manager does with it in that time, in whichever run. Naming an emergency account ends the hold for all.
  What waits is kept in pim.Settings 'EmergencyUnnamedGuard': { accounts: { <id>: { name; sinceUtc; scopes: { <scope>: { what; run; seenUtc } } } }; mailed; sentUtc }.
#>
Set-StrictMode -Off
if (-not (Get-Command Test-PimEmergencyLikeName -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-InactivitySweep.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-InactivitySweep.ps1') }

function Get-PimUnnamedGuardId { <# PURE. LITERAL. #> 'engine.emergency-unnamed' }
function Get-PimUnnamedScope { <# PURE. LITERAL. The one hold of this guard. #> 'Global Administrators' }
function Get-PimUnnamedServerScope { <# PURE. LITERAL. The hold of the server worker. #> 'HybridAd' }
function Get-PimUnnamedStateName { <# PURE. LITERAL. #> 'EmergencyUnnamedGuard' }
function Get-PimUnnamedStandingName { <# PURE. LITERAL. Who is Global Administrator without an end, for the server worker. #> 'StandingGlobalAdmins' }
function Get-PimUnnamedWhy {
    <# PURE. LITERAL. Why one waits, for the run and its log. -Group: what waits is a change on a group. #>
    param([switch]$Group)
    return "no emergency account is named, and $(if ($Group) { 'somebody in this group' } else { 'this person' }) is Global Administrator without an end. Name your emergency accounts on the page Emergency access, or let this one go on Operations > Guards"
}

function Get-PimUnnamedPlanHash {
    <# PURE. What a SuperAdmin lets go: this account, by its name and its id. Another account that gets the name later is not covered. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Id, [string]$Scope = (Get-PimUnnamedScope))
    return (Get-PimGuardPlanHash -GuardId (Get-PimUnnamedGuardId) -Scope $Scope -Keys @($Name, "id|$Id"))
}

function Get-PimUnnamedWhat {
    <# PURE. What PIM Manager would do, in words. #>
    param([string]$Action, [string]$Scope)
    switch ("$Action") { 'group' { return 'take away a group through which it is Global Administrator' } 'queue' { return 'carry out a removal from Pending changes' } 'delete' { return 'delete the account' } 'disable' { return $(if ($Scope -eq 'AdminOffboarding') { 'offboard the account' } else { 'switch the account off' }) } 'end date' { return 'give its access an end date' } 'memberships' { return 'take its access away' } }
    return $(if ($Scope -in 'EntraRoles', 'EntraRolesDirect') { 'take a role away' } elseif ($Scope -eq 'AdminOffboarding') { 'take its access away' } else { 'take a place in a group away' })
}

function Get-PimEmergencyUnnamedState {
    <# Is an emergency account named? named | empty (it is on record that none is) | unknown (that can't be read now) | none (no store in this process).
       A sure answer is kept for the run (-Context). 'unknown' is kept for one step only (-Step): that step holds what it would take away, and the next
       one asks again, so a list that stays unread costs one question per step. #>
    param([AllowNull()][hashtable]$Context = $null, [string]$Step = '')
    if ($null -ne $Context) {
        if ($Context.ContainsKey('__pimUnnamed')) { return "$($Context['__pimUnnamed'])" }
        if ($Step -and "$($Context['__pimUnnamedUnread'])" -ceq $Step) { return 'unknown' }
    }
    $state = 'none'
    if (Get-Command Get-PimBreakGlassAccountStatus -ErrorAction SilentlyContinue) {
        try { $s = Get-PimBreakGlassAccountStatus; $state = if ("$($s.listState)") { "$($s.listState)" } elseif ($s.storeConfigured) { 'unknown' } else { 'none' } } catch { $state = 'unknown' }
    }
    if ($null -ne $Context) { if ($state -eq 'unknown') { $Context['__pimUnnamedUnread'] = $Step } else { $Context['__pimUnnamed'] = $state } }
    return $state
}

function Test-PimEmergencyUnnamed {
    <# Is it on record that no emergency account is named? Who takes something away asks Get-PimEmergencyUnnamedState: 'unknown' is no "no" there. #>
    param([AllowNull()][hashtable]$Context = $null, [string]$Step = '')
    return ((Get-PimEmergencyUnnamedState -Context $Context -Step $Step) -eq 'empty')
}

function Get-PimUnnamedUnknownWhy { <# PURE. LITERAL. Why a change waits while it is not known whether an emergency account is named. #> return 'it could not be read whether an emergency account is named, so nothing is taken away from this account now. PIM Manager looks again by itself' }

function Add-PimUnnamedUnknownLine {
    <# Said once per run, however many steps and accounts wait. #>
    param([Parameter(Mandatory)][hashtable]$Context, [string]$Scope = '')
    if ($Context['__pimUnnamedUnknownSaid']) { return }
    $Context['__pimUnnamedUnknownSaid'] = $true
    $line = 'It could not be read whether an emergency account is named. Until it can be, nobody is switched off or deleted, and nobody loses a role. PIM Manager looks again by itself.'
    if ($Context['__pimScopeWarnings'] -is [System.Collections.IList]) { [void]$Context['__pimScopeWarnings'].Add($line) }
    Write-Host ("[engine] {0,-20} {1}" -f $Scope, $line) -ForegroundColor Red
}

function Get-PimUnnamedNotebook {
    <# What this run found: held = id -> { name; scopes }; seen = scope -> kind of run that looked at everything there; let = id -> was it let go;
       standing = everybody who holds the role without an end (id -> the person), $null = this run did not read it. #>
    param([Parameter(Mandatory)][hashtable]$Context)
    if (-not ($Context['__pimUnnamedRun'] -is [hashtable])) { $Context['__pimUnnamedRun'] = @{ held = @{}; seen = @{}; let = @{}; releases = $null; standing = $null } }
    return $Context['__pimUnnamedRun']
}

function Test-PimUnnamedLetGo {
    <# Did a SuperAdmin let this account go? Asked once per account and run. -NoRecord: a plan looks and uses nothing. -Look: nothing is used yet, and a
       yes is asked for again when the change is made. #>
    param([Parameter(Mandatory)][hashtable]$Notebook, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Id, [string]$Scope = (Get-PimUnnamedScope), [string]$RunKind = '', [switch]$NoRecord, [switch]$Look)
    if (-not $Notebook.let.ContainsKey($Id)) {
        if ($null -eq $Notebook.releases) { $Notebook.releases = @(if (Get-Command Get-PimGuardReleases -ErrorAction SilentlyContinue) { Get-PimGuardReleases }) }
        $h = Get-PimUnnamedPlanHash -Name $Name -Id $Id -Scope $Scope
        $rel = if ($Notebook.releases.Count) { Find-PimGuardRelease -Releases $Notebook.releases -GuardId (Get-PimUnnamedGuardId) -Scope $Scope -PlanHash $h }
        if ($rel -and -not $NoRecord) { $rel = Use-PimGuardRelease -GuardId (Get-PimUnnamedGuardId) -Scope $Scope -PlanHash $h -Requested 1 -RunKind $RunKind -LookOnly:$Look }
        if ($rel -and $Look) { return $true }
        $Notebook.let[$Id] = [bool]$rel
        if ($rel) { Write-Host "  [guard] ${Name}: let go by $($rel.createdBy) until $($rel.expiresUtc)" -ForegroundColor Magenta }
    }
    return $Notebook.let[$Id]
}

function Get-PimUnnamedBehind {
    <# PURE. Whom does a change touch? -From: a person or a group; -To: what it loses (groups, 'role'), empty = everything. The person itself, whatever is
       taken; or everybody who can sign in and holds the role through the group -From, when what it loses is on that way. -Standing: id -> the person. #>
    param([Parameter(Mandatory)][hashtable]$Standing, [string]$From, [AllowNull()][AllowEmptyCollection()][string[]]$To = @(), [switch]$OnlyTheRole)
    $f = "$From".Trim().ToLowerInvariant(); if (-not $f) { return @() }
    $t = @($To | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $way = { param($p) $v = @($p.via); -not $t.Count -or [bool]@($t | Where-Object { $_ -eq 'role' -or $v -contains $_ }).Count }
    if ($Standing.ContainsKey($f)) { $p = $Standing[$f]; if (-not $OnlyTheRole -or (& $way $p)) { return @($p) }; return @() }
    return @($Standing.Values | Where-Object { ($_.on -or $_.goes) -and @($_.via) -contains $f -and (& $way $_) })
}

function Get-PimUnnamedDeletedLines {
    <# Whose line says Deleted now? "<local|central>|<name>" -> $true; $null = could not be read. #>
    try {
        $cs = if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { Get-PimSqlSettingsConnectionString }
        if (-not $cs) { return $null }
        $out = @{}
        foreach ($s in @('local', 'Account-Definitions-Admins'), @('central', 'Account-Definitions-Admins-Central')) {
            foreach ($r in @(Get-PimSqlRows -ConnectionString $cs -Entity $s[1])) { if ($r -and "$($r.AccountStatus)".Trim() -ieq 'Deleted') { $out["$($s[0])|$(Get-PimAdminDeletePinKeyOfRow -Row $r)"] = $true } }
        }
        return $out
    } catch { return $null }
}

function Set-PimUnnamedGoes {
    <# An account that is off can't be used in an emergency, so taking its access away waits for nobody; deleting it can't be undone, and that waits. So one
       that somebody chose to delete keeps its access too: without the role it would no longer count as a Global Administrator at the next run. Marks these
       people (goes). An order counts while the line still says Deleted. Both are read at every call, so once per step, and only when such an account is off;
       not readable = chosen. The order and the line are stored before the lines that take the access away, so a step reads its own lines BEFORE it asks here. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$People = @(), [Parameter(Mandatory)][hashtable]$Notebook)
    $off = @(foreach ($p in @($People)) { if ($p -and -not $p.on) { $p } })
    if ($off.Count) {
        $lib = Join-Path $PSScriptRoot 'PIM-AdminDeletePins.ps1'; $pins = $null
        if (-not (Get-Command Get-PimAdminDeletePins -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $lib)) { . $lib }
        try { $pins = Get-PimAdminDeletePins } catch { $pins = $null }
        $open = @(foreach ($x in $pins) { if ($x -and "$($x.status)" -in 'approved', 'failed') { $x } })
        $lines = if ($open.Count) { Get-PimUnnamedDeletedLines }
        $Notebook.deletes = @{ read = ($null -ne $pins); pins = @(foreach ($x in $open) { if ($null -eq $lines -or $lines.ContainsKey("$($x.source)|$($x.key)")) { $x } }) }
    }
    foreach ($p in $off) {
        $id = "$($p.userId)".Trim(); $name = ("$($p.upn)" -split '@')[0].Trim(); $goes = -not $Notebook.deletes.read
        foreach ($x in $Notebook.deletes.pins) { if ($(if ("$($x.objectId)".Trim()) { "$($x.objectId)".Trim() -ieq $id } else { $name -and "$($x.key)".Trim() -ieq $name })) { $goes = $true } }
        $p | Add-Member -NotePropertyName goes -NotePropertyValue $goes -Force
    }
}

function Get-PimUnnamedHolds {
    <#
      One scope's changes: which of them wait here. -Remove: { key; live = { principalId; groupId | groupIds | a role }; action }; -Users: { key; userId; action };
      -Groups: { key; groupId }, a group that goes as a whole; -Changes: { key; who (people of -Read); action }, for a caller that looked who it is itself.
      -Read: who holds the role (Read-PimLastGaHolders); not readable = nothing is decided here. -Part: the run knows only a part of the changes of
      this scope, so what waited before stays. -NoRecord: a plan. -Look: a yes on Guards counts and is not used yet. Returns key -> the person's name. A change on a group goes when everybody behind it may go.
    #>
    param([Parameter(Mandatory)][string]$Scope, [AllowNull()][AllowEmptyCollection()][object[]]$Remove = @(), [AllowNull()][AllowEmptyCollection()][object[]]$Users = @(),
          [AllowNull()][AllowEmptyCollection()][object[]]$Groups = @(), [AllowNull()][AllowEmptyCollection()][object[]]$Changes = @(),
          [Parameter(Mandatory)][object]$Read, [Parameter(Mandatory)][hashtable]$Context, [string]$RunKind = '', [switch]$Part, [switch]$NoRecord, [switch]$Look)
    $out = @{}
    if (-not $Read.ok) { return $out }
    $nb = Get-PimUnnamedNotebook -Context $Context
    if (-not $Part -and -not $NoRecord) { $nb.seen[$Scope] = $RunKind }
    if ($Read.PSObject.Properties['notRead']) { return $out }   # nothing to ask about, so nobody was looked up
    $who = @{}; foreach ($p in @($Read.standing)) { if ($p -and "$($p.userId)") { $who["$($p.userId)".ToLowerInvariant()] = $p } }
    $nb.standing = $who
    if (-not $who.Count) { return $out }
    Set-PimUnnamedGoes -People @($who.Values) -Notebook $nb
    $all = @(foreach ($r in @($Remove)) {
                if (-not $r -or -not $r.live) { continue }
                $l = $r.live; $self = $who.ContainsKey("$($l.principalId)".Trim().ToLowerInvariant())
                if (-not $self -and "$($l.AssignmentType)" -ieq 'Eligible') { continue }   # what a group could activate is not its way to the role
                $to = @(@($l.groupId) + @($l.groupIds) | Where-Object { "$_".Trim() }) + @(if (Test-PimIsGlobalAdminRole -Live $l) { 'role' })
                if (-not $self -and -not $to.Count) { continue }
                @{ key = "$($r.key)"; who = @(Get-PimUnnamedBehind -Standing $who -From $l.principalId -To $to); action = $(if ($self) { "$($r.action)" } else { 'group' }) }
            }) +
           @(foreach ($u in @($Users)) { if ($u) { @{ key = "$($u.key)"; who = @(Get-PimUnnamedBehind -Standing $who -From $u.userId); action = $(if ("$($u.action)") { "$($u.action)" } else { 'disable' }) } } }) +
           @(foreach ($g in @($Groups)) { if ($g) { @{ key = "$($g.key)"; who = @(Get-PimUnnamedBehind -Standing $who -From $g.groupId); action = 'group' } } }) + @($Changes | Where-Object { $_ })
    $names = @{}
    foreach ($c in $all) {
        foreach ($p in @($c.who)) {
            if (-not $p -or (-not $p.on -and -not $p.goes -and $c.action -ne 'delete')) { continue }   # off, and nobody chose to delete it (Set-PimUnnamedGoes)
            $id = "$($p.userId)".Trim().ToLowerInvariant(); $name = "$($p.upn)".Trim().ToLowerInvariant(); if (-not $name) { $name = $id }
            if (Test-PimUnnamedLetGo -Notebook $nb -Name $name -Id $id -RunKind $RunKind -NoRecord:$NoRecord -Look:$Look) { continue }
            $k = $c.key.Trim().ToLowerInvariant(); if (-not $out.ContainsKey($k)) { $out[$k] = $name }; $names[$name] = $true
            if (-not $nb.held.ContainsKey($id)) { $nb.held[$id] = @{ name = $name; scopes = @{} } }
            $nb.held[$id].scopes[$Scope] = @{ what = (Get-PimUnnamedWhat -Action $c.action -Scope $Scope); run = $RunKind; plan = [bool]$NoRecord }
        }
    }
    if ($out.Count) {
        $names = @($names.Keys | Sort-Object)
        # the mark at the end says that something really waits; a plan holds nothing, so it has none
        $line = "$($names.Count) $(if ($names.Count -eq 1) { 'account waits' } else { 'accounts wait' }) ($(@($names | Select-Object -First 25) -join ', ')): $(Get-PimUnnamedWhy)$(if (-not $NoRecord) { ' [EMERGENCY-UNNAMED]' })"
        if ($Context['__pimScopeWarnings'] -is [System.Collections.IList]) { [void]$Context['__pimScopeWarnings'].Add($line) }
        Write-Host ("[engine] {0,-20} {1}" -f $Scope, $line) -ForegroundColor Red
    }
    return $out
}

function Get-PimUnnamedHeldCount {
    <# PURE over the Context. How many accounts wait in one scope of this run. What a plan would hold does not count. #>
    param([AllowNull()][hashtable]$Context, [string]$Scope)
    if ($null -eq $Context -or -not ($Context['__pimUnnamedRun'] -is [hashtable])) { return 0 }
    return @($Context['__pimUnnamedRun'].held.Values | Where-Object { $_.scopes.ContainsKey($Scope) -and -not $_.scopes[$Scope].plan }).Count
}

function ConvertFrom-PimUnnamedState {
    <# PURE. The stored text -> @{ accounts = id -> @{ name; sinceUtc; scopes = scope -> @{ what; run; seenUtc } }; mailed; sentUtc }. Damaged = as if nothing waited. #>
    param([AllowNull()][string]$Text)
    $o = @{ accounts = @{}; mailed = @(); sentUtc = '' }
    if (-not "$Text".Trim()) { return $o }
    try { $j = "$Text" | ConvertFrom-Json -ErrorAction Stop } catch { return $o }
    $iso = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime().ToString('o') } else { "$v" } }
    if ($j.accounts) {
        foreach ($p in $j.accounts.PSObject.Properties) {
            $s = @{}; if ($p.Value.scopes) { foreach ($q in $p.Value.scopes.PSObject.Properties) { $s[$q.Name] = @{ what = "$($q.Value.what)"; run = "$($q.Value.run)"; seenUtc = (& $iso $q.Value.seenUtc) } } }
            $o.accounts[$p.Name] = @{ name = "$($p.Value.name)"; sinceUtc = (& $iso $p.Value.sinceUtc); scopes = $s }
        }
    }
    $o.mailed = @(@($j.mailed) | Where-Object { "$_" }); $o.sentUtc = & $iso $j.sentUtc
    return $o
}

function Update-PimUnnamedState {
    <#
      PURE. What waits after this run: what it held is added; a scope it looked at in full and holds nothing of any more leaves, when it is a run that sees
      what the earlier one saw (a run of selected changes sees only those; a Full sees all of a Delta, a Full with -Prune all of a Full).
      -Standing: everybody who holds the role without an end, read in full (id -> the person): who is not among them leaves. $null = not read.
      A step that no run held for 7 days leaves too, and stands in 'dropped' ( "<name>: <what>" ).
    #>
    param([Parameter(Mandatory)][hashtable]$State, [Parameter(Mandatory)][hashtable]$Held, [Parameter(Mandatory)][hashtable]$Seen, [AllowNull()][hashtable]$Standing = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $acc = @{}; $now = $NowUtc.ToUniversalTime(); $dropped = [System.Collections.Generic.List[string]]::new()
    $at = { param($v) try { ([datetimeoffset]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime } catch { $null } }
    foreach ($id in @($State.accounts.Keys)) {
        $a = $State.accounts[$id]; $keep = @{}
        if ($null -ne $Standing -and -not $Standing.ContainsKey($id) -and -not $Held.ContainsKey($id)) { continue }
        foreach ($s in @($a.scopes.Keys)) {
            $last = & $at $a.scopes[$s].seenUtc
            if ($last -and ($now - $last).TotalDays -ge 7 -and -not ($Held.ContainsKey($id) -and $Held[$id].scopes.ContainsKey($s))) { $dropped.Add("$($a.name): $($a.scopes[$s].what)"); continue }
            $was = "$($a.scopes[$s].run)" -replace '\+Queue', ''; $kind = "$($Seen[$s])"
            $sees = $Seen.ContainsKey($s) -and $kind -notmatch '\+Queue' -and (-not $was -or $was -eq $kind -or ($kind -like 'Full*' -and $was -eq 'Delta') -or ($kind -eq 'Full+Prune' -and $was -eq 'Full'))
            if (-not $sees) { $keep[$s] = $a.scopes[$s] }
        }
        if ($keep.Count -or $Held.ContainsKey($id)) { $acc[$id] = @{ name = $a.name; sinceUtc = $a.sinceUtc; scopes = $keep } }
    }
    foreach ($id in @($Held.Keys)) {
        if (-not $acc.ContainsKey($id)) { $acc[$id] = @{ name = ''; sinceUtc = $NowUtc.ToUniversalTime().ToString('o'); scopes = @{} } }
        $acc[$id].name = $Held[$id].name
        foreach ($s in @($Held[$id].scopes.Keys)) {
            # when it was held last is written once a day, so a run that finds the same writes nothing
            $old = if ($State.accounts.ContainsKey($id) -and $State.accounts[$id].scopes.ContainsKey($s)) { "$($State.accounts[$id].scopes[$s].seenUtc)" }; $o = & $at $old
            $acc[$id].scopes[$s] = @{ what = $Held[$id].scopes[$s].what; run = $Held[$id].scopes[$s].run; seenUtc = $(if ($o -and ($now - $o).TotalDays -lt 1) { $old } else { $now.ToString('o') }) }
        }
    }
    return @{ accounts = $acc; mailed = @($State.mailed); sentUtc = "$($State.sentUtc)"; dropped = $dropped.ToArray() }
}

function ConvertTo-PimUnnamedJson {
    <# PURE. The state as text; the same content = the same text. #>
    param([Parameter(Mandatory)][hashtable]$State)
    $acc = [ordered]@{}
    foreach ($id in @($State.accounts.Keys | Sort-Object)) {
        $a = $State.accounts[$id]; $s = [ordered]@{}; foreach ($k in @($a.scopes.Keys | Sort-Object)) { $s[$k] = [ordered]@{ what = $a.scopes[$k].what; run = $a.scopes[$k].run; seenUtc = "$($a.scopes[$k].seenUtc)" } }
        $acc[$id] = [ordered]@{ name = $a.name; sinceUtc = $a.sinceUtc; scopes = $s }
    }
    return (ConvertTo-Json -InputObject ([ordered]@{ accounts = $acc; mailed = @($State.mailed); sentUtc = "$($State.sentUtc)" }) -Depth 8 -Compress)
}

function Get-PimUnnamedList {
    <# PURE. The accounts of a state, for the page and the mail: @( @{ id; name; sinceUtc; what } ), by name. #>
    param([Parameter(Mandatory)][hashtable]$State)
    return @(@(foreach ($id in @($State.accounts.Keys)) { $a = $State.accounts[$id]; [pscustomobject]@{ id = $id; name = $a.name; sinceUtc = $a.sinceUtc; what = (@($a.scopes.Values | ForEach-Object { $_.what } | Sort-Object -Unique) -join ' and ') } }) | Sort-Object name, id)
}

function New-PimUnnamedHold {
    <# PURE. The one line of the Guards page for these accounts. -Only: the part of it for one account (its id): what a SuperAdmin lets go. #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$List, [datetime]$NowUtc = [datetime]::UtcNow, [string]$Only = '', [string]$Scope = (Get-PimUnnamedScope))
    $l = @($List | Where-Object { $_ -and (-not $Only -or $_.id -ieq $Only) }); if (-not $l.Count) { return $null }
    $keys = @($l | ForEach-Object { $_.name; "id|$($_.id)" })
    return [pscustomobject][ordered]@{ guardId = (Get-PimUnnamedGuardId); scope = $Scope; planHash = (Get-PimGuardPlanHash -GuardId (Get-PimUnnamedGuardId) -Scope $Scope -Keys $keys)
        count = $l.Count; items = @($l | ForEach-Object { $_.name }); itemsTruncated = $false; accounts = $l; measured = @{ held = $l.Count }; runKind = ''
        firstSeenUtc = "$(@($l | ForEach-Object { $_.sinceUtc } | Sort-Object)[0])"; lastSeenUtc = $NowUtc.ToUniversalTime().ToString('o') }
}

function Get-PimUnnamedReason {
    <# PURE. Why the accounts of a hold wait, in words. An account of the server worker of whom it is not known whether it is one (unsure) carries its own reason (why). #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$List = @())
    $dark = @($List | Where-Object { $_ -and $_.unsure }); $no = 'no emergency account is named'; if (-not $dark.Count) { return $no }
    $why = @($dark | ForEach-Object { "$($_.why)".Trim() } | Where-Object { $_ } | Select-Object -Unique) -join '; '
    $n = @($List | Where-Object { $_ }).Count
    $them = if ($n -eq 1) { 'it is' } elseif ($dark.Count -eq $n) { 'they are' } else { "$($dark.Count) of them $(if ($dark.Count -eq 1) { 'is' } else { 'are' })" }
    return "$(if ($dark.Count -lt $n) { "$no and " })it is not known whether $them Global Administrator$(if ($why) { ": $why" })"
}

function Get-PimUnnamedNotice {
    <# PURE. The red line on Home: who waits, since when, and the two ways out. -Hold: the engine's hold, the server worker's, or both. #>
    param([Parameter(Mandatory)][object[]]$Hold)
    $l = @(@($Hold | ForEach-Object { $_.accounts } | Where-Object { $_ }) | Sort-Object { "$($_.name)" }); $n = $l.Count
    $sure = -not @($l | Where-Object { $_.unsure }).Count   # the server worker could not check who is one
    $day = { param($v) if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('yyyy-MM-dd') }; try { ([datetimeoffset]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime.ToString('yyyy-MM-dd') } catch { '' } }
    $who = @($l | Select-Object -First 5 | ForEach-Object { "$($_.name) (since $(& $day $_.sinceUtc))" }) -join ', '
    return [ordered]@{ id = 'emergency-unnamed-held'; sev = 'red'; tab = 'guards'
        text = "$(if ($n -eq 1) { "$(if ($sure) { 'A Global Administrator' } else { 'An account' }) waits" } else { "$n $(if ($sure) { 'Global Administrators' } else { 'accounts' }) wait" }): $who$(if ($n -gt 5) { " and $($n - 5) more" }). PIM Manager changes nothing on $(if ($n -eq 1) { 'this account' } else { 'these accounts' }), because $(Get-PimUnnamedReason -List $l). Is $(if ($n -eq 1) { 'it' } else { 'one of them' }) an ordinary administrator? Let it go on Guards."
        more = [ordered]@{ text = 'Name an emergency account'; tab = 'emergency' } }
}

function Get-PimUnnamedRowField { <# PURE. One field of a row, as text. #> param([AllowNull()][object]$Row, [string]$Name) if ($Row -is [System.Collections.IDictionary]) { return "$($Row[$Name])".Trim() }; return "$($Row.$Name)".Trim() }

function Test-PimUnnamedRowNoEnd {
    <# PURE. Has this stored row no usable end? An end that can't be read is none. #>
    param([AllowNull()][object]$Row)
    $v = if ($Row -is [System.Collections.IDictionary]) { $Row['end'] } else { $Row.end }
    if ($v -is [datetime]) { return ($v.Year -ge 9000) }; if (-not "$v".Trim()) { return $true }
    try { return ([datetimeoffset]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture).Year -ge 9000) } catch { return $true }
}

function Test-PimUnnamedRowGa {
    <# PURE. Is this row Global Administrator itself, active and for the whole tenant? #>
    param([AllowNull()][object]$Row)
    return ((Get-PimUnnamedRowField $Row 'type') -eq 'entra-role' -and (Get-PimUnnamedRowField $Row 'roleDefinitionId').ToLowerInvariant().EndsWith((Get-PimGlobalAdminRoleId)) -and (Get-PimUnnamedRowField $Row 'directoryScopeId') -in '', '/' -and -not (Test-PimUnnamedRowEligible $Row))
}

function Test-PimUnnamedRowEligible {
    <# PURE. Is this row about eligible access? Read as Revoke reads it: assignmentType, else memberType, else state. #>
    param([AllowNull()][object]$Row)
    foreach ($n in 'assignmentType', 'memberType', 'state') { $v = Get-PimUnnamedRowField $Row $n; if ($v) { return ($v -match '^(?i)eligib') } }
    return $false
}

function Get-PimUnnamedPaths {
    <#
      Which of these groups lead to Global Administrator without an end, also through groups in groups? -Read { param([string[]]$Ids) -> @{ ok; rows } }: the
      stored rows of these principals; it is asked once per level, never per row, and every group once, so a ring of groups ends. -People: whose own
      rows are read along in the first question. Returns @{ ok; leads = group id -> $true; own = '<person>|<group>' -> their stored rows }. ok = $false:
      not everything could be read, or the groups go deeper than 10 levels.
    #>
    param([AllowNull()][AllowEmptyCollection()][string[]]$Groups = @(), [AllowNull()][AllowEmptyCollection()][string[]]$People = @(), [Parameter(Mandatory)][hashtable]$StoredGa, [Parameter(Mandatory)][scriptblock]$Read)
    $o = @{ ok = [bool]$StoredGa.ok; leads = @{}; own = @{} }; if (-not $o.ok) { return $o }
    foreach ($s in @($StoredGa.rows)) { if ($null -ne $s -and (Test-PimUnnamedRowGa $s) -and (Test-PimUnnamedRowNoEnd $s)) { $o.leads[(Get-PimUnnamedRowField $s 'principalId').ToLowerInvariant()] = $true } }
    $clean = { param($l) @($l | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique) }
    $todo = @(& $clean $Groups); $also = @(& $clean $People); $done = @{}; $up = @{}; $level = 0
    while ($todo.Count) {
        if (++$level -gt 10) { $o.ok = $false; break }
        $a = & $Read @($todo + $also); $also = @()
        if (-not $a -or -not $a.ok) { $o.ok = $false; break }
        foreach ($g in $todo) { $done[$g] = $true }
        foreach ($r in @($a.rows)) {
            if ($null -eq $r -or (Get-PimUnnamedRowField $r 'type') -ne 'pim-for-groups') { continue }
            $p = (Get-PimUnnamedRowField $r 'principalId').ToLowerInvariant(); $g = (Get-PimUnnamedRowField $r 'groupId').ToLowerInvariant(); if (-not $p -or -not $g) { continue }
            $o.own["$p|$g"] = [object[]](@($o.own["$p|$g"] | Where-Object { $null -ne $_ }) + @($r))
            if ($done.ContainsKey($p) -and (Get-PimUnnamedRowField $r 'accessId') -in '', 'member' -and -not (Test-PimUnnamedRowEligible $r) -and (Test-PimUnnamedRowNoEnd $r)) { if (-not $up[$p]) { $up[$p] = @{} }; $up[$p][$g] = $true }
        }
        $todo = @(foreach ($p in @($todo)) { if ($up[$p]) { foreach ($g in $up[$p].Keys) { if (-not $done.ContainsKey($g)) { $g } } } }) | Select-Object -Unique
        $todo = @($todo | Where-Object { $_ })
    }
    do { $more = $false; foreach ($p in @($up.Keys)) { if (-not $o.leads[$p] -and @($up[$p].Keys | Where-Object { $o.leads[$_] }).Count) { $o.leads[$p] = $true; $more = $true } } } while ($more)
    return $o
}

function Get-PimUnnamedAsk {
    <#
      PURE. The page's half: whose Global Administrator would these rows (Revoke, Make eligible) take away, that has no end? -StoredGa: every stored
      Global Administrator row (Get-PimManagerMakeEligibleStoredGaRows: ok; rows; principals). -Paths: which groups lead to it (Get-PimUnnamedPaths).
      A row counts when it is the role itself for the whole tenant, or a permanent membership of a group that leads to it. Whether it is active and has an
      end comes from what is stored about that person, never from the request; not stored, or not readable = such a row counts. Groups and apps never do.
      Returns @( @{ id; name; entry } ), each person once; entry = what goes on the emergency list.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Rows = @(), [Parameter(Mandatory)][hashtable]$StoredGa, [AllowNull()][hashtable]$Paths = $null)
    $get = { param($r, $n) Get-PimUnnamedRowField $r $n }
    $has = @{}; $for = @{}
    foreach ($s in @($StoredGa.rows)) { if ($null -ne $s -and (Test-PimUnnamedRowGa $s)) { $k = (& $get $s 'principalId').ToLowerInvariant(); $has[$k] = $true; if (Test-PimUnnamedRowNoEnd $s) { $for[$k] = $true } } }
    if (-not $Paths) { $Paths = @{ ok = [bool]$StoredGa.ok; leads = $for; own = @{} } }
    $out = [ordered]@{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $id = (& $get $r 'principalId').ToLowerInvariant(); if (-not $id -or $out.Contains($id)) { continue }
        $info = if ($StoredGa.principals -is [hashtable]) { $StoredGa.principals[$id] }
        $kind = if ($info -and "$($info.kind)") { "$($info.kind)" } else { & $get $r 'principalKind' }
        if ($kind -and $kind -notmatch '(?i)user$') { continue }
        if (Test-PimUnnamedRowGa $r) { if ($StoredGa.ok -and $has[$id] -and -not $for[$id]) { continue } }
        elseif ((& $get $r 'type') -eq 'pim-for-groups' -and (& $get $r 'accessId') -in '', 'member' -and -not (Test-PimUnnamedRowEligible $r)) {
            $g = (& $get $r 'groupId').ToLowerInvariant()
            if ($Paths.ok -and -not $Paths.leads[$g]) { continue }
            $own = @($Paths.own["$id|$g"] | Where-Object { $null -ne $_ })
            if ($own.Count -and -not @($own | Where-Object { (& $get $_ 'accessId') -in '', 'member' -and -not (Test-PimUnnamedRowEligible $_) -and (Test-PimUnnamedRowNoEnd $_) }).Count) { continue }
        }
        else { continue }
        $upn = if ($info -and "$($info.upn)") { "$($info.upn)" } elseif ((& $get $r 'principalUpn') -match '@') { & $get $r 'principalUpn' } elseif ((& $get $r 'principal') -match '^[^@\s]+@[^@\s]+$') { & $get $r 'principal' } else { '' }
        $out[$id] = [pscustomobject][ordered]@{ id = $id; name = $(if ($upn) { $upn } elseif (& $get $r 'principal') { & $get $r 'principal' } else { $id }); entry = $(if ($upn) { $upn.ToLowerInvariant() } else { $id }) }
    }
    return @($out.Values)
}

function Get-PimUnnamedImportHint {
    <#
      PURE. Does an account that comes into PIM Manager look like an emergency account? It is Global Administrator without an end (by itself, or by a
      permanent membership of a group that leads to it: -GroupIds, -Paths), or its name says so. $null = no. -StoredGa not readable: only the name is judged.
    #>
    param([Parameter(Mandatory)][string]$Upn, [string]$ObjectId = '', [string]$DisplayName = '', [string[]]$GroupIds = @(), [Parameter(Mandatory)][hashtable]$StoredGa, [AllowNull()][hashtable]$Paths = $null)
    if ($Paths -and -not $Paths.ok) { $Paths = $null }
    $u = $Upn.Trim().ToLowerInvariant(); $id = $ObjectId.Trim().ToLowerInvariant(); $ga = $false
    if (-not $id -and $StoredGa.principals -is [hashtable]) { foreach ($k in $StoredGa.principals.Keys) { if ("$($StoredGa.principals[$k].upn)" -ieq $u) { $id = $k; break } } }
    if ($StoredGa.ok -and $id) {
        $rows = @(@($StoredGa.rows | Where-Object { $_ -and "$($_.principalId)" -ieq $id }) + @($GroupIds | Where-Object { "$_".Trim() } | ForEach-Object { [pscustomobject]@{ type = 'pim-for-groups'; principalId = $id; principalKind = 'user'; groupId = "$_"; accessId = 'member'; state = 'active'; end = '' } }))
        $ga = [bool]@(Get-PimUnnamedAsk -Rows $rows -StoredGa $StoredGa -Paths $Paths).Count
    }
    if (-not $ga -and -not (Test-PimEmergencyLikeName "$Upn $DisplayName")) { return $null }
    return [ordered]@{ accounts = @([pscustomobject][ordered]@{ id = $(if ($id) { $id } else { $u }); name = $Upn.Trim(); entry = $u }); because = $(if ($ga) { 'It is Global Administrator without an end date.' } else { 'Its name looks like one.' }) }
}

function Get-PimUnnamedNoAnswer {
    <# PURE. The accounts of the question that nobody answered 'ordinary administrator' for. -Ordinary: the ids the page sent. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Accounts = @(), [AllowNull()][AllowEmptyCollection()][object[]]$Ordinary = @())
    $yes = @{}; foreach ($o in @($Ordinary)) { if ("$o".Trim()) { $yes["$o".Trim().ToLowerInvariant()] = $true } }
    return @(@($Accounts) | Where-Object { $_ -and -not $yes.ContainsKey("$($_.id)") })
}

function New-PimUnnamedOrdinaryMark {
    <# PURE. What stands on an order of the queue when somebody answered "an ordinary administrator": which account, who said so, with which role, and when. #>
    param([Parameter(Mandatory)][string]$Id, [string]$By = '', [string]$Role = '', [datetime]$NowUtc = [datetime]::UtcNow)
    return [ordered]@{ ids = @($Id.Trim().ToLowerInvariant()); by = "$By"; role = "$Role"; atUtc = $NowUtc.ToUniversalTime().ToString('o') }
}

function Get-PimUnnamedOrdinaryMark {
    <# PURE. The answer on an order, when it counts: it names who gave it, and that was a SuperAdmin. Else $null: the order waits like one without an answer. #>
    param([AllowNull()][object]$Payload)
    $m = if ($Payload) { $Payload.ordinary }
    if ($m -and "$($m.by)".Trim() -and "$($m.role)" -ceq 'SuperAdmin') { return $m }
    return $null
}

function Save-PimUnnamedOrdinaryMark {
    <# The answer on an order that waits already (the same change asked for again adds none). THROWS when it cannot be written. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$EntryId, [Parameter(Mandatory)][object]$Mark)
    [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Parameters @{ id = [guid]$EntryId; j = (ConvertTo-Json -InputObject $Mark -Compress -Depth 4) } `
        -Sql "UPDATE pim.ChangeQueue SET Payload = JSON_MODIFY(Payload, '`$.ordinary', JSON_QUERY(@j)) WHERE Id = @id AND Status IN ('pending', 'committed') AND ISJSON(Payload) = 1;")
}

function Get-PimUnnamedOrderTail { <# PURE. LITERAL. The end of the text on an order that waits for this reason: by it the next turn knows it again. #> return 'Name your emergency accounts on the page Emergency access, or let this one go on Operations > Guards.' }
function Test-PimUnnamedOrderWaits { <# PURE. Did the last look leave this order waiting for this reason? #> param([AllowNull()][object]$Entry) return ("$($Entry.lastError)".TrimEnd().EndsWith((Get-PimUnnamedOrderTail), [StringComparison]::Ordinal)) }

function Test-PimUnnamedOrderRecent {
    <# PURE. Does this order wait, and was it looked at less than 4 minutes ago (the queue has its turn every 5)? Then the answer is still the same, unless somebody said something since:
       a yes on Guards (-Releases) or the answer on the order itself. The clocks of the page and the database may differ a little (2 minutes). #>
    param([AllowNull()][object]$Entry, [AllowNull()][AllowEmptyCollection()][object[]]$Releases = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not (Test-PimUnnamedOrderWaits -Entry $Entry)) { return $false }
    $at = { param($v) if ($v -is [datetime]) { return [datetime]::SpecifyKind($v, 'Utc') }; try { [datetimeoffset]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime } catch { $null } }
    $look = & $at $Entry.lastAttemptUtc; $now = $NowUtc.ToUniversalTime()
    if (-not $look -or $look -gt $now.AddMinutes(2) -or ($now - $look).TotalMinutes -ge 4) { return $false }
    $mark = Get-PimUnnamedOrdinaryMark -Payload $Entry.payload
    $said = @(if ($mark) { $mark.atUtc }) + @(foreach ($r in @($Releases)) { if ($r -and "$($r.guardId)" -ieq (Get-PimUnnamedGuardId)) { $r.createdUtc; $r.approvedUtc } })
    return -not @($said | Where-Object { "$_".Trim() } | Where-Object { $d = & $at $_; -not $d -or $d -gt $look.AddMinutes(-2) }).Count
}

function Get-PimUnnamedNewOrders {
    <# THE SCHEDULER, between two jobs: which confirmed orders are a reason to give the queue its turn now? All, but one that waits for this reason only when
       somebody said something since the last look: a yes on Guards, the answer on the order, or an emergency account that is named. None waits = no read. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Entries = @())
    $all = @($Entries | Where-Object { $_ }); if (-not @($all | Where-Object { Test-PimUnnamedOrderWaits -Entry $_ }).Count) { return $all }
    try {
        if ("$((Get-PimBreakGlassAccountStatus -NoCache).listState)" -ne 'empty') { return $all }
        $yes = @(Get-PimGuardReleases)
        return @($all | Where-Object { -not (Test-PimUnnamedOrderRecent -Entry $_ -Releases $yes) })
    } catch { return $all }
}

function Get-PimUnnamedOrderCandidates {
    <# PURE. What one order takes away that can matter here (Get-PimLastGaActionCandidates); "make eligible" takes the active right away. Nothing = not asked about. #>
    param([Parameter(Mandatory)][object]$Payload)
    $p = $Payload
    if ("$($p.type)" -eq 'make-eligible') {
        $type = switch ("$($p.kind)") { 'entra-role' { 'entra-role-revoke' } 'pim-for-groups' { 'group-assignment-revoke' } default { '' } }
        $p = [pscustomobject]@{ type = $type; principalId = "$($p.principalId)"; roleDefinitionId = "$($p.roleDefinitionId)"; directoryScopeId = "$($p.directoryScopeId)"; groupId = "$($p.groupId)"; accessId = "$($p.accessId)"; assignmentType = 'Active' }
    }
    return @(Get-PimLastGaActionCandidates -Payload $p | Where-Object { $_.type -ne 'e' })
}

function Get-PimUnnamedUnknownAnswer {
    <# PURE. The answer of an order while it is not known whether an emergency account is named: it waits, and no try is counted. #>
    param([string]$About = '')
    return [pscustomobject]@{ ok = $false; terminal = $false; noAttempt = $true; verification = 'none'; unread = $true; detail = "This change$(if ($About) { " ($About)" }) waits, nothing was changed: it could not be read whether an emergency account is named. It is tried again at the next run." }
}

function Get-PimUnnamedQueueWaits {
    <#
      THE QUEUE, at the start of a turn, before anything is counted, claimed or written down: which orders wait because no emergency account is named?
      -> @{ waits = id -> the answer; unread = id -> the answer (it could not be read who is Global Administrator, or whether an account is named); later }. All orders are asked over ONE
      read. later = $true: every one of them was looked at less than 4 minutes ago and nobody said anything since, so nothing was read. Never throws.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Entries = @(), [Parameter(Mandatory)][hashtable]$Run, [scriptblock]$Get = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = @{ waits = @{}; unread = @{}; later = $false }
    $state = Get-PimEmergencyUnnamedState -Context $Run -Step 'queue'
    if ($state -notin 'empty', 'unknown') { return $o }
    $mine = @($Entries | Where-Object { $_ -and $_.payload -and @(Get-PimUnnamedOrderCandidates -Payload $_.payload).Count }); if (-not $mine.Count) { return $o }
    if ($state -eq 'unknown') { $a = Get-PimUnnamedUnknownAnswer; foreach ($e in $mine) { $o.unread["$($e.id)"] = $a }; return $o }
    if (-not @($mine | Where-Object { -not (Test-PimUnnamedOrderWaits -Entry $_) }).Count) {
        $nb = Get-PimUnnamedNotebook -Context $Run
        if ($null -eq $nb.releases) { $nb.releases = @(if (Get-Command Get-PimGuardReleases -ErrorAction SilentlyContinue) { Get-PimGuardReleases }) }
        $o.later = -not @($mine | Where-Object { -not (Test-PimUnnamedOrderRecent -Entry $_ -Releases $nb.releases -NowUtc $NowUtc) }).Count
    }
    foreach ($e in $mine) {
        if ($o.later) { $o.waits["$($e.id)"] = [pscustomobject]@{ detail = "$($e.lastError)" }; continue }
        try { $a = Get-PimUnnamedActionWait -Payload $e.payload -EntryId "$($e.id)" -Run $Run -Get $Get -Look }
        catch { $a = [pscustomobject]@{ unread = $true; detail = "This change waits, nothing was changed: it could not be checked whether this is the emergency account ($($_.Exception.Message)). It is tried again at the next run." } }
        if ($a) { if ($a.unread) { $o.unread["$($e.id)"] = $a } else { $o.waits["$($e.id)"] = $a } }
    }
    return $o
}

function Get-PimUnnamedActionWait {
    <#
      THE QUEUE, right before one order is carried out: does it take Global Administrator from somebody who holds it without an end, directly or through a
      group, while no emergency account is named, and nobody said on the order that this is an ordinary administrator? $null = go ahead. Else the answer
      of the action: it waits on Operations > Guards, the order stays and no try is counted. -Run: the notebook of this turn of the queue. -Read: who
      holds the role, when the caller read it already; else -Get reads it, once per turn. -Look: a yes on Guards is not used yet. An order for one kind of access that has an end is not asked about.
    #>
    param([Parameter(Mandatory)][object]$Payload, [string]$EntryId = '', [Parameter(Mandatory)][hashtable]$Run, [AllowNull()][object]$Read = $null, [scriptblock]$Get = $null, [switch]$Look)
    $state = Get-PimEmergencyUnnamedState -Context $Run -Step "queue|$EntryId"
    if ($state -notin 'empty', 'unknown') { return $null }
    $cand = @(Get-PimUnnamedOrderCandidates -Payload $Payload); if (-not $cand.Count) { return $null }
    $about = @('principalUpn', 'principalName', 'principal', 'groupName' | ForEach-Object { "$($Payload.$_)".Trim() } | Where-Object { $_ } | Select-Object -Unique) -join ', '; if (-not $about) { $about = "$($cand[0].from)" }
    if ($state -eq 'unknown') { return (Get-PimUnnamedUnknownAnswer -About $about) }
    $wait = { param($why) [pscustomobject]@{ ok = $false; terminal = $false; noAttempt = $true; verification = 'none'; detail = "This change ($about) waits, nothing was changed: $why" } }
    if (-not $Read) {
        $holders = if ($Get) { { param($s) Get-PimGlobalAdminHolders -Get $Get -Seconds $s } } else { $null }
        $Read = Read-PimLastGaHolders -State (Get-PimLastGaState -Context $Run) -GetHolders $holders
        if (-not $Read.ok) { return (& $wait "PIM Manager could not check who is Global Administrator. The reason: $($Read.error). It is tried again at the next run." | Add-Member -NotePropertyName unread -NotePropertyValue $true -PassThru) }
    }
    $standing = @{}; foreach ($x in @($Read.standing)) { if ($x) { $standing["$($x.userId)".ToLowerInvariant()] = $x } }
    # who was chosen for deletion, read anew for every order and at both looks (a turn can take minutes), and BEFORE it is asked who is behind a group:
    # somebody who is off counts there only when chosen
    Set-PimUnnamedGoes -People @($standing.Values) -Notebook (Get-PimUnnamedNotebook -Context $Run)
    $said = @{}; $mark = Get-PimUnnamedOrdinaryMark -Payload $Payload; if ($mark) { foreach ($i in @($mark.ids)) { if ("$i".Trim()) { $said["$i".Trim().ToLowerInvariant()] = $true } } }
    $who = @{}
    foreach ($c in $cand) {
        $to = @(if ($c.kind -eq 'link') { if ("$($c.to)" -eq (Get-PimLastGaRoleNode)) { 'role' } else { "$($c.to)" } })
        foreach ($x in @(Get-PimUnnamedBehind -Standing $standing -From $c.from -To $to -OnlyTheRole)) { if ($x -and -not $said.ContainsKey("$($x.userId)".ToLowerInvariant())) { $who["$($x.userId)"] = $x } }
    }
    if (-not $who.Count) { return $null }
    $held = Get-PimUnnamedHolds -Scope 'Queue' -Changes @(@{ key = "queue|$EntryId"; who = @($who.Values); action = 'queue' }) -Read $Read -Context $Run -RunKind 'queue' -Part -Look:$Look
    if (-not $held.Count) { return $null }
    $names = @($who.Values | ForEach-Object { "$($_.upn)" } | Sort-Object) -join ', '
    return (& $wait "no emergency account is named, and $names $(if ($who.Count -eq 1) { 'is' } else { 'are' }) Global Administrator without an end. $(Get-PimUnnamedOrderTail)")
}

function Complete-PimUnnamedQueue {
    <# The end of a turn of the queue: who waits goes to Guards, and an order that is gone or was carried out leaves it. -Part: not every order was looked at.
       -Idle: there was nothing to carry out; then only what an earlier turn left on Guards is looked at. #>
    param([Parameter(Mandatory)][hashtable]$Run, [switch]$Part, [switch]$Idle)
    try {
        if ($Idle -and -not @(Get-PimUnnamedStoredHolds).Count) { return }
        if (-not $Part) { (Get-PimUnnamedNotebook -Context $Run).seen['Queue'] = 'queue' }
        Save-PimUnnamedRun -Context $Run
    } catch { Write-Warning "  [guard] what waits while no emergency account is named was not written down ($($_.Exception.Message)); it waits all the same" }
}

function Get-PimUnnamedStoredHolds {
    <# What waits because no emergency account is named: the engine's hold and the server worker's, as stored. -Fresh reads now and throws when it can't. #>
    param([switch]$Fresh)
    $all = @(Get-PimGuardHolds -Fresh:$Fresh)
    return @(foreach ($sc in (Get-PimUnnamedScope), (Get-PimUnnamedServerScope)) { $h = Get-PimGuardHold -Holds $all -GuardId (Get-PimUnnamedGuardId) -Scope $sc; if ($h) { $h } })
}

function Get-PimUnnamedShownHolds {
    <#
      The holds as the page shows them (-Holds: everything that is held). As soon as an emergency account is named, wherever that was done, what waited
      because of it is no hold any more: it leaves the list here, and the store with it. Nothing of this kind held = the list as it is and no read.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Holds = @())
    $mine = @($Holds | Where-Object { $_ -and "$($_.guardId)" -ieq (Get-PimUnnamedGuardId) })
    if (-not $mine.Count -or "$((Get-PimBreakGlassAccountStatus -NoCache).listState)" -ne 'named') { return @($Holds) }
    Clear-PimUnnamedHold
    return @($Holds | Where-Object { $_ -and "$($_.guardId)" -ine (Get-PimUnnamedGuardId) })
}

function Clear-PimUnnamedHold {
    <# An emergency account is named (or nobody waits any more): the line leaves the Guards page and Home. No line = one read of the holds and no more. Never throws. #>
    try {
        if (-not (Get-Command Get-PimGuardHolds -ErrorAction SilentlyContinue)) { return }
        if (-not @(Get-PimUnnamedStoredHolds).Count) { return }
        [void](Set-PimGuardStoreText -Name (Get-PimUnnamedStateName) -Json '{}')
        foreach ($sc in (Get-PimUnnamedScope), (Get-PimUnnamedServerScope)) { [void](Clear-PimGuardHold -GuardId (Get-PimUnnamedGuardId) -Scope $sc) }
        if (Get-Command Clear-PimGuardTripHeld -ErrorAction SilentlyContinue) { [void](Clear-PimGuardTripHeld -GuardId (Get-PimUnnamedGuardId)) }
    } catch { Write-Warning "  [guard] what waited while no emergency account was named could not be taken off the page ($($_.Exception.Message)); the next run does that" }
}

function Get-PimUnnamedTexts {
    <# PURE. The words of the mail and of the guard's history. #>
    param([Parameter(Mandatory)][object[]]$List)
    $n = @($List).Count; $one = ($n -eq 1); $sure = -not @($List | Where-Object { $_.unsure }).Count   # the server worker could not check who is one
    $day = { param($v) try { ([datetimeoffset]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime.ToString('yyyy-MM-dd HH:mm') + ' UTC' } catch { "$v" } }
    return @{
        title  = "$(if ($one) { "$(if ($sure) { 'A Global Administrator' } else { 'An account' }) waits" } else { "$n $(if ($sure) { 'Global Administrators' } else { 'accounts' }) wait" }): is $(if ($one) { 'this' } else { 'one of these' }) your emergency account?"
        lines  = @(@($List | Select-Object -First 25 | ForEach-Object { "$($_.name): PIM Manager would $($_.what). Waits since $(& $day $_.sinceUtc)." }) + @(if ($n -gt 25) { "and $($n - 25) more" }))
        why    = "$(if ($sure) { 'You have not named an emergency account' } else { $t = Get-PimUnnamedReason -List $List; $t.Substring(0, 1).ToUpperInvariant() + $t.Substring(1) }), so PIM Manager can't know whether $(if ($one) { 'this is the one' } else { 'one of these is' }). Nothing was changed on $(if ($one) { 'this account' } else { 'these accounts' })."
        action = "Name your emergency accounts on the page Emergency access. If $(if ($one) { 'this' } else { 'one of these' }) is an ordinary administrator, a SuperAdmin can let it go on Operations > Guards."
    }
}

function ConvertFrom-PimUnnamedStanding {
    <# PURE. The stored text of 'StandingGlobalAdmins' -> @{ ok; why; atUtc; people = @( @{ id; name; sam } ) }. ok = it can be used: read whole, and no older than two days. #>
    param([AllowNull()][string]$Text, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = @{ ok = $false; why = 'the engine has not written down yet who is Global Administrator'; atUtc = $null; people = @() }
    if (-not "$Text".Trim()) { return $o }
    try { $j = "$Text" | ConvertFrom-Json -ErrorAction Stop; $o.atUtc = if ($j.atUtc -is [datetime]) { $j.atUtc.ToUniversalTime() } else { ([datetimeoffset]::Parse("$($j.atUtc)", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime } }
    catch { $o.why = 'the list of who is Global Administrator is damaged'; return $o }
    $o.people = @(@($j.people) | Where-Object { $_ } | ForEach-Object { @{ id = "$($_.id)"; name = "$($_.name)"; sam = "$($_.sam)" } })
    $n = $j.PSObject.Properties['count']   # the field itself: PowerShell gives every single object a Count of 1, also one without that field
    if ($null -eq $j.people -or -not $n -or "$($n.Value)" -notmatch '^\d{1,6}$' -or $o.people.Count -ne [int]$n.Value -or @($o.people | Where-Object { -not $_.name -and -not $_.sam }).Count) { $o.why = 'the list of who is Global Administrator is damaged'; return $o }
    if (($NowUtc.ToUniversalTime() - $o.atUtc).TotalHours -gt 48) { $o.why = 'the list of who is Global Administrator is older than two days'; return $o }
    $o.ok = $true; $o.why = ''
    return $o
}

function Save-PimUnnamedStanding {
    <#
      THE ENGINE, at the end of a run, only where a server worker reports (pim.Settings 'HybridWorkerHeartbeat'): who holds Global Administrator without an
      end, for that worker (it asks Microsoft nothing about roles). From what the run read anyway; a run that read nothing reads it when the list is older
      than 6 hours. Not readable = the list stays as it is and gets too old. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$Context, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not "$(Get-PimGuardStoreText -Name 'HybridWorkerHeartbeat')".Trim()) { return }
        $nb = Get-PimUnnamedNotebook -Context $Context; $text = Get-PimGuardStoreText -Name (Get-PimUnnamedStandingName)
        $was = ConvertFrom-PimUnnamedStanding -Text $text -NowUtc $NowUtc; $young = $was.ok -and ($NowUtc.ToUniversalTime() - $was.atUtc).TotalHours -lt 6
        if ($null -eq $nb.standing) {
            if ($young) { return }
            $r = Read-PimLastGaHolders -State (Get-PimLastGaState -Context $Context)
            if (-not $r.ok) { Write-Warning "  [guard] who is Global Administrator could not be read for the server worker ($($r.error)); accounts in your own Active Directory wait until it can"; return }
            $s = @{}; foreach ($p in @($r.standing)) { if ($p) { $s["$($p.userId)".ToLowerInvariant()] = $p } }; $nb.standing = $s
        }
        $people = @(foreach ($id in @($nb.standing.Keys | Sort-Object)) { $p = $nb.standing[$id]; [ordered]@{ id = $id; name = "$($p.upn)".Trim().ToLowerInvariant(); sam = "$($p.sam)".Trim().ToLowerInvariant() } })
        $same = (@($people | ForEach-Object { "$($_.id)|$($_.name)|$($_.sam)" }) -join ';') -ceq (@($was.people | ForEach-Object { "$($_.id)|$($_.name)|$($_.sam)" }) -join ';')
        if ($young -and $same) { return }
        [void](Set-PimGuardStoreText -Name (Get-PimUnnamedStandingName) -Json (ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ atUtc = $NowUtc.ToUniversalTime().ToString('o'); count = $people.Count; people = $people })))
    } catch { Write-Warning "  [guard] who is Global Administrator was not written down for the server worker ($($_.Exception.Message)); the next run tries again" }
}

function Get-PimUnnamedServerHolds {
    <#
      THE SERVER WORKER: which of the accounts it would switch off in the company's own directory wait, while no emergency account is named. -People:
      { sam; upn }. -NamesOf { param($Name) }: the names an account of Microsoft Entra can have there. Whoever matches a standing Global Administrator
      waits. Without a list that can be used (ConvertFrom-PimUnnamedStanding) everybody waits. A SuperAdmin lets one account go, as for the engine.
      Reads pim.Settings 'StandingGlobalAdmins', 'GuardHolds' and 'GuardReleases'; writes the hold. Returns sam -> why. Never throws.
      Beside an earlier engine they wait too, but without a hold: that version's page does not know this one, so nobody could let it go there.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$People = @(), [Parameter(Mandatory)][scriptblock]$NamesOf, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{}; $scope = Get-PimUnnamedServerScope; $who = @($People | Where-Object { $_ -and "$($_.sam)".Trim() })
    try {
        $state = "$((Get-PimBreakGlassAccountStatus).listState)"
        if ($state -eq 'unknown') { foreach ($p in $who) { $out["$($p.sam)".Trim().ToLowerInvariant()] = Get-PimUnnamedUnknownWhy }; return $out }
        if ($state -ne 'empty') { if ($state -eq 'named') { [void](Clear-PimGuardHold -GuardId (Get-PimUnnamedGuardId) -Scope $scope) }; return $out }
        if (-not $who.Count) { [void](Clear-PimGuardHold -GuardId (Get-PimUnnamedGuardId) -Scope $scope); return $out }
        $list = try { ConvertFrom-PimUnnamedStanding -Text (Get-PimGuardStoreText -Name (Get-PimUnnamedStandingName)) -NowUtc $NowUtc } catch { @{ ok = $false; people = @(); why = "the list of who is Global Administrator could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
        $names = @{}; foreach ($p in $list.people) { foreach ($n in $p.name, $p.sam) { if ($n) { foreach ($x in @(& $NamesOf $n)) { if ("$x".Trim()) { $names["$x".Trim().ToLowerInvariant()] = $true } } } } }
        $before = Get-PimGuardHold -Holds @(Get-PimGuardHolds -Fresh) -GuardId (Get-PimUnnamedGuardId) -Scope $scope
        $since = @{}; foreach ($a in @(if ($before) { $before.accounts })) { if ($a) { $since["$($a.id)"] = $(if ($a.sinceUtc -is [datetime]) { $a.sinceUtc.ToUniversalTime().ToString('o') } else { "$($a.sinceUtc)" }) } }
        $nb = @{ let = @{}; releases = $null }; $wait = [System.Collections.Generic.List[object]]::new()
        foreach ($p in $who) {
            $sam = "$($p.sam)".Trim().ToLowerInvariant(); $upn = "$($p.upn)".Trim().ToLowerInvariant(); $id = "ad:$sam"; $name = if ($upn) { $upn } else { $sam }
            $is = $list.ok -and ($names.ContainsKey($sam) -or ($upn -and ($names.ContainsKey($upn) -or $names.ContainsKey(($upn -split '@')[0]))))   # a list that can't be used says nothing about anybody
            if (-not $is -and $list.ok) { continue }
            if (Test-PimUnnamedLetGo -Notebook $nb -Name $name -Id $id -Scope $scope -RunKind 'hybrid-ad') { continue }
            $out[$sam] = if ($is) { Get-PimUnnamedWhy } else { "it is not known whether this person is Global Administrator: $($list.why). Name your emergency accounts on the page Emergency access, or let this one go on Operations > Guards" }
            $wait.Add([pscustomobject][ordered]@{ id = $id; name = $name; sinceUtc = $(if ($since[$id]) { $since[$id] } else { $NowUtc.ToUniversalTime().ToString('o') }); what = 'switch the account off in your own Active Directory'; unsure = -not $is; why = $(if ($is) { '' } else { "$($list.why)" }) })
        }
        $early = $wait.Count -and (Get-Command Test-PimWorkerBesideEarlierEngine -ErrorAction SilentlyContinue) -and (Test-PimWorkerBesideEarlierEngine -ConnectionString "$((Resolve-PimBreakGlassStore).cs)")
        if ($early) { foreach ($k in @($out.Keys)) { $out[$k] = ("$($out[$k])" -replace ', or let this one go on Operations > Guards$', '') + '. This page of PIM Manager is of an earlier version and can not let one account go' } }
        if (-not $wait.Count -or $early) { [void](Clear-PimGuardHold -GuardId (Get-PimUnnamedGuardId) -Scope $scope); return $out }
        $l = @($wait.ToArray() | Sort-Object name, id)
        if (-not (Set-PimGuardHold -Hold (New-PimUnnamedHold -List $l -NowUtc $NowUtc -Scope $scope))) { Write-Warning '  [guard] what waits while no emergency account is named could not be written to the Guards page; it waits all the same, and the next run writes it again'; return $out }
        if (@($l | Where-Object { -not $since.ContainsKey($_.id) }).Count -and (Get-Command Invoke-PimGuardTrip -ErrorAction SilentlyContinue)) {   # one notice, only when somebody joins
            $tx = Get-PimUnnamedTexts -List $l
            [void](Invoke-PimGuardTrip -GuardId (Get-PimUnnamedGuardId) -Outcome 'held' -Area $scope -Job 'hybrid-ad' -HeldCount $l.Count -Title $tx.title -Detail "$($tx.lines -join ' ') $($tx.why)" -ActionText $tx.action -Measured @{ held = $l.Count })
        }
    } catch {
        $why = "it could not be checked whether this is the emergency account ($((("$($_.Exception.Message)") -split "`n")[0])); the next run looks again"
        foreach ($p in $who) { $k = "$($p.sam)".Trim().ToLowerInvariant(); if (-not $out.ContainsKey($k)) { $out[$k] = $why } }
    }
    return $out
}

function Save-PimUnnamedRun {
    <#
      The end of a run. One hold with everybody who waits, one entry in the guard's history when somebody joins, and one mail: at once for somebody new,
      at most one a day, and never again for the same accounts. The setting GuardAlertMail = off is respected. Never throws.
    #>
    param([AllowNull()][hashtable]$Context, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$SendMail = $null)
    if ($null -eq $Context -or -not (Get-Command Get-PimGuardStoreText -ErrorAction SilentlyContinue)) { return }
    try {
        $state = Get-PimEmergencyUnnamedState -Context $Context -Step 'the end of the run'
        if ($state -eq 'named') { Clear-PimUnnamedHold }   # what waited goes on. Not known = it stays as it is
        if ($state -ne 'empty') { return }
        Save-PimUnnamedStanding -Context $Context -NowUtc $NowUtc
        $nb = Get-PimUnnamedNotebook -Context $Context; $held = @{}   # a run that asked about nobody still takes off who has nothing to wait for any more
        foreach ($id in @($nb.held.Keys)) { $s = @{}; foreach ($k in @($nb.held[$id].scopes.Keys)) { if (-not $nb.held[$id].scopes[$k].plan) { $s[$k] = $nb.held[$id].scopes[$k] } }; if ($s.Count) { $held[$id] = @{ name = $nb.held[$id].name; scopes = $s } } }
        $name = Get-PimUnnamedStateName; $was = Get-PimGuardStoreText -Name $name; $old = ConvertFrom-PimUnnamedState -Text $was
        if (-not $held.Count -and -not $old.accounts.Count) { return }
        $new = Update-PimUnnamedState -State $old -Held $held -Seen $nb.seen -Standing $nb.standing -NowUtc $NowUtc
        foreach ($d in @($new.dropped)) { Write-Host "  [guard] taken off Guards: $d. No run has asked for it in the last 7 days." -ForegroundColor DarkGray }
        $list = @(Get-PimUnnamedList -State $new)
        $mark = ConvertTo-Json -InputObject ([ordered]@{ mailed = @($old.mailed); sentUtc = $old.sentUtc }) -Compress
        $plan = Get-PimLeaverHoldMailPlan -Names @($list | ForEach-Object { $_.name }) -StateText $mark -NowUtc $NowUtc
        $off = (Get-Command Test-PimLastGaMailOff -ErrorAction SilentlyContinue) -and (Test-PimLastGaMailOff)
        $send = $plan.send -and -not $off
        if ($send -or -not $plan.send) { $new.mailed = @($plan.state.mailed); $new.sentUtc = "$($plan.state.sentUtc)" }
        $json = ConvertTo-PimUnnamedJson -State $new
        if ($json -cne "$was" -and [int](Set-PimGuardStoreText -Name $name -Json $json -Expected $was -Cas) -ne 1) { return }   # another run was faster; the next one looks again
        if (-not $list.Count) {
            [void](Clear-PimGuardHold -GuardId (Get-PimUnnamedGuardId) -Scope (Get-PimUnnamedScope))
            if (Get-Command Clear-PimGuardTripHeld -ErrorAction SilentlyContinue) { [void](Clear-PimGuardTripHeld -GuardId (Get-PimUnnamedGuardId)) }
            return
        }
        if (-not (Set-PimGuardHold -Hold (New-PimUnnamedHold -List $list -NowUtc $NowUtc))) { Write-Warning '  [guard] what waits while no emergency account is named could not be written to the Guards page; it waits all the same, and the next run writes it again' }
        $tx = Get-PimUnnamedTexts -List $list
        $joined = @($list | Where-Object { -not $old.accounts.ContainsKey($_.id) }).Count
        if ($joined -and (Get-Command Invoke-PimGuardTrip -ErrorAction SilentlyContinue)) {
            [void](Invoke-PimGuardTrip -GuardId (Get-PimUnnamedGuardId) -Outcome 'held' -Area (Get-PimUnnamedScope) -Job 'engine' -HeldCount $list.Count -Title $tx.title -Detail "$($tx.lines -join ' ') $($tx.why)" -ActionText $tx.action -Measured @{ held = $list.Count } -CallerMailed)
        }
        if (-not $send) { return }
        $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
        $mail = @{ Title = $tx.title; Headline = $tx.title; Detail = "$(& $enc $tx.why)<br><br>$(@($tx.lines | ForEach-Object { & $enc $_ }) -join '<br>')"; Action = (& $enc $tx.action); Tab = 'guards'; DebounceMinutes = 0; SwallowScope = 'emergency-unnamed-mail'
            Who = 'Customer'; Status = 'Held back'; Problem = $tx.title; Todo = $tx.action
            AlsoTo = @(if (Get-Command Get-PimPendingReminderSuperAdmins -ErrorAction SilentlyContinue) { Get-PimPendingReminderSuperAdmins | Where-Object { "$_" -match '@' -and (-not (Get-Command Test-PimCustomerRecipient -ErrorAction SilentlyContinue) -or (Test-PimCustomerRecipient $_)) } }) }
        if (-not $SendMail) { $SendMail = { param($a) if (-not (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)) { return $false }; return ("$((Send-PimSafetyAlert @a).status)" -in @('sent', 'partial')) } }
        if (-not (& $SendMail $mail)) {   # not sent: the next run tries again
            $new.mailed = @($old.mailed); $new.sentUtc = $old.sentUtc
            [void](Set-PimGuardStoreText -Name $name -Json (ConvertTo-PimUnnamedJson -State $new) -Expected $json -Cas)
        }
    } catch { Write-Warning "  [guard] what waits while no emergency account is named was not written down ($($_.Exception.Message)); it waits all the same" }
}
