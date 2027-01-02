<#
.SYNOPSIS
  PIM 100.72 (7) / framework 12.21: BLOCK (+ APPROVE) any change that would remove the LAST Global
  Administrator of the tenant, or the LAST PIM Manager SuperAdmin. Damage that does not heal: nobody could undo it.

.DESCRIPTION
  GLOBAL ADMINISTRATOR (guard 'engine.last-global-admin', engine, releasable like the other engine guards)
    Who holds it (Get-PimGlobalAdminHolders, REST only): every person with an active or eligible Global Administrator assignment at the
    directory scope -- directly, or through groups (members, eligible members, groups in groups the same way) -- as ONE map of links.
    Who REMAINS after the whole run: a person who can sign in, over links that last (Test-PimLastGaLasts). Nobody remains = hold.
    What a run takes away (Get-PimLastGaCandidates, PURE):
      EntraRoles / EntraRolesDirect  one link from a person or a group to the role (active or eligible, each on its own)
      AdminMembers / GroupMembers    one link into a group
      AccessPackages                 the links into the package's groups
      GroupRetirement                the group with every link through it
      Admins / AdminOffboarding      the person; memberships only = the person's links into PIM's groups
      any of these four assignment scopes: a right that was given for good and now gets an end, or an earlier end (Get-PimLastGaEndDates)
    The waiting list (PIM-QueueActions.ps1) asks the same question for every removal it carries out (Enter-PimLastGaAction).
    Nobody takes it away but the time is over soon, or only one SuperAdmin of PIM Manager can still sign in: said once by mail and on the
    Dashboard (Save-PimLastGaWatch).
    TWO STEPS: (1) Invoke-PimLastGlobalAdminGuard, while a scope is planned: holds what would leave nobody, marks what takes a link from
    somebody. (2) Test-PimLastGaBeforeWrite, at the first marked change of the scope: ONE more read for all of them, under one lock for the
    whole install, kept until the scope's changes are made -- two runs can never each take the other's last person.
    FAIL CLOSED: anything about who holds it not readable, after a second try (or the lock is busy or lost) = everybody in the step waits for the next run.
  PIM MANAGER SUPERADMIN (guard 'manager.last-superadmin', the Manager's role map)
    Test-PimLastSuperAdminRemoval (PURE): a role map that ends with no SuperAdmin is refused -- never releasable (with no
    SuperAdmin left nobody could release it, approve it or undo it). Add another SuperAdmin first.
  ASCII only (PS 5.1 reads a file without a BOM as CP1252).
#>
#Requires -Version 5.1

Set-StrictMode -Off
if (-not (Get-Command Test-PimGroupNotPimOnboardedError -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-GraphErrors.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-GraphErrors.ps1') }

foreach ($__lpNeed in @('Get-PimAccessGrantSuperAdmins', 'PIM-AccessGrant.ps1'), @('Save-PimDirectoryPrincipals', 'PIM-DirectoryPrincipals.ps1')) {   # who is SuperAdmin of PIM Manager, and whose account is switched off
    if (-not (Get-Command $__lpNeed[0] -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot $__lpNeed[1]))) { . (Join-Path $PSScriptRoot $__lpNeed[1]) }
}

if (-not (Get-Command Get-PimUnnamedHolds -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-EmergencyUnnamed.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-EmergencyUnnamed.ps1') }   # EMERGENCY-UNNAMED-1

# literals as functions: the same answer whichever script the check is called from
function Get-PimGlobalAdminRoleId { <# PURE. LITERAL. The Global Administrator role template. #> return '62e90394-69f5-4237-9190-012177145e10' }
function Get-PimLastGaGuardId { <# PURE. LITERAL. #> return 'engine.last-global-admin' }
function Get-PimLastGaMaxDepth { <# PURE. LITERAL. Groups in groups are followed this deep; deeper = not readable. #> return 10 }
function Get-PimLastGaLastDays { <# PURE. LITERAL. Access that ends within this many days is not "somebody remains". #> return 30 }
function Get-PimLastGaWarnDays { <# PURE. LITERAL. The last one's access ends within this many days: somebody is told. #> return 14 }
function Get-PimLastGaBudgetSeconds { <# PURE. LITERAL. All reads of this check in one run together; longer = not readable. #> return 180 }
function Get-PimLastGaLockSeconds { <# PURE. LITERAL. How long a run waits for another run's change; longer = the next run. #> return 20 }
function Get-PimLastGaMailName { <# PURE. LITERAL. pim.Settings: { sentUtc; scopes: { <scope>: { basis; runs; sinceUtc; names; reason } }; watch: { ending | supers: { names; text; mailedUtc } } } #> return 'AdminCheckMail' }
function Get-PimLastGaRoleNode { <# PURE. LITERAL. The role itself: the end of every chain in the map. #> return '!role' }
function Get-PimLastGaClock { <# Seconds on a clock that only goes forward (the time budget; a test puts its own here). #> return ([double][System.Diagnostics.Stopwatch]::GetTimestamp() / [System.Diagnostics.Stopwatch]::Frequency) }

function Test-PimIsGlobalAdminRole {
    <# PURE. Does a live role item name the Global Administrator role (by template id, a definition path ending in it, or its name)? #>
    param([AllowNull()][object]$Live)
    if ($null -eq $Live) { return $false }
    $rid = ''
    foreach ($n in 'roleDefinitionId', 'RoleDefinitionId', 'roleTemplateId') { if ($Live.PSObject.Properties[$n] -and "$($Live.$n)".Trim()) { $rid = "$($Live.$n)".Trim(); break } }
    if ($rid -and ($rid.TrimEnd('/') -split '/')[-1].ToLowerInvariant() -eq (Get-PimGlobalAdminRoleId)) { return $true }
    foreach ($n in 'RoleDefinitionName', 'roleDefinitionName', 'RoleName') { if ($Live.PSObject.Properties[$n] -and "$($Live.$n)".Trim() -ieq 'Global Administrator') { return $true } }
    return $false
}

function Test-PimLastGaNotFound {
    <# PURE. Is this answer "the object does not exist" (404)? A refusal, a throttle or a server error never is. #>
    param([AllowEmptyString()][string]$Message)
    if ("$Message" -match '(?i)HTTP\s*(401|403|429|5\d\d)\b') { return $false }
    return [bool]("$Message" -match '(?i)HTTP\s*404\b|\bRequest_ResourceNotFound\b|\bResourceNotFound\b')
}

function Test-PimLastGaPersonCounts {
    <# PURE. Can this user (as read from the directory) sign in and repair the tenant? #>
    param([AllowNull()][object]$User)
    if ($null -eq $User) { return $false }
    if ("$($User.accountEnabled)" -ine 'True') { return $false }                                                 # a disabled account (or a state that was not sent)
    if ("$($User.userType)" -ieq 'Guest' -or "$($User.userPrincipalName)" -match '(?i)#EXT#') { return $false }   # a guest
    return $true
}

function ConvertTo-PimLastGaUtc {
    <# PURE. A date from Graph or the store (text, or already a date) -> UTC; nothing = $null. THROWS on text that is no date. #>
    param([AllowNull()][object]$Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    if (-not "$Value".Trim()) { return $null }
    return ([datetimeoffset]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime
}

function Test-PimLastGaLasts {
    <# PURE. Does this assignment or membership (a schedule or an instance) last: begun, not an activation, no end within Get-PimLastGaLastDays? Dates that cannot be read = no. #>
    param([AllowNull()][object]$Row, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Row -or "$($Row.assignmentType)" -ieq 'activated') { return $false }
    try {
        $si = $Row.scheduleInfo; $ex = if ($si) { $si.expiration }
        $from = ConvertTo-PimLastGaUtc $(if ($Row.startDateTime) { $Row.startDateTime } elseif ($si) { $si.startDateTime })
        $to = ConvertTo-PimLastGaUtc $(if ($Row.endDateTime) { $Row.endDateTime } elseif ($ex) { $ex.endDateTime })
        if (-not $to -and $ex -and "$($ex.type)" -ieq 'afterDuration' -and $from) { $to = $from.Add([System.Xml.XmlConvert]::ToTimeSpan("$($ex.duration)")) }
    } catch { return $false }
    $now = $NowUtc.ToUniversalTime()
    if ($from -and $from -gt $now) { return $false }
    return [bool](-not $to -or $to -ge $now.AddDays((Get-PimLastGaLastDays)))
}

function Test-PimLastGaNoEnd {
    <# PURE. Is this schedule or instance an assignment (no activation) without an end anybody can use? An end that can't be read is none. #>
    param([AllowNull()][object]$Row)
    if ($null -eq $Row -or "$($Row.assignmentType)" -ieq 'activated') { return $false }
    try {
        $si = $Row.scheduleInfo; $ex = if ($si) { $si.expiration }
        $to = ConvertTo-PimLastGaUtc $(if ($Row.endDateTime) { $Row.endDateTime } elseif ($ex) { $ex.endDateTime })
        return [bool](-not ($ex -and "$($ex.type)" -ieq 'afterDuration' -and "$($ex.duration)".Trim()) -and (-not $to -or $to.Year -ge 9000))
    } catch { return $true }
}

# ---- the map: edges[<from>][<to>][a|e] = does this link last. from = a person or a group; to = a group or the role; a = active, e = eligible. Ids in lower case.

function ConvertTo-PimLastGaOff {
    <# PURE. What is taken away (candidates) as two sets: nodes that are gone, and single links 'from|to|type' (no type = both). #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Candidates = @())
    $off = @{ gone = @{}; links = @{} }
    foreach ($c in @($Candidates)) {
        if ($null -eq $c) { continue }
        if ("$($c.kind)" -eq 'gone') { $off.gone["$($c.from)"] = $true; continue }
        foreach ($t in @(if ("$($c.type)") { "$($c.type)" } else { 'a'; 'e' })) { $off.links["$($c.from)|$($c.to)|$t"] = $true }
    }
    return $off
}

function Get-PimLastGaUp {
    <# PURE. Everything -From reaches, itself included (a set). -Off: what is taken away. -Lasting: only links that last. A ring of groups ends: each node once. #>
    param([string]$From, [Parameter(Mandatory)][hashtable]$Map, [AllowNull()][hashtable]$Off = $null, [switch]$Lasting)
    $seen = @{}; $f = "$From".Trim().ToLowerInvariant()
    if (-not $f -or ($Off -and $Off.gone.ContainsKey($f))) { return $seen }
    $todo = [System.Collections.Generic.Stack[string]]::new(); $todo.Push($f); $seen[$f] = $true
    while ($todo.Count) {
        $n = $todo.Pop()
        if (-not $Map.edges.ContainsKey($n)) { continue }
        foreach ($to in @($Map.edges[$n].Keys)) {
            if ($seen.ContainsKey($to) -or ($Off -and $Off.gone.ContainsKey($to))) { continue }
            foreach ($t in @($Map.edges[$n][$to].Keys)) {
                if (($Off -and $Off.links.ContainsKey("$n|$to|$t")) -or ($Lasting -and -not $Map.edges[$n][$to][$t])) { continue }
                $seen[$to] = $true; $todo.Push($to); break
            }
        }
    }
    return $seen
}

function Get-PimLastGlobalAdminDecision {
    <#
      PURE. -Read: who holds it and the map (Get-PimGlobalAdminHolders). -Candidates: what this step takes away; -Planned: what the run already
      takes away. @{ block; remaining (names); losing (names); touch (the candidates that take a link from a holder); reason }.
      block = nobody remains, and this step takes something from somebody.
    #>
    param([Parameter(Mandatory)][object]$Read, [AllowNull()][AllowEmptyCollection()][object[]]$Candidates = @(), [AllowNull()][AllowEmptyCollection()][object[]]$Planned = @())
    $role = Get-PimLastGaRoleNode; $map = $Read.map
    $off = ConvertTo-PimLastGaOff -Candidates (@($Planned) + @($Candidates))
    $stay = [System.Collections.Generic.List[string]]::new(); $lose = [System.Collections.Generic.List[string]]::new(); $on = @{}
    foreach ($h in @($Read.holders)) {
        foreach ($n in @((Get-PimLastGaUp -From $h.userId -Map $map).Keys)) { $on[$n] = $true }
        if ((Get-PimLastGaUp -From $h.userId -Map $map -Off $off -Lasting).ContainsKey($role)) { $stay.Add("$($h.upn)") } else { $lose.Add("$($h.upn)") }
    }
    $leads = @{}
    $toRole = { param($n) if (-not $leads.ContainsKey("$n")) { $leads["$n"] = (Get-PimLastGaUp -From $n -Map $map).ContainsKey($role) }; $leads["$n"] }
    $touch = @(foreach ($c in @($Candidates)) {
        if ($null -eq $c -or (@($Read.holders).Count -and -not $on.ContainsKey("$($c.from)"))) { continue }   # nobody who can sign in holds it: every way to the role counts
        if ("$($c.kind)" -eq 'gone') { if (& $toRole $c.from) { $c }; continue }
        $there = if ($map.edges.ContainsKey("$($c.from)")) { $map.edges["$($c.from)"]["$($c.to)"] }
        if ($there -and (-not "$($c.type)" -or $there.ContainsKey("$($c.type)")) -and (& $toRole $c.to)) { $c } })
    $block = ($stay.Count -eq 0 -and $touch.Count -gt 0)
    return [pscustomobject]@{ block = $block; remaining = $stay.ToArray(); losing = $lose.ToArray(); touch = $touch
        reason = $(if ($block) { "nobody would be left as Global Administrator (now: $(@($lose | Select-Object -First 5) -join ', '))" } else { "$($stay.Count) Global Administrator(s) remain" }) }
}

# ---- the reads

function New-PimLastGaBudget {
    <# $global:PIM_RestBudget's shape (PIM-Rest.ps1): no call, wait or retry goes past -Seconds. #>
    param([double]$Seconds)
    return @{ end = (Get-PimLastGaClock) + $Seconds
        left = { param($B) $B.end - (Get-PimLastGaClock) }
        check = { param($B, $What) if ((Get-PimLastGaClock) -ge $B.end) { throw 'the reads took too long' } }
        wait = { param($B, $Seconds, $What) if ((Get-PimLastGaClock) + $Seconds -ge $B.end) { throw 'the reads took too long' }; Start-Sleep -Seconds $Seconds } }
}

function Read-PimLastGaPaths {
    <# Several Graph reads, one answer each in the same order: @{ ok; items; error }. 20 in one round trip where batching is on. -Get { param($Path) }: the test seam. #>
    param([Parameter(Mandatory)][string[]]$Paths, [scriptblock]$Get = $null)
    if (-not $Get -and (Get-Command Invoke-PimGraphBatchGet -ErrorAction SilentlyContinue) -and (Test-PimGraphBatchReadsEnabled)) {
        $all = Invoke-PimGraphBatchGet -Paths $Paths
        return @(foreach ($r in $all) { if ($r) { [pscustomobject]@{ ok = [bool]$r.ok; items = @($r.items); error = "$($r.error)" } } else { [pscustomobject]@{ ok = $false; items = @(); error = 'no answer' } } })
    }
    if (-not $Get) { $Get = { param($p) if ($p -match '^/(directoryObjects|users)/[^/?]+(\?|$)') { Invoke-PimGraph -Path $p } else { Invoke-PimGraph -All -Path $p } } }
    return @(foreach ($p in $Paths) { try { [pscustomobject]@{ ok = $true; items = @(& $Get $p); error = '' } } catch { [pscustomobject]@{ ok = $false; items = @(); error = "$($_.Exception.Message)" } } })
}

function Get-PimGlobalAdminHolders {
    <#
      Who holds Global Administrator now, and over which links. Read level by level: the role, then each level of groups, every group once.
      standing = @( @{ userId; upn; sam; on; via } ): people who hold it active and without an end, all the way (EMERGENCY-UNNAMED-1); on = the account can
      sign in; via = the groups on that way; sam = its name in the company's own directory, when it comes from there.
      @{ ok; holders = @( @{ userId; upn } ); map; until = id -> the end of access that ends soon; gap = @{ kind = roles|members|eligible|principal|depth|time; why }; error; calls; trips }. NEVER throws.
      Holders are people who can sign in (no disabled account, no guest, no app). The first read that fails ends it: not readable. No assignment
      of the role at all = not readable either (a tenant always has one). A deleted principal (404) is nobody; a group that is not onboarded to PIM has no
      eligible members. calls = Graph reads, trips = round trips (20 reads each).
      No Entra ID P2 licence: Microsoft refuses the PIM lists. Eligible access can't be used then, so it counts as none, and the plain assignments and
      members, which it still answers, decide. Those not readable = not readable.
    #>
    param([scriptblock]$Get = $null, [double]$Seconds = (Get-PimLastGaBudgetSeconds), [datetime]$NowUtc = [datetime]::UtcNow)
    $role = Get-PimLastGaRoleNode; $sel = '$select=id,userPrincipalName,accountEnabled,userType,onPremisesSamAccountName'
    $res = [pscustomobject]@{ ok = $false; holders = @(); standing = @(); map = @{ edges = @{} }; until = @{}; gap = $null; error = ''; calls = 0; trips = 0 }; $good = @{ edges = @{} }
    $edges = $res.map.edges; $people = @{}; $kind = @{}; $end = (Get-PimLastGaClock) + $Seconds
    $id = { param($v) "$v".Trim().ToLowerInvariant() }
    $stop = { param($gapKind, $why) $res.gap = [pscustomobject]@{ kind = "$gapKind"; why = "$why" }; throw 'stop' }
    $ask = { param([string[]]$paths)
        if ((Get-PimLastGaClock) -ge $end) { & $stop 'time' 'the reads took too long' }
        $res.calls += $paths.Count; $res.trips += [int][Math]::Ceiling($paths.Count / 20)
        , @(Read-PimLastGaPaths -Paths $paths -Get $Get) }
    $link = { param($from, $to, $type, $lasts)
        $f = & $id $from; $t = & $id $to
        if (-not $edges.ContainsKey($f)) { $edges[$f] = @{} }; if (-not $edges[$f].ContainsKey($t)) { $edges[$f][$t] = @{} }
        $edges[$f][$t][$type] = [bool]($edges[$f][$t][$type] -or $lasts) }
    # the same link once more when it is active and has no end: no schedule about it (a plain assignment), or one without an end
    $forGood = { param($from, $to, $rows) $f = & $id $from; $t = & $id $to; $mine = @(foreach ($r in @($rows)) { if ($r -and (& $id $r.principalId) -eq $f) { $r } })
        if (-not $mine.Count -or @($mine | Where-Object { Test-PimLastGaNoEnd -Row $_ }).Count) { if (-not $good.edges.ContainsKey($f)) { $good.edges[$f] = @{} }; $good.edges[$f][$t] = @{ a = $true } } }
    $person = { param($u) $k = & $id $u.id; if ($k) { $people[$k] = $u; $kind[$k] = 'user' } }
    $direct = { param($rows) foreach ($r in @($rows)) { if ($r -and "$($r.principalId)".Trim() -and "$($r.memberType)" -ine 'group' -and "$($r.accessId)" -ine 'owner') { $r } } }
    # an active link is read without its end; the schedules say it: principal -> does one of them last. Not in it = a plain assignment, it lasts.
    $soon = { param($r) $u = if ($r.endDateTime) { $r.endDateTime } else { $r.scheduleInfo.expiration.endDateTime }; try { $u = ConvertTo-PimLastGaUtc $u } catch { $u = $null }; if ($u) { $res.until[(& $id $r.principalId)] = $u } }
    $ends = { param($rows) $e = @{}; foreach ($r in @($rows)) { $k = & $id $r.principalId; $l = Test-PimLastGaLasts -Row $r -NowUtc $NowUtc; $e[$k] = [bool]($e[$k] -or $l); if (-not $l) { & $soon $r } }; $e }
    # who is new among these principals: a person (read with the account's state), a group, an app, or deleted
    $know = { param([string[]]$ids)
        $new = @($ids | ForEach-Object { & $id $_ } | Where-Object { $_ -and -not $kind.ContainsKey($_) } | Select-Object -Unique)
        if (-not $new.Count) { return }
        $a = & $ask @($new | ForEach-Object { "/directoryObjects/$_" }); $users = @()
        for ($i = 0; $i -lt $new.Count; $i++) {
            if (-not $a[$i].ok) { if (Test-PimLastGaNotFound -Message $a[$i].error) { $kind[$new[$i]] = 'gone'; continue }; & $stop 'principal' $a[$i].error }
            $t = "$(@($a[$i].items)[0].'@odata.type')"
            if ($t -match '(?i)user$') { $users += $new[$i] } elseif ($t -match '(?i)group$') { $kind[$new[$i]] = 'group' }
            elseif ($t -match '(?i)serviceprincipal$') { $kind[$new[$i]] = 'app' }                  # an app: nobody who can sign in and repair the tenant
            else { & $stop 'principal' "the object '$($new[$i])' could not be identified" }
        }
        if (-not $users.Count) { return }
        $a = & $ask @($users | ForEach-Object { "/users/${_}?$sel" })
        for ($i = 0; $i -lt $users.Count; $i++) {
            if (-not $a[$i].ok) { if (Test-PimLastGaNotFound -Message $a[$i].error) { $kind[$users[$i]] = 'gone'; continue }; & $stop 'principal' $a[$i].error }
            $u = @($a[$i].items)[0]; if (-not (& $id $u.id)) { & $stop 'principal' 'a user came back empty' }
            & $person $u
        } }
    $outer = $global:PIM_RestBudget; $global:PIM_RestBudget = New-PimLastGaBudget -Seconds $Seconds
    try {
        $f = [uri]::EscapeDataString("roleDefinitionId eq '$(Get-PimGlobalAdminRoleId)'")
        $a = & $ask @('roleAssignments', 'roleAssignmentScheduleInstances', 'roleEligibilityScheduleInstances' | ForEach-Object { "/roleManagement/directory/${_}?`$filter=$f" })
        foreach ($n in 0..2) { if (-not $a[$n].ok -and -not ($n -ge 1 -and (Test-PimP2LicenceMissing -Message $a[$n].error))) { & $stop 'roles' $a[$n].error } }
        $atRoot = { param($rows) foreach ($r in @(& $direct $rows)) { if ("$($r.directoryScopeId)".Trim() -in @('', '/') -and (-not "$($r.roleDefinitionId)".Trim() -or (Test-PimIsGlobalAdminRole -Live $r))) { $r } } }
        $e = & $ends @(& $atRoot $a[1].items); $sr = @(& $atRoot $a[1].items)
        foreach ($r in @(& $atRoot $a[0].items)) { $k = & $id $r.principalId; & $link $k $role 'a' (-not $e.ContainsKey($k) -or $e[$k]); & $forGood $k $role $sr }
        foreach ($r in @(& $atRoot $a[2].items)) { $l = Test-PimLastGaLasts -Row $r -NowUtc $NowUtc; & $link $r.principalId $role 'e' $l; if (-not $l) { & $soon $r } }
        if ($edges.Count) { & $know @($edges.Keys) }
        $todo = @($edges.Keys | Where-Object { $kind[$_] -eq 'group' }); $done = @{}; $depth = 0
        while ($todo.Count) {
            $depth++; if ($depth -gt (Get-PimLastGaMaxDepth)) { & $stop 'depth' "groups in groups go deeper than $(Get-PimLastGaMaxDepth) levels" }
            $a = & $ask @(foreach ($g in $todo) {
                $done[$g] = $true; $gf = [uri]::EscapeDataString("groupId eq '$g'")
                "/groups/$g/members/microsoft.graph.user?$sel"; "/groups/$g/members/microsoft.graph.group?`$select=id"
                "/identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=$gf"; "/identityGovernance/privilegedAccess/group/assignmentSchedules?`$filter=$gf" })
            $found = @()
            for ($i = 0; $i -lt $todo.Count; $i++) {
                $g = $todo[$i]; $ans = @($a[(4 * $i)..(4 * $i + 3)])
                foreach ($j in 0..3) {
                    if ($ans[$j].ok -or (Test-PimLastGaNotFound -Message $ans[$j].error)) { continue }
                    if ($j -ge 2 -and (Test-PimGroupNotPimOnboardedError -Message $ans[$j].error)) { continue }     # not a PIM group: nothing to list
                    if ($j -ge 2 -and (Test-PimP2LicenceMissing -Message $ans[$j].error)) { continue }
                    & $stop $(if ($j -eq 2) { 'eligible' } else { 'members' }) $ans[$j].error
                }
                $e = & $ends @(& $direct $ans[3].items); $sr = @{}; foreach ($r in @(& $direct $ans[3].items)) { $k = & $id $r.principalId; $sr[$k] = @($sr[$k]) + $r }
                foreach ($m in @(@($ans[0].items) + @($ans[1].items))) { if ($m) { $k = & $id $m.id; if ($k) { & $link $k $g 'a' (-not $e.ContainsKey($k) -or $e[$k]); & $forGood $k $g $sr[$k] } } }
                foreach ($m in @($ans[0].items)) { if ($m) { & $person $m } }
                foreach ($m in @($ans[1].items)) { if ($m) { $k = & $id $m.id; if ($k) { $kind[$k] = 'group'; $found += $k } } }
                foreach ($r in @(& $direct $ans[2].items)) { & $link $r.principalId $g 'e' (Test-PimLastGaLasts -Row $r -NowUtc $NowUtc); $found += & $id $r.principalId }
            }
            if ($found.Count) { & $know $found }
            $todo = @($found | Where-Object { $kind[$_] -eq 'group' -and -not $done.ContainsKey($_) } | Select-Object -Unique)
        }
    } catch { if (-not $res.gap) { $res.gap = [pscustomobject]@{ kind = 'roles'; why = "$($_.Exception.Message)" } } }
    finally { $global:PIM_RestBudget = $outer }
    $res.holders = @(foreach ($k in @($people.Keys)) { if ((Test-PimLastGaPersonCounts -User $people[$k]) -and (Get-PimLastGaUp -From $k -Map $res.map).ContainsKey($role)) { [pscustomobject]@{ userId = $k; upn = "$($people[$k].userPrincipalName)" } } })
    $leads = @{}
    $res.standing = @(foreach ($k in @($people.Keys)) {
        $up = Get-PimLastGaUp -From $k -Map $good; if (-not $up.ContainsKey($role)) { continue }
        $via = @(foreach ($g in @($up.Keys)) { if ($g -eq $k -or $g -eq $role) { continue }; if (-not $leads.ContainsKey($g)) { $leads[$g] = (Get-PimLastGaUp -From $g -Map $good).ContainsKey($role) }; if ($leads[$g]) { $g } })
        [pscustomobject]@{ userId = $k; upn = "$($people[$k].userPrincipalName)"; sam = "$($people[$k].onPremisesSamAccountName)"; on = ("$($people[$k].accountEnabled)" -ine 'False'); via = $via } })
    $res.error = if ($res.gap) { Add-PimRefusalText -Message $res.gap.why } elseif (-not @($edges.Keys | Where-Object { $edges[$_].ContainsKey($role) }).Count) { 'no assignment of Global Administrator was found' } else { '' }
    $res.ok = (-not $res.error)
    return $res
}

function Get-PimLastGaCandidates {
    <#
      PURE. What one scope's changes take away: @( @{ scope; key; item; kind = link|gone; from; to; type = a|e|''; action } ). key = the name shown on
      Guards, item = the engine's own item key when it is another. link = one link of the map (type '' = active and eligible); gone = a
      person (disabled, deleted) or a group (deleted). action = what is done to it, part of what a SuperAdmin releases. -Remove: the engine's remove items ({ key; live; item }); -DisableUsers:
      @( @{ key; userId; item } ); -DeleteGroups: @( @{ key; groupId; item } ).
    #>
    param([string]$Scope = '', [AllowNull()][AllowEmptyCollection()][object[]]$Remove = @(), [AllowNull()][AllowEmptyCollection()][object[]]$DisableUsers = @(), [AllowNull()][AllowEmptyCollection()][object[]]$DeleteGroups = @())
    $sc = "$Scope".Trim()
    $one = { param($src, $kind, $from, $to, $type, $action)
        if (-not "$from".Trim() -or ($kind -eq 'link' -and -not "$to".Trim())) { return }
        [pscustomobject]@{ scope = $sc; key = "$($src.key)".Trim().ToLowerInvariant(); item = "$(if ("$($src.item)".Trim()) { $src.item } else { $src.key })".Trim().ToLowerInvariant()
            kind = $kind; from = "$from".Trim().ToLowerInvariant(); to = "$to".Trim().ToLowerInvariant(); type = $type; action = $(if ("$($src.action)".Trim()) { "$($src.action)" } else { $action }) } }
    return @(
        foreach ($i in @($Remove)) {
            $l = if ($i) { $i.live }; if ($null -eq $l) { continue }
            $type = if ("$($l.AssignmentType)" -ieq 'Active') { 'a' } elseif ("$($l.AssignmentType)" -ieq 'Eligible') { 'e' } else { '' }
            if ($sc -in @('EntraRoles', 'EntraRolesDirect')) { if (Test-PimIsGlobalAdminRole -Live $l) { & $one $i 'link' $l.principalId (Get-PimLastGaRoleNode) $type 'remove' } }
            elseif ($sc -in @('AdminMembers', 'GroupMembers', 'AdminOffboarding')) { & $one $i 'link' $l.principalId $l.groupId $type $(if ($sc -eq 'AdminOffboarding') { 'memberships' } else { 'remove' }) }
            elseif ($sc -eq 'AccessPackages') { foreach ($g in @($l.groupIds)) { & $one $i 'link' $l.principalId $g '' 'remove' } }
        }
        foreach ($d in @($DisableUsers)) { if ($d) { & $one $d 'gone' $d.userId '' '' 'disable' } }
        foreach ($d in @($DeleteGroups)) { if ($d) { & $one $d 'gone' $d.groupId '' '' 'retire' } }
    )
}

function Get-PimLastGaEndDates {
    <#
      PURE. Which changes of an assignment take it away on a day: the line asks for an end where there is none, or for an earlier one within
      Get-PimLastGaLastDays. -Update: the engine's update items. Returns them as removals for the guard, with the action 'end date'.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Update = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not (Get-Command Get-PimAssignmentIntent -ErrorAction SilentlyContinue)) { return @() }
    return @(foreach ($u in @($Update)) {
        if ($null -eq $u -or $null -eq $u.live -or $null -eq $u.desired) { continue }
        $want = Get-PimAssignmentIntent -Row $u.desired; if ($want.permanent) { continue }
        $has = Get-PimLiveScheduleWindow -Live $u.live
        if (-not $has.known -or -not $has.permanent -and ([int]$want.days -ge (Get-PimLastGaLastDays) -or ($has.endUtc -and $has.endUtc -le $NowUtc.ToUniversalTime().AddDays([int]$want.days)))) { continue }
        [pscustomobject]@{ key = "$($u.key)"; live = $u.live; action = 'end date' }
    })
}

function Get-PimLastGaActionCandidates {
    <# PURE. What one queued action (its payload) takes away, in the same words as a run: a role, a place in a group, a whole group. An owner of a group is no member. #>
    param([AllowNull()][object]$Payload)
    $p = $Payload; if ($null -eq $p) { return @() }
    $half = "$($p.assignmentType)".Trim(); if (-not $half) { $half = "$($p.memberType)".Trim() }
    $half = if ($half -match '^(?i)eligib') { 'Eligible' } else { 'Active' }
    $live = [pscustomobject]@{ principalId = "$($p.principalId)"; groupId = "$($p.groupId)"; roleDefinitionId = "$($p.roleDefinitionId)"; AssignmentType = $half }
    $one = @([pscustomobject]@{ key = "$($p.type)|$($p.principalId)|$($p.groupId)"; live = $live })
    switch ("$($p.type)".Trim()) {
        'entra-role-revoke'       { if ("$($p.directoryScopeId)".Trim() -in @('', '/')) { return @(Get-PimLastGaCandidates -Scope 'EntraRoles' -Remove $one) } }
        'group-assignment-revoke' { if ("$($p.accessId)".Trim() -ine 'owner') { return @(Get-PimLastGaCandidates -Scope 'GroupMembers' -Remove $one) } }
        'group-delete'            { return @(Get-PimLastGaCandidates -Scope 'GroupRetirement' -DeleteGroups @([pscustomobject]@{ key = "$($p.groupName)"; groupId = "$($p.groupId)" })) }
    }
    return @()
}

# ---- the waiting list

function Enter-PimLastGaAction {
    <#
      A removal from the waiting list, right before it is made: would anybody be left as Global Administrator? The same question as a run, over
      the same map and under the same lock, for active and eligible. $null = go ahead (then Exit-PimLastGaLock -Context when it is made). Else
      the answer of the action: the last one = refused for good, with the name; not readable or another change is busy = it waits, with the
      reason, and no try is counted. -Get: the reads of the caller. -Run and -EntryId: the notebook of this turn of the queue and the order: while no
      emergency account is named, an order on a standing Global Administrator can wait first (Get-PimUnnamedActionWait), over the same read.
    #>
    param([Parameter(Mandatory)][object]$Payload, [Parameter(Mandatory)][hashtable]$Context, [scriptblock]$Get = $null, [AllowNull()][hashtable]$Run = $null, [string]$EntryId = '')
    $cand = @(Get-PimLastGaActionCandidates -Payload $Payload); if (-not $cand.Count) { return $null }
    $about = @('principalUpn', 'principalName', 'groupName' | ForEach-Object { "$($Payload.$_)".Trim() } | Where-Object { $_ } | Select-Object -Unique) -join ', '
    if (-not $about) { $about = "$($cand[0].from)" }
    $wait = { param($why) [pscustomobject]@{ ok = $false; terminal = $false; noAttempt = $true; verification = 'none'
        detail = "This removal ($about) waits, nothing was changed: PIM Manager could not check who would be left as Global Administrator. The reason: $why. It is tried again at the next run." } }
    $st = Get-PimLastGaState -Context $Context
    $holders = if ($Get) { { param($s) Get-PimGlobalAdminHolders -Get $Get -Seconds $s } } else { { param($s) Get-PimGlobalAdminHolders -Seconds $s } }
    foreach ($look in 'first', 'locked') {     # the second look under the lock: only when it takes something from an administrator
        if ($look -eq 'locked' -and -not (Enter-PimLastGaLock -State $st)) { return (& $wait 'another run was changing administrators at the same moment') }
        $h = Read-PimLastGaHolders -Fresh -State $st -GetHolders $holders
        if (-not $h.ok) { return (& $wait $h.error) }
        if ($look -eq 'first' -and $Run -and (Get-Command Get-PimUnnamedActionWait -ErrorAction SilentlyContinue)) { $un = Get-PimUnnamedActionWait -Payload $Payload -EntryId $EntryId -Run $Run -Read $h; if ($un) { return $un } }
        $dec = Get-PimLastGlobalAdminDecision -Read $h -Candidates $cand
        if (-not @($dec.touch).Count) { return $null }
        if ($dec.block) {
            $names = @($dec.losing | Select-Object -First 5) -join ', '
            return [pscustomobject]@{ ok = $false; terminal = $true; refused = $true; verification = 'none'
                detail = "REFUSED, nothing was changed: this removal ($about) would take away the last Global Administrator of your tenant$(if ($names) { ": $names" }). Only people who can sign in, with access that lasts more than $(Get-PimLastGaLastDays) days, count. Make another person Global Administrator first, then ask for this removal again." }
        }
    }
    return $null
}

# ---- one run

function Get-PimLastGaState {
    <# The run's own notebook ($Context['ga']): read = who holds the role, planned = what goes ahead so far, marks = changes to look at once more, gates = that second look per scope, held = what waits per scope, seconds = the read time used. #>
    param([AllowNull()][hashtable]$Context)
    if ($null -eq $Context) { $Context = @{} }
    if (-not ($Context['ga'] -is [hashtable])) { $Context['ga'] = @{ read = $null; planned = @(); marks = @{}; looked = @{}; gates = @{}; held = @{}; seen = @{}; kinds = @{}; acts = @{}; seconds = 0.0; lock = $null } }
    return $Context['ga']
}

function Read-PimLastGaHolders {
    <# Who holds the role, into the notebook: read once per run, -Fresh reads again. A failed read is tried once more. All reads of a run share one time budget. #>
    param([Parameter(Mandatory)][hashtable]$State, [switch]$Fresh, [scriptblock]$GetHolders = $null)
    if ($State.read -and -not $Fresh) { return $State.read }
    if (-not $GetHolders) { $GetHolders = { param($s) Get-PimGlobalAdminHolders -Seconds $s } }
    $State.read = [pscustomobject]@{ ok = $false; holders = @(); map = @{ edges = @{} }; gap = [pscustomobject]@{ kind = 'time'; why = 'the reads took too long' }; error = 'the reads took too long' }
    foreach ($try in 1, 2) {
        $left = (Get-PimLastGaBudgetSeconds) - $State.seconds; if ($left -le 0) { break }
        $t0 = Get-PimLastGaClock
        try { $State.read = & $GetHolders $left } catch { $State.read = [pscustomobject]@{ ok = $false; holders = @(); map = $null; gap = $null; error = "$($_.Exception.Message)" } }
        $State.seconds += (Get-PimLastGaClock) - $t0
        if ($State.read.ok) { break }
    }
    return $State.read
}

function Remove-PimLastGaPlanned {
    <# Changes of this run that are NOT made after all (held by another limit, refused at the write): they count as still there for every later step. #>
    param([AllowNull()][hashtable]$Context, [string]$Scope, [AllowNull()][AllowEmptyCollection()][string[]]$Keys = @())
    $st = Get-PimLastGaState -Context $Context; $k = @{}; foreach ($x in @($Keys)) { $k["$x".Trim().ToLowerInvariant()] = $true }
    $st.planned = @($st.planned | Where-Object { $_ -and -not ("$($_.scope)" -ieq $Scope -and $k.ContainsKey($_.key)) })
}

function Get-PimLastGaBasisText {
    <# PURE over the notebook. What a release is bound to besides the names: the reason, and what is done to each of them. #>
    param([Parameter(Mandatory)][hashtable]$State, [string]$Scope, [string[]]$Keys = @(), [string]$Basis)
    return "$Basis|$(@($Keys | Sort-Object | ForEach-Object { "$_=$($State.acts["$Scope|$_".ToLowerInvariant()])" }) -join ';')"
}

function Get-PimLastGaWho {
    <# PURE. What was held, in words, with the right noun. #>
    param([string]$Scope, [int]$Count)
    $one = ($Count -eq 1)
    switch ("$Scope".Trim()) {
        'Admins'           { return "$Count $(if ($one) { 'person was' } else { 'people were' }) not disabled" }
        'AdminOffboarding' { return "$Count $(if ($one) { 'person was' } else { 'people were' }) not offboarded" }
        'GroupRetirement'  { return "$Count $(if ($one) { 'group was' } else { 'groups were' }) not retired" }
        default            { return "$Count $(if ($one) { 'removal was' } else { 'removals were' }) held back" }
    }
}

function Get-PimLastGaTexts {
    <# PURE. Title, facts and next step of a hold: 'last' (nobody would remain) and 'unreadable' (waits, tries again). #>
    param([Parameter(Mandatory)][string]$Basis, [string]$Scope, [AllowEmptyCollection()][string[]]$Names = @(), [string]$Why = '')
    $who = Get-PimLastGaWho -Scope $Scope -Count @($Names).Count
    $list = (@($Names | Select-Object -First 25) -join ', ') + $(if (@($Names).Count -gt 25) { " and $(@($Names).Count - 25) more" } else { '' })
    if ($Basis -eq 'unreadable') {
        return @{ title = "${who}: PIM Manager could not check who is Global Administrator"
                  detail = "Waiting: $list. Nothing was changed for them. PIM Manager tries again by itself at the next run. Reason: $Why"
                  action = "$(if ($Scope -in @('Admins', 'AdminOffboarding')) { 'Until then these accounts can still sign in. If one of them must lose access now, disable it in Microsoft Entra.' } else { 'Until then nothing changes for them.' }) Only if this stays for a day: contact Invardia support with this mail." }
    }
    return @{ title = "${who}: your tenant would have no Global Administrator left"
              detail = "Waiting: $list. Only people who can sign in, with access that lasts more than $(Get-PimLastGaLastDays) days, count as remaining."
              action = 'Make sure another person holds Global Administrator first (an emergency account is best). If this is really intended, a SuperAdmin can release exactly this plan for one run on Operations > Guards.' }
}

function Add-PimLastGaHeld {
    <#
      Something of this scope waits: into the notebook, on the Guards page (the hold a SuperAdmin can release, with everything this scope holds in
      this run) and into the run's warnings. It waits whether or not the page could be written; that is then said in the log. The mail goes
      once, at the end of the run (Save-PimLastGaRun). -NoRecord: a plan.
    #>
    param([AllowNull()][hashtable]$Context, [Parameter(Mandatory)][string]$Scope, [string[]]$Keys = @(), [string]$Basis = 'last', [string]$Reason = '', [switch]$NoRecord, [scriptblock]$Trip = $null)
    $st = Get-PimLastGaState -Context $Context; $old = $st.held[$Scope]
    $all = @(@($(if ($old) { $old.keys })) + @($Keys) | Where-Object { "$_".Trim() } | Select-Object -Unique)
    if ($old -and $old.basis -eq 'last') { $Basis = 'last' }
    $line = "$(Get-PimLastGaWho -Scope $Scope -Count @($Keys).Count): $Reason $(if ($Basis -eq 'last') { '[LAST-GLOBAL-ADMIN]' } else { '[ADMIN-CHECK-RETRY]' })"
    if ($null -ne $Context -and $Context['__pimScopeWarnings'] -is [System.Collections.IList]) { [void]$Context['__pimScopeWarnings'].Add($line) }
    Write-Host ("[engine] {0,-20} LAST GLOBAL ADMINISTRATOR guard: {1}" -f $Scope, $line) -ForegroundColor Red
    if ($NoRecord) { return }
    # -Partial: an account the stored hold names and this run did not look at is still held. When that hold names all of them already, it is left as
    # it is, so a release given for it stays valid. What is stored is not known = nothing is written over it.
    $write = $true
    if ($st.looked.ContainsKey($Scope)) {
        $was = if (Get-Command Read-PimGuardHold -ErrorAction SilentlyContinue) { Read-PimGuardHold -GuardId (Get-PimLastGaGuardId) -Scope $Scope } else { $null }
        if (-not $was -or -not $was.read) { $write = $false }
        elseif ($was.hold) {
            $names = @(@($was.hold.items) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
            $kept = @($names | Where-Object { @($st.looked[$Scope]) -notcontains $_ })
            foreach ($n in $kept) { if ($all -notcontains $n) { $all += $n }; $ak = "$Scope|$n".ToLowerInvariant(); if (-not $st.acts[$ak]) { $st.acts[$ak] = 'disable' } }
            $write = [bool](-not $kept.Count -or @($all | Where-Object { $names -notcontains $_ }).Count -or @($names | Where-Object { $all -notcontains $_ }).Count)
        }
    }
    $st.held[$Scope] = @{ keys = $all; basis = $Basis; reason = $Reason }; $st.seen[$Scope] = $true
    if ($write -and (Get-Command Invoke-PimGuardHoldOrRelease -ErrorAction SilentlyContinue)) {
        $g = Invoke-PimGuardHoldOrRelease -HoldOnly -GuardId (Get-PimLastGaGuardId) -Scope $Scope -Keys $all -Count $all.Count -RunKind "$($st.kinds[$Scope])" -Basis (Get-PimLastGaBasisText -State $st -Scope $Scope -Keys $all -Basis $Basis) -Measured @{ held = $all.Count }
        if (-not $g.stored) { Write-Warning "  [engine] ${Scope}: the hold could not be written to the Guards page -- it stands for this run, and the next run writes it again" }
    }
    if (-not $Trip) { $Trip = { param($a) if (Get-Command Invoke-PimGuardTrip -ErrorAction SilentlyContinue) { [void](Invoke-PimGuardTrip @a) } } }
    $tx = Get-PimLastGaTexts -Basis $Basis -Scope $Scope -Names $all -Why $Reason
    try { & $Trip @{ GuardId = (Get-PimLastGaGuardId); Outcome = 'refused'; Area = $Scope; Job = 'engine'; HeldCount = $all.Count; Title = $tx.title; Detail = $tx.detail; ActionText = $tx.action; Measured = @{ held = $all.Count }; CallerMailed = $true } }
    catch { Write-Warning "  [engine] ${Scope}: the guard's history was not written ($($_.Exception.Message)) -- the hold stands" }
}

function Get-PimLastGaHeld {
    <# PURE over the Context. What one scope holds in this run: @{ count; basis }. #>
    param([AllowNull()][hashtable]$Context, [string]$Scope)
    $h = if ($null -ne $Context -and $Context['ga'] -is [hashtable]) { $Context['ga'].held[$Scope] }
    $un = if (Get-Command Get-PimUnnamedHeldCount -ErrorAction SilentlyContinue) { Get-PimUnnamedHeldCount -Context $Context -Scope $Scope } else { 0 }   # what waits because no emergency account is named
    return [pscustomobject]@{ count = $un + $(if ($h) { @($h.keys).Count } else { 0 }); basis = "$(if ($h) { $h.basis })" }
}

function Clear-PimLastGaHold {
    <#
      This scope holds nothing now: its hold leaves the Guards page -- when this run would have seen what the hold is about. A run of selected
      changes sees only those, so it clears nothing; a Delta sees every Remove row, also one held in a run of selected changes; a Full sees
      all a Delta sees; only a Full with -Prune sees what a prune held.
    #>
    param([string]$Scope, [string]$RunKind = '')
    if (-not (Get-Command Get-PimGuardHold -ErrorAction SilentlyContinue)) { return }
    $h = Get-PimGuardHold -Holds @(Get-PimGuardHolds) -GuardId (Get-PimLastGaGuardId) -Scope $Scope
    if (-not $h -or $RunKind -match '\+Queue') { return }
    $was = "$($h.runKind)" -replace '\+Queue', ''
    if (-not $was -or $was -eq $RunKind -or ($RunKind -like 'Full*' -and $was -eq 'Delta') -or ($RunKind -eq 'Full+Prune' -and $was -eq 'Full')) { [void](Clear-PimGuardHold -GuardId (Get-PimLastGaGuardId) -Scope $Scope) }
}

function Test-PimLastGaHoldLookedAt {
    <# A run that knows only a part of a scope's changes: did it look at everything the scope's stored hold names? Not readable, or a hold without names = no. #>
    param([string]$Scope, [AllowNull()][AllowEmptyCollection()][string[]]$Looked = @())
    if (-not (Get-Command Read-PimGuardHold -ErrorAction SilentlyContinue)) { return $false }
    $h = Read-PimGuardHold -GuardId (Get-PimLastGaGuardId) -Scope $Scope
    if (-not $h.read) { return $false }
    if (-not $h.hold) { return $true }
    $n = @(@($h.hold.items) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
    return [bool]($n.Count -and -not @($n | Where-Object { @($Looked) -notcontains $_ }).Count)
}

function Invoke-PimLastGlobalAdminGuard {
    <#
      STEP 1. One scope's changes against who holds the role, judged on what is left after the WHOLE run so far. Returns @{ blocked; basis (last |
      unreadable); heldKeys; released; reason; used }. NEVER throws: an error here holds every item. Call it also with nothing
      to change: then the scope's hold leaves the Guards page. What goes ahead counts for the later scopes (Remove-PimLastGaPlanned takes it
      back). -CanRelease $false (a run of selected changes) and -WhatIf (a plan): nothing is recorded, released or cleared.
      -Partial: the run knows only a part of the scope's changes. An earlier hold then leaves the page only when every account it names was looked at,
      and a hold of this run keeps the names of those that were not.
      While no emergency account is named, a change on a standing Global Administrator waits first (EMERGENCY-UNNAMED-1, PIM-EmergencyUnnamed.ps1): it is in
      heldKeys too, with its own reason in why[<key>], and it is no part of the question below. The admin run asks that before (Get-PimAdminsUnnamedHolds).
      Who holds it not readable in full: every item of the step is held -- no person is let through on their own memberships alone (Microsoft's
      answer from the person's side can leave some out).
      Seams: -GetHolders { } -> Get-PimGlobalAdminHolders' shape; -HoldOrRelease / -Trip { param($a) }.
    #>
    param([Parameter(Mandatory)][string]$Scope, [AllowNull()][AllowEmptyCollection()][object[]]$Remove = @(), [AllowNull()][AllowEmptyCollection()][object[]]$DisableUsers = @(),
          [AllowNull()][AllowEmptyCollection()][object[]]$DeleteGroups = @(), [AllowNull()][hashtable]$Context = $null, [string]$RunKind = '', [switch]$WhatIf, [bool]$CanRelease = $true,
          [scriptblock]$GetHolders = $null, [scriptblock]$HoldOrRelease = $null, [scriptblock]$Trip = $null, [switch]$Partial)
    $res = [pscustomobject]@{ blocked = $false; basis = ''; heldKeys = @(); released = $false; reason = ''; used = $null; why = @{} }
    if ($null -eq $Context) { $Context = @{} }
    $st = Get-PimLastGaState -Context $Context; $st.kinds[$Scope] = $RunKind; $record = (-not $WhatIf -and $CanRelease); $touch = @(); $held = @()
    $unnamed = @{}; $unState = 'none'
    if ($Scope -ne 'Admins' -and (Get-Command Test-PimEmergencyUnnamed -ErrorAction SilentlyContinue)) { $unState = Get-PimEmergencyUnnamedState -Context $Context -Step $Scope }
    $people = @($DisableUsers | Where-Object { $_ }); $takes = @($Remove | Where-Object { $_ -and $_.live -and "$($_.live.principalId)".Trim() }); $gone = @($DeleteGroups | Where-Object { $_ })
    if ($unState -eq 'unknown') {   # it can't be read whether an account is named: this step takes nothing away, the next one asks again
        foreach ($x in (@($takes) + @($people) + @($gone))) { $unnamed["$($x.key)".Trim().ToLowerInvariant()] = "$($x.key)" }
        if ($unnamed.Count) { Add-PimUnnamedUnknownLine -Context $Context -Scope $Scope; $record = $false }   # what Guards shows stays as it is
    }
    if ($unState -in 'empty', 'unknown') {
        if ($unState -eq 'empty') { try {
            $unRead = if ($people.Count -or $takes.Count -or $gone.Count) { Read-PimLastGaHolders -State $st -GetHolders $GetHolders } else { [pscustomobject]@{ ok = $true; standing = @(); notRead = $true } }
            $unnamed = Get-PimUnnamedHolds -Scope $Scope -Remove $takes -Users $people -Groups $gone -Read $unRead -Context $Context -RunKind $RunKind -Part:([bool]($Partial -or -not $CanRelease)) -NoRecord:([bool]$WhatIf)
        } catch { $unnamed = @{}; foreach ($x in (@($takes) + @($people) + @($gone))) { $unnamed["$($x.key)".Trim().ToLowerInvariant()] = "$($x.key)" }; Write-Warning "  [engine] ${Scope}: the check for a missing emergency account failed ($($_.Exception.Message)) -- $($unnamed.Count) change(s) wait for the next run" } }
        if ($unnamed.Count) {
            $Remove = @($Remove | Where-Object { $_ -and -not $unnamed.ContainsKey("$($_.key)".Trim().ToLowerInvariant()) })
            $DisableUsers = @($DisableUsers | Where-Object { $_ -and -not $unnamed.ContainsKey("$($_.key)".Trim().ToLowerInvariant()) })
            $DeleteGroups = @($DeleteGroups | Where-Object { $_ -and -not $unnamed.ContainsKey("$($_.key)".Trim().ToLowerInvariant()) })
            foreach ($k in @($unnamed.Keys)) { $res.why[$k] = if ($unState -eq 'unknown') { Get-PimUnnamedUnknownWhy } else { Get-PimUnnamedWhy -Group:($Scope -eq 'GroupRetirement') } }
        }
    }
    try {
        $cand = @(Get-PimLastGaCandidates -Scope $Scope -Remove $Remove -DisableUsers $DisableUsers -DeleteGroups $DeleteGroups)
        foreach ($c in $cand) { $st.acts["$Scope|$($c.key)".ToLowerInvariant()] = $c.action }
        if ($cand.Count) {
            $h = Read-PimLastGaHolders -State $st -GetHolders $GetHolders
            if ($h.ok) {
                $dec = Get-PimLastGlobalAdminDecision -Read $h -Candidates $cand -Planned $st.planned
                $touch = @($dec.touch); $res.reason = $dec.reason
                if ($dec.block) { $held = $touch; $res.basis = 'last' }
            } else { $held = $cand; $res.basis = 'unreadable'; $res.reason = "who holds it could not be read ($($h.error))" }
        }
    } catch {
        $cand = @(foreach ($x in (@($Remove) + @($DisableUsers) + @($DeleteGroups))) { if ($x -and "$($x.key)".Trim()) { [pscustomobject]@{ scope = $Scope; key = "$($x.key)".Trim().ToLowerInvariant(); item = "$($x.key)".Trim().ToLowerInvariant(); kind = 'link'; from = ''; to = ''; type = ''; action = '' } } })
        $held = $cand; $touch = @(); $res.basis = 'unreadable'; $res.reason = "the check itself failed ($($_.Exception.Message))"
    }
    $keys = @($held | ForEach-Object { $_.key } | Where-Object { $_ } | Select-Object -Unique)
    if ($Partial) { $st.looked[$Scope] = @($cand | ForEach-Object { $_.key }) } else { $st.looked.Remove($Scope) }
    if (-not $keys.Count) {
        $res.basis = ''
        if ($record -and (-not $Partial -or (Test-PimLastGaHoldLookedAt -Scope $Scope -Looked @($cand | ForEach-Object { $_.key })))) { $st.seen[$Scope] = $true; Clear-PimLastGaHold -Scope $Scope -RunKind $RunKind }
    } elseif ($record) {
        # the reason and the action are part of what a SuperAdmin releases: 'not readable' never releases 'the last one', taking memberships never a disable
        if (-not $HoldOrRelease) { $HoldOrRelease = { param($a) if (Get-Command Invoke-PimGuardHoldOrRelease -ErrorAction SilentlyContinue) { Invoke-PimGuardHoldOrRelease @a } } }
        $g = $null
        try { $g = & $HoldOrRelease @{ GuardId = (Get-PimLastGaGuardId); Scope = $Scope; Keys = $keys; Count = $keys.Count; RunKind = $RunKind; Basis = (Get-PimLastGaBasisText -State $st -Scope $Scope -Keys $keys -Basis $res.basis); NoHold = $true; Context = $Context } }   # found, not spent: that is Complete-PimGuardRelease, at the first change
        catch { Write-Warning "  [engine] ${Scope}: the releases could not be read ($($_.Exception.Message)) -- held" }
        if ($g -and $g.released) {
            $res.released = $true; $res.basis = ''; $res.reason = "RELEASED for this run by $($g.release.createdBy): $($res.reason)"; $st.seen[$Scope] = $true
            $res.used = [pscustomobject]@{ guardId = (Get-PimLastGaGuardId); releaseId = "$($g.release.id)"; planHash = "$($g.planHash)" }
            $keys = @(); $touch = @()
        }
    }
    $waits = @{}; foreach ($k in $keys) { $waits[$k] = $true }
    $st.planned = @(@($st.planned) + @($cand | Where-Object { $_ -and -not $waits.ContainsKey($_.key) }))
    if (-not $WhatIf) { foreach ($c in $touch) { if (-not $waits.ContainsKey($c.key)) { $mk = "$Scope|$($c.item)".ToLowerInvariant(); $st.marks[$mk] = @(@($st.marks[$mk]) + @($c) | Where-Object { $_ }) } } }
    if ($keys.Count) { $res.blocked = $true; $res.heldKeys = $keys; Add-PimLastGaHeld -Context $Context -Scope $Scope -Keys $keys -Basis $res.basis -Reason $res.reason -NoRecord:([bool]$WhatIf) -Trip $Trip }
    if ($unnamed.Count) { $res.blocked = $true; $res.heldKeys = @(@($res.heldKeys) + @($unnamed.Keys)) }
    return $res
}

function Enter-PimLastGaLock {
    <# ONE lock for the whole install around 'read again + change' (SQL sp_getapplock, held by its own connection: it ends with the process). $true = ours. No store = one process, nothing to lock. #>
    param([Parameter(Mandatory)][hashtable]$State, [int]$WaitSeconds = (Get-PimLastGaLockSeconds), [string]$ConnectionString = '')
    if ($State.lock) { return $true }
    if (-not $ConnectionString -and $global:PIM_GuardReleaseStore -is [hashtable]) {   # the tests' store
        if ($global:PIM_GuardReleaseStore['AdminCheckLock']) { return $false }
        $global:PIM_GuardReleaseStore['AdminCheckLock'] = 'taken'; $State.lock = @{ store = $global:PIM_GuardReleaseStore }; return $true
    }
    $c = $null
    try {
        if (-not $ConnectionString -and (Get-Command Get-PimGuardStoreCs -ErrorAction SilentlyContinue)) { $ConnectionString = "$(Get-PimGuardStoreCs)" }
        if (-not $ConnectionString) { $State.lock = @{ none = $true }; return $true }
        $c = New-PimSqlConnection -ConnectionString $ConnectionString; $c.Open(); $cmd = $c.CreateCommand(); $cmd.CommandTimeout = $WaitSeconds + 15
        $cmd.CommandText = "DECLARE @r int; EXEC @r = sp_getapplock @Resource = N'pim.last-global-admin', @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = $($WaitSeconds * 1000); SELECT @r;"
        if ([int]$cmd.ExecuteScalar() -ge 0) { $State.lock = @{ sql = $c }; return $true }
    } catch { Write-Warning "  [engine] the administrator check's lock could not be taken ($($_.Exception.Message)) -- what it protects waits for the next run" }
    if ($c) { $c.Dispose() }
    return $false
}

function Test-PimLastGaLockHeld {
    <# Is the lock still ours? Asked of the store right before each marked change: a connection that was lost has lost the lock too. #>
    param([Parameter(Mandatory)][hashtable]$State)
    $l = $State.lock
    if (-not $l) { return $false }
    if ($l.store) { return [bool]$l.store['AdminCheckLock'] }
    if (-not $l.sql) { return $true }   # no store = one process
    try { $cmd = $l.sql.CreateCommand(); $cmd.CommandTimeout = 15; $cmd.CommandText = "SELECT APPLOCK_MODE(N'public', N'pim.last-global-admin', N'Session');"; return ("$($cmd.ExecuteScalar())" -eq 'Exclusive') } catch { return $false }
}

function Exit-PimLastGaLock {
    <# The scope's changes are made (or failed): the next run may look. Released by name -- a pooled connection would keep it. #>
    param([AllowNull()][hashtable]$Context)
    $st = Get-PimLastGaState -Context $Context; $l = $st.lock; $st.lock = $null
    if (-not $l) { return }
    if ($l.store) { $l.store.Remove('AdminCheckLock') }
    if ($l.sql) {
        try { $cmd = $l.sql.CreateCommand(); $cmd.CommandText = "EXEC sp_releaseapplock @Resource = N'pim.last-global-admin', @LockOwner = 'Session';"; [void]$cmd.ExecuteNonQuery() }
        catch { Write-Warning "  [engine] the administrator check's lock was not released by name ($($_.Exception.Message)) -- it ends with its connection" }
        finally { $l.sql.Dispose() }
    }
}

function Test-PimLastGaBeforeWrite {
    <#
      STEP 2. Right before a change of this scope: @{ ok; reason }. Not marked = ok, nothing is read. At the FIRST marked one the lock is taken, the
      tenant is read once more, and all marked changes of the scope are decided together: somebody must remain after everything this run
      plans. If not, all of them wait (on Guards in this same run) and no longer count as made. The lock stays until Exit-PimLastGaLock.
    #>
    param([AllowNull()][hashtable]$Context, [string]$Scope, [string]$Item, [scriptblock]$GetHolders = $null)
    $ok = [pscustomobject]@{ ok = $true; reason = '' }
    if ($null -eq $Context -or -not ($Context['ga'] -is [hashtable])) { return $ok }
    $st = $Context['ga']
    if (-not $st.marks.ContainsKey("$Scope|$("$Item".Trim())".ToLowerInvariant())) { return $ok }
    if (-not $st.gates.ContainsKey($Scope)) {
        $mine = @(foreach ($k in @($st.marks.Keys)) { foreach ($c in @($st.marks[$k])) { if ("$($c.scope)" -ieq $Scope) { $c } } })
        $basis = 'unreadable'; $why = ''
        if (-not (Enter-PimLastGaLock -State $st)) { $why = 'another run was changing administrators at the same moment' }
        else {
            $h = Read-PimLastGaHolders -State $st -Fresh -GetHolders $GetHolders
            if (-not $h.ok) { $why = "who holds it could not be read right before the change ($($h.error))" }
            else { $dec = Get-PimLastGlobalAdminDecision -Read $h -Candidates $mine -Planned $st.planned; if ($dec.block) { $basis = 'last'; $why = "the tenant changed since this run started: $($dec.reason)" } }
        }
        $st.gates[$Scope] = $why
        if ($why) {
            $keys = @($mine | ForEach-Object { $_.key } | Select-Object -Unique)
            Remove-PimLastGaPlanned -Context $Context -Scope $Scope -Keys $keys
            Add-PimLastGaHeld -Context $Context -Scope $Scope -Keys $keys -Basis $basis -Reason $why
        }
    }
    if ($st.gates[$Scope]) { return [pscustomobject]@{ ok = $false; reason = $st.gates[$Scope] } }
    if (Test-PimLastGaLockHeld -State $st) { return $ok }
    $why = 'the lock against other runs was lost before the change'
    $keys = @($st.marks["$Scope|$("$Item".Trim())".ToLowerInvariant()] | ForEach-Object { $_.key } | Select-Object -Unique)
    Remove-PimLastGaPlanned -Context $Context -Scope $Scope -Keys $keys
    Add-PimLastGaHeld -Context $Context -Scope $Scope -Keys $keys -Basis 'unreadable' -Reason $why
    return [pscustomobject]@{ ok = $false; reason = $why }
}

function Start-PimLastGaScope {
    <# A scope starts: nothing marked or held by it yet, and no lock left from the one before. #>
    param([AllowNull()][hashtable]$Context, [string]$Scope)
    if ($null -eq $Context -or -not ($Context['ga'] -is [hashtable])) { return }
    Exit-PimLastGaLock -Context $Context
    $st = $Context['ga']; $st.gates.Remove($Scope); $st.held.Remove($Scope)
    foreach ($k in @($st.marks.Keys)) { if ($k.StartsWith("$Scope|", [System.StringComparison]::OrdinalIgnoreCase)) { $st.marks.Remove($k) } }
}

function Reset-PimLastGaGate {
    <# A scope's second look once more, for these items only (the account deletes that run after the membership removals). #>
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Scope, [AllowNull()][AllowEmptyCollection()][string[]]$Items = @())
    $st = Get-PimLastGaState -Context $Context; $st.gates.Remove($Scope); $keep = @{}; foreach ($i in @($Items)) { $keep["$Scope|$i".ToLowerInvariant()] = $true }
    foreach ($k in @($st.marks.Keys)) { if ($k.StartsWith("$Scope|", [System.StringComparison]::OrdinalIgnoreCase) -and -not $keep.ContainsKey($k)) { $st.marks.Remove($k) } }
}

function Update-PimLastGaMailState {
    <#
      PURE. Is the mail due? ONE mail a day for this check and this install, with everything that waits in it. -Held: scope -> @{ keys; basis; reason } of
      this run; -Seen: the scopes this run looked at (one that holds nothing any more leaves). Due = somebody would be the last one, or
      'not readable' for the third run of its scope or for 2 hours. -Off: no mails wanted. @{ send; due (scopes); doc; sentBefore }.
    #>
    param([AllowNull()][string]$StateText, [AllowNull()][hashtable]$Held = @{}, [AllowNull()][AllowEmptyCollection()][string[]]$Seen = @(), [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Off)
    $now = $NowUtc.ToUniversalTime(); $old = $null; try { if ("$StateText".Trim()) { $old = "$StateText" | ConvertFrom-Json } } catch { $old = $null }
    $sent = if ($old) { ConvertTo-PimLastGaUtc $old.sentUtc }; $sc = [ordered]@{}
    if ($old -and $old.scopes) { foreach ($p in $old.scopes.PSObject.Properties) { if (@($Seen) -notcontains $p.Name) { $sc[$p.Name] = $p.Value } } }
    foreach ($s in @($Seen | Sort-Object -Unique)) {
        $h = $Held[$s]; if (-not $h) { continue }
        $was = if ($old -and $old.scopes) { $old.scopes.$s }; if ($was -and "$($was.basis)" -ne $h.basis) { $was = $null }
        $since = if ($was) { ConvertTo-PimLastGaUtc $was.sinceUtc } else { $now }
        $sc[$s] = [pscustomobject][ordered]@{ basis = $h.basis; runs = 1 + $(if ($was) { [int]$was.runs } else { 0 }); sinceUtc = $since.ToString('o'); names = @($h.keys); reason = "$($h.reason)" }
    }
    $due = @(foreach ($s in @($sc.Keys)) { $e = $sc[$s]; if ("$($e.basis)" -eq 'last' -or [int]$e.runs -ge 3 -or ($now - (ConvertTo-PimLastGaUtc $e.sinceUtc)).TotalHours -ge 2) { $s } })
    $send = [bool](-not $Off -and $due.Count -gt 0 -and ($null -eq $sent -or ($now - $sent).TotalHours -ge 24))
    $before = if ($sent) { $sent.ToString('o') } else { '' }
    $doc = [ordered]@{ sentUtc = $(if ($send) { $now.ToString('o') } else { $before }); scopes = $sc }
    if ($old -and $old.watch) { $doc['watch'] = $old.watch }     # Save-PimLastGaWatch's own part
    return @{ send = $send; due = $due; sentBefore = $before; doc = $doc }
}

function Test-PimLastGaMailOff {
    <# The setting GuardAlertMail = off: no mail of this check. Not readable = the mail goes. #>
    try { if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { return ("$(Get-PimSetting -Name 'GuardAlertMail')".Trim().Trim('"') -match '^(?i)(off|false|0|no)$') } } catch { return $false }
    return $false
}

function Read-PimLastGaSuperAdmins {
    <#
      The SuperAdmins of PIM Manager, after a look in the directory: is each account still there and switched on? What was found is kept for the
      page and for the database's own rule (pim.DirectoryPrincipal). An account that is gone counts as switched off; when Microsoft knows none of them, or an answer
      is missing, that is not believed and $null comes back. -Get: the test seam of the reads.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Get = $null)
    $s = Get-PimAccessGrantSuperAdmins -ConnectionString $ConnectionString
    if (-not $s.ok) { throw $s.error }
    $mine = @($s.all | Where-Object { -not "$($global:PIM_TenantId)".Trim() -or $_.tenantId -ieq "$($global:PIM_TenantId)".Trim() })
    if (@($s.all).Count -lt 2 -or -not $mine.Count) { return $s }
    $a = @(Read-PimLastGaPaths -Get $Get -Paths @($mine | ForEach-Object { "/users/$($_.id)?`$select=id,userPrincipalName,displayName,accountEnabled" }))
    $seen = 0; $rec = @(for ($i = 0; $i -lt $mine.Count; $i++) {
        if ($a[$i].ok) { $u = @($a[$i].items)[0]; if ("$($u.id)" -ieq $mine[$i].id) { $seen++; $mine[$i].usable = ("$($u.accountEnabled)" -ine 'False'); ConvertTo-PimDirectoryPrincipalRecord -Kind 'user' -Object $u -Source 'superadmin-check' }; continue }
        if (-not (Test-PimLastGaNotFound -Message $a[$i].error)) { return $null }
        $mine[$i].usable = $false
        ConvertTo-PimDirectoryPrincipalRecord -Kind 'user' -Object @{ id = $mine[$i].id; accountEnabled = $false } -Source 'superadmin-check' })
    if (-not $seen) { return $null }
    [void](Save-PimDirectoryPrincipals -ConnectionString $ConnectionString -Records $rec)
    return $s   # usable = as the directory has it now: an account that must still be switched off can sign in until it is
}

function Get-PimLastGaWatchTexts {
    <# PURE. What the Dashboard says of it: the texts of the stored state (Save-PimLastGaWatch), none = nothing to say. #>
    param([AllowNull()][string]$StateText)
    try { $w = if ("$StateText".Trim()) { ("$StateText" | ConvertFrom-Json).watch } } catch { $w = $null }
    return @(foreach ($k in 'ending', 'supers') { if ($w -and "$($w.$k.text)".Trim()) { "$($w.$k.text)" } })
}

function Save-PimLastGaWatch {
    <#
      The end of a run: nobody takes it away, and still it is soon gone. (1) After a run of the role scopes: everybody who holds Global Administrator holds it with an end
      within Get-PimLastGaWarnDays (what is renewed by itself was renewed in this run already). (2) After a run of Admins: several people are SuperAdmin of PIM Manager, and one or none of them can sign in.
      Said once by mail (again after 7 days while it lasts, or when the names change) and kept for the Dashboard until it is solved. What could
      not be read changes nothing of it. Never throws.
    #>
    param([AllowNull()][hashtable]$Context, [AllowNull()][AllowEmptyCollection()][object[]]$Results = @(), [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$GetHolders = $null, [scriptblock]$SendMail = $null)
    if (-not (Get-Command Get-PimGuardStoreText -ErrorAction SilentlyContinue)) { return }
    $new = @{}; $now = $NowUtc.ToUniversalTime()
    try {
        $roles = @($Results | Where-Object { $_ -and "$($_.scope)" -in @('EntraRoles', 'EntraRolesDirect') -and "$($_.skipReason)$($_.skippedReason)" -eq '' })
        if ($roles.Count) {
            $st = Get-PimLastGaState -Context $Context
            $made = @($Results | Where-Object { $_ -and "$($_.scope)" -in @('EntraRoles', 'EntraRolesDirect', 'AdminMembers', 'GroupMembers', 'AccessPackages', 'Admins', 'GroupRetirement', 'AdminOffboarding') -and ([int]$_.create + [int]$_.update + [int]$_.remove) -gt 0 }).Count
            $h = if ($st.read -and $st.read.ok -and -not $made) { $st.read } else { Read-PimLastGaHolders -Fresh -State $st -GetHolders $GetHolders }
            if (-not $h.ok) { Write-Host "  [engine] whether somebody keeps Global Administrator was not looked at in this run: $($h.error)" -ForegroundColor DarkGray }
            else {
                $new['ending'] = $null; $dec = Get-PimLastGlobalAdminDecision -Read $h
                if (-not @($dec.remaining).Count -and @($dec.losing).Count) {
                    $later = 0; $who = @(foreach ($p in @($h.holders)) {
                        $d = @((Get-PimLastGaUp -From $p.userId -Map $h.map).Keys | Where-Object { $h.until -and $h.until.ContainsKey($_) } | ForEach-Object { $h.until[$_] } | Sort-Object)[0]
                        if ($d -and $d -gt $now.AddDays((Get-PimLastGaWarnDays))) { $later++ }
                        "$($p.upn)$(if ($d) { " (ends $($d.ToString('yyyy-MM-dd')))" })" })
                    if (-not $later) { $new['ending'] = @{ names = @($dec.losing | Sort-Object); title = 'The last Global Administrator of your tenant loses the role soon'; also = @()
                        text = "In $(Get-PimLastGaWarnDays) days or less nobody is Global Administrator of your tenant any more. The access that ends: $(@($who | Select-Object -First 5) -join ', ')."
                        todo = 'Give this person, or another one, Global Administrator without an end date (an emergency account is best).' } }
                }
            }
        }
    } catch { $new.Remove('ending'); Write-Warning "  [engine] whether somebody keeps Global Administrator could not be looked at ($($_.Exception.Message))" }
    try {
        $cs = "$(Get-PimGuardStoreCs)"
        if ($cs.Trim() -and @($Results | Where-Object { $_ -and "$($_.scope)" -eq 'Admins' }).Count -and (Get-Command Get-PimAccessGrantSuperAdmins -ErrorAction SilentlyContinue)) {
            $s = Read-PimLastGaSuperAdmins -ConnectionString $cs
            if ($s -and $s.ok) {
                $new['supers'] = $null; $in = @($s.all | Where-Object { $_.usable }); $out = @($s.all | Where-Object { -not $_.usable })
                if ($out.Count -and $in.Count -le 1) {
                    $new['supers'] = @{ names = @($out | ForEach-Object { $_.name } | Sort-Object); also = @($in | ForEach-Object { $_.name } | Where-Object { "$_" -match '^[^@\s]+@[^@\s]+$' })
                        title = $(if ($in.Count) { 'Only one SuperAdmin of PIM Manager can still sign in' } else { 'No SuperAdmin of PIM Manager can sign in any more' })
                        text = "$(if ($in.Count) { "Only one SuperAdmin of PIM Manager can still sign in: $($in[0].name)." } else { 'No SuperAdmin of PIM Manager can sign in any more.' }) Switched off or deleted: $(@($out | Select-Object -First 5 | ForEach-Object { $_.name }) -join ', ')."
                        todo = 'Make another person SuperAdmin on Settings > Manager access & roles, and take the switched off ones out.' }
                }
            }
        }
    } catch { $new.Remove('supers'); Write-Warning "  [engine] which SuperAdmins of PIM Manager can sign in could not be looked at ($($_.Exception.Message))" }
    if (-not $new.Count) { return }
    try {
        $name = Get-PimLastGaMailName; $was = Get-PimGuardStoreText -Name $name; $old = $null; try { if ("$was".Trim()) { $old = "$was" | ConvertFrom-Json } } catch { $old = $null }
        $off = Test-PimLastGaMailOff; $watch = [ordered]@{}; $mails = @()
        foreach ($k in 'ending', 'supers') {
            $o = if ($old -and $old.watch) { $old.watch.$k }
            if (-not $new.ContainsKey($k)) { if ($o) { $watch[$k] = $o }; continue }
            $n = $new[$k]; if (-not $n) { continue }
            $at = if ($o -and (@($o.names) -join ',') -eq (@($n.names) -join ',')) { ConvertTo-PimLastGaUtc $o.mailedUtc }
            $go = [bool](-not $off -and (-not $at -or ($now - $at).TotalDays -ge 7))
            $watch[$k] = [ordered]@{ names = @($n.names); text = $n.text; mailedUtc = $(if ($go) { $now.ToString('o') } elseif ($at) { $at.ToString('o') } else { '' }) }
            if ($go) { $mails += @{ key = $k; m = $n } }
        }
        if (-not $watch.Count -and -not ($old -and $old.watch)) { return }
        $doc = [ordered]@{ sentUtc = $(if ($old -and $old.sentUtc) { (ConvertTo-PimLastGaUtc $old.sentUtc).ToString('o') } else { '' }); scopes = $(if ($old -and $old.scopes) { $old.scopes } else { @{} }) }
        if ($watch.Count) { $doc['watch'] = $watch }
        $json = ConvertTo-Json -InputObject $doc -Depth 8 -Compress
        if ([int](Set-PimGuardStoreText -Name $name -Json $json -Expected $was -Cas) -ne 1) { return }   # another run was faster: the next one looks again
        if (-not $SendMail) { $SendMail = { param($a) if (-not (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)) { return $false }; return ("$((Send-PimSafetyAlert @a).status)" -in @('sent', 'partial')) } }
        $not = 0
        foreach ($x in $mails) {
            $n = $x.m; $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
            Write-Host "  [engine] $($n.text)" -ForegroundColor Yellow
            if (-not (& $SendMail @{ Title = $n.title; Headline = "$($n.title)."; Detail = (& $enc $n.text); Action = (& $enc $n.todo); Tab = $(if ($x.key -eq 'supers') { 'settings' } else { 'guards' }); DebounceMinutes = 0; SwallowScope = 'admin-check-mail'
                Who = 'Customer'; Status = "Needs customer's action"; Problem = $n.title; Todo = $n.todo; AlsoTo = @($n.also) })) { $watch[$x.key].mailedUtc = ''; $not++ }
        }
        if ($not) { [void](Set-PimGuardStoreText -Name $name -Json (ConvertTo-Json -InputObject $doc -Depth 8 -Compress) -Expected $json -Cas) }   # not sent: the next run tries again
    } catch { Write-Warning "  [engine] the notice about the last administrators was not handled ($($_.Exception.Message)) -- the next run looks again" }
}

function Save-PimLastGaRun {
    <# The end of a run: what waits is remembered and, when it is due, mailed once -- all scopes and names together. The setting GuardAlertMail = off is respected. Never throws. #>
    param([AllowNull()][hashtable]$Context, [AllowNull()][AllowEmptyCollection()][object[]]$Results = @(), [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$SendMail = $null)
    if ($null -eq $Context -or -not ($Context['ga'] -is [hashtable])) { return }
    Exit-PimLastGaLock -Context $Context
    $st = $Context['ga']; $seen = @($st.seen.Keys)
    if (-not $seen.Count -or -not (Get-Command Get-PimGuardStoreText -ErrorAction SilentlyContinue)) { return }
    try {
        $name = Get-PimLastGaMailName; $was = Get-PimGuardStoreText -Name $name
        if (-not "$was".Trim() -and -not $st.held.Count) { return }
        $off = Test-PimLastGaMailOff
        $u = Update-PimLastGaMailState -StateText $was -Held $st.held -Seen $seen -NowUtc $NowUtc -Off:$off
        $json = ConvertTo-Json -InputObject $u.doc -Depth 6 -Compress
        if ([int](Set-PimGuardStoreText -Name $name -Json $json -Expected $was -Cas) -ne 1 -or -not $u.send) { return }
        $went = -not @($Results | Where-Object { $_ -and (-not $_.ok -or [int]$_.errors -gt 0 -or [int]$_.held -gt 0 -or "$($_.disableAborted)" -or ($_.PSObject.Properties['notChecked'] -and $_.notChecked)) }).Count
        $tx = @(foreach ($s in @($u.due | Sort-Object { "$($u.doc.scopes[$_].basis)" -ne 'last' }, { $_ -notin @('Admins', 'AdminOffboarding') })) { $e = $u.doc.scopes[$s]; Get-PimLastGaTexts -Basis "$($e.basis)" -Scope $s -Names @($e.names) -Why "$($e.reason)" })
        $many = ($tx.Count -gt 1); $title = "$($tx[0].title)$(if ($many) { " (and $($tx.Count - 1) more)" })"
        $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
        $lines = @(foreach ($t in $tx) { & $enc "$(if ($many) { "$($t.title). " })$($t.detail)" }) + @(if ($went) { 'Everything else in the run went ahead.' })
        $mail = @{ Title = $title; Headline = "$title."; Detail = ($lines -join '<br>'); Action = (& $enc $tx[0].action); Tab = 'guards'; DebounceMinutes = 0; SwallowScope = 'admin-check-mail'; Who = 'Customer'; Status = 'Held back'; Problem = $title; Todo = $tx[0].action }
        if (-not $SendMail) { $SendMail = { param($a) if (-not (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)) { return $false }; return ("$((Send-PimSafetyAlert @a).status)" -in @('sent', 'partial')) } }
        if (-not (& $SendMail $mail)) { $u.doc.sentUtc = $u.sentBefore; [void](Set-PimGuardStoreText -Name $name -Json (ConvertTo-Json -InputObject $u.doc -Depth 6 -Compress) -Expected $json -Cas) }   # not sent: the next run tries again
    } catch { Write-Warning "  [engine] the administrator check's mail was not handled ($($_.Exception.Message)) -- what waits still waits, and stands on Operations > Guards" }
}

function Get-PimLastSuperAdminHolds {
    <#
      The engine is about to switch off or delete these accounts (@( @{ key; id; upn } )): key -> why one of them waits, because nobody who can sign in would be
      SuperAdmin of PIM Manager any more (Get-PimLastSuperAdminLoss). Said in the log, in the guard's history and by mail (once a day).
      No database, or none with its own table for it = nobody is SuperAdmin there: nothing waits. -PlanOnly: nothing is recorded.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Accounts = @(), [string]$Scope = '', [switch]$PlanOnly)
    $cs = if (Get-Command Get-PimGuardStoreCs -ErrorAction SilentlyContinue) { "$(Get-PimGuardStoreCs)" } else { '' }
    if (-not @($Accounts).Count -or -not $cs.Trim() -or -not (Get-Command Get-PimAccessGrantSuperAdmins -ErrorAction SilentlyContinue)) { return @{} }
    $hold = Get-PimLastSuperAdminLoss -Supers (Get-PimAccessGrantSuperAdmins -ConnectionString $cs) -Accounts $Accounts
    if (-not $hold.Count) { return $hold }
    $names = @($Accounts | Where-Object { $hold.ContainsKey("$($_.key)") } | ForEach-Object { "$($_.upn)" }); $why = @($hold.Values)[0]
    Write-Host ("[engine] {0,-20} LAST SUPERADMIN guard: {1} not switched off: {2}" -f $Scope, ($names -join ', '), $why) -ForegroundColor Red
    if (-not $PlanOnly -and (Get-Command Invoke-PimGuardTrip -ErrorAction SilentlyContinue)) {
        try { [void](Invoke-PimGuardTrip -GuardId 'manager.last-superadmin' -Outcome 'held' -Area $Scope -Job 'engine' -HeldCount $names.Count -Measured @{ held = $names.Count } -Title "$($names.Count) account(s) not switched off: PIM Manager would have no SuperAdmin who can sign in" `
            -Detail "Waiting: $(@($names | Select-Object -First 25) -join ', '). Reason: $why." -ActionText 'Make another person SuperAdmin on Settings > Manager access & roles. The next run then goes on by itself. If an account must lose access now, disable it in Microsoft Entra.') }
        catch { Write-Warning "  [engine] ${Scope}: the guard's history was not written ($($_.Exception.Message)) -- the account still waits" }
    }
    return $hold
}

function Test-PimLastSuperAdminRemoval {
    <#
      PURE. Would this PIM Manager role map leave NO SuperAdmin? -Before / -After: the map ({ managerAccess = [ {identity; role} ] }
      or the bare list). @{ block; before; after; removed (identities); reason }. A map that ends empty is refused too (almost
      always a failed read upstream). Never releasable: with no SuperAdmin nobody could undo it.
    #>
    param([AllowNull()][object]$Before, [AllowNull()][object]$After)
    $list = { param($v)
        if ($v -is [string]) { try { $v = $v | ConvertFrom-Json } catch { $v = $null } }
        if ($v -and -not ($v -is [array]) -and $v.PSObject.Properties['managerAccess']) { $v = $v.managerAccess }
        @(@($v) | Where-Object { $_ -and "$($_.role)".Trim() -eq 'SuperAdmin' -and "$($_.identity)".Trim() } | ForEach-Object { "$($_.identity)".Trim().ToLowerInvariant() } | Select-Object -Unique) }
    $b = @(& $list $Before); $a = @(& $list $After)
    $removed = @($b | Where-Object { $a -notcontains $_ })
    $block = ($a.Count -eq 0)
    [pscustomobject]@{ block = $block; before = $b.Count; after = $a.Count; removed = @($removed)
        reason = $(if ($block) { 'At least one SuperAdmin is required -- saving this map would remove the last PIM Manager SuperAdmin and lock everyone out. Add another SuperAdmin first.' } else { '' }) }
}
