# =================================================================================================
# PIM-SupportGroup.ps1 -- SUPPORT-CLOSE-READ-1: the ENGINE reads the Entra group that administers the SQL server and says whether the
# Support app has anything left in it: every hour from the end of a support session until one complete reading is clean, then once a day (every 20 hours).
#
# WHO DOES WHAT: this file reads (GET only, with the rights the engine holds for its own work) and says what it read. What goes to
# Invardia is the object this run holds IN MEMORY (heartbeat block SupportGroup); it is never read back from the database for that.
# Invardia judges it. PIM Manager never says that the group is proven. A copy is kept (pim.TenantCache, kind 'support-group') for three
# things only: the page, the once-a-day rhythm, and the update job (is the last close proven, may it close once more). For a day after a session it postpones nothing.
#
# The Support app is NEVER in this group, also not while a support session is open (DESIGN 27.11), so "found" always needs a look.
#
# HELD IN: the reading leaves the installation only as that block, and only while its switch (Test-PimSupportGroupSendOn) is on. No run result,
# warning or stored job output says a word of it: it stands in the container's own log and on the customer's page. The record of the update job
# says one thing: the close is proven, or the group was NOT READ and why (closeProofGroup, closeProofReason; closeProof is then never "ok"). What was
# found, and where, is in that record only while the switch is on; until then it says that the close is not proven. After 24 hours the setup step
# support-not-sql-admin says that too, without what was read (Get-PimSupportCloseUnproven).
#
# What is not readable, or read in part, is "unread", with the reason in one word: never "none".
# ASCII only.
# =================================================================================================
Set-StrictMode -Off

function Get-PimSupportGroupKind { <# PURE. The pim.TenantCache kind of the kept copy (a literal). #> return 'support-group' }
function Get-PimSupportGroupBudgetSec { <# PURE. The most one reading may take (a literal): the report to Invardia waits for it. #> return 60 }

function Test-PimSupportGroupSendOn {
    <#
      Is the block sent? Its switch is a row of its own, pim.Settings 'SupportGroupReport' = true. Not there, not readable or anything else = off.
      It must stay a row of its own and never become a name in the setting UplinkBlocks: every version reads that list, and only a version that
      knows this row reads it, so going back changes nothing for the other blocks.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '')
    try { return [bool]("$(Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name 'SupportGroupReport')".Trim() -cin @('true', '"on"')) } catch { return $false }
}

function Get-PimSupportGroupReasons {
    <#
      PURE. The closed list of reasons, each one word, with the text for a person. More than one in a reading: the first of this list is given,
      so a read that failed is never hidden behind a reason that lasts (Test-PimSupportGroupLasting).
    #>
    return [ordered]@{
        supportapp = 'the Support app itself is the administrator of the SQL server'
        noserver   = 'the administrator of the SQL server could not be read from Azure'
        groupgone  = 'the group that administers the SQL server no longer exists'
        denied     = 'Microsoft Graph refused the reading'
        throttled  = 'Microsoft Graph asked to come back later'
        noanswer   = 'Microsoft Graph did not answer in time'
        error      = 'an error while it was read'
        toomany    = 'there are more groups inside the group than are looked into'
        notagroup  = 'the administrator of the SQL server is a person or an application, so there is no group to look into'
        nolicence  = 'the company has no Microsoft Entra ID P2 licence, and without it Microsoft does not show who is eligible or active for a limited time'
        notmanaged = 'the group is not managed in PIM for Groups, so there is no eligible or limited assignment to list'
    }
}
function Test-PimSupportGroupLasting { <# PURE. A reason that is the same tomorrow: read once a day, no failure. The others stand before these in the list. #> param([AllowEmptyString()][string]$Reason) return ($Reason -in @('toomany', 'notagroup', 'nolicence', 'notmanaged')) }
function Get-PimSupportGroupParts {
    <# PURE. The six parts of a reading, with the words for a person. #>
    return [ordered]@{ member = 'member'; owner = 'owner'; eligible = 'eligible assignment'; active = 'active assignment'; requests = 'open request'; nested = 'through a group inside it' }
}

function Get-PimSupportGroupField {
    # PURE. One field of a stored record (an object or a dictionary); $null when it is not there.
    param([AllowNull()]$Item, [string]$Name)
    if ($null -eq $Item -or $Item -is [string]) { return $null }
    if ($Item -is [System.Collections.IDictionary]) { if ($Item.Contains($Name)) { return $Item[$Name] }; return $null }
    if ($Item.PSObject.Properties[$Name]) { return $Item.$Name }
    return $null
}

function ConvertTo-PimSupportGroupUtc {
    # PURE. A stored time -> a UTC [datetime] or $null (ConvertFrom-Json makes a [datetime] of an ISO text).
    param([AllowNull()]$Value)
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    $t = "$Value".Trim(); $o = [DateTimeOffset]::MinValue
    if ($t -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}' -and [DateTimeOffset]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $o.UtcDateTime }
    return $null
}
function Format-PimSupportGroupUtc { <# PURE. #> param([Parameter(Mandatory)][datetime]$Utc) return $Utc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }

function Get-PimSupportGroupReasonOf {
    <#
      PURE. The reason for one read that failed, from its error text. -Schedule: it asked PIM for Groups for its list of one group; only then,
      and only by Microsoft's exact error code ("HTTP <n> : <code> -- <message>"), it is notmanaged or nolicence. A word in a message never counts.
    #>
    param([AllowEmptyString()][string]$Message, [switch]$Schedule)
    if ($Schedule -and $Message -match '(?i)(?:^|->\s*)HTTP \d{3}\s*:\s*([A-Za-z0-9_.]+)\s*(--|$)') { if ($Matches[1] -ieq 'ResourceNotOnboarded') { return 'notmanaged' }; if ($Matches[1] -ieq 'AadPremiumLicenseRequired') { return 'nolicence' } }
    if ($Message -match '(?i)HTTP 40[13]\b') { return 'denied' }
    if ($Message -match '(?i)HTTP 429\b') { return 'throttled' }
    if ($Message -match '(?i)HTTP 5\d\d\b|took too long|timed out|did not answer|no answer' -or $Message -notmatch '(?i)HTTP \d{3}\b') { return 'noanswer' }
    return 'error'
}

function Find-PimSupportGroupAdmin {
    <#
      Who administers the SQL server, as AZURE says it NOW (never by name, never from the database): { read; sid; type; path }.
      -Arm { param($Path, $All) } GET; it throws. -Hint: the server's path of the last reading; it only saves the search, the name of the
      server comes from this process's own connection and a server name exists once in Azure. The server's answer can leave its administrator
      out: then its own list of administrators is asked (as the update job does). Nobody named there either = not read.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [AllowEmptyString()][string]$SqlServer = '', [AllowEmptyString()][string]$Hint = '', [AllowEmptyString()][string]$SubscriptionId = '')
    $o = [pscustomobject]@{ read = $false; sid = ''; type = ''; path = ''; why = '' }
    $srv = ("$SqlServer".Trim() -replace '^(?i)tcp:', '').Split(',')[0].Split('.')[0].Trim().ToLowerInvariant()
    if ($srv -notmatch '^[a-z0-9][a-z0-9-]{0,62}$') { $o.why = 'this process does not know its SQL server'; return $o }
    $take = {
        param($P)
        $s = & $Arm "${P}?api-version=2021-11-01" $false
        if (-not $s -or "$($s.name)" -ine $srv -or -not $s.properties) { return $false }
        $a = $s.properties.administrators
        if (-not $a -or -not "$($a.sid)".Trim()) { $a = @(& $Arm "$P/administrators?api-version=2021-11-01" $true | Where-Object { $_ -and "$($_.properties.sid)".Trim() } | ForEach-Object { $_.properties }) | Select-Object -First 1 }
        $o.path = $P; if ($a) { $o.read = $true; $o.sid = "$($a.sid)".Trim().ToLowerInvariant(); $o.type = "$($a.principalType)".Trim() } else { $o.why = 'the SQL server names no Microsoft Entra administrator' }
        return $true
    }
    if ("$Hint" -match "(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/?#]+/providers/Microsoft\.Sql/servers/$srv$") { try { if (& $take $Hint) { return $o } } catch { $o.why = "$($_.Exception.Message)" } }
    $subs = @()
    try { $subs = @(@("$SubscriptionId".Trim()) + @(& $Arm '/subscriptions?api-version=2022-12-01' $true | ForEach-Object { "$($_.subscriptionId)".Trim() }) | Where-Object { $_ } | Select-Object -Unique) }
    catch { $o.why = "$($_.Exception.Message)"; $subs = @("$SubscriptionId".Trim() | Where-Object { $_ }) }
    foreach ($s0 in $subs) {
        try {
            $hit = @(& $Arm "/subscriptions/$s0/providers/Microsoft.Sql/servers?api-version=2021-11-01" $true | Where-Object { $_ -and "$($_.name)" -ieq $srv -and "$($_.id)" }) | Select-Object -First 1
            if ($hit -and (& $take "$($hit.id)")) { return $o }
        } catch { $o.why = "$($_.Exception.Message)"; if ($o.why -match 'took too long') { break } }
    }
    if (-not $o.why) { $o.why = 'the SQL server is in no subscription this identity can read' }
    return $o
}

function Test-PimSupportGroupRequestOpen {
    <#
      PURE. Can this PIM-for-Groups request still GIVE access? 'open' | 'over' | '' (its state or its action is not known). The rule of the close
      (Test-PimSupportSqlRequestPending): only an action that gives; waiting, or granted with a start still ahead.
    #>
    param([AllowNull()]$Request, [datetime]$NowUtc = [datetime]::UtcNow)
    $a = "$($Request.action)".Trim(); $s = "$($Request.status)".Trim()
    if ($a -in @('adminRemove', 'selfDeactivate')) { return 'over' }
    if ($s -in @('Canceled', 'Denied', 'Failed', 'Revoked', 'Provisioned', 'ScheduleCreated', 'AdminDenied', 'TimedOut')) { return 'over' }
    if ($a -notin @('adminAssign', 'selfActivate', 'adminExtend', 'selfExtend', 'adminRenew', 'selfRenew', 'adminUpdate')) { return '' }
    if ($s -in @('PendingApproval', 'PendingProvisioning', 'PendingScheduleCreation', 'PendingAdminDecision', 'Scheduled', 'PendingApprovalProvisioning')) { return 'open' }
    if ($s -ieq 'Granted') { $at = ConvertTo-PimSupportGroupUtc $Request.scheduleInfo.startDateTime; if ($at -and $at -gt $NowUtc.ToUniversalTime()) { return 'open' }; return 'over' }
    return ''
}

function Read-PimSupportGroup {
    <#
      One reading. Returns { block; why; path; notManaged }: block = what goes to Invardia, exactly these fields:
        v (1, always the first); readUtc (when the reading STARTED); sessionEndedUtc (Get-PimSupportGroupEnd; $null = no session, or its end is not certain); groupId ($null = no group is the administrator)
        member    the group's members of the kind "application" (a plain member list can leave those out) AND the groups the app is in
        owner     the group's owners of that kind AND what the app owns
        eligible  its eligible assignments, member and owner      active   its active assignments, and what is active now
        requests  requests for either that are still open         nested   the groups inside it, and the groups its schedules name: is the
                                                                            app a member or an owner there, or eligible, active
                                                                            (also from a later day) or in an open request
        reason    one word of Get-PimSupportGroupReasons when a part is unread, else $null: a reason stands there exactly when a part is unread
      notManaged = Microsoft says in THIS reading that the group is not in PIM for Groups, so eligible, active and requests are "none"; the
      other three are read as always. Asked anew every time: a group can be taken into it later. For the log and the page only, not in the block.
      "nolicence" (the company has no licence for PIM): without it nobody can be eligible or active for a limited time. So when members, owners
      and the groups inside were ALL read and are "none", and the missing licence is the only thing that kept the other three from being read,
      those three are "none" too (noLicence = $true). Else they stay unread.
      A row that names nobody makes its part unread. -AppIdUnread: which application it is could not be read: found by its tag or name still
      counts, but nothing is "none" on those alone.
      Each part is none | found | unread. "Found" stands also when another read of that part failed. A part that cannot be read does not hide
      the others. Schedules are asked for by GROUP (Graph's filter on the principal leaves entries out) and matched here.
      The app: by its tag, by its name and by -AppIds, together. All of that read and nothing there = the app is gone: "none" for its parts.
      Without a single app id to ask for, nothing found by tag or name is not "gone": who the app is, is not known, so nothing is "none".
      -Graph { param($Path) } answers ALL items of a list or throws. -Admin: Find-PimSupportGroupAdmin's answer. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)]$Admin, [string[]]$AppIds = @(), [AllowNull()][object]$EndedUtc = $null, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxGroups = 40, [bool]$AppIdUnread = $false)
    $parts = @((Get-PimSupportGroupParts).Keys); $guid = '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    $b = [ordered]@{ v = 1; readUtc = (Format-PimSupportGroupUtc $NowUtc); sessionEndedUtc = $(if ($EndedUtc) { Format-PimSupportGroupUtc $EndedUtc } else { $null }); groupId = $null }
    foreach ($p in $parts) { $b[$p] = 'unread' }; $b['reason'] = $null
    $why = [System.Collections.Generic.List[string]]::new(); $said = @{}
    $fail = { param($What, $Err, [switch]$Schedule) $m = (("$($Err.Exception.Message)") -split "`n")[0]; $why.Add("${What}: $m"); $said[(Get-PimSupportGroupReasonOf -Message $m -Schedule:$Schedule)] = $true }
    $free = $false
    $end = {
        if (@($parts | Where-Object { $b[$_] -eq 'unread' }).Count) { $b['reason'] = @((Get-PimSupportGroupReasons).Keys | Where-Object { $said[$_] })[0]; if (-not $b['reason']) { $b['reason'] = 'error' } }
        $w = $why -join '; '; if ($w.Length -gt 600) { $w = $w.Substring(0, 600) }
        [pscustomobject]@{ block = [pscustomobject]$b; why = $w; path = "$($Admin.path)"; notManaged = [bool]$said['notmanaged']; noLicence = $free }
    }
    if (-not $Admin.read) { $said['noserver'] = $true; $why.Add("the SQL server: $((("$($Admin.why)") -split "`n")[0])"); return (& $end) }

    $nobody = 'HTTP 200 : an entry of the list names nobody'   # UNKNOWN-IS-NOT-EMPTY-1: such a list was not read
    # who the app is
    $known = -not $AppIdUnread; $ids = @{}; $apps = @{}
    if ($AppIdUnread) { $said['error'] = $true; $why.Add('which application the Support app is could not be read from the database') }
    foreach ($a in $AppIds) { if ("$a".Trim().ToLowerInvariant() -match $guid) { $apps["$a".Trim().ToLowerInvariant()] = $true } }
    foreach ($f in @("tags/any(t:t eq 'InvardiaSupport')", "startswith(displayName,'Invardia Support')") + @($apps.Keys | ForEach-Object { "appId eq '$_'" })) {
        try {
            $bad = $false
            foreach ($x in @(& $Graph "/servicePrincipals?`$filter=$([uri]::EscapeDataString($f))&`$select=id,appId")) { if (-not $x -or -not "$($x.id)".Trim()) { $bad = $true; continue }; $ids["$($x.id)".Trim().ToLowerInvariant()] = $true; if ("$($x.appId)".Trim()) { $apps["$($x.appId)".Trim().ToLowerInvariant()] = $true } }
            if ($bad) { throw $nobody }
        }
        catch { $known = $false; & $fail 'the Support app' $_ }
    }
    if ($known -and -not $apps.Count -and -not $ids.Count) { $known = $false; $said['error'] = $true; $why.Add('which application the Support app is, is not known here: no app id, and none found by its tag or name') }
    $sid = "$($Admin.sid)".ToLowerInvariant()
    if ($sid -and ($ids[$sid] -or $apps[$sid])) { $said['supportapp'] = $true; $why.Add('the Support app is the administrator of the SQL server'); return (& $end) }
    if ($sid -notmatch $guid) { $said['noserver'] = $true; $why.Add('the administrator of the SQL server has no readable id'); return (& $end) }
    try {
        if (-not @(& $Graph "/groups?`$filter=id eq '$sid'&`$select=id" | Where-Object { $_ -and "$($_.id)" -ieq $sid }).Count) {
            if ("$($Admin.type)" -ieq 'Group') { $b['groupId'] = $sid; $said['groupgone'] = $true } else { $said['notagroup'] = $true }   # Azure's word "User" alone is no answer: Microsoft Graph was asked
            return (& $end)
        }
    } catch { & $fail 'the group' $_; if ("$($Admin.type)" -ieq 'Group') { $b['groupId'] = $sid }; return (& $end) }
    $b['groupId'] = $sid

    # the groups the app is in and owns: an assignment to one of them reaches the app too
    $in = @{}; $owns = @{}; $inWhole = $known; $ownWhole = $known
    foreach ($s in @($ids.Keys)) {
        try { $bad = $false; foreach ($x in @(& $Graph "/servicePrincipals/$s/transitiveMemberOf?`$select=id")) { if ($x -and "$($x.id)") { $in["$($x.id)".ToLowerInvariant()] = $true } else { $bad = $true } }; if ($bad) { throw $nobody } } catch { $inWhole = $false; & $fail 'member' $_ }
        try { $bad = $false; foreach ($x in @(& $Graph "/servicePrincipals/$s/ownedObjects?`$select=id")) { if ($x -and "$($x.id)") { $owns["$($x.id)".ToLowerInvariant()] = $true } else { $bad = $true } }; if ($bad) { throw $nobody } } catch { $ownWhole = $false; & $fail 'owner' $_ }
    }
    $isApp = { param($x) [bool]($x -and (($x.id -and $ids["$($x.id)".ToLowerInvariant()]) -or ($x.appId -and $apps["$($x.appId)".ToLowerInvariant()]))) }
    $reaches = { param($Who) $w0 = "$Who".ToLowerInvariant(); [bool]($w0 -and ($ids[$w0] -or $in[$w0])) }
    $sch = '/identityGovernance/privilegedAccess/group'; $named = @{}
    # one group: is the app in it (cast + its own side), does it own it, and a schedule list of it
    $cast = {
        param($Gid, $Side, $Mine, $MineWhole, $Part)
        $r = @{ found = [bool]$Mine[$Gid]; whole = [bool]$MineWhole }
        try { $bad = $false; foreach ($x in @(& $Graph "/groups/$Gid/$Side/microsoft.graph.servicePrincipal?`$select=id,appId&`$top=999")) { if (& $isApp $x) { $r.found = $true } elseif (-not $x -or -not "$($x.id)") { $bad = $true } }; if ($bad) { throw $nobody } } catch { $r.whole = $false; & $fail $Part $_ }
        $r
    }
    # -Inner: a group inside. That it is not managed there is an answer (nothing to list); the missing licence was said for the group itself
    $list = {
        param($Gid, $Kinds, $Part, [switch]$OnlyOpen, [switch]$Inner)
        $r = @{ found = $false; whole = [bool]$inWhole; failed = -not $inWhole }
        foreach ($k in $Kinds) {
            try {
                $bad = ''
                foreach ($x in @(& $Graph "$sch/${k}?`$filter=groupId eq '$Gid'")) {
                    if (-not $x -or -not "$($x.principalId)".Trim() -or -not "$($x.groupId)".Trim()) { $bad = $nobody; continue }
                    if ("$($x.groupId)" -ine $Gid) { continue }
                    $mine = & $reaches $x.principalId
                    if ($OnlyOpen) {
                        $q = Test-PimSupportGroupRequestOpen -Request $x -NowUtc $NowUtc
                        if ($q -eq 'over') { continue }
                        if ($q -ne 'open') { if ($mine) { $bad = 'HTTP 200 : a request with a state that is not known' }; continue }
                    }
                    if ($mine) { $r.found = $true }
                    if ("$($x.principalId)" -match $guid -and -not $ids["$($x.principalId)".ToLowerInvariant()]) { $named["$($x.principalId)".ToLowerInvariant()] = $true }
                }
                if ($bad) { throw $bad }
            } catch {
                $rs = Get-PimSupportGroupReasonOf -Message "$($_.Exception.Message)" -Schedule
                if ($rs -eq 'notmanaged') { if (-not $Inner) { $said['notmanaged'] = $true }; continue }
                if ($rs -eq 'nolicence' -and $Inner -and $said['nolicence']) { continue }
                $r.whole = $false; if ($rs -ne 'nolicence') { $r.failed = $true }; & $fail $Part $_ -Schedule
            }
        }
        $r
    }
    $word = { param($R) if ($R.found) { 'found' } elseif ($R.whole) { 'none' } else { 'unread' } }
    $b['member'] = & $word (& $cast $sid 'members' $in $inWhole 'member')
    $b['owner'] = & $word (& $cast $sid 'owners' $owns $ownWhole 'owner')
    $e = & $list $sid @('eligibilitySchedules') 'eligible'; $b['eligible'] = & $word $e
    $a1 = & $list $sid @('assignmentSchedules', 'assignmentScheduleInstances') 'active'; $b['active'] = & $word $a1
    $q1 = & $list $sid @('eligibilityScheduleRequests', 'assignmentScheduleRequests') 'requests' -OnlyOpen; $b['requests'] = & $word $q1

    # the groups inside it, and the groups its schedules name, each once, level by level
    $n = @{ found = $false; whole = [bool]($known -and -not $e.failed -and -not $a1.failed) }; $seen = @{ $sid = $true }; $todo = [System.Collections.Generic.Queue[string]]::new(); $count = 0
    $inside = { param($Gid) try { $bad = $false; foreach ($x in @(& $Graph "/groups/$Gid/transitiveMembers/microsoft.graph.group?`$select=id&`$top=999")) { if ($x -and "$($x.id)") { $i0 = "$($x.id)".ToLowerInvariant(); if (-not $seen[$i0]) { $seen[$i0] = $true; $todo.Enqueue($i0) } } else { $bad = $true } }; if ($bad) { throw $nobody } } catch { $n.whole = $false; & $fail 'nested' $_ } }
    $areGroups = {
        $ask = @($named.Keys | Where-Object { -not $seen[$_] }); $named.Clear()
        for ($i = 0; $i -lt $ask.Count; $i += 15) {
            $some = @($ask[$i..([Math]::Min($i + 14, $ask.Count - 1))])
            try { $bad = $false; foreach ($x in @(& $Graph "/groups?`$filter=id in ($(($some | ForEach-Object { "'$_'" }) -join ','))&`$select=id")) { if ($x -and "$($x.id)") { $i0 = "$($x.id)".ToLowerInvariant(); if (-not $seen[$i0]) { $seen[$i0] = $true; $todo.Enqueue($i0); & $inside $i0 } } else { $bad = $true } }; if ($bad) { throw $nobody } } catch { $n.whole = $false; & $fail 'nested' $_ }
        }
    }
    & $inside $sid; & $areGroups
    while ($todo.Count) {
        if ((++$count) -gt $MaxGroups) { $n.whole = $false; $said['toomany'] = $true; $why.Add("nested: more than $MaxGroups groups"); break }
        $g = $todo.Dequeue()
        foreach ($r0 in (& $cast $g 'members' $in $inWhole 'nested'), (& $cast $g 'owners' $owns $ownWhole 'nested'), (& $list $g @('eligibilitySchedules', 'assignmentSchedules') 'nested' -Inner), (& $list $g @('eligibilityScheduleRequests', 'assignmentScheduleRequests') 'nested' -OnlyOpen -Inner)) { if ($r0.found) { $n.found = $true }; if ($(if ($null -ne $r0.failed) { $r0.failed } else { -not $r0.whole })) { $n.whole = $false } }
        & $areGroups
    }
    $b['nested'] = & $word $n
    if ($said['nolicence'] -and -not $e.failed -and -not $a1.failed -and -not $q1.failed -and -not @($parts | Where-Object { $b[$_] -eq 'found' }).Count -and -not @('member', 'owner', 'nested' | Where-Object { $b[$_] -ne 'none' }).Count) {
        $free = $true; foreach ($p in 'eligible', 'active', 'requests') { $b[$p] = 'none' }
    }
    return (& $end)
}

function Get-PimSupportGroupEnd {
    <#
      PURE. The end of the LAST support session, from the updater's record: { atUtc; known; sessionUtc }. All times are UTC.
        sessionUtc  what is sent: endedUtc of the updater's own word about Invardia's session (invardiaSession, whatever its level and whether or not
                    the database access was opened), while the updater still looks: its last look at most Get-PimSupportSessionLookGapMin ago.
                    Not certain, a session that runs, or a record without it = $null and known = $false: never the end of an older session.
        atUtc       only for the timing of the readings: the latest end that has passed, also one of the list of database accesses (that ends after
                    8 hours at most, while Invardia's session can run on).
    #>
    param([AllowNull()]$Record, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $l = Get-PimSupportGroupField $Record 'invardiaSession'; $at = @(); $sent = $null
    $t = { param($O, $N) ConvertTo-PimSupportGroupUtc (Get-PimSupportGroupField $O $N) }
    $e = & $t $l 'endedUtc'; $c = & $t $l 'closedSeenUtc'; $look = & $t $l 'lookUtc'
    if ($e -and $c -and $e -le $now -and $look -and $look -le $now.AddMinutes(1) -and ($now - $look).TotalMinutes -le (Get-PimSupportSessionLookGapMin)) { $sent = $e }
    $at += $(if ($e) { $e } elseif ($c) { $c } else { & $t $l 'maxUntilUtc' })
    foreach ($s in @(Get-PimSupportGroupField $Record 'sessions')) {
        if ($null -eq $s) { continue }
        $u = & $t $s 'untilUtc'; $x = & $t $s 'closedUtc'
        if ($x -and ($x -gt $now -or ($u -and $x -gt $u))) { $x = $null }
        $at += $(if ($x) { $x } else { $u })
    }
    return [pscustomobject]@{ atUtc = @($at | Where-Object { $_ -and $_ -le $now } | Sort-Object -Descending)[0]; known = [bool]$sent; sessionUtc = $sent }
}
function Get-PimSupportSessionLookGapMin { <# PURE. Two looks of the updater (every 15 minutes) lie at most this far apart, or the end between them is not known (a literal; the updater's half: Get-PimSupportConsentLookGapMin). #> return 20 }

function Get-PimSupportGroupState {
    <#
      PURE. What a reading says: { state = clean (all six read, nothing) | found | unread | '' (no reading); found[]; text }. The Support app as
      the administrator of the server itself is 'found'. A person or another application as the administrator: there is no group, so nothing to read.
    #>
    param([AllowNull()]$Block)
    $o = [pscustomobject]@{ state = ''; found = @(); text = '' }
    if (-not (ConvertTo-PimSupportGroupUtc (Get-PimSupportGroupField $Block 'readUtc'))) { return $o }
    $words = Get-PimSupportGroupParts; $reasons = Get-PimSupportGroupReasons; $why = "$(Get-PimSupportGroupField $Block 'reason')"
    $o.found = @($words.Keys | Where-Object { "$(Get-PimSupportGroupField $Block $_)" -eq 'found' })
    $not = @($words.Keys | Where-Object { "$(Get-PimSupportGroupField $Block $_)" -notin @('found', 'none') })
    $notText = if ($not.Count) { "not read: $(if ($reasons.Contains($why)) { $reasons[$why] } else { 'the reason is not known' })$(if ($not.Count -lt $words.Count) { " (not read: $(@($not | ForEach-Object { $words[$_] }) -join ', '))" })" } else { '' }
    if ($why -eq 'supportapp') { $o.state = 'found'; $o.text = "found: $($reasons[$why])" }
    elseif ($o.found.Count) { $o.state = 'found'; $o.text = "found: $(@($o.found | ForEach-Object { $words[$_] }) -join ', ')$(if ($notText) { "; $notText" })" }
    elseif ($why -eq 'notagroup') { $o.state = 'clean'; $o.text = "does not apply: $($reasons[$why])" }
    elseif ($not.Count) { $o.state = 'unread'; $o.text = $notText }
    else { $o.state = 'clean'; $o.text = "nothing left$(if ((Get-PimSupportGroupField $Block 'notManaged') -eq $true) { " ($($reasons['notmanaged']))" } elseif ((Get-PimSupportGroupField $Block 'noLicence') -eq $true) { ' (the company has no Microsoft Entra ID P2 licence, so nobody can be eligible or active for a limited time)' })" }
    return $o
}

function Test-PimSupportGroupDue {
    <#
      PURE. Read the group now? Every hour from the end of a session until one complete reading made AFTER that end is clean, and every hour
      after a reading that failed or found something, whatever the session; else when the last one is 20 hours old (Invardia expects one within
      26). A reading whose only trouble is a reason that lasts counts as done for that rhythm.
      -Memory: the last reading THIS process made; it is taken before -Last, the kept copy. For a day after the end of a session the copy
      postpones nothing: only a reading in memory does. A time that lies in the future does not count. -MustSend: this run reports to Invardia
      with the block switched on, so a reading that was never delivered is made again. -EndUnread: the updater's record was not readable.
    #>
    param([AllowNull()]$Last, [AllowNull()]$Memory = $null, [AllowNull()][object]$EndedUtc = $null, [bool]$MustSend = $false, [bool]$EndUnread = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime()
    if (-not $Memory -and ($EndUnread -or ($EndedUtc -and $now -lt $EndedUtc.AddHours(24)))) { return $true }
    if ($Memory) { $Last = $Memory }
    $read = ConvertTo-PimSupportGroupUtc (Get-PimSupportGroupField $Last 'readUtc')
    if (-not $read -or $read -gt $now.AddMinutes(5)) { return $true }
    if ($EndedUtc -and $read -lt $EndedUtc) { return $true }
    $st = (Get-PimSupportGroupState $Last).state; $calm = $st -eq 'clean' -or ($st -eq 'unread' -and (Test-PimSupportGroupLasting "$(Get-PimSupportGroupField $Last 'reason')"))
    $soon = [bool]($EndUnread -or -not $calm -or ($MustSend -and (Get-PimSupportGroupField $Last 'sent') -ne $true))
    return ($now -ge $(if ($soon) { $read.AddMinutes(50) } else { $read.AddMinutes(1195) }))   # a planned job never starts to the second
}

function Invoke-PimSupportGroupReading {
    <#
      The ENGINE's step in the hourly job that reports to Invardia, before anything is sent. Not due = $null, no call. Never throws.
      -Read / -Write: the kept copy. -SendBlock: this run sends the block (its switch is on). Returns { block (IN MEMORY, what is sent); state; text; why; kept }.
    #>
    param([AllowNull()]$Record, [bool]$RecordUnread = $false, [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$Arm, [AllowEmptyString()][string]$SqlServer = '', [string[]]$AppIds = @(), [bool]$AppIdUnread = $false,
          [scriptblock]$Read, [scriptblock]$Write, [bool]$SendBlock = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    $last = $null; try { if ($Read) { $last = & $Read } } catch { $last = $null }
    $end = Get-PimSupportGroupEnd -Record $Record -NowUtc $NowUtc; $ended = $end.atUtc
    if (-not (Test-PimSupportGroupDue -Last $last -Memory $global:PIM_SupportGroupLast -EndedUtc $ended -MustSend $SendBlock -EndUnread $RecordUnread -NowUtc $NowUtc)) { return $null }
    $admin = Find-PimSupportGroupAdmin -Arm $Arm -SqlServer $SqlServer -Hint "$(Get-PimSupportGroupField $last 'serverPath')" -SubscriptionId "$($env:PIM_SubscriptionId)"
    $r = Read-PimSupportGroup -Graph $Graph -Admin $admin -AppIds @($AppIds | Where-Object { "$_".Trim() }) -AppIdUnread $AppIdUnread -EndedUtc $end.sessionUtc -NowUtc $NowUtc
    $kept = [ordered]@{}; foreach ($p in $r.block.PSObject.Properties) { $kept[$p.Name] = $p.Value }
    $kept['serverPath'] = "$($r.path)"; $kept['notManaged'] = [bool]$r.notManaged; $kept['noLicence'] = [bool]$r.noLicence; $kept['toInvardia'] = $false; $kept['sent'] = $false
    $kept = [pscustomobject]$kept; $global:PIM_SupportGroupLast = $kept; $st = Get-PimSupportGroupState $kept
    try { if ($Write) { [void](& $Write $kept) } } catch { Write-Warning "[uplink] the reading of the SQL admin group could not be kept: $((("$($_.Exception.Message)") -split "`n")[0])" }
    return [pscustomobject]@{ block = $r.block; state = $st.state; why = $r.why; kept = $kept; text = "$(Get-PimSupportGroupMark) (read by the engine at $($r.block.readUtc)): $($st.text)" }
}

function Invoke-PimSupportGroupJobStep {
    <#
      The step with this installation's own store, Microsoft Graph and Azure behind it: GET only, every page, no retry and at most
      Get-PimSupportGroupBudgetSec in all, so the report to Invardia never waits long. Azure is asked for one thing: who administers the SQL
      server (the engine's own Reader right). Never throws; $null = not due, or not possible here.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$AppIds = @(), [bool]$AppIdUnread = $false, [bool]$SendBlock = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    foreach ($c in 'Invoke-PimRest', 'New-PimLastGaBudget', 'Get-PimSqlTenantCache', 'Set-PimSqlTenantCache', 'Get-PimSqlSetting') { if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { return $null } }
    $sgTo = $global:PIM_RestTimeoutSec; $sgBudget = $global:PIM_RestBudget
    # what these reads leave behind (counts that are reported, the last error) is put back, and what they print stays out of the stored job output
    $sgErr = $global:PimLastRestError; $sgNoList = Copy-PimSupportGroupCounts $global:PimNoListAnswers; $sgRetry = Copy-PimSupportGroupCounts $global:PimRestRetryCounts
    try {
        $global:PIM_RestTimeoutSec = 15; $global:PIM_RestBudget = New-PimLastGaBudget -Seconds (Get-PimSupportGroupBudgetSec)
        $sgRec = $null; $sgNot = $false; try { $sgRec = Get-PimSupportGroupRecord -ConnectionString $ConnectionString } catch { $sgNot = $true }
        $sgSrv = ''; if ($ConnectionString -match '(?i)(?:^|;)[ ]*(?:Server|Data Source)[ ]*=[ ]*([^;]+)') { $sgSrv = $Matches[1].Trim() }
        $sgOut = $null
        Invoke-PimSupportGroupReading -Record $sgRec -RecordUnread $sgNot -AppIds $AppIds -AppIdUnread $AppIdUnread -SqlServer $sgSrv -SendBlock $SendBlock -NowUtc $NowUtc `
            -Graph { param($Path) Invoke-PimRest -Method GET -Url "$(Get-PimGraphBase)$Path" -Resource 'graph' -MaxRetry 0 -All } `
            -Arm { param($Path, $All) Invoke-PimRest -Method GET -Url "https://management.azure.com$Path" -Resource 'arm' -MaxRetry 0 -All:([bool]$All) } `
            -Read { Get-PimSqlTenantCache -ConnectionString $ConnectionString -Kind (Get-PimSupportGroupKind) } -Write { param($Value) Set-PimSqlTenantCache -ConnectionString $ConnectionString -Kind (Get-PimSupportGroupKind) -Value $Value } *>&1 | ForEach-Object {
            if ($_ -is [pscustomobject] -and $_.PSObject.Properties['kept']) { $sgOut = $_ } elseif ("$_") { Write-PimSupportGroupLocal "$_" }
        }
        if ($sgOut) { Write-PimSupportGroupLocal "$($sgOut.text)$(if ($sgOut.why) { " -- $($sgOut.why)" })" }
        return $sgOut
    } catch { Write-PimSupportGroupLocal "the SQL admin group was not read: $((("$($_.Exception.Message)") -split "`n")[0])"; return $null }
    finally { $global:PIM_RestTimeoutSec = $sgTo; $global:PIM_RestBudget = $sgBudget; $global:PimLastRestError = $sgErr; $global:PimNoListAnswers = $sgNoList; $global:PimRestRetryCounts = $sgRetry }
}

function Write-PimSupportGroupLocal {
    # One line for the container's own log ONLY. Not Write-Host / Write-Warning: the scheduler keeps those with the run (pim.Settings 'JobRunOutput:*'),
    # and a support ticket about the job carries them along.
    param([AllowEmptyString()][string]$Text)
    try { [Console]::Out.WriteLine("  [support group] $Text") } catch { }
}
function Copy-PimSupportGroupCounts {
    # A copy of a table of counters (one level of tables inside it), so that the original can be put back.
    param([AllowNull()]$Table)
    if ($Table -isnot [hashtable]) { return $Table }
    $c = @{}; foreach ($k in @($Table.Keys)) { $c[$k] = $(if ($Table[$k] -is [hashtable]) { $Table[$k].Clone() } else { $Table[$k] }) }
    return $c
}

function Update-PimSupportGroupKept {
    <# After the report: did this reading reach Invardia (-ToInvardia, for the page), and as the block (-Sent: not read again for that reason). Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Reading, [bool]$ToInvardia = $false, [bool]$Sent = $false)
    try {
        $Reading.kept.toInvardia = $ToInvardia; $Reading.kept.sent = $Sent
        Set-PimSqlTenantCache -ConnectionString $ConnectionString -Kind (Get-PimSupportGroupKind) -Value $Reading.kept
    } catch { Write-PimSupportGroupLocal "whether the reading was sent could not be kept: $((("$($_.Exception.Message)") -split "`n")[0])" }
}

function Get-PimSupportGroupRecord {
    # The updater's record (pim.Settings SupportConsentState), read only; $null = there is none; it THROWS when it cannot be read.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $r = Get-PimSqlSetting -ConnectionString $ConnectionString -Name 'SupportConsentState'
    if ($r -is [string] -and "$r".Trim().StartsWith('{')) { $r = "$r" | ConvertFrom-Json }
    return $r
}

function Test-PimSupportGroupWaits {
    <# After a support session, is a reading due? For the scheduler while the scheduled jobs are off (Get-PimJobThatAlwaysGoesOn). Not readable = yes. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $e = (Get-PimSupportGroupEnd -Record (Get-PimSupportGroupRecord -ConnectionString $ConnectionString) -NowUtc $NowUtc).atUtc
        if (-not $e) { return $false }
        return (Test-PimSupportGroupDue -Last (Get-PimSqlTenantCache -ConnectionString $ConnectionString -Kind (Get-PimSupportGroupKind)) -Memory $global:PIM_SupportGroupLast -EndedUtc $e -NowUtc $NowUtc)
    } catch { return $true }
}

function Get-PimSupportGroupMark { <# PURE. The words every line about the group starts with; a mail to the customer is cut there (PIM-JobAlert.ps1). #> return 'SQL admin group' }

function Get-PimSupportCloseUnproven {
    <#
      PURE. Does the close of the last support session need somebody to look? One sentence, '' = no. From the updater's record: it is not proven, and
      that has been so for 24 hours; or at once when waiting does not help: more groups than are looked into, or a finding the record names. The
      sentence never says what was read: it goes to Invardia, also while the report about the group is off.
    #>
    param([AllowNull()]$Record, [datetime]$NowUtc = [datetime]::UtcNow)
    if ("$(Get-PimSupportGroupField $Record 'closeProof')" -notin @('pending', 'failed')) { return '' }
    $w = ConvertTo-PimSupportGroupUtc (Get-PimSupportGroupField $Record 'closeWaitsUtc')
    if ($w -and $w -le $NowUtc.ToUniversalTime().AddHours(-24)) { return "the close of the last support session is not proven (pending) for more than 24 hours, since $(Format-PimSupportGroupUtc $w)" }
    if ("$(Get-PimSupportGroupField $Record 'closeProofReason')" -eq 'toomany' -or "$(Get-PimSupportGroupField $Record 'closeProofGroup')" -eq 'open') { return 'the close of the last support session is not proven (pending), and that does not end by itself' }
    return ''
}

function Get-PimSupportGroupWhoRemoves {
    <# PURE. For the page: who takes away what was found, and how. -Block: the reading; -Ended: the support access has ended, so the update job tries it too. '' = nothing was found. #>
    param([AllowNull()]$Block, [bool]$Ended = $false)
    if ((Get-PimSupportGroupState $Block).state -ne 'found') { return '' }
    if ("$(Get-PimSupportGroupField $Block 'reason')" -eq 'supportapp') { return 'PIM Manager does not change this. An Owner of the SQL server in Azure gives it another Microsoft Entra administrator' }
    return "$(if (-not $Ended) { 'PIM Manager does not take it away. ' })An administrator of your company who may change that group removes Invardia support from it in the Microsoft Entra admin center, or runs Grant-PimSupportAccess.ps1 -Remove, which ends all support access"
}

function Get-PimSupportSessionByTime {
    <#
      PURE. The support sessions in the updater's record (-Record) whose end has passed and that have no closing time: they ended by their
      time, and that is what is said about them, never "closed". A closing time after the session's own end is none (the close of a later
      session). Returns { count; newest ($true = the newest session is one of them); endUtc (the latest such end); text ('' = none) }.
    #>
    param([AllowNull()]$Record, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [pscustomobject]@{ count = 0; newest = $false; endUtc = ''; text = '' }
    $last = $null; $i = 0
    foreach ($s in @(Get-PimSupportGroupField $Record 'sessions')) {
        if ($null -eq $s) { continue }
        $i++; $end = ConvertTo-PimSupportGroupUtc (Get-PimSupportGroupField $s 'untilUtc')
        if (-not $end -or $end -gt $NowUtc.ToUniversalTime()) { continue }
        $rawC = Get-PimSupportGroupField $s 'closedUtc'; $c = ConvertTo-PimSupportGroupUtc $rawC
        if ("$rawC".Trim() -and (-not $c -or $c -le $end)) { continue }
        $o.count++; if ($i -eq 1) { $o.newest = $true }
        if (-not $last -or $end -gt $last) { $last = $end }
    }
    if ($o.count) { $o.endUtc = Format-PimSupportGroupUtc $last; $o.text = 'ended by its time, closing not recorded' }
    return $o
}
