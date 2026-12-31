<#
  PIM-SecondPerson.ps1 -- SECOND-PERSON-OPTIONAL-1: is a second person's yes needed? ONE answer for every place.

  THE RULE (owner 2026-12-28): a second person's yes is a setting, OFF by default, whatever the number of administrators.
    pim.Settings 'SecondPersonApproval' = { enabled, by, atUtc }
      row there                      its value; off, but an earlier version stored LATER that nobody approves alone -> ON
      no row, ApprovalSelfApprove    enabled = false stored by hand -> ON (that choice is kept); enabled = true -> OFF
      no row at all                  OFF
      one of the two not readable    ON (an unreadable store is never read as "no row")
  ON means always two people. There is NO exception for a single administrator: with one, somebody could remove the other
  SuperAdmin first and then approve alone.
  Switching it OFF while it is on needs a second person's yes, except when only one person has been SuperAdmin in the last
  72 hours. That count comes from pim.AccessGrant and its history (the web app cannot write the history), and a count that
  cannot be read means a second person is needed.

  The rules 'makerchecker', PendingSecondApprover and GuardReleaseSecondPerson keep their own stored values and are not read here.

  PURE core: Resolve-PimSecondPersonNeeded, Resolve-PimSecondPersonSwitch, Resolve-PimSecondPersonChangeDecision,
  ConvertTo-PimMultifactorWord, ConvertTo-PimSecondPersonAudit.
  Store: Get-PimSecondPersonState, Get-PimSecondPersonSuperAdminCount, Set-PimSecondPersonSetting, New- / Invoke- /
  Close-PimSecondPersonChange (compare-and-set over pim.Settings; no new table and no new right).
  PS 5.1-safe. Literals come from functions (a script-level default is empty in a child scope behind a load guard).
#>

Set-StrictMode -Off

function Get-PimSecondPersonSettingName       { 'SecondPersonApproval' }
function Get-PimSecondPersonLegacySettingName { 'ApprovalSelfApprove' }
function Get-PimSecondPersonChangeSettingName { 'SecondPersonApprovalChange' }
function Get-PimSecondPersonWindowHours       { 72 }
function Get-PimSecondPersonChangeTtlHours    { 72 }

function ConvertTo-PimSecondPersonUtcText {
    # PURE. A [datetime] or a text -> round-trip UTC text; '' when it is no time.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return ([datetime]$Value).ToUniversalTime().ToString('o') }
    $dto = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse("$Value".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) { return $dto.UtcDateTime.ToString('o') }
    return ''
}

function ConvertFrom-PimSecondPersonRow {
    <# PURE. One stored row (its text, or already parsed) -> @{ state = 'absent' | 'on' | 'off' | 'bad'; by; atUtc } where on / off is
       the row's own 'enabled'. Anything that is not { enabled: true | false } is 'bad', never 'absent'. #>
    param([AllowNull()][object]$Raw)
    $o = @{ state = 'absent'; by = ''; atUtc = '' }
    if ($null -eq $Raw -or $Raw -is [DBNull]) { return $o }
    $v = $Raw
    if ($v -is [string]) {
        $t = "$v".Trim()
        if (-not $t -or $t -eq 'null') { return $o }
        try { $v = $t | ConvertFrom-Json -ErrorAction Stop } catch { $o.state = 'bad'; return $o }
    }
    $o.state = 'bad'
    if ($null -eq $v -or $v -is [string] -or $v -is [bool] -or $v -is [array]) { return $o }
    $get = { param($n) if ($v -is [System.Collections.IDictionary]) { if ($v.Contains($n)) { return $v[$n] }; return $null }; $p = $v.PSObject.Properties[$n]; if ($p) { return $p.Value }; return $null }
    $e = & $get 'enabled'
    if ($e -is [bool]) { $o.state = $(if ($e) { 'on' } else { 'off' }) }
    elseif ($e -is [string] -and "$e".Trim() -match '^(?i)(true|false)$') { $o.state = $(if ("$e".Trim() -ieq 'true') { 'on' } else { 'off' }) }
    $o.by = "$(& $get 'by')".Trim(); $o.atUtc = ConvertTo-PimSecondPersonUtcText -Value (& $get 'atUtc')
    return $o
}

function Resolve-PimSecondPersonNeeded {
    <#
      PURE. THE one decision. -Raw / -LegacyRaw = the stored text of SecondPersonApproval / ApprovalSelfApprove ($null = no row);
      -ReadOk / -LegacyReadOk = $false when that row could not be READ. Returns
        { on; known; source; by; atUtc; legacySelfApprove }
      on      a second person's yes is needed. known = $false: it could not be read, so on = $true.
      source  'setting' | 'approval-self-approve' | 'default' | 'unreadable'
      legacySelfApprove  an install that switched ApprovalSelfApprove ON by hand and has not chosen since.
    #>
    param([AllowNull()][object]$Raw = $null, [bool]$ReadOk = $true, [AllowNull()][object]$LegacyRaw = $null, [bool]$LegacyReadOk = $true)
    $o = [ordered]@{ on = $true; known = $false; source = 'unreadable'; by = ''; atUtc = ''; legacySelfApprove = $false }
    if (-not $ReadOk) { return [pscustomobject]$o }
    $r = ConvertFrom-PimSecondPersonRow -Raw $Raw
    if ($r.state -eq 'bad') { return [pscustomobject]$o }
    if ($r.state -ne 'absent') {
        $o.on = [bool]($r.state -eq 'on'); $o.known = $true; $o.source = 'setting'; $o.by = $r.by; $o.atUtc = $r.atUtc
        # An earlier version (after a way back) knows only the earlier row. A LATER choice there for two people counts; a later
        # choice for one person never does. Both times must be known.
        if (-not $o.on -and -not $LegacyReadOk) { $o.on = $true; $o.known = $false; $o.source = 'unreadable'; $o.by = ''; $o.atUtc = ''; return [pscustomobject]$o }
        if (-not $o.on) {
            $n = ConvertFrom-PimSecondPersonRow -Raw $LegacyRaw
            if ($n.state -eq 'off' -and $n.atUtc -and $r.atUtc -and [datetimeoffset]::Parse($n.atUtc, [Globalization.CultureInfo]::InvariantCulture) -gt [datetimeoffset]::Parse($r.atUtc, [Globalization.CultureInfo]::InvariantCulture)) {
                $o.on = $true; $o.source = 'approval-self-approve'; $o.by = $n.by; $o.atUtc = $n.atUtc
            }
        }
        return [pscustomobject]$o
    }
    if (-not $LegacyReadOk) { return [pscustomobject]$o }
    $l = ConvertFrom-PimSecondPersonRow -Raw $LegacyRaw
    if ($l.state -eq 'bad') { return [pscustomobject]$o }
    $o.known = $true
    if ($l.state -eq 'absent') { $o.on = $false; $o.source = 'default'; return [pscustomobject]$o }
    # the old setting said "may approve their own": off = always two people
    $o.on = [bool]($l.state -eq 'off'); $o.source = 'approval-self-approve'; $o.by = $l.by; $o.atUtc = $l.atUtc
    $o.legacySelfApprove = [bool]($l.state -eq 'on')
    return [pscustomobject]$o
}

function Get-PimSecondPersonState {
    <# The decision for THIS install, read from the store. NEVER throws: no store, or a read that fails, = a second person is needed.
       -Get { param($name) } returns the stored text ($null = no row) and throws when it cannot read (test seam). #>
    param([AllowNull()][AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Get = $null)
    if (-not $Get) {
        if (-not "$ConnectionString".Trim() -or -not (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue)) { return (Resolve-PimSecondPersonNeeded -ReadOk $false) }
        $spCs = $ConnectionString
        $Get = { param($n) Get-PimSqlSettingRaw -ConnectionString $spCs -Name $n }
    }
    $a = @{ v = $null; ok = $false }; $b = @{ v = $null; ok = $false }
    try { $a.v = & $Get (Get-PimSecondPersonSettingName); $a.ok = $true } catch { $a.ok = $false }
    if ($a.ok) { try { $b.v = & $Get (Get-PimSecondPersonLegacySettingName); $b.ok = $true } catch { $b.ok = $false } }
    return (Resolve-PimSecondPersonNeeded -Raw $a.v -ReadOk $a.ok -LegacyRaw $b.v -LegacyReadOk $b.ok)
}

# ---- who has been SuperAdmin lately ------------------------------------------------------------------------------------
function Get-PimSecondPersonCountSql {
    <# PURE. How many DIFFERENT people held a SuperAdmin grant at any moment of the last @hours hours: every row version (now and in
       pim.AccessGrantHistory) that was in the table in that time and in force in it. Someone removed, lowered or given an end date
       an hour ago still counts. #>
    return @"
DECLARE @now DATETIME2 = SYSUTCDATETIME();
DECLARE @since DATETIME2 = DATEADD(HOUR, -@hours, @now);
SELECT COUNT_BIG(*) AS n FROM (
  SELECT DISTINCT PrincipalTenantId, PrincipalObjectId
    FROM pim.AccessGrant FOR SYSTEM_TIME ALL
   WHERE Scope = @scope AND Role = N'SuperAdmin'
     AND SysStartUtc <= @now AND SysEndUtc > @since
     AND ValidFrom <= @now AND (ValidTo IS NULL OR ValidTo > @since)) AS p;
"@
}

function Get-PimSecondPersonSuperAdminCount {
    <# @{ ok; count; error }. ok = $false: the count is NOT known (the caller needs a second person). -Query { param($sql, $p) }: seam. #>
    param([AllowNull()][AllowEmptyString()][string]$ConnectionString = '', [int]$Hours = (Get-PimSecondPersonWindowHours), [scriptblock]$Query = $null)
    $o = @{ ok = $false; count = 0; error = '' }
    if (-not $Query) {
        if (-not "$ConnectionString".Trim()) { $o.error = 'no SQL store is connected'; return $o }
        $spCs = $ConnectionString
        $Query = { param($sql, $p) @(Invoke-PimSqlQuery -ConnectionString $spCs -Sql $sql -Parameters $p) }
    }
    try {
        $rows = @(& $Query (Get-PimSecondPersonCountSql) @{ scope = 'manager'; hours = [int]$Hours })
        $n = 0
        if ($rows.Count -ne 1 -or -not [int]::TryParse("$($rows[0].n)", [ref]$n)) { $o.error = 'the database gave no count'; return $o }
        $o.ok = $true; $o.count = $n
    } catch { $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $o
}

function Test-PimSecondPersonLoneSuperAdmin {
    # PURE. Has exactly ONE person been SuperAdmin in the window? An unknown count, or 0, is no.
    param([AllowNull()][object]$Count)
    return [bool]($null -ne $Count -and $Count.ok -and [int]$Count.count -eq 1)
}

function Resolve-PimSecondPersonSwitch {
    <# PURE. What a SuperAdmin's request to switch the setting leads to: { action; reason }.
         'no-change'      it already says that
         'save'           saved at once (switching ON; writing down an OFF that is in force; OFF by the only SuperAdmin of the last 72 hours)
         'second-person'  another SuperAdmin must approve switching OFF #>
    param([Parameter(Mandatory)][object]$State, [Parameter(Mandatory)][bool]$Enable, [AllowNull()][object]$RecentSuperAdmins = $null)
    $r = { param($a, $w) [pscustomobject]@{ action = $a; reason = $w } }
    if ($Enable) {
        if ($State.known -and $State.on -and $State.source -eq 'setting') { return (& $r 'no-change' 'A second person is already needed.') }
        return (& $r 'save' 'Switching the second person on needs no approval.')
    }
    if ($State.known -and -not $State.on) {
        if ($State.source -eq 'setting') { return (& $r 'no-change' 'A second person is already not needed.') }
        return (& $r 'save' 'A second person was not needed before either.')
    }
    if (-not $State.known) { return (& $r 'second-person' 'PIM Manager could not read the setting, so another SuperAdmin must approve this.') }
    if (Test-PimSecondPersonLoneSuperAdmin -Count $RecentSuperAdmins) { return (& $r 'save' ('Only one person has been SuperAdmin in the last {0} hours.' -f (Get-PimSecondPersonWindowHours))) }
    if ($null -eq $RecentSuperAdmins -or -not $RecentSuperAdmins.ok) { return (& $r 'second-person' ('PIM Manager could not count who has been SuperAdmin in the last {0} hours, so another SuperAdmin must approve this.' -f (Get-PimSecondPersonWindowHours))) }
    return (& $r 'second-person' ('More than one person has been SuperAdmin in the last {0} hours, so another SuperAdmin must approve this.' -f (Get-PimSecondPersonWindowHours)))
}

# ---- writing the setting ----------------------------------------------------------------------------------------------
function ConvertTo-PimSecondPersonSettingJson {
    # PURE. The stored text { enabled, by, atUtc }.
    param([bool]$Enabled, [string]$By, [datetime]$NowUtc = [datetime]::UtcNow)
    return (ConvertTo-Json -Compress -InputObject ([ordered]@{ enabled = [bool]$Enabled; by = "$By".Trim(); atUtc = $NowUtc.ToUniversalTime().ToString('o') }))
}

function Assert-PimSecondPersonStore {
    foreach ($c in @('Get-PimSqlSettingRaw', 'Set-PimSqlSettingIfUnchanged')) { if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { throw "the settings store is not available: $c is not loaded" } }
}

function Set-PimSecondPersonSetting {
    <#
      Writes the setting, only if the row is still -ExpectedRaw (compare-and-set), and then the OLD setting to the matching value, so
      an install that goes back to an earlier version keeps the same rule. Returns { ok; code = 'saved' | 'conflict'; oldRow }.
      THROWS on a store failure of the setting itself; oldRow = $false = only the old row could not be written.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][bool]$Enabled, [Parameter(Mandatory)][string]$By, [AllowNull()][string]$ExpectedRaw, [datetime]$NowUtc = [datetime]::UtcNow)
    Assert-PimSecondPersonStore
    $n = Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimSecondPersonSettingName) -NewValueJson (ConvertTo-PimSecondPersonSettingJson -Enabled $Enabled -By $By -NowUtc $NowUtc) -ExpectedValueJson $ExpectedRaw
    if ([int]$n -ne 1) { return [pscustomobject]@{ ok = $false; code = 'conflict'; oldRow = $false } }
    $old = $false
    try {
        $lr = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimSecondPersonLegacySettingName)
        $old = [bool]([int](Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimSecondPersonLegacySettingName) -NewValueJson (ConvertTo-PimSecondPersonSettingJson -Enabled (-not $Enabled) -By $By -NowUtc $NowUtc) -ExpectedValueJson $lr) -eq 1)
    } catch { $old = $false }
    return [pscustomobject]@{ ok = $true; code = 'saved'; oldRow = $old }
}

# ---- the request to switch it OFF ----------------------------------------------------------------------------------------
function ConvertTo-PimSecondPersonChange {
    # PURE. The stored request, every field present; $null when there is none. THROWS on a text that is not a request.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { $t = "$Value".Trim(); if (-not $t -or $t -eq 'null') { return $null }; $Value = $t | ConvertFrom-Json -ErrorAction Stop; if ($null -eq $Value) { return $null } }
    $o = [ordered]@{}
    foreach ($k in @('id', 'status', 'maker', 'makerOid', 'justification', 'createdUtc', 'expiresUtc', 'decidedBy', 'decidedUtc', 'note')) {
        $v = $null
        if ($Value -is [System.Collections.IDictionary]) { if ($Value.Contains($k)) { $v = $Value[$k] } } else { $p = $Value.PSObject.Properties[$k]; if ($p) { $v = $p.Value } }
        $o[$k] = $(if ($k -like '*Utc') { ConvertTo-PimSecondPersonUtcText -Value $v } else { "$v".Trim() })
    }
    if (-not $o.id -or -not $o.status) { throw "pim.Settings['$(Get-PimSecondPersonChangeSettingName)'] is not a change request" }
    return $o
}

function Test-PimSecondPersonChangeOpen {
    # PURE. Pending and inside its window. A time that cannot be read = not open (it can never be approved).
    param([AllowNull()][object]$Request, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Request -or "$($Request.status)" -ne 'pending' -or -not "$($Request.expiresUtc)") { return $false }
    return [bool]([datetimeoffset]::Parse("$($Request.expiresUtc)", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime -gt $NowUtc.ToUniversalTime())
}

function Get-PimPersonDirectory {
    <# The stored admin accounts, as PIM Manager reads them (kept for 15 seconds: a list of requests asks many times). @() in a process
       without the page. THROWS when they cannot be read: then it is not known who somebody is, and nothing is approved. #>
    if (-not (Get-Command Read-PimRows -ErrorAction SilentlyContinue)) { return @() }
    $k = $global:PIM_PersonDirectory
    if ($k -is [hashtable] -and $k.cs -eq "$($script:PimSqlCs)" -and ([datetime]::UtcNow - $k.at).TotalSeconds -lt 15) { return @($k.rows) }
    try { $rows = @((Read-PimRows -BaseName 'Account-Definitions-Admins' -NoScope).rows) }
    catch { throw "PIM Manager could not read the admin accounts, so it cannot check that another person approves this. Nothing was approved. Try again in a few minutes. ($($_.Exception.Message))" }
    $global:PIM_PersonDirectory = @{ cs = "$($script:PimSqlCs)"; at = [datetime]::UtcNow; rows = $rows }
    return @($rows)
}

function Test-PimSamePerson {
    <#
      OTHER-ACCOUNT-SAME-PERSON-1. Do two sign-in names belong to ONE person? THE ONE comparison for every "another person must say yes".
        * the same name; or
        * an admin account whose own address (ContactEmail, MailForwardAddress) is the other sign-in name; or
        * two admin accounts with one and the same address -- unless both carry a first and a last name and these differ
          (two people behind one shared mailbox).
      -Admins: the stored admin rows; not given = read here (THROWS when they cannot be read).
    #>
    param([string]$A = '', [string]$B = '', [AllowNull()][object[]]$Admins = $null)
    $a1 = "$A".Trim().ToLowerInvariant(); $b1 = "$B".Trim().ToLowerInvariant()
    if (-not $a1 -or -not $b1) { return $false }
    if ($a1 -eq $b1) { return $true }
    if ($a1 -like 'app:*' -or $b1 -like 'app:*') { return $false }
    if ($null -eq $Admins) { $Admins = @(Get-PimPersonDirectory) }
    $get = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { return "$($r[$n])".Trim().ToLowerInvariant() }; return '' }; $p = $r.PSObject.Properties[$n]; if ($p) { "$($p.Value)".Trim().ToLowerInvariant() } else { '' } }
    $who = { param($name)
        $o = @{ mail = @(); full = '' }
        foreach ($r in @($Admins)) {
            if ($null -eq $r -or (& $get $r 'UserPrincipalName') -ne $name) { continue }
            $o.mail = @(@((& $get $r 'ContactEmail'), (& $get $r 'MailForwardAddress')) | Where-Object { $_ -like '*@*' })
            $f = & $get $r 'FirstName'; $l = & $get $r 'LastName'; if ($f -and $l) { $o.full = "$f $l" }
        }
        $o }
    $pa = & $who $a1; $pb = & $who $b1
    if ($pa.mail -contains $b1 -or $pb.mail -contains $a1) { return $true }
    if (-not @($pa.mail | Where-Object { $pb.mail -contains $_ }).Count) { return $false }
    return (-not ($pa.full -and $pb.full -and $pa.full -ne $pb.full))
}

function Test-PimSecondPersonSamePerson {
    # The same person (Test-PimSamePerson), or the same object id. Either one is enough.
    param([string]$A = '', [string]$AOid = '', [string]$B = '', [string]$BOid = '')
    if (Test-PimSamePerson -A $A -B $B) { return $true }
    return [bool]("$AOid".Trim() -and "$AOid".Trim() -ieq "$BOid".Trim())
}

function Resolve-PimSecondPersonChangeDecision {
    <# PURE. approve | reject | cancel on the open request to switch the second person OFF. { ok; code; reason }.
       Approve and reject: another SuperAdmin than the one who asked, ALWAYS (this is the one request nobody approves alone).
       Cancel: the one who asked. The caller has checked that -Actor is a SuperAdmin in person. #>
    param([AllowNull()][object]$Request, [string]$RequestId, [string]$Actor, [string]$ActorOid = '', [ValidateSet('approve', 'reject', 'cancel')][string]$Decision, [datetime]$NowUtc = [datetime]::UtcNow)
    $r = { param($ok, $c, $w) [pscustomobject]@{ ok = [bool]$ok; code = $c; reason = $w } }
    if ($null -eq $Request) { return (& $r $false 'not-found' 'There is no request to decide.') }
    if ("$($Request.id)" -ne "$RequestId".Trim()) { return (& $r $false 'wrong-request' 'That is not the current request. Load the page again.') }
    if (-not (Test-PimSecondPersonChangeOpen -Request $Request -NowUtc $NowUtc)) { return (& $r $false 'not-pending' 'The request is closed or has expired. Ask again if it is still wanted.') }
    if (-not "$Actor".Trim() -or -not "$($Request.maker)".Trim()) { return (& $r $false 'no-actor' 'PIM Manager does not know who is asking.') }
    $same = Test-PimSecondPersonSamePerson -A $Actor -AOid $ActorOid -B "$($Request.maker)" -BOid "$($Request.makerOid)"
    if ($Decision -eq 'cancel') { if ($same) { return (& $r $true 'cancelled' 'The request is withdrawn. Nothing was changed.') }; return (& $r $false 'not-maker' 'Only the person who asked can withdraw this request.') }
    if ($same) { return (& $r $false 'same-person' 'You asked for this, so another SuperAdmin must decide it.') }
    if ($Decision -eq 'reject') { return (& $r $true 'rejected' 'The request is rejected. A second person is still needed.') }
    return (& $r $true 'approved' 'Approved.')
}

function Get-PimSecondPersonChange {
    # The stored request: @{ raw; request }. THROWS when it cannot be read.
    param([Parameter(Mandatory)][string]$ConnectionString)
    Assert-PimSecondPersonStore
    $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimSecondPersonChangeSettingName)
    return [pscustomobject]@{ raw = $raw; request = (ConvertTo-PimSecondPersonChange -Value $raw) }
}

function Save-PimSecondPersonChange {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object]$Request, [AllowNull()][string]$ExpectedRaw)
    $json = ConvertTo-Json -Compress -InputObject (ConvertTo-PimSecondPersonChange -Value $Request)
    return [bool]([int](Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimSecondPersonChangeSettingName) -NewValueJson $json -ExpectedValueJson $ExpectedRaw) -eq 1)
}

function Invoke-PimSecondPersonSwitch {
    <#
      A SuperAdmin, in person, switches the setting. Returns { ok; code; reason; request; oldRow }:
        saved | no-change | request-raised | open-request | conflict | no-actor
      THROWS when the store cannot be read or written (nothing was changed).
      -RecentSuperAdmins: the count (Get-PimSecondPersonSuperAdminCount); read here when it is not given.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][bool]$Enable, [string]$By, [string]$ByOid = '', [string]$Justification = '',
          [AllowNull()][object]$RecentSuperAdmins = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = { param($ok, $c, $w, $q = $null, $old = $true) [pscustomobject]@{ ok = [bool]$ok; code = $c; reason = $w; request = $q; oldRow = [bool]$old } }
    if (-not "$By".Trim()) { return (& $out $false 'no-actor' 'PIM Manager does not know who is asking.') }
    Assert-PimSecondPersonStore
    $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimSecondPersonSettingName)
    $state = Get-PimSecondPersonState -ConnectionString $ConnectionString
    if (-not $Enable -and $state.known -and $state.on -and $null -eq $RecentSuperAdmins) { $RecentSuperAdmins = Get-PimSecondPersonSuperAdminCount -ConnectionString $ConnectionString }
    $d = Resolve-PimSecondPersonSwitch -State $state -Enable $Enable -RecentSuperAdmins $RecentSuperAdmins
    if ($d.action -eq 'no-change') { return (& $out $true 'no-change' $d.reason) }
    if ($d.action -eq 'save') {
        $s = Set-PimSecondPersonSetting -ConnectionString $ConnectionString -Enabled $Enable -By $By -ExpectedRaw $raw -NowUtc $NowUtc
        if (-not $s.ok) { return (& $out $false 'conflict' 'The setting was changed by someone else at the same moment. Load the page again.') }
        return (& $out $true 'saved' $d.reason $null $s.oldRow)
    }
    $c = Get-PimSecondPersonChange -ConnectionString $ConnectionString
    if (Test-PimSecondPersonChangeOpen -Request $c.request -NowUtc $NowUtc) { return (& $out $false 'open-request' ('{0} already asked for this. Another SuperAdmin decides it.' -f $c.request.maker) $c.request) }
    $q = [ordered]@{ id = [guid]::NewGuid().ToString(); status = 'pending'; maker = "$By".Trim(); makerOid = "$ByOid".Trim(); justification = "$Justification".Trim()
                     createdUtc = $NowUtc.ToUniversalTime().ToString('o'); expiresUtc = $NowUtc.ToUniversalTime().AddHours((Get-PimSecondPersonChangeTtlHours)).ToString('o'); decidedBy = ''; decidedUtc = ''; note = '' }
    if (-not (Save-PimSecondPersonChange -ConnectionString $ConnectionString -Request $q -ExpectedRaw $c.raw)) { return (& $out $false 'conflict' 'Someone else asked at the same moment. Load the page again.') }
    return (& $out $true 'request-raised' $d.reason $q)
}

function Invoke-PimSecondPersonChangeDecision {
    <#
      Another SuperAdmin decides (or the one who asked withdraws). The request is claimed first (compare-and-set), then the setting is
      written; a write that fails leaves the second person ON and the request closed. { ok; code; reason; request; oldRow }. THROWS on a store failure.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$RequestId, [string]$Actor, [string]$ActorOid = '', [Parameter(Mandatory)][ValidateSet('approve', 'reject', 'cancel')][string]$Decision,
          [string]$Note = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $c = Get-PimSecondPersonChange -ConnectionString $ConnectionString
    $d = Resolve-PimSecondPersonChangeDecision -Request $c.request -RequestId $RequestId -Actor $Actor -ActorOid $ActorOid -Decision $Decision -NowUtc $NowUtc
    $out = { param($ok, $code, $w, $old = $true) [pscustomobject]@{ ok = [bool]$ok; code = $code; reason = $w; request = $c.request; oldRow = [bool]$old } }
    if (-not $d.ok) { return (& $out $false $d.code $d.reason) }
    $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimSecondPersonSettingName)
    $c.request.status = $d.code; $c.request.decidedBy = "$Actor".Trim(); $c.request.decidedUtc = $NowUtc.ToUniversalTime().ToString('o'); $c.request.note = "$Note".Trim()
    if (-not (Save-PimSecondPersonChange -ConnectionString $ConnectionString -Request $c.request -ExpectedRaw $c.raw)) { return (& $out $false 'conflict' 'Someone else decided this request at the same moment. Load the page again.') }
    if ($d.code -ne 'approved') { return (& $out $true $d.code $d.reason) }
    $s = Set-PimSecondPersonSetting -ConnectionString $ConnectionString -Enabled $false -By $Actor -ExpectedRaw $raw -NowUtc $NowUtc
    if (-not $s.ok) { return (& $out $false 'conflict' 'The setting was changed by someone else at the same moment, so it was not switched off. Ask again if it is still wanted.') }
    return (& $out $true 'approved' 'Approved. One person can now approve alone.' $s.oldRow)
}

# ---- the audit words --------------------------------------------------------------------------------------------------
function ConvertTo-PimMultifactorWord {
    <# PURE. What the sign-in's own claims say about multifactor authentication: 'shown' (amr names it), 'not shown' (amr is there without
       it), 'not known' (no claims, or none about it). A word for the audit: it refuses nothing, and it is no proof. #>
    param([AllowNull()][object]$Claims = $null)
    if ($null -eq $Claims) { return 'not known' }
    $a = $null
    if ($Claims -is [System.Collections.IDictionary]) { if ($Claims.Contains('amr')) { $a = $Claims['amr'] } } else { $p = $Claims.PSObject.Properties['amr']; if ($p) { $a = $p.Value } }
    $m = @(@($a) | ForEach-Object { "$_" -split '[\s,]+' } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if (-not $m.Count) { return 'not known' }
    if ($m -contains 'mfa' -or $m -contains 'ngcmfa') { return 'shown' }
    return 'not shown'
}

function ConvertTo-PimSecondPersonAudit {
    <# PURE. The three audit fields of a decision: selfApproved (what earlier readers look for), approvedAlone (the same fact, in plain
       words) and multifactor. #>
    param([bool]$Alone, [string]$Multifactor = 'not known')
    return [ordered]@{ selfApproved = [bool]$Alone; approvedAlone = [bool]$Alone; multifactor = $(if ("$Multifactor".Trim()) { "$Multifactor" } else { 'not known' }) }
}
