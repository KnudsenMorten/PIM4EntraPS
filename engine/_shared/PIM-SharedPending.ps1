<#
  PIM-SharedPending.ps1 -- §79.13 SHARED PENDING CHANGES (operator 2026-09-25).

  Operator: "pending commitment must exist in sql and not in the browser. it must be possible that another person can
  approve a commitment (2nd approver) ... pending commitment must be shared across all (stored in sql - not browser).
  Otherwise 2 people can make same changes - it must be locked to control that".

  Until 2.4.427 a staged (uncommitted) change lived only in ONE browser (pendingChanges + a localStorage draft). Nobody
  else saw it, two administrators could stage conflicting edits to the same row, and nobody could commit or approve what
  a colleague had staged. This file is the PURE core of the replacement; the Manager owns the endpoints and the storage.

  THE MODEL
    One document in pim.Settings['PendingChanges'], written only by compare-and-swap (Set-PimSqlSettingIfUnchanged):
      { version; bases: { <entity>: { version; changes: [ change ] } } }
      change = { key; op = add|modify|remove; row; before; by; atUtc }
    * key    -- the entity's natural row key, as the page derives it (pendingRowKey). ONE change per key: that is the lock.
    * row    -- the row as it will be stored (add / modify). before -- the stored row it replaces (modify / remove).
    * by     -- the Manager identity that staged it. atUtc -- when it was first staged.
    * fields -- (modify) the columns the person changed. KEEP-NEWER-1: only these are ever written; row and before stay whole
                because the scope and sensitivity checks read them. No fields = staged by a version before this one: what was
                changed is then worked out from before and row, and the page asks when that cannot be known.

  THE LOCK
    A page submits its WHOLE change set for an entity, against the entity version it last saw (a stale version is
    refused, so a page can never "remove" a change it has not seen yet). Merge-PimSharedPendingChanges then decides,
    key by key:
      * a key nobody holds                         -> the submitter now holds it;
      * a key the submitter holds                  -> replaced (content changed) or kept (unchanged);
      * a key ANOTHER person holds, same content   -> kept, still theirs (the page is only echoing it back);
      * a key ANOTHER person holds, other content,
        or left out of the submission (= unstaged)  -> LOCKED: refused, nothing written.
    So two people can never change the same row at the same time, and nobody can silently undo a colleague's staged work.

  CLEAN-UP
    A change leaves the document when the stored rows already say what it says (Test-PimSharedPendingSatisfied): an
    add/modify whose row is stored, a remove whose row is gone. Run after every commit and on every read -- so a
    commit by anyone, through any path, clears exactly the changes it carried out, and nothing it did not.

  All functions here are PURE (no SQL, no clock unless passed) and run on pwsh 7 and Windows PowerShell 5.1.
#>

Set-StrictMode -Off
if (-not (Get-Command Test-PimSamePerson -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-SecondPerson.ps1') }   # Test-PimSamePerson: one person can have two accounts

$script:PimSharedPendingSettingName = 'PendingChanges'
$script:PimSharedPendingOps = @('add', 'modify', 'remove')

function Get-PimSharedPendingSettingName { $script:PimSharedPendingSettingName }

function ConvertTo-PimSharedPendingRowMap {
    # A row (hashtable / ordered / PSCustomObject / $null) as an ordered string map. Values are compared as trimmed
    # strings, the same way the page's pendingRowSig compares them, so a number and its text never differ.
    param([AllowNull()][object]$Row)
    $m = [ordered]@{}
    if ($null -eq $Row) { return $m }
    # §97.1: ConvertTo-PimSharedPendingText inlined -- this runs for every cell of every row a commit matches, and a function
    # call per cell was most of a 300-row commit's pending match. Same text, same rules.
    $ic = [Globalization.CultureInfo]::InvariantCulture
    if ($Row -is [System.Collections.IDictionary]) {
        foreach ($k in $Row.Keys) { $v = $Row[$k]; $m["$k"] = $(if ($null -eq $v) { '' } elseif ($v -is [datetime] -or $v -is [datetimeoffset]) { $v.ToString('o', $ic) } else { "$v" }) }
    } else {
        foreach ($p in $Row.PSObject.Properties) { $v = $p.Value; $m[$p.Name] = $(if ($null -eq $v) { '' } elseif ($v -is [datetime] -or $v -is [datetimeoffset]) { $v.ToString('o', $ic) } else { "$v" }) }
    }
    return $m
}

function ConvertTo-PimSharedPendingText {
    # A cell value as text. R25-15: a [datetime] (pwsh 7's ConvertFrom-Json makes one of an ISO string) is written back as
    # round-trip ISO ('o'), never as culture text ("09/25/2026 10:00:00", no time zone) -- which made an unchanged change
    # compare as 'changed', never match its stored row, and read as local time in the browser.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return $Value.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [datetimeoffset]) { return $Value.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
    return "$Value"
}

function ConvertFrom-PimSharedPendingJson {
    # R25-15: parse the stored document WITHOUT date conversion. pwsh 7.4 (the container) has no -DateKind, and its
    # ConvertFrom-Json turns every ISO string -- atUtc, a date in a staged row -- into a [datetime]. System.Text.Json keeps
    # strings as strings. Windows PowerShell 5.1's ConvertFrom-Json does not convert ISO strings, so it is used there.
    param([string]$Json)
    if ($PSVersionTable.PSVersion.Major -lt 6) { return ($Json | ConvertFrom-Json) }
    $d = [System.Text.Json.JsonDocument]::Parse($Json)
    try { return (ConvertFrom-PimSharedPendingJsonElement $d.RootElement) } finally { $d.Dispose() }
}

function ConvertFrom-PimSharedPendingJsonElement {
    param($E)
    switch ("$($E.ValueKind)") {
        # §97.1: a string member (nearly every cell of a staged row) is read here, not by a recursive call per value.
        'Object' { $o = [ordered]@{}; foreach ($p in $E.EnumerateObject()) { $pv = $p.Value; if ("$($pv.ValueKind)" -eq 'String') { $o[$p.Name] = $pv.GetString() } else { $o[$p.Name] = (ConvertFrom-PimSharedPendingJsonElement $pv) } }; return [pscustomobject]$o }
        'Array'  { $a = New-Object System.Collections.Generic.List[object]; foreach ($x in $E.EnumerateArray()) { $a.Add((ConvertFrom-PimSharedPendingJsonElement $x)) }; return ,($a.ToArray()) }
        'String' { return $E.GetString() }
        'Number' { $l = 0L; if ($E.TryGetInt64([ref]$l)) { return $l }; return $E.GetDouble() }
        'True'   { return $true }
        'False'  { return $false }
        default  { return $null }
    }
}

function Test-PimSharedPendingRowMatch {
    # True when $Stored carries every NON-EMPTY value $Wanted names (a stored row may carry extra columns the page never
    # sent, e.g. a stamp). Column names compare case-insensitively; values exactly (after trim).
    # 🔴 R25-09: -Exact names the columns the change CHANGES; those must match even when the wanted value is EMPTY (a
    # change that clears a cell is not "already done" while the stored cell still holds a value). A missing stored column
    # reads as empty.
    param([AllowNull()][object]$Wanted, [AllowNull()][object]$Stored, [string[]]$Exact = @())
    if ($null -eq $Wanted -or $null -eq $Stored) { return $false }
    $w = ConvertTo-PimSharedPendingRowMap $Wanted
    $s = @{}; foreach ($kv in (ConvertTo-PimSharedPendingRowMap $Stored).GetEnumerator()) { $s["$($kv.Key)".ToLowerInvariant()] = "$($kv.Value)".Trim() }
    $ex = @{}; foreach ($c in @($Exact)) { if ("$c".Trim()) { $ex["$c".ToLowerInvariant()] = $true } }
    $any = $false
    foreach ($kv in $w.GetEnumerator()) {
        $v = "$($kv.Value)".Trim()
        $lk = "$($kv.Key)".ToLowerInvariant()
        if (-not $v -and -not $ex.ContainsKey($lk)) { continue }
        $any = $true
        $sv = $s[$lk]
        if ("$sv" -cne $v) { return $false }
    }
    return $any
}

function Get-PimSharedPendingRowKey {
    # The page's natural row key (pim-manager.html pendingRowKey), lower-case; '' when none. Mirrored here so a staged
    # change can be matched to THE stored row it is about, never to "any row that happens to carry its values".
    param([string]$Base, [AllowNull()][object]$Row)
    if ($null -eq $Row) { return '' }
    # §97.1: the key columns are read straight from a case-insensitive map of the row (no intermediate ordered map, no
    # scriptblock per column) -- this runs once per row of every commit. Same values: text, trimmed; '' when absent.
    $li = @{}
    $m = ConvertTo-PimSharedPendingRowMap $Row
    foreach ($kv in $m.GetEnumerator()) { $li[$kv.Key] = "$($kv.Value)".Trim() }   # @{} is case-insensitive
    $first = ''
    $cols = switch -Regex ("$Base") {
        '^PIM-Definitions-AU$'                 { , @('AdministrativeUnitTag'); break }
        '^PIM-Definitions-Departments$'        { $first = 'GroupTag,Department,DepartmentName,GroupName'; , @(); break }   # 2.4.462: group rows by tag
        '^PIM-Definitions-'                    { , @('GroupTag'); break }
        '^Account-Definitions-Admins(-Central)?$' { , @('UserName'); break }
        '^PIM-Offboarding$'                    { $first = 'Username,UserName,UserPrincipalName,Upn'; , @(); break }
        '^PIM-Discovery$'                      { $first = 'DiscoveryTag,Tag,GroupTag'; , @(); break }
        '^PIM-Assignments-Admins$'             { , @('Username', 'GroupTag'); break }
        '^PIM-Assignments-Groups$'             { , @('TargetGroupTag', 'SourceGroupTag'); break }
        '^PIM-Assignments-Roles-Groups$'       { , @('GroupTag', 'RoleDefinitionName'); break }
        '^PIM-Assignments-Roles-AUs$'          { , @('GroupTag', 'AdministrativeUnitTag', 'RoleDefinitionName'); break }
        '^PIM-Assignments-Azure-Resources$'    { , @('GroupTag', 'AzScope', 'AzScopePermission'); break }
        default                                { $first = 'GroupTag,GroupName'; , @() }
    }
    if ($first) {
        $k = ''; foreach ($n in $first.Split(',')) { $v = $li[$n]; if ($v) { $k = "$v"; break } }
    } else {
        $k = (@(foreach ($n in @($cols)) { $v = $li[$n]; if ($null -eq $v) { '' } else { "$v" } }) -join '|')
    }
    $k = "$k".Trim()
    if (-not $k -or $k -match '^\|+$') { return '' }
    return $k.ToLowerInvariant()
}

function Get-PimSharedPendingChangedColumns {
    # The columns a change CHANGES: every column of an add; for a modify, every column whose value differs from before
    # (either side); none for a remove.
    param([AllowNull()][object]$Change)
    if ($null -eq $Change) { return @() }
    $op = "$(Get-PimSharedPendingField $Change 'op')".ToLowerInvariant()
    if ($op -eq 'remove') { return @() }
    $r = ConvertTo-PimSharedPendingRowMap (Get-PimSharedPendingField $Change 'row')
    if ($op -eq 'add') { return @($r.Keys | ForEach-Object { "$_" }) }
    $b = ConvertTo-PimSharedPendingRowMap (Get-PimSharedPendingField $Change 'before')
    $bl = @{}; foreach ($kv in $b.GetEnumerator()) { $bl["$($kv.Key)".ToLowerInvariant()] = "$($kv.Value)".Trim() }
    $rl = @{}; foreach ($kv in $r.GetEnumerator()) { $rl["$($kv.Key)".ToLowerInvariant()] = "$($kv.Value)".Trim() }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($kv in $r.GetEnumerator()) { if ("$($kv.Value)".Trim() -cne "$($bl["$($kv.Key)".ToLowerInvariant()])") { $out.Add("$($kv.Key)") } }
    foreach ($kv in $b.GetEnumerator()) { if (-not $rl.ContainsKey("$($kv.Key)".ToLowerInvariant()) -and "$($kv.Value)".Trim()) { $out.Add("$($kv.Key)") } }
    return @($out.ToArray())
}

# ---- KEEP-NEWER-1: A NEWER CHANGE IS NEVER OVERWRITTEN BY AN OLDER ONE -----------------------------------------------
# The one place where a changed line meets the line as it is stored now. The commit of a list, the commit through the
# assistant and the departments page all come here: the fields a person changed are written, a field that somebody else
# changed meanwhile is a conflict, and every other field stays as it is stored.
function ConvertTo-PimFieldText {
    <# PURE. One comparable text per value. A moment is the same moment as a date and as text (JSON reading makes dates of ISO text). #>
    param([AllowNull()][object]$Value)
    $t = "$(ConvertTo-PimSharedPendingText $Value)".Trim()
    if ($t -match '^(true|false)$') { return $t.ToLowerInvariant() }
    if ($t -match '^\d{4}-\d\d-\d\dT\d\d:\d\d') {
        $d = [datetime]::MinValue
        if ([datetime]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$d)) {
            if ($d.Kind -ne [DateTimeKind]::Unspecified) { $d = $d.ToUniversalTime() }
            return $d.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        }
    }
    return $t
}

function ConvertTo-PimFieldMap {
    # a line as a case-insensitive map with its values as they are
    param([AllowNull()][object]$Row)
    $m = @{}
    if ($null -eq $Row) { return $m }
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in $Row.Keys) { $m["$k"] = $Row[$k] } }
    else { foreach ($p in $Row.PSObject.Properties) { $m[$p.Name] = $p.Value } }
    return $m
}

function Merge-PimChangedFields {
    <#
      PURE. -Stored: the line as it is now. -Before: the line as the person had read it. -Row: the line with the change.
      -Fields: the columns the person changed. Returns { row; conflicts[] { field; was; yours; now } } -- row is the stored
      line with only those fields changed; a field whose stored value is neither what was read nor what is asked for is a
      conflict and keeps its stored value.
    #>
    param([Parameter(Mandatory)][object]$Stored, [AllowNull()][object]$Before, [AllowNull()][object]$Row, [AllowEmptyCollection()][string[]]$Fields = @())
    $out = [ordered]@{}; $nameOf = @{}
    if ($Stored -is [System.Collections.IDictionary]) { foreach ($k in $Stored.Keys) { $out["$k"] = $Stored[$k]; $nameOf["$k"] = "$k" } }
    else { foreach ($p in $Stored.PSObject.Properties) { $out[$p.Name] = $p.Value; $nameOf[$p.Name] = $p.Name } }
    $b = ConvertTo-PimFieldMap $Before; $r = ConvertTo-PimFieldMap $Row
    $conflicts = New-Object System.Collections.Generic.List[object]
    foreach ($f in @($Fields)) {
        $n = if ($nameOf.ContainsKey($f)) { $nameOf[$f] } else { $f }
        $now = if ($nameOf.ContainsKey($f)) { $out[$n] } else { $null }
        $nowT = ConvertTo-PimFieldText $now; $yoursT = ConvertTo-PimFieldText $r[$f]
        if ($nowT -ceq $yoursT) { continue }
        if ($nowT -cne (ConvertTo-PimFieldText $b[$f])) { $conflicts.Add([ordered]@{ field = $f; was = "$(ConvertTo-PimSharedPendingText $b[$f])"; yours = "$(ConvertTo-PimSharedPendingText $r[$f])"; now = "$(ConvertTo-PimSharedPendingText $now)" }); continue }
        $out[$n] = $(if ($null -eq $r[$f]) { '' } else { $r[$f] })
    }
    [pscustomobject]@{ row = [pscustomobject]$out; conflicts = @($conflicts.ToArray()) }
}

function Get-PimCommitNewerChanges {
    <#
      PURE. The fields of a commit that would put an OLDER value over a newer one: @( { key; field; was; yours; now } ), empty
      = none. -Stored: the lines now. -Submitted: the lines as they came in.
        -Changed (the page sends it): one { key; fields[]; was{} } per changed line. A field may only be written when it is
         named there and its stored value is still what the person had read.
        without -Changed (a page from before the update, a program): the prepared changes (-Staged) tell. A field that comes
         in with the older value of the prepared change was not changed by the person.
      A line whose key is empty or used twice can't be matched and is left to the check of the whole list (baseRowsHash).
      -WholeListChecked: that check was made and passed; then only the lines somebody changed are looked at.
    #>
    param([Parameter(Mandatory)][string]$Base, [AllowEmptyCollection()][object[]]$Stored = @(), [AllowEmptyCollection()][object[]]$Submitted = @(),
          [AllowNull()][object]$Changed = $null, [switch]$FromThePage, [AllowEmptyCollection()][object[]]$Staged = @(), [switch]$WholeListChecked)
    $named = @{}
    if ($FromThePage) { foreach ($c in @($Changed)) { if ($null -ne $c) { $k = "$(Get-PimSharedPendingField $c 'key')".Trim().ToLowerInvariant(); if ($k) { $named[$k] = $c } } } }
    else { foreach ($c in @($Staged)) { $n = ConvertTo-PimSharedPendingChange $c; if ($n -and $n.op -eq 'modify' -and $null -ne $n.before) { $named[$n.key] = $n } } }
    $onlyNamed = [bool]($WholeListChecked -or -not $FromThePage)
    if ($onlyNamed -and -not $named.Count) { return @() }
    $was = (New-PimSharedPendingRowIndex -Base $Base -Rows $Stored).byKey; $new = (New-PimSharedPendingRowIndex -Base $Base -Rows $Submitted).byKey
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($new.Keys)) {
        if ($onlyNamed -and -not $named.ContainsKey($k)) { continue }
        if ($new[$k].Count -ne 1 -or -not $was.ContainsKey($k) -or $was[$k].Count -ne 1) { continue }
        $s = ConvertTo-PimFieldMap $was[$k][0]; $n = ConvertTo-PimFieldMap $new[$k][0]
        $c = $named[$k]; $fields = @{}; $read = @{}; $prep = @{}
        if ($c) {
            if ($FromThePage) { foreach ($f in @(Get-PimSharedPendingField $c 'fields')) { if ("$f".Trim()) { $fields["$f"] = $true } }; $read = ConvertTo-PimFieldMap (Get-PimSharedPendingField $c 'was') }
            else { foreach ($f in @(Get-PimSharedPendingChangedColumns $c)) { $fields["$f"] = $true }; $read = ConvertTo-PimFieldMap $c.before; $prep = ConvertTo-PimFieldMap $c.row }
        }
        foreach ($f in @(@($s.Keys) + @($n.Keys | Where-Object { -not $s.ContainsKey($_) }))) {
            if ("$($s[$f])" -ceq "$($n[$f])") { continue }
            $now = ConvertTo-PimFieldText $s[$f]; $yours = ConvertTo-PimFieldText $n[$f]
            if ($now -ceq $yours) { continue }
            $old = ConvertTo-PimFieldText $read[$f]
            $bad = if ($FromThePage) { -not $fields.ContainsKey($f) -or $old -cne $now }
                   elseif ($fields.ContainsKey($f)) { $yours -ceq (ConvertTo-PimFieldText $prep[$f]) -and $old -cne $now }
                   else { $yours -ceq $old }
            if ($bad) { $out.Add([ordered]@{ key = $k; field = "$f"; was = "$(ConvertTo-PimSharedPendingText $read[$f])"; yours = "$(ConvertTo-PimSharedPendingText $n[$f])"; now = "$(ConvertTo-PimSharedPendingText $s[$f])" }) }
        }
    }
    return @($out.ToArray())
}

function Get-PimSharedPendingChangeSig {
    # The CONTENT of a change (op + row + before), so "the same change echoed back" can be told from "a different change
    # to the same row". Owner and time are deliberately not part of it.
    param([AllowNull()][object]$Change)
    if ($null -eq $Change) { return '' }
    $norm = {
        param($r)
        $m = ConvertTo-PimSharedPendingRowMap $r
        $keys = @($m.Keys | Sort-Object)
        ($keys | ForEach-Object { "$_=$("$($m[$_])".Trim())" }) -join [string][char]31   # not "`u{1F}": that escape is pwsh 7 only
    }
    return ("{0}|{1}|{2}" -f "$($Change.op)".ToLowerInvariant(), (& $norm $Change.row), (& $norm $Change.before))
}

function Get-PimSharedPendingField {
    param([AllowNull()][object]$Item, [string]$Name)
    if ($null -eq $Item) { return $null }
    if ($Item -is [System.Collections.IDictionary]) { if ($Item.Contains($Name)) { return $Item[$Name] } else { return $null } }
    $p = $Item.PSObject.Properties[$Name]; if ($p) { return $p.Value } else { return $null }
}

function ConvertTo-PimSharedPendingChange {
    # Normalise one submitted change; $null when it is not a usable change (no key, unknown op, add/modify without a row).
    param([AllowNull()][object]$Change)
    if ($null -eq $Change) { return $null }
    $key = "$(Get-PimSharedPendingField $Change 'key')".Trim().ToLowerInvariant()
    $op  = "$(Get-PimSharedPendingField $Change 'op')".Trim().ToLowerInvariant()
    if (-not $key -or $script:PimSharedPendingOps -notcontains $op) { return $null }
    $row = Get-PimSharedPendingField $Change 'row'; $before = Get-PimSharedPendingField $Change 'before'
    if ($op -ne 'remove' -and $null -eq $row) { return $null }
    if ($op -eq 'remove' -and $null -eq $before) { return $null }
    $o = [ordered]@{
        key    = $key; op = $op
        row    = $(if ($op -eq 'remove') { $null } else { ConvertTo-PimSharedPendingRowMap $row })
        before = $(if ($null -eq $before) { $null } else { ConvertTo-PimSharedPendingRowMap $before })
        by     = "$(Get-PimSharedPendingField $Change 'by')"
        atUtc  = (ConvertTo-PimSharedPendingText (Get-PimSharedPendingField $Change 'atUtc'))
    }
    # TRUST-1 round 6 F2: the finding a row was staged FROM ('coverage:<row key>' / 'drift:<scope>|<key>') is stored WITH the
    # staged change, server-side and shared -- the commit checks it whoever commits and whatever their browser sends. Not part
    # of the change's content (Get-PimSharedPendingChangeSig): an echo without it is still the same change.
    $sk = "$(Get-PimSharedPendingField $Change 'sourceKey')".Trim()
    if ($sk -and $sk.Length -le 400 -and $sk -match '^(coverage|drift):') { $o['sourceKey'] = $sk }
    # KEEP-NEWER-1: the columns the person changed ('*' = every column that differs from before). A column that is not named was
    # not changed: it carries the value of before, so an older value never travels along.
    $f = Get-PimSharedPendingField $Change 'fields'
    if ($op -eq 'modify' -and $null -ne $f -and $null -ne $o.before) {
        $nm = @{}; foreach ($x in @($f)) { if ("$x".Trim()) { $nm["$x".Trim()] = $true } }
        if (-not $nm.ContainsKey('*')) {
            $bf = ConvertTo-PimFieldMap $o.before
            foreach ($c in @($o.row.Keys)) { if (-not $nm.ContainsKey($c)) { if ($bf.ContainsKey($c)) { $o.row[$c] = "$($bf[$c])" } else { [void]$o.row.Remove($c) } } }
            $rw = ConvertTo-PimFieldMap $o.row
            foreach ($c in @($o.before.Keys)) { if (-not $nm.ContainsKey($c) -and -not $rw.ContainsKey($c)) { $o.row[$c] = "$($o.before[$c])" } }
        }
        $o['fields'] = @(Get-PimSharedPendingChangedColumns $o)
    }
    # STOP-MANAGING-1: this line is taken out by "Stop managing" -- the access stays. Whoever commits it, it is not a removal.
    if ($op -eq 'remove' -and (Get-PimSharedPendingField $Change 'stopManaging') -eq $true) { $o['stopManaging'] = $true }
    return $o
}

function Get-PimSharedPendingSourceKeys {
    <# PURE. TRUST-1 round 6 F2: the source keys of one entity's staged changes in the shared pending document (unique). #>
    param([AllowNull()][object]$Doc, [Parameter(Mandatory)][string]$Base)
    if ($null -eq $Doc) { return @() }
    $bases = Get-PimSharedPendingField $Doc 'bases'
    $entry = $null
    if ($bases -is [System.Collections.IDictionary]) { if ($bases.Contains($Base)) { $entry = $bases[$Base] } } elseif ($null -ne $bases) { $entry = Get-PimSharedPendingField $bases $Base }
    if ($null -eq $entry) { return @() }
    return @(@(Get-PimSharedPendingField $entry 'changes') | Where-Object { $null -ne $_ } | ForEach-Object { "$(Get-PimSharedPendingField $_ 'sourceKey')".Trim() } | Where-Object { $_ } | Select-Object -Unique)
}

function Merge-PimSharedPendingChanges {
    <#
      The lock (see the header). -Current: the entity's stored change list. -Submitted: the submitter's WHOLE change set
      for the entity. Returns { ok; changes[]; locked[]; added; replaced; dropped }. ok=$false => write NOTHING.
      locked[] = { key; by; atUtc; reason = 'changed' | 'unstaged' }.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Current = @(),
        [AllowNull()][AllowEmptyCollection()][object[]]$Submitted = @(),
        [Parameter(Mandatory)][string]$By,
        [datetime]$NowUtc = [datetime]::UtcNow
    )
    $me = "$By".Trim().ToLowerInvariant()
    $now = $NowUtc.ToUniversalTime().ToString('o')
    $cur = [ordered]@{}
    foreach ($c in @($Current)) { $n = ConvertTo-PimSharedPendingChange $c; if ($n) { $cur[$n.key] = $n } }
    $sub = [ordered]@{}
    foreach ($s in @($Submitted)) { $n = ConvertTo-PimSharedPendingChange $s; if ($n) { $sub[$n.key] = $n } }

    $out = New-Object System.Collections.Generic.List[object]
    $locked = New-Object System.Collections.Generic.List[object]
    $added = 0; $replaced = 0; $dropped = 0
    foreach ($k in @($sub.Keys)) {
        $s = $sub[$k]
        if ($cur.Contains($k)) {
            $c = $cur[$k]
            $mine = ("$($c.by)".Trim().ToLowerInvariant() -eq $me)
            # KEEP-NEWER-1: a page from before the update builds a change anew on the lines as they are now and keeps the older
            # value of every other field. What this change had read before is kept, so such a field does not become a change.
            if ($c.op -eq 'modify' -and $s.op -eq 'modify' -and -not $s.Contains('fields') -and $null -ne $c.before -and $null -ne $s.before) {
                $cb = ConvertTo-PimFieldMap $c.before; $cr = ConvertTo-PimFieldMap $c.row; $sr = ConvertTo-PimFieldMap $s.row
                foreach ($x in @($s.before.Keys)) {
                    if ($cb.ContainsKey($x) -and "$($cb[$x])".Trim() -ceq "$($cr[$x])".Trim() -and "$($sr[$x])".Trim() -ceq "$($cb[$x])".Trim()) { $s.before[$x] = "$($cb[$x])" }
                }
            }
            $same = ((Get-PimSharedPendingChangeSig $c) -ceq (Get-PimSharedPendingChangeSig $s))
            # STOP-MANAGING-1: the same line taken out, but now with (or without) its access staying: that is another change
            # KEEP-NEWER-1: ... and mine from before the update, now with the fields named, is that change with an answer to it
            $answered = ($mine -and $s.Contains('fields') -and -not $c.Contains('fields'))
            if ($same -and -not $answered -and $c.Contains('stopManaging') -eq $s.Contains('stopManaging')) { $out.Add($c); continue }
            if (-not $mine) { $locked.Add([ordered]@{ key = $k; by = "$($c.by)"; atUtc = "$($c.atUtc)"; reason = 'changed' }); continue }
            # TRUST-1 round 6 F2: an edit of a row staged from a finding is still from that finding -- its source key stays
            if (-not $s.Contains('sourceKey') -and $c.Contains('sourceKey')) { $s['sourceKey'] = $c['sourceKey'] }
            $s.by = $By; $s.atUtc = $now; $out.Add($s); $replaced++
        } else {
            $s.by = $By; $s.atUtc = $now; $out.Add($s); $added++
        }
    }
    foreach ($k in @($cur.Keys)) {
        if ($sub.Contains($k)) { continue }
        $c = $cur[$k]
        if ("$($c.by)".Trim().ToLowerInvariant() -eq $me) { $dropped++; continue }
        $locked.Add([ordered]@{ key = $k; by = "$($c.by)"; atUtc = "$($c.atUtc)"; reason = 'unstaged' })
    }
    [pscustomobject]@{
        ok = ($locked.Count -eq 0); changes = @($out.ToArray()); locked = @($locked.ToArray())
        added = $added; replaced = $replaced; dropped = $dropped
    }
}

function New-PimSharedPendingRowIndex {
    <#
      PURE. §97.1: -Rows bucketed by the page's row key (Get-PimSharedPendingRowKey -Base), built ONCE -- O(rows) -- so a
      caller that tests many changes against the same stored rows (the commit's classification, the clean-up after it)
      looks each change's row up instead of re-deriving the key of every stored row per change (changes x rows). Rows
      without a key are kept in .rows (the content-match path still sees them). Returns { base; byKey; rows }.
    #>
    param([string]$Base = '', [AllowNull()][AllowEmptyCollection()][object[]]$Rows = @())
    $ix = @{}
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $all.Add($r)
        if (-not "$Base".Trim()) { continue }
        $k = Get-PimSharedPendingRowKey -Base $Base -Row $r
        if (-not $k) { continue }
        if (-not $ix.ContainsKey($k)) { $ix[$k] = New-Object System.Collections.Generic.List[object] }
        $ix[$k].Add($r)
    }
    [pscustomobject]@{ base = "$Base"; byKey = $ix; rows = $all.ToArray() }
}

function Test-PimSharedPendingSatisfied {
    # True when the stored rows already carry out $Change: add/modify -> a stored row matches its row; remove -> no stored
    # row matches what it removes.
    # 🔴 R25-08 / R25-09: with -Base, a change is matched to the stored row with ITS KEY (the page's pendingRowKey): a
    # remove is carried out only when no stored row has that key any more (not when the row merely changed), and an
    # add / modify only when that row carries every column the change changes -- emptied cells included.
    # Without -Base, or when the change's key is not the one its own row gives (an unknown entity), the content match
    # is used, still with the emptied-cell rule.
    param([AllowNull()][object]$Change, [AllowNull()][AllowEmptyCollection()][object[]]$StoredRows = @(), [string]$Base = '',
          # 🔴 §97.1 (a test tenant 2026-10-08, a 168-row commit took 132 s): New-PimSharedPendingRowIndex of the stored rows, built ONCE
          # by a caller that tests many changes. Without it every change re-derived the key of EVERY stored row -- changes x
          # rows key derivations, twice per commit (classification + clean-up). Same answer either way.
          [AllowNull()][object]$RowIndex = $null)
    $c = ConvertTo-PimSharedPendingChange $Change
    if (-not $c) { return $true }   # an unusable entry is dropped, never kept forever
    $exact = @(Get-PimSharedPendingChangedColumns $c)
    $own = if ($c.op -eq 'remove') { $c.before } else { $c.row }
    $byKey = ("$Base".Trim() -and (Get-PimSharedPendingRowKey -Base $Base -Row $own) -eq $c.key)
    $useIx = ($null -ne $RowIndex -and "$($RowIndex.base)" -eq "$Base")
    if ($useIx -and -not @($StoredRows).Count) { $StoredRows = @($RowIndex.rows) }
    $cands = if ($byKey -and $useIx) { if ($RowIndex.byKey.ContainsKey($c.key)) { @($RowIndex.byKey[$c.key].ToArray()) } else { @() } }
             elseif ($byKey) { @(@($StoredRows) | Where-Object { $null -ne $_ -and (Get-PimSharedPendingRowKey -Base $Base -Row $_) -eq $c.key }) } else { @($StoredRows) }
    if ($c.op -eq 'remove') {
        if ($byKey) { return (@($cands).Count -eq 0) }
        foreach ($r in $cands) { if (Test-PimSharedPendingRowMatch -Wanted $c.before -Stored $r) { return $false } }
        return $true
    }
    $want = $c.row
    if ($c.op -eq 'modify' -and $byKey -and $null -ne $c.before) {
        # KEEP-NEWER-1: only the fields the person changed count; what somebody else changed in the same line does not
        if (-not $exact.Count) { return $true }
        $want = [ordered]@{}; $wr = ConvertTo-PimFieldMap $c.row; foreach ($x in $exact) { $want[$x] = "$($wr[$x])" }
    }
    foreach ($r in $cands) { if (Test-PimSharedPendingRowMatch -Wanted $want -Stored $r -Exact $exact) { return $true } }
    # 2.4.454: a modify that sets Action=Remove is a ONE-TIME instruction -- once carried out, the engine deletes the row
    # (Complete-PimRemoveRows). A committed-and-applied removal then has no row left to match, and the change would hold
    # its row locked forever when no reconcile ran between the commit and the engine (found by the §78 live case).
    if ($c.op -eq 'modify' -and $byKey -and -not @($cands).Count -and "$(Get-PimSharedPendingField $c.row 'Action')".Trim() -ieq 'Remove') { return $true }
    return $false
}

function Get-PimSharedPendingCommitClassification {
    <#
      PURE. R25-06 / R25-07 / R25-08 -- what a commit does to the shared pending changes of -Base, entry by entry of its
      diff (Compare-PimRowSets: adds, modifies { before; after; diffCols }, removes). Each entry is keyed (pendingRowKey)
      and is either:
        * CARRIED  -- a staged change with that key exists, is the same op, the rows after the commit carry it out
                      (Test-PimSharedPendingSatisfied -Base), and the entry changes no column the change does not;
        * DIRECT   -- anything else: the committer's own edit (returned change-shaped: key; op; row; before; by = committer).
      A DIRECT entry on a key ANOTHER person holds is LOCKED (R25-06): the commit must be refused -- it would overwrite or
      undo a colleague's staged change. Returns { ok; carried[]; direct[]; locked[] { key; by; reason } }.
    #>
    param(
        [Parameter(Mandatory)][string]$Base,
        [AllowNull()][AllowEmptyCollection()][object[]]$Changes = @(),
        [AllowNull()][object]$Diff,
        [AllowNull()][AllowEmptyCollection()][object[]]$AfterRows = @(),
        [Parameter(Mandatory)][string]$Committer
    )
    $me = "$Committer".Trim().ToLowerInvariant()
    $byKey = @{}
    foreach ($c in @($Changes)) { $n = ConvertTo-PimSharedPendingChange $c; if ($n) { $byKey[$n.key] = $n } }
    $carried = New-Object System.Collections.Generic.List[object]; $direct = New-Object System.Collections.Generic.List[object]; $locked = New-Object System.Collections.Generic.List[object]
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($a in @($Diff.adds))    { if ($null -ne $a) { $entries.Add([ordered]@{ op = 'add'; row = $a; before = $null; cols = @((ConvertTo-PimSharedPendingRowMap $a).Keys | ForEach-Object { "$_" }) }) } }
    foreach ($m in @($Diff.modifies)) {
        if ($null -eq $m) { continue }
        $g = { param($n) if ($m -is [System.Collections.IDictionary]) { $m[$n] } else { $m.$n } }
        $entries.Add([ordered]@{ op = 'modify'; row = (& $g 'after'); before = (& $g 'before'); cols = @(@(& $g 'diffCols') | Where-Object { "$_".Trim() } | ForEach-Object { "$_" }) })
    }
    foreach ($r in @($Diff.removes)) { if ($null -ne $r) { $entries.Add([ordered]@{ op = 'remove'; row = $null; before = $r; cols = @() }) } }
    $afterIx = New-PimSharedPendingRowIndex -Base $Base -Rows @($AfterRows)   # §97.1: once, not once per entry
    foreach ($e in $entries) {
        $keys = @(@((Get-PimSharedPendingRowKey -Base $Base -Row $e.row), (Get-PimSharedPendingRowKey -Base $Base -Row $e.before)) | Where-Object { $_ } | Select-Object -Unique)
        $ch = $null; foreach ($k in $keys) { if ($byKey.ContainsKey($k)) { $ch = $byKey[$k]; break } }
        $isCarried = $false
        if ($ch -and $ch.op -eq $e.op -and (Test-PimSharedPendingSatisfied -Change $ch -StoredRows $afterIx.rows -Base $Base -RowIndex $afterIx)) {
            $mine = @(Get-PimSharedPendingChangedColumns $ch | ForEach-Object { "$_".ToLowerInvariant() })
            $extra = @($e.cols | Where-Object { $mine -notcontains "$_".ToLowerInvariant() })
            $isCarried = ($e.op -eq 'remove' -or $extra.Count -eq 0)
        }
        if ($isCarried) { $carried.Add($ch); continue }
        $k0 = if ($keys.Count) { $keys[0] } else { '' }
        $direct.Add([ordered]@{ key = $k0; op = $e.op; row = $e.row; before = $e.before; by = $Committer; atUtc = '' })
        foreach ($k in $keys) {
            if ($byKey.ContainsKey($k) -and "$($byKey[$k].by)".Trim().ToLowerInvariant() -ne $me) {
                $locked.Add([ordered]@{ key = $k; by = "$($byKey[$k].by)"; atUtc = "$($byKey[$k].atUtc)"; reason = 'held' }); break
            }
        }
    }
    [pscustomobject]@{ ok = ($locked.Count -eq 0); carried = @($carried.ToArray()); direct = @($direct.ToArray()); locked = @($locked.ToArray()) }
}

function Select-PimSharedPendingOutstanding {
    # The changes the stored rows do NOT yet carry out. Returns { changes[]; cleared }.
    param([AllowNull()][AllowEmptyCollection()][object[]]$Changes = @(), [AllowNull()][AllowEmptyCollection()][object[]]$StoredRows = @(), [string]$Base = '')
    $keep = New-Object System.Collections.Generic.List[object]; $cleared = 0
    $ix = New-PimSharedPendingRowIndex -Base $Base -Rows @($StoredRows)   # §97.1: once, not once per change
    foreach ($c in @($Changes)) {
        if ($null -eq $c) { continue }
        if (Test-PimSharedPendingSatisfied -Change $c -StoredRows $ix.rows -Base $Base -RowIndex $ix) { $cleared++ } else { $keep.Add($c) }
    }
    [pscustomobject]@{ changes = @($keep.ToArray()); cleared = $cleared }
}

function Get-PimSharedPendingCommitStagers {
    <#
      SECOND APPROVER input: which staged changes a commit would carry out, and who staged each. -Changes: the entity's
      shared changes; -BeforeRows / -AfterRows: the stored rows now and as the commit would leave them. A change the
      commit carries out = not satisfied before, satisfied after. Returns @{ carried = [ change ]; stagers = [ by ] }.
    #>
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Changes = @(),
        [AllowNull()][AllowEmptyCollection()][object[]]$BeforeRows = @(),
        [AllowNull()][AllowEmptyCollection()][object[]]$AfterRows = @(),
        [string]$Base = ''
    )
    $carried = New-Object System.Collections.Generic.List[object]
    foreach ($c in @($Changes)) {
        if ($null -eq $c) { continue }
        if ((-not (Test-PimSharedPendingSatisfied -Change $c -StoredRows $BeforeRows -Base $Base)) -and (Test-PimSharedPendingSatisfied -Change $c -StoredRows $AfterRows -Base $Base)) { $carried.Add($c) }
    }
    [pscustomobject]@{
        carried = @($carried.ToArray())
        stagers = @($carried | ForEach-Object { "$(Get-PimSharedPendingField $_ 'by')" } | Where-Object { $_ } | Sort-Object -Unique)
    }
}

function Test-PimSharedPendingSecondApprover {
    <#
      The SECOND-APPROVER rule (setting 'PendingSecondApprover': off | sensitive | all; default off).
      A commit is refused when it carries out a staged change the COMMITTER staged themselves and the mode covers it
      (all = every change; sensitive = a change Get-PimAuthoringSensitivity classes as sensitive, passed in as
      -IsSensitive). -Uncarried: the commit's own row changes that no staged change accounts for (a direct edit) --
      those were made by the committer, so they count as the committer's own.
      Returns { allowed; reason; own[] }.
    #>
    param(
        [ValidateSet('off', 'sensitive', 'all')][string]$Mode = 'off',
        [Parameter(Mandatory)][string]$Committer,
        [AllowNull()][AllowEmptyCollection()][object[]]$Carried = @(),
        [int]$Uncarried = 0,
        [scriptblock]$IsSensitive = { param($c) $false },
        # 🔴 R25-07: the commit's DIRECT edits (Get-PimSharedPendingCommitClassification .direct) -- made by the committer,
        # so they are the committer's own: under 'sensitive' each goes through -IsSensitive like a staged change does.
        # (Before, 'sensitive' never looked at them: 7 direct edits with nothing staged were allowed.)
        [AllowNull()][AllowEmptyCollection()][object[]]$Direct = @()
    )
    if ($Mode -eq 'off') { return [pscustomobject]@{ allowed = $true; reason = 'second approver not required (off)'; own = @() } }
    $me = "$Committer".Trim().ToLowerInvariant()
    $mine = @{}   # OTHER-ACCOUNT-SAME-PERSON-1: the person, not only the sign-in name (each name is looked up once)
    foreach ($by in @(@($Carried) | Where-Object { $_ } | ForEach-Object { "$(Get-PimSharedPendingField $_ 'by')".Trim().ToLowerInvariant() } | Select-Object -Unique)) { $mine[$by] = [bool](Test-PimSamePerson -A $by -B $me) }
    $own = @(@($Carried) | Where-Object { $_ -and $mine["$(Get-PimSharedPendingField $_ 'by')".Trim().ToLowerInvariant()] })
    $own = @($own) + @(@($Direct) | Where-Object { $null -ne $_ })
    if ($Mode -eq 'sensitive') { $own = @($own | Where-Object { & $IsSensitive $_ }) }
    $direct = ($Mode -eq 'all' -and $Uncarried -gt 0)
    if (-not $own.Count -and -not $direct) { return [pscustomobject]@{ allowed = $true; reason = 'every change was staged by someone else'; own = @() } }
    $n = $own.Count + $(if ($direct) { $Uncarried } else { 0 })
    [pscustomobject]@{
        allowed = $false
        reason  = ("A second administrator must commit this: {0} change(s) in it were staged by you ({1}), and this environment requires a different person to commit {2} changes (Settings: second approver = {3})." -f $n, $Committer, $(if ($Mode -eq 'all') { 'all' } else { 'sensitive' }), $Mode)
        own     = @($own | ForEach-Object { "$(Get-PimSharedPendingField $_ 'key')" })
    }
}

# ---- the STORE (SQL; not pure) ---------------------------------------------------------------------------------------
function ConvertTo-PimSharedPendingDoc {
    # Parse the stored JSON into { version; bases = @{ <base> = @{ version; changes = @(...) } } }. Anything unreadable
    # is an EMPTY document -- never an exception, because a broken pending store must not take the Manager down.
    param([AllowNull()][string]$Json)
    $doc = @{ version = 0; bases = @{} }
    if (-not "$Json".Trim()) { return $doc }
    $o = $null; try { $o = ConvertFrom-PimSharedPendingJson $Json } catch { return $doc }
    if ($null -eq $o) { return $doc }
    $doc.version = [int]("$($o.version)" -as [int])
    if ($o.bases) {
        foreach ($p in $o.bases.PSObject.Properties) {
            $chs = @(@($p.Value.changes) | Where-Object { $_ } | ForEach-Object { ConvertTo-PimSharedPendingChange $_ } | Where-Object { $_ })
            # by / atUtc survive the normalisation (ConvertTo-PimSharedPendingChange keeps them).
            $doc.bases[$p.Name] = @{ version = [int]("$($p.Value.version)" -as [int]); changes = $chs }
        }
    }
    return $doc
}

function ConvertFrom-PimSharedPendingDoc {
    param([Parameter(Mandatory)][hashtable]$Doc)
    $bases = [ordered]@{}
    foreach ($k in @($Doc.bases.Keys | Sort-Object)) {
        $b = $Doc.bases[$k]
        if (-not @($b.changes).Count) { continue }   # an entity with nothing pending is not stored
        $bases[$k] = [ordered]@{ version = [int]$b.version; changes = @($b.changes) }
    }
    ([ordered]@{ version = [int]$Doc.version; bases = $bases } | ConvertTo-Json -Depth 8 -Compress)
}

function Read-PimSharedPendingStore {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimSharedPendingSettingName)
    # PENDING-UNREADABLE-1: text that is there but cannot be read is not "nothing prepared": a colleague's work may be in it
    $bad = $false
    if ("$raw".Trim()) { try { $o = ConvertFrom-PimSharedPendingJson "$raw"; $bad = ($o -is [string] -or $o -is [array] -or $o -is [ValueType]) } catch { $bad = $true } }
    [pscustomobject]@{ raw = $raw; doc = (ConvertTo-PimSharedPendingDoc $raw); unreadable = $bad }
}

function Get-PimSharedPendingUnreadableText {
    'The list of prepared changes is damaged and cannot be read. What a colleague prepared may still be in it, so nothing was written over it. Please contact support to have the list repaired.'
}

function Update-PimSharedPendingStore {
    <#
      Read -> mutate -> compare-and-swap, retried when another writer got in between (up to -Attempts). -Mutate gets the
      document hashtable and returns $true to write it or $false to leave the store as it is; it may put its outcome in
      $Doc['__result']. Returns { ok; written; doc; result; reason }. ok=$false when every attempt lost the race, or when the stored text cannot be read.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Mutate, [int]$Attempts = 5)
    for ($i = 0; $i -lt $Attempts; $i++) {
        $st = Read-PimSharedPendingStore -ConnectionString $ConnectionString
        if ($st.unreadable) { return [pscustomobject]@{ ok = $false; written = $false; doc = $null; result = $null; reason = (Get-PimSharedPendingUnreadableText) } }
        $doc = $st.doc
        $write = [bool](& $Mutate $doc)
        $result = $doc['__result']; [void]$doc.Remove('__result')
        if (-not $write) { return [pscustomobject]@{ ok = $true; written = $false; doc = $doc; result = $result; reason = '' } }
        $doc.version = [int]$doc.version + 1
        $json = ConvertFrom-PimSharedPendingDoc -Doc $doc
        $n = Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimSharedPendingSettingName) -NewValueJson $json -ExpectedValueJson $st.raw
        if ([int]$n -ge 1) { return [pscustomobject]@{ ok = $true; written = $true; doc = $doc; result = $result; reason = '' } }
        Start-Sleep -Milliseconds (40 * ($i + 1))
    }
    [pscustomobject]@{ ok = $false; written = $false; doc = $null; result = $null; reason = "the pending-changes store kept changing under this write ($Attempts attempts) -- try again" }
}

function Get-PimSharedPendingSummary {
    <#
      97.1 (owner 2026-10-08: "i have 300 so i need a discard all"): what is staged, counted -- total, per entity and per
      person who staged it. PURE (reads the document only). Returns { total; byBase = {base: n}; byPerson = {who: n} }.
    #>
    param([Parameter(Mandatory)][hashtable]$Doc)
    $byBase = [ordered]@{}; $byPerson = [ordered]@{}; $total = 0
    foreach ($k in @($Doc.bases.Keys | Sort-Object)) {
        $chs = @(@($Doc.bases[$k].changes) | Where-Object { $_ })
        if (-not $chs.Count) { continue }
        $byBase[$k] = $chs.Count; $total += $chs.Count
        foreach ($c in $chs) {
            $who = "$($c.by)".Trim(); if (-not $who) { $who = '(unknown)' }
            $hit = @($byPerson.Keys | Where-Object { "$_" -ieq $who }) | Select-Object -First 1
            if ($hit) { $byPerson[$hit] = [int]$byPerson[$hit] + 1 } else { $byPerson[$who] = 1 }
        }
    }
    [pscustomobject]@{ total = $total; byBase = $byBase; byPerson = $byPerson }
}

function Clear-PimSharedPendingDoc {
    <#
      97.1 -- a SuperAdmin's "Discard ALL pending changes (everyone's)": empty every entity's change set in the document
      (each entity's version moves on, so an open page re-reads instead of re-sending what was discarded). PURE: it changes
      the document it is given and nothing else; it never commits a row. -ExpectTotal (>= 0) = the count the person
      confirmed: when the store holds a different number (someone staged or committed in between) nothing is cleared and
      the result says so. Returns { cleared; mismatch; summary } (summary = what was there before).
    #>
    param([Parameter(Mandatory)][hashtable]$Doc, [int]$ExpectTotal = -1)
    $sum = Get-PimSharedPendingSummary -Doc $Doc
    if ($ExpectTotal -ge 0 -and [int]$sum.total -ne $ExpectTotal) { return [pscustomobject]@{ cleared = 0; mismatch = $true; summary = $sum } }
    foreach ($k in @($Doc.bases.Keys)) {
        if (-not @($Doc.bases[$k].changes).Count) { continue }
        $Doc.bases[$k] = @{ version = [int]$Doc.bases[$k].version + 1; changes = @() }
    }
    [pscustomobject]@{ cleared = [int]$sum.total; mismatch = $false; summary = $sum }
}

function Clear-PimSharedPendingCarried {
    <#
      Takes the changes the stored rows already carry out OUT OF -Doc (the document in memory; the store is not touched), for
      -Bases or, when empty, for every entity. An entity's version goes up by the number of changes taken out, so what GET
      /api/pending shows and what a PUT compares its baseVersion with are the same number, written or not. Returns the count.
      -ReadRows { param($base) <stored rows> }; an entity with nothing staged is not read.
    #>
    param([Parameter(Mandatory)][hashtable]$Doc, [string[]]$Bases = @(), [Parameter(Mandatory)][scriptblock]$ReadRows)
    $cleared = 0
    $names = if (@($Bases).Count) { @($Bases) } else { @($Doc.bases.Keys) }
    foreach ($b in $names) {
        if (-not $Doc.bases.ContainsKey($b) -or -not @($Doc.bases[$b].changes).Count) { continue }
        $sel = Select-PimSharedPendingOutstanding -Changes @($Doc.bases[$b].changes) -StoredRows @(& $ReadRows $b) -Base $b
        if ($sel.cleared) { $Doc.bases[$b] = @{ version = [int]$Doc.bases[$b].version + [int]$sel.cleared; changes = @($sel.changes) }; $cleared += [int]$sel.cleared }
    }
    return $cleared
}

function Get-PimSharedPendingView {
    <# R1-04: what a READ shows -- the stored document without the changes the stored rows already carry out. Writes NOTHING.
       The store itself is cleaned by a write (staging, a commit, a discard) and by the scheduler's tick. Returns { cleared; doc }. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$ReadRows)
    $st = Read-PimSharedPendingStore -ConnectionString $ConnectionString
    if ($st.unreadable) { throw (Get-PimSharedPendingUnreadableText) }
    $doc = $st.doc
    $n = [int](Clear-PimSharedPendingCarried -Doc $doc -ReadRows $ReadRows)
    if ($n) { $doc.version = [int]$doc.version + 1 }
    [pscustomobject]@{ cleared = $n; doc = $doc }
}

function Invoke-PimSharedPendingTickCleanup {
    <# R1-04: the scheduler's round (every tick of the main instance) takes the carried-out changes out of the STORE, which GET
       /api/pending used to do. One setting is read; rows only for an entity with something staged. Nothing to do = nothing
       written; -WhatIf counts only. Never throws. Returns { ok; cleared; detail }. #>
    param([switch]$WhatIf, [string]$ConnectionString = '')
    try {
        $cs = "$ConnectionString".Trim()
        if (-not $cs -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { $cs = "$(Get-PimSqlSettingsConnectionString)".Trim() }
        if (-not $cs) { return [pscustomobject]@{ ok = $true; cleared = 0; detail = 'no SQL store' } }
        $rows = { param($b) @(Get-PimSqlRows -ConnectionString $cs -Entity $b) }
        if ($WhatIf) { $v = Get-PimSharedPendingView -ConnectionString $cs -ReadRows $rows; return [pscustomobject]@{ ok = $true; cleared = 0; detail = "$($v.cleared) staged change(s) already carried out (WhatIf: left as they are)" } }
        $r = Invoke-PimSharedPendingReconcile -ConnectionString $cs -ReadRows $rows
        if (-not $r.ok) { return [pscustomobject]@{ ok = $false; cleared = 0; detail = $(if ((Read-PimSharedPendingStore -ConnectionString $cs).unreadable) { Get-PimSharedPendingUnreadableText } else { 'the staged changes kept changing -- tried again at the next tick' }) } }
        return [pscustomobject]@{ ok = $true; cleared = [int]$r.cleared; detail = "$([int]$r.cleared) staged change(s) already carried out, taken off the list" }
    } catch { return [pscustomobject]@{ ok = $false; cleared = 0; detail = "the staged changes could not be checked: $($_.Exception.Message)" } }
}

function Invoke-PimSharedPendingReconcile {
    # Drop, for each named entity (or every entity when -Bases is empty), the changes the stored rows already carry out.
    # -ReadRows { param($base) <stored rows> }. Returns { cleared; doc }.
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Bases = @(), [Parameter(Mandatory)][scriptblock]$ReadRows)
    $u = Update-PimSharedPendingStore -ConnectionString $ConnectionString -Mutate {
        param($doc)
        $cleared = [int](Clear-PimSharedPendingCarried -Doc $doc -Bases $Bases -ReadRows $ReadRows)
        $doc['__result'] = $cleared
        return ($cleared -gt 0)
    }
    [pscustomobject]@{ cleared = [int]$u.result; doc = $u.doc; ok = $u.ok }
}
