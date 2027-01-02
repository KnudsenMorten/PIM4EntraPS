<#
  PIM-BreakGlassAccounts.ps1 -- IMP-39 (§33.28): the break-glass ACCOUNT list lives in SQL.

  WHY THIS FILE EXISTS
  --------------------
  The accounts that PIM must NEVER disable, revoke or offboard (the emergency accounts you recover
  WITH) came only from $global:PIM_BreakGlassAccounts / env PIM_BREAKGLASS_ACCOUNTS. No setup script
  set either, the value had to be set by hand on BOTH ca-pim-manager and ca-pim-tick, a change was not
  audited, and the Manager could not show or edit it. Four readers (ApprovalGate, SessionRevoke,
  DisableGuard, the Manager's revoke exclusion) each carried their own copy of the parser.

  WHAT IT IS NOW
  --------------
  * The list is pim.Settings['BreakGlassAccounts'] -- a JSON ARRAY of UPNs and/or object ids. Both
    containers read the same row, so a change takes effect on both without touching either app.
  * The legacy in-process global is UNIONED in. The env value is no longer read (DATA-PIM-003): the updater imports it once.
  * This file is the ONE definition of Get-PimBreakGlassIdentifiers / Test-PimRowIsBreakGlass. The
    engine files dot-source it instead of defining their own.

  🔒 FAIL SAFE. When a SQL store is configured but the list cannot be read, the engine guards cannot
  prove an account is NOT break-glass. Get-PimBreakGlassIdentifiers then returns the UNREADABLE marker,
  and Test-PimRowIsBreakGlass treats EVERY row as protected -- nothing is disabled or revoked this run,
  and it says so loudly. A guard that cannot read its list must never read it as "empty".

  Contract (M-SERVER / M-CLIENT build against it):
    Get-PimBreakGlassAccountList [-ConnectionString <cs>] [-StoreOnly]  -> string[] (lower-case, unique)
        THROWS when a store is configured and cannot be read. -StoreOnly = only the SQL row (for an
        editor), without the legacy global/env union.
    Set-PimBreakGlassAccountList -ConnectionString <cs> -Accounts <string[]> [-Actor <upn>]
        -> string[] as stored. THROWS on an invalid entry or a failed write. Audited when -Actor is given.
        [-ExpectedSnapshotHash <h>] writes only if the stored list still hashes to <h> (compare-and-set);
        used by the Manager's maker/checker (PIM-BreakGlassChange.ps1). The Manager never writes the
        list without it: a change there needs a SECOND SuperAdmin's approval.
    Get-PimBreakGlassListHash -Accounts <list> -> the order/case-insensitive snapshot hash.
    Get-PimBreakGlassAccountStatus [-ConnectionString <cs>] -> the full read verdict (for a UI).

  PS 5.1-safe (no ?./??, no ternary).
#>

Set-StrictMode -Off

if ($null -eq $script:PimBreakGlassCache) { $script:PimBreakGlassCache = $null }
# EMERGENCY-UNNAMED-1: is an empty list on record as empty? (Get-PimEmergencyListState)
if ("$PSScriptRoot" -and -not (Get-Command Get-PimEmergencyListState -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-EmergencyListState.ps1') }

function Get-PimBreakGlassSettingName { 'BreakGlassAccounts' }
function Get-PimBreakGlassUnreadableMarker { '<break-glass-list-unreadable>' }

function ConvertTo-PimBreakGlassList {
    <#
      PURE. Normalise any stored/configured shape to a lower-case, trimmed, unique string[]:
      a JSON-array string, a ';'/',' separated string, an array, or an object carrying .accounts.
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return @() }
    $items = @()
    # the text exactly as it is stored: a list of an old version is ONE text in quotes with a line between the names, or an object
    if ($Value -is [string] -and "$Value".Trim() -match '^["{]') {
        try { $Value = "$Value" | ConvertFrom-Json -ErrorAction Stop } catch { throw "break-glass list is not valid JSON: $($_.Exception.Message)" }
        if ($null -eq $Value) { return @() }
    }
    if ($Value -is [string]) {
        $s = "$Value".Trim()
        if (-not $s) { return @() }
        if ($s.StartsWith('[')) {
            # PS 5.1 emits a JSON array as ONE object: assign first, then @() (the temp-then-@() idiom).
            try { $tmp = $s | ConvertFrom-Json; $items = @($tmp) } catch { throw "break-glass list is not a valid JSON array: $($_.Exception.Message)" }
        } else {
            $items = @($s -split '[;,]')
        }
    } elseif ($Value.PSObject -and $Value.PSObject.Properties['accounts']) {
        $items = @($Value.accounts)
    } else {
        $items = @($Value)
    }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($i in $items) {
        if ($null -eq $i) { continue }
        $t = "$i".Trim().ToLowerInvariant()
        if ($t -and -not $out.Contains($t)) { $out.Add($t) }
    }
    return $out.ToArray()
}

function Get-PimBreakGlassLegacyAccounts {
    # The pre-IMP-39 in-process source: $global:PIM_BreakGlassAccounts only (a test, an in-process caller).
    # DATA-PIM-003 (framework DATA-IN-SQL-1, 2026-12-22): the environment (PIM_BREAKGLASS_ACCOUNTS) is NO LONGER read --
    # an env value set in production is ignored. The updater imports a list that was set only in an environment into
    # pim.Settings['BreakGlassAccounts'] ONCE (Import-PimBreakGlassFromEnvironment, audited), so nothing protected today
    # is lost; the stored list is the one place, with its maker-checker and its audit.
    [CmdletBinding()] param()
    $raw = Get-Variable -Name 'PIM_BreakGlassAccounts' -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    return @(ConvertTo-PimBreakGlassList -Value $raw)
}

function Resolve-PimBreakGlassStore {
    <#
      Which store holds the list? Returns @{ configured; cs; error }.
        configured=$false -> no SQL store in this process at all (an offline test, a bare shell):
                             the legacy sources are the whole answer and that is not a failure.
        configured=$true, cs='' -> a store SHOULD exist (hosted, or a server is named) but could
                             not be resolved: that IS a failure, and the guards fail safe on it.
    #>
    [CmdletBinding()] param([string]$ConnectionString)
    if ("$ConnectionString".Trim()) { return [pscustomobject]@{ configured = $true; cs = "$ConnectionString"; error = '' } }
    if ("$($global:PIM_EngineSqlCs)".Trim())        { return [pscustomobject]@{ configured = $true; cs = "$($global:PIM_EngineSqlCs)"; error = '' } }
    if ("$($global:PIM_SqlConnectionString)".Trim()) { return [pscustomobject]@{ configured = $true; cs = "$($global:PIM_SqlConnectionString)"; error = '' } }
    $wanted = ("$($global:PIM_SqlServer)".Trim() -or "$env:PIM_HOSTED" -eq '1' -or "$env:PIM_SqlServer".Trim())
    if (-not $wanted) { return [pscustomobject]@{ configured = $false; cs = ''; error = '' } }
    if (-not (Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ configured = $true; cs = ''; error = 'the SQL store library is not loaded in this runtime' }
    }
    try {
        $cs = Get-PimSqlConnectionString
        if ("$cs".Trim()) { return [pscustomobject]@{ configured = $true; cs = "$cs"; error = '' } }
        return [pscustomobject]@{ configured = $true; cs = ''; error = 'the SQL connection string resolved empty' }
    } catch {
        return [pscustomobject]@{ configured = $true; cs = ''; error = "the SQL connection string could not be resolved: $($_.Exception.Message)" }
    }
}

function Clear-PimBreakGlassCache { [CmdletBinding()] param() $script:PimBreakGlassCache = $null }

function Get-PimBreakGlassAccountStatus {
    <#
      The full read verdict. Never throws. Returns:
        accounts        union of store + legacy (what the guards protect)
        storeAccounts   the SQL row only (what an editor shows and saves)
        legacyAccounts  the in-process global only (shown so an operator can move them into SQL; never the environment)
        storeConfigured is a SQL store expected in this process
        storeOk         the list is known: it holds an account, or it is on record in this database that it is empty (EMERGENCY-UNNAMED-1)
        rowRead         the SQL row itself was read (absent row = read, empty): enough to show and save the list, never to judge an account
        listState       named | empty | unknown ('' = no store in this process); listCode = why it is unknown
        error           why not, when storeOk is $false
        ids             name -> the account ids the engine found for it (EMERGENCY-EVERY-ROAD-1, below)
        protected       accounts + those ids: what every guard compares with
        readable        storeOk, and those ids could be read too; why = why not
      Cached for 60 s per connection string (successful reads only) -- the engine asks per scope.
    #>
    [CmdletBinding()] param([string]$ConnectionString, [switch]$NoCache)
    $legacy = @(Get-PimBreakGlassLegacyAccounts)
    $st = Resolve-PimBreakGlassStore -ConnectionString $ConnectionString
    $store = @(); $ok = $true; $err = ''; $ids = @{}; $idsOk = $true; $idsWhy = ''
    if ($st.configured) {
        if (-not $st.cs) { $ok = $false; $err = $st.error }
        elseif (-not (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { $ok = $false; $err = 'Get-PimSqlSetting is not loaded in this runtime' }
        else {
            $c = $script:PimBreakGlassCache
            if (-not $NoCache -and $c -and "$($c.cs)" -eq "$($st.cs)" -and (([datetime]::UtcNow - $c.at).TotalSeconds -lt 60)) {
                $store = @($c.accounts); $ids = $c.ids
            } else {
                try {
                    $v = Get-PimSqlSetting -ConnectionString $st.cs -Name (Get-PimBreakGlassSettingName)
                    $store = @(ConvertTo-PimBreakGlassList -Value $v)
                } catch { $ok = $false; $err = "pim.Settings['$(Get-PimBreakGlassSettingName)'] could not be read: $($_.Exception.Message)" }
                # the ids the engine found for those names: only asked for when there is a name
                if ($ok -and @(@($store) + @($legacy) | Where-Object { "$_" -match '@' }).Count) {
                    try { $m = ConvertTo-PimBreakGlassIdMap -Value (Get-PimSqlSetting -ConnectionString $st.cs -Name (Get-PimBreakGlassIdsSettingName)); $ids = $m.map; $idsOk = [bool]$m.ok; if (-not $idsOk) { $idsWhy = 'the note of their account ids is damaged' } }
                    catch { $idsOk = $false; $idsWhy = "the note of their account ids could not be read: $($_.Exception.Message)" }
                }
                if ($ok -and $idsOk) { $script:PimBreakGlassCache = [pscustomobject]@{ cs = "$($st.cs)"; at = [datetime]::UtcNow; accounts = @($store); ids = $ids } }
            }
        }
    }
    # EMERGENCY-UNNAMED-1: nobody on the list = is that on record? Only asked then, so a named list costs nothing more.
    $rowRead = $ok; $listState = ''; $listCode = ''
    if ($st.configured) {
        if (-not $ok) { $listState = 'unknown'; $listCode = 'unread' }
        elseif (@($store).Count -or @($legacy).Count) { $listState = 'named' }
        elseif (-not (Get-Command Get-PimEmergencyListState -ErrorAction SilentlyContinue)) { $listState = 'unknown'; $listCode = 'unread'; $ok = $false; $err = 'PIM-EmergencyListState.ps1 is not loaded' }
        else {
            $ls = Get-PimEmergencyListState -ConnectionString $st.cs -NoCache:$NoCache
            $listState = "$($ls.state)"; $listCode = "$($ls.code)"
            if ($listState -ne 'empty') { $ok = $false; $err = $(if ("$($ls.why)") { "$($ls.why)" } else { 'the list of emergency accounts was changed just now' }); $script:PimBreakGlassCache = $null }
        }
    }
    $all = New-Object System.Collections.Generic.List[string]
    foreach ($a in (@($store) + @($legacy))) { if ($a -and -not $all.Contains($a)) { $all.Add($a) } }
    $prot = New-Object System.Collections.Generic.List[string]; $prot.AddRange($all); $idsOf = @{}
    foreach ($a in $all) { if ($ids[$a]) { $idsOf[$a] = @($ids[$a]); foreach ($i in @($ids[$a])) { if (-not $prot.Contains("$i")) { $prot.Add("$i") } } } }
    return [pscustomobject]@{
        ids = $idsOf; idsOk = $idsOk; protected = $prot.ToArray(); cs = "$($st.cs)"
        readable        = [bool]($ok -and $idsOk)
        why             = $(if (-not $ok) { "$err" } else { "$idsWhy" })
        accounts        = $all.ToArray()
        storeAccounts   = @($store)
        legacyAccounts  = @($legacy)
        storeConfigured = [bool]$st.configured
        storeOk         = [bool]$ok
        rowRead         = [bool]$rowRead
        listState       = $listState
        listCode        = $listCode
        error           = "$err"
    }
}

function Get-PimBreakGlassAccountList {
    # IMP-39 contract. string[] (lower-case, unique). THROWS when a store is configured and unreadable:
    # an unreadable list is not an empty list, and the caller must decide what "unknown" means for it.
    [CmdletBinding()] param([string]$ConnectionString, [switch]$StoreOnly)
    $s = Get-PimBreakGlassAccountStatus -ConnectionString $ConnectionString
    if ($s.storeConfigured -and -not $s.storeOk) { throw "break-glass account list is UNREADABLE: $($s.error)" }
    if ($StoreOnly) { return @($s.storeAccounts) }
    return @($s.accounts)
}

function Test-PimBreakGlassAccountEntry {
    # PURE. One entry is a UPN (x@y) or an object id (GUID). Nothing else can match a row, so anything
    # else is a typo that would silently protect nobody.
    [CmdletBinding()] param([string]$Value)
    $v = "$Value".Trim()
    if (-not $v) { return $false }
    if ($v -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { return $true }
    return ($v -match '^[^@\s;,]+@[^@\s;,]+\.[^@\s;,]+$')
}

function Get-PimBreakGlassListHash {
    <#
      PURE. The SNAPSHOT hash of a break-glass list (maker/checker, PIM-BreakGlassChange.ps1): SHA-256
      (lower-case hex) over the normalised entries, sorted ORDINALLY and joined with a newline. The list
      is a SET -- order and case never protect anyone differently, so they never change the hash.
      An empty list (or an absent row) hashes to the hash of the empty string, one fixed value.
    #>
    [CmdletBinding()] param([AllowNull()][AllowEmptyCollection()][object]$Accounts)
    $list = @(ConvertTo-PimBreakGlassList -Value $Accounts)
    $arr = [string[]]@($list)
    [Array]::Sort($arr, [System.StringComparer]::Ordinal)
    $text = [string]::Join("`n", $arr)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
    return (([System.BitConverter]::ToString($bytes)) -replace '-', '').ToLowerInvariant()
}

function Get-PimBreakGlassStaleMarker { 'BREAKGLASS-STALE' }

function New-PimBreakGlassListRecord {
    <# PURE. The audit row of a change of the list that is made outside the page (setup, the updater). #>
    param([string]$Actor, [string]$ActorSource = '', [AllowNull()][object[]]$Before = @(), [AllowNull()][object[]]$After = @(), [AllowNull()][hashtable]$Detail = $null)
    $a = @{ accounts = @($After) }; if ($Detail) { foreach ($k in @($Detail.Keys)) { $a[$k] = $Detail[$k] } }
    return @{ actor = "$Actor"; actorSource = "$ActorSource"; action = 'breakglass.accounts.set'; target = (Get-PimBreakGlassSettingName); before = @{ accounts = @($Before) }; after = $a; result = 'ok' }
}

function Set-PimBreakGlassAccountList {
    # IMP-39 contract. Replace the SQL list. THROWS on an invalid entry or a failed write -- an operator
    # must never believe an emergency account is protected when it is not. Returns the stored list.
    #   -ActorSource           recorded on the audit row ('setup' for the host-side operator script).
    #   -AuditDetail           extra fields merged into the audit row's After (justification, maker, checker ...).
    #   -ExpectedSnapshotHash  MAKER/CHECKER (PIM-BreakGlassChange.ps1): write ONLY IF the stored list still
    #                          hashes to this snapshot, atomically (compare-and-set on the raw row). A list that
    #                          changed since the request was made THROWS a message starting BREAKGLASS-STALE and
    #                          writes nothing -- a checker must never approve a diff against a list they did not see.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()][string[]]$Accounts,
        [string]$Actor = '',
        [string]$ActorSource = '',
        [hashtable]$AuditDetail = $null,
        [string]$ExpectedSnapshotHash = '',
        [hashtable]$Record = $null      # RECORD-FIRST-1: the audit row of this change (Get-PimSqlRecordInsert); with -ExpectedSnapshotHash only
    )
    $bad = @(@($Accounts) | Where-Object { "$_".Trim() -and -not (Test-PimBreakGlassAccountEntry -Value "$_") })
    if ($bad.Count) { throw ("invalid break-glass entr{0}: {1} -- each entry must be a UPN or an object id" -f $(if ($bad.Count -eq 1) { 'y' } else { 'ies' }), ($bad -join ', ')) }
    $list = @(ConvertTo-PimBreakGlassList -Value @($Accounts))
    $before = $null; $recorded = $false
    $json = ConvertTo-Json -InputObject @($list) -Compress
    if (-not $json -or $json -eq 'null') { $json = '[]' }
    if ("$ExpectedSnapshotHash".Trim()) {
        # Compare-and-set. Read the row EXACTLY as stored, check it is the snapshot the maker saw, and write
        # only if that exact row is still there -- so a concurrent writer (a second approval, the setup
        # script) can never be overwritten by a diff computed against an older list.
        if (-not (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue) -or -not (Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue)) {
            throw 'the compare-and-set store functions (Get-PimSqlSettingRaw / Set-PimSqlSettingIfUnchanged) are not loaded -- nothing was written'
        }
        $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimBreakGlassSettingName)
        $before = @(ConvertTo-PimBreakGlassList -Value $raw)
        $nowHash = Get-PimBreakGlassListHash -Accounts $before
        if ($nowHash -ne "$ExpectedSnapshotHash".Trim().ToLowerInvariant()) {
            throw ("{0}: the break-glass list changed since the request was made (snapshot {1}, now {2}) -- nothing was written" -f (Get-PimBreakGlassStaleMarker), "$ExpectedSnapshotHash".Substring(0, [Math]::Min(12, "$ExpectedSnapshotHash".Length)), $nowHash.Substring(0, 12))
        }
        # RECORD-FIRST-1: the list and its record are one step -- the record cannot be written = the list is not changed
        if (-not $Record -and "$Actor".Trim()) { $Record = New-PimBreakGlassListRecord -Actor $Actor -ActorSource $ActorSource -Before $before -After $list -Detail $AuditDetail }
        # EMERGENCY-UNNAMED-1: the save itself writes down that the list was named, or was emptied on purpose -- in the same transaction
        $markDone = $false
        if ($Record -and (Get-Command Get-PimEmergencyListMarkStatement -ErrorAction SilentlyContinue)) { $Record = $Record.Clone(); $Record.also = Get-PimEmergencyListMarkStatement -State $(if ($list.Count) { 'named' } else { 'empty' }) -Count $list.Count; $markDone = $true }
        $withRecord = @{}; if ($Record) { $withRecord.Record = $Record; $recorded = $true }
        $n = Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimBreakGlassSettingName) -NewValueJson $json -ExpectedValueJson $raw @withRecord
        if ([int]$n -ne 1) {
            throw ("{0}: the break-glass list was changed by someone else while this change was being applied -- nothing was written" -f (Get-PimBreakGlassStaleMarker))
        }
    } else {
        try { $before = @(ConvertTo-PimBreakGlassList -Value (Get-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimBreakGlassSettingName))) } catch { $before = $null }
        Set-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimBreakGlassSettingName) -ValueJson $json
        $markDone = $false
    }
    if (-not $markDone -and (Get-Command Get-PimEmergencyListMarkStatement -ErrorAction SilentlyContinue) -and (Get-Command Invoke-PimSqlNonQuery -ErrorAction SilentlyContinue)) {
        try { $mk = Get-PimEmergencyListMarkStatement -State $(if ($list.Count) { 'named' } else { 'empty' }) -Count $list.Count; [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql $mk.sql -Parameters $mk.parameters) }
        catch { Write-Warning "[break-glass] the list was saved; its record follows with the next run of the engine ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    Clear-PimBreakGlassCache
    if (Get-Command Clear-PimEmergencyListCache -ErrorAction SilentlyContinue) { Clear-PimEmergencyListCache }
    if ($list.Count -and (Get-Command Clear-PimUnnamedHold -ErrorAction SilentlyContinue)) { Clear-PimUnnamedHold }   # what waited because nobody was named goes on
    if (-not $recorded -and "$Actor".Trim() -and (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue)) {
        try {
            $r = New-PimBreakGlassListRecord -Actor $Actor -ActorSource $ActorSource -Before $before -After $list -Detail $AuditDetail
            $auditArgs = @{ ConnectionString = $ConnectionString; Actor = $r.actor; Action = $r.action; Target = $r.target; Before = $r.before; After = $r.after }
            if ("$ActorSource".Trim()) { $auditArgs['ActorSource'] = "$ActorSource" }
            Write-PimSqlAuditEvent @auditArgs
        } catch {
            # The list IS saved; the audit row is not. Say so -- this is the governance record for
            # the one list that exempts accounts from every guard.
            Write-Warning "[break-glass] the list was saved but its AUDIT event was NOT written: $($_.Exception.Message)"
        }
    }
    return @($list)
}

# ---- the engine guards' reader (the ONE definition) --------------------------------------------
function Get-PimBreakGlassIdentifiers {
    <#
      Break-glass / emergency principals to NEVER disable, revoke or offboard (lower-case UPNs and/or
      object ids). Store (pim.Settings) UNION legacy global/env.
      🔒 FAIL SAFE: a configured store that cannot be read returns the UNREADABLE marker, which
      Test-PimRowIsBreakGlass matches against EVERY row -- so every guard that consults it holds.
    #>
    [CmdletBinding()] param([string]$ConnectionString)
    $s = Get-PimBreakGlassAccountStatus -ConnectionString $ConnectionString
    if ($s.storeConfigured -and -not $s.readable) {
        Write-Warning ("[break-glass] the break-glass account list is UNREADABLE ({0}). Treating EVERY account as break-glass: nothing is disabled, revoked or offboarded until the list can be read." -f $s.why)
        return @(@($s.protected) + @((Get-PimBreakGlassUnreadableMarker)))
    }
    return @($s.protected)
}

function Test-PimBreakGlassListUnreadable {
    [CmdletBinding()] param([string[]]$Identifiers)
    return (@($Identifiers) -contains (Get-PimBreakGlassUnreadableMarker))
}

function Test-PimRowIsBreakGlass {
    # TRUE when the row's id/UPN/label matches a configured break-glass identifier -- or when the list
    # could not be read (fail safe: an unconfirmable account is treated as protected).
    param([Parameter(Mandatory)]$Row, [string[]]$Identifiers)
    if (-not $Identifiers -or $Identifiers.Count -eq 0) { return $false }
    if ($Identifiers -contains (Get-PimBreakGlassUnreadableMarker)) { return $true }
    $cand = @()
    foreach ($k in 'id','principalId','principal','principalUpn','principalName','target','userPrincipalName','UserPrincipalName','Username') {
        $p = $Row.PSObject.Properties[$k]
        if ($p -and "$($p.Value)".Trim()) { $cand += "$($p.Value)".Trim().ToLowerInvariant() }
    }
    foreach ($c in $cand) { if ($Identifiers -contains $c) { return $true } }
    return $false
}

# ---- THE ACCOUNT BEHIND A NAME, AND THE ONE CHECK BEFORE EVERY REMOVAL (EMERGENCY-EVERY-ROAD-1) ---------------------------
# The list holds names. An account that gets another name at Microsoft is still the same emergency account, so the engine
# looks every name up and remembers the account id: pim.Settings 'BreakGlassAccountIds' = { accounts: { "<name>": ["<id>"] } }.
# It is a note of the engine, not a setting: an id leaves it only when its name leaves the list (which takes two SuperAdmins).
# Every road that takes access away asks Split-PimEmergencyRemovals (the engine), Get-PimEmergencyGroupVerdict (a group that
# is deleted or taken out of something) or the identifiers above (one account).

function Get-PimBreakGlassIdsSettingName { 'BreakGlassAccountIds' }

function ConvertTo-PimBreakGlassIdMap {
    <# PURE. The stored note -> @{ ok; map (name -> string[] of ids) }. Nothing stored = ok and empty; a text that is no such note = not ok. #>
    [CmdletBinding()] param([AllowNull()][object]$Value)
    $v = $Value
    if ($v -is [string]) {
        if (-not "$v".Trim()) { return @{ ok = $true; map = @{} } }
        try { $v = $v | ConvertFrom-Json } catch { return @{ ok = $false; map = @{} } }
    }
    if ($null -eq $v) { return @{ ok = $true; map = @{} } }
    $a = $null
    if ($v -is [System.Collections.IDictionary]) { $a = $v['accounts'] } elseif ($v.PSObject -and $v.PSObject.Properties['accounts']) { $a = $v.accounts }
    if ($null -eq $a) { return @{ ok = $false; map = @{} } }
    $pairs = @(if ($a -is [System.Collections.IDictionary]) { foreach ($k in $a.Keys) { , @("$k", $a[$k]) } } else { foreach ($p in $a.PSObject.Properties) { , @($p.Name, $p.Value) } })
    $map = @{}
    foreach ($p in $pairs) {
        $n = "$($p[0])".Trim().ToLowerInvariant()
        $ids = @(@($p[1]) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
        if ($n -and $ids.Count) { $map[$n] = $ids }
    }
    return @{ ok = $true; map = $map }
}

function Test-PimBreakGlassIsId { <# PURE. #> param([string]$Value) return ("$Value".Trim() -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') }

function Test-PimBreakGlassNotThere {
    <# PURE. Microsoft's words for "there is no such account / group". Everything else that failed is "not read". #>
    param([string]$Message)
    # decided by the answer's status and code, never by a word somewhere in the text (a name or an address can hold it)
    if (Get-Command Test-PimNotFoundAnswer -ErrorAction SilentlyContinue) { return (Test-PimNotFoundAnswer -Message $Message) }
    return ("$Message" -notmatch '(?i)HTTP\s*(401|403|429|5\d\d)\b' -and "$Message" -match '(?i)HTTP\s*404\b|\bRequest_ResourceNotFound\b|\bResourceNotFound\b')
}

function Save-PimBreakGlassKnownIds {
    <#
      Add what was found (-Found: name -> id) to the note, for names on the list; names no longer on it leave. Written only when
      something changed and only over the text that was read (a second writer never loses an id). THROWS when it cannot be saved.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$Found = @{}, [string[]]$Names = @())
    foreach ($try in 1..3) {
        $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimBreakGlassIdsSettingName)
        $was = ConvertTo-PimBreakGlassIdMap -Value $raw
        $next = [ordered]@{}; $added = @()
        foreach ($n in @($Names | Sort-Object -Unique)) {
            $ids = @(@($was.map[$n]) | Where-Object { $_ })
            $id = "$($Found[$n])".Trim().ToLowerInvariant()
            if ($id -and $ids -notcontains $id) { $ids += $id; $added += [pscustomobject]@{ account = $n; id = $id } }
            if ($ids.Count) { $next[$n] = [string[]]$ids }
        }
        $left = @($was.map.Keys | Where-Object { $Names -notcontains $_ })
        if ($was.ok -and -not $added.Count -and -not $left.Count) { return $false }
        $json = ConvertTo-Json -InputObject ([ordered]@{ accounts = $next }) -Depth 5 -Compress
        if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimBreakGlassIdsSettingName) -NewValueJson $json -ExpectedValueJson $raw) -ne 1) { continue }
        Clear-PimBreakGlassCache
        if (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue) {
            try { Write-PimSqlAuditEvent -ConnectionString $ConnectionString -Actor 'engine' -Action 'breakglass.accounts.found' -Target (Get-PimBreakGlassIdsSettingName) -Before @{ accounts = $was.map } -After @{ accounts = $next; added = @($added); left = @($left) } }
            catch { Write-Warning "[break-glass] the account ids of the emergency accounts were saved, but the audit row was not written: $($_.Exception.Message)" }
        }
        return $true
    }
    throw 'the account ids of the emergency accounts were changed by another run at the same moment'
}

function Update-PimBreakGlassAccountIds {
    <#
      The emergency accounts as they are NOW: the list, every name looked up at Microsoft (each name once per 15 minutes in a
      process), and the id remembered. NEVER throws. Returns
        any        is there anybody on the list (or a list that cannot be read)
        readable   can the list be used to judge an account
        why        why not, in plain words
        protected  names + ids
        nameOf     id -> the name on the list
        ids        the account ids
        missing    names Microsoft has no account for, and no id is known
        gone       every name Microsoft does not find now, also one whose id is known (then it got another name)
        unchecked  every name Microsoft gave no answer about just now
      A name that Microsoft gives no answer about is no problem while its id is known; without an id nobody can say who it is, so
      the list is then not readable. -Graph { param($Path, $All) }; -NoWrite = a plan; -NoCache = read the list itself again.
    #>
    [CmdletBinding()] param([string]$ConnectionString, [scriptblock]$Graph, [switch]$NoWrite, [switch]$NoCache)
    $st = Get-PimBreakGlassAccountStatus -ConnectionString $ConnectionString -NoCache:$NoCache
    $out = [ordered]@{ any = $true; readable = $true; why = ''; protected = @($st.protected); nameOf = @{}; ids = @(); missing = @(); gone = @(); unchecked = @() }
    if ($st.storeConfigured -and -not $st.storeOk) { $out.readable = $false; $out.why = "the list of emergency accounts could not be read ($($st.error))"; return [pscustomobject]$out }
    if (-not @($st.accounts).Count) { $out.any = $false; return [pscustomobject]$out }
    if (-not $Graph) { $Graph = { param($Path, $All) if ($All) { Invoke-PimGraph -All -Path $Path } else { Invoke-PimGraph -Path $Path } } }
    if (-not ($script:PimBreakGlassSeen -is [hashtable])) { $script:PimBreakGlassSeen = @{} }
    $now = [datetime]::UtcNow; $names = @($st.accounts | Where-Object { -not (Test-PimBreakGlassIsId $_) }); $found = @{}; $noAnswer = @(); $missing = @()
    foreach ($n in $names) {
        $k = "$($global:PIM_TenantId)|$n"; $s = $script:PimBreakGlassSeen[$k]
        if (-not $s -or ($now - $s.at).TotalMinutes -ge $(if ($s.why) { 2 } else { 15 })) {
            $was = if ($s) { "$($s.id)" } else { '' }
            $s = @{ at = $now; id = ''; why = ''; gone = $false }
            try {
                $u = & $Graph ("/users/$([uri]::EscapeDataString($n))?`$select=id,userPrincipalName") $false
                $s.id = "$($u.id)".Trim().ToLowerInvariant()
                if ($null -eq $u) { $s.gone = $true } elseif (-not $s.id) { $s.why = 'the answer named no account' }
            } catch { $m = (("$($_.Exception.Message)") -split "`n")[0]; if (Test-PimBreakGlassNotThere $m) { $s.gone = $true } else { $s.why = $m } }
            if (-not $s.id -and $was) { $s.id = $was }   # seen a moment ago in this process: still the same account
            $script:PimBreakGlassSeen[$k] = $s
        }
        $known = @(@($st.ids[$n]) + @($s.id) | Where-Object { $_ })
        if ($s.gone) { $out.gone += $n } elseif ($s.why) { $out.unchecked += $n }
        if ($s.id) { $found[$n] = $s.id }
        foreach ($i in $known) { $out.nameOf["$i"] = $n }
        if (-not $known.Count) { if ($s.gone) { $missing += $n } else { $noAnswer += "'$n' ($($s.why))" } }
    }
    foreach ($i in @($st.accounts | Where-Object { Test-PimBreakGlassIsId $_ })) { if (-not $out.nameOf.ContainsKey($i)) { $out.nameOf[$i] = $i } }
    $out.ids = @($out.nameOf.Keys); $out.missing = @($missing)
    $out.protected = @(@($st.accounts) + @($out.ids) | Select-Object -Unique)
    if ($st.storeConfigured -and $st.cs -and -not $NoWrite -and ($st.idsOk -or -not $noAnswer.Count) -and (Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue)) {
        try { [void](Save-PimBreakGlassKnownIds -ConnectionString $st.cs -Found $found -Names $names); $st = Get-PimBreakGlassAccountStatus -ConnectionString $ConnectionString }
        catch { Write-Warning "[break-glass] the account ids of the emergency accounts were not saved ($((("$($_.Exception.Message)") -split "`n")[0])); this run knows them, the next run tries again" }
    }
    if ($noAnswer.Count) { $out.readable = $false; $out.why = "Microsoft gave no answer about the emergency account $($noAnswer -join ', '), so it is not known which account that is" }
    elseif (-not $st.readable -and -not $NoWrite) { $out.readable = $false; $out.why = "the list of emergency accounts could not be read ($($st.why))" }
    if ($missing.Count) {
        $line = "  [break-glass] on the list of emergency accounts, but not found at Microsoft: $($missing -join ', '). If the account got another name, a SuperAdmin puts the new name on the list (Settings > Break-glass)."
        if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key 'break-glass.not-found' -Message $line -ForegroundColor Yellow } else { Write-Host $line -ForegroundColor Yellow }
    }
    return [pscustomobject]$out
}

function Read-PimBreakGlassPlaces {
    <# The eligible places in groups for one filter, members only. "This group is not used in PIM" and "not there" = none; every other failure THROWS. A missing P2 licence too
       (NO-P2-IS-UNREAD-1): the places come back with the licence, and what was taken away or deleted meanwhile does not. #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$Filter, [string]$List = 'eligibilitySchedules')
    try { return @(@(& $Graph "/identityGovernance/privilegedAccess/group/${List}?`$filter=$Filter" $true) | Where-Object { $_ -and "$($_.groupId)" -and "$($_.principalId)" }) }
    catch {
        $m = "$($_.Exception.Message)"
        if ((Get-Command Test-PimP2LicenceMissing -ErrorAction SilentlyContinue) -and (Test-PimP2LicenceMissing -Message $m)) { throw "the Microsoft Entra ID P2 licence of the company is missing, and without it Microsoft does not show who has an eligible place in a group" }
        if ((Test-PimBreakGlassNotThere $m) -or ((Get-Command Test-PimGroupNotPimOnboardedError -ErrorAction SilentlyContinue) -and (Test-PimGroupNotPimOnboardedError -Message $m))) { return @() }
        throw
    }
}

function Get-PimBreakGlassGroups {
    <#
      Every group an emergency account is in: directly, through other groups, and as eligible member. @{ ok; why; groups } with
      groups: group id -> @{ account id -> 'Active' | 'Eligible' }. One answer that is missing = ok $false: then nobody can say
      that a group does NOT carry one.
    #>
    param([Parameter(Mandatory)][string[]]$AccountIds, [Parameter(Mandatory)][scriptblock]$Graph)
    $map = @{}
    try {
        foreach ($a in $AccountIds) {
            $todo = New-Object System.Collections.Generic.Queue[object]; $todo.Enqueue(@{ id = $a; at = 'users'; how = 'Active' }); $done = @{}
            while ($todo.Count) {
                $x = $todo.Dequeue()
                if ($done["$($x.id)|$($x.at)"]) { continue }; $done["$($x.id)|$($x.at)"] = $true
                if ($done.Count -gt 500) { throw "an emergency account is in more than 500 groups" }
                if ($x.at -ne 'known') {
                    $up = @()
                    try { $up = @(& $Graph "/$($x.at)/$($x.id)/transitiveMemberOf?`$select=id,displayName" $true) } catch { if (-not (Test-PimBreakGlassNotThere "$($_.Exception.Message)")) { throw } }
                    foreach ($g in $up) {
                        if (-not $g -or -not "$($g.id)" -or ("$($g.'@odata.type')" -and "$($g.'@odata.type')" -notmatch '(?i)\.group$')) { continue }
                        $gid = "$($g.id)".ToLowerInvariant(); if (-not $map[$gid]) { $map[$gid] = @{} }
                        if ("$($map[$gid][$a])" -ne 'Active') { $map[$gid][$a] = $x.how }
                        $todo.Enqueue(@{ id = $gid; at = 'known'; how = 'Eligible' })
                    }
                }
                foreach ($e in @(Read-PimBreakGlassPlaces -Graph $Graph -Filter "principalId eq '$($x.id)'")) {
                    if ("$($e.principalId)" -ine "$($x.id)" -or "$($e.accessId)" -ieq 'owner') { continue }
                    $gid = "$($e.groupId)".ToLowerInvariant(); if (-not $map[$gid]) { $map[$gid] = @{} }
                    if (-not $map[$gid][$a]) { $map[$gid][$a] = 'Eligible' }
                    $todo.Enqueue(@{ id = $gid; at = 'groups'; how = 'Eligible' })
                }
            }
        }
    } catch { return @{ ok = $false; why = "the groups of the emergency accounts could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; groups = $map } }
    return @{ ok = $true; why = ''; groups = $map }
}

function Get-PimEmergencyGroupVerdict {
    <#
      Does this group carry an emergency account, and is anybody else in it? @{ state; accounts (id -> Active|Eligible); names; why }
        none    no emergency account in it (or the principal is no group)
        only    nobody else is in it
        others  other people are in it too
        unread  it could not be read, with the reason
      -Known: the answer of Update-PimBreakGlassAccountIds. -Cache: a hashtable of the caller, so the groups are read once a run.
      A missing P2 licence is unread, never "nobody" (NO-P2-IS-UNREAD-1).
    #>
    param([Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][object]$Known, [hashtable]$Cache = @{}, [scriptblock]$Graph)
    $r = { param($state, $acc, $why) [pscustomobject]@{ state = $state; accounts = $acc; names = @(@($acc.Keys) | ForEach-Object { if ($Known.nameOf["$_"]) { $Known.nameOf["$_"] } else { "$_" } } | Sort-Object -Unique); why = $why } }
    if (-not $Known.any) { return (& $r 'none' @{} '') }
    if (-not $Known.readable) { return (& $r 'unread' @{} $Known.why) }
    if (-not @($Known.ids).Count) { return (& $r 'none' @{} '') }
    if (-not $Graph) { $Graph = { param($Path, $All) if ($All) { Invoke-PimGraph -All -Path $Path } else { Invoke-PimGraph -Path $Path } } }
    if (-not $Cache['groups']) { $Cache['groups'] = Get-PimBreakGlassGroups -AccountIds @($Known.ids) -Graph $Graph }
    $all = $Cache['groups']
    if (-not $all.ok) { return (& $r 'unread' @{} $all.why) }
    $gid = "$GroupId".Trim().ToLowerInvariant()
    try {
        # Microsoft can leave a place out of the list by person, so the group's own list is asked too
        $places = @(@(Read-PimBreakGlassPlaces -Graph $Graph -Filter "groupId eq '$gid'") | Where-Object { "$($_.accessId)" -ine 'owner' })
        $acc = @{}; foreach ($a in @(if ($all.groups[$gid]) { $all.groups[$gid].Keys })) { $acc[$a] = $all.groups[$gid][$a] }
        $people = @{}
        foreach ($e in $places) {
            $who = "$($e.principalId)".ToLowerInvariant()
            if (@($Known.ids) -contains $who) { if (-not $acc[$who]) { $acc[$who] = 'Eligible' } }
            elseif ($all.groups[$who]) { foreach ($a in @($all.groups[$who].Keys)) { if (-not $acc[$a]) { $acc[$a] = 'Eligible' } }; $people["group:$who"] = $true }
            else { $people[$who] = $true }
        }
        if (-not $acc.Count) { return (& $r 'none' @{} '') }
        $look = @($gid) + @(@($people.Keys) | Where-Object { $_ -like 'group:*' } | ForEach-Object { $people.Remove($_); $_.Substring(6) })
        foreach ($g in $look) {
            foreach ($m in @(& $Graph "/groups/$g/transitiveMembers?`$select=id" $true)) {
                if (-not $m -or -not "$($m.id)" -or "$($m.'@odata.type')" -match '(?i)\.group$') { continue }
                if (@($Known.ids) -notcontains "$($m.id)".ToLowerInvariant()) { $people["$($m.id)".ToLowerInvariant()] = $true }
            }
        }
        return (& $r $(if ($people.Count) { 'others' } else { 'only' }) $acc '')
    } catch { return (& $r 'unread' @{} "who is in the group could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))") }
}

function Split-PimEmergencyRemovals {
    <#
      THE CHECK OF THE ENGINE before every removal of a scope. @{ remove; held } with held = { item; accounts; why; unread }:
        * the access of an emergency account itself is held;
        * the access of a GROUP that carries one: nobody else in it -> held; others in it -> the emergency account first gets its
          own place (item.pimEmergencyStay, given by Add-PimEmergencyOwnPlace right before the removal), then the group goes. Where
          an own place is not possible (a role of Defender, Intune or an app, a connector) the group stays;
        * a group taken out of an access package: the same own place, once for the whole removal;
        * the list, or who is in a group, could not be read -> everything it could be about is held, with that reason.
      Nothing to remove, or nobody on the list = no call at all.
    #>
    param([Parameter(Mandatory)][string]$Scope, [AllowNull()][AllowEmptyCollection()][object[]]$Remove = @(), [hashtable]$Context = @{}, [switch]$NoWrite, [scriptblock]$Graph)
    $keep = New-Object System.Collections.Generic.List[object]; $held = New-Object System.Collections.Generic.List[object]
    $items = @($Remove | Where-Object { $null -ne $_ })
    if (-not $items.Count) { return @{ remove = @(); held = @() } }
    $known = Update-PimBreakGlassAccountIds -NoWrite:$NoWrite -Graph $Graph
    if (-not $known.any) { return @{ remove = $items; held = @() } }
    if (-not ($Context['__pimEmergencyGroups'] -is [hashtable])) { $Context['__pimEmergencyGroups'] = @{} }
    $hold = { param($i, $names, $why, $unread) $held.Add([pscustomobject]@{ item = $i; accounts = @($names); why = $why; unread = [bool]$unread }) }
    $ownPlace = $Scope -in @('GroupMembers', 'EntraRoles', 'RolesAUs', 'AzRes')
    $stay = @{}   # atomic removal of a group from a package -> the accounts on it
    foreach ($i in $items) {
        $l = $i.live; $id = "$(if ($Scope -eq 'GroupOwners') { $l.OwnerId } else { $l.principalId })".Trim().ToLowerInvariant()
        if (-not $known.readable) { if ($id -or $Scope -ne 'AccessPackages') { & $hold $i @() $known.why $true } else { $keep.Add($i) }; continue }
        $name = ''
        if ($id -and @($known.ids) -contains $id) { $name = "$($known.nameOf[$id])" }
        else {
            foreach ($o in @($l, $(if ($i.PSObject.Properties['row']) { $i.row }))) {
                if ($null -eq $o -or $name) { continue }
                foreach ($f in 'UserPrincipalName', 'Username', 'principalUpn', 'principalName') { $v = if ($o -is [System.Collections.IDictionary]) { "$($o[$f])" } elseif ($o.PSObject.Properties[$f]) { "$($o.$f)" } else { '' }; if ($v.Trim() -and @($known.protected) -contains $v.Trim().ToLowerInvariant()) { $name = $v.Trim().ToLowerInvariant(); break } }
            }
        }
        if ($name) {
            if ($Scope -eq 'AccessPackages' -and "$($l.apKind)" -eq 'scope' -and "$($l.GroupId)" -and $id) { if (-not $stay["$($i.atomicGroup)"]) { $stay["$($i.atomicGroup)"] = @{} }; $stay["$($i.atomicGroup)"][$id] = 'Active'; $keep.Add($i) }
            else { & $hold $i @($name) '' $false }
            continue
        }
        # in these scopes the access stands on a person, never on a group
        if (-not $id -or $Scope -in @('AdminMembers', 'EntraRolesDirect', 'AccessPackages', 'GroupOwners')) { $keep.Add($i); continue }
        $v = Get-PimEmergencyGroupVerdict -GroupId $id -Known $known -Cache $Context['__pimEmergencyGroups'] -Graph $Graph
        if ($v.state -eq 'none') { $keep.Add($i) }
        elseif ($v.state -eq 'unread') { & $hold $i @() $v.why $true }
        elseif ($v.state -eq 'only') { & $hold $i $v.names 'it is the only one in the group this access is given to' $false }
        elseif (-not $ownPlace) { & $hold $i $v.names 'it is in the group this access is given to, together with others, and it cannot get this access by itself. Take the emergency account out of that group first, then the others lose the access' $false }
        else { $i | Add-Member -NotePropertyName pimEmergencyStay -NotePropertyValue @{ accounts = $v.accounts; names = @($v.names) } -Force; $keep.Add($i) }
    }
    if ($stay.Count) {
        foreach ($i in $keep) { $s = $stay["$($i.atomicGroup)"]; if ($s) { $i | Add-Member -NotePropertyName pimEmergencyStay -NotePropertyValue @{ accounts = $s; names = @(@($s.Keys) | ForEach-Object { $known.nameOf[$_] }) } -Force } }
    }
    return @{ remove = $keep.ToArray(); held = $held.ToArray() }
}

function Get-PimEmergencyListMark {
    <# The list of emergency accounts as one text, to see later in the run whether it is still the same. ok = $false: it can't be used now. -NoCache: read now. No store in this process: no question, and always the same. #>
    param([switch]$NoCache)
    $s = Get-PimBreakGlassAccountStatus -NoCache:$NoCache
    return [pscustomobject]@{ ok = [bool](-not $s.storeConfigured -or $s.readable); state = "$($s.listState)"; why = "$($s.why)"; text = "$($s.listState)|$(@($s.accounts | Sort-Object) -join '|')" }
}

function Get-PimEmergencyListNews {
    <# RIGHT BEFORE A WRITE that takes something away: the list is read once more, one question per write. -Was: the list the plan was made with (Get-PimEmergencyListMark).
       @{ wait; changed }: wait = why this write waits for the next run ('' = it doesn't); changed = there are other names on it, so who is meant is asked again. #>
    param([AllowNull()][object]$Was, [Parameter(Mandatory)][hashtable]$Context)
    $now = Get-PimEmergencyListMark -NoCache
    if (-not $now.ok) { return @{ wait = "the list of emergency accounts could not be read right before this change ($($now.why)); the next run looks again"; changed = $false } }
    if ($Was -and $Was.ok -and $Was.text -ceq $now.text) { return @{ wait = ''; changed = $false } }
    if ($now.state -eq 'empty') { return @{ wait = 'the list of emergency accounts was emptied during this run; the next run first looks who is Global Administrator'; changed = $true } }
    if ("$($Context['__pimEmergencyListNow'])" -cne $now.text) { $Context['__pimEmergencyListNow'] = $now.text; $Context['__pimEmergencyGroups'] = @{} }   # the groups of the new names are read once
    return @{ wait = ''; changed = $true }
}

function Test-PimEmergencyBeforeWrite {
    <# The last look of the engine before one removal, or an end date on a right that had none. '' = go; else why it waits. -Items: the change, with the others that are made together with it. #>
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][object[]]$Items, [Parameter(Mandatory)][hashtable]$Context, [AllowNull()][object]$Was)
    $news = Get-PimEmergencyListNews -Was $Was -Context $Context
    if ($news.wait -or -not $news.changed) { return $news.wait }
    $h = @((Split-PimEmergencyRemovals -Scope $Scope -Remove $Items -Context $Context).held)
    if (-not $h.Count) { return '' }
    if ($h[0].unread) { return "$($h[0].why); the next run looks again" }
    return "$(@($h[0].accounts) -join ', ') is an emergency account now, and that keeps its access"
}

function Add-PimEmergencyOwnPlace {
    <#
      The emergency account gets, by itself and without an end, the access it now has through a group. Called right before that
      group loses it. THROWS when it is not given: then the group keeps the access too. Asked once per account and place in a run.
    #>
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][object]$Live, [Parameter(Mandatory)][hashtable]$Stay, [hashtable]$Context = @{}, [string]$What = '')
    if (-not ($Context['__pimEmergencyPlaced'] -is [hashtable])) { $Context['__pimEmergencyPlaced'] = @{} }
    $l = $Live; $utc = [datetime]::UtcNow.ToString('o'); $given = 0
    foreach ($a in @($Stay.accounts.Keys)) {
        $active = ($Scope -eq 'AccessPackages' -or ("$($l.AssignmentType)" -eq 'Active' -and "$($Stay.accounts[$a])" -eq 'Active'))
        $gid = if ($Scope -eq 'AccessPackages') { "$($l.GroupId)" } else { "$($l.groupId)" }
        $at = "$Scope|$gid|$($l.roleDefinitionId)|$($l.RoleId)|$($l.directoryScopeId)|$($l.AzScope)|$a|$active".ToLowerInvariant()
        if ($Context['__pimEmergencyPlaced'][$at]) { continue }
        $just = 'PIM4EntraPS engine: an emergency account keeps its access'
        try {
            $r = switch ($Scope) {
                { $_ -in 'GroupMembers', 'AccessPackages' } {
                    if (-not $gid) { throw 'the group is not known' }
                    $acc = if ("$($l.accessId)") { "$($l.accessId)" } else { 'member' }
                    Invoke-PimGraph -Method POST -Path "/identityGovernance/privilegedAccess/group/$(if ($active) { 'assignmentScheduleRequests' } else { 'eligibilityScheduleRequests' })" -Body (New-PimGroupMembershipBody -PrincipalId $a -GroupId $gid -AccessId $acc -Permanent -Justification $just)
                }
                { $_ -in 'EntraRoles', 'RolesAUs' } {
                    $ds = if ("$($l.directoryScopeId)") { "$($l.directoryScopeId)" } else { '/' }
                    Invoke-PimGraph -Method POST -Path "/roleManagement/directory/$(if ($active) { 'roleAssignmentScheduleRequests' } else { 'roleEligibilityScheduleRequests' })" -Body (New-PimRoleScheduleBody -PrincipalId $a -RoleDefId "$($l.roleDefinitionId)" -Permanent -Justification $just -StartUtc $utc -DirectoryScopeId $ds)
                }
                'AzRes' {
                    $rd = "$($l.roleDefinitionId)"; if (-not $rd -and "$($l.RoleId)") { $rd = "$($l.AzScope)/providers/Microsoft.Authorization/roleDefinitions/$($l.RoleId)" }
                    if (-not $rd -or -not "$($l.AzScope)") { throw 'the Azure role or its place is not known' }
                    $body = @{ properties = @{ principalId = $a; roleDefinitionId = $rd; requestType = 'AdminAssign'; justification = $just; scheduleInfo = @{ startDateTime = $utc; expiration = @{ type = 'NoExpiration' } } } }
                    Invoke-PimArm -Method PUT -Path "$($l.AzScope)/providers/Microsoft.Authorization/$(if ($active) { 'roleAssignmentScheduleRequests' } else { 'roleEligibilityScheduleRequests' })/$([guid]::NewGuid())" -ApiVersion '2020-10-01-preview' -Body $body
                }
                default { throw "an own place is not possible in '$Scope'" }
            }
            $state = "$($r.status)$($r.properties.status)"
            if ($state -match '(?i)denied|failed|canceled|pending(approval|admin)|invalid') { throw "Microsoft answered '$state'" }
            $given++
        } catch {
            $m = (("$($_.Exception.Message)") -split "`n")[0]
            if ($m -notmatch '(?i)RoleAssignmentExists|already exist|existing assignment') {
                throw "EMERGENCY-ACCOUNT-KEPT: the emergency (break-glass) account $(@($Stay.names) -join ', ') has this access through a group, and could not get it by itself first ($m). So the group keeps it too, and nobody lost access. Take the emergency account out of that group, or allow a permanent assignment there, and the next run goes on."
            }
        }
        $Context['__pimEmergencyPlaced'][$at] = $true
    }
    if ($given) {
        Write-Host ("    [+] the emergency (break-glass) account {0} got its own place first, so it keeps this access: {1}" -f (@($Stay.names) -join ', '), $What) -ForegroundColor Yellow
        if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) { try { [void](Write-PimAuditEvent -Action 'breakglass.own-place' -Target "$(@($Stay.names) -join ', ')" -After ([ordered]@{ scope = $Scope; access = $What; why = 'the group it had this access through loses it; an emergency account keeps its access' })) } catch { Write-Warning "  [break-glass] the own place was given, but its audit row was not written: $($_.Exception.Message)" } }
    }
}

# ---- what a run held for an emergency account: the audit and the mail once, the page while it lasts ------------------------
function Get-PimEmergencyHeldSettingName { 'EmergencyAccountHeld' }

function Get-PimEmergencyHeldText {
    <# PURE. What a person reads about one held removal. #>
    param([Parameter(Mandatory)][object]$Held, [string]$What)
    if ($Held.unread) { return "EMERGENCY-LIST-NOT-READ: '$What' was not taken away. $("$($Held.why)".Substring(0, 1).ToUpperInvariant())$("$($Held.why)".Substring(1)). Without that, PIM Manager cannot tell whether this is an emergency (break-glass) account, so nothing is taken away. The next run tries again." }
    return "EMERGENCY-ACCOUNT-KEPT: the emergency (break-glass) account $(@($Held.accounts) -join ', ') keeps this access: '$What'$(if ("$($Held.why)") { ", because $($Held.why)" }). An emergency account never loses access through PIM Manager. If it must, a SuperAdmin first takes it off the list of emergency accounts (Settings > Break-glass)."
}

function Add-PimEmergencyHeld {
    <# Note one held removal for the end of the run. Returns $true when no earlier run said it already (then it gets its audit row). #>
    param([Parameter(Mandatory)][hashtable]$Context, [string]$Scope, [string]$Key, [string]$What, [string]$Text, [string[]]$Accounts = @(), [bool]$Unread)
    if (-not ($Context['__pimEmergencyHeld'] -is [hashtable])) {
        $was = @{}; $raw = $null
        try { if (Get-Command Get-PimGuardStoreText -ErrorAction SilentlyContinue) { $raw = Get-PimGuardStoreText -Name (Get-PimEmergencyHeldSettingName); if ("$raw".Trim()) { foreach ($x in @((ConvertFrom-Json "$raw").held)) { if ($x) { $was["$($x.id)"] = $x } } } } } catch { $was = @{} }
        $Context['__pimEmergencyHeld'] = @{ was = $was; raw = $raw; now = [ordered]@{} }
    }
    $s = $Context['__pimEmergencyHeld']; $id = "$Scope|$Key".ToLowerInvariant()
    $s.now[$id] = [pscustomobject]@{ id = $id; what = $What; text = $Text; accounts = @($Accounts); unread = $Unread }
    return (-not $s.was.ContainsKey($id))
}

function Save-PimEmergencyRun {
    <#
      The end of a run. What is held now is remembered, and what no earlier run told goes out in ONE mail that names the account,
      the access and what to do. What was not seen for 3 days is forgotten. Never throws. -SendMail is a test seam.
    #>
    param([AllowNull()][hashtable]$Context, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$SendMail)
    if ($null -eq $Context -or -not (Get-Command Get-PimGuardStoreText -ErrorAction SilentlyContinue)) { return }
    try {
        $s = $Context['__pimEmergencyHeld']; $stamp = $NowUtc.ToUniversalTime().ToString('o')
        if (-not ($s -is [hashtable])) { [void](Add-PimEmergencyHeld -Context $Context -Scope '' -Key ''); $s = $Context['__pimEmergencyHeld']; $s.now.Clear(); if (-not $s.was.Count) { return } }
        $all = [ordered]@{}; $new = @(); $write = $false
        foreach ($k in @($s.was.Keys | Sort-Object)) {
            $w = $s.was[$k]; $last = [datetimeoffset]::MinValue; [void][datetimeoffset]::TryParse($(if ($w.lastUtc -is [datetime]) { $w.lastUtc.ToUniversalTime().ToString('o') } else { "$($w.lastUtc)" }), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$last)
            $age = ($NowUtc.ToUniversalTime() - $last.UtcDateTime).TotalHours
            if (-not $s.now.Contains($k) -and $age -ge 72) { $write = $true; continue }
            $seen = if ($s.now.Contains($k) -and $age -ge 12) { $write = $true; $stamp } else { $last.UtcDateTime.ToString('o') }
            $all[$k] = [ordered]@{ id = $k; what = "$($w.what)"; accounts = @($w.accounts); mailed = [bool]$w.mailed; lastUtc = $seen }
        }
        foreach ($k in @($s.now.Keys)) {
            $n = $s.now[$k]
            if (-not $all.Contains($k)) { $all[$k] = [ordered]@{ id = $k; what = $n.what; accounts = @($n.accounts); mailed = $false; lastUtc = $stamp }; $write = $true }
            if (-not $all[$k].mailed) { $new += $n }
        }
        if ($new.Count) {
            $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
            $who = @($new | ForEach-Object { $_.accounts } | Where-Object { $_ } | Sort-Object -Unique)
            $title = if ($who.Count) { "The emergency account $($who -join ', ') kept its access" } else { "$($new.Count) $(if ($new.Count -eq 1) { 'removal waits' } else { 'removals wait' }): the list of emergency accounts could not be used" }
            $todo = if ($who.Count) { 'If it must keep this access, take the line that removes it out of PIM Manager. If it must lose it, a SuperAdmin first takes the account off the list of emergency accounts (Settings > Break-glass).' } else { 'Nothing now: the next run tries again. If this stays, look at the reason above.' }
            $lines = @($new | Select-Object -First 25 | ForEach-Object { & $enc ("$($_.text)" -replace '^EMERGENCY-[A-Z-]+: ', '') }) + @(if ($new.Count -gt 25) { "and $($new.Count - 25) more" })
            $off = $false; try { if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { $off = ("$(Get-PimSetting -Name 'GuardAlertMail')".Trim().Trim('"') -match '^(?i)(off|false|0|no)$') } } catch { $off = $false }
            if (-not $SendMail) { $SendMail = { param($a) if (-not (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)) { return $false }; return ("$((Send-PimSafetyAlert @a).status)" -in @('sent', 'partial', 'no-recipient')) } }
            $went = $false
            if (-not $off) { $went = [bool](& $SendMail @{ Title = $title; Headline = "$title."; Detail = ($lines -join '<br>'); Action = (& $enc $todo); Tab = 'guards'; DebounceMinutes = 0; SwallowScope = 'emergency-held-mail'; Who = 'Customer'; Status = 'Held back'; Problem = $title; Todo = $todo }) }
            foreach ($n in $new) { $all[$n.id].mailed = ($went -or $off) }
            if ($went -or $off) { $write = $true }
            if (Get-Command Invoke-PimGuardTrip -ErrorAction SilentlyContinue) { [void](Invoke-PimGuardTrip -GuardId 'engine.break-glass' -Outcome 'refused' -Area 'Emergency accounts' -Job "$($global:PIM_JobName)" -HeldCount $s.now.Count -Title $title -Detail ($lines -join ' ') -ActionText $todo -CallerMailed) }
        }
        if (-not $s.now.Count -and -not $all.Count -and (Get-Command Clear-PimGuardTripHeld -ErrorAction SilentlyContinue)) { [void](Clear-PimGuardTripHeld -GuardId 'engine.break-glass') }
        if ($write) { [void](Set-PimGuardStoreText -Name (Get-PimEmergencyHeldSettingName) -Json (ConvertTo-Json -InputObject ([ordered]@{ held = @($all.Values) }) -Depth 6 -Compress) -Expected $s.raw -Cas) }
    } catch { Write-Warning "  [break-glass] what was held for an emergency account was not remembered or mailed ($((("$($_.Exception.Message)") -split "`n")[0])); it stays held, and the next run tries again" }
}

function Get-PimBreakGlassLookSettingName { 'EmergencyAccountsLook' }

function Get-PimBreakGlassLookTexts {
    <# PURE. EMERGENCY-LIST-NAME-1: what Home says after the last run about names on the list that were not found or not checked. -Accounts: the list as it is
       now, so a name that was taken off is not told any more. None = nothing to say. #>
    param([AllowNull()][string]$StateText, [AllowNull()][AllowEmptyCollection()][string[]]$Accounts = $null)
    try { $s = if ("$StateText".Trim()) { "$StateText" | ConvertFrom-Json } } catch { $s = $null }
    if (-not $s) { return @() }
    $on = { param($l) @(@($l) | Where-Object { "$_".Trim() -and ($null -eq $Accounts -or $Accounts -contains "$_") }) }
    $m = & $on $s.missing; $u = & $on $s.unchecked
    if ($m.Count) { "On the list of emergency accounts, but not found at Microsoft: $($m -join ', '). So $(if ($m.Count -eq 1) { 'this account is' } else { 'these accounts are' }) not protected. Correct the name on the page Emergency access." }
    if ($u.Count) { "On the list of emergency accounts, but not checked: $($u -join ', '). Microsoft gave no answer. The next run looks again." }
}

function Save-PimBreakGlassLook {
    <#
      EMERGENCY-LIST-NAME-1. The end of EVERY run: is every account on the emergency list there at Microsoft? A name (or id) that is not found is said on Home
      and by mail to the SuperAdmins (again after 7 days, or when another one joins); no answer = "not checked" on Home, never "fine". An account that only
      got another name is found by its id. Never throws. -Graph { param($Path, $All) } and -SendMail are test seams.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Results = @(), [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Graph = $null, [scriptblock]$SendMail = $null)
    if (-not @($Results).Count -or -not (Get-Command Get-PimGuardStoreText -ErrorAction SilentlyContinue)) { return }
    if (-not $Graph -and -not (Get-Command Invoke-PimGraph -ErrorAction SilentlyContinue)) { return }
    try {
        $a = @{}; if ($Graph) { $a.Graph = $Graph } else { $Graph = { param($Path, $All) Invoke-PimGraph -Path $Path } }
        $k = Update-PimBreakGlassAccountIds @a; $st = Get-PimBreakGlassAccountStatus
        if ($st.storeConfigured -and -not $st.storeOk) { return }   # the list itself could not be read: every road says that already
        $missing = @($k.missing); $unchecked = @($k.unchecked)
        # by its id: the accounts that are listed with one, and a name that is not found while its account is known
        $byId = @(@($st.accounts | Where-Object { Test-PimBreakGlassIsId $_ } | ForEach-Object { @{ say = $_; ids = @($_) } }) +
                  @($k.gone | Where-Object { $missing -notcontains $_ } | ForEach-Object { $n = $_; @{ say = $n; ids = @($k.nameOf.Keys | Where-Object { $k.nameOf[$_] -eq $n }) } }))
        foreach ($x in $byId) {
            $there = $false; $no = $false
            foreach ($i in $x.ids) {
                try { $u = & $Graph ("/users/$i" + '?$select=id,userPrincipalName') $false; if ("$($u.id)".Trim()) { $there = $true } elseif ($null -ne $u) { $no = $true } }
                catch { if (-not (Test-PimBreakGlassNotThere "$($_.Exception.Message)")) { $no = $true } }
            }
            if (-not $there) { if ($no) { $unchecked += $x.say } else { $missing += $x.say } }
        }
        $missing = @($missing | Sort-Object -Unique); $unchecked = @($unchecked | Where-Object { $missing -notcontains $_ } | Sort-Object -Unique)
        $name = Get-PimBreakGlassLookSettingName; $raw = Get-PimGuardStoreText -Name $name; $old = $null; try { if ("$raw".Trim()) { $old = "$raw" | ConvertFrom-Json } } catch { $old = $null }
        if (-not $old -and -not $missing.Count -and -not $unchecked.Count) { return }
        $at = [datetimeoffset]::MinValue; $told = @()
        if ($old) { $told = @(@($old.told) | Where-Object { $missing -contains $_ -or $unchecked -contains $_ })
            $v = $old.mailedUtc; [void][datetimeoffset]::TryParse($(if ($v -is [datetime]) { $v.ToUniversalTime().ToString('o') } else { "$v" }), [ref]$at) }
        $off = $false; try { if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { $off = ("$(Get-PimSetting -Name 'GuardAlertMail')".Trim().Trim('"') -match '^(?i)(off|false|0|no)$') } } catch { $off = $false }
        $send = [bool]($missing.Count -and -not $off -and (@($missing | Where-Object { $told -notcontains $_ }).Count -or ($NowUtc.ToUniversalTime() - $at.UtcDateTime).TotalDays -ge 7))
        $doc = [ordered]@{ missing = $missing; unchecked = $unchecked; told = @($told); mailedUtc = $(if ($told.Count) { $at.UtcDateTime.ToString('o') } else { '' }) }
        $keep = ConvertTo-Json -InputObject $doc -Depth 4 -Compress   # as it stands when no mail goes out
        if ($send) { $doc.told = $missing; $doc.mailedUtc = $NowUtc.ToUniversalTime().ToString('o') }
        $json = ConvertTo-Json -InputObject $doc -Depth 4 -Compress
        if ($json -ceq "$raw") { return }
        if ([int](Set-PimGuardStoreText -Name $name -Json $json -Expected $raw -Cas) -ne 1) { return }   # another run was faster and tells it
        if (-not $send) { return }
        if (-not $SendMail) { $SendMail = { param($m) if (-not (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)) { return $false }; return ("$((Send-PimSafetyAlert @m).status)" -in @('sent', 'partial')) } }
        $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }; $also = @(); if (Get-Command Get-PimPendingReminderSuperAdmins -ErrorAction SilentlyContinue) { $also = @(Get-PimPendingReminderSuperAdmins) }
        $title = "An emergency account is not found at Microsoft: $($missing -join ', ')"; $todo = 'Correct the name on the page Emergency access, or take it off the list there. Until then this account is not protected.'
        if (-not (& $SendMail @{ Title = $title; Headline = "$title."; Detail = (& $enc "On the list of emergency accounts, but not found at Microsoft: $($missing -join ', ')."); Action = (& $enc $todo); Tab = 'emergency'; DebounceMinutes = 0
            SwallowScope = 'emergency-list-mail'; Who = 'Customer'; Status = "Needs customer's action"; Problem = $title; Todo = $todo; AlsoTo = $also })) {
            [void](Set-PimGuardStoreText -Name $name -Json $keep -Expected $json -Cas)   # not sent: the next run tries again
        }
    } catch { Write-Warning "  [break-glass] whether the emergency accounts are there at Microsoft could not be noted ($((("$($_.Exception.Message)") -split "`n")[0])); the next run looks again" }
}

function Import-PimBreakGlassFromEnvironment {
    <#
      DATA-PIM-003 / DATA-IN-SQL-1 point 3 -- run by the updater. The list that was set ONLY in an environment
      (PIM_BREAKGLASS_ACCOUNTS on the Manager app or a job) is added to pim.Settings['BreakGlassAccounts'] ONCE: every entry
      not yet in the stored list is added (never one removed), written through Set-PimBreakGlassAccountList (audited, a
      compare-and-set on the list), read back and compared, and recorded in the marker pim.Settings 'EnvImportDone' -- so
      an entry a SuperAdmin later removes on purpose is never added back. The environment value is ignored from then on.
      -Sources as Import-PimGovernedSettingsFromEnvironment. NEVER throws. Returns @{ ok; imported; added[]; line }.
    #>
    param([object[]]$Sources = @(), [Parameter(Mandatory)][string]$ConnectionString)
    $envName = 'PIM_BREAKGLASS_ACCOUNTS'
    $res = [ordered]@{ ok = $true; imported = $false; added = @(); line = '' }
    try {
        $hit = Get-PimEnvImportSourceValue -Sources $Sources -Name $envName
        if (-not $hit.found) { return [pscustomobject]$res }
        $mk = Read-PimEnvImportMarker -ConnectionString $ConnectionString
        if ($mk.ContainsKey($envName)) { return [pscustomobject]$res }   # imported before: the stored list decides
        $s = Get-PimBreakGlassAccountStatus -ConnectionString $ConnectionString -NoCache
        if (-not $s.rowRead) { throw "the stored list cannot be read: $($s.error)" }
        $have = @($s.storeAccounts)
        $envList = @(@(ConvertTo-PimBreakGlassList -Value $hit.value) | Where-Object { Test-PimBreakGlassAccountEntry -Value "$_" })
        $add = @($envList | Where-Object { $have -notcontains $_ })
        if ($add.Count) {
            $next = @($have) + @($add)
            [void](Set-PimBreakGlassAccountList -ConnectionString $ConnectionString -Accounts $next -Actor 'system:updater' -ActorSource 'env-import' `
                       -AuditDetail @{ reason = "one-time import of $envName from $($hit.source) (settings live in the database)" } -ExpectedSnapshotHash (Get-PimBreakGlassListHash -Accounts $have))
            $back = @((Get-PimBreakGlassAccountStatus -ConnectionString $ConnectionString -NoCache).storeAccounts)
            $miss = @($next | Where-Object { $back -notcontains $_ })
            if ($miss.Count) { $res.ok = $false; $res.line = "break-glass: the import of $envName read back WITHOUT $($miss -join ', ') -- the next run tries again"; return [pscustomobject]$res }
            $res.imported = $true; $res.added = @($add)
        }
        Add-PimEnvImportMarker -ConnectionString $ConnectionString -Names @($envName)
        $res.line = ("break-glass: {0} from {1} imported into the stored list once ({2}), audited; the environment value is ignored from now on{3}" -f $envName, $hit.source,
            $(if ($add.Count) { "added $($add.Count): $($add -join ', ')" } else { 'every entry was already in the list' }),
            $(if (@($hit.others).Count) { "; NOTE: $(@($hit.others) -join ', ') held another list" } else { '' }))
    } catch {
        $res.ok = $false; $res.line = "break-glass: $envName was NOT imported ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next run tries again"
    }
    return [pscustomobject]$res
}
