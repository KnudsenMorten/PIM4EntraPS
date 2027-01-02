<#
  PIM-DeptOwnerBind.ps1 -- department owners bound to their Entra OBJECT ID (review round 1, security; the approach the
  owner approved for Manager access in DATA-PIM-001b).

  A department owner is NAMED in PIM-Definitions-Departments.Owners (the old DeptOwner / DepartmentOwner / ManagerEmail
  spellings too). The name stays the display text. Authority on a HOSTED Manager comes from the name's BOUND object id only:
    * The record: pim.Settings 'DepartmentOwnerBinding' { v; source; tenantId; readUtc; entries[] = { identity; objectId;
      state = bound | unresolved; code; boundUtc } } -- the same entry shape as the SuperAdmin binding (PIM-EnvSuperAdminBind.ps1),
      keyed by the owner name (lower case), plus the tenant whose directory bound them.
    * Binding: ONE directory read per name (GET /users/{name}; nobody -> the name as a MAIL, a GUEST only, exactly one user),
      the rule of Resolve-PimEsbAnswer. An AMBIGUOUS name (more than one user) is never bound. A bound entry is never looked up
      again; a name gone from every department drops out of the record. Another tenant's record is never trusted (rebound).
    * Who binds: the Manager on a department save (a lookup that REFUSES an ambiguous name), and the updater's converge
      (Invoke-PimDobUpdaterStep: a fresh directory read for every name not bound yet -- the backfill). A managed tenant binds
      the department owners an MSP pull brought in with ITS OWN directory, at pull time (the same step); a bundle never
      carries an object id, and none is read from one.
    * Authority (Get-PimDobCallerIndex): hosted = the caller owns a department only when one of its owner names is BOUND to
      the caller's verified object id, in the caller's tenant (= the record's tenant). An owner not bound yet owns nothing
      (fail closed) and is listed as "not yet linked" (Get-PimDobLinkList) for a SuperAdmin to fix. The LOCAL console keeps
      the name match. Nothing is deleted.
  Everything is PURE except Invoke-PimDobUpdaterStep, whose I/O goes through seams (-Graph, -GetSetting, -SetSetting, -ReadRows).
  Needs PIM-EnvSuperAdminBind.ps1 (Get-PimEsbPlan, Resolve-PimEsbAnswer, the lookup paths).
#>
Set-StrictMode -Off
if (-not (Get-Command Resolve-PimOwnerId -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-OwnerIdentity.ps1') }   # TYPED-OWNER-1: an owner is one person

function Get-PimDobSettingName { <# PURE. LITERAL. #> return 'DepartmentOwnerBinding' }
function Get-PimDobSource { <# PURE. LITERAL. Where the bound names come from. #> return 'PIM-Definitions-Departments.Owners' }

function ConvertTo-PimDobNames {
    <# PURE. An owners text ("a@x; b@x, c@x | d@x") -> distinct lower-case names that look like an address (the owner rule of
       Get-PimOwnerIdentityList). #>
    param([AllowNull()][AllowEmptyString()][string]$Owners)
    return @(Split-PimOwnerAddresses $Owners | Sort-Object -Unique)
}

function Get-PimDobRowValue {
    <# PURE. A cell of a row (hashtable or object), any case; '' when absent. #>
    param([AllowNull()][object]$Row, [string]$Name)
    if ($null -eq $Row) { return '' }
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in @($Row.Keys)) { if ("$k" -ieq $Name) { return "$($Row[$k])" } }; return '' }
    $p = $Row.PSObject.Properties | Where-Object { "$($_.Name)" -ieq $Name } | Select-Object -First 1
    if ($p) { return "$($p.Value)" }; return ''
}

function Get-PimDobOwnerIndexFromRows {
    <# PURE. PIM-Definitions-Departments rows -> @{ lower department -> owners text } (Owners, else the old DeptOwner /
       DepartmentOwner / ManagerEmail spellings; several rows of one department are joined). #>
    param([AllowNull()][object[]]$Rows = @())
    $h = @{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $n = ''; foreach ($k in @('Department', 'DepartmentName', 'Name')) { $v = (Get-PimDobRowValue $r $k).Trim(); if ($v) { $n = $v; break } }
        if (-not $n) { continue }
        $own = ''; foreach ($k in @('Owners', 'DeptOwner', 'DepartmentOwner', 'ManagerEmail')) { $v = (Get-PimDobRowValue $r $k).Trim(); if ($v) { $own = $v; break } }
        $key = $n.ToLowerInvariant()
        $h[$key] = $(if ($h.ContainsKey($key) -and "$($h[$key])".Trim()) { "$($h[$key])|$own" } else { $own })
    }
    return $h
}

function Get-PimDobIndexNames {
    <# PURE. Every owner name of a department owner index (@{ department -> owners text }), distinct, lower case, sorted. #>
    param([AllowNull()][hashtable]$DepartmentOwners = @{})
    $all = [System.Collections.Generic.List[string]]::new()
    if ($DepartmentOwners) { foreach ($k in @($DepartmentOwners.Keys)) { foreach ($n in @(ConvertTo-PimDobNames -Owners "$($DepartmentOwners[$k])")) { $all.Add($n) } } }
    return @($all.ToArray() | Sort-Object -Unique)
}

function Get-PimDobRecordTenant {
    <# PURE. The tenant a stored record was bound in ('' when none / unreadable). #>
    param([AllowNull()][object]$Stored)
    if ($null -eq $Stored) { return '' }
    $v = $Stored
    if ($v -is [string]) { if (-not "$v".Trim()) { return '' }; try { $v = "$v" | ConvertFrom-Json -ErrorAction Stop } catch { return '' } }
    return "$(Get-PimEsbField $v 'tenantId')".Trim().ToLowerInvariant()
}

function Get-PimDobPlan {
    <#
      PURE. The new record for -Names (every owner name today) against -Stored, with -Found (name -> Resolve-PimEsbAnswer) for
      the names looked up this run. Get-PimEsbPlan's rules (a bound entry is kept and never looked up again; names gone drop out)
      plus the TENANT: a record bound in another tenant is never trusted -- every name is looked up again in -TenantId.
      Returns @{ record; changed; toLookUp }.
    #>
    param([AllowEmptyCollection()][string[]]$Names = @(), [AllowNull()][object]$Stored = $null, [hashtable]$Found = @{},
          [Parameter(Mandatory)][string]$TenantId, [string]$NowUtc = ([datetime]::UtcNow.ToString('o')))
    $tid = "$TenantId".Trim().ToLowerInvariant()
    $st = $Stored
    $otherTenant = ($null -ne $Stored -and (Get-PimDobRecordTenant -Stored $Stored) -ne $tid)
    if ($otherTenant) { $st = $null }
    $p = Get-PimEsbPlan -Names @($Names) -Stored $st -Found $Found -NowUtc $NowUtc -Source (Get-PimDobSource)
    $p.record['tenantId'] = $tid
    if ($otherTenant -and @(ConvertFrom-PimEsbStored -Stored $Stored).Count) { $p.changed = $true }
    return $p
}

function Resolve-PimDobLookup {
    <#
      The directory read of ONE owner name (the SAME rule as the SuperAdmin / Manager access binding): GET /users/{name}; nobody
      -> the name as a MAIL (a guest only, exactly one user, Resolve-PimEsbAnswer). -Graph param($method, $path, $body).
      Returns @{ ok; objectId; code } -- code 'ambiguous' when more than one user carries the name.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$Name)
    if (-not (Test-PimEsbSignInName $Name)) { return @{ ok = $false; objectId = ''; code = 'not-a-sign-in-name' } }
    $nf = '(?i)\b404\b|NotFound|Request_ResourceNotFound'
    $ans = $null
    try { $ans = & $Graph 'GET' (Get-PimEsbLookupPath -Name $Name) $null }
    catch { $ans = $(if ("$($_.Exception.Message)" -match $nf) { $null } else { @{ error = 'lookup failed' } }) }
    if ($null -eq $ans) {
        try { $ans = & $Graph 'GET' (Get-PimEsbMailLookupPath -Name $Name) $null }
        catch { $ans = $(if ("$($_.Exception.Message)" -match $nf) { $null } else { @{ error = 'lookup failed' } }) }
    }
    $r = Resolve-PimEsbAnswer -Name $Name -Answer $ans
    if ($r.ok) {   # TYPED-OWNER-1: never linked to another account than the one that was chosen
        $rec = Read-PimOwnerRecord
        if (-not $rec.ok) { return @{ ok = $false; objectId = ''; code = 'lookup-failed' } }
        if ((Get-PimOwnerVerdict -Address $Name -Id "$($r.objectId)" -Map $rec.map -TenantId (Get-PimOwnerTenant)) -eq 'other') { return @{ ok = $false; objectId = ''; code = 'other-account' } }
    }
    return $r
}

function Invoke-PimDobBind {
    <#
      The binding of -Names against -Stored: every name not bound yet is looked up (-Graph), the new record is planned.
      -OnlyNames: look up only these (the Manager's save looks up the names it was given; the converge looks up all).
      Returns @{ record; changed; found (name -> answer); ambiguous[] }. Never throws for a failed lookup (code lookup-failed).
    #>
    param([AllowEmptyCollection()][string[]]$Names = @(), [AllowNull()][object]$Stored = $null, [Parameter(Mandatory)][scriptblock]$Graph,
          [Parameter(Mandatory)][string]$TenantId, [string[]]$OnlyNames = $null, [string]$NowUtc = ([datetime]::UtcNow.ToString('o')))
    $plan = Get-PimDobPlan -Names $Names -Stored $Stored -TenantId $TenantId -NowUtc $NowUtc
    $found = @{}
    $only = if ($null -ne $OnlyNames) { @($OnlyNames | ForEach-Object { "$_".Trim().ToLowerInvariant() }) } else { $null }
    foreach ($n in @($plan.toLookUp)) {
        if ($null -ne $only -and $only -notcontains $n) { continue }
        $found[$n] = Resolve-PimDobLookup -Graph $Graph -Name $n
    }
    if ($found.Count) { $plan = Get-PimDobPlan -Names $Names -Stored $Stored -Found $found -TenantId $TenantId -NowUtc $NowUtc }
    $amb = [System.Collections.Generic.List[string]]::new()
    foreach ($k in @($found.Keys | Sort-Object)) { if ("$($found[$k].code)" -eq 'ambiguous') { $amb.Add($k) } }
    return @{ record = $plan.record; changed = [bool]$plan.changed; found = $found; ambiguous = @($amb.ToArray()) }
}

function Get-PimDobBoundObjectId {
    <# PURE. The object id -Name is bound to in -Binding for -TenantId ('' when not bound, unreadable, or another tenant). #>
    param([AllowNull()][object]$Binding, [string]$Name, [string]$TenantId)
    $tid = "$TenantId".Trim().ToLowerInvariant()
    if (-not $tid -or (Get-PimDobRecordTenant -Stored $Binding) -ne $tid) { return '' }
    $k = "$Name".Trim().ToLowerInvariant()
    $entries = @(); try { $entries = @(ConvertFrom-PimEsbStored -Stored $Binding) } catch { return '' }
    $e = @($entries | Where-Object { "$(Get-PimEsbField $_ 'identity')".Trim().ToLowerInvariant() -eq $k }) | Select-Object -First 1
    if (-not $e -or "$(Get-PimEsbField $e 'state')" -cne 'bound' -or -not (Test-PimEsbGuid "$(Get-PimEsbField $e 'objectId')")) { return '' }
    return "$(Get-PimEsbField $e 'objectId')".Trim().ToLowerInvariant()
}

function Get-PimDobCallerIndex {
    <#
      PURE. THE AUTHORITY VIEW of a department owner index for ONE caller (@{ lower department -> owners text }).
        -Hosted:$false (the local console): the index as it is -- the name match, unchanged.
        -Hosted:$true: a department lists the caller (-Identity) as its owner ONLY when one of its owner names is BOUND, in
          -Binding, to the caller's verified -ObjectId in the caller's -TenantId (the record's tenant). Every other department
          lists nobody: a same-name caller with another object id, an owner not bound yet, an unreadable binding, a caller
          without an object id -- all own nothing (fail closed).
      The existing name checks (Get-PimOwnedDepartments, Set-PimRfaDecision, the sponsor rule, the delegated model) run on
      this view unchanged, so they grant by object id on a hosted Manager.
    #>
    param([AllowNull()][hashtable]$DepartmentOwners = @{}, [AllowNull()][object]$Binding = $null, [string]$Identity = '',
          [string]$ObjectId = '', [string]$TenantId = '', [bool]$Hosted = $true)
    $out = @{}
    if ($null -eq $DepartmentOwners) { return $out }
    if (-not $Hosted) { foreach ($k in @($DepartmentOwners.Keys)) { $out[$k] = $DepartmentOwners[$k] }; return $out }
    $me = "$Identity".Trim().ToLowerInvariant()
    $oid = "$ObjectId".Trim().ToLowerInvariant()
    $ok = ($me -match '^[^@\s]+@[^@\s]+$' -and (Test-PimEsbGuid $oid) -and "$TenantId".Trim())
    foreach ($k in @($DepartmentOwners.Keys)) {
        $mine = $false
        if ($ok) { foreach ($n in @(ConvertTo-PimDobNames -Owners "$($DepartmentOwners[$k])")) { if ((Get-PimDobBoundObjectId -Binding $Binding -Name $n -TenantId $TenantId) -eq $oid) { $mine = $true; break } } }
        $out[$k] = $(if ($mine) { $me } else { '' })
    }
    return $out
}

function ConvertTo-PimDobCallerDepartmentRows {
    <# PURE. PIM-Definitions-Departments rows as -CallerIndex (Get-PimDobCallerIndex) sees them: Owners = the view's owners text,
       the old DeptOwner / DepartmentOwner / ManagerEmail spellings emptied. Copies -- the rows given in are not changed. #>
    param([AllowNull()][object[]]$Rows = @(), [AllowNull()][hashtable]$CallerIndex = @{})
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $c = [ordered]@{}
        if ($r -is [System.Collections.IDictionary]) { foreach ($k in @($r.Keys)) { $c["$k"] = $r[$k] } } else { foreach ($p in @($r.PSObject.Properties)) { $c[$p.Name] = $p.Value } }
        $n = ''; foreach ($k in @('Department', 'DepartmentName', 'Name')) { $v = (Get-PimDobRowValue $r $k).Trim(); if ($v) { $n = $v; break } }
        $view = if ($n -and $CallerIndex -and $CallerIndex.ContainsKey($n.ToLowerInvariant())) { "$($CallerIndex[$n.ToLowerInvariant()])" } else { '' }
        foreach ($k in @($c.Keys)) { if ("$k" -in @('DeptOwner', 'DepartmentOwner', 'ManagerEmail')) { $c[$k] = '' } }
        $c['Owners'] = $view
        $out.Add([pscustomobject]$c)
    }
    return @($out.ToArray())
}

function Get-PimDobLinkList {
    <#
      PURE. Every department owner with its link state, for a SuperAdmin: [ { department; owner; linked; reason } ]. linked =
      bound to an object id in -TenantId. An owner not linked keeps no authority on a hosted Manager until it is.
    #>
    param([AllowNull()][hashtable]$DepartmentOwners = @{}, [AllowNull()][object]$Binding = $null, [string]$TenantId = '')
    $entries = @{}; try { foreach ($e in @(ConvertFrom-PimEsbStored -Stored $Binding)) { $entries["$(Get-PimEsbField $e 'identity')".Trim().ToLowerInvariant()] = $e } } catch { }
    $sameTenant = ("$TenantId".Trim() -and (Get-PimDobRecordTenant -Stored $Binding) -eq "$TenantId".Trim().ToLowerInvariant())
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($k in @($DepartmentOwners.Keys | Sort-Object)) {
        foreach ($n in @(ConvertTo-PimDobNames -Owners "$($DepartmentOwners[$k])")) {
            $oid = Get-PimDobBoundObjectId -Binding $Binding -Name $n -TenantId $TenantId
            $why = ''
            if (-not $oid) {
                $code = if ($sameTenant -and $entries.ContainsKey($n)) { "$(Get-PimEsbField $entries[$n] 'code')" } else { 'not-looked-up' }
                $why = switch ($code) {
                    'ambiguous'     { 'more than one account in the directory carries this name -- name the exact sign-in name' }
                    'not-found'     { 'no account in the directory carries this name' }
                    'other-account' { 'the directory names another account for this name -- name the exact sign-in name' }
                    'lookup-failed' { 'the directory could not be read -- it is tried again on the next update' }
                    default         { 'not looked up yet -- the next update links it' }
                }
            }
            $out.Add([pscustomobject][ordered]@{ department = "$k"; owner = $n; linked = [bool]$oid; reason = $why })
        }
    }
    return @($out.ToArray())
}

function Invoke-PimDobUpdaterStep {
    <#
      THE BACKFILL (the updater's converge; a managed tenant's MSP pull). Reads the departments (-ReadRows), binds every owner
      name not bound yet with a FRESH directory read (-Graph), writes the record when it changed and READS IT BACK. Never
      throws, never changes a department or a role. Returns @{ ok; counts @{ owners; bound; unresolved }; lines[] } -- names
      never in a line.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting,
          [Parameter(Mandatory)][scriptblock]$ReadRows, [Parameter(Mandatory)][AllowEmptyString()][string]$TenantId,
          [string]$NowUtc = ([datetime]::UtcNow.ToString('o')))
    $out = [ordered]@{ ok = $false; counts = $null; lines = ([System.Collections.Generic.List[object]]::new()) }
    $say = { param($l, $t) $out.lines.Add([pscustomobject]@{ level = $l; text = $t }) }
    try {
        if (-not "$TenantId".Trim()) { & $say 'warn' 'department owners not linked: the tenant id is not known on this job'; return $out }
        $rows = @(& $ReadRows)
        $names = @(Get-PimDobIndexNames -DepartmentOwners (Get-PimDobOwnerIndexFromRows -Rows $rows))
        $stored = & $GetSetting (Get-PimDobSettingName)
        if (-not $names.Count -and -not @(ConvertFrom-PimEsbStored -Stored $stored).Count) {
            $out.ok = $true; $out.counts = [ordered]@{ owners = 0; bound = 0; unresolved = 0 }
            & $say 'info' 'department owners: none (nothing to link)'; return $out
        }
        $b = Invoke-PimDobBind -Names $names -Stored $stored -Graph $Graph -TenantId $TenantId -NowUtc $NowUtc
        $c = Get-PimEsbCounts -Binding $b.record
        $counts = [ordered]@{ owners = [int]$c.viaSetting; bound = [int]$c.bound; unresolved = [int]$c.unresolved }
        if ($b.changed) {
            & $SetSetting (Get-PimDobSettingName) (ConvertTo-Json -InputObject $b.record -Depth 6 -Compress)
            $back = Get-PimEsbCounts -Binding (& $GetSetting (Get-PimDobSettingName))
            if ($null -eq $back -or $back.viaSetting -ne $c.viaSetting -or $back.bound -ne $c.bound) { & $say 'warn' 'the department owner links did not read back -- an owner not linked keeps no authority on the hosted Manager until they do'; $out.counts = $counts; return $out }
            & $say 'changed' "department owners linked to their Entra object id: $($counts.bound) of $($counts.owners) (read back)"
        } else { & $say 'info' "department owners: $($counts.bound) of $($counts.owners) linked (unchanged)" }
        if ($counts.unresolved) { & $say 'warn' "$($counts.unresolved) department owner$(if ($counts.unresolved -ne 1) { 's' }) not linked (not found, ambiguous or another account) -- no owner authority on the hosted Manager until a SuperAdmin corrects the name" }
        $out.ok = $true; $out.counts = $counts; return $out
    } catch { & $say 'warn' "the department owner links were not checked: $((("$($_.Exception.Message)") -split "`n")[0])"; return $out }
}

# =====================================================================================================================
# Review round 1 (follow-up): ACCESS REVIEW CAMPAIGN REVIEWERS bound the same way. The engine (job 'access-review-cycle')
# resolves every reviewer of a campaign -- the department owners and the rule's reviewers -- with its OWN directory read
# (Resolve-PimDobLookup: an ambiguous name is never bound) and stores on the campaign: reviewerTenant, reviewerIds
# { name -> object id } (bound only) and reviewerCodes { name -> why not bound }. A hosted Manager lets a caller decide only
# as the reviewer whose stored object id IS the caller's verified oid, in that tenant; a reviewer not bound decides nothing
# (listed as not yet linked). The local console keeps the name match.
# =====================================================================================================================

function Get-PimDobCampaignMap {
    <# PURE. A campaign's reviewerIds / reviewerCodes (object or hashtable) -> @{ lower name -> value }. #>
    param([AllowNull()][object]$Value)
    $h = @{}
    if ($null -eq $Value) { return $h }
    if ($Value -is [System.Collections.IDictionary]) { foreach ($k in @($Value.Keys)) { $h["$k".Trim().ToLowerInvariant()] = "$($Value[$k])".Trim() } }
    else { foreach ($p in @($Value.PSObject.Properties)) { $h["$($p.Name)".Trim().ToLowerInvariant()] = "$($p.Value)".Trim() } }
    return $h
}

function Update-PimDobCampaignReviewers {
    <#
      Binds the reviewers of ONE campaign (in place). A reviewer already bound in -TenantId is kept and never looked up again;
      every other one is looked up (-Graph) once: bound -> reviewerIds, else reviewerCodes (ambiguous, not-found ...). A campaign
      bound in another tenant is bound again from scratch. Returns $true when the campaign changed. Never throws for a lookup.
    #>
    param([Parameter(Mandatory)][object]$Campaign, [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$TenantId)
    $tid = "$TenantId".Trim().ToLowerInvariant()
    if (-not $tid) { return $false }
    $get = { param($n) $p = $Campaign.PSObject.Properties[$n]; if ($p) { $p.Value } else { $null } }
    $sameTenant = ("$(& $get 'reviewerTenant')".Trim().ToLowerInvariant() -eq $tid)
    $ids = if ($sameTenant) { Get-PimDobCampaignMap (& $get 'reviewerIds') } else { @{} }
    $codes = if ($sameTenant) { Get-PimDobCampaignMap (& $get 'reviewerCodes') } else { @{} }
    $changed = -not $sameTenant
    $newIds = [ordered]@{}; $newCodes = [ordered]@{}
    foreach ($r in @(@($Campaign.reviewers) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)) {
        if ($ids.ContainsKey($r) -and (Test-PimEsbGuid $ids[$r])) { $newIds[$r] = $ids[$r].ToLowerInvariant(); continue }
        $a = Resolve-PimDobLookup -Graph $Graph -Name $r
        if ($a.ok) { $newIds[$r] = "$($a.objectId)".ToLowerInvariant() } else { $newCodes[$r] = "$($a.code)" }
        if ($a.ok -or "$($codes[$r])" -ne "$($a.code)") { $changed = $true }
    }
    if ($changed -or @($ids.Keys).Count -ne @($newIds.Keys).Count) {
        $Campaign | Add-Member -NotePropertyName reviewerTenant -NotePropertyValue $tid -Force
        $Campaign | Add-Member -NotePropertyName reviewerIds -NotePropertyValue ([pscustomobject]$newIds) -Force
        $Campaign | Add-Member -NotePropertyName reviewerCodes -NotePropertyValue ([pscustomobject]$newCodes) -Force
        return $true
    }
    return $false
}

function Test-PimDobCampaignNeedsBinding {
    <# PURE. An OPEN campaign with a reviewer not bound in -TenantId (or bound in another tenant) -- the job binds it. #>
    param([AllowNull()][object]$Campaign, [string]$TenantId)
    if ($null -eq $Campaign -or "$($Campaign.status)" -ne 'open' -or -not "$TenantId".Trim()) { return $false }
    $p = $Campaign.PSObject.Properties['reviewerTenant']
    if (-not $p -or "$($p.Value)".Trim().ToLowerInvariant() -ne "$TenantId".Trim().ToLowerInvariant()) { return $true }
    $ip = $Campaign.PSObject.Properties['reviewerIds']; $ids = Get-PimDobCampaignMap $(if ($ip) { $ip.Value } else { $null })
    return [bool](@(@($Campaign.reviewers) | Where-Object { "$_".Trim() -and -not (Test-PimEsbGuid $ids["$_".Trim().ToLowerInvariant()]) }).Count)
}

function Resolve-PimDobReviewerName {
    <#
      PURE. AS WHICH REVIEWER may this caller act on -Campaign? Returns the reviewer name ('' = none).
        -Hosted:$false (the local console): the caller's own name (the name match, unchanged).
        -Hosted:$true: the reviewer whose stored object id (reviewerIds, bound by the engine in reviewerTenant) IS the caller's
          verified -ObjectId, in the caller's -TenantId. A same-name caller with another object id, a reviewer not bound yet,
          another tenant or no object id = '' (no decide right).
    #>
    param([AllowNull()][object]$Campaign, [string]$Identity = '', [string]$ObjectId = '', [string]$TenantId = '', [bool]$Hosted = $true)
    if (-not $Hosted) { return "$Identity".Trim().ToLowerInvariant() }
    if ($null -eq $Campaign) { return '' }
    $oid = "$ObjectId".Trim().ToLowerInvariant(); $tid = "$TenantId".Trim().ToLowerInvariant()
    if (-not (Test-PimEsbGuid $oid) -or -not $tid) { return '' }
    $tp = $Campaign.PSObject.Properties['reviewerTenant']
    if (-not $tp -or "$($tp.Value)".Trim().ToLowerInvariant() -ne $tid) { return '' }
    $ip = $Campaign.PSObject.Properties['reviewerIds']; $ids = Get-PimDobCampaignMap $(if ($ip) { $ip.Value } else { $null })
    foreach ($r in @(@($Campaign.reviewers) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })) {
        if ($ids.ContainsKey($r) -and $ids[$r] -eq $oid) { return $r }
    }
    return ''
}

function Get-PimDobUnlinkedReviewers {
    <# PURE. The reviewers of -Campaign not bound to an object id in -TenantId: [ { reviewer; reason } ] ("not yet linked"). #>
    param([AllowNull()][object]$Campaign, [string]$TenantId = '')
    $out = [System.Collections.Generic.List[object]]::new()
    if ($null -eq $Campaign) { return @() }
    $tp = $Campaign.PSObject.Properties['reviewerTenant']
    $same = ($tp -and "$TenantId".Trim() -and "$($tp.Value)".Trim().ToLowerInvariant() -eq "$TenantId".Trim().ToLowerInvariant())
    $ip = $Campaign.PSObject.Properties['reviewerIds']; $ids = if ($same) { Get-PimDobCampaignMap $(if ($ip) { $ip.Value } else { $null }) } else { @{} }
    $cp = $Campaign.PSObject.Properties['reviewerCodes']; $codes = if ($same) { Get-PimDobCampaignMap $(if ($cp) { $cp.Value } else { $null }) } else { @{} }
    foreach ($r in @(@($Campaign.reviewers) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)) {
        if ($ids.ContainsKey($r) -and (Test-PimEsbGuid $ids[$r])) { continue }
        $why = switch ("$($codes[$r])") {
            'ambiguous'     { 'more than one account in the directory carries this name -- name the exact sign-in name' }
            'not-found'     { 'no account in the directory carries this name' }
            'other-account' { 'the directory names another account for this name -- name the exact sign-in name' }
            'lookup-failed' { 'the directory could not be read -- the next run of the review job tries again' }
            default         { 'not looked up yet -- the next run of the review job links it' }
        }
        $out.Add([pscustomobject][ordered]@{ reviewer = $r; reason = $why })
    }
    return @($out.ToArray())
}
