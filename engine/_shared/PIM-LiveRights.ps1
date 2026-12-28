<#
.SYNOPSIS
  Framework RIGHTS-1 + RIGHTS-1.8 -- every full update run reads what each of PIM's own identities REALLY holds and compares it with
  the approved list of this version (engine\_shared\PIM-RightsList.ps1).

.DESCRIPTION
  Read only, always. A missing right is named with who grants it (Invardia support, or a person at the customer); a right that is not
  on the list is reported and left alone. This step never grants, changes or removes anything. A right of an install-rg row held
  ABOVE the PIM resource group (subscription, management group, root) is held, but reported first as WIDER THAN APPROVED
  (RIGHTS-SCOPE-WIDER-1); like every extra, Invardia support removes it.

  What is read, as the updater, with the rights it already has:
    the identities       the user-assigned identities in PIM's own resource group with a name of the list (id-pim-<role>, or its old name)
    Azure roles          the role assignments of that identity at, above and below the resource group (one list per identity)
    Microsoft Graph      the app permissions of that identity; the Entra directory roles it is in
    engine's own report  ENGINE-OWN-ROLES-1: the engine's Entra roles as the engine itself read them (pim.Settings), used for the
                         engine only when the updater's Graph read cannot name them and the report is at most 48 h old
  What cannot be read is said ('not read'), never called missing. An optional part (a right with when = feature) is never missing here:
  this step does not know whether the customer uses it. SQL, Exchange and Key Vault data rights have their own checks.

  Result: one record per identity in the run record (UpdateState.setupFacts.liveRights) -> the setup steps 'live-rights-<role>' that
  Invardia and the setup page show (PIM-SetupSteps.ps1). PS 5.1 + 7, REST through the caller's seams, no modules.
  Tests: tests/Test-PimLiveRights.ps1.
#>

Set-StrictMode -Off
if (-not (Get-Command Get-PimApprovedRightsList -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-RightsList.ps1') }

function Get-PimLiveRightsPlacements { <# PURE. LITERAL. The identities that live in the install's own resource group; the others belong to Invardia's build or to a server. #> return @('install', 'install-own', 'install-shared') }

function Get-PimLiveRightsFirstLine { <# PURE. #> param([AllowNull()][object]$ErrorRecord) return (("$($ErrorRecord.Exception.Message)") -split "`n")[0] }
function Test-PimLiveRightsListPath { <# PURE. A Graph path of Read-PimLiveRights that answers a LIST (read with paging); GET only. #> param([AllowEmptyString()][string]$Path) return [bool]("$Path" -match '/(appRoleAssignments|transitiveMemberOf)$') }

function Test-PimLiveRightsScope {
    <#
      PURE. Does an assignment at -Held give what a row with the scope word -Listed asks for? At that scope, or above it (Azure hands a
      role down). install-rg / subscription / tenant-root are exact places; 'resource' = any single resource (the list names it in words).
    #>
    param([string]$Listed, [string]$Held, [string]$SubscriptionId, [string]$ResourceGroup, [string]$TenantId)
    $h = "$Held".Trim().TrimEnd('/').ToLowerInvariant()
    if ("$Held".Trim() -eq '/') { return $true }
    if (-not $h) { return $false }
    $sub = "/subscriptions/$SubscriptionId".ToLowerInvariant(); $rg = "$sub/resourcegroups/$ResourceGroup".ToLowerInvariant()
    $mg = ($h -like '/providers/microsoft.management/managementgroups/*')
    if ("$Listed" -eq 'tenant-root') { return ($mg -and "$TenantId".Trim() -and $h.EndsWith("/$("$TenantId".Trim().ToLowerInvariant())")) }
    if ($mg) { return $true }   # the list of this identity holds only what applies at, above or below PIM's group: a management group is above
    switch ("$Listed") {
        'subscription' { return ($h -eq $sub) }
        'install-rg'   { return ($h -eq $rg -or $h -eq $sub) }
        'resource'     { return ($h -eq $sub -or $h -eq $rg -or $h -match '^/subscriptions/[^/]+/resourcegroups/[^/]+/providers/') }
    }
    return $false
}

function Test-PimLiveRightsScopeWider {
    <#
      PURE. RIGHTS-SCOPE-WIDER-1 (security review 2026-12-23): an assignment that covers an 'install-rg' row only because it sits
      ABOVE the PIM resource group (the subscription, a management group, the root '/') gives MORE than the approved list allows.
      It still counts as held (the row is not missing), but it is never silently taken as the approved right: it is reported as
      wider than approved. The same for the other scope words (coordinator 2026-12-23):
        install-rg     held at the subscription, a management group or the root
        subscription   held at a management group or the root
        resource       held at a resource group, the subscription, a management group or the root (one resource is approved)
        tenant-root    never wider: the tenant root group is its approved place, matched exactly
      -Key: a row whose approved place is "each top scope the store defines" (key *@defined-scopes: subscription, management group
      or resource group) is never wider either.
    #>
    param([string]$Listed, [string]$Held, [string]$SubscriptionId, [string]$ResourceGroup, [string]$TenantId, [string]$Key = '')
    if ("$Listed" -notin @('install-rg', 'subscription', 'resource')) { return $false }
    if ("$Key" -like '*@defined-scopes') { return $false }
    if (-not (Test-PimLiveRightsScope -Listed $Listed -Held $Held -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId)) { return $false }
    $h = "$Held".Trim().TrimEnd('/').ToLowerInvariant()
    $sub = "/subscriptions/$SubscriptionId".ToLowerInvariant(); $rg = "$sub/resourcegroups/$ResourceGroup".ToLowerInvariant()
    switch ("$Listed") {
        'install-rg'   { return ($h -ne $rg) }
        'subscription' { return ($h -ne $sub) }
        'resource'     { return -not ($h -match '^/subscriptions/[^/]+/resourcegroups/[^/]+/providers/.+') }
    }
    return $false
}

function Get-PimLiveRightsRowName {
    <# PURE. A listed right in the words of the report. #>
    param([Parameter(Mandatory)][object]$Row)
    $note = "$($Row['scopeNote'])"; $cut = $note.IndexOfAny([char[]]@(';', '(')); if ($cut -gt 0) { $note = $note.Substring(0, $cut) }
    $where = switch ("$($Row['scope'])") { 'subscription' { ' at the subscription' } 'tenant-root' { ' at the tenant root' } 'install-rg' { ' at the PIM resource group' } 'resource' { ' at ' + $note.Trim() } default { '' } }
    return "$($Row['role'])$where"
}

function Compare-PimLiveRights {
    <#
      PURE. One identity against its approved rows.
        -Rights     the list's rows of this identity
        -Azure      @( @{ roleId; roleName; scope } ) as held, or $null = not read
        -Graph      @( @{ roleId; role; resourceAppId; resource } ) as held, or $null = not read
        -Directory  @( @{ roleId; role } ) as held, or $null = not read
      -> @{ state (ok | missing | unknown); missing[]; extra[]; unread[]; wider[]; widerText[] } -- names only. An always row that is
      not held = missing; a feature / kept row that is not held = nothing to say; held and on no row of any kind = extra.
      wider[] = the shared wider-rights shape (Invardia, SI / PIM / EPS alike): one row per right held above its approved place,
      EXACTLY @{ state = 'wider'; identity; role; heldScope; approvedScope } (Get-PimLiveRightsWiderFields); widerText[] = its words.
      RIGHTS-NO-GAPS-1 point 6 (3.1.109), in the same list: an Azure role that is on NO row of this identity = approvedScope $null
      (remove only; its words stay with the extras); an approved role held with another condition than its row (a row without one asks
      for none) = @{ state = 'wrong'; ...; approvedCondition }, its words in wrongText[]. A role that cannot be told from a row that
      names no role id (its name was not read) is never sent as "no approved row".
      -Identity: the identity's resource name id-pim-<role> (Invardia: ALWAYS the name, never a GUID alone; its fix tool resolves the
      principal from the name). No such name = no wire row (the detail still names it). -PrincipalId: the principal GUID, sent
      as the extra field principalId when it is one (Invardia compares it, never uses it).
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rights, [AllowNull()][object[]]$Azure, [AllowNull()][object[]]$Graph, [AllowNull()][object[]]$Directory,
          [string]$SubscriptionId = '', [string]$ResourceGroup = '', [string]$TenantId = '', [string]$Identity = '', [string]$PrincipalId = '',
          # RIGHTS-NO-GAPS-1 (3.1.103): the tenant root group's own assignments could not be read -- a tenant-root row that is not
          # seen is then 'not read', never 'missing' (a false missing is a gap too)
          [bool]$TenantRootUnread = $false,
          # the feature keys this install is READ to need now: their rows are judged like 'always' (a right that is needed is missing when it is not held)
          [string[]]$NeededFeatures = @())
    $miss = New-Object System.Collections.Generic.List[string]; $extra = New-Object System.Collections.Generic.List[string]; $unread = New-Object System.Collections.Generic.List[string]
    $wider = New-Object System.Collections.Generic.List[string]; $widerRows = New-Object System.Collections.Generic.List[object]
    $wrong = New-Object System.Collections.Generic.List[string]; $noPlace = New-Object System.Collections.Generic.List[string]
    $isRole = { param($row, $a) ("$($row['roleId'])" -and "$($row['roleId'])" -ieq "$($a.roleId)") -or (-not "$($row['roleId'])" -and (Test-PimRightsRoleNameMatch -Listed "$($row['role'])" -Held "$($a.roleName)")) }
    $cond = { param($t) ("$t" -replace '\s+', ' ').Trim() }
    # one wire row, when it can be built exactly (a role GUID, the identity's resource name); the same one once
    $wire = { param($state, $a, $approved, $approvedCondition)
        $rl = "$($a.roleId)".Trim().ToLowerInvariant(); $hs = $(if ("$($a.scope)".Trim().TrimEnd('/')) { "$($a.scope)".Trim().TrimEnd('/') } else { '/' })
        if (-not (Test-PimLiveRightsGuid $rl) -or -not (Test-PimLiveRightsIdentityName $Identity) -or @($widerRows | Where-Object { $_.state -eq $state -and $_.role -eq $rl -and $_.heldScope -ieq $hs }).Count) { return }
        $wObj = [ordered]@{ state = $state; identity = "$Identity"; role = $rl; heldScope = $hs; approvedScope = $approved }
        if ($state -eq 'wrong') { $wObj['approvedCondition'] = $approvedCondition }
        if (Test-PimLiveRightsGuid "$PrincipalId".Trim()) { $wObj['principalId'] = "$PrincipalId".Trim().ToLowerInvariant() }
        $widerRows.Add([pscustomobject]$wObj) }
    $isAz = { param($row, $a) (& $isRole $row $a) -and
        (Test-PimLiveRightsScope -Listed "$($row['scope'])" -Held "$($a.scope)" -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId) }
    $isGr = { param($row, $g) "$($row['roleId'])" -ieq "$($g.roleId)" -and "$($row['resourceAppId'])" -ieq "$($g.resourceAppId)" }
    $isDir = { param($row, $d) "$($row['roleId'])" -ieq "$($d.roleId)" }
    foreach ($k in @(@{ kinds = @('azure-rbac'); held = $Azure; same = $isAz; word = 'Azure roles' }, @{ kinds = @('graph-app-role', 'defender-app-role'); held = $Graph; same = $isGr; word = 'app permissions' }, @{ kinds = @('entra-directory-role'); held = $Directory; same = $isDir; word = 'Entra roles' })) {
        $rows = @($Rights | Where-Object { $_ -and "$($_['kind'])" -in $k.kinds })
        if ($null -eq $k.held) { if (@($rows | Where-Object { "$($_['when'])" -eq 'always' }).Count) { $unread.Add($k.word) }; continue }
        $held = @($k.held | Where-Object { $_ })
        foreach ($row in $rows) {
            if ("$($row['when'])" -ne 'always' -and -not ("$($row['when'])" -eq 'feature' -and "$($row['featureKey'])" -and $NeededFeatures -contains "$($row['featureKey'])")) { continue }
            if (@($held | Where-Object { & $k.same $row $_ }).Count) { continue }
            if ($TenantRootUnread -and $k.word -eq 'Azure roles' -and "$($row['scope'])" -eq 'tenant-root') { if (-not $unread.Contains('Azure roles at the tenant root')) { $unread.Add('Azure roles at the tenant root') }; continue }
            $miss.Add((Get-PimLiveRightsRowName -Row $row))
        }
        foreach ($h in $held) {
            $on = @($rows | Where-Object { & $k.same $_ $h })
            if ($on.Count) {
                $isWider = $false
                # RIGHTS-SCOPE-WIDER-1: held on its row(s) ONLY by sitting above the approved place = wider than approved (one row
                # it matches at its own place -- e.g. the engine's Reader at the tenant root group -- makes it not wider)
                if ($k.word -eq 'Azure roles' -and -not @($on | Where-Object { -not (Test-PimLiveRightsScopeWider -Listed "$($_['scope'])" -Held "$($h.scope)" -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId -Key "$($_['key'])") }).Count) {
                    $isWider = $true
                    # one held assignment wider than several rows of the same role is reported ONCE, against the WIDEST row it covers
                    # (the approved place nearest to where it is held): subscription before install-rg before one resource
                    $wRow = @($on | Sort-Object { switch ("$($_['scope'])") { 'subscription' { 0 } 'install-rg' { 1 } default { 2 } } })[0]
                    $apr = switch ("$($wRow['scope'])") { 'install-rg' { 'the PIM resource group only' } 'subscription' { 'the subscription only' } default { 'one resource only' } }
                    $wn = "$(if ("$($h.roleName)") { $h.roleName } else { "role $($h.roleId)" }) at $(if ("$($h.scope)".Trim() -eq '/') { 'the root' } elseif ("$($h.scope)" -match '^(?i)/subscriptions/[^/]+$') { 'the subscription' } elseif ("$($h.scope)" -match '(?i)/managementGroups/') { 'a management group' } else { ("$($h.scope)".TrimEnd('/') -split '/')[-1] }) (approved: $apr)"
                    # the WIRE row (Invardia, PIM 3.1.108): role = the role definition GUID (a name is never sent); heldScope and
                    # approvedScope = full ARM scope ids (Resolve-PimLiveRightsApprovedScope). A row that cannot be built exactly
                    # (no GUID, an approved resource that is not known here) is not sent; its words stay in the detail.
                    $wApr = Resolve-PimLiveRightsApprovedScope -Listed "$($wRow['scope'])" -RoleId "$($h.roleId)" -Held $held -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
                    # RIGHTS-WIDER-RESOURCE-ID-1: which resource is approved is not known here -- said, never guessed
                    if (-not $wApr -and -not $noPlace.Contains($wn)) { $noPlace.Add($wn) }
                    if (-not $wider.Contains($wn)) { $wider.Add($wn) }
                    if ($wApr) { & $wire 'wider' $h $wApr $null }
                }
                # RIGHTS-NO-GAPS-1 point 6, "wrong condition": no row it stands on asks for the condition it is held with
                if ($k.word -eq 'Azure roles' -and -not @($on | Where-Object { (& $cond $_['condition']) -ceq (& $cond $h.condition) }).Count) {
                    $cRow = $on[0]; $cWant = $(if ("$($cRow['condition'])".Trim()) { "$($cRow['condition'])".Trim() } else { $null })
                    $cn = "$(Get-PimLiveRightsRowName -Row $cRow) (approved: $(if ($cWant) { 'with another condition' } else { 'without a condition' }))"
                    if (-not $wrong.Contains($cn)) { $wrong.Add($cn) }
                    # held at its approved place = that place; held wider = the row's own place when it is known
                    $cApr = $(if ($isWider) { Resolve-PimLiveRightsApprovedScope -Listed "$($cRow['scope'])" -RoleId "$($h.roleId)" -Held $held -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } elseif ("$($h.scope)".Trim().TrimEnd('/')) { "$($h.scope)".Trim().TrimEnd('/') } else { '/' })
                    if ($cApr) { & $wire 'wrong' $h $cApr $cWant }
                }
                continue
            }
            $n = if ($k.word -eq 'Azure roles') { "$(if ("$($h.roleName)") { $h.roleName } else { "role $($h.roleId)" }) at $(if ("$($h.scope)" -match '^(?i)/subscriptions/[^/]+$') { 'the subscription' } elseif ("$($h.scope)" -match '(?i)/managementGroups/') { 'a management group' } else { ("$($h.scope)".TrimEnd('/') -split '/')[-1] })" } else { "$(if ("$($h.role)") { $h.role } else { "role $($h.roleId)" })$(if ("$($h.resource)" -and "$($h.resourceAppId)" -ne (Get-PimRightsListGraphResource).appId) { " ($($h.resource))" })" }
            if (-not $extra.Contains($n)) { $extra.Add($n) }
            # RIGHTS-NO-GAPS-1 point 6, "remove only": on NO row of this identity, at any place. A role of the list at another place
            # than approved has a row, so it is not this; a row without a role id can only be ruled out by the name.
            if ($k.word -eq 'Azure roles' -and -not @($rows | Where-Object { (& $isRole $_ $h) -or (-not "$($_['roleId'])" -and -not "$($h.roleName)".Trim()) }).Count) { & $wire 'wider' $h $null $null }
        }
    }
    $st = if ($miss.Count) { 'missing' } elseif ($unread.Count) { 'unknown' } else { 'ok' }
    # a wider-than-approved right is also an extra (this step reports extras and never removes one; Invardia support does)
    foreach ($w in $wider) { if (-not $extra.Contains($w)) { $extra.Add($w) } }
    return @{ state = $st; missing = @($miss.ToArray()); extra = @($extra.ToArray()); unread = @($unread.ToArray()); wider = @($widerRows.ToArray()); widerText = @($wider.ToArray()); wrongText = @($wrong.ToArray()); noPlace = @($noPlace.ToArray()) }
}

function Get-PimLiveRightsWiderFields {
    <# PURE. LITERAL. The shared shape of one wider-rights row (Invardia: SI, PIM and EPS report it the same way), in order. #>
    return @('state', 'identity', 'role', 'heldScope', 'approvedScope')
}

function Test-PimLiveRightsGuid { <# PURE. #> param([AllowEmptyString()][string]$Value) return [bool]("$Value" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') }
function Test-PimLiveRightsIdentityName { <# PURE. The wire's identity: a resource name id-pim-<role> (Invardia, PIM 3.1.108). #> param([AllowEmptyString()][string]$Value) return [bool]("$Value" -cmatch '^id-pim-[a-z0-9-]+$') }
function ConvertTo-PimLiveRightsWire {
    <# PURE. One row as it goes into the run record: exactly the wire's fields, a null kept as null; $null = not in the exact shape, not sent. #>
    param([AllowNull()][object]$Row)
    if (-not (Test-PimLiveRightsWiderRow -Row $Row)) { return $null }
    $o = [ordered]@{}; foreach ($p in $Row.PSObject.Properties) { $o[$p.Name] = $(if ($null -eq $p.Value) { $null } else { "$($p.Value)" }) }
    return $o
}
function Get-PimLiveRightsWiderOptionalFields { <# PURE. LITERAL. Sent after the five when known; compared by Invardia, never used. #> return @('principalId') }

function Resolve-PimLiveRightsApprovedScope {
    <#
      PURE. The approved row's scope word as a full ARM scope id for THIS install (Invardia wire, PIM 3.1.108):
        subscription -> /subscriptions/<sub>; install-rg -> /subscriptions/<sub>/resourceGroups/<rg>; tenant-root -> '/';
        resource     -> the resource id where this identity holds the SAME role on one resource (the approved place as held);
                        none held there = '' (not known here: no wire row, the detail still names it).
    #>
    param([string]$Listed, [string]$RoleId, [AllowEmptyCollection()][object[]]$Held = @(), [string]$SubscriptionId, [string]$ResourceGroup)
    switch ("$Listed") {
        'subscription' { return "/subscriptions/$SubscriptionId" }
        'install-rg'   { return "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup" }
        'tenant-root'  { return '/' }
        'resource'     {
            $r = @($Held | Where-Object { $_ -and "$($_.roleId)" -ieq "$RoleId" -and "$($_.scope)".Trim() -match '^(?i)/subscriptions/[^/]+/resourceGroups/[^/]+/providers/.+' })[0]
            if ($r) { return "$($r.scope)".Trim().TrimEnd('/') }
            return ''
        }
    }
    return ''
}

function Test-PimLiveRightsWiderRow {
    <#
      PURE. Is one wider row EXACTLY the wire (Invardia, PIM 3.1.108)? The five fields, optionally followed by principalId, and no
      other; state 'wider'; role a role definition GUID (a role NAME is refused); identity the resource name id-pim-<role> (a GUID
      alone or a rights-list key is refused: identity-unknown); principalId a GUID when present; heldScope / approvedScope full
      ARM scope ids (start with '/'), approvedScope $null = no approved row (remove only). State 'wrong' (another condition than
      approved) is the same row with approvedCondition after approvedScope: the approved text, $null = none.
    #>
    param([AllowNull()][object]$Row)
    if ($null -eq $Row) { return $false }
    $names = if ($Row -is [System.Collections.IDictionary]) { @($Row.Keys | ForEach-Object { "$_" }) } else { @($Row.PSObject.Properties.Name) }
    $g0 = { param($n) if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $Row.$n } }
    $isWrong = ("$(& $g0 'state')" -ceq 'wrong')
    $req = (@(Get-PimLiveRightsWiderFields) + @(if ($isWrong) { 'approvedCondition' })) -join ',' ; $opt = $req + ',' + ((Get-PimLiveRightsWiderOptionalFields) -join ',')
    if (($names -join ',') -cne $req -and ($names -join ',') -cne $opt) { return $false }
    $g = { param($n) if ($Row -is [System.Collections.IDictionary]) { "$($Row[$n])" } else { "$($Row.$n)" } }
    if ((& $g 'state') -cnotin @('wider', 'wrong')) { return $false }
    if (-not (Test-PimLiveRightsGuid (& $g 'role'))) { return $false }
    $id = & $g 'identity'
    if (-not (Test-PimLiveRightsIdentityName $id)) { return $false }
    if ($names -contains 'principalId' -and -not (Test-PimLiveRightsGuid (& $g 'principalId'))) { return $false }
    $scopes = @((& $g 'heldScope')) + @(if ($isWrong -or $null -ne (& $g0 'approvedScope')) { (& $g 'approvedScope') })
    if ($isWrong -and $null -ne (& $g0 'approvedCondition') -and (-not (& $g 'approvedCondition').Trim() -or (& $g 'approvedCondition').Length -gt 4000)) { return $false }
    foreach ($s in $scopes) { if (-not "$s".StartsWith('/') -or "$s" -match '\s') { return $false } }
    return $true
}

function Get-PimLiveRightsDetail {
    <# PURE. The step's words (framework RIGHTS-1.8): what is missing first, then what was not read, then what is held beyond the list. #>
    param([Parameter(Mandatory)][hashtable]$Result)
    $p = New-Object System.Collections.Generic.List[string]
    # RIGHTS-SCOPE-WIDER-1: a right held wider than approved is named first, apart from the plain extras
    if (@($Result.widerText).Count) { $p.Add("WIDER THAN APPROVED (reported; Invardia support removes it): $(@($Result.widerText) -join ', ')$(if (@($Result['noPlace'] | Where-Object { $_ }).Count) { " (approved place not recorded for $(@($Result['noPlace']).Count))" })") }
    if (@($Result['wrongText'] | Where-Object { $_ }).Count) { $p.Add("HELD WITH ANOTHER CONDITION THAN APPROVED (reported only): $(@($Result['wrongText']) -join ', ')") }
    if (@($Result.missing).Count) { $p.Add("missing (Invardia support grants it): $(@($Result.missing) -join ', ')") }
    # ENGINE-OWN-ROLES-1 (3.1.108): a part that was not read carries its short reason when one is known (unreadWhy; fixed words,
    # never a name or an object id), so Invardia sees WHY it is unknown, not only that it is
    $uw = $Result['unreadWhy']
    if (@($Result.unread).Count) { $p.Add("not read: $(@(@($Result.unread) | ForEach-Object { if ($uw -is [System.Collections.IDictionary] -and "$($uw[$_])".Trim()) { "$_ ($("$($uw[$_])".Trim()))" } else { "$_" } }) -join ', ')") }
    if (-not @($Result.missing).Count -and -not @($Result.unread).Count) { $p.Add('holds every right of the approved list') }
    $plain = @(@($Result.extra) | Where-Object { @($Result.widerText) -notcontains $_ })
    if ($plain.Count) { $p.Add("also holds (reported only): $($plain -join ', ')") }
    return ($p.ToArray() -join '; ')
}

function Get-PimLiveRightsEngineReportSettingName {
    <# PURE. LITERAL. ENGINE-OWN-ROLES-1: the pim.Settings key the engine writes its own Entra roles to (engine/_shared/
       PIM-EngineDirectoryFacts.ps1 Get-PimEngineOwnDirectoryRolesSettingName defines the same name; a test holds them equal). #>
    return 'EngineOwnDirectoryRoles'
}
function Get-PimLiveRightsEngineReportMaxAgeHours { <# PURE. LITERAL. An engine report older than this is not used. #> return 48 }

function Resolve-PimLiveRightsEngineReport {
    <#
      PURE. ENGINE-OWN-ROLES-1 (3.1.108; a customer's updater log: "rights of id-pim-engine: not read: Entra roles (Entra roles: the
      Entra roles came back without their ids)", read fine earlier the same morning). The updater holds only GroupMember.Read.All +
      Application.Read.All, so Graph may answer the engine's transitiveMemberOf with limited data. The engine (Directory.Read.All)
      reads its OWN directory roles on its tenant-cache run and writes them to pim.Settings (no new right). This judges that stored
      record for ONE principal:
        -Value        the stored value (JSON text or an object); -PrincipalId the engine identity's principal as the updater read it
      -> @{ ok; roles = @( @{ roleId; role } ); readUtc; reason }. ok $false = not used (reason: fixed words, no name, no id):
        absent                                   -> 'the engine has not reported its own roles yet'
        older than -MaxAgeHours                  -> 'the engine's own report is older than <n> h'
        anything malformed (not JSON, not an object, another principal, no or a bad readUtc, a readUtc in the future, the role
        list missing / not a list / an entry that is no GUID) -> 'the engine's own report is not usable'
    #>
    param([AllowNull()][object]$Value, [AllowEmptyString()][string]$PrincipalId, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeHours = (Get-PimLiveRightsEngineReportMaxAgeHours))
    $bad = "the engine's own report is not usable"
    $no = { param($r) @{ ok = $false; roles = @(); readUtc = ''; reason = $r } }
    if ($null -eq $Value -or ($Value -is [string] -and -not "$Value".Trim())) { return (& $no 'the engine has not reported its own roles yet') }
    $v = $Value
    if ($v -is [string]) { try { $v = ConvertFrom-Json -InputObject $v -ErrorAction Stop } catch { return (& $no $bad) } }
    if ($null -eq $v -or $v -is [string] -or $v -is [System.ValueType] -or ($v -is [System.Collections.IList])) { return (& $no $bad) }
    # the unary comma keeps a list a list: a scriptblock's output is unrolled, so a one-role list came back as a bare text and an
    # empty one as $null -- every valid report was "not usable" (runner red at 8f2cf152af, E1)
    $f = { param($n) if ($v -is [System.Collections.IDictionary]) { , $v[$n] } elseif ($v.PSObject.Properties[$n]) { , $v.PSObject.Properties[$n].Value } else { $null } }
    # only for the principal that wrote it: a record of another identity is never taken
    $oid = "$(& $f 'objectId')".Trim(); $pid0 = "$PrincipalId".Trim()
    if (-not $oid -or -not $pid0 -or $oid -ine $pid0) { return (& $no $bad) }
    $ru = & $f 'readUtc'; $read = $null
    try {
        if ($ru -is [datetimeoffset]) { $read = $ru.UtcDateTime }
        elseif ($ru -is [datetime]) { $read = $(if ($ru.Kind -eq [DateTimeKind]::Local) { $ru.ToUniversalTime() } else { [datetime]::SpecifyKind($ru, [DateTimeKind]::Utc) }) }
        elseif ("$ru".Trim()) { $read = [datetimeoffset]::Parse("$ru".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime }
    } catch { $read = $null }
    if ($null -eq $read) { return (& $no $bad) }
    $now = $(if ($NowUtc.Kind -eq [DateTimeKind]::Local) { $NowUtc.ToUniversalTime() } else { [datetime]::SpecifyKind($NowUtc, [DateTimeKind]::Utc) })
    $age = $now - $read
    if ($age.TotalMinutes -lt -10) { return (& $no $bad) }
    $ids = & $f 'roleTemplateIds'
    if ($null -eq $ids -or $ids -is [string] -or -not ($ids -is [System.Collections.IList])) { return (& $no $bad) }
    $names = & $f 'roleNames'
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($i in @($ids)) {
        if (-not (Test-PimLiveRightsGuid "$i".Trim())) { return (& $no $bad) }
        $g = "$i".Trim().ToLowerInvariant()
        $nm = ''
        if ($names -is [System.Collections.IDictionary]) { $nm = "$($names[$g])" } elseif ($null -ne $names -and $names.PSObject.Properties[$g]) { $nm = "$($names.PSObject.Properties[$g].Value)" }
        if (-not @($out | Where-Object { $_.roleId -eq $g }).Count) { $out.Add([pscustomobject]@{ roleId = $g; role = $nm.Trim() }) }
    }
    if ($age.TotalHours -gt $MaxAgeHours) { return (& $no "the engine's own report is older than $MaxAgeHours h") }
    return @{ ok = $true; roles = @($out.ToArray()); readUtc = $read.ToString('yyyy-MM-ddTHH:mm:ssZ'); reason = '' }
}

function Read-PimLiveRights {
    <#
      The whole read for one install, GET only. -Arm { param($method, $path, $apiVersion) -> the items } ; -Graph { param($path) -> the
      answer (a list is read to its end) }. -> @{ read; error; identities = @( @{ role; name; state; detail; missing; extra } ) }.
      Never throws: an identity whose read fails is 'unknown' with the reason; the group's identities cannot be listed = read $false.
      -EngineOwnRoles (ENGINE-OWN-ROLES-1): the engine's own stored report of its Entra roles (pim.Settings, raw). Used for the
      ENGINE identity only, and only when the updater's own Graph read could not name the roles (no ids, or the read failed) and
      the report is fresh (Resolve-PimLiveRightsEngineReport); otherwise 'not read' as before, with the reason in the detail.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '', [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph,
          [AllowNull()][object]$EngineOwnRoles = $null, [datetime]$NowUtc = [datetime]::UtcNow, [string[]]$NeededFeatures = @())
    $o = @{ read = $false; error = ''; identities = @() }
    try {
        $ver = [regex]::Match("$Version", '^\d+\.\d+\.\d+').Value
        $list = Get-PimApprovedRightsList -Version $ver
        $place = @{}; foreach ($c in @(Get-PimRightsIdentityCatalog)) { $place["$($c.role)"] = "$($c.placement)" }
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        # BUG-LIVE-RIGHTS-TENANT-1 (3.1.104): the updater job carries no PIM_TenantId, so every 3.1.103 install read the tenant-root
        # row as 'the tenant id is not known' (unknown). No tenant id given = the subscription's own tenantId, read ONCE through the
        # same ARM reader (GET only). Not readable or not a GUID = stays unknown, exactly as before; never a guess.
        if (-not "$TenantId".Trim()) {
            try { $TenantId = "$(@(& $Arm 'GET' "/subscriptions/$SubscriptionId" '2022-12-01' | Where-Object { $_ })[0].tenantId)".Trim() } catch { $TenantId = '' }
            if ("$TenantId" -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $TenantId = '' }
        }
        $uai = @(& $Arm 'GET' "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities" '2023-01-31' | Where-Object { $_ })
        $names = @{}   # role definition names, read once
        $gSp = $null; $gErr = ''
        $gapp = (Get-PimRightsListGraphResource).appId
        try { $gSp = & $Graph "servicePrincipals(appId='$gapp')?`$select=id,displayName,appRoles" } catch { $gErr = Get-PimLiveRightsFirstLine $_ }
        $gRoles = @{}; foreach ($r in @($gSp.appRoles)) { if ($r) { $gRoles["$($r.id)".ToLowerInvariant()] = "$($r.value)" } }
        $out = [System.Collections.Generic.List[object]]::new()
        foreach ($id in @($list['identities'])) {
            if ($place["$($id['role'])"] -notin (Get-PimLiveRightsPlacements)) { continue }
            $want = @(@($id['name']) + @($id['oldNames']) | Where-Object { "$_" })
            $me = @($uai | Where-Object { $want -icontains "$($_.name)" })[0]
            if (-not $me) { continue }   # not at this install under its name: the setup step 'identity-names' says so
            $principal = "$($me.properties.principalId)".Trim(); $why = New-Object System.Collections.Generic.List[string]
            $az = $null; $gr = $null; $dir = $null; $rootUnread = $false; $dirWhy = ''
            if (-not $principal) { $why.Add('the identity names no principal') }
            else {
                try {
                    $az = @(foreach ($a in @(& $Arm 'GET' "$rg/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '$principal'" '2022-04-01' | Where-Object { $_ })) {
                        $rid = ("$($a.properties.roleDefinitionId)".TrimEnd('/') -split '/')[-1].ToLowerInvariant()
                        if (-not $names.ContainsKey($rid)) { $names[$rid] = ''; try { $names[$rid] = "$(@(& $Arm 'GET' "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/$rid" '2022-04-01')[0].properties.roleName)" } catch { $names[$rid] = '' } }
                        [pscustomobject]@{ roleId = $rid; roleName = $names[$rid]; scope = "$($a.properties.scope)"; condition = "$($a.properties.condition)" } })
                } catch { $az = $null; $why.Add("Azure: $(Get-PimLiveRightsFirstLine $_)") }
                # RIGHTS-NO-GAPS-1 (3.1.103, Invardia's rights run 2026-12-19: the engine's Reader at the tenant root was reported
                # MISSING at 14 installs although it is held, assigned at the tenant-root management group). The resource group's
                # list is not taken as the last word for a tenant-root row: the tenant root group's OWN assignments of this principal
                # are read too (GET only). Held there = held for every subscription below it. Refused / failed = 'not read', never missing.
                $needRoot = @(@($id['rights']) | Where-Object { $_ -and "$($_['kind'])" -eq 'azure-rbac' -and "$($_['scope'])" -eq 'tenant-root' -and "$($_['when'])" -eq 'always' }).Count -gt 0
                if ($null -ne $az -and $needRoot) {
                    $tid = "$TenantId".Trim().ToLowerInvariant()
                    $rootSeen = @($az | Where-Object { $tid -and "$($_.scope)".TrimEnd('/').ToLowerInvariant() -eq "/providers/microsoft.management/managementgroups/$tid" }).Count -gt 0
                    if (-not $tid) { $rootUnread = $true; $why.Add('Azure at the tenant root: the tenant id is not known') }
                    elseif (-not $rootSeen) {
                        try {
                            $mgAz = @(foreach ($a in @(& $Arm 'GET' "/providers/Microsoft.Management/managementGroups/$tid/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '$principal'" '2022-04-01' | Where-Object { $_ })) {
                                $rid = ("$($a.properties.roleDefinitionId)".TrimEnd('/') -split '/')[-1].ToLowerInvariant()
                                if (-not $names.ContainsKey($rid)) { $names[$rid] = ''; try { $names[$rid] = "$(@(& $Arm 'GET' "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/$rid" '2022-04-01')[0].properties.roleName)" } catch { $names[$rid] = '' } }
                                [pscustomobject]@{ roleId = $rid; roleName = $names[$rid]; scope = "$($a.properties.scope)"; condition = "$($a.properties.condition)" } })
                            # only what is AT or ABOVE the tenant root applies to this install (an assignment below it, at another
                            # subscription, gives nothing here); never twice
                            foreach ($m in $mgAz) {
                                $ms = "$($m.scope)".TrimEnd('/').ToLowerInvariant()
                                if ($ms -ne "/providers/microsoft.management/managementgroups/$tid" -and $ms -ne '') { continue }
                                if (-not @($az | Where-Object { "$($_.roleId)" -eq "$($m.roleId)" -and "$($_.scope)".TrimEnd('/').ToLowerInvariant() -eq $ms }).Count) { $az = @($az) + @($m) }
                            }
                        } catch { $rootUnread = $true; $why.Add("Azure at the tenant root: $(Get-PimLiveRightsFirstLine $_)") }
                    }
                }
                if ($gErr) { $why.Add("Graph: $gErr"); $dirWhy = "the updater's Graph read failed" }
                else {
                    try { $gr = @(foreach ($a in @(& $Graph "servicePrincipals/$principal/appRoleAssignments" | Where-Object { $_ })) {
                            $isG = ("$($a.resourceId)" -ieq "$($gSp.id)")
                            [pscustomobject]@{ roleId = "$($a.appRoleId)".ToLowerInvariant(); role = $(if ($isG) { $gRoles["$($a.appRoleId)".ToLowerInvariant()] } else { '' }); resourceAppId = $(if ($isG) { $gapp } else { "$($a.resourceId)" }); resource = "$($a.resourceDisplayName)" } })
                    } catch { $gr = $null; $why.Add("Graph: $(Get-PimLiveRightsFirstLine $_)") }
                    try {
                        $dr = @(& $Graph "servicePrincipals/$principal/transitiveMemberOf" | Where-Object { $_ -and "$($_.'@odata.type')" -eq '#microsoft.graph.directoryRole' })
                        # an answer without the role's own id says only "some role": that is not a read
                        if (@($dr | Where-Object { -not "$($_.roleTemplateId)".Trim() }).Count) { $dirWhy = "the updater's Graph read sent the roles without their ids"; throw 'the Entra roles came back without their ids' }
                        $dir = @($dr | ForEach-Object { [pscustomobject]@{ roleId = "$($_.roleTemplateId)".ToLowerInvariant(); role = "$($_.displayName)" } })
                    } catch { $dir = $null; if (-not $dirWhy) { $dirWhy = "the updater's Graph read failed" }; $why.Add("Entra roles: $(Get-PimLiveRightsFirstLine $_)") }
                }
                # ENGINE-OWN-ROLES-1 (3.1.108): the updater could not name the engine's Entra roles -> the engine's OWN report of them
                # (pim.Settings, written by its tenant-cache job with its Directory.Read.All), for the ENGINE identity only, fresh only.
                # A Graph answer WITH ids is always the source; the report never replaces it.
                if ($null -eq $dir -and "$($id['role'])" -eq 'engine') {
                    $eo = Resolve-PimLiveRightsEngineReport -Value $EngineOwnRoles -PrincipalId $principal -NowUtc $NowUtc
                    if ($eo.ok) { $dir = @($eo.roles); $why.Add("Entra roles: from the engine's own report of $($eo.readUtc) ($dirWhy)") }
                    else { $dirWhy = "$dirWhy; $($eo.reason)" }
                }
            }
            $c = Compare-PimLiveRights -Rights @($id['rights']) -Azure $az -Graph $gr -Directory $dir -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId -Identity "$($me.name)" -PrincipalId $principal -TenantRootUnread $rootUnread -NeededFeatures $NeededFeatures
            if ($null -eq $dir -and "$dirWhy".Trim() -and @($c.unread) -contains 'Entra roles') { $c['unreadWhy'] = @{ 'Entra roles' = "$dirWhy".Trim().TrimStart(';').Trim() } }
            $out.Add([pscustomobject][ordered]@{ role = "$($id['role'])"; name = "$($me.name)"; state = $c.state; detail = (Get-PimLiveRightsDetail -Result $c); missing = @($c.missing); extra = @($c.extra); wider = @($c.wider); why = ($why.ToArray() -join '; ') })
        }
        $o.identities = @($out.ToArray()); $o.read = $true
    } catch { $o.error = Get-PimLiveRightsFirstLine $_ }
    return $o
}
