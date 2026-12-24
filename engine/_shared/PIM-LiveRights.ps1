<#
.SYNOPSIS
  Framework RIGHTS-1 + RIGHTS-1.8 -- every full update run reads what each of PIM's own identities REALLY holds and compares it with
  the approved list of this version (engine\_shared\PIM-RightsList.ps1).

.DESCRIPTION
  Read only, always. A missing right is named with who grants it (Invardia support, or a person at the customer); a right that is not
  on the list is reported and left alone. This step never grants, changes or removes anything.

  What is read, as the updater, with the rights it already has:
    the identities       the user-assigned identities in PIM's own resource group with a name of the list (id-pim-<role>, or its old name)
    Azure roles          the role assignments of that identity at, above and below the resource group (one list per identity)
    Microsoft Graph      the app permissions of that identity; the Entra directory roles it is in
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
      -> @{ state (ok | missing | unknown); missing[]; extra[]; unread[] } -- names only. An always row that is not held = missing; a
      feature / kept row that is not held = nothing to say; held and on no row of any kind = extra.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rights, [AllowNull()][object[]]$Azure, [AllowNull()][object[]]$Graph, [AllowNull()][object[]]$Directory,
          [string]$SubscriptionId = '', [string]$ResourceGroup = '', [string]$TenantId = '',
          # RIGHTS-NO-GAPS-1 (3.1.103): the tenant root group's own assignments could not be read -- a tenant-root row that is not
          # seen is then 'not read', never 'missing' (a false missing is a gap too)
          [bool]$TenantRootUnread = $false)
    $miss = New-Object System.Collections.Generic.List[string]; $extra = New-Object System.Collections.Generic.List[string]; $unread = New-Object System.Collections.Generic.List[string]
    $isAz = { param($row, $a) (("$($row['roleId'])" -and "$($row['roleId'])" -ieq "$($a.roleId)") -or (-not "$($row['roleId'])" -and (Test-PimRightsRoleNameMatch -Listed "$($row['role'])" -Held "$($a.roleName)"))) -and
        (Test-PimLiveRightsScope -Listed "$($row['scope'])" -Held "$($a.scope)" -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId) }
    $isGr = { param($row, $g) "$($row['roleId'])" -ieq "$($g.roleId)" -and "$($row['resourceAppId'])" -ieq "$($g.resourceAppId)" }
    $isDir = { param($row, $d) "$($row['roleId'])" -ieq "$($d.roleId)" }
    foreach ($k in @(@{ kinds = @('azure-rbac'); held = $Azure; same = $isAz; word = 'Azure roles' }, @{ kinds = @('graph-app-role', 'defender-app-role'); held = $Graph; same = $isGr; word = 'app permissions' }, @{ kinds = @('entra-directory-role'); held = $Directory; same = $isDir; word = 'Entra roles' })) {
        $rows = @($Rights | Where-Object { $_ -and "$($_['kind'])" -in $k.kinds })
        if ($null -eq $k.held) { if (@($rows | Where-Object { "$($_['when'])" -eq 'always' }).Count) { $unread.Add($k.word) }; continue }
        $held = @($k.held | Where-Object { $_ })
        foreach ($row in $rows) {
            if ("$($row['when'])" -ne 'always') { continue }
            if (@($held | Where-Object { & $k.same $row $_ }).Count) { continue }
            if ($TenantRootUnread -and $k.word -eq 'Azure roles' -and "$($row['scope'])" -eq 'tenant-root') { if (-not $unread.Contains('Azure roles at the tenant root')) { $unread.Add('Azure roles at the tenant root') }; continue }
            $miss.Add((Get-PimLiveRightsRowName -Row $row))
        }
        foreach ($h in $held) {
            if (@($rows | Where-Object { & $k.same $_ $h }).Count) { continue }
            $n = if ($k.word -eq 'Azure roles') { "$(if ("$($h.roleName)") { $h.roleName } else { "role $($h.roleId)" }) at $(if ("$($h.scope)" -match '^(?i)/subscriptions/[^/]+$') { 'the subscription' } elseif ("$($h.scope)" -match '(?i)/managementGroups/') { 'a management group' } else { ("$($h.scope)".TrimEnd('/') -split '/')[-1] })" } else { "$(if ("$($h.role)") { $h.role } else { "role $($h.roleId)" })$(if ("$($h.resource)" -and "$($h.resourceAppId)" -ne (Get-PimRightsListGraphResource).appId) { " ($($h.resource))" })" }
            if (-not $extra.Contains($n)) { $extra.Add($n) }
        }
    }
    $st = if ($miss.Count) { 'missing' } elseif ($unread.Count) { 'unknown' } else { 'ok' }
    return @{ state = $st; missing = @($miss.ToArray()); extra = @($extra.ToArray()); unread = @($unread.ToArray()) }
}

function Get-PimLiveRightsDetail {
    <# PURE. The step's words (framework RIGHTS-1.8): what is missing first, then what was not read, then what is held beyond the list. #>
    param([Parameter(Mandatory)][hashtable]$Result)
    $p = New-Object System.Collections.Generic.List[string]
    if (@($Result.missing).Count) { $p.Add("missing (Invardia support grants it): $(@($Result.missing) -join ', ')") }
    if (@($Result.unread).Count) { $p.Add("not read: $(@($Result.unread) -join ', ')") }
    if (-not $p.Count) { $p.Add('holds every right of the approved list') }
    if (@($Result.extra).Count) { $p.Add("also holds (reported only): $(@($Result.extra) -join ', ')") }
    return ($p.ToArray() -join '; ')
}

function Read-PimLiveRights {
    <#
      The whole read for one install, GET only. -Arm { param($method, $path, $apiVersion) -> the items } ; -Graph { param($path) -> the
      answer (a list is read to its end) }. -> @{ read; error; identities = @( @{ role; name; state; detail; missing; extra } ) }.
      Never throws: an identity whose read fails is 'unknown' with the reason; the group's identities cannot be listed = read $false.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '', [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph)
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
            $az = $null; $gr = $null; $dir = $null; $rootUnread = $false
            if (-not $principal) { $why.Add('the identity names no principal') }
            else {
                try {
                    $az = @(foreach ($a in @(& $Arm 'GET' "$rg/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '$principal'" '2022-04-01' | Where-Object { $_ })) {
                        $rid = ("$($a.properties.roleDefinitionId)".TrimEnd('/') -split '/')[-1].ToLowerInvariant()
                        if (-not $names.ContainsKey($rid)) { $names[$rid] = ''; try { $names[$rid] = "$(@(& $Arm 'GET' "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/$rid" '2022-04-01')[0].properties.roleName)" } catch { $names[$rid] = '' } }
                        [pscustomobject]@{ roleId = $rid; roleName = $names[$rid]; scope = "$($a.properties.scope)" } })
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
                                [pscustomobject]@{ roleId = $rid; roleName = $names[$rid]; scope = "$($a.properties.scope)" } })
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
                if ($gErr) { $why.Add("Graph: $gErr") }
                else {
                    try { $gr = @(foreach ($a in @(& $Graph "servicePrincipals/$principal/appRoleAssignments" | Where-Object { $_ })) {
                            $isG = ("$($a.resourceId)" -ieq "$($gSp.id)")
                            [pscustomobject]@{ roleId = "$($a.appRoleId)".ToLowerInvariant(); role = $(if ($isG) { $gRoles["$($a.appRoleId)".ToLowerInvariant()] } else { '' }); resourceAppId = $(if ($isG) { $gapp } else { "$($a.resourceId)" }); resource = "$($a.resourceDisplayName)" } })
                    } catch { $gr = $null; $why.Add("Graph: $(Get-PimLiveRightsFirstLine $_)") }
                    try {
                        $dr = @(& $Graph "servicePrincipals/$principal/transitiveMemberOf" | Where-Object { $_ -and "$($_.'@odata.type')" -eq '#microsoft.graph.directoryRole' })
                        # an answer without the role's own id says only "some role": that is not a read
                        if (@($dr | Where-Object { -not "$($_.roleTemplateId)".Trim() }).Count) { throw 'the Entra roles came back without their ids' }
                        $dir = @($dr | ForEach-Object { [pscustomobject]@{ roleId = "$($_.roleTemplateId)".ToLowerInvariant(); role = "$($_.displayName)" } })
                    } catch { $dir = $null; $why.Add("Entra roles: $(Get-PimLiveRightsFirstLine $_)") }
                }
            }
            $c = Compare-PimLiveRights -Rights @($id['rights']) -Azure $az -Graph $gr -Directory $dir -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId -TenantRootUnread $rootUnread
            $out.Add([pscustomobject][ordered]@{ role = "$($id['role'])"; name = "$($me.name)"; state = $c.state; detail = (Get-PimLiveRightsDetail -Result $c); missing = @($c.missing); extra = @($c.extra); why = ($why.ToArray() -join '; ') })
        }
        $o.identities = @($out.ToArray()); $o.read = $true
    } catch { $o.error = Get-PimLiveRightsFirstLine $_ }
    return $o
}
