<#
.SYNOPSIS
    AZ-PIM-ONLY-1 (ENTRA-PIM-NEW-2026-12 feature 4, owner 2026-12-19, PIM 3.1.104): is an Azure subscription in Microsoft's "PIM-only mode",
    and would it block a role assignment PIM Manager itself makes? READ ONLY: PIM never sets, changes or removes the policy.

.DESCRIPTION
    PIM-only mode (preview) is an Azure Policy assignment of ONE built-in definition (read at a test tenant 2026-12-19, version 1.0.0):
      25237d14-4a47-4cb6-bc7c-8bbdd4671f31  "Azure role assignment management should be restricted to Microsoft Entra Privileged
      Identity Management"; parameters effect (Audit | Deny | Disabled, DEFAULT Deny), excludedPrincipals, exemptRequestorTypes
      (user | app), exemptRoleIds, exemptAssigneeTypes.
    It looks at a plain role assignment only. What PIM Manager writes through Microsoft's PIM API is made by Microsoft's PIM service, which
    the policy lets through (its rule excepts that service's app id; not yet proven live with Deny set).
    NEVER A GUESS: a list that could not be read, or a policy that comes through an initiative, is 'unknown' with its reason.
    PS 5.1 + 7; no module. The only Azure reads go through the caller's GET reader (Read-PimAzPimOnlyStates -Arm).
#>
$script:PimAzPimOnlyLoaded = $true   # a statement before the first function: without one, Get-Help takes the text above as that function's help

function Get-PimAzPimOnlyDefinitionId { <# PURE. LITERAL. #> return '25237d14-4a47-4cb6-bc7c-8bbdd4671f31' }

function Get-PimAzPimOnlyParameter {
    <# PURE. One parameter of a policy assignment: its value(s), or -Default when the assignment does not set it. #>
    param([AllowNull()][object]$Assignment, [Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Default = $null)
    $p = $(if ($Assignment -and $Assignment.properties) { $Assignment.properties.parameters })
    $x = $(if ($null -eq $p) { $null } elseif ($p -is [System.Collections.IDictionary]) { $p[$Name] } else { $p.$Name })
    if ($null -eq $x -or $null -eq $x.value) { return $Default }
    return $x.value
}

function Get-PimAzPimOnlyState {
    <#
      PURE. One subscription: -Assignments = its policy assignments that apply there (atScope, so also those of a management group);
      $null = they could not be read. -InitiativeIds: initiatives known to hold the definition. -Exemptions: its policy exemptions.
      -> { subscriptionId; mode off | audit | deny | unknown; why; assignments[]; excludedPrincipals[]; exemptRequestorTypes[];
           exemptRoleIds[]; exemptAssigneeTypes[] } -- the exceptions are those of the strongest assignment (deny over audit).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [AllowNull()][object[]]$Assignments, [AllowEmptyCollection()][string[]]$InitiativeIds = @(),
          [AllowEmptyCollection()][object[]]$Exemptions = @(), [datetime]$NowUtc = [datetime]::UtcNow,
          [AllowEmptyCollection()][string[]]$UnreadInitiativeIds = @(),   # initiatives assigned here whose content could not be read
          [string]$ReadScope = '',   # where the list was read (atScope): the subscription, or a defined resource group in it
          [string]$ReadError = '',   # why the list could not be read (the first line of the error), kept in the reason for support
          [switch]$ExemptionsNotRead,   # the policy exemptions could not be read: NOT "no exemptions" (self-review 3.1.103 point 7)
          [string]$ExemptionsError = '',
          # review 3.1.103 D4: initiative id -> the policyDefinitionReferenceId(s) of the PIM-only definition in it (as read)
          [hashtable]$InitiativeRefIds = @{})
    $o = [ordered]@{ subscriptionId = $SubscriptionId; mode = 'off'; why = ''; assignments = @(); excludedPrincipals = @(); exemptRequestorTypes = @(); exemptRoleIds = @(); exemptAssigneeTypes = @(); exemptionsRead = (-not $ExemptionsNotRead) }
    if ($null -eq $Assignments) { $o.exemptionsRead = $false; $o.mode = 'unknown'; $o.why = 'the policy assignments of this subscription could not be read' + $(if ("$ReadError".Trim()) { " ($("$ReadError".Trim()))" } else { '' }); return [pscustomobject]$o }
    $sp = "/subscriptions/$SubscriptionId".ToLowerInvariant(); $def = Get-PimAzPimOnlyDefinitionId
    $rs = $(if ("$ReadScope".Trim()) { "$ReadScope".Trim().TrimEnd('/').ToLowerInvariant() } else { $sp })
    $sets = @($InitiativeIds | ForEach-Object { "$_".ToLowerInvariant() })
    # review 3.1.103 D4: an exemption that lasts, with the parts of an initiative it names (policyDefinitionReferenceIds; none = all)
    $free = @(foreach ($e in @($Exemptions | Where-Object { $_ -and $_.properties })) {
        $v = $e.properties.expiresOn; $end = $null; $d = [datetimeoffset]::MinValue
        if ($v -is [datetime]) { $end = $v.ToUniversalTime() } elseif ([datetimeoffset]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $end = $d.UtcDateTime }
        if (-not "$v" -or ($end -and $end -gt $NowUtc)) {
            [pscustomobject]@{ id = "$($e.properties.policyAssignmentId)".ToLowerInvariant(); refs = @(@($e.properties.policyDefinitionReferenceIds) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() }) }
        }
    })
    $refsOf = @{}; foreach ($k in @(@($InitiativeRefIds.Keys))) { $refsOf["$k".ToLowerInvariant()] = @(@($InitiativeRefIds[$k]) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() }) }
    $refUnmatched = @()
    $rank = @{ off = 0; audit = 1; deny = 2 }; $viaSet = @(); $setUnread = @(); $unread = @($UnreadInitiativeIds | ForEach-Object { "$_".ToLowerInvariant() })
    foreach ($a in @($Assignments | Where-Object { $_ -and $_.properties })) {
        $pd = "$($a.properties.policyDefinitionId)".ToLowerInvariant()
        $isSet = $pd -match '/policysetdefinitions/'
        if ($isSet -and $sets -notcontains $pd -and $unread -notcontains $pd) { continue }
        if (-not $isSet -and ($pd -split '/')[-1] -ne $def) { continue }
        # the whole subscription is left out, or the part of it that was read (a resource group, or one above it)
        if (@($a.properties.notScopes | Where-Object { $n = "$_".TrimEnd('/').ToLowerInvariant(); $n -and ($n -eq $sp -or $n -eq $rs -or $rs.StartsWith("$n/")) }).Count) { continue }
        $nm = "$(if ("$($a.properties.displayName)".Trim()) { $a.properties.displayName } else { $a.name })"
        # review 3.1.103 D4: an exemption frees the PIM-only definition only when it names no part of the initiative, or names
        # the PIM-only definition's reference id in it. A part that cannot be matched (the reference ids not read, or an exemption
        # with parts on a plain assignment) = not known, never off.
        $mine = @($free | Where-Object { $_.id -eq "$($a.id)".ToLowerInvariant() })
        if ($mine.Count) {
            if (@($mine | Where-Object { -not @($_.refs).Count }).Count) { continue }
            $known = $(if ($isSet -and $refsOf.ContainsKey($pd)) { @($refsOf[$pd]) } else { @() })
            if (-not $known.Count) { $refUnmatched += $nm; continue }
            if (@($mine | Where-Object { @(@($_.refs) | Where-Object { $known -contains $_ }).Count }).Count) { continue }
        }
        if ($isSet) { if ($sets -contains $pd) { $viaSet += $nm } else { $setUnread += $nm }; continue }
        $eff = "$(Get-PimAzPimOnlyParameter -Assignment $a -Name 'effect' -Default 'Deny')"
        $m = $(if ($eff -ieq 'Disabled') { 'off' } elseif ("$($a.properties.enforcementMode)" -ieq 'DoNotEnforce' -or $eff -ieq 'Audit') { 'audit' } else { 'deny' })
        if ($m -eq 'off') { continue }
        $o.assignments += $nm
        if ($rank[$m] -gt $rank[$o.mode]) {
            $o.mode = $m
            foreach ($k in 'excludedPrincipals', 'exemptRequestorTypes', 'exemptRoleIds', 'exemptAssigneeTypes') {
                $o[$k] = @(Get-PimAzPimOnlyParameter -Assignment $a -Name $k | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
            }
        }
    }
    if ($refUnmatched.Count -and $o.mode -ne 'deny') { $o.mode = 'unknown'; $o.why = "an exemption of '$($refUnmatched[0])' names parts of it that could not be matched to the PIM-only policy, so the answer could not be understood" }
    elseif ($viaSet.Count -and $o.mode -ne 'deny') { $o.mode = 'unknown'; $o.why = "the policy comes through the initiative '$($viaSet[0])', and what it is set to there is not read" }
    elseif ($setUnread.Count -and $o.mode -ne 'deny') { $o.mode = 'unknown'; $o.why = "the initiative '$($setUnread[0])' is assigned here and could not be read, so it is not known whether it sets PIM-only mode" }
    # NEVER A GUESS: an exemption list that could not be read may free any assignment found above, so the result is not known.
    # (No assignment of the policy at all = off whatever the exemptions say; already unknown = its own reason kept.) The reason
    # maps onto the approved "the policy assignments could not be read".
    if ($ExemptionsNotRead -and $o.mode -in @('audit', 'deny')) {
        $o.mode = 'unknown'
        $o.why = 'the policy assignments could not be read (the policy exemptions of this subscription were not read)'
    }
    if ($ExemptionsNotRead) { $o['exemptionsError'] = "$ExemptionsError".Trim() }   # kept apart from why, so the shown reason stays the approved one
    return [pscustomobject]$o
}

function Read-PimAzPimOnlyStates {
    <#
      READ ONLY. The mode of every subscription the store defines an Azure scope in. -Scopes: the defined scopes (resource paths).
      -Arm { param($path) } is the one seam: it answers a GET (a list as its items, an object as itself) and throws when it cannot; the
      caller hands in a reader that can only GET. A subscription that cannot be read is 'unknown'; the others are still read.
      -> { checkedUtc; subscriptions[] (Get-PimAzPimOnlyState); managementGroups[] (defined there: the mode is set per subscription, so
           it is not read for them, and that is said) }
    #>
    param([AllowEmptyCollection()][string[]]$Scopes = @(), [Parameter(Mandatory)][scriptblock]$Arm, [datetime]$NowUtc = [datetime]::UtcNow)
    $subs = @($Scopes | ForEach-Object { if ("$_" -match '(?i)^/subscriptions/([0-9a-f-]{36})(/|$)') { $Matches[1].ToLowerInvariant() } } | Select-Object -Unique)
    $mgs = @($Scopes | Where-Object { "$_" -match '(?i)^/providers/Microsoft\.Management/managementGroups/' } | Select-Object -Unique)
    $def = Get-PimAzPimOnlyDefinitionId; $setHas = @{}   # initiative id -> $true | $false | 'unread', read once for all subscriptions
    $setRefs = @{}   # review 3.1.103 D4: initiative id -> the policyDefinitionReferenceId(s) of the PIM-only definition in it
    $rows = @(foreach ($s in $subs) {
        $as = $null; $ex = @(); $rerr = ''; $exNotRead = $false; $exErr = ''
        # AZ-PIM-ONLY-1 (a): read where the engine has its right -- the subscription when it is defined, otherwise the first (shortest)
        # defined scope in it. atScope() there lists what applies there, the subscription's and management groups' assignments included.
        $at = @($Scopes | ForEach-Object { "$_".Trim().TrimEnd('/') } | Where-Object { $_ -match "(?i)^/subscriptions/$s(/|$)" } | Sort-Object Length)[0]
        if (-not $at -or $at -notmatch '(?i)^/subscriptions/[0-9a-f-]{36}(/resourceGroups/[^/]+)?$') { $at = "/subscriptions/$s" }
        try { $as = @(& $Arm "$at/providers/Microsoft.Authorization/policyAssignments?api-version=2023-04-01&`$filter=atScope()" | Where-Object { $_ }) } catch { $as = $null; $rerr = ((("$($_.Exception.Message)") -split "`n")[0]).Trim() }
        if ($null -ne $as) {
            foreach ($id in @($as | ForEach-Object { "$($_.properties.policyDefinitionId)".ToLowerInvariant() } | Where-Object { $_ -match '/policysetdefinitions/' } | Select-Object -Unique)) {
                if ($setHas.ContainsKey($id)) { continue }
                try {
                    $x = @(& $Arm "$id`?api-version=2023-04-01")[0]; if (-not $x -or -not $x.properties) { throw 'no answer' }
                    $hits = @($x.properties.policyDefinitions | Where-Object { $_ -and ("$($_.policyDefinitionId)".ToLowerInvariant() -split '/')[-1] -eq $def })
                    $setHas[$id] = [bool]$hits.Count
                    $setRefs[$id] = @($hits | ForEach-Object { "$($_.policyDefinitionReferenceId)".Trim() } | Where-Object { $_ })
                } catch { $setHas[$id] = 'unread' }
            }
            # an exemption list that cannot be read is NOT "no exemptions": the subscription is then unknown (Get-PimAzPimOnlyState)
            try { $ex = @(& $Arm "$at/providers/Microsoft.Authorization/policyExemptions?api-version=2022-07-01-preview&`$filter=atScope()" | Where-Object { $_ }) } catch { $ex = @(); $exNotRead = $true; $exErr = ((("$($_.Exception.Message)") -split "`n")[0]).Trim() }
        }
        Get-PimAzPimOnlyState -SubscriptionId $s -ReadScope $at -ReadError $rerr -Assignments $as -Exemptions $ex -ExemptionsNotRead:$exNotRead -ExemptionsError $exErr -NowUtc $NowUtc -InitiativeIds @($setHas.Keys | Where-Object { $setHas[$_] -eq $true -and $setHas[$_] -isnot [string] }) -UnreadInitiativeIds @($setHas.Keys | Where-Object { $setHas[$_] -is [string] }) -InitiativeRefIds $setRefs
    })
    return [pscustomobject][ordered]@{ checkedUtc = $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture); subscriptions = @($rows); managementGroups = @($mgs) }
}

function Test-PimAzPimOnlyBlocks {
    <#
      PURE. Would this subscription refuse a plain role assignment made by -RequestorId (a user or an app), of -RoleId, to a
      -AssigneeType principal? -> @{ blocked $true | $false | $null (not known); why }. Two assignments of the policy may have different
      exceptions: not known, said as such. Audit never blocks.
    #>
    param([Parameter(Mandatory)][object]$State, [AllowEmptyString()][string]$RequestorId = '', [ValidateSet('user', 'app')][string]$RequestorType = 'app',
          [string]$RoleId = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9', [string]$AssigneeType = 'serviceprincipal')
    if ($State.mode -eq 'unknown') { return @{ blocked = $null; why = "$($State.why)" } }
    if ($State.mode -ne 'deny') { return @{ blocked = $false; why = $(if ($State.mode -eq 'audit') { 'PIM-only mode only records here, it blocks nothing' } else { 'PIM-only mode is off here' }) } }
    if (@($State.assignments).Count -gt 1) { return @{ blocked = $null; why = 'more than one assignment sets PIM-only mode here, and their exceptions may differ' } }
    $why = ''
    if ("$RequestorId".Trim() -and @($State.excludedPrincipals) -contains "$RequestorId".Trim().ToLowerInvariant()) { $why = 'the identity that makes it is an excluded requestor' }
    elseif (@($State.exemptRequestorTypes) -contains $RequestorType) { $why = "requestors of the type '$RequestorType' are exempt" }
    elseif (@($State.exemptRoleIds) -contains "$RoleId".Trim().ToLowerInvariant()) { $why = 'this role is exempt' }
    elseif (@($State.exemptAssigneeTypes) -contains "$AssigneeType".Trim().ToLowerInvariant()) { $why = "assignments to the type '$AssigneeType' are exempt" }
    if ($why) { return @{ blocked = $false; why = $why } }
    return @{ blocked = $true; why = 'PIM-only mode is set to Deny here, and no exception covers this assignment' }
}

# ------------------------------------------------------------------------------------------------------------------------------
# AZ-PIM-ONLY-1 (a) + (b) + (c): the daily read by the engine's own scheduler job 'azure-pim-only' (Pro AND Community), the
# stored record (pim.Settings 'AzurePimOnlyMode'), the panel on Discovery & gaps and the Home warning. Everything below is
# PURE or works through the caller's seams; the scheduler hands in a reader that can only GET (Start-PimScheduler.ps1).
# ------------------------------------------------------------------------------------------------------------------------------

# The approved sentence for Deny where the engine holds its right ("On. PIM Manager's own assignments are not affected ...") is
# shown ONLY after the live proof (REQUIREMENTS AZ-PIM-ONLY-1 (c)). Until then this stays $false and the panel shows the draft
# line of Get-PimAzPimOnlyPanel instead. Turning it on is a code change with the proof's evidence, never a setting.
$script:PimAzPimOnlyShowDenyWithRight = $false

function Get-PimAzPimOnlySettingName { <# PURE. LITERAL. The pim.Settings row the daily job writes and the Manager reads. #> return 'AzurePimOnlyMode' }
function Get-PimAzPimOnlyJobType { <# PURE. LITERAL. #> return 'azure-pim-only' }
function Get-PimAzPimOnlyUaaRoleId { <# PURE. LITERAL. User Access Administrator: the one right the engine is given at a defined scope. #> return '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9' }

function ConvertTo-PimAzPimOnlyStamp {
    <#
      PURE. A stored time back as 'yyyy-MM-ddTHH:mm:ssZ'. PowerShell 7's ConvertFrom-Json turns that text into a [datetime] (as
      local time on some hosts), so a value read back from the store is normalised here before it is compared or shown. '' = none.
    #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $f = "yyyy-MM-dd'T'HH:mm:ss'Z'"; $ci = [Globalization.CultureInfo]::InvariantCulture
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString($f, $ci) }
    if ($Value -is [datetime]) { $d = $(if ($Value.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) } else { $Value.ToUniversalTime() }); return $d.ToString($f, $ci) }
    $s = "$Value".Trim(); if (-not $s) { return '' }
    $o = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($s, $ci, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $o.UtcDateTime.ToString($f, $ci) }
    return $s
}

function Get-PimAzPimOnlyTexts {
    <#
      PURE. The panel's texts, every one APPROVED by Invardia (2026-12-19 and 2026-12-20, REQUIREMENTS AZ-PIM-ONLY-1), word for word.
      denyWithRight is shown only after the live proof ($script:PimAzPimOnlyShowDenyWithRight). After "Not known: " only the three
      reasons are shown (Get-PimAzPimOnlyReasonText maps the internal reason onto them).
    #>
    return [ordered]@{
        title         = 'PIM-only mode in Azure'
        off           = 'Off'
        audit         = 'Recording only. Nothing is blocked.'
        denyWithRight = "On. PIM Manager's own assignments are not affected. Azure refuses role assignments made outside PIM."
        denyNoRight   = "On, and PIM Manager's engine has no right here yet, so Azure will refuse it. In the policy assignment, add the person who sets up PIM Manager to Excluded Requestors, give the right, and remove the person again."
        notKnown      = 'Not known: {0}'
        denyOn        = 'On. Azure refuses role assignments made outside PIM.'
        notRead       = 'Not read yet. PIM Manager reads it once a day.'
        noticePrefix  = 'PIM-only mode in Azure, subscription {0}: '
        reasonNotRead    = 'the policy assignments could not be read'
        reasonNoRight    = 'PIM Manager has no right to read this subscription'
        reasonNotUnderst = 'the answer could not be understood'
        # PIM-ONLY-MODE-MERGE-1 (owner 2026-12-28): the summary line above the Discovery & gaps list and its explanation
        # (page texts, approved by PIM 2026-12-28).
        summaryOne    = 'PIM-only mode in Azure, 1 subscription: {0}.'
        summaryMany   = 'PIM-only mode in Azure, {0} subscriptions: {1}.'
        summaryNone   = 'PIM-only mode in Azure: PIM Manager reads it per subscription, and no subscription is managed here.'
        summaryBlock  = "Azure will refuse PIM Manager's engine in {0} of them."
        summaryBlockOne = "Azure will refuse PIM Manager's engine there."
        countOff      = '{0} off'
        countAudit    = '{0} recording only'
        countOn       = '{0} on'
        countUnknown  = '{0} not known'
        whatTitle     = 'What is this?'
        what          = 'PIM-only mode is a Microsoft setting in Azure. When it is on, Azure refuses role assignments that are made outside PIM, except where the setting allows it. When it only records, nothing is blocked. PIM Manager reads the setting once a day and never changes it. You only need to act where the list says that Azure will refuse the engine of PIM Manager.'
    }
}

function Get-PimAzPimOnlySubscriptionNames {
    <#
      PURE. Subscription id (lower case) -> its display name, from the tenant list 'azure-scopes' (items { scopePath; type;
      displayName }). A subscription without a name of its own is left out, so the caller shows the id. $null = @{}.
    #>
    param([AllowNull()][object]$ScopeList)
    $names = @{}
    if ($null -eq $ScopeList) { return $names }
    foreach ($i in @($ScopeList.items | Where-Object { $_ })) {
        if ("$($i.scopePath)".Trim() -notmatch '(?i)^/subscriptions/([0-9a-f-]{36})/?$') { continue }
        $id = $Matches[1].ToLowerInvariant(); $n = "$($i.displayName)".Trim()
        if ($n -and $n -ne $id -and $n -notmatch '(?i)^/subscriptions/') { $names[$id] = $n }
    }
    return $names
}

function Get-PimAzPimOnlySummary {
    <# PURE. The one line above the list, from the panel's rows (state, warn): how many subscriptions are in which state. #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $tx = Get-PimAzPimOnlyTexts; $all = @($Rows | Where-Object { $_ })
    if (-not $all.Count) { return $tx.summaryNone }
    $parts = @(foreach ($c in @(@('off', $tx.countOff), @('audit', $tx.countAudit), @('deny-*', $tx.countOn), @('unknown', $tx.countUnknown))) {
        $n = @($all | Where-Object { "$($_.state)" -like $c[0] }).Count
        if ($n) { $c[1] -f $n }
    })
    $blocked = @($all | Where-Object { $_.warn }).Count
    if ($all.Count -eq 1) { return (($tx.summaryOne -f ($parts[0] -replace '^1 ', '')) + $(if ($blocked) { " $($tx.summaryBlockOne)" } else { '' })) }
    return (($tx.summaryMany -f $all.Count, ($parts -join ', ')) + $(if ($blocked) { ' ' + ($tx.summaryBlock -f $blocked) } else { '' }))
}

function Get-PimAzPimOnlyReasonText {
    <#
      PURE. The internal reason (stored in the record, for support) -> one of the three approved reasons shown after "Not known: ":
        refused for lack of a right (403 / Forbidden / AuthorizationFailed)          -> 'PIM Manager has no right to read this subscription'
        read, but not decidable (two assignments that may differ; set by an initiative) -> 'the answer could not be understood'
        anything else (a read that failed, nothing stored, the scopes not readable)   -> 'the policy assignments could not be read'
    #>
    param([AllowNull()][string]$Why)
    $tx = Get-PimAzPimOnlyTexts; $w = "$Why"
    if ($w -match '(?i)\b403\b|forbidden|authorizationfailed|does not have authorization|no right') { return $tx.reasonNoRight }
    if ($w -match '(?i)more than one assignment|what it is set to there is not read|could not be understood') { return $tx.reasonNotUnderst }
    return $tx.reasonNotRead
}

function Get-PimAzPimOnlyScopeValues {
    <#
      PURE. The raw Azure scope values the store defines: PIM-Assignments-Azure-Resources.AzScope and
      PIM-Definitions-Resources.AzScope / Scope / ResourceScope -- the same columns the engine's rights step reads. Unique.
    #>
    param([AllowNull()][object[]]$AssignmentRows = @(), [AllowNull()][object[]]$DefinitionRows = @())
    $val = { param($r, $n) if ($null -eq $r) { '' } elseif ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { "$($r[$n])" } else { '' } } else { $p = $r.PSObject.Properties[$n]; if ($p) { "$($p.Value)" } else { '' } } }
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($AssignmentRows | Where-Object { $null -ne $_ })) { $v = "$(& $val $r 'AzScope')".Trim(); if ($v -and -not $out.Contains($v)) { $out.Add($v) } }
    foreach ($r in @($DefinitionRows | Where-Object { $null -ne $_ })) {
        foreach ($n in 'AzScope', 'Scope', 'ResourceScope') { $v = "$(& $val $r $n)".Trim(); if ($v) { if (-not $out.Contains($v)) { $out.Add($v) }; break } }
    }
    return @($out.ToArray())
}

function Get-PimAzPimOnlyEngineRight {
    <#
      PURE. Does the engine hold its right (User Access Administrator or Owner, at or above) at every defined scope of ONE
      subscription? -PlanRows: Get-PimEngineAzureAccessPlan's rows (scope; action covered | add | opt-in | unknown), or $null
      when they could not be had. -> @{ right = held | missing | unknown; why }
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [AllowNull()][object[]]$PlanRows, [string]$Why = '')
    if ($null -eq $PlanRows) { return @{ right = 'unknown'; why = $(if ("$Why".Trim()) { "$Why".Trim() } else { "the engine's role assignments could not be read" }) } }
    $pre = "/subscriptions/$("$SubscriptionId".ToLowerInvariant())"
    $mine = @($PlanRows | Where-Object { $_ -and ("$($_.scope)".ToLowerInvariant() -eq $pre -or "$($_.scope)".ToLowerInvariant().StartsWith("$pre/")) })
    if (-not $mine.Count) { return @{ right = 'unknown'; why = "the engine's role assignments here were not read" } }
    if (@($mine | Where-Object { "$($_.action)" -in 'add', 'opt-in' }).Count) { return @{ right = 'missing'; why = '' } }
    if (@($mine | Where-Object { "$($_.action)" -eq 'unknown' }).Count) { return @{ right = 'unknown'; why = "the engine's role assignments here could not be read" } }
    return @{ right = 'held'; why = '' }
}

function ConvertTo-PimAzPimOnlyRecord {
    <#
      PURE. The record the daily job stores (pim.Settings 'AzurePimOnlyMode'):
        { version 1; checkedUtc; error; managementGroups[]; subscriptions[] = { subscriptionId; mode off | audit | deny | unknown;
          engineRight held | missing | unknown; blocksEngine $true | $false | $null; readUtc; reason; exemptionsRead $true | $false } }
      blocksEngine = would Azure refuse the plain role assignment that gives the engine its right here (a PERSON makes it at setup,
      so the requestor type is 'user'; the role is User Access Administrator; the assignee a service principal).
      Where the engine already holds its right, its own changes go through Microsoft's PIM API (not proven live with Deny yet).
      reason: why it is not known ('' otherwise). NEVER A GUESS: not read = unknown, never off and never "not blocked".
    #>
    param([Parameter(Mandatory)][object]$States, [AllowNull()][object[]]$PlanRows, [string]$PlanWhy = '', [datetime]$NowUtc = [datetime]::UtcNow, [string]$ErrorText = '')
    $stamp = $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($s in @($States.subscriptions | Where-Object { $_ })) {
        $er = Get-PimAzPimOnlyEngineRight -SubscriptionId "$($s.subscriptionId)" -PlanRows $PlanRows -Why $PlanWhy
        $bl = $false; $why = ''
        switch ("$($s.mode)") {
            'unknown' { $bl = $null; $why = $(if ("$($s.why)".Trim()) { "$($s.why)" } else { 'it could not be read' }) }
            'deny' {
                if ($er.right -eq 'held') { $bl = $false }
                elseif ($er.right -eq 'unknown') { $bl = $null; $why = "$($er.why)" }
                else {
                    $t = Test-PimAzPimOnlyBlocks -State $s -RequestorType 'user' -RoleId (Get-PimAzPimOnlyUaaRoleId) -AssigneeType 'serviceprincipal'
                    $bl = $t.blocked; if ($null -eq $bl) { $why = "$($t.why)" }
                }
            }
            default { $bl = $false }
        }
        $rows.Add([pscustomobject][ordered]@{ subscriptionId = "$($s.subscriptionId)"; mode = "$($s.mode)"; engineRight = "$($er.right)"; blocksEngine = $bl
                                              readUtc = $stamp; reason = $why; assignments = @($s.assignments)
                                              exemptionsRead = $(if ($s.PSObject.Properties['exemptionsRead']) { [bool]$s.exemptionsRead } else { $true }) })
    }
    return [pscustomobject][ordered]@{ version = 1; checkedUtc = $stamp; error = "$ErrorText"; managementGroups = @($States.managementGroups); subscriptions = @($rows.ToArray()) }
}

function Get-PimAzPimOnlyPanel {
    <#
      PURE. The GET /api/azure-pim-only body from the stored record: { ok; title; read; checkedUtc; error; managementGroups[];
      summary; whatTitle; what; rows = { subscriptionId; name; mode; state; text; warn } }. name = the subscription's display
      name from -Names (Get-PimAzPimOnlySubscriptionNames), '' when none is known (the page then shows the id).
      state: off | audit | deny-blocked | deny-on | deny-with-right | unknown.
      The approved Deny-with-right sentence only when -ShowDenyWithRight (the constant; off until the live proof).
    #>
    param([AllowNull()][object]$Record, [bool]$ShowDenyWithRight = $script:PimAzPimOnlyShowDenyWithRight, [AllowNull()][hashtable]$Names = @{})
    $tx = Get-PimAzPimOnlyTexts
    if ($Record -is [string] -and "$Record".Trim()) { try { $Record = $Record | ConvertFrom-Json } catch { $Record = $null } }
    if ($null -eq $Record -or -not (ConvertTo-PimAzPimOnlyStamp $Record.checkedUtc)) {
        return [ordered]@{ ok = $true; title = $tx.title; read = $false; checkedUtc = ''; error = ''; note = "$($tx.title): $($tx.notRead)"; summary = ''; whatTitle = $tx.whatTitle; what = $tx.what; managementGroups = @(); rows = @() }
    }
    $rows = @(foreach ($s in @($Record.subscriptions | Where-Object { $_ })) {
        $st = 'unknown'; $text = ''
        $why = Get-PimAzPimOnlyReasonText -Why "$($s.reason)"
        switch ("$($s.mode)") {
            'off'   { $st = 'off'; $text = $tx.off }
            'audit' { $st = 'audit'; $text = $tx.audit }
            'deny'  {
                if ($s.blocksEngine -eq $true) { $st = 'deny-blocked'; $text = $tx.denyNoRight }
                elseif ($null -eq $s.blocksEngine) { $st = 'unknown'; $text = ($tx.notKnown -f $why) }
                elseif ("$($s.engineRight)" -eq 'held' -and $ShowDenyWithRight) { $st = 'deny-with-right'; $text = $tx.denyWithRight }
                else { $st = 'deny-on'; $text = $tx.denyOn }
            }
            default { $st = 'unknown'; $text = ($tx.notKnown -f $why) }
        }
        $id = "$($s.subscriptionId)"
        [ordered]@{ subscriptionId = $id; name = $(if ($Names) { "$($Names[$id.ToLowerInvariant()])" } else { '' }); mode = "$($s.mode)"; state = $st; text = $text; warn = ($st -eq 'deny-blocked') }
    })
    return [ordered]@{ ok = $true; title = $tx.title; read = $true; checkedUtc = (ConvertTo-PimAzPimOnlyStamp $Record.checkedUtc); error = $(if ("$($Record.error)".Trim()) { $tx.notKnown -f (Get-PimAzPimOnlyReasonText -Why "$($Record.error)") } else { '' }); note = ''
                       summary = $(if (-not @($rows).Count -and -not @($Record.managementGroups | Where-Object { "$_".Trim() }).Count) { '' } else { Get-PimAzPimOnlySummary -Rows $rows }); whatTitle = $tx.whatTitle; what = $tx.what
                       managementGroups = @($Record.managementGroups | Where-Object { "$_".Trim() }); rows = @($rows) }
}

function Get-PimAzPimOnlyNotice {
    <#
      PURE. (c) The Home warning (Get-PimManagerHealthNotices): one amber, non-blocking line PER subscription where Deny would refuse
      the engine's right, in the approved form "PIM-only mode in Azure, subscription <name>: " + the Deny-without sentence; none = @().
      -Names: the display names; a subscription without a known name is named by its id.
      No mail of its own. Ids 'azure-pim-only-deny-<subscription id>'.
    #>
    param([AllowNull()][object]$Record, [AllowNull()][hashtable]$Names = @{})
    if ($Record -is [string] -and "$Record".Trim()) { try { $Record = $Record | ConvertFrom-Json } catch { $Record = $null } }
    if ($null -eq $Record) { return @() }
    $tx = Get-PimAzPimOnlyTexts
    return @(@($Record.subscriptions) | Where-Object { $_ -and "$($_.mode)" -eq 'deny' -and $_.blocksEngine -eq $true } | ForEach-Object {
        $nm = $(if ($Names) { "$($Names["$($_.subscriptionId)".ToLowerInvariant()])" } else { '' }); if (-not $nm) { $nm = "$($_.subscriptionId)" }
        [ordered]@{ id = "azure-pim-only-deny-$($_.subscriptionId)"; sev = 'amber'; tab = 'coverage'; blocking = $false
                    text = (($tx.noticePrefix -f $nm) + $tx.denyNoRight) } })
}

function Invoke-PimAzPimOnlyJob {
    <#
      (a) The scheduler job 'azure-pim-only' (daily; Pro AND Community). READ ONLY towards Azure: every seam is a GET reader handed in
      by the scheduler. Seams:
        -ReadRows    { }                      -> @{ assignments; definitions } or THROWS (the store could not be read)
        -Arm         { param($path) }         -> Read-PimAzPimOnlyStates' reader
        -ReadHeld    { param($assignmentRows, $definitionRows) } -> the engine's access plan rows (Get-PimEngineAzureAccessPlan .rows) or THROWS
        -ReadStored  { } / -WriteStored { param($record) }   pim.Settings 'AzurePimOnlyMode'
      A read that fails is 'unknown' with its reason and the run is still a good run; only the store write (and its read-back) can
      fail the run, because then nothing was recorded.
    #>
    param([object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf,
          [Parameter(Mandatory)][scriptblock]$ReadRows, [Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$ReadHeld,
          [Parameter(Mandatory)][scriptblock]$ReadStored, [Parameter(Mandatory)][scriptblock]$WriteStored)
    $rowsErr = ''; $scopes = @(); $asg = @(); $defs = @()
    try { $rr = & $ReadRows; $asg = @($rr.assignments); $defs = @($rr.definitions); $scopes = @(Get-PimAzPimOnlyScopeValues -AssignmentRows $asg -DefinitionRows $defs) }
    catch { $rowsErr = "the Azure scopes PIM Manager manages could not be read ($(((("$($_.Exception.Message)") -split "`n")[0]).Trim()))" }
    if ($rowsErr) {
        # the last known subscriptions stay listed, each 'unknown' with the reason -- never dropped, never "off"
        $prev = $null; try { $prev = & $ReadStored; if ($prev -is [string] -and "$prev".Trim()) { $prev = $prev | ConvertFrom-Json } } catch { $prev = $null }
        $subs = @(foreach ($p in @($(if ($prev) { $prev.subscriptions }) | Where-Object { $_ })) { [pscustomobject]@{ subscriptionId = "$($p.subscriptionId)"; mode = 'unknown'; why = $rowsErr; assignments = @(); exemptionsRead = $false } })
        $states = [pscustomobject]@{ subscriptions = $subs; managementGroups = @($(if ($prev) { $prev.managementGroups })) }
        $rec = ConvertTo-PimAzPimOnlyRecord -States $states -PlanRows $null -PlanWhy $rowsErr -NowUtc $NowUtc -ErrorText $rowsErr
    } else {
        $states = Read-PimAzPimOnlyStates -Scopes $scopes -Arm $Arm -NowUtc $NowUtc
        $plan = $null; $planWhy = ''
        if (@($states.subscriptions | Where-Object { $_ -and "$($_.mode)" -eq 'deny' }).Count) {   # the engine's own right matters only under Deny
            if (-not $ReadHeld) { $planWhy = "the engine's role assignments were not read in this process" }
            else { try { $plan = @(& $ReadHeld $asg $defs) } catch { $plan = $null; $planWhy = "the engine's role assignments could not be read ($(((("$($_.Exception.Message)") -split "`n")[0]).Trim()))" } }
        }
        $rec = ConvertTo-PimAzPimOnlyRecord -States $states -PlanRows $plan -PlanWhy $planWhy -NowUtc $NowUtc
    }
    $subs = @($rec.subscriptions)
    $cnt = { param($m) @($subs | Where-Object { "$($_.mode)" -eq $m }).Count }
    $blk = @($subs | Where-Object { $_.blocksEngine -eq $true }).Count
    $detail = ("azure-pim-only: {0} subscription(s) read -- {1} off, {2} audit, {3} deny ({4} would refuse the engine's right), {5} not known{6}" -f $subs.Count, (& $cnt 'off'), (& $cnt 'audit'), (& $cnt 'deny'), $blk, (& $cnt 'unknown'), $(if ($rec.error) { ": $($rec.error)" } else { '' }))
    if (-not $WhatIf) {
        & $WriteStored $rec
        $back = & $ReadStored; if ($back -is [string] -and "$back".Trim()) { $back = $back | ConvertFrom-Json }
        if (-not $back -or (ConvertTo-PimAzPimOnlyStamp $back.checkedUtc) -ne "$($rec.checkedUtc)") { throw "[azure-pim-only] the result was written but did not read back -- $detail" }
    }
    return [pscustomobject]@{ ran = $true; whatIf = [bool]$WhatIf; detail = $detail; record = $rec }
}
