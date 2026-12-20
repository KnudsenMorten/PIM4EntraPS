<#
.SYNOPSIS
    PERMISSIONS-FEATURE-GRANTS-1 (framework PERMISSIONS-DECLARED-1 + RIGHTS-1 "only what an enabled feature needs"):
    which Microsoft Graph WRITE application permissions of PIM's grant sets belong to a FEATURE (granted only while that
    feature is on), which are CORE (granted at every install, each with its reason), and the one plan every grant path uses.

.DESCRIPTION
    ONE SOURCE, read by:
      * tools\setup\_PimSetupShared.ps1   Grant-PimMiGraph (the install / converge grant of the engine identity)
      * tools\setup\Grant-PimGraphAppRoles.ps1 (the engine SPN grant)
      * engine\_shared\PIM-RightsList.ps1 (the approved rights list: these rows are when=feature with the catalog key)
      * engine\_shared\PIM-PermissionHealth.ps1 (the Manager's banner, the updater's check, the engine's permission snapshot:
        a feature right is REQUIRED only while its feature is on; held while off = an EXTRA right, reported, never removed)

    NO REMOVAL (RIGHTS-1 point 4, owner 2026-11-09: "i have not approved any removal of graph rights ... this is not a job
    about removing permissions now"). Nothing here, and no grant path that uses it, deletes or revokes an app role
    assignment. A right held while its feature is off is REPORTED: "granted, feature off - not needed".

    The grant report words are the declared list's words: [OK] held, [GRANTED] added now and read back, [FAIL] not added,
    [SKIP] not granted because its feature is off ("feature <key> off").

    PURE except Get-PimGraphRightFeatureStatesLive (it asks the feature gate of the process it runs in). ASCII only;
    PS 5.1 + 7; no modules.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimGraphFeatureRights {
    <#
      PURE. LITERAL. Graph application permission -> the feature catalog key (engine\_shared\PIM-FeatureCatalog.ps1) it is
      granted for. Granted only while that feature is on; a new install (every feature at its default, off) never gets it.
        connectors.workload  Intune + Defender XDR role delegation (the IntuneRoles / DefenderXdrRoles providers)
      AppRoleAssignment.ReadWrite.All is NOT here: it is a CORE right (Get-PimGraphCoreWriteRights says why).
    #>
    return [ordered]@{
        'RoleManagement.ReadWrite.Defender'  = 'connectors.workload'
        'DeviceManagementRBAC.ReadWrite.All' = 'connectors.workload'
    }
}

function Get-PimGraphOptionalReadRights {
    <#
      PURE. LITERAL. PIM-CUSTOM-EXT-1 (3.1.104): READ rights of the engine set that ONE read-only view needs and nothing else.
      They ARE granted (the engine set grants them like any read right); without one only that view says "not read: the right
      <name> is missing". So: in the rights list when=feature with the declared key (never MISSING for an install: RIGHTS-NO-GAPS-1,
      LIVE-RIGHTS-1), and the workload self-check (entra.engineRoles) leaves them out. Role -> the declared extra featureKey
      (engine\_shared\PIM-RightsList.ps1 Get-PimRightsListExtraFeatureKeys). Only *.Read.* rights belong here.
    #>
    return [ordered]@{
        'PrivilegedAccess-CustomExt.Read.All' = 'pim-custom-extensions'
    }
}

function Get-PimGraphCoreWriteRights {
    <#
      PURE. LITERAL. Every Graph *.ReadWrite.* application permission a PIM grant set holds at EVERY install (not tied to
      a feature), with the reason it is core. tests\Test-PimRightsList.ps1 (PFG1) fails on a *.ReadWrite.* role in any grant
      set that is neither a feature right (Get-PimGraphFeatureRights, when=feature + its catalog key) nor listed here.
    #>
    return [ordered]@{
        'Group.ReadWrite.All'                                  = 'Creates and manages the PIM groups -- the principal of every delegation'
        'User.ReadWrite.All'                                   = 'Creates and manages the admin accounts PIM defines (also offboarding / disable)'
        'RoleManagement.ReadWrite.Directory'                   = 'Creates role-assignable groups and manages their members and owners (every ROLE-* delegation group)'
        'RoleEligibilitySchedule.ReadWrite.Directory'          = 'Assigns Entra directory roles (eligible) -- core delegation'
        'RoleAssignmentSchedule.ReadWrite.Directory'           = 'Assigns Entra directory roles (active) -- core delegation'
        'RoleManagementPolicy.ReadWrite.Directory'             = 'Sets the Entra role activation policies (duration, MFA, approval) -- core delegation'
        'RoleManagementPolicy.ReadWrite.AzureADGroup'          = 'Sets the PIM for Groups activation policies (duration, MFA, approval) -- core delegation'
        'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup' = 'Eligible PIM for Groups membership -- core delegation'
        'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup'  = 'Active PIM for Groups membership -- core delegation'
        'AdministrativeUnit.ReadWrite.All'                     = 'Administrative units and their scoped roles -- core delegation scope'
        'UserAuthenticationMethod.ReadWrite.All'               = 'Issues and resets Temporary Access Passes for new admin accounts'
        'AccessReview.ReadWrite.All'                           = 'Creates the group access reviews of rows with a ReviewCycle (no narrower application permission exists)'
        # PERMISSIONS-FEATURE-GRANTS-1: NOT gated on connectors.apps although the enterprise-application role connector uses it --
        # the ENGINE also assigns every NEW SuperAdmin to the Manager's sign-in application (NEW-SUPERADMIN-SIGNIN, owner
        # 2026-11-10; Set-PimManagerEasyAuth makes that application assignment-required at every install) and keeps the access
        # request API's Requests.Submit assignments (RFA-API-TOKENS-1). Gating it would break both on every install without the
        # Pro connector. Moving it to a feature right is an owner decision (backlog PERMISSIONS-FEATURE-GRANTS-1).
        # Invardia ruling 2026-12-11: stays CORE with this reason.
        'AppRoleAssignment.ReadWrite.All'                      = 'core: NEW-SUPERADMIN-SIGNIN (owner 2026-11-10) + access-request sync -- assigns each new SuperAdmin to the PIM Manager sign-in application (assignment required at every install) and keeps the access request API assignments; also the enterprise-application role connector'
        # updater (Get-PimUpdaterGraphAppRoles): its own app registrations only
        'Application.ReadWrite.OwnedBy'                        = 'The updater changes only the PIM app registrations it owns'
    }
}

function Get-PimGraphFeatureOffHeldText { <# PURE. The ONE report text for a feature right held while its feature is off. #> return 'granted, feature off - not needed' }

function Get-PimGraphRoleGrantPlan {
    <#
      PURE. What one grant run does with each role of -Roles (name -> appRole id):
        present  held                                  -> [OK]
        grant    not held; core, or its feature is on  -> POST, then [GRANTED] (read back) or [FAIL]
        skip     not held; its feature is off          -> [SKIP] feature <key> off (a new install never gets it)
        extra    held; its feature is off              -> [SKIP] ... granted, feature off - not needed (REPORTED, never removed)
      -EnabledFeatures: the catalog keys that are on. -HeldIds: the appRole ids the identity holds.
      Returns @( [pscustomobject]@{ role; id; featureKey; action; line } ) sorted by role (ordinal).
    #>
    param([System.Collections.IDictionary]$Roles = @{}, [string[]]$EnabledFeatures = @(), [string[]]$HeldIds = @(),
          [System.Collections.IDictionary]$FeatureRights = (Get-PimGraphFeatureRights))
    $on = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($EnabledFeatures)) { if ("$k".Trim()) { [void]$on.Add("$k".Trim()) } }
    $held = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($h in @($HeldIds)) { if ("$h".Trim()) { [void]$held.Add("$h".Trim()) } }
    [string[]]$names = @($Roles.Keys | ForEach-Object { "$_" })
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $out = @()
    foreach ($n in $names) {
        $id = "$($Roles[$n])".Trim()
        $fk = ''; if ($FeatureRights.Contains($n)) { $fk = "$($FeatureRights[$n])" }
        $isHeld = $held.Contains($id)
        $featOff = ($fk -and -not $on.Contains($fk))
        $action = if ($featOff) { if ($isHeld) { 'extra' } else { 'skip' } } elseif ($isHeld) { 'present' } else { 'grant' }
        $item = [pscustomobject]@{ role = $n; id = $id; featureKey = $fk; action = $action; line = '' }
        $item.line = Format-PimGraphGrantLine -Item $item
        $out += $item
    }
    return $out
}

function Format-PimGraphGrantLine {
    <#
      PURE. The grant report line of one plan item, in the declared list's words. -Outcome overrides the plan's own word for
      a 'grant' item after the POST: 'granted' (added and read back) or 'fail' (-Reason says why).
    #>
    param([Parameter(Mandatory)][object]$Item, [ValidateSet('', 'granted', 'fail')][string]$Outcome = '', [string]$Reason = '')
    $r = "$($Item.role)"; $fk = "$($Item.featureKey)"
    switch ("$($Item.action)") {
        'present' { return "[OK]      $r" }
        'skip'    { return "[SKIP]    $r -- feature $fk off" }
        'extra'   { return "[SKIP]    $r -- feature $fk off; $(Get-PimGraphFeatureOffHeldText) (held, kept: rights are never removed here)" }
        default {
            if ($Outcome -eq 'granted') { return "[GRANTED] $r$(if ($fk) { " -- feature $fk on" }) (read back)" }
            if ($Outcome -eq 'fail')    { return "[FAIL]    $r$(if ("$Reason".Trim()) { " -- $("$Reason".Trim())" })" }
            return "[GRANT]   $r$(if ($fk) { " -- feature $fk on" })"
        }
    }
}

function Get-PimGraphFeatureOffHeld {
    <#
      PURE. The feature rights an identity HOLDS while their feature is off -- the extra rights the reports carry as
      "granted, feature off - not needed". -Granted: the Graph permission VALUES held. -FeatureOn: catalog key -> $true /
      $false; a key that is missing or $null = not known = not reported (never a guess). Never a removal: report only.
    #>
    param([string[]]$Granted = @(), [AllowNull()][System.Collections.IDictionary]$FeatureOn = $null,
          [System.Collections.IDictionary]$FeatureRights = (Get-PimGraphFeatureRights))
    if ($null -eq $FeatureOn) { return @() }
    $out = @()
    foreach ($g in @($Granted | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not $FeatureRights.Contains($g)) { continue }
        $k = "$($FeatureRights[$g])"
        if (-not $FeatureOn.Contains($k) -or $null -eq $FeatureOn[$k]) { continue }
        if (-not [bool]$FeatureOn[$k]) { $out += [pscustomobject]@{ role = $g; featureKey = $k; note = (Get-PimGraphFeatureOffHeldText) } }
    }
    return $out
}

function Resolve-PimGraphFeatureStates {
    <#
      The ON / OFF state of each feature key a feature right belongs to, from what the store holds -- the SAME rule as
      Test-PimFeatureEnabled (PIM-FeatureCatalog.ps1): a STORED value wins; no stored value and a catalog entity with rows
      (autoEnableWhenData) = on; else the catalog default. For a process that has no feature gate of its own (setup, the
      updater). Needs PIM-FeatureCatalog.ps1 loaded (Resolve-PimFeatureGate, Get-PimFeatureCatalogEntry).
        -GatesRaw     pim.Settings 'FeatureGates' as stored (text / object / $null)
        -DataPresent  { param([string[]]$Entities) } -> $true when any holds a row; throws = not known
      Returns @{ '<key>' = $true | $false | $null (not known) }.
    #>
    param([AllowNull()][object]$GatesRaw, [scriptblock]$DataPresent, [string[]]$Keys = @(@((Get-PimGraphFeatureRights).Values) | Select-Object -Unique))
    $res = @{}
    if (-not (Get-Command Resolve-PimFeatureGate -ErrorAction SilentlyContinue) -or -not (Get-Command Get-PimFeatureCatalogEntry -ErrorAction SilentlyContinue)) {
        foreach ($k in $Keys) { $res["$k"] = $null }
        return $res
    }
    $g = Resolve-PimFeatureGate -Raw $GatesRaw
    foreach ($k in $Keys) {
        $e = Get-PimFeatureCatalogEntry -Key "$k"
        if (-not $e) { $res["$k"] = $null; continue }
        if ("$($e.tier)" -eq 'core') { $res["$k"] = $true; continue }
        $explicit = ($g.explicit -is [hashtable]) -and $g.explicit.ContainsKey("$k")
        if (-not $explicit -and @($e.autoEnableWhenData).Count -gt 0) {
            if (-not $DataPresent) { $res["$k"] = $null; continue }
            $has = $null
            try { $has = [bool](& $DataPresent @($e.autoEnableWhenData)) } catch { $has = $null }
            if ($null -eq $has) { $res["$k"] = $null; continue }
            if ($has) { $res["$k"] = $true; continue }
        }
        $res["$k"] = [bool]$g.gates["$k"]
    }
    return $res
}

function Get-PimGraphRightFeatureStatesLive {
    <#
      The feature states of the process this runs in (the engine, the Manager): Test-PimFeatureEnabled per key. $null when
      the gate is not loaded, or when the store could not be read during the check (the gate then answers its DEFAULTS --
      that is not knowledge). Never throws.
    #>
    param([string[]]$Keys = @(@((Get-PimGraphFeatureRights).Values) | Select-Object -Unique))
    if (-not (Get-Command Test-PimFeatureEnabled -ErrorAction SilentlyContinue)) { return $null }
    try {
        $before = [int]$global:PIM_FeatureStoreReadFailures
        $res = @{}
        foreach ($k in $Keys) { $res["$k"] = [bool](Test-PimFeatureEnabled -Key "$k") }
        if ([int]$global:PIM_FeatureStoreReadFailures -ne $before) { return $null }
        return $res
    } catch { return $null }
}

function ConvertTo-PimEnabledFeatureKeys {
    <# PURE. The keys that are ON in a state map (key -> $true / $false / $null). Not known = not on. #>
    param([AllowNull()][System.Collections.IDictionary]$FeatureOn)
    if ($null -eq $FeatureOn) { return @() }
    [string[]]$k = @($FeatureOn.Keys | Where-Object { $FeatureOn[$_] -eq $true } | ForEach-Object { "$_" })
    [Array]::Sort($k, [StringComparer]::Ordinal)
    return $k
}
