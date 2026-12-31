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
        a feature right is REQUIRED only while its feature is on; without it only that feature's delegation is left out)

    GIVEN AT EVERY SETUP (3.1.118, NO-RIGHT-TAKEN-1): a grant run gives a feature right whether its feature is on or off, so switching
    the feature on later never stops on a missing right. It does nothing until then. A customer may refuse it: the grant run says
    so and goes on, and nothing else of PIM Manager needs it.

    NO REMOVAL (RIGHTS-1 point 4, owner 2026-11-09: "i have not approved any removal of graph rights ... this is not a job
    about removing permissions now"). Nothing here, and no grant path that uses it, deletes or revokes an app role assignment.

    The grant report words are the declared list's words: [OK] held, [GRANTED] added now and read back, [FAIL] not added,
    [SKIP] a right that may be refused and was.

    PURE except Get-PimGraphRightFeatureStatesLive (it asks the feature gate of the process it runs in). ASCII only;
    PS 5.1 + 7; no modules.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimGraphFeatureRights {
    <#
      PURE. LITERAL. Graph application permission -> the feature catalog key (engine\_shared\PIM-FeatureCatalog.ps1) it is
      granted for. Given at every setup, asked for (missing = said) only while that feature is on.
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

function Get-PimGraphFeatureOffHeldText { <# PURE. The ONE report text for a feature right held while its feature is off. #> return 'given at setup, used only while its feature is on' }

function Get-PimGraphRoleGrantPlan {
    <#
      PURE. What one grant run does with each role of -Roles (name -> appRole id):
        present  held                                  -> [OK]
        grant    not held                              -> POST, then [GRANTED] (read back), [FAIL], or [SKIP] for one that may be refused
      -EnabledFeatures: the catalog keys that are on (only the wording of a line depends on it). -HeldIds: the appRole ids the identity holds.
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
        $action = if ($isHeld) { 'present' } else { 'grant' }
        $item = [pscustomobject]@{ role = $n; id = $id; featureKey = $fk; featureOff = [bool]$featOff; action = $action; line = '' }
        $item.line = Format-PimGraphGrantLine -Item $item
        $out += $item
    }
    return $out
}

function Get-PimGraphRightMissingText {
    <#
      One sentence: what does not work without this Graph right. The words are the approved rights list's own
      (PIM-RightsList.ps1 Get-PimRightsGraphPurpose); only the ones written for us and not for a reader have their own here.
      '' = a right PIM Manager does not ask for.
    #>
    param([Parameter(Mandatory)][string]$Role)
    $own = @{
        'AppRoleAssignment.ReadWrite.All'     = 'Lets a new SuperAdmin sign in to PIM Manager, lets other systems send access requests, and gives roles in enterprise applications'
        'RoleManagement.ReadWrite.Defender'   = 'Gives roles in Defender'
        'DeviceManagementRBAC.ReadWrite.All'  = 'Gives roles in Intune'
        'PrivilegedAccess-CustomExt.Read.All' = 'Shows Microsoft''s own PIM extensions on the page Policy templates'
    }
    $for = "$($own[$Role])"
    if (-not $for) {
        if (-not (Get-Command Get-PimRightsGraphPurpose -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-RightsList.ps1') }
        $for = "$(Get-PimRightsGraphPurpose -Role $Role)".Trim()
    }
    if (-not $for) { return '' }
    return "Without this right PIM Manager cannot do this: $for."
}

function Format-PimGraphGrantLine {
    <#
      PURE. The grant report line of one plan item, in the declared list's words. -Outcome overrides the plan's own word for
      a 'grant' item after the POST: 'granted' (added and read back) or 'fail' (-Reason says why).
    #>
    param([Parameter(Mandatory)][object]$Item, [ValidateSet('', 'granted', 'fail')][string]$Outcome = '', [string]$Reason = '')
    $r = "$($Item.role)"; $fk = "$($Item.featureKey)"
    $fn = if ($fk) { " -- feature $fk $(if ($Item.featureOff) { 'off, the right waits for it' } else { 'on' })" } else { '' }
    switch ("$($Item.action)") {
        'present' { return "[OK]      $r" }
        default {
            if ($Outcome -eq 'granted') { return "[GRANTED] $r$fn (read back)" }
            if ($Outcome -eq 'fail')    { return "[FAIL]    $r$(if ("$Reason".Trim()) { " -- $("$Reason".Trim().TrimEnd('.'))." }) $(Get-PimGraphRightMissingText -Role $r)".TrimEnd() }
            return "[GRANT]   $r$fn"
        }
    }
}

function Get-PimGraphFeatureOffHeld {
    <#
      PURE. The feature rights an identity HOLDS while their feature is off (they wait for it; not an extra right). -Granted: the Graph permission VALUES held. -FeatureOn: catalog key -> $true /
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
