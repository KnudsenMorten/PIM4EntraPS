<#
.SYNOPSIS
    RIGHTS-LIVE-1 (framework, owner 2026-11-10) step 1 -- PIM Manager's APPROVED rights list in Invardia's normalised shape
    ("schema": "invardia-rights/1"), GENERATED FROM THE CODE'S OWN GRANT SETS so the list and the grants cannot drift.

.DESCRIPTION
    Invardia reads every product identity's live rights every day and judges them against the list the product hands over
    (handover\rights\pim-manager\<version>\: ONE .json + SHA256SUMS.txt). This file builds that list.

    WHERE EACH PART COMES FROM
      * Microsoft Graph application permissions -- READ FROM THE GRANT CODE, never copied:
          engine    tools\setup\_PimSetupShared.ps1  $script:PimGraphAppRoles         (Grant-PimMiGraph -RoleSet Engine)
          web       tools\setup\_PimSetupShared.ps1  $script:PimGraphAppRolesManager  (Grant-PimMiGraph -RoleSet Manager)
          updater   engine\_shared\PIM-UpdaterGraphRoles.ps1  Get-PimUpdaterGraphAppRoles (Grant-PimMiGraph -RoleSet Updater)
          downlink  the engine set (Deploy-PimDownlinkJob.ps1: Grant-PimMiGraph -RoleSet Engine)
        _PimSetupShared.ps1 is PARSED (its hashtable literals), never dot-sourced: it is a setup helper with load-time side
        effects (the same reason engine\_shared\PIM-WorkloadPrereqSelfCheck.ps1 parses it). PIM-UpdaterGraphRoles.ps1 is pure.
      * Azure role assignments + the Entra directory roles -- a table below, ONE row per grant the setup / updater code
        makes, each with its source. tests\Test-PimRightsList.ps1 holds the table against the identity move's code-read
        rights map (engine\_shared\PIM-IdentityMove.ps1 Get-PimIdentityMoveRoleNeeds): every Azure role that map gives a role
        is in the list for that identity, and nothing else.
      * Out of this file by the format: SQL, Exchange RBAC, group memberships, ownership, federated credentials.
        The Invardia Support app holds NO standing membership of PIM's SQL admin group (framework SECAUDIT-1a; the d7a324be
        standing membership of 2026-12-01 is SUPERSEDED, owner 2026-12-04 "all must folow the framework"): database admin rights of its own while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active). PIM declares no such row.

    PURE: no network, no Azure, no Graph. ASCII only; PS 5.1 + 7; no modules. The JSON is written by its own serializer
    (fixed key order, 2-space indent, LF), so the same input gives byte-identical output on 5.1 and 7.

      Get-PimApprovedRightsList     -Version <v> [-Approval <text>]  -> the list (ordered dictionaries)
      ConvertTo-PimRightsListJson   -List <list>                    -> the JSON text (LF, trailing newline)
      Get-PimRightsCodeGraphSets                                    -> the code's Graph grant sets per identity role
      Get-PimRightsListAllowedValues                                -> the format's allowed kind / scope / when values
      Get-PimRightsListNotListedRoles                               -> identity roles of the standard that hold no right
      Get-PimRightsListExtraFeatureKeys                             -> featureKeys that are not catalog keys, with the reason
      Get-PimRightsUndeclaredWriteRoles -List <list>                -> Graph *.ReadWrite.* rows neither feature-gated nor core
    PERMISSIONS-FEATURE-GRANTS-1: the engine / downlink rows of RoleManagement.ReadWrite.Defender and
    DeviceManagementRBAC.ReadWrite.All are when=feature, featureKey connectors.workload (engine\_shared\PIM-GraphFeatureRights.ps1).
#>
#Requires -Version 5.1
Set-StrictMode -Off

$script:PimRightsListSolRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command Get-PimUpdaterGraphAppRoles -ErrorAction SilentlyContinue)) {
    $__pimRlUgr = Join-Path $PSScriptRoot 'PIM-UpdaterGraphRoles.ps1'
    if (Test-Path -LiteralPath $__pimRlUgr) { . $__pimRlUgr }
}
# PERMISSIONS-FEATURE-GRANTS-1: the Graph rights granted only while a feature is on, and the core write rights with their reason
if (-not (Get-Command Get-PimGraphFeatureRights -ErrorAction SilentlyContinue)) {
    $__pimRlGfr = Join-Path $PSScriptRoot 'PIM-GraphFeatureRights.ps1'
    if (Test-Path -LiteralPath $__pimRlGfr) { . $__pimRlGfr }
}
# SEC-10 mover: the identities that read a secret moved to Key Vault (Get-PimSkvReaderRoles) -- the rows below are built from it
if (-not (Get-Command Get-PimSkvReaderRoles -ErrorAction SilentlyContinue)) {
    $__pimRlSkv = Join-Path $PSScriptRoot 'PIM-SecretsToKeyVault.ps1'
    if (Test-Path -LiteralPath $__pimRlSkv) { . $__pimRlSkv }
}

function Get-PimRightsListRoot {
    <# The solution root (engine\_shared -> ..\..). A function: a dot-sourced file's $PSScriptRoot is valid only at load. #>
    return $script:PimRightsListSolRoot
}

function Get-PimRightsListAllowedValues {
    <# PURE. The format's value sets (framework RIGHTS-LIVE-1 point 2). #>
    return [ordered]@{
        schema = 'invardia-rights/1'
        kinds  = @('azure-rbac', 'graph-app-role', 'defender-app-role', 'entra-directory-role')
        scopes = @('resource', 'install-rg', 'subscription', 'tenant-root', 'tenant')
        whens  = @('always', 'feature', 'kept')
    }
}

function Get-PimRightsListGraphResource {
    <# PURE. Microsoft Graph as the resource of a graph-app-role row (its well-known application id). #>
    return [ordered]@{ name = 'Microsoft Graph'; appId = '00000003-0000-0000-c000-000000000000' }
}

function Get-PimRightsSetupMapFromSource {
    <#
      PURE (reads a file). A role-name -> appRole-id hashtable literal assigned to -Variable in tools\setup\_PimSetupShared.ps1,
      READ BY PARSING the file (never dot-sourced). Throws when the map is missing, not a literal, or empty -- a list built from
      no grant set proves nothing. -AllowEmpty: an EMPTY literal (@{}) is a real, deliberate set -- the web identity's Graph set
      is empty since 3.1.42 (GRAPH-PICKER: the pickers read PIM's database); a missing or non-literal map still throws.
    #>
    param([Parameter(Mandatory)][string]$Variable, [string]$Path = (Join-Path (Get-PimRightsListRoot) 'tools\setup\_PimSetupShared.ps1'), [switch]$AllowEmpty)
    if (-not (Test-Path -LiteralPath $Path)) { throw "the Graph grant source is missing: $Path" }
    $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$errs)
    $asg = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left.Extent.Text)" -ieq $Variable }, $true))
    if (-not $asg.Count) { throw "no $Variable map in $Path" }
    $ht = @($asg[0].Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true))[0]
    if (-not $ht) { throw "$Variable in $Path is not a hashtable literal" }
    $map = [ordered]@{}
    foreach ($kv in $ht.KeyValuePairs) {
        $k = if ($kv.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst]) { "$($kv.Item1.Value)" } else { "$($kv.Item1.Extent.Text)".Trim("'", '"') }
        $v = "$($kv.Item2.Extent.Text)".Trim().Trim("'", '"')
        if ($k) { $map[$k] = $v.ToLowerInvariant() }
    }
    if (-not $map.Count -and -not $AllowEmpty) { throw "$Variable in $Path is empty" }
    return $map
}

function Get-PimRightsCodeGraphSets {
    <#
      PURE (reads the grant files). The Graph application permissions the CODE grants, per identity role:
        @{ engine = <name -> id>; web = ...; updater = ...; downlink = ... }   (ordered name -> appRole id)
    #>
    param([string]$SetupSharedPath = (Join-Path (Get-PimRightsListRoot) 'tools\setup\_PimSetupShared.ps1'),
          [string]$HybridGrantPath = (Join-Path (Get-PimRightsListRoot) 'tools\pim-hybrid-worker\Grant-PimHybridWorkerAccess.ps1'))
    $engine = Get-PimRightsSetupMapFromSource -Variable '$script:PimGraphAppRoles' -Path $SetupSharedPath
    # GRAPH-PICKER (2026-11-17): the web identity's Graph set is EMPTY -- the pickers and lookups read PIM's database
    $web = Get-PimRightsSetupMapFromSource -Variable '$script:PimGraphAppRolesManager' -Path $SetupSharedPath -AllowEmpty
    if (-not (Get-Command Get-PimUpdaterGraphAppRoles -ErrorAction SilentlyContinue)) { throw 'Get-PimUpdaterGraphAppRoles is not loaded (engine\_shared\PIM-UpdaterGraphRoles.ps1)' }
    $u = Get-PimUpdaterGraphAppRoles
    $updater = [ordered]@{}; foreach ($k in @($u.Keys)) { $updater["$k"] = "$($u[$k])".ToLowerInvariant() }
    $downlink = [ordered]@{}; foreach ($k in @($engine.Keys)) { $downlink["$k"] = $engine[$k] }
    # RIGHTS-IF-OPS-ROLES-1: the hybrid worker server's identity -- the Graph roles Grant-PimHybridWorkerAccess.ps1 grants
    # 3.1.84 review A (blocking, framework PUB-6 point 2): tools\pim-hybrid-worker is PRO code, left out of the Community payload
    # (solution.publish.json excludePaths). ABSENT = a Community install = no hybrid worker = an EMPTY set; a present but broken
    # grant source still throws. Before this, every Community updater's web-identity trim stopped at 'approved-unread'.
    $hybridAll = [ordered]@{}
    if (Test-Path -LiteralPath $HybridGrantPath) { $hybridAll = (Get-PimRightsHybridWorkerGraphSet -Path $HybridGrantPath).all }
    return [ordered]@{ engine = $engine; web = $web; updater = $updater; downlink = $downlink; 'hybrid-worker' = $hybridAll }
}

function Get-PimRightsGraphAppRoleIds {
    <#
      PURE. LITERAL. Microsoft Graph application-permission ids (Microsoft's well-known ids) for the roles a grant script names
      by VALUE only (it resolves the id from Graph at run time): today the hybrid worker's four. A name the grant code uses that
      is not here makes Get-PimRightsHybridWorkerGraphSet THROW -- the list never carries a role without its id.
    #>
    return [ordered]@{
        'Group.Read.All'                                 = '5b567255-7703-4780-807c-7be8301ae99b'
        'User.Read.All'                                  = 'df021288-bdef-4463-88db-98f22de89214'
        'PrivilegedAssignmentSchedule.Read.AzureADGroup' = 'cd4161cb-f098-48f8-a884-1eda9a42434c'
        'Mail.Send'                                      = 'b633e1c5-b582-4048-a93e-9f11b44c7e96'
    }
}

function Get-PimRightsHybridWorkerGraphSet {
    <#
      PURE (reads a file). RIGHTS-IF-OPS-ROLES-1: the Graph application roles tools\pim-hybrid-worker\Grant-PimHybridWorkerAccess.ps1
      grants the hybrid worker server's identity -- READ BY PARSING the script (never run): `$want = @('<role>', ...)` = always
      granted, `$want += '<role>'` = only on the customer's switch (-GrantMailSend). Returns @{ all = <ordered name -> id>;
      optional = @(<names>) }. Throws when the script or its `$want` list is missing, or a name has no known id.
    #>
    param([string]$Path = (Join-Path (Get-PimRightsListRoot) 'tools\pim-hybrid-worker\Grant-PimHybridWorkerAccess.ps1'))
    if (-not (Test-Path -LiteralPath $Path)) { throw "the hybrid worker grant source is missing: $Path" }
    $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$errs)
    $asg = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left.Extent.Text)" -ieq '$want' }, $true))
    $base = @($asg | Where-Object { "$($_.Operator)" -eq 'Equals' })
    if (-not $base.Count) { throw "no `$want list in $Path" }
    $strs = { param($node) @($node.Right.FindAll({ param($x) $x -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { "$($_.Value)" } | Where-Object { $_ }) }
    $always = @(& $strs $base[0])
    $optional = @($asg | Where-Object { "$($_.Operator)" -eq 'PlusEquals' } | ForEach-Object { & $strs $_ })
    if (-not $always.Count) { throw "the `$want list in $Path is empty" }
    $ids = Get-PimRightsGraphAppRoleIds
    $all = [ordered]@{}
    foreach ($n in @($always + $optional)) {
        if (-not $ids.Contains($n)) { throw "Get-PimRightsHybridWorkerGraphSet: '$n' (granted by $Path) has no known Graph app role id -- add it to Get-PimRightsGraphAppRoleIds" }
        $all[$n] = $ids[$n]
    }
    return @{ all = $all; optional = $optional }
}

function Get-PimRightsGraphRowWhen {
    <#
      PURE. A Graph row whose when / featureKey differs from its identity's: the hybrid worker's Mail.Send is granted ONLY when the
      customer passes -GrantMailSend (Grant-PimHybridWorkerAccess.ps1) -- a feature row on the declared key 'hybrid-mail-send'.
      $null = the identity's own when.
    #>
    param([string]$Identity, [string]$Role)
    # PERMISSIONS-FEATURE-GRANTS-1: a feature right of the engine set (engine + the downlink, which gets the engine set) is granted
    # only while its feature is on (engine\_shared\PIM-GraphFeatureRights.ps1 Get-PimGraphFeatureRights) -- a feature row on its key
    if ($Identity -in @('engine', 'downlink') -and (Get-Command Get-PimGraphFeatureRights -ErrorAction SilentlyContinue)) {
        $fr = Get-PimGraphFeatureRights
        if ($fr.Contains($Role)) { return @{ when = 'feature'; featureKey = "$($fr[$Role])" } }
    }
    # PIM-CUSTOM-EXT-1 (3.1.104): an OPTIONAL read right of the engine set -- granted, but never MISSING for an install (one
    # read-only view says "not read" without it): when=feature on its declared key (Get-PimGraphOptionalReadRights)
    if ($Identity -in @('engine', 'downlink') -and (Get-Command Get-PimGraphOptionalReadRights -ErrorAction SilentlyContinue)) {
        $or = Get-PimGraphOptionalReadRights
        if ($or.Contains($Role)) { return @{ when = 'feature'; featureKey = "$($or[$Role])" } }
    }
    if ($Identity -eq 'hybrid-worker') {
        $opt = @(); try { $opt = @((Get-PimRightsHybridWorkerGraphSet).optional) } catch { $opt = @() }
        # another optional role gets a key nobody declared, so tests\Test-PimRightsList.ps1 A5 fails until it is declared
        if ($opt -contains $Role) { return @{ when = 'feature'; featureKey = $(if ($Role -eq 'Mail.Send') { 'hybrid-mail-send' } else { "hybrid-optional-$Role" }) } }
    }
    return $null
}

function Get-PimRightsUndeclaredWriteRoles {
    <#
      PURE. PERMISSIONS-FEATURE-GRANTS-1 (framework PERMISSIONS-DECLARED-1): every Microsoft Graph *.ReadWrite.* application
      permission in the list must be DECLARED -- a feature right (Get-PimGraphFeatureRights) is when=feature with EXACTLY its
      catalog key; any other must be a core right with its reason (Get-PimGraphCoreWriteRights, 20+ characters). Returns the
      violations as '<right id>: <why>' (empty = every write role declared). -List: a rights list (Get-PimApprovedRightsList
      or a crafted one); -FeatureRights / -CoreWrites / -CatalogKeys: test seams.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$List,
          [System.Collections.IDictionary]$FeatureRights = (Get-PimGraphFeatureRights),
          [System.Collections.IDictionary]$CoreWrites = (Get-PimGraphCoreWriteRights),
          [string[]]$CatalogKeys = @())
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($id in @($List.identities)) {
        foreach ($rt in @($id.rights)) {
            if ("$($rt.kind)" -ne 'graph-app-role' -or "$($rt.when)" -eq 'kept') { continue }
            $role = "$($rt.role)"
            if ($role -notmatch '(?i)\.ReadWrite\.') { continue }
            $fk = if ($rt.Contains('featureKey')) { "$($rt.featureKey)" } else { '' }
            if ($FeatureRights.Contains($role)) {
                $want = "$($FeatureRights[$role])"
                if ("$($rt.when)" -ne 'feature' -or $fk -ne $want) { $bad.Add("$($rt.id): a feature right of '$want' listed when=$($rt.when)$(if ($fk) { " featureKey=$fk" }) -- it must be when=feature with featureKey $want") }
                elseif (@($CatalogKeys).Count -and $CatalogKeys -notcontains $want) { $bad.Add("$($rt.id): featureKey $want is not a feature catalog key") }
                continue
            }
            if (-not $CoreWrites.Contains($role) -or "$($CoreWrites[$role])".Trim().Length -lt 20) { $bad.Add("$($rt.id): a Graph write role that is neither a feature right (when=feature + its catalog key) nor a declared core right with a reason") }
        }
    }
    return @($bad.ToArray())
}

function Get-PimRightsGraphPurpose {
    <#
      PURE. What a Graph application permission is for, in plain words (the 'feature' field). -Identity picks an identity's
      own wording first. '' = no text (tests\Test-PimRightsList.ps1 fails on a code-granted role without one).
    #>
    param([Parameter(Mandatory)][string]$Role, [string]$Identity = '')
    $own = @{
        # 2026-11-17: no updater purpose text for the PIM-for-Groups rights (PrivilegedAssignmentSchedule, RoleManagementPolicy) -- the
        # updater holds no PIM-for-Groups right since framework G5a (3.1.26), and its SQL admin group step is retired
        'updater|GroupMember.Read.All'                                = 'Reads the SQL admin group and the database job identity''s memberships, and the web identity''s group memberships for its trim (read only)'
        'updater|Application.Read.All'                                = 'Reads the database job identity''s service principal memberships, and the web identity''s app roles and memberships for its trim (read only)'
        'updater|Application.ReadWrite.OwnedBy'                       = 'Changes only the PIM app registrations it owns'
        'updater|User.ReadBasic.All'                                  = 'Reads the SuperAdmins'' mail addresses for the alert recipients (basic profile only)'
        # RIGHTS-IF-OPS-ROLES-1: the hybrid worker server's identity (tools\pim-hybrid-worker\Grant-PimHybridWorkerAccess.ps1)
        'hybrid-worker|Group.Read.All'                                 = 'Hybrid AD: reads which Entra groups map to Active Directory groups (read only)'
        'hybrid-worker|User.Read.All'                                  = 'Hybrid AD: reads the users to mirror into Active Directory (read only)'
        'hybrid-worker|PrivilegedAssignmentSchedule.Read.AzureADGroup' = 'Hybrid AD: reads the active PIM-for-Groups members the just-in-time membership mirrors (read only)'
        'hybrid-worker|Mail.Send'                                      = 'Hybrid AD: mails the initial password of a new AD admin account -- only when the customer grants it (-GrantMailSend)'
        # GRAPH-PICKER (2026-11-17): no 'web|...' entry -- the web identity holds no Graph permission (the pickers and the user /
        # group lookups read PIM's database, written by the engine; proven live on 3.1.40 / 3.1.41)
    }
    $k = "$Identity|$Role"
    if ($own.ContainsKey($k)) { return $own[$k] }
    $all = @{
        'Directory.Read.All'                                   = 'Reads users, groups and roles to compare what is defined with what is live'
        'User.ReadWrite.All'                                   = 'Creates and manages the admin accounts PIM defines'
        'Group.ReadWrite.All'                                  = 'Creates and manages the PIM groups'
        'RoleManagement.ReadWrite.Directory'                   = 'Creates role-assignable groups and manages their members and owners'
        'RoleEligibilitySchedule.ReadWrite.Directory'          = 'Assigns Entra directory roles (eligible)'
        'RoleEligibilitySchedule.Remove.Directory'             = 'Removes eligible Entra role assignments PIM manages'
        'RoleAssignmentSchedule.ReadWrite.Directory'           = 'Assigns Entra directory roles (active)'
        'RoleAssignmentSchedule.Remove.Directory'              = 'Removes active Entra role assignments PIM manages'
        'RoleManagement.Read.All'                              = 'Reads role definitions and assignments'
        'RoleManagementPolicy.ReadWrite.Directory'             = 'Sets the Entra role activation policies (duration, MFA, approval)'
        'RoleManagementPolicy.ReadWrite.AzureADGroup'          = 'Sets the PIM for Groups activation policies (duration, MFA, approval)'
        'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup' = 'Eligible group assignments (PIM for Groups)'
        'PrivilegedEligibilitySchedule.Remove.AzureADGroup'    = 'Removes eligible group assignments PIM manages'
        'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup'  = 'Active group assignments (PIM for Groups)'
        'PrivilegedAssignmentSchedule.Remove.AzureADGroup'     = 'Removes active group assignments PIM manages'
        'AdministrativeUnit.ReadWrite.All'                     = 'Administrative units and their scoped roles'
        'UserAuthenticationMethod.ReadWrite.All'               = 'Issues and resets Temporary Access Passes for new admin accounts'
        'Domain.Read.All'                                      = 'Resolves the tenant default domain for admin account names'
        'Policy.Read.All'                                      = 'Reads the Temporary Access Pass policy (one-time use, lifetime)'
        'AccessReview.Read.All'                                = 'Reads access reviews (the engine records them for the pages)'
        'AccessReview.ReadWrite.All'                           = 'Creates the group access reviews'
        # PERMISSIONS-FEATURE-GRANTS-1 (Invardia ruling 2026-12-11): a CORE right, not gated on connectors.apps
        'AppRoleAssignment.ReadWrite.All'                      = 'core: NEW-SUPERADMIN-SIGNIN (owner 2026-11-10) + access-request sync -- assigns each new SuperAdmin to the PIM Manager sign-in application and keeps the access request API assignments; also enterprise-application role delegations'
        'Application.Read.All'                                 = 'Reads the target application of an enterprise-application role'
        'RoleManagement.ReadWrite.Defender'                    = 'Defender XDR role delegations (given at setup; does nothing until the workload connectors feature is on)'
        'DeviceManagementRBAC.ReadWrite.All'                   = 'Intune role and scope-tag delegations (given at setup; does nothing until the workload connectors feature is on)'
        # PIM-CUSTOM-EXT-1 (3.1.104): optional, read only
        'PrivilegedAccess-CustomExt.Read.All'                  = 'Reads Microsoft''s PIM custom extensions for the Policy templates page (read only; optional: without it that list says it was not read)'
    }
    if ($all.ContainsKey($Role)) { return $all[$Role] }
    return ''
}

function Get-PimRightsListNotListedRoles {
    <#
      PURE. Identity roles of the standard (engine\_shared\PIM-IdentitySplit.ps1 Get-PimIdentityRoleWords) that the list does
      not carry, with the reason. Nothing else may be missing (tests\Test-PimRightsList.ps1).
    #>
    return [ordered]@{
        mcp = 'no setup or updater code deploys an id-pim-mcp identity or grants it a right: the MCP server runs inside the web app (/mcp) as id-pim-web'
    }
}

function Get-PimRightsListExtraFeatureKeys {
    <#
      PURE. featureKeys this list uses that are not keys of engine\_shared\PIM-FeatureCatalog.ps1, with the reason. Every other
      featureKey must be a catalog key (tests\Test-PimRightsList.ps1).
    #>
    return [ordered]@{
        # Invardia 2026-11-10 (RIGHTS-LIVE-1): an install that pulls with a SHARED registry identity gives its workload
        # identities no AcrPull of their own -- 'always' made that a false MISSING. The heartbeat reports this key (RIGHTS-1.8,
        # optionalComponents): on = the identity pulls with its own AcrPull. Downlink / publish / requests keep their own feature.
        # UPDATER-HEAL-1 (Invardia 2026-12-25): until the shared image job says that it repairs the updater
        'engine-repairs-updater' = 'The engine puts the update job back on its last good image until the image job reports that it does so itself; an installation that has the right keeps it. Not a catalog gate -- the setup step engine-updater-right reports it.'
        'own-registry-pull' = 'The identity pulls its image from the install''s registry with its OWN AcrPull (not a shared registry identity); reported on the heartbeat as an optional component.'
        # SEC-10 (framework 4 "secrets in Key Vault only"; Invardia ruling 2026-11-11): on once the install's secrets were moved to
        # Key Vault references (tools\setup\Move-PimSecretsToKeyVault.ps1) -- before that no identity holds the right.
        'secrets-in-keyvault' = 'The install''s secrets were moved into its own Key Vault (Move-PimSecretsToKeyVault.ps1): the apps and jobs read them as Key Vault references with their own identity. Not a catalog gate -- the setup step keyvault-secrets-only reports it.'
        # RIGHTS-IF-OPS-ROLES-1: the hybrid worker's Mail.Send is granted only on the customer's switch -GrantMailSend
        # (tools\pim-hybrid-worker\Grant-PimHybridWorkerAccess.ps1); without it a new AD admin account is HELD and reported.
        # CUSTOMER-TRUST-LAYER-1 (Invardia ruling 2026-12-09): on while Invardia support has set up the customer's CA certificate
        # (Set-PimCustomerTrustCa.ps1); off by default, never self-service.
        'customer-trust-layer' = 'Invardia support set up the customer''s CA certificate for a firewall that inspects TLS (Set-PimCustomerTrustCa.ps1): the jobs read the one Key Vault secret customer-trust-ca. Off by default; the heartbeat field TrustLayer reports it.'
        # NAMING-PROGRAMME-1: the private-SQL setup identity holds its rights only at an install made with -SqlPrivateEndpoint
        'private-sql' = 'The install''s SQL server is private (New-PimHostingPrerequisites.ps1 -SqlPrivateEndpoint): the SQL setup identity administers the database from inside the network. Not a catalog gate -- an install choice.'
        # PIM-CUSTOM-EXT-1 (3.1.104, owner 2026-12-19): an optional READ right (engine\_shared\PIM-GraphFeatureRights.ps1
        # Get-PimGraphOptionalReadRights). Granted with the engine set; never missing for an install.
        'pim-custom-extensions' = 'Optional read right: the daily job custom-extensions lists Microsoft''s PIM custom extensions and the role and group settings that use them (Policy templates page, read only). Without it only that list says it was not read. Not a catalog gate.'
        'hybrid-mail-send' ='The customer granted the hybrid worker Mail.Send (Grant-PimHybridWorkerAccess.ps1 -GrantMailSend) so it can mail the initial password of a new AD admin account; not granted by default.'
        'azure-rbac' ='Azure resource role delegations (the workload connector id, engine\_shared\PIM-PermissionHealth.ps1 Get-PimWorkloadConnectorRequirements). Free and not a catalog gate: the engine needs User Access Administrator only where the store defines Azure scopes (engine\_shared\PIM-EngineAzureAccess.ps1, 95.2k)'
    }
}

function Get-PimRightsAzureTable {
    <#
      PURE. Every Azure role assignment (and the one Entra directory role) the setup / updater code grants a PIM identity --
      one row per grant, with the code that makes it. Role ids are Microsoft's built-in role definition ids (Learn:
      azure/role-based-access-control/built-in-roles; the Entra one: entra/identity/role-based-access-control/permissions-reference).
      Keys: identity, key (the id suffix), kind, role, roleId, scope, scopeNote, when, featureKey, feature, source.
    #>
    $reader = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'; $uaa = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
    $acr = '7f951dda-4ed3-4680-a7ca-43fe172d538d'; $stdc = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
    $jobsOp = 'b9a307c4-5aa3-4b52-ba60-2b17c136cd7b'; $kvCseu = 'e147488a-f6f5-4113-8e2d-b22465e65bf6'
    $contrib = 'b24988ac-6180-42a0-ab88-20f7382dd24c'; $sbdc = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'; $kvcu = '12338af0-0e69-4776-bea7-57ae8d297424'
    $fabric = 'a9ea8996-122f-4c74-9520-8edcd192826c'; $paa = '7be44c8a-adaf-4e2a-84d6-ab2649e08a13'
    $r = { param($identity, $key, $kind, $role, $roleId, $scope, $scopeNote, $when, $featureKey, $feature, $source)
        [ordered]@{ identity = $identity; key = $key; kind = $kind; role = $role; roleId = $roleId; scope = $scope; scopeNote = $scopeNote
                    when = $when; featureKey = $featureKey; feature = $feature; source = $source } }
    $rows = @(
        # ---- engine (the engine job's identity)
        (& $r 'engine' 'reader@subscription' 'azure-rbac' 'Reader' $reader 'subscription' 'the hosting subscription' 'always' '' 'Reads Azure in the hosting subscription (Discovery, the Azure half of the tenant cache)' 'tools\setup\Setup-PimContainers.ps1 Grant-PimMiAzureRbac (-AzureRbacRoles default Reader; Get-PimAzureRbacPlan scope /subscriptions/<sub>)')
        (& $r 'engine' 'reader@tenant-root' 'azure-rbac' 'Reader' $reader 'tenant-root' 'the Tenant Root Group (its id is the tenant id)' 'always' '' 'Discovery lists management groups and subscriptions (read only)' 'tools\setup\_PimSetupShared.ps1 Get-PimEngineRootAzurePlan / Grant-PimEngineRootAzureAccess (PIM 97)')
        (& $r 'engine' 'reader@engine-job' 'azure-rbac' 'Reader' $reader 'resource' 'the engine job itself (caj-pim-engine / ca-pim-tick)' 'always' '' 'Reads its own job executions (one engine run at a time)' 'tools\setup\Initialize-PimHostingAccess.ps1 (Reader on the tick job)')
        # UPDATER-HEAL-1: 'feature', not 'always' -- the right goes once the image job repairs the update job (Get-PimEngineUpdaterRightsRemovable).
        # Until then the updater names the feature as needed, and the live check counts the right as missing when it is not there (-NeededFeatures)
        (& $r 'engine' 'contributor@updater-job' 'azure-rbac' 'Contributor' $contrib 'resource' 'the updater job only' 'feature' 'engine-repairs-updater' 'Puts the updater job back on its last good image' 'tools\setup\_PimSetupShared.ps1 Grant-PimEngineUpdaterJobAccess (Deploy-PimUpdateJob.ps1, Initialize-PimHostingAccess.ps1)')
        # 'kept' (Invardia 2026-12-27): it may be there and is never missed -- a new installation does not get it, so 'feature' made a false gap
        (& $r 'engine' 'container-apps-jobs-operator@updater-job' 'azure-rbac' 'Container Apps Jobs Operator' $jobsOp 'resource' 'the updater job only' 'kept' '' 'Not used any more and not given any more; an installation made before 3.1.118 can still have it' 'no code gives it since 3.1.118, and nothing takes it away')
        (& $r 'engine' 'user-access-administrator@defined-scopes' 'azure-rbac' 'User Access Administrator' $uaa 'subscription' 'each top Azure scope the store defines (subscription, management group or resource group of PIM-Assignments-Azure-Resources / PIM-Definitions-Resources) -- never Owner' 'feature' 'azure-rbac' 'Assigns Azure resource roles (eligible / active) and sets their PIM policies where Azure delegations are defined' 'engine\_shared\PIM-EngineAzureAccess.ps1 (95.2k) + engine\_shared\PIM-EngineAzureScopeTrim.ps1 (4.3); tools\setup\_PimWorkloadPrereqRunner.ps1 Invoke-PimPrereqAzureRbac')
        (& $r 'engine' 'user-access-administrator@tenant-root' 'azure-rbac' 'User Access Administrator' $uaa 'tenant-root' 'only with the install opt-in -EngineAzureRootUserAccessAdmin; then it replaces the per-scope grants' 'feature' 'azure-rbac' 'Assigns Azure resource roles at every subscription (opt-in)' 'tools\setup\_PimSetupShared.ps1 Get-PimEngineRootAzurePlan -IncludeUserAccessAdministrator')
        (& $r 'engine' 'storage-table-data-contributor@rfa-store' 'azure-rbac' 'Storage Table Data Contributor' $stdc 'resource' 'the RFA broker''s storage account' 'feature' 'rfa.portal' 'Pulls the requests and answers of the RFA portal / access request API' 'tools\setup\_PimRfaBrokerPlan.ps1 (role-engine-<id>), tools\setup\Deploy-PimRfaBroker.ps1')
        # 2026-11-17 (owner kept it 2026-11-13): the engine's ONE custom role. A managing tenant whose bundle store is reached over
        # the internet (access publicSigned) lets the engine set that store's network rules for the enrolled tenants. Its role
        # definition is created per install (a new guid, the storage account in its name), so the row has NO roleId: it is
        # matched by its NAME PREFIX (Get-PimRightsCustomRolePrefix / Test-PimRightsRoleNameMatch).
        (& $r 'engine' 'bundle-store-network-rules@bundle-store' 'azure-rbac' 'PIM Manager bundle store network rules - <account>' '' 'resource' 'the managing tenant''s bundle store (one storage account) only, and only when that store is reached over the internet (access publicSigned); a custom role with Microsoft.Storage/storageAccounts/read + write only -- no data access, no keys. Its id differs per install: matched by the name prefix' 'feature' 'msp.downlink' 'The enrolled-tenants job reads the bundle store and sets its network rules, so each enrolled managed tenant can reach the signed bundle' 'tools\setup\Publish-PimEnrollmentFacts.ps1 (step enrollment, -Access publicSigned: creates the custom role and assigns it to the engine); used by engine\msp\PIM-InvardiaEnrollment.ps1 Invoke-PimEnrolledTenantsJob')
        (& $r 'engine' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry' 'feature' 'own-registry-pull' 'Pulls the engine image' 'tools\setup\Setup-PimContainers.ps1 (AcrPull per workload identity); engine\_shared\PIM-IdentityMove.ps1 Get-PimIdentityMoveRoleNeeds')
        (& $r 'engine' 'fabric-administrator@tenant' 'entra-directory-role' 'Fabric Administrator' $fabric 'tenant' 'directory scope / (active, permanent); older tenants show it as Power BI Administrator' 'feature' 'connectors.powerbi' 'Gives Power BI workspace roles through the Fabric admin API' 'tools\setup\_PimWorkloadPrereqRunner.ps1 (powerbi.fabricAdmin, Initialize-PimWorkloadPrereqs.ps1 -Workload PowerBI -GrantFabricAdministrator)')
        # ADMIN-DISABLE-PROTECTED-1 (b) (OWNER DECISION 2026-11-25: every install, "it is core in the solution"): Entra protects an
        # admin that is a member (eligible or active) of a role-assignable group -- its accountEnabled needs this role
        (& $r 'engine' 'privileged-authentication-administrator@tenant' 'entra-directory-role' 'Privileged Authentication Administrator' $paa 'tenant' 'directory scope / (active, permanent); the built-in role is only assigned, never changed' 'always' '' 'Disable and re-enable admin accounts that are members of role-assignable groups (Entra protects them; needed for RFA and offboarding)' 'tools\setup\_PimSetupShared.ps1 $script:PimEngineDirectoryRoles / Grant-PimEngineDirectoryRoles (Setup-PimContainers.ps1, Initialize-PimHostingAccess.ps1); the fix: tools\setup\Grant-PimEnginePermissions.ps1 -DirectoryRoles')
        # ---- web (the web app's identity)
        (& $r 'web' 'reader@install-rg' 'azure-rbac' 'Reader' $reader 'install-rg' 'the PIM resource group only (never the subscription)' 'always' '' 'The System Documentation reads the installation''s own architecture' 'tools\setup\_PimSetupShared.ps1 Get-PimManagerRgReaderScope / Grant-PimManagerRgReader')
        # SECURE-WEB-1 (framework 12.11f, 2026-11-14): the web identity holds NO job right any more (it was 'Container Apps Jobs
        # Operator' on the engine job: a job start accepts a container override, so the internet-facing app could run a command
        # as the engine). Commit / Run now wait for the next scheduled start of the engine job.
        # SECURE-WEB-1 (3.1.26, owner: "the internet-facing identity has NO Key Vault edge"): the web holds NO Key Vault role. The
        # signin-front container is retired fleet-wide (its Key Vault Crypto Service Encryption User on the key signin-front went
        # with it) and the break-glass check reads a verifier in the PIM database (its Key Vault Secrets User on the one secret
        # PIM-EmergencyPasscode went too). What it gains is a DATA role on its OWN data: the token store of Microsoft's built-in
        # sign-in (one blob container, not the account) -- not a never-right, so the SECURE-WEB-1 lint stays green.
        (& $r 'web' 'storage-blob-data-contributor@token-store-container' 'azure-rbac' 'Storage Blob Data Contributor' $sbdc 'resource' 'the token-store container pim-auth-tokens in the install''s storage account only (not the account)' 'always' '' 'Microsoft''s built-in sign-in in front of the web app keeps its sign-in tokens there (the token store)' 'tools\setup\Set-PimManagerEasyAuth.ps1 (the token store: Storage Blob Data Contributor on the container pim-auth-tokens)')
        (& $r 'web' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry' 'feature' 'own-registry-pull' 'Pulls the web app image' 'tools\setup\Setup-PimContainers.ps1 (AcrPull per workload identity)')
        # ---- updater (the update job's identity)
        (& $r 'updater' 'contributor@install-rg' 'azure-rbac' 'Contributor' $contrib 'install-rg' 'the PIM resource group only; also on the registry itself when it lives in another resource group' 'always' '' 'Keeps the install''s own resources in shape on every run (its converge steps). Held on purpose and never wider than the PIM resource group: this identity is as strong as the release signature it verifies. Rolls the web app and the jobs to the approved image and builds it in the registry; after a healthy update deletes the images older than the previous release from the install''s own registry (IMAGE-PRUNE); after the roll reads the web identity''s role assignments for its trim -- it removes none with this role (Contributor cannot delete a role assignment), they are reported. Stops a job run that has hung (no progress for a long time) so it does not block the job.' 'tools\setup\Deploy-PimUpdateJob.ps1 (step 2)')
        (& $r 'updater' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry' 'feature' 'own-registry-pull' 'Pulls its own image' 'tools\setup\Deploy-PimUpdateJob.ps1 (step 2)')
        # ---- downlink (the managed-tenant pull job's identity)
        (& $r 'downlink' 'reader@downlink-job' 'azure-rbac' 'Reader' $reader 'resource' 'the pull job itself' 'feature' 'msp.downlink' 'Reads the status of its own earlier runs (cadence gate)' 'tools\setup\Deploy-PimDownlinkJob.ps1, engine\_shared\PIM-JobSelfId.ps1')
        (& $r 'downlink' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry' 'feature' 'msp.downlink' 'Pulls the engine image' 'tools\setup\Deploy-PimDownlinkJob.ps1 (post-create grant)')
        # ---- publish (the managing tenant's baseline publish job's identity)
        (& $r 'publish' 'storage-blob-data-contributor@bundle-container' 'azure-rbac' 'Storage Blob Data Contributor' $sbdc 'resource' 'the bundle container only (not the account)' 'feature' 'msp.downlink' 'Writes the signed baseline bundle' 'engine\msp\PIM-BaselinePublish.ps1 Get-PimBaselinePublishJobGrants')
        (& $r 'publish' 'key-vault-crypto-user@signing-key' 'azure-rbac' 'Key Vault Crypto User' $kvcu 'resource' 'the signing key only (not the vault)' 'feature' 'msp.downlink' 'Signs the bundle and reads the public half' 'engine\msp\PIM-BaselinePublish.ps1 Get-PimBaselinePublishJobGrants')
        (& $r 'publish' 'reader@publish-job' 'azure-rbac' 'Reader' $reader 'resource' 'the publish job itself' 'feature' 'msp.downlink' 'Reads the status of its own earlier runs (cadence gate)' 'tools\setup\Deploy-PimBaselinePublishJob.ps1, engine\_shared\PIM-JobSelfId.ps1')
        (& $r 'publish' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry' 'feature' 'msp.downlink' 'Pulls its own image' 'tools\setup\Deploy-PimBaselinePublishJob.ps1')
        # ---- id-pim-msp-build (DATA-PIM-008: the MSP build host's managed identity; role word of the standard id-<p>-<role>) -- a CUSTOM role (per key, no roleId, matched by
        # its name prefix): ONE data action Microsoft.KeyVault/vaults/keys/sign/action, assignable and assigned at the key only.
        # In a vault on access policies the same right is a policy with keys = sign only (no get, no list, no export).
        (& $r 'msp-build' 'key-sign-only@deploy-key' 'azure-rbac' 'PIM Manager deploy key sign only - <vault-key>' '' 'resource' 'the deploy identity''s certificate key in the managing company''s Key Vault only (not the vault); keys/sign only -- no get, no export' 'feature' 'msp.downlink' 'The MSP build signs the deploy identity''s sign-in through Key Vault; no key on the build host' 'tools\setup\New-PimDeployIdentity.ps1 -SignOnlyPrincipalId; engine\_shared\PIM-KeyVaultCert.ps1 Grant-PimKvSignOnly')
        # ---- requests (the RFA broker app's identity)
        (& $r 'requests' 'storage-table-data-contributor@rfa-store' 'azure-rbac' 'Storage Table Data Contributor' $stdc 'resource' 'the RFA broker''s storage account (its only Azure data right)' 'feature' 'rfa.portal' 'Keeps the requests, PINs and sessions of the RFA portal / access request API' 'tools\setup\_PimRfaBrokerPlan.ps1 (role-app), tools\setup\Deploy-PimRfaBroker.ps1')
        (& $r 'requests' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry' 'feature' 'rfa.portal' 'Pulls the broker image' 'engine\_shared\PIM-IdentityMove.ps1 Get-PimIdentityMoveRoleNeeds')
        # ---- dbinit (the database job's identity)
        (& $r 'dbinit' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry' 'feature' 'own-registry-pull' 'Pulls its own image' 'engine\_shared\PIM-IdentityMove.ps1 Get-PimIdentityMoveRoleNeeds')
        # ---- docs (the installation documentation job's identity; internal role key 'asbuilt')
        (& $r 'docs' 'storage-blob-data-contributor@asbuilt-container' 'azure-rbac' 'Storage Blob Data Contributor' $sbdc 'resource' 'the asbuilt container only' 'always' '' 'Writes the installation documentation PDF' 'tools\setup\Deploy-PimAsBuiltJob.ps1 (step 4), tools\setup\Initialize-PimHostingAccess.ps1')
        (& $r 'docs' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry' 'feature' 'own-registry-pull' 'Pulls its own image' 'tools\setup\Deploy-PimAsBuiltJob.ps1 (step 2)')
        # ---- RIGHTS-IF-OPS-ROLES-1 (framework SECURITY-BASELINE-1 point 4, 2026-12-07): PIM's two OPS jobs (internal\ops\jobs) run in
        # Invardia's environment with PIM's own identities id-pim-image-patch / id-pim-events (PIM's build resource group). PIM grants
        # them NOTHING: Invardia grants these rights. Each row = what the job's code uses. Their app role on Invardia's API
        # (Invardia.Publisher.pim-manager / Invardia.Events.pim-manager) is not a kind of the invardia-rights/1 format (Graph /
        # Defender app roles, Azure roles, directory roles) and is not listed; framework/naming-standard.json carries it.
        (& $r 'image-patch' 'acrpull@build-registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'PIM''s own build registry (in PIM''s build resource group) only' 'always' '' 'Pulls the image-patch job''s own image' 'internal\ops\jobs\PIM-OpsJobs.ps1 (the job''s registries entry names its own identity); internal\ops\jobs\Deploy-PimOpsJobs.ps1 -AcrPullGranted (granted by Invardia)')
        (& $r 'image-patch' 'storage-queue-data-message-processor@wake-queue' 'azure-rbac' 'Storage Queue Data Message Processor' '8a0f0c08-91a1-4084-bc3d-661d67233fed' 'resource' 'its own wake queue imgpatch-pim-manager in Invardia''s queue account only' 'always' '' 'Takes its wake messages off its own queue at the start of every run (GET + DELETE)' 'internal\ops\jobs\PIM-OpsJobs.ps1 Invoke-PimOpsWakeConsume / Get-PimOpsWakeQueue -Job image-patch (granted by Invardia)')
        (& $r 'image-patch' 'storage-queue-data-reader@wake-queue' 'azure-rbac' 'Storage Queue Data Reader' '19e7f393-937e-4f77-808e-94535e297925' 'resource' 'its own wake queue imgpatch-pim-manager in Invardia''s queue account only' 'always' '' 'The platform counts its wake messages with the job''s own identity (Event trigger) to start it' 'internal\ops\jobs\PIM-OpsJobs.ps1 Get-PimOpsWakeTrigger -Job image-patch (the azure-queue rule''s identity; granted by Invardia)')
        (& $r 'events' 'acrpull@build-registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'PIM''s own build registry (in PIM''s build resource group) only' 'always' '' 'Pulls the events job''s own image' 'internal\ops\jobs\PIM-OpsJobs.ps1 (the job''s registries entry names its own identity); internal\ops\jobs\Deploy-PimOpsJobs.ps1 -AcrPullGranted (granted by Invardia)')
        (& $r 'events' 'storage-queue-data-message-processor@wake-queue' 'azure-rbac' 'Storage Queue Data Message Processor' '8a0f0c08-91a1-4084-bc3d-661d67233fed' 'resource' 'its own wake queue events-pim-manager in Invardia''s queue account only' 'always' '' 'Takes its wake messages off its own queue at the start of every run (GET + DELETE)' 'internal\ops\jobs\PIM-OpsJobs.ps1 Invoke-PimOpsWakeConsume / Get-PimOpsWakeQueue -Job events (granted by Invardia)')
        (& $r 'events' 'storage-queue-data-reader@wake-queue' 'azure-rbac' 'Storage Queue Data Reader' '19e7f393-937e-4f77-808e-94535e297925' 'resource' 'its own wake queue events-pim-manager in Invardia''s queue account only' 'always' '' 'The platform counts its wake messages with the job''s own identity (Event trigger) to start it' 'internal\ops\jobs\PIM-OpsJobs.ps1 Get-PimOpsWakeTrigger -Job events (the azure-queue rule''s identity; granted by Invardia)')
        # ---- WATCH-JOB-1 / RECURRING-VALUE-1 (3.1.97; owner yes 2026-11-29 for the watch jobs "with their rights and small cost",
        # back office decision 3c3e8e43 "watch job like SI's (id-pim-watch, rights rows first)"): PIM's monthly deprecation watch
        # caj-pim-watch runs in Invardia's environment as its OWN identity id-pim-watch (PIM's build resource group). READ ONLY: it
        # proposes, it never applies. PIM grants it NOTHING: Invardia creates the identity and grants these rights. Its app role on
        # Invardia's API (Invardia.Watch.pim-manager, WATCH-ROLE-1: POST /api/tasks only) is not a kind of this format, like the
        # roles of image-patch / events above. No Graph role, no directory role, no Key Vault, no SQL, no customer install.
        (& $r 'watch' 'acrpull@build-registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'PIM''s own build registry (in PIM''s build resource group) only' 'always' '' 'Pulls the watch job''s own image (the ops jobs image)' 'internal\ops\jobs\PIM-WatchJob.ps1 Get-PimWatchJobPlan (the job''s registries entry names its own identity; granted by Invardia)')
        (& $r 'watch' 'cognitive-services-openai-user@invardia-openai' 'azure-rbac' 'Cognitive Services OpenAI User' '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd' 'resource' 'Invardia''s shared Azure OpenAI account only' 'always' '' 'The two AI readings of each new retirement notice (deployment chat, keyless)' 'internal\ops\jobs\PIM-WatchJob.ps1 Invoke-PimWatchClassify (granted by Invardia)')
        (& $r 'watch' 'storage-blob-data-contributor@watch-state' 'azure-rbac' 'Storage Blob Data Contributor' $sbdc 'resource' 'the ONE blob container pim-watch that keeps the job''s own state, not the account' 'always' '' 'Keeps what the job saw, the task not yet confirmed and the record of each month' 'internal\ops\jobs\PIM-WatchJob.ps1 Read-PimWatchBlob / Write-PimWatchBlob (granted by Invardia)')
        # ---- pull (the install's image-pull identity id-pim-pull; id-pim-<token> at an existing install) -- NAMING-PROGRAMME-1:
        # AcrPull on the install's own registry is its ONLY right (it is never a SQL admin group member, never Reader on a job,
        # never a database user: Invardia-agreed 2026-12-12)
        (& $r 'pull' 'acrpull@registry' 'azure-rbac' 'AcrPull' $acr 'resource' 'the install''s container registry acrpim<token> only' 'always' '' 'Pulls the image of every app / job that names it as its registry identity (the first pull happens before an app''s own identity exists)' 'tools\setup\New-PimHostingPrerequisites.ps1 step 5b (identity + grant, read back)')
        # ---- sqlsetup (the private-SQL setup identity id-pim-sqlsetup; id-pim-sql-<token> at an existing install) -- private SQL
        # only. Its SQL admin / group membership are outside the format: Get-PimRightsOutOfFormatRows.
        (& $r 'sqlsetup' 'key-vault-secrets-officer@first-superadmin-secret' 'azure-rbac' 'Key Vault Secrets Officer' 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7' 'resource' 'the ONE secret pim-first-superadmin in the install''s own Key Vault (never the vault); TEMPORARY -- removed once the first SuperAdmin is seeded' 'feature' 'private-sql' 'Seeds the first SuperAdmin at a private-SQL install' 'engine\_shared\PIM-FirstAdminSeed.ps1 (grant + read back); tools\pim-engine\dbinit-job-entry.ps1 (removal), Invoke-PimFirstAdminGrantTrim')
        # ---- hybrid-worker: NO Azure role (UPDATE-SIGNED-ONLY-1 removed the source-container Storage Blob Data Reader;
        # Remove-PimHybridWorker.ps1 takes an old grant off). Its rights are Graph (Get-PimRightsHybridWorkerGraphSet) + SQL +
        # Active Directory delegations, the last two outside the format.
    )
    # ---- SEC-10 (framework 4 "secrets in Key Vault only"; Invardia ruling 2026-11-11): Key Vault Secrets User at the install's
    # own vault (resource scope) for EXACTLY the identities that read a moved secret -- GENERATED from the mover's own reader
    # set (engine\_shared\PIM-SecretsToKeyVault.ps1 Get-PimSkvReaderRoles, code role keys; asbuilt is the docs identity)
    if (-not (Get-Command Get-PimSkvReaderRoles -ErrorAction SilentlyContinue)) { throw 'Get-PimSkvReaderRoles is not loaded (engine\_shared\PIM-SecretsToKeyVault.ps1)' }
    $cat = @(Get-PimRightsIdentityCatalog)
    foreach ($cr in @(Get-PimSkvReaderRoles)) {
        $id = @($cat | Where-Object { $_.codeRole -eq $cr })[0]
        if (-not $id) { throw "Get-PimSkvReaderRoles names '$cr', which is no identity of the rights list" }
        $rows += (& $r $id.role 'key-vault-secrets-user@install-vault' 'azure-rbac' (Get-PimSkvRoleName) (Get-PimSkvRoleId) 'resource' 'the install''s own Key Vault' 'feature' (Get-PimSkvFeatureKey) 'Reads its own secrets as Key Vault references (once they were moved into the install''s Key Vault)' 'tools\setup\Move-PimSecretsToKeyVault.ps1 (engine\_shared\PIM-SecretsToKeyVault.ps1 Invoke-PimSkvGrant; Get-PimSkvReaderRoles)')
    }
    # SEC-10 (Invardia decision 2026-11-11): the WRITER -- the install's own updater writes the moved secrets inside its update run
    # (Invoke-PimSkvUpdaterStep); granted once by the Support-app step (Move-PimSecretsToKeyVault.ps1 -GrantOnly), never by itself.
    # ALWAYS from 3.1.94 on (Invardia 2026-12-15; owner decision b8d8bc2c): no longer tied to the feature secrets-in-keyvault
    $wr = @($cat | Where-Object { $_.codeRole -eq (Get-PimSkvWriterRole) })[0]
    if (-not $wr) { throw "Get-PimSkvWriterRole names '$(Get-PimSkvWriterRole)', which is no identity of the rights list" }
    $rows += (& $r $wr.role 'key-vault-secrets-officer@install-vault' 'azure-rbac' (Get-PimSkvOfficerRoleName) (Get-PimSkvOfficerRoleId) 'resource' 'the install''s own Key Vault' 'always' '' 'Writes the install''s secrets into its own Key Vault and switches the apps and jobs to Key Vault references (the update run''s secrets step), and the one copy of the install key the image update job reads, removed with that job; granted by setup at a new install, once by the Support app at an existing one' 'engine\_shared\PIM-SecretsToKeyVault.ps1 Invoke-PimSkvUpdaterStep (tools\pim-engine\update-job-entry.ps1 step 2f-ter); granted by tools\setup\_PimInstallKeyVault.ps1 Invoke-PimInstallUpdaterVaultRight (a new install) or tools\setup\Move-PimSecretsToKeyVault.ps1 -GrantOnly')
    # CUSTOMER-TRUST-LAYER-1 (Invardia ruling 2026-12-09; a NEW RIGHT, owner-approved 1b081f4f, 2026-12-09): Key Vault
    # Secrets User on the ONE vault item customer-trust-ca (never the vault) for each JOB identity that reads the customer CA
    # layer's Key Vault reference -- only while the layer is set up (tools\setup\Set-PimCustomerTrustCa.ps1 gives it, -Remove takes
    # it off). The internet-facing identities (web, requests) get NOTHING: their apps take the value route.
    foreach ($ctRole in @('engine', 'updater', 'downlink', 'publish', 'dbinit', 'docs')) {
        $rows += (& $r $ctRole 'key-vault-secrets-user@customer-trust-secret' 'azure-rbac' 'Key Vault Secrets User' '4633458b-17de-408a-b874-0445c86b69e6' 'resource' 'the ONE secret customer-trust-ca in the install''s own Key Vault (never the vault), only while the customer CA layer is set up' 'feature' 'customer-trust-layer' 'Reads the customer''s CA certificate(s) for a firewall that inspects TLS (the job''s Key Vault reference)' 'engine\_shared\PIM-CustomerTrust.ps1 Add-PimCtItemRead / Remove-PimCtItemReads (tools\setup\Set-PimCustomerTrustCa.ps1; the setup re-run keep step)')
    }
    # SECURE-WEB-1 (3.1.26): no row for the web on the secret PIM-EmergencyPasscode any more -- the break-glass check reads the
    # verifier in the PIM database (engine\_shared\PIM-EmergencyVerifier.ps1); Set-PimEmergencyPassphrase.ps1 makes no grant.
    # ---- WAKE-1 (3.1.26, framework SECURE-WEB-1 point 1): the wake queue 'pim-wake' -- ONE queue in the install's own storage
    # account. The web may only SEND a message (a job name) to it; the wake job, which runs as the ENGINE identity, reads and
    # deletes it and the platform counts it. Granted by setup (Deploy-PimWakeJob.ps1); the updater only reports a missing one.
    $wkSrc = 'tools\setup\Deploy-PimWakeJob.ps1 (engine\_shared\PIM-Wake.ps1 Invoke-PimWakeConverge -Grant, Get-PimWakeRoleIds)'
    $wkScope = 'the wake queue pim-wake in the install''s own storage account only (not the account)'
    $rows += (& $r 'web' 'storage-queue-data-message-sender@wake-queue' 'azure-rbac' 'Storage Queue Data Message Sender' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a' 'resource' $wkScope 'always' '' 'Commit / Run now put one wake message (the job name only) on the wake queue, so the engine starts within a minute' $wkSrc)
    $rows += (& $r 'engine' 'storage-queue-data-message-processor@wake-queue' 'azure-rbac' 'Storage Queue Data Message Processor' '8a0f0c08-91a1-4084-bc3d-661d67233fed' 'resource' $wkScope 'always' '' 'The wake job (caj-pim-wake, as the engine identity) reads and deletes the wake message, checks its age and name, then runs the engine once' $wkSrc)
    $rows += (& $r 'engine' 'storage-queue-data-reader@wake-queue' 'azure-rbac' 'Storage Queue Data Reader' '19e7f393-937e-4f77-808e-94535e297925' 'resource' $wkScope 'always' '' 'The platform counts the wake messages (event trigger) to start the wake job' $wkSrc)
    # ---- PRIVATE-SUPPORT-READ-1 v4 (3.1.92; owner decision 15f4b90b, registered with Invardia 2026-12-12): the support read job
    # caj-pim-support-query runs as its OWN identity id-pim-support-read -- the queue pim-support-query (ONE queue in the install's
    # own storage account, never the account) and its own image pull, nothing else in Azure. Its database rights are outside the
    # format (Get-PimRightsOutOfFormatRows). Granted by setup (Deploy-PimSupportQueryJob.ps1); the updater only reports a missing one.
    # The Invardia Support app's Storage Queue Data Message Sender on that queue is the SUPPORT APP's (not a PIM identity):
    # tools\setup\Grant-PimSupportAccess.ps1 gives it and its script doc lists it.
    $sqSrc = 'tools\setup\Deploy-PimSupportQueryJob.ps1 (engine\_shared\PIM-SupportQuery.ps1 Invoke-PimSupportQueryConverge -Grant, Get-PimSupportQueryRoleIds)'
    $sqScope = 'the support query queue pim-support-query in the install''s own storage account only (not the account)'
    $rows += (& $r 'support-read' 'storage-queue-data-message-processor@support-query-queue' 'azure-rbac' 'Storage Queue Data Message Processor' '8a0f0c08-91a1-4084-bc3d-661d67233fed' 'resource' $sqScope 'always' '' 'The support read job takes the ONE signed request off its queue and deletes it' $sqSrc)
    $rows += (& $r 'support-read' 'storage-queue-data-reader@support-query-queue' 'azure-rbac' 'Storage Queue Data Reader' '19e7f393-937e-4f77-808e-94535e297925' 'resource' $sqScope 'always' '' 'The platform counts the support requests (event trigger) with the job''s own identity to start it' $sqSrc)
    $rows += (& $r 'support-read' 'acrpull@registry' 'azure-rbac' 'AcrPull' '7f951dda-4ed3-4680-a7ca-43fe172d538d' 'resource' 'the install''s container registry' 'always' '' 'Pulls the support read job''s own image' $sqSrc)
    # ---- MANAGER-CHAT-1 (3.1.26): the chat in the Manager calls Azure OpenAI KEYLESSLY as the web identity. An outbound,
    # inference-only data role on ONE Azure OpenAI resource (the one named in Settings AiChat); no key, no management right.
    # Granted by the operator on that resource, never by PIM's code; Set-PimAiChat.ps1 / the chat readiness check only report it.
    $rows += (& $r 'web' 'cognitive-services-openai-user@ai-chat-resource' 'azure-rbac' 'Cognitive Services OpenAI User' '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd' 'resource' 'the one Azure OpenAI resource the AI chat settings name (not a subscription or resource group)' 'feature' 'ai.chat' 'The chat in the Manager sends the person''s question and the read results of their own role to the model, keyless' 'tools\setup\Set-PimAiChat.ps1 (readiness check only; the grant is made on the Azure OpenAI resource by the operator)')
    return $rows
}

function Get-PimRightsKeptGraphRows {
    <#
      PURE. Graph application permissions the code NO LONGER GRANTS but an install keeps until it runs the version that stops
      using them (when = 'kept': never MISSING, never EXTRA -- framework RIGHTS-LIVE-1 point 2). The only rows of the list that
      are not in a code grant set; tests\Test-PimRightsList.ps1 allows nothing else beyond the grant sets.
    #>
    return @(
        # AR-ENGINE-1 (3.0.71): access reviews are read by the engine and replayed by the web app; before 3.0.71 the web app read them itself
        [ordered]@{ identity = 'web'; role = 'AccessReview.Read.All'; roleId = 'd07a8cc0-3d51-4b77-b3b0-32704d1f69fa'
                    scopeNote = 'until the install runs 3.0.71 or later; then removed'; feature = 'Reads access reviews in the web app (versions before 3.0.71; from 3.0.71 the engine reads them)' }
    )
}

function Get-PimRightsIdentityCatalog {
    <#
      PURE. The identities of the list: role (the id-pim-<role> word), the code role key (engine\_shared\PIM-IdentitySplit.ps1),
      the old names (renamed identities), the Graph set it gets (a key of Get-PimRightsCodeGraphSets, '' = none) and when.
    #>
    # internetFacing (SECURE-WEB-1 point 4): the identity of an app WITH INGRESS -- web = ca-pim-manager (the Manager; its
    # signin-front container is retired, 3.1.26), requests = the RFA broker app (public portal). In Container Apps every container of an app can
    # take every identity assigned to that app, so these identities may hold only their own data (Get-PimRightsNeverRules).
    # placement (RIGHTS-IF-OPS-ROLES-1, framework SECURITY-BASELINE-1 point 4, 2026-12-07): 'install' = a user-assigned identity
    # in the install's own resource group (the identity move's rights map, Get-PimIdentityMoveRoleNeeds, holds its Azure roles);
    # 'invardia-build' = PIM's OWN ops-job identity in PIM's build resource group, its jobs run in Invardia's environment
    # (internal\ops\jobs: caj-pim-image-patch, caj-pim-events -- Invardia grants their rights, PIM grants nothing); 'hybrid-server'
    # = the hybrid worker server's SYSTEM-assigned identity (Azure VM / Arc; no PIM-named identity exists -- the list names it
    # by its standard role word, id-pim-hybrid-worker, so Invardia carries its internetFacing flag and rights; a live read
    # never finds an identity of that name, which Invardia's judge skips -- "never a rights gap"). All three: no ingress.
    # 'install-own' = a user-assigned identity in the install's resource group that its OWN component's setup / converge makes
    # (id-pim-support-read, PRIVATE-SUPPORT-READ-1) -- not a role of the identity move, so its rights map does not hold it.
    return @(
        [ordered]@{ role = 'engine';   codeRole = 'engine';   oldNames = @();                  graph = 'engine';   when = 'always';  featureKey = '';             internetFacing = $false; placement = 'install' }
        [ordered]@{ role = 'web';      codeRole = 'web';      oldNames = @();                  graph = 'web';      when = 'always';  featureKey = '';             internetFacing = $true;  placement = 'install' }
        [ordered]@{ role = 'updater';  codeRole = 'updater';  oldNames = @();                  graph = 'updater';  when = 'always';  featureKey = '';             internetFacing = $false; placement = 'install' }
        [ordered]@{ role = 'downlink'; codeRole = 'downlink'; oldNames = @();                  graph = 'downlink'; when = 'feature'; featureKey = 'msp.downlink'; internetFacing = $false; placement = 'install' }
        [ordered]@{ role = 'publish';  codeRole = 'publish';  oldNames = @();                  graph = '';         when = 'feature'; featureKey = 'msp.downlink'; internetFacing = $false; placement = 'install' }
        [ordered]@{ role = 'requests'; codeRole = 'requests'; oldNames = @();                  graph = '';         when = 'feature'; featureKey = 'rfa.portal';   internetFacing = $true;  placement = 'install' }
        [ordered]@{ role = 'dbinit';   codeRole = 'dbinit';   oldNames = @();                  graph = '';         when = 'always';  featureKey = '';             internetFacing = $false; placement = 'install' }
        [ordered]@{ role = 'docs';     codeRole = 'asbuilt';  oldNames = @('id-pim-asbuilt');  graph = '';         when = 'always';  featureKey = '';             internetFacing = $false; placement = 'install' }
        [ordered]@{ role = 'image-patch';   codeRole = 'image-patch';   oldNames = @();        graph = '';              when = 'always';  featureKey = '';          internetFacing = $false; placement = 'invardia-build' }
        [ordered]@{ role = 'events';        codeRole = 'events';        oldNames = @();        graph = '';              when = 'always';  featureKey = '';          internetFacing = $false; placement = 'invardia-build' }
        # WATCH-JOB-1 (3.1.97, decision 3c3e8e43): the monthly deprecation watch caj-pim-watch, its own identity id-pim-watch
        [ordered]@{ role = 'watch';         codeRole = 'watch';         oldNames = @();        graph = '';              when = 'always';  featureKey = '';          internetFacing = $false; placement = 'invardia-build' }
        [ordered]@{ role = 'hybrid-worker'; codeRole = 'hybrid-worker'; oldNames = @();        graph = 'hybrid-worker'; when = 'feature'; featureKey = 'hybrid.ad'; internetFacing = $false; placement = 'hybrid-server' }
        # NAMING-PROGRAMME-1 (framework naming-standard.json roles 'pull' / 'sqlsetup', Invardia 2026-12-12; PERMISSIONS-DECLARED-1):
        # the install's two SHARED user-assigned identities, created by the hosting prerequisites (tools\setup\
        # New-PimHostingPrerequisites.ps1), not by the identity move -- placement 'install-shared' (no role moves ONTO them, so
        # the identity move's rights map does not hold them). Existing installs carry the old names id-pim-<token> /
        # id-pim-sql-<token> until the programme's rename run (PIM-InstallNames.ps1 Select-PimInstallIdentity).
        [ordered]@{ role = 'pull';     codeRole = 'pull';     oldNames = @();                  graph = '';         when = 'always';  featureKey = '';             internetFacing = $false; placement = 'install-shared' }
        [ordered]@{ role = 'sqlsetup'; codeRole = 'sqlsetup'; oldNames = @();                  graph = '';         when = 'feature'; featureKey = 'private-sql';  internetFacing = $false; placement = 'install-shared' }
        # PRIVATE-SUPPORT-READ-1 (owner decision 15f4b90b; Invardia registered id-pim-support-read 2026-12-12): the support read job's
        # OWN user-assigned identity, made by setup / the updater's converge (engine\_shared\PIM-SupportQuery.ps1), never by the
        # identity move -- placement 'install-own'. No ingress (an event-triggered job).
        # DATA-PIM-008 (Invardia ruling 2026-12-23): id-pim-msp-build, the MSP build host's MANAGED IDENTITY (the managing company's build machine,
        # not an identity of the install) signs the deploy identity's sign-in with its Key Vault key -- SIGN ONLY on that one key.
        # placement 'msp-host': granted by tools\setup\New-PimDeployIdentity.ps1 -SignOnlyPrincipalId. No ingress.
        [ordered]@{ role = 'msp-build'; codeRole = 'msp-build'; oldNames = @();                graph = '';         when = 'feature'; featureKey = 'msp.downlink'; internetFacing = $false; placement = 'msp-host' }
        [ordered]@{ role = 'support-read'; codeRole = 'support-read'; oldNames = @();          graph = '';         when = 'always';  featureKey = '';             internetFacing = $false; placement = 'install-own' }
    )
}

function Get-PimRightsOutOfFormatRows {
    <#
      PURE. LITERAL. NAMING-PROGRAMME-1 / PERMISSIONS-DECLARED-1: rights PIM's code gives an identity that the invardia-rights/1
      format has NO kind for (a SQL server's Entra admin, a group membership) -- declared HERE, next to the list, so every right
      of the SQL setup identity is declared; never written into the list's JSON (its kinds are fixed: Get-PimRightsListAllowedValues).
      Keys: identity (a role of Get-PimRightsIdentityCatalog), key, kind ('sql' | 'group-membership'), role, scope, when,
      featureKey, feature, source.
    #>
    return @(
        [ordered]@{ identity = 'sqlsetup'; key = 'entra-admin@sql-server'; kind = 'sql'; role = 'Entra admin of the SQL server'
                    scope = 'the install''s SQL server sql-pim-<token> only; only when the server''s Entra admin is NOT the SQL admin group (single-principal design: no group rights, or -SkipSqlAdminGroup)'
                    when = 'feature'; featureKey = 'private-sql'
                    feature = 'The in-network database job administers a private SQL server the deploy host cannot reach (contained users, schema, access model)'
                    source = 'tools\setup\New-PimHostingPrerequisites.ps1 step 6a (created as the admin / kept or moved back, read back)' }
        [ordered]@{ identity = 'sqlsetup'; key = 'member@sql-admin-group'; kind = 'group-membership'; role = 'direct member of grp-pim-sql-admins'
                    scope = 'the SQL admin group that is the Entra admin of the install''s SQL server sql-pim-<token>'
                    when = 'feature'; featureKey = 'private-sql'
                    feature = 'The database job creates the contained users, the schema and the access model as a member of the SQL admin group'
                    source = 'tools\setup\New-PimHostingPrerequisites.ps1 step 6a (Invoke-PimSqlAdminGroupStep -ExtraMembers); engine\_shared\PIM-DbInitMembership.ps1' }
        # SUPPORT-SQL-VERSION-1 (3.1.93; Invardia registered it 2026-12-13 in naming-standard.json id-pim-updater sql rights, main
        # 3ab58789a): EXECUTE on the ONE signed version procedure, granted by the support SQL itself (the support-session step /
        # the consent job's install step, never by the updater) to the updater's role pim_updater. Listed even where db_owner
        # covers it, so the live-rights read stays exact.
        [ordered]@{ identity = 'updater'; key = 'execute@support-sql-version'; kind = 'sql'; role = 'EXECUTE on [pimsupport].[usp_SupportSqlVersion]'
                    scope = 'the install''s PIM database (PimPlatform), that one procedure only'
                    when = 'always'; featureKey = ''
                    feature = 'Reads the installed support SQL version (a constant SHA-256) to report the setup step support-sql (ok / differs / missing) and refresh older support objects'
                    source = 'engine\_shared\PIM-SupportJit.ps1 Get-PimSupportJitInstallBatches (GRANT to pim_updater; any other grantee stays and is reported by name)' }
        # UPDATER-REVOKE-GRANT-IN-SETUP-1 (3.1.97, owner decision 4d0824ec, 2026-12-15): EXECUTE on the ONE signed revoke procedure,
        # granted by the same support SQL step to the updater's role pim_updater -- never db_owner, never usp_SupportGrant.
        [ordered]@{ identity = 'updater'; key = 'execute@support-revoke'; kind = 'sql'; role = 'EXECUTE on [pimsupport].[usp_SupportRevoke]'
                    scope = 'the install''s PIM database (PimPlatform), that one procedure only'
                    when = 'always'; featureKey = ''
                    feature = 'Takes back time-limited support access whose end has passed, on every updater run (the 15-minute check too)'
                    source = 'engine\_shared\PIM-SupportJit.ps1 Get-PimSupportJitInstallBatches (GRANT to pim_updater, Get-PimSupportJitExecuteGrants)' }
        # Invardia ruling 2026-12-23 (review round 1): the support-level gates of the engine (a signed support change, the re-check
        # before an access-add) and of the web app (the signed-request check) read the consent level from the ONE signed, read-only
        # state procedure ([pimsupport].[Consent]) -- never pim.Settings. EXECUTE through the roles pim_engine / pim_web, granted by
        # the support SQL itself (Get-PimSupportJitExecuteGrants); not readable = no level (refused).
        [ordered]@{ identity = 'engine'; key = 'execute@support-state'; kind = 'sql'; role = 'EXECUTE on [pimsupport].[usp_SupportState] (role pim_engine)'
                    scope = 'the install''s PIM database (PimPlatform), that one signed read-only procedure only'
                    when = 'always'; featureKey = ''
                    feature = 'Reads the support level the customer consented to before it carries out a signed support change'
                    source = 'engine\_shared\PIM-SupportJit.ps1 Get-PimSupportJitExecuteGrants (GRANT to pim_engine); engine\_shared\PIM-SupportChangeSigned.ps1 Read-PimSupportChangeState' }
        [ordered]@{ identity = 'web'; key = 'execute@support-state'; kind = 'sql'; role = 'EXECUTE on [pimsupport].[usp_SupportState] (role pim_web)'
                    scope = 'the install''s PIM database (PimPlatform), that one signed read-only procedure only'
                    when = 'always'; featureKey = ''
                    feature = 'Reads the support level the customer consented to when a signed support request arrives'
                    source = 'engine\_shared\PIM-SupportJit.ps1 Get-PimSupportJitExecuteGrants (GRANT to pim_web); engine\_shared\PIM-SupportChangeSigned.ps1 Read-PimSupportChangeState' }
        # SUPPORT-ADD-PERSON-1 (3.1.109): the engine writes the one grant a signed support request asks for, through the ONE procedure that
        # writes the access table. EXECUTE through the role pim_engine, applied by the updater's access converge (and by setup) from the
        # access catalog. No right on the table itself: direct writes there are denied to the role (Get-PimAccessGrantDenySql).
        [ordered]@{ identity = 'engine'; key = 'execute@access-grant-set'; kind = 'sql'; role = 'EXECUTE on [pim].[usp_AccessGrantSet] (role pim_engine)'
                    scope = 'the install''s PIM database (PimPlatform), that one procedure only'
                    when = 'always'; featureKey = ''
                    feature = 'Gives one person a role in PIM Manager when Invardia support''s signed request asks for it (the procedure keeps the last SuperAdmin and writes the audit row)'
                    source = 'engine\_shared\PIM-SqlAccess.ps1 Get-PimSqlAccessCatalog (GRANT to pim_engine); engine\_shared\PIM-SupportChangeEngine.ps1 Save-PimSupportChangeApplied' }
        # RIGHTS-NO-GAPS-1 (3.1.103, Invardia's rights run 2026-12-19, owner "add needed"; IMAGE-STATUS-15MIN-1 point 5): the shared
        # image-update job runs as the updater's identity and its report hook reads the customer's report switch at every run. A
        # missing grant is a rights gap the hook now names ("could not read", never "off"); Invardia grants it at every install.
        [ordered]@{ identity = 'updater'; key = 'select@pim-settings'; kind = 'sql'; role = 'SELECT on [pim].[Settings]'
                    scope = 'the install''s PIM database (PimPlatform), that one table only; read only'
                    when = 'always'; featureKey = ''
                    feature = 'The shared image update job (it runs as the updater''s identity) reads the customer''s report switch (FeatureGates, telemetry.uplink) at every run, so it reports to Invardia only while the customer allows it'
                    source = 'tools\pim-engine\image-report-hook.ps1 (one SELECT of pim.Settings FeatureGates)' }
        # PRIVATE-SUPPORT-READ-1 point 3 (owner decision 15f4b90b): the read identity's database user id-pim-support-read and its
        # EXACT rights (engine\_shared\PIM-SupportQueryDeploy.ps1 Get-PimSupportQueryReaderGrants, read back by the database job)
        [ordered]@{ identity = 'support-read'; key = 'select-execute@pimsupportread'; kind = 'sql'; role = 'database user id-pim-support-read: SELECT on the pimsupportread views + EXECUTE on pimsupportread.usp_SupportQueryJournal'
                    scope = 'the install''s PIM database, the read schema pimsupportread only (DENY on PIM''s base schemas)'
                    when = 'always'; featureKey = ''
                    feature = 'Runs ONE signed, read-only pack query and writes its audit row (nonce + outcome) through the journal procedure'
                    source = 'engine\_shared\PIM-SupportQueryDeploy.ps1 Get-PimSupportQueryAdminBatches (tools\pim-engine\dbinit-job-entry.ps1 step support-read)' }
        [ordered]@{ identity = 'support-read'; key = 'execute@support-state'; kind = 'sql'; role = 'database user id-pim-support-read: EXECUTE on pimsupport.usp_SupportState'
                    scope = 'the ONE signed read-only state procedure (framework point 3: a product''s named, signed, read-only state procedure)'
                    when = 'always'; featureKey = ''
                    feature = 'Reads the Support app id (the result post''s token audience) from the install''s own stored state'
                    source = 'engine\_shared\PIM-SupportQueryDeploy.ps1 Get-PimSupportQueryReaderGrants' }
        [ordered]@{ identity = 'support-read'; key = 'view-definition@database'; kind = 'sql'; role = 'database user id-pim-support-read: VIEW DEFINITION on the database (metadata only, never a row)'
                    scope = 'the install''s PIM database'
                    when = 'always'; featureKey = ''
                    feature = 'The job-start re-check reads the journal''s shape and permissions (framework point 3 v2; the shared helper refuses without it)'
                    source = 'engine\_shared\PIM-SupportQueryDeploy.ps1 Get-PimSupportQueryReaderGrants' }
    )
}

function Get-PimRightsNeverRules {
    <#
      PURE. SECURE-WEB-1 (framework 12.11f, owner 2026-11-14): the rights an INTERNET-FACING identity must never hold -- each
      one lets a compromised web container reach beyond its own data. Matched on the role id (Azure built-ins) and, for Graph,
      on the permission name; an Azure role also by its NAME (azureRoleName), so a built-in whose id is not listed here (any
      Container Apps job role, any Contributor of the compute plane) is still caught. A data role on the identity's own data
      (Storage Table / Blob Data Contributor on its own table / container) is not a never-right. SECURE-WEB-1 (3.1.26): ANY
      Key Vault role is a never-right (azureRoleName '\bkey vault\b') -- an internet-facing identity has no Key Vault edge.
      Returns @{ azureRoleIds = @{ id = name }; azureRoleName = regex; graphPattern = regex }.
    #>
    return @{
        azureRoleName = '(?i)(\bjobs?\b|^owner$|^contributor$|container apps contributor|managedenvironments contributor|user access administrator|role based access control administrator|^acrpush$|\bkey vault\b|managed identity (operator|contributor))'
        azureRoleIds = [ordered]@{
            'b9a307c4-5aa3-4b52-ba60-2b17c136cd7b' = 'Container Apps Jobs Operator'
            'b24988ac-6180-42a0-ab88-20f7382dd24c' = 'Contributor'
            '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' = 'Owner'
            '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9' = 'User Access Administrator'
            'f58310d9-a9f6-439a-9e8d-f62e7b41a168' = 'Role Based Access Control Administrator'
            '8311e382-0749-4cb8-b61a-304f252e45ec' = 'AcrPush'
            '4633458b-17de-408a-b874-0445c86b69e6' = 'Key Vault Secrets User'
            'b86a8fe4-44ce-4948-aee5-eccb2c155cd7' = 'Key Vault Secrets Officer'
            '00482a5a-887f-4fb3-b363-3b7fe8e74483' = 'Key Vault Administrator'
            'f25e0fa2-a7c8-4377-a976-54943a77a395' = 'Key Vault Contributor'
            'f1a07417-d97a-45cb-824c-7a7467783830' = 'Managed Identity Operator'
            # framework SECURE-WEB-1 point 4 (Invardia, from SI's review 2026-11-14)
            'e40ec5ca-96e0-45a2-b4ff-59039f2c2b59' = 'Managed Identity Contributor'
            '8b54135c-b56d-4d72-a534-26097cfdc8d8' = 'Key Vault Data Access Administrator'
            '57cc5028-e6a7-4284-868d-0611c5923f8d' = 'Container Apps ManagedEnvironments Contributor'
        }
        graphPattern = '(?i)(ReadWrite|\.Write|Manage|\.Send|FullControl)'
    }
}

function Get-PimRightsNeverExceptions {
    <#
      PURE. LITERAL. The never-rights an internet-facing identity may still hold -- EMPTY since 3.1.26 (SECURE-WEB-1, owner: "the
      internet-facing identity has NO Key Vault edge"). The one exception there was (Invardia 2026-11-14 F1 b: the web's Key Vault
      Secrets User on the secret PIM-EmergencyPasscode) is gone: the break-glass check reads a verifier in the PIM database. Every
      never-right now fails the gate; this list only shrinks, so it stays empty.
    #>
    return @()
}

function Test-PimRightsInternetFacing {
    <#
      PURE. The SECURE-WEB-1 lint over an approved rights list: every right of an internetFacing identity that is a never-right.
      Returns @{ violations = @(<right id = role>); excepted = @(<right id = role>) }. The gate fails on any violation.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$List)
    $rules = Get-PimRightsNeverRules; $exc = @(Get-PimRightsNeverExceptions)
    $bad = New-Object System.Collections.Generic.List[string]; $okx = New-Object System.Collections.Generic.List[string]
    foreach ($id in @($List.identities)) {
        if (-not [bool]$id.internetFacing) { continue }
        foreach ($rt in @($id.rights)) {
            $never = $false
            if ("$($rt.kind)" -eq 'graph-app-role') { $never = ("$($rt.role)" -match $rules.graphPattern) }
            elseif ("$($rt.kind)" -eq 'entra-directory-role') { $never = $true }
            else { $never = ($rules.azureRoleIds.Contains("$($rt.roleId)".ToLowerInvariant()) -or "$($rt.role)" -match $rules.azureRoleName) }
            if (-not $never) { continue }
            $line = "$($rt.id) = $($rt.role)"
            if ($exc -contains "$($rt.id)") { $okx.Add($line) } else { $bad.Add($line) }
        }
    }
    return @{ violations = @($bad); excepted = @($okx) }
}

function Get-PimRightsCustomRolePrefix {
    <#
      PURE. A CUSTOM role in the list is named with a placeholder for the per-install part ('<name> - <account>'): its role
      definition is created per install (a new id), so it is matched by the text BEFORE the placeholder. Returns that prefix
      ('PIM Manager bundle store network rules - '), or '' for a built-in role (matched exactly, by id).
    #>
    param([AllowEmptyString()][AllowNull()][string]$Role)
    $i = "$Role".IndexOf('<')
    if ($i -le 0 -or "$Role" -notmatch '<[A-Za-z0-9 _-]+>\s*$') { return '' }
    return "$Role".Substring(0, $i)
}

function Test-PimRightsRoleNameMatch {
    <#
      PURE. Does a HELD role name match a LISTED one? A built-in: the same name (case-insensitive). A custom role (a listed name
      with a placeholder): the held name starts with the listed prefix and has a non-empty per-install part.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Listed, [AllowEmptyString()][AllowNull()][string]$Held)
    $h = "$Held".Trim(); if (-not $h) { return $false }
    $p = Get-PimRightsCustomRolePrefix -Role $Listed
    if ($p) { return ($h.Length -gt $p.Length -and $h.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) }
    return ($h -ieq "$Listed".Trim())
}

function Get-PimRightsSortedOrdinal {
    <# PURE. Strings sorted ordinally (culture-independent: the same order on every machine). #>
    param([AllowEmptyCollection()][string[]]$Items = @())
    [string[]]$a = @($Items)
    [Array]::Sort($a, [StringComparer]::Ordinal)
    return , $a
}

function Get-PimApprovedRightsList {
    <#
      PURE. The approved rights list of THIS code, in the invardia-rights/1 shape. Identities sorted by role, rights by id
      (ordinal). Throws when a grant set cannot be read.
    #>
    param([Parameter(Mandatory)][string]$Version, [string]$Approval = '', [string]$SetupSharedPath = (Join-Path (Get-PimRightsListRoot) 'tools\setup\_PimSetupShared.ps1'))
    if ("$Version".Trim() -notmatch '^\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?$') { throw "Get-PimApprovedRightsList: '$Version' is not a version" }
    $v = "$Version".Trim()
    if (-not "$Approval".Trim()) { $Approval = "released with PIM Manager $v (owner ring approval); generated from the code's grant sets (engine\_shared\PIM-RightsList.ps1), not kept by hand" }
    $sets = Get-PimRightsCodeGraphSets -SetupSharedPath $SetupSharedPath
    $gres = Get-PimRightsListGraphResource
    $azure = @(Get-PimRightsAzureTable)
    $byRole = @{}
    foreach ($id in @(Get-PimRightsIdentityCatalog)) {
        $rights = @{}
        if ($id.graph) {
            $set = $sets[$id.graph]
            foreach ($name in @($set.Keys)) {
                $rid = "$($id.role).graph.$name"
                $o = [ordered]@{ id = $rid; kind = 'graph-app-role'; role = "$name"; roleId = "$($set[$name])"; resource = $gres.name; resourceAppId = $gres.appId; scope = 'tenant' }
                $ov = Get-PimRightsGraphRowWhen -Identity $id.role -Role "$name"
                $gw = $(if ($ov) { $ov.when } else { $id.when }); $gfk = $(if ($ov) { $ov.featureKey } else { $id.featureKey })
                $o['when'] = $gw
                if ($gw -eq 'feature') { $o['featureKey'] = $gfk }
                $o['feature'] = (Get-PimRightsGraphPurpose -Role "$name" -Identity $id.role)
                $rights[$rid] = $o
            }
        }
        foreach ($k in @(Get-PimRightsKeptGraphRows | Where-Object { $_.identity -eq $id.role })) {
            $rid = "$($id.role).graph.$($k.role)"
            if ($rights.ContainsKey($rid)) { throw "Get-PimApprovedRightsList: kept row $rid is also in the code grant set -- it is then not 'kept'" }
            $rights[$rid] = [ordered]@{ id = $rid; kind = 'graph-app-role'; role = $k.role; roleId = $k.roleId; resource = $gres.name; resourceAppId = $gres.appId
                                        scope = 'tenant'; scopeNote = $k.scopeNote; when = 'kept'; feature = $k.feature }
        }
        foreach ($a in @($azure | Where-Object { $_.identity -eq $id.role })) {
            $tag = $(if ($a.kind -eq 'entra-directory-role') { 'directory' } else { 'azure' })
            $rid = "$($id.role).$tag.$($a.key)"
            if ($rights.ContainsKey($rid)) { throw "Get-PimApprovedRightsList: duplicate right id $rid" }
            $o = [ordered]@{ id = $rid; kind = $a.kind; role = $a.role }
            # a custom role (its id differs per install) carries no roleId: it is matched by its name prefix
            if ("$($a.roleId)".Trim()) { $o['roleId'] = $a.roleId }
            $o['scope'] = $a.scope
            if ("$($a.scopeNote)".Trim()) { $o['scopeNote'] = $a.scopeNote }
            $o['when'] = $a.when
            if ($a.when -eq 'feature') { $o['featureKey'] = $a.featureKey }
            $o['feature'] = $a.feature
            $rights[$rid] = $o
        }
        $ids = Get-PimRightsSortedOrdinal -Items @($rights.Keys)
        $old = Get-PimRightsSortedOrdinal -Items @($id.oldNames)
        $byRole[$id.role] = [ordered]@{ role = $id.role; name = "id-pim-$($id.role)"; oldNames = $old; internetFacing = [bool]$id.internetFacing; rights = @(foreach ($k in $ids) { $rights[$k] }) }
    }
    $roles = Get-PimRightsSortedOrdinal -Items @($byRole.Keys)
    return [ordered]@{
        schema     = (Get-PimRightsListAllowedValues).schema
        product    = 'pim-manager'
        version    = $v
        approval   = "$Approval"
        identities = @(foreach ($k in $roles) { $byRole[$k] })
    }
}

function ConvertTo-PimRightsJsonValue {
    <# PURE. One value as JSON text at -Indent (2 spaces per level). Dictionaries keep their key order. #>
    param([AllowNull()][object]$Value, [int]$Indent = 0)
    $pad = '  ' * $Indent; $pad1 = '  ' * ($Indent + 1)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [int] -or $Value -is [long]) { return "$Value" }
    if ($Value -is [string]) {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $Value.ToCharArray()) {
            $c = [int]$ch
            if ($ch -eq '"') { [void]$sb.Append('\"') }
            elseif ($ch -eq '\') { [void]$sb.Append('\\') }
            elseif ($c -eq 10) { [void]$sb.Append('\n') }
            elseif ($c -eq 13) { [void]$sb.Append('\r') }
            elseif ($c -eq 9) { [void]$sb.Append('\t') }
            elseif ($c -lt 32 -or $c -gt 126) { [void]$sb.Append(('\u{0:x4}' -f $c)) }
            else { [void]$sb.Append($ch) }
        }
        [void]$sb.Append('"')
        return $sb.ToString()
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $keys = @($Value.Keys)
        if (-not $keys.Count) { return '{}' }
        $parts = @(foreach ($k in $keys) { $pad1 + (ConvertTo-PimRightsJsonValue -Value "$k") + ': ' + (ConvertTo-PimRightsJsonValue -Value $Value[$k] -Indent ($Indent + 1)) })
        return "{`n" + ($parts -join ",`n") + "`n$pad}"
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value)
        if (-not $items.Count) { return '[]' }
        $parts = @(foreach ($i in $items) { $pad1 + (ConvertTo-PimRightsJsonValue -Value $i -Indent ($Indent + 1)) })
        return "[`n" + ($parts -join ",`n") + "`n$pad]"
    }
    return (ConvertTo-PimRightsJsonValue -Value "$Value" -Indent $Indent)
}

function ConvertTo-PimRightsListJson {
    <# PURE. The list as JSON: fixed key order, 2-space indent, LF line endings, one trailing newline, ASCII. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$List)
    return ((ConvertTo-PimRightsJsonValue -Value $List -Indent 0) + "`n")
}
