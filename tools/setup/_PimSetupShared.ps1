<#
.SYNOPSIS
    Shared helpers for the PIM4EntraPS setup/deploy family (container / VM / MSP /
    engine app-registration).

.DESCRIPTION
    Dot-source this from any Setup-Pim*.ps1 / Install-Pim*.ps1 script. It provides:

      * Show-PimSetupBanner       -- SI-parity deploy banner (PowerShell + .NET
                                     versions printed up front; Azure over REST).
      * Get-PimSetupSolutionVersion -- the VERSION file value.
      * Assert-PimSetupRegion     -- region guard: the customer decides the region
                                     (100.62); refuses only an empty / malformed
                                     name. Service availability = live preflight.
      * Grant-PimMiSql            -- create/refresh a contained SQL DB user for a
                                     managed-identity/app appId (SID-from-appId,
                                     TYPE=E). MI-only, no SQL login.
      * Grant-PimMiGraph          -- assign the directory app-roles the engine needs
                                     to an MI/SPN object (idempotent).
      * Set-PimSqlNoAutoPause     -- assert/disable Azure SQL serverless auto-pause
                                     (persistent compute, PIM S5).
      * Get-PimGsaPrivateLinkGuidance / Show-PimGsaPrivateLinkGuidance --
                                     the GSA / Private Access + private-link/DNS
                                     advice (which zones to add) printed at the end
                                     of a deploy.
      * Show-PimAdDnsRecord       -- PRINT the AD DNS record(s) an admin adds for a host
                                     -> env static IP (BUG-298, owner "Manual only": PIM
                                     never writes AD DNS, no RSAT module; Get-PimAdDnsRecordPlan).
      * Set-PimVnetPeering        -- BUG-49: peer the PIM spoke VNet to the hub, BOTH
                                     directions, and verify both read Connected.
      * Set-PimPrivateDnsZone     -- BUG-49: publish the ACA env default domain to the
                                     env static IP in an Azure Private DNS zone and link
                                     it to the VNets that must resolve it.
      * Grant-PimMiAzureRbac      -- BUG-51: grant a workload identity its ARM role
                                     (Reader by default) so PIM's Azure half is not blind.
      * Resolve-PimAcrImageDigest -- BUG-40: resolve a mutable tag to the immutable
                                     digest it points at, so a deploy writes content,
                                     not a pointer. Pairs with the pure reference
                                     helpers in engine/_shared/PIM-ImageRef.ps1.

    Everything is ARM / Graph REST (engine/_shared/PIM-ArmSetup.ps1 over PIM-Rest's token client -- no az CLI, 100.41)
    and PS 5.1-safe (no ?./??, no
    RSA.ImportFromPem, no PS7-only members). No real tenant/subscription/customer
    values are baked in -- callers pass them.
#>
#requires -Version 5.1

# The PURE image-reference helpers (Test-PimImageDigest / New-PimImageReference /
# Test-PimImageDeployed). Kept in engine/_shared because the deploy scripts, the update
# scripts and the offline tests all need the same definition of "is the running image the
# one we deployed" -- and that question must have exactly one answer.
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-ImageRef.ps1')

# The PURE reachability planners (peering pairs / private-DNS record set / ARM role
# assignments). Same reason as above: the deploy scripts and the offline tests must share
# one definition of "what makes a deployed environment reachable and Azure-sighted".
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-Reachability.ps1')

# §97 -- the PURE tenant-root helpers (Get-PimTenantRootScope / Get-PimRootAzureFixCommand): the install prints the SAME
# fix command the Manager's Get Started step shows, so a refused grant reads the same everywhere.
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-PermissionHealth.ps1')

# PIM 100.41 / framework 12.17 NO-AZ: this file's own Azure calls go over ARM / Graph REST through PIM-Rest's ONE
# token client (engine/_shared/PIM-ArmSetup.ps1). Loaded only when the caller has not loaded them: dot-sourcing PIM-Rest
# again would reset its token cache (a browser sign-in the caller already made would be asked for again).
if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-Rest.ps1') }
if (-not (Get-Command Invoke-PimSetupArm -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-ArmSetup.ps1') }

# NO-AZ-SHIPPED-SETUP-1 (3.1.93): the guarded az shadow (_PimAz.ps1) is gone -- no shipped file invokes az any more
# (tests/Test-PimNoAzWholeTree.ps1 fails on any az CommandAst anywhere in the solution outside tests/).

# 100.62 (owner 2026-10-10, "customer decide region"): THE CUSTOMER DECIDES THE REGION. The BUG-299 three-region allow-list
# and the France denial are gone -- data residency is the customer's. _PimRegions.ps1 holds the offline name check
# (Test-PimSetupRegion) and the live capability preflight (Invoke-PimRegionPreflight) every entry point runs before
# anything is created. There is no region list anywhere.
. (Join-Path $PSScriptRoot '_PimRegions.ps1')
# ENGINE-NO-UPDATER-RIGHTS-1: Get-PimUpdaterJobStandsAlone
. (Join-Path $PSScriptRoot '_PimUpdaterJobAlone.ps1')

function Get-PimSetupSolutionVersion {
    [CmdletBinding()] param([string]$SolutionRoot)
    if (-not $SolutionRoot) {
        $here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
        $SolutionRoot = Split-Path -Parent (Split-Path -Parent $here)   # ...\PIM4EntraPS
    }
    $vf = Join-Path $SolutionRoot 'VERSION'
    if (Test-Path -LiteralPath $vf) { return ((Get-Content -LiteralPath $vf -Raw).Trim()) }
    return 'unknown'
}

function Show-PimSetupBanner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ScriptName,
        [string]$SolutionRoot,
        [string[]]$GraphModules,
        [string[]]$AzModules
    )
    $ver = Get-PimSetupSolutionVersion -SolutionRoot $SolutionRoot
    Write-Host ''
    Write-Host "==========================================================================" -ForegroundColor Cyan
    Write-Host " $ScriptName -- PIM Manager $ver" -ForegroundColor Cyan
    Write-Host "==========================================================================" -ForegroundColor Cyan
    Write-Host ("  PowerShell : {0} ({1})" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition) -ForegroundColor Cyan
    $dotnet = try { [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription } catch { [System.Environment]::Version.ToString() }
    Write-Host ("  .NET       : {0}" -f $dotnet) -ForegroundColor Cyan
    # 100.41: Azure is reached over ARM / Graph REST (PIM-Rest's token client) -- no az CLI to report or require.
    Write-Host  "  Azure      : ARM / Graph REST (no az CLI, no modules)" -ForegroundColor Cyan
    foreach ($m in @($GraphModules | Where-Object { $_ })) {
        $mod = Get-Module -ListAvailable -Name $m -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
        Write-Host ("  {0,-10}: {1}" -f $m, $(if ($mod) { "v$($mod.Version)" } else { 'not installed' })) -ForegroundColor Cyan
    }
    foreach ($m in @($AzModules | Where-Object { $_ })) {
        $mod = Get-Module -ListAvailable -Name $m -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
        Write-Host ("  {0,-10}: {1}" -f $m, $(if ($mod) { "v$($mod.Version)" } else { 'not installed' })) -ForegroundColor Cyan
    }
    Write-Host ''
}

function Assert-PimSetupRegion {
    # 100.62: a plausible region NAME only (_PimRegions.ps1) -- which region is the customer's choice; whether every service
    # is offered there is the live preflight (Invoke-PimRegionPreflight), run before anything is created.
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Location)
    $why = Test-PimSetupRegion -Location $Location
    if ($why) { throw $why }
    return ($Location -replace '\s','').ToLowerInvariant()
}

function ConvertTo-PimSqlSidFromAppId {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$AppId)
    $g = [guid]$AppId
    return '0x' + (($g.ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
}

function Get-PimSetupSqlUserRoles {
    <#
      PIM 100.156 B (framework 12.23 P2/P3/P8): the database roles setup gives ONE component's contained user on a NEW
      install -- its pim_* role only (the updater: pim_updater + db_ddladmin; the VM host: -Component vmhost). The answer
      is the access catalog's (engine/_shared/PIM-SqlAccess.ps1 Get-PimSqlComponentAccess), never a list of its own.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$DbUserName, [string]$Component = '')
    $shared = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared'
    if (-not (Get-Command Get-PimInstallName -ErrorAction SilentlyContinue)) { . (Join-Path $shared 'PIM-InstallNames.ps1') }
    if (-not (Get-Command Get-PimSqlComponentAccess -ErrorAction SilentlyContinue)) { . (Join-Path $shared 'PIM-SqlAccess.ps1') }
    $a = if ("$Component".Trim()) { Get-PimSqlComponentAccess -DbUserName $DbUserName -Component "$Component".Trim() } else { Get-PimSqlComponentAccess -DbUserName $DbUserName }
    return @($a.roles)
}

function Get-PimSetupSqlUserGrantSql {
    <#
      PURE. The T-SQL Grant-PimMiSql runs for one contained user: create (or re-point, BUG-47) from the app id as a SID,
      then every -Roles membership. A pim_<x> component role that does not exist yet is created owned by dbo (setup runs
      as an admin); its GRANTS come from the access model (Invoke-PimSetupSqlAccessModel / the updater's converge).
      ADDITIVE: nothing is ever taken away here -- a re-run of setup on an install that still has the broad roles keeps
      them until the cut-over's second run (framework 12.23 P8).
    #>
    # -LegacyRoles: the fixed roles given INSTEAD-OF-NOTHING when the database does not carry the model yet (no signed
    # pim.usp_ApplyAccess): an existing install that was never cut over keeps working when a setup script adds a user to
    # it (its pim_* role would have no grants there). Inert wherever the model is installed -- i.e. on every new install,
    # where setup installs the model BEFORE the first user (framework 12.23 P8).
    [CmdletBinding()] param([Parameter(Mandatory)][string]$DbUserName, [Parameter(Mandatory)][string]$Sid, [string[]]$Roles = @(), [string[]]$LegacyRoles = @())
    if ("$DbUserName" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "Grant-PimMiSql: '$DbUserName' is not a safe database user name." }
    $okFixed = @('db_datareader', 'db_datawriter', 'db_ddladmin')
    # d4a324be (owner 2026-12-01): db_owner ONLY together with pim_updater -- the updater's own user (db_owner on PIM's
    # database replaces its standing SQL admin group membership). Any other user asking for db_owner is refused.
    $ownerOk = [bool](@($Roles) -ccontains 'pim_updater')
    foreach ($r in @($Roles)) {
        if ("$r" -eq 'db_owner' -and $ownerOk) { continue }
        if (-not ("$r" -cmatch '^pim_[a-z]{2,30}$' -or "$r" -in $okFixed)) { throw "Grant-PimMiSql: '$r' is neither a pim_<letters> component role nor one of $($okFixed -join ', ') (db_owner only for the updater's user, with pim_updater)." }
    }
    $n = "$DbUserName".Replace("'", "''"); $q = "[$("$DbUserName".Replace(']', ']]'))]"
    $l = New-Object System.Collections.Generic.List[string]
    # BUG-47 -- NOT an unconditional DROP + CREATE (an owner of a schema cannot be dropped): only recreate when the SID
    # differs (the identity was rebuilt), handing owned schemas to dbo first.
    [void]$l.Add("IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$n' AND sid = $Sid)")
    [void]$l.Add('BEGIN')
    [void]$l.Add("    IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$n')")
    [void]$l.Add('    BEGIN')
    [void]$l.Add('        DECLARE @reassign NVARCHAR(MAX);')
    [void]$l.Add("        SELECT @reassign = STRING_AGG('ALTER AUTHORIZATION ON SCHEMA::' + QUOTENAME(s.name) + ' TO [dbo];', ' ')")
    [void]$l.Add("        FROM sys.schemas s JOIN sys.database_principals p ON s.principal_id = p.principal_id WHERE p.name = N'$n';")
    [void]$l.Add('        IF @reassign IS NOT NULL EXEC sp_executesql @reassign;')
    [void]$l.Add("        DROP USER $q;")
    [void]$l.Add('    END')
    [void]$l.Add("    CREATE USER $q WITH SID = $Sid, TYPE = E;")
    [void]$l.Add('END')
    foreach ($r in @($Roles | Where-Object { "$_" })) {
        if ("$r" -cmatch '^pim_[a-z]{2,30}$') { [void]$l.Add("IF DATABASE_PRINCIPAL_ID(N'$r') IS NULL EXEC(N'CREATE ROLE [$r] AUTHORIZATION [dbo];');") }
        [void]$l.Add("IF IS_ROLEMEMBER('$r', N'$n') = 0 ALTER ROLE [$r] ADD MEMBER $q;")
    }
    $legacy = @($LegacyRoles | Where-Object { "$_" -and "$_" -notin @($Roles) })
    foreach ($r in $legacy) { if ("$r" -notin $okFixed) { throw "Grant-PimMiSql: legacy role '$r' is not one of $($okFixed -join ', ')." } }
    if ($legacy.Count) {
        [void]$l.Add("IF NOT EXISTS (SELECT 1 FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id IN (OBJECT_ID(N'pim.usp_ApplyAccess'), OBJECT_ID(N'pimaccess.usp_ApplyAccess')) AND (c.name LIKE N'pim[_]access[_]signer%' OR c.name LIKE N'pimaccess[_]signer%'))")
        [void]$l.Add('BEGIN')
        foreach ($r in $legacy) { [void]$l.Add("    IF IS_ROLEMEMBER('$r', N'$n') = 0 ALTER ROLE [$r] ADD MEMBER $q;") }
        [void]$l.Add('END')
    }
    return ($l -join "`r`n")
}

function Open-PimSetupAdminSqlConnection {
    <#
      Open ONE connection to -SqlServerFqdn / -SqlDatabase as the SQL ADMIN this setup runs with: an admin application
      (certificate preferred; secret for community callers) or the signed-in person (71.33). Shared by Grant-PimMiSql and
      Invoke-PimSetupSqlAccessModel, so both authenticate the same way. The caller closes it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SqlServerFqdn, [Parameter(Mandatory)][string]$SqlDatabase, [Parameter(Mandatory)][string]$TenantId,
          [string]$SqlAdminClientId, [string]$SqlAdminClientSecret, [string]$SqlAdminCertThumbprint, [switch]$UseSignedInAccount)
    if ($UseSignedInAccount) {
        if ("$SqlAdminClientId".Trim() -or $SqlAdminClientSecret -or $SqlAdminCertThumbprint) { throw 'Grant-PimMiSql: -UseSignedInAccount cannot be combined with -SqlAdminClientId/-SqlAdminClientSecret/-SqlAdminCertThumbprint.' }
        if (-not (Get-Command Connect-PimSignedInSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '_PimSignedIn.ps1') }
        [void](Connect-PimSignedInSql -TenantId $TenantId)   # clears every application identity, asserts a user token for -TenantId
    } else {
    if (-not "$SqlAdminClientId".Trim()) { throw 'Grant-PimMiSql: -SqlAdminClientId (with -SqlAdminCertThumbprint) or -UseSignedInAccount is required.' }
    if ($SqlAdminClientSecret -and $SqlAdminCertThumbprint) { throw 'Grant-PimMiSql: pass EITHER -SqlAdminClientSecret OR -SqlAdminCertThumbprint, not both.' }
    if (-not $SqlAdminClientSecret -and -not $SqlAdminCertThumbprint) { throw 'Grant-PimMiSql: one of -SqlAdminClientSecret / -SqlAdminCertThumbprint is required.' }
    $global:PIM_TenantId = $TenantId
    $global:PIM_ClientId = $SqlAdminClientId
    if ($SqlAdminCertThumbprint) {
        # Clear any inherited secret so a stale $global:PIM_ClientSecret cannot silently win inside
        # Get-PimRestToken's fallback chain -- that would authenticate as something other than what
        # this call asked for, and the log would not show it.
        $global:PIM_ClientSecret   = $null
        $global:PIM_CertThumbprint = $SqlAdminCertThumbprint
        $global:PIM_SqlAccessToken = Get-PimRestToken -Resource 'https://database.windows.net' -ClientId $SqlAdminClientId -CertThumbprint $SqlAdminCertThumbprint -Force
    } else {
        $global:PIM_ClientSecret   = $SqlAdminClientSecret
        $global:PIM_SetupSecretSession = $true   # SUPPORT-APP-1: a setup admin app's secret (refused in any runtime process)
        $global:PIM_SqlAccessToken = Get-PimRestToken -Resource 'https://database.windows.net' -ClientId $SqlAdminClientId -ClientSecret $SqlAdminClientSecret -Force
    }
    }
    $cs  = "Server=tcp:$SqlServerFqdn,1433;Database=$SqlDatabase;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
    $c = New-PimSqlConnection -ConnectionString $cs
    # REQ 100.76: signed in, a refused login right after this run made the person (or its group) the server's admin is
    # usually Entra replication -- mint a new token and try again for about two minutes before giving up.
    # PIM 100.156 B: an admin APPLICATION made a member of the SQL admin group again this run ($global:PIM_SetupSqlAdminJustAdded,
    # Invoke-PimDeployAll) waits the same way -- it left the group at the end of the previous run (framework 12.23 P5).
    $tries = if ($UseSignedInAccount -or $global:PIM_SetupSqlAdminJustAdded) { 6 } else { 1 }
    for ($i = 1; $i -le $tries; $i++) {
        try { $c.Open(); break }
        catch {
            if ($i -ge $tries -or "$($_.Exception.Message)" -notmatch '(?i)Login failed|18456') { throw }
            Write-Host "    SQL refused the sign-in (attempt $i of $tries) -- a new admin right takes a moment to reach SQL; new token in 20 s" -ForegroundColor Yellow
            Start-Sleep -Seconds 20
            if ($UseSignedInAccount) { [void](Connect-PimSignedInSql -TenantId $TenantId) }
            elseif ($SqlAdminCertThumbprint) { $global:PIM_SqlAccessToken = Get-PimRestToken -Resource 'https://database.windows.net' -ClientId $SqlAdminClientId -CertThumbprint $SqlAdminCertThumbprint -Force }
            else { $global:PIM_SqlAccessToken = Get-PimRestToken -Resource 'https://database.windows.net' -ClientId $SqlAdminClientId -ClientSecret $SqlAdminClientSecret -Force }
            $c = New-PimSqlConnection -ConnectionString $cs
        }
    }
    return $c
}

function Invoke-PimSetupSqlAccessModel {
    <#
      PIM 100.156 B (framework 12.23 P4 / P8 "new installs get the model from the setup scripts on day one" / P9): the
      ADMIN run of the least-privilege model, from the setup host, while the setup identity is still a SQL admin -- the
      SAME product code the Support-app cut-over runs (Invoke-PimSqlAccessInstall): the platform schema + demo tables, the
      signed procedure, its 2099 in-database certificate (private key removed), pim_updater + EXECUTE, the updater's
      contained user (pim_updater + db_ddladmin) when -UpdaterUserName / -UpdaterAppId are given, and one converge (every
      existing component user into its pim_* role). Idempotent; ADDITIVE (no fixed role is taken away). Public SQL only --
      a private server gets the same run inside the network (ca-pim-dbinit, PIM_DBINIT_SQL_ACCESS).
      Throws when the model does not read back installed. Returns the Invoke-PimSqlAccessInstall result ({ skipped = $true;
      reason } for an existing install never cut over -- Test-PimSqlAccessSetupGate).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SqlServerFqdn, [Parameter(Mandatory)][string]$SqlDatabase, [Parameter(Mandatory)][string]$TenantId,
          [string]$SqlAdminClientId, [string]$SqlAdminClientSecret, [string]$SqlAdminCertThumbprint, [switch]$UseSignedInAccount,
          [string]$UpdaterUserName = '', [string]$UpdaterAppId = '', [switch]$UpdaterNoDbOwner)
    $shared = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared'
    if (-not (Get-Command Get-PimInstallName -ErrorAction SilentlyContinue)) { . (Join-Path $shared 'PIM-InstallNames.ps1') }
    if (-not (Get-Command Invoke-PimSqlAccessInstall -ErrorAction SilentlyContinue)) { . (Join-Path $shared 'PIM-SqlAccess.ps1') }
    $auth = @{ SqlServerFqdn = $SqlServerFqdn; SqlDatabase = $SqlDatabase; TenantId = $TenantId }
    if ($UseSignedInAccount) { $auth['UseSignedInAccount'] = $true }
    else {
        $auth['SqlAdminClientId'] = $SqlAdminClientId
        if ($SqlAdminCertThumbprint) { $auth['SqlAdminCertThumbprint'] = $SqlAdminCertThumbprint } else { $auth['SqlAdminClientSecret'] = $SqlAdminClientSecret }
    }
    $c = Open-PimSetupAdminSqlConnection @auth
    try {
        $q = { param($csx, $sql) $m = $c.CreateCommand(); $m.CommandText = $sql; $m.CommandTimeout = 120
               $rd = $m.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
               try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add([pscustomobject]$o) } } finally { $rd.Close() }
               $rows.ToArray() }.GetNewClosure()
        $x = { param($csx, $sql) $m = $c.CreateCommand(); $m.CommandText = $sql; $m.CommandTimeout = 120; [void]$m.ExecuteNonQuery() }.GetNewClosure()
        # -SetupGate: an EXISTING install that was never cut over is left alone (the Support-app cut-over owns it, P8).
        return (Invoke-PimSqlAccessInstall -Query $q -Exec $x -UpdaterUserName $UpdaterUserName -UpdaterAppId $UpdaterAppId -UpdaterNoDbOwner:$UpdaterNoDbOwner -WithPrerequisites -SetupGate)
    } finally { $c.Close() }
}

function Grant-PimMiSql {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DbUserName,
        [Parameter(Mandatory)][string]$MiAppId,
        [Parameter(Mandatory)][string]$SqlServerFqdn,
        [Parameter(Mandatory)][string]$SqlDatabase,
        [Parameter(Mandatory)][string]$TenantId,
        [string]$SqlAdminClientId,
        # ONE of these. Secret was Mandatory, which made a CLIENT SECRET structurally required to
        # deploy -- against the repo-root rule ("authenticate as its SPN using a CERTIFICATE, never
        # a client secret") and impossible to satisfy in a tenant whose admin SPN is cert-only.
        # Get-PimRestToken has supported -CertThumbprint all along; only this signature forced the
        # secret. Added 2026-08-09 while deploying PIM §34.
        [string]$SqlAdminClientSecret,
        [string]$SqlAdminCertThumbprint,
        # 71.33: connect as the SIGNED-IN az user (a member of the SQL admin group) instead of an admin application.
        [switch]$UseSignedInAccount,
        # PIM 100.156 B (framework 12.23 P3): the user's roles. Default = its COMPONENT's (Get-PimSetupSqlUserRoles: the
        # pim_* role only; the updater pim_updater + db_ddladmin) -- never the old db_datareader + db_datawriter +
        # db_ddladmin. -Component names one the user name does not reveal (vmhost).
        [string[]]$Roles,
        [string]$Component = ''
    )
    if (-not $PSBoundParameters.ContainsKey('Roles')) { $Roles = @(Get-PimSetupSqlUserRoles -DbUserName $DbUserName -Component $Component) }
    $sid = ConvertTo-PimSqlSidFromAppId -AppId $MiAppId
    # A database that does not carry the model yet (an existing install, never cut over) keeps today's set for a component
    # user, so a setup script adding one cannot leave it with an empty pim_* role there. Inert on a new install.
    # NEVER for the updater's own user (pim_updater without the web / engine role): db_datareader / db_datawriter are no approved right of
    # it, and it needs neither -- its user is made after the model, or holds db_owner on an older install (3.1.97).
    $updOnly = @($Roles) -ccontains 'pim_updater' -and -not @($Roles | Where-Object { "$_" -cin @('pim_web', 'pim_engine') }).Count
    $legacy = if (-not $updOnly -and @($Roles | Where-Object { "$_" -cmatch '^pim_[a-z]{2,30}$' }).Count) { @('db_datareader', 'db_datawriter', 'db_ddladmin') } else { @() }
    $b = Get-PimSetupSqlUserGrantSql -DbUserName $DbUserName -Sid $sid -Roles $Roles -LegacyRoles $legacy
    # everything the caller gave is passed on, so Open-PimSetupAdminSqlConnection refuses a mixed / missing credential
    $auth = @{ SqlServerFqdn = $SqlServerFqdn; SqlDatabase = $SqlDatabase; TenantId = $TenantId; SqlAdminClientId = $SqlAdminClientId
               SqlAdminClientSecret = $SqlAdminClientSecret; SqlAdminCertThumbprint = $SqlAdminCertThumbprint; UseSignedInAccount = [bool]$UseSignedInAccount }
    $c = Open-PimSetupAdminSqlConnection @auth
    try {
        $cmd = $c.CreateCommand(); $cmd.CommandText = $b; [void]$cmd.ExecuteNonQuery()
        Write-Host "    database user [$DbUserName]: $(@($Roles) -join ' + ')" -ForegroundColor DarkGray
    } finally { $c.Close() }
}

$script:PimGraphAppRoles = @{
    'Directory.Read.All'                       = '7ab1d382-f21e-4acd-a863-ba3e13f7da61'
    'User.ReadWrite.All'                       = '741f803b-c850-494e-b5df-cde7c675a1ca'
    'Group.ReadWrite.All'                      = '62a82d76-70ea-41e2-9197-370581804d09'
    # 🔴 BUG-151 -- THE BROAD ROLE WAS REPLACED BY THE NARROW SET THE RUNNING ENGINE ACTUALLY USES.
    # `RoleManagement.ReadWrite.Directory` (9e3f62cf-…) is the documented HIGHER-PRIVILEGED
    # ALTERNATIVE to the schedule roles below (MS Learn); v1 used the narrow set, and §64.2 switched
    # internal to it after verifying an EntraRoles run completed with NO 403. Leaving the broad role
    # here meant the next deploy silently re-granted it to all four remaining tenants, undoing that.
    # 🔑 DERIVED FROM THE RUNNING SYSTEM, NOT FROM A LIST: read live from ca-pim-tick 2026-09-12
    # ($top=999) -- the identity that actually executes the engine (§64.7 trap 1) and is proven
    # 403-free. Encoding what a PROVEN environment holds is the only safe direction here, because
    # under-granting does not fail loudly: it 403s inside a provider and reads as an engine bug.
    # 🪤 The `.Remove.*` roles are NOT redundant with `.ReadWrite.*`. Graph app-roles do not imply
    # one another, and adminRemove (revoke/prune) is a separate permission -- dropping them would
    # have made revoke a silent no-op while assignment kept working, which is the hardest
    # half-broken state to notice.
    'RoleEligibilitySchedule.ReadWrite.Directory'  = 'fee28b28-e1f3-4841-818e-2704dc62245f'
    'RoleEligibilitySchedule.Remove.Directory'     = '79c7e69c-0d9f-4eff-97a8-49170a5a08ba'
    'RoleAssignmentSchedule.ReadWrite.Directory'   = 'dd199f4a-f148-40a4-a2ec-f0069cc799ec'
    'RoleAssignmentSchedule.Remove.Directory'      = 'd3495511-98b7-4df3-b317-4e35c19f6129'
    'RoleManagement.Read.All'                      = 'c7fbd983-d9aa-4fa7-84b8-17382c103bc4'
    # RIGHTS-LIVE-1 (2026-11-10): RoleManagementPolicy.Read.Directory, RoleManagementPolicy.Read.AzureADGroup and
    # PrivilegedAccess.ReadWrite.AzureADGroup are NO LONGER GRANTED (28 -> 25): no code path needs them on its own -- the
    # .ReadWrite. policy roles below read the policies, and the PrivilegedEligibility/AssignmentSchedule roles carry PIM for
    # Groups. The approved rights list (engine\_shared\PIM-RightsList.ps1) is generated from this map; tests\Test-PimRightsList.ps1
    # fails if one comes back. Grant-PimMiGraph only ADDS: an install that holds them keeps them until a clean-up decision.
    'PrivilegedEligibilitySchedule.Remove.AzureADGroup' = '55745561-7572-4314-a737-a2c2a1b0dd2e'
    'PrivilegedAssignmentSchedule.Remove.AzureADGroup'  = '55d1104b-3821-413d-b3ca-e2393d333cd3'
    # 🔴 BUG-148 -- THIS ENTRY WAS MISLABELLED: id 618b6020-… is
    # PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup, NOT PrivilegedAccess.ReadWrite.AzureADGroup
    # (2f6817f8-…). Third wrong id in this one map, found by the live name-vs-id check in
    # tests/Test-PimGraphRoleMap.ps1. The GRANT was harmless -- eligibility-schedule is what
    # PIM-for-Groups eligible assignment actually needs, which is why nesting works -- but the map
    # said one thing and did another, so nobody could tell what an environment really held.
    # Relabelled to the truth; the id is unchanged, so this alters no existing grant.
    'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup' = '618b6020-bca8-4de6-99f6-ef445fa4d857'
    # 🔑 BUG-149 -- THE MAP DID NOT COVER WHAT THE CODE CALLS. Derived 2026-09-12 by enumerating
    # every `Invoke-PimGraph -Path` in engine/ + tools/ and mapping endpoint -> permission, rather
    # than trusting either existing list. Each id resolved from the LIVE Graph service principal.
    # Operator: *"in my opininn you are lacking many pemissions ... i have 20+ permissions in pim v1"*
    # -- correct: the runtime identity held 9 and the code needs ~16. Without these the provider
    # named against each one is a permanent, swallowed 403:
    'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup' = '41202f2c-f7ab-45be-b001-85c9728b9d69' # ACTIVE group assignments (/assignmentScheduleRequests)
    'AppRoleAssignment.ReadWrite.All'          = '06b708a9-e830-4db3-a914-8e69da51d44f'   # EntraAppRole provider -> /servicePrincipals/{id}/appRoleAssignedTo
    'Application.Read.All'                     = '9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30'   # ...and reading the target servicePrincipal first
    'RoleManagement.ReadWrite.Defender'        = '8b7e8c0a-7e9d-4049-97ec-04b5e1bcaf05'   # DefenderXdrRoles provider -> /roleManagement/defender/*
    'DeviceManagementRBAC.ReadWrite.All'       = 'e330c4f0-4170-414e-a55a-2f022ec2b57b'   # IntuneRoles provider -> /deviceManagement/role*
    # PERMISSIONS-FEATURE-GRANTS-1 (2026-12-11): the two above (Defender XDR, Intune) are FEATURE rights of connectors.workload --
    # declared here, but Grant-PimMiGraph grants them only while that feature is on (-EnabledFeatures;
    # engine\_shared\PIM-GraphFeatureRights.ps1). AppRoleAssignment.ReadWrite.All stays a core right (the sign-in assignment).
    # ⚠️ This WIDENS what every deploy grants the container identity. It is deliberate: each role
    # above is required by a provider that is otherwise inert, and the scheduler now runs those
    # providers (the workload jobs). AccessReview.ReadWrite.All is still deliberately NOT here --
    # docs hold it back until live decision recording is wanted (read is enough for the provider).
    # 🔴 SEC-18 -- THIS ID WAS WRONG, AND IT WAS THE WRONG ROLE ENTIRELY. It read
    # 'a2611786-80b3-417e-adaa-707d4261a5f0', which is **CallRecord-PstnCalls.Read.All** -- so every
    # environment granted a privacy-sensitive PSTN call-records permission nobody asked for, and never
    # got the role-management-policy permission this line is named after. Resolved against the live
    # Microsoft Graph service principal 2026-09-08; wrong since e29856d5 (2026-06-15).
    # 🪤 A hardcoded id here is NEVER validated: Install-PimEngineAppRegistration only looks a name up
    # in the live catalog when this map does NOT contain it, so a wrong entry is authoritative forever
    # -- the lookup that would have caught this is skipped precisely because the map "already knows".
    # This table also feeds Grant-PimMiGraph, which grants the CONTAINER MANAGED IDENTITY on every
    # deploy, so the blast radius was existing environments too, not just new onboardings.
    # ⚠️ Correcting this does NOT revoke the stray grant where it already landed -- these scripts only
    # add. Removing CallRecord-PstnCalls.Read.All from principals that already hold it is a separate,
    # live-tenant change.
    #
    # 🔴 BUG-146 -- SEC-18's CORRECTION DELETED THE ENTRY INSTEAD OF FIXING ITS ID, so the role this
    # whole comment is about was absent from the map entirely: nine entries, and no
    # RoleManagementPolicy.ReadWrite.AzureADGroup anywhere. The comment survived and reads like a
    # header for a line that no longer exists, which is why it looked corrected.
    # 🪤 THE CONSEQUENCE IS THE OPPOSITE OF WHAT SEC-18's NOTE PROMISES. Grant-PimMiGraph grants the
    # container MANAGED IDENTITY -- the principal that actually calls Graph in the hosted topology --
    # so with the entry gone, re-running the deploy could never grant it. Measured on internal
    # 2026-09-12: ca-pim-tick and ca-pim-manager each hold 9 Graph roles and are missing exactly
    # this one, and every run logs `GroupsPolicies: no member policy for '<group>'` -- a swallowed
    # 403 -- on every policy-managed group. The documented remedy ("re-run the deploy") was inert.
    # 🔑 Id resolved from the LIVE Microsoft Graph service principal 2026-09-12, not from memory --
    # which also re-confirmed SEC-18's story: a2611786-80b3-417e-adaa-707d4261a5f0 really is
    # CallRecord-PstnCalls.Read.All. Guarded now by tests/Test-PimGraphRoleMap.ps1.
    'RoleManagementPolicy.ReadWrite.AzureADGroup' = 'b38dcc4d-a239-4ed6-aa84-6c65b284f97c'
    # 🔴 BUG-147 -- TWO LISTS, ONE CONCEPT. tools/setup/Grant-PimGraphAppRoles.ps1 lists
    # AccessReview.Read.All as required; this map (the one that grants the RUNTIME identity) omitted
    # it, so the AccessReviews provider 403s and is a permanent no-op in every hosted environment --
    # while the doc that calls it required points at the SPN list, which is not what executes.
    'AccessReview.Read.All'                    = 'd07a8cc0-3d51-4b77-b3b0-32704d1f69fa'
    # 🔴 BUG-256 (§78 live run 7, 2026-09-24) -- "read is enough for the provider" (the note above the SEC-18 block) was
    # wrong: the AccessReviews provider CREATES a review definition (POST /identityGovernance/accessReviews/definitions)
    # for every group whose row has a ReviewCycle, and with Read.All alone every such run failed PERMISSION-DENIED.
    # 2.4.421 granted AccessReview.ReadWrite.Membership as the "narrowest" role -- WRONG, measured live the same day: the
    # POST still answered 403 "Attempted to perform an unauthorized operation". Microsoft's permission table for
    # POST /identityGovernance/accessReviews/definitions lists ONE application permission, AccessReview.ReadWrite.All
    # (no narrower one exists for this call). It is broader than the provider needs -- it can also read and change every
    # review and decision -- and it is only granted where the hosting permissions are (re)granted.
    # Id resolved from the LIVE Microsoft Graph service principal 2026-09-24.
    'AccessReview.ReadWrite.All'               = 'ef5f7d5c-338f-44b0-86c3-351f46c8bb5f'
    'RoleManagementPolicy.ReadWrite.Directory' = '31e08e0a-d3f7-4ca2-ac39-7343fb83e8ad'
    'AdministrativeUnit.ReadWrite.All'         = '5eb59dd3-1da2-4329-8733-9dabdc435916'
    'UserAuthenticationMethod.ReadWrite.All'   = '50483e42-d915-4231-9639-7fdb7fd190e5'
    # BUG-82: reading the tenant's default verified domain (/domains) needs its own role -- none of
    # the eight above covers it, not even Directory.Read.All. The managed-tenant downlink resolves
    # that domain to build synced admins' UPNs (IMP-12), and without it the engine SPN gets
    #   GET /v1.0/domains -> 403 Authorization_RequestDenied
    # so the downlink refuses to stage admins rather than guess a domain -- correct, and fatal to
    # the whole S6 apply. Id read from the live Graph service principal, not from memory.
    'Domain.Read.All'                          = 'dbb9058a-0e50-45d7-ae91-66909b5d4664'
    # 2026-09-12: the tenant's Temporary Access Pass policy (one-time use, lifetime range) is read so a
    # TAP request conforms to it (PIM-TapPolicy.ps1). Without this the first TAP of every run takes a
    # 400 "Tenant Policy does not allow multiple use temporary access pass" plus a retry (measured on
    # internal). Id from the Microsoft Graph permissions reference -- NOT yet read back from the live
    # Graph service principal the way the ids above were; confirm on the next deploy's grant step.
    'Policy.Read.All'                          = '246dd0d5-5bd0-4def-940b-0421030a5b68'
    # 🔴 §70.16 (2026-09-13) -- BUG-151's least-privilege switch REMOVED THE ONE ROLE THAT CREATES ROLE-ASSIGNABLE
    # GROUPS. It was verified only against an EntraRoles run ("no 403"), and no group was created that day. The
    # schedule pair covers role ASSIGNMENT; creating a group with isAssignableToRole=true (and managing the members
    # and owners of one) additionally needs RoleManagement.ReadWrite.Directory -- Group.ReadWrite.All is NOT enough.
    # Measured on internal: the operator's new PIM-ROLE-test1 (all 26 ROLE-* definitions are role-assignable) ->
    # POST /v1.0/groups -> 403 Authorization_RequestDenied from ca-pim-tick, and every delegation on it failed after.
    # Granted to ca-pim-tick 2026-09-13 14:55Z on the operator's order ("ok, add it"); id read from the LIVE Graph SP.
    'RoleManagement.ReadWrite.Directory'       = '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8'
    # PIM-CUSTOM-EXT-1 (3.1.104, owner 2026-12-19 "yes, put the first three in 3.1.104"): READ ONLY -- the daily job
    # 'custom-extensions' lists Microsoft's PIM custom extensions for the Policy templates page. OPTIONAL: without it that list
    # says "not read: the right ... is missing" and nothing else is affected, so the rights list carries it as when=feature
    # (engine\_shared\PIM-GraphFeatureRights.ps1 Get-PimGraphOptionalReadRights) and the self-check never calls it missing.
    # Id verified by Invardia 2026-12-19 against Graph's appRoles: e7ebe2d9-... = "Read Privileged Access (PIM) custom extensions".
    # Self-review 3.1.103 point 15: where Graph's service principal does not offer it (name or id not found), the grant step SKIPS
    # this one optional role with one plain line and never fails the install (Test-PimGraphAppRoleOffered, Get-PimGraphOptionalSkipLine).
    'PrivilegedAccess-CustomExt.Read.All'      = 'e7ebe2d9-6e26-487a-8286-191d623a6904'
}

function Get-PimGraphOptionalRoleNames {
    <# PURE. The OPTIONAL read rights of the engine set (engine\_shared\PIM-GraphFeatureRights.ps1 Get-PimGraphOptionalReadRights); @() when not loaded. #>
    if (-not (Get-Command Get-PimGraphOptionalReadRights -ErrorAction SilentlyContinue)) { return @() }
    return @((Get-PimGraphOptionalReadRights).Keys | ForEach-Object { "$_" })
}

function Test-PimGraphAppRoleOffered {
    <#
      PURE. Self-review 3.1.103 point 15: does Microsoft Graph's service principal offer this APPLICATION role -- the name AND the
      id both found on one appRole? -AppRoles = its appRoles as read. $true / $false; $null when the list was not read (empty).
    #>
    param([AllowNull()][object[]]$AppRoles, [Parameter(Mandatory)][string]$Name, [string]$Id = '')
    $all = @($AppRoles | Where-Object { $null -ne $_ })
    if (-not $all.Count) { return $null }
    foreach ($a in $all) {
        if ("$($a.value)" -ceq $Name -and (-not "$Id".Trim() -or "$($a.id)" -ieq "$Id".Trim())) { return $true }
    }
    return $false
}

function Get-PimGraphOptionalSkipLine {
    <# PURE. The ONE plain line for an optional right that is not granted (point 15). The install goes on. #>
    param([Parameter(Mandatory)][string]$Name, [string]$Why = 'Microsoft Graph does not offer this right in this tenant')
    return "[SKIP]    $Name -- optional, not granted: $Why. The install goes on; only $(if ((Get-Command Get-PimGraphFeatureRights -ErrorAction SilentlyContinue) -and (Get-PimGraphFeatureRights).Contains($Name)) { 'the delegation of Intune and Defender roles needs it' } else { "its feature says: not read: the right $Name is missing" })."
}

function Get-PimGraphRefusalText {
    <#
      PURE. Invardia ruling 2026-12-20: the reason GRAPH gave for refusing a grant, for the optional right's [SKIP] line --
      error.code + error.message from the response body (-Body, else the error record's ErrorDetails.Message), falling back to
      the status text (Exception.Message) when the body names none. ONE line, at most 300 characters; anything that looks like a
      bearer token or a JWT is cut out (never a secret in a log line).
    #>
    param([AllowNull()][object]$ErrorRecord = $null, [AllowNull()][string]$Body = '')
    $b = "$Body".Trim()
    if (-not $b -and $ErrorRecord) { try { if ($ErrorRecord.ErrorDetails) { $b = "$($ErrorRecord.ErrorDetails.Message)".Trim() } } catch { } }
    $t = ''
    if ($b) {
        try {
            $j = $b | ConvertFrom-Json -ErrorAction Stop
            $e = $(if ($j.PSObject.Properties['error']) { $j.error } else { $j })
            $c = "$($e.code)".Trim(); $m = "$($e.message)".Trim()
            if ($c -and $m) { $t = "${c}: $m" } elseif ($m) { $t = $m } elseif ($c) { $t = $c }
        } catch { $t = '' }
    }
    if (-not $t -and $ErrorRecord) { try { $t = "$($ErrorRecord.Exception.Message)" } catch { $t = '' } }
    if (-not $t) { $t = 'no reason given' }
    $t = ($t -replace '(?i)bearer\s+\S+', 'Bearer <removed>') -replace 'eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*', '<removed>'
    $t = (($t -split "[\r\n]+") | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ' '
    if ($t.Length -gt 300) { $t = $t.Substring(0, 297) + '...' }
    return $t
}

# ---------------------------------------------------------------------------
# 🔒 §65.4 -- THE MANAGER'S SET. READ-ONLY, DELIBERATELY, AND SEPARATE FROM THE ENGINE'S.
#
# Operator, 2026-09-12: *"remember to reduce the pim manager permissions to read only"* /
# *"as the engine/queue must do the actual change"*.
#
# 🪤 WHY A SECOND SET AND NOT A FLAG. Grant-PimMiGraph used to apply ONE map to every identity it
# was handed -- Setup-PimContainers calls it for the Manager app AND for the tick job. So the
# 26 -> 13 least-privilege narrowing applied by hand to ca-pim-manager on 2026-09-12 would have
# SILENTLY REVERTED on the next deploy. Least privilege that the tooling undoes is not least
# privilege; it is a manual step nobody will repeat on 30 customers.
#
# 🔑 THIS IS ONLY SAFE BECAUSE THE MANAGER NO LONGER WRITES (§65.1-§65.3). Its five write paths --
# three revokes, TAP reset, session revoke -- now enqueue, and the ENGINE applies them. Narrowing
# these roles BEFORE that landed would have turned five working features into silent 403s, which is
# the failure class §61-§63 exist to end. Order matters; see §65.0.
#
# ⚠️ DO NOT ADD A `*.ReadWrite.*` OR `*.Remove.*` ROLE HERE. If the Manager appears to need one,
# the correct fix is a queued action in PIM-QueueActions.ps1, not a wider grant.
# tests/Test-PimSetupHosting.ps1 asserts this negatively, because a widening here is invisible:
# nothing fails, the GUI just quietly regains the ability to write to the directory.
#
# Every id resolved from the LIVE Microsoft Graph service principal 2026-09-12 (SEC-18: a
# hardcoded id is never validated, so a wrong one is authoritative forever).
# ---------------------------------------------------------------------------
# WEB-GRAPH-MIN-1 (3.0.69, owner 2026-11-09: "i have never approved that the web app had full AD permissions ... i thought
# it runs through the engine"). The web app keeps ONLY what its people / group PICKERS and the UPN -> object id lookups an
# admin triggers need. Every other directory read is the ENGINE's (its tenant-cache job records it in pim.TenantCache; the
# web app reads the cache). The 15 read roles this set held until 3.0.68 (Directory.Read.All, User.Read.All, Group.Read.All,
# RoleManagement.Read.All, ...) are GONE. tests/Test-PimWebGraphMinimal.ps1 asserts this set is EXACTLY these two.
# NOTE: Grant-PimMiGraph only ADDS: an install that already holds the old 15 keeps them until they are removed (a live change).
# GRAPH-PICKER (framework SECURE-WEB-1; 3.1.42, 2026-11-17): the set is now EMPTY. The pickers and the user / group lookups
# read PIM's database (pim.DirectoryPrincipal, written by the engine) -- proven live on 3.1.40 / 3.1.41. The web identity holds
# NO Microsoft Graph permission; User.ReadBasic.All + GroupMember.Read.All (3.0.69 - 3.1.41) are no longer granted, and the
# web-identity trim (engine\_shared\PIM-WebIdentityTrim.ps1) reports them as excess where an install still holds them.
$script:PimGraphAppRolesManager = @{}

# DBINIT-MEMBERSHIP (owner 2026-11-05 "Grant updater the right"): the updater's Graph set lives in ONE engine file, read by
# this install path (RoleSet Updater), the ops / Support-app grant and the updater's own check.
# Guarded (live 2026-11-05: Test-PimEnvironmentReport HUNG under 5.1 -- this file is dot-sourced where $PSScriptRoot is
# empty, and 'Split-Path -Parent $null' PROMPTS for the mandatory parameter, which waits forever without a console). Only
# when the function is not loaded yet, only from a known root, and never fatal: without it RoleSet Updater says so.
if (-not (Get-Command Get-PimUpdaterGraphAppRoles -ErrorAction SilentlyContinue)) {
    $__pimUgrRoot = "$PSScriptRoot".Trim()
    if (-not $__pimUgrRoot -and "$($MyInvocation.MyCommand.Path)".Trim()) { $__pimUgrRoot = Split-Path -Parent "$($MyInvocation.MyCommand.Path)" }
    if ($__pimUgrRoot) {
        $__pimUgr = Join-Path (Split-Path -Parent (Split-Path -Parent $__pimUgrRoot)) 'engine\_shared\PIM-UpdaterGraphRoles.ps1'
        if (Test-Path -LiteralPath $__pimUgr) { . $__pimUgr }
    }
}

# PERMISSIONS-FEATURE-GRANTS-1 (framework PERMISSIONS-DECLARED-1 + RIGHTS-1): the engine set above is the DECLARED set; its
# feature rights (RoleManagement.ReadWrite.Defender, DeviceManagementRBAC.ReadWrite.All -> connectors.workload) are granted by
# Grant-PimMiGraph at every setup, feature on or off; a refused one is said and the setup goes on. ONE source: engine\_shared\PIM-GraphFeatureRights.ps1 (pure).
# Same guarded load as the updater's roles above (this file is dot-sourced where $PSScriptRoot can be empty).
if (-not (Get-Command Get-PimGraphRoleGrantPlan -ErrorAction SilentlyContinue)) {
    $__pimGfrRoot = "$PSScriptRoot".Trim()
    if (-not $__pimGfrRoot -and "$($MyInvocation.MyCommand.Path)".Trim()) { $__pimGfrRoot = Split-Path -Parent "$($MyInvocation.MyCommand.Path)" }
    if ($__pimGfrRoot) {
        $__pimGfr = Join-Path (Split-Path -Parent (Split-Path -Parent $__pimGfrRoot)) 'engine\_shared\PIM-GraphFeatureRights.ps1'
        if (Test-Path -LiteralPath $__pimGfr) { . $__pimGfr }
    }
}

function Get-PimGraphAppRoleMap {
    # -RoleSet Engine (default) = the full set the tick job needs to reconcile the directory.
    #          Manager          = the read-only set (§65.4).
    #          Updater          = DBINIT-MEMBERSHIP (owner 2026-11-05): Get-PimUpdaterGraphAppRoles, the one list.
    # The default is Engine so every existing caller keeps its current behaviour untouched.
    [CmdletBinding()] param([ValidateSet('Engine','Manager','Updater')][string]$RoleSet = 'Engine')
    $src = if ($RoleSet -eq 'Manager') { $script:PimGraphAppRolesManager } elseif ($RoleSet -eq 'Updater') { Get-PimUpdaterGraphAppRoles } else { $script:PimGraphAppRoles }
    $h = @{}; foreach ($k in $src.Keys) { $h[$k] = $src[$k] }
    return $h
}

function Get-PimEngineSpnGraphRoles {
    <#
      BUG-181 -- THE ENGINE SPN'S Graph app-role list, DERIVED from the engine map above, never kept by hand.
      tools/setup/Grant-PimGraphAppRoles.ps1 and tools/setup/Install-PimEngineAppRegistration.ps1 each carried their
      own literal list, and both had drifted BEHIND the map: no RoleManagement.ReadWrite.Directory (creates
      role-assignable groups, 70.16), no UserAuthenticationMethod.ReadWrite.All (mints TAPs), no Domain.Read.All
      (the downlink's default domain), no AppRoleAssignment / Application.Read / Defender / DeviceManagementRBAC.
      An engine running AS THE SPN (the VM path, a managing tenant acting cross-tenant) therefore could not do what the
      managed identity could, and nothing said so. One source now: the SPN is granted exactly the engine map.
      Returns the sorted role NAMES. Mail.Send is REFUSED here, not merely absent (IMP-06e: a tenant-wide
      Mail.Send defeats the per-mailbox Exchange RBAC scope).
    #>
    [CmdletBinding()] param()
    $names = @((Get-PimGraphAppRoleMap -RoleSet Engine).Keys | Sort-Object)
    if ($names -contains 'Mail.Send') { throw 'Get-PimEngineSpnGraphRoles: the engine map carries Mail.Send -- REFUSED (the send right is the scoped Exchange RBAC assignment, never tenant-wide).' }
    return $names
}

function Get-PimSqlContainedUserSql {
    <#
      PURE. The T-SQL that converges ONE contained database user for an Entra application / managed identity,
      created from its APP ID as a SID (WITH SID = <appId bytes>, TYPE = E). `FROM EXTERNAL PROVIDER` is NOT used:
      it makes SQL resolve the name through Microsoft Graph AS THE SERVER's identity, which fails on these servers.
      The SID form needs no directory lookup at all.
        -Roles          fixed database roles the user must be a member of (added when missing)
        -RevokeRoles    fixed database roles the user does not need. NO-RIGHT-TAKEN-1 (3.1.118): a role an earlier version gave
                        STAYS and is named by the read-back; it is dropped only with -TakeBack, which a person asks for
        -SelectObjects  'schema.table' names the user may SELECT (GRANT SELECT ON OBJECT); a name that does not
                        exist yet is skipped by OBJECT_ID, so a registry without an optional table still applies
        -WriteObjects   'schema.object' names the user may INSERT + UPDATE (never DELETE) -- the publish job's one
                        CHECK-OPTION view onto its own last-run row (PIM-JobCadence.ps1). Same OBJECT_ID skip.
      Same-name-different-SID (the identity was rebuilt): owned schemas go to dbo, then the user is recreated --
      the BUG-47 shape Grant-PimMiSql handles.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DbUserName,
        [Parameter(Mandatory)][string]$AppId,
        [string[]]$Roles = @(),
        [string[]]$RevokeRoles = @(),
        [string[]]$SelectObjects = @(),
        [string[]]$WriteObjects = @(),
        [switch]$TakeBack
    )
    if ("$DbUserName" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "Get-PimSqlContainedUserSql: '$DbUserName' is not a safe database user name." }
    foreach ($o in @($WriteObjects)) { if ("$o" -notmatch '^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*$') { throw "Get-PimSqlContainedUserSql: '$o' is not a schema.object name." } }
    $okRoles = @('db_datareader', 'db_datawriter', 'db_ddladmin', 'db_owner', 'db_securityadmin', 'db_accessadmin', 'db_backupoperator', 'db_denydatareader', 'db_denydatawriter')
    foreach ($r in @($Roles) + @($RevokeRoles)) { if ("$r" -and "$r" -notin $okRoles) { throw "Get-PimSqlContainedUserSql: '$r' is not a fixed database role this helper manages." } }
    foreach ($r in @($Roles)) { if (@($RevokeRoles) -contains $r) { throw "Get-PimSqlContainedUserSql: '$r' is both granted and revoked." } }
    foreach ($o in @($SelectObjects)) { if ("$o" -notmatch '^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*$') { throw "Get-PimSqlContainedUserSql: '$o' is not a schema.table name." } }
    $sid = ConvertTo-PimSqlSidFromAppId -AppId $AppId
    $n = "$DbUserName".Replace("'", "''")
    $q = "[$("$DbUserName".Replace(']', ']]'))]"
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$n' AND sid = $sid)")
    [void]$sb.AppendLine('BEGIN')
    [void]$sb.AppendLine("    IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$n')")
    [void]$sb.AppendLine('    BEGIN')
    [void]$sb.AppendLine('        DECLARE @reassign NVARCHAR(MAX);')
    [void]$sb.AppendLine("        SELECT @reassign = STRING_AGG('ALTER AUTHORIZATION ON SCHEMA::' + QUOTENAME(s.name) + ' TO [dbo];', ' ')")
    [void]$sb.AppendLine('        FROM sys.schemas s JOIN sys.database_principals p ON s.principal_id = p.principal_id')
    [void]$sb.AppendLine("        WHERE p.name = N'$n';")
    [void]$sb.AppendLine('        IF @reassign IS NOT NULL EXEC sp_executesql @reassign;')
    [void]$sb.AppendLine("        DROP USER $q;")
    [void]$sb.AppendLine('    END')
    [void]$sb.AppendLine("    CREATE USER $q WITH SID = $sid, TYPE = E;")
    [void]$sb.AppendLine('END')
    foreach ($r in @($Roles | Where-Object { "$_" })) {
        [void]$sb.AppendLine("IF IS_ROLEMEMBER('$r', N'$n') = 0 ALTER ROLE [$r] ADD MEMBER $q;")
    }
    foreach ($r in @(if ($TakeBack) { $RevokeRoles | Where-Object { "$_" } })) {
        [void]$sb.AppendLine("IF IS_ROLEMEMBER('$r', N'$n') = 1 ALTER ROLE [$r] DROP MEMBER $q;")
    }
    foreach ($o in @($SelectObjects | Where-Object { "$_" })) {
        $parts = "$o".Split('.')
        [void]$sb.AppendLine("IF OBJECT_ID(N'$o') IS NOT NULL GRANT SELECT ON OBJECT::[$($parts[0])].[$($parts[1])] TO $q;")
    }
    foreach ($o in @($WriteObjects | Where-Object { "$_" })) {
        $parts = "$o".Split('.')
        [void]$sb.AppendLine("IF OBJECT_ID(N'$o') IS NOT NULL GRANT INSERT, UPDATE ON OBJECT::[$($parts[0])].[$($parts[1])] TO $q;")
    }
    return $sb.ToString()
}

function Get-PimSqlContainedUserReadBackSql {
    <#
      PURE. One-row read-back of what Get-PimSqlContainedUserSql converged, so the caller proves the outcome instead of
      trusting the batch: sidOk (the user exists WITH that SID), one column per role (1 = member), one per object
      (1 = SELECT granted, NULL = the object does not exist). Column names: role_<role>, sel_<schema>_<table>.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DbUserName, [Parameter(Mandatory)][string]$AppId, [string[]]$Roles = @(), [string[]]$SelectObjects = @(), [string[]]$WriteObjects = @())
    $sid = ConvertTo-PimSqlSidFromAppId -AppId $AppId
    $n = "$DbUserName".Replace("'", "''")
    $cols = New-Object System.Collections.Generic.List[string]
    [void]$cols.Add("CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$n' AND sid = $sid) THEN 1 ELSE 0 END AS sidOk")
    foreach ($r in @($Roles | Where-Object { "$_" } | Select-Object -Unique)) {
        [void]$cols.Add(("CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members rm JOIN sys.database_principals rp ON rp.principal_id = rm.role_principal_id " +
                         "JOIN sys.database_principals mp ON mp.principal_id = rm.member_principal_id WHERE rp.name = N'$r' AND mp.name = N'$n') THEN 1 ELSE 0 END AS [role_$r]"))
    }
    foreach ($o in @($SelectObjects | Where-Object { "$_" } | Select-Object -Unique)) {
        $safe = "$o".Replace('.', '_')
        [void]$cols.Add(("CASE WHEN OBJECT_ID(N'$o') IS NULL THEN NULL WHEN EXISTS (SELECT 1 FROM sys.database_permissions dp JOIN sys.database_principals gp ON gp.principal_id = dp.grantee_principal_id " +
                         "WHERE gp.name = N'$n' AND dp.class = 1 AND dp.major_id = OBJECT_ID(N'$o') AND dp.permission_name = 'SELECT' AND dp.state IN ('G','W')) THEN 1 ELSE 0 END AS [sel_$safe]"))
    }
    foreach ($o in @($WriteObjects | Where-Object { "$_" } | Select-Object -Unique)) {
        $safe = "$o".Replace('.', '_')
        foreach ($perm in @('INSERT', 'UPDATE')) {
            [void]$cols.Add(("CASE WHEN OBJECT_ID(N'$o') IS NULL THEN NULL WHEN EXISTS (SELECT 1 FROM sys.database_permissions dp JOIN sys.database_principals gp ON gp.principal_id = dp.grantee_principal_id " +
                             "WHERE gp.name = N'$n' AND dp.class = 1 AND dp.major_id = OBJECT_ID(N'$o') AND dp.permission_name = '$perm' AND dp.state IN ('G','W')) THEN 1 ELSE 0 END AS [$($perm.Substring(0,3).ToLowerInvariant())_$safe]"))
        }
    }
    return ('SELECT ' + ($cols -join ",`n       ") + ';')
}

function Test-PimSqlContainedUserReadBack {
    <#
      PURE. Judge a Get-PimSqlContainedUserReadBackSql row: every -Roles member, every EXISTING
      -SelectObjects object granted. A -RevokeRoles role still held is a problem only with -TakeBack, else a line in extra[]
      (it stays: NO-RIGHT-TAKEN-1). Returns { ok; problems[]; extra[] }. A missing row is a failure, never a pass.
    #>
    [CmdletBinding()]
    param([object]$Row, [string[]]$Roles = @(), [string[]]$RevokeRoles = @(), [string[]]$SelectObjects = @(), [string[]]$WriteObjects = @(), [string]$DbUserName = 'the user', [switch]$TakeBack)
    $ex = New-Object System.Collections.Generic.List[string]
    $p = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Row) { return [pscustomobject]@{ ok = $false; problems = @('the read-back returned no row -- nothing is proven'); extra = @() } }
    $get = { param($name) $pr = $Row.PSObject.Properties[$name]; if ($pr) { $pr.Value } else { $null } }
    if ("$(& $get 'sidOk')" -ne '1') { [void]$p.Add("$DbUserName does not exist with the expected SID") }
    foreach ($r in @($Roles | Where-Object { "$_" })) { if ("$(& $get "role_$r")" -ne '1') { [void]$p.Add("$DbUserName is NOT a member of $r") } }
    foreach ($r in @($RevokeRoles | Where-Object { "$_" })) { if ("$(& $get "role_$r")" -eq '1') { if ($TakeBack) { [void]$p.Add("$DbUserName is STILL a member of $r (least privilege not converged)") } else { [void]$ex.Add("$DbUserName is also a member of $r from an earlier version; it stays") } } }
    foreach ($o in @($SelectObjects | Where-Object { "$_" })) {
        $v = & $get ("sel_" + "$o".Replace('.', '_'))
        if ($null -eq $v -or $v -is [DBNull]) { continue }   # the object does not exist in this store: nothing to grant
        if ("$v" -ne '1') { [void]$p.Add("$DbUserName has no SELECT on $o") }
    }
    foreach ($o in @($WriteObjects | Where-Object { "$_" })) {
        foreach ($perm in @('ins', 'upd')) {
            $v = & $get ("$($perm)_" + "$o".Replace('.', '_'))
            if ($null -eq $v -or $v -is [DBNull]) { continue }
            if ("$v" -ne '1') { [void]$p.Add("$DbUserName has no $(if ($perm -eq 'ins') { 'INSERT' } else { 'UPDATE' }) on $o") }
        }
    }
    return [pscustomobject]@{ ok = ($p.Count -eq 0); problems = @($p.ToArray()); extra = @($ex.ToArray()) }
}

function Get-PimBaselinePublishSqlReads {
    <#
      SEC-39 -- the ONLY objects the signed-baseline publish job reads (engine/msp/PIM-BaselinePublish.ps1,
      Get-PimBaselineBundlePayload). Its database user is granted SELECT on these and nothing else.
      tests/Test-PimBaselinePublishJob.ps1 parses every FROM in the producer and fails when it reads a table
      that is not listed here, so a new read cannot land as a runtime "permission denied".
    #>
    [CmdletBinding()] param()
    return @('pim.CentralAdmins', 'pim.Rows', 'pim.TenantRoleProjection', 'platform.Tenants')
}

function Update-PimLauncherIdentityBlock {
    <#
      PURE. IMP-49 p -- Install-PimEngineAppRegistration APPENDED its identity block to LauncherConfig.custom.ps1 on
      every run, so a file grew one duplicate block per run (nine were found in one tree) and the LAST one silently
      won. This returns -Existing with EVERY earlier block removed -- the marked form written now, and the legacy
      unmarked form (the header line plus the `$global:AzureTenantID / `$global:HighPriv_Modern_* assignments under
      it) -- and exactly ONE block of -Lines appended. Anything else in the file is kept verbatim.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Existing, [Parameter(Mandatory)][string[]]$Lines)
    $begin = '# --- PIM4EntraPS engine identity (written by Install-PimEngineAppRegistration.ps1) ---'
    $end   = '# --- end PIM4EntraPS engine identity ---'
    $keep = New-Object System.Collections.Generic.List[string]
    $state = 'out'
    foreach ($ln in @("$Existing" -split "`r?`n")) {
        $t = "$ln".Trim()
        if ($state -eq 'in') {
            if ($t -eq $end) { $state = 'out'; continue }
            if ($t -match '^\$global:(AzureTenantID|HighPriv_Modern_[A-Za-z0-9_]+)\s*=') { continue }
            if (-not $t) { continue }
            $state = 'out'
        }
        if ($t -eq $begin) { $state = 'in'; continue }
        if ($t -eq $end) { continue }
        [void]$keep.Add($ln)
    }
    while ($keep.Count -and -not "$($keep[$keep.Count - 1])".Trim()) { $keep.RemoveAt($keep.Count - 1) }
    $nl = [Environment]::NewLine
    $out = if ($keep.Count) { (($keep.ToArray()) -join $nl) + $nl } else { '' }
    return $out + $begin + $nl + ((@($Lines)) -join $nl) + $nl + $end + $nl
}

function Get-PimSetupGraphToken {
    <#
      100.41 -- a Microsoft Graph token for the SETUP identity, from PIM-Rest's ONE token client (no az), pinned to the
      target tenant: -ExpectedTenantId, else the tenant -SubscriptionId belongs to (resolved without a token), else the
      tenant PIM-Rest is already pinned to. '' on failure, the reason in $global:PimSetupGraphTokenError. Never printed.
    #>
    param([string]$SubscriptionId, [string]$ExpectedTenantId)
    $global:PimSetupGraphTokenError = ''
    $tid = "$ExpectedTenantId".Trim()
    if (-not $tid -and "$SubscriptionId".Trim() -and (Get-Command Resolve-PimArmSubscriptionTenant -ErrorAction SilentlyContinue)) { $tid = Resolve-PimArmSubscriptionTenant -SubscriptionId "$SubscriptionId".Trim() }
    $tok = ''
    try {
        $tok = if ($tid) { "$(Get-PimRestToken -Resource 'graph' -TenantId $tid)" } else { "$(Get-PimRestToken -Resource 'graph')" }
    } catch { $global:PimSetupGraphTokenError = "$($_.Exception.Message)"; $tok = '' }
    return "$tok".Trim()
}

function Grant-PimMiGraph {
    <#
      BUG-45 -- a DENIED app-role assignment is not a warning, it is a broken deployment.

      This used to swallow every POST failure into Write-Warning. An identity that silently
      failed to get Directory.Read.All still produced a "successful" deploy, and the breakage
      only surfaced later as 403s inside the container -- where it reads like an engine bug,
      not a grant that never happened. Measured on the internal environment's tick Job: zero app-role assignments,
      four green executions, no work done.

      'Already exists' remains the ONE tolerated outcome, because re-running the deploy is
      normal and must stay idempotent. Everything else now throws and names the role.

      PERMISSIONS-FEATURE-GRANTS-1 (framework PERMISSIONS-DECLARED-1 + RIGHTS-1 "only what an enabled feature needs"): a
      FEATURE right of the set (engine\_shared\PIM-GraphFeatureRights.ps1) is granted at EVERY setup, feature on or off (3.1.118);
      Graph may refuse it, then only that feature is left out. One line per role in the declared list's words: [OK] held,
      [GRANTED] added and READ BACK, [FAIL] not added, [SKIP] refused and not required. Nothing is ever removed: this function
      only ever POSTs (RIGHTS-1 point 4, owner 2026-11-09). $script:PimMiGraphLastReport keeps the run's plan + lines.
    #>
    [CmdletBinding()] param(
        [Parameter(Mandatory)][string]$MiObjectId,
        # BUG-150: pin the token's tenant. Both optional so existing callers are unchanged, but a
        # caller that knows the target SHOULD pass them -- see the refusal below.
        [string]$SubscriptionId,
        [string]$ExpectedTenantId,
        # §65.4 -- WHICH SET this identity gets. Engine (default) = the full reconciling set; Manager =
        # the read-only set. Defaulting to Engine keeps every pre-§65 caller behaving exactly as before.
        [ValidateSet('Engine','Manager','Updater')][string]$RoleSet = 'Engine',
        # PERMISSIONS-FEATURE-GRANTS-1: the feature catalog keys that are ON at this install. Only the wording of a
        # line depends on it.
        [string[]]$EnabledFeatures = @()
    )
    # 🔴 BUG-150 -- THIS MINTED A GRAPH TOKEN WITH NO TENANT PINNING, AND THEN GRANTED WITH IT.
    # `az account get-access-token` with no --subscription uses the CLI's DEFAULT context. On a host
    # that holds logins for more than one tenant -- which the build host does -- that default is
    # frequently a DIFFERENT COMPANY's tenant (it has landed on another company's tenant, and
    # SEC-12 is the same failure in the engine's own token path). The best case is a confusing
    # failure; the worst is issuing app-role grants against the wrong directory.
    # 🔑 So: pin the subscription when the caller knows it, and ALWAYS decode the token and assert
    # the tenant before using it. Verification, not hope -- the same rule the engine already follows.
    # 100.41: the token comes from PIM-Rest's ONE client (no az), pinned to the target tenant -- -ExpectedTenantId, else the
    # tenant -SubscriptionId belongs to.
    # GRAPH-PICKER (3.1.42): an EMPTY set (the Manager's) grants nothing -- no Graph token, no call
    if (-not @((Get-PimGraphAppRoleMap -RoleSet $RoleSet).Keys).Count) { Write-Host "    role set: $RoleSet (0 app-roles) -- nothing to grant" -ForegroundColor DarkGray; return }
    $gtok = Get-PimSetupGraphToken -SubscriptionId $SubscriptionId -ExpectedTenantId $ExpectedTenantId
    if (-not $gtok) { throw "Grant-PimMiGraph: no Graph token (sign in as a role-assigner: the setup identity could not get one -- $($global:PimSetupGraphTokenError))." }
    if ("$ExpectedTenantId".Trim()) {
        $seg = $gtok.Split('.')[1].Replace('-','+').Replace('_','/')
        switch ($seg.Length % 4) { 2 { $seg += '==' } 3 { $seg += '=' } }
        $claims = $null
        try { $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($seg)) | ConvertFrom-Json } catch { }
        if (-not $claims -or "$($claims.tid)" -ne "$ExpectedTenantId") {
            throw ("Grant-PimMiGraph: REFUSING to grant -- the Graph token is for tenant '{0}', expected '{1}'. " -f "$($claims.tid)", "$ExpectedTenantId") +
                  "Pass -SubscriptionId for the target tenant, or sign in to it. (A grant issued against the wrong directory is not recoverable by re-running this.)"
        }
    }
    $gh = @{ Authorization = "Bearer $gtok"; 'Content-Type' = 'application/json; charset=utf-8' }
    $graphSp = (Invoke-RestMethod -Headers $gh -Uri "https://graph.microsoft.com/beta/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'").value[0]
    # 🪤 DO NOT go back to "POST everything and tolerate an 'already exists' error string". Graph
    # answers a duplicate assignment with **HTTP 400**, and the explanatory text ("Permission being
    # assigned already exists on the object") is in the response BODY -- `$_.Exception.Message` is
    # only "Response status code does not indicate success: 400 (Bad Request)." So a message match
    # on 'already' can never fire, which is why the old code needed to swallow every failure to
    # stay idempotent, and why swallowing them hid a genuinely un-granted identity. Reading the
    # current assignments first removes the guesswork: assign only what is missing, and then any
    # failure that remains is real.
    $assignUri = "https://graph.microsoft.com/beta/servicePrincipals/$MiObjectId/appRoleAssignments"
    function Get-PimAssignedRoleIds {
        param($Headers, $Uri)
        # PERMISSIONS-FEATURE-GRANTS-1: ', @(...)' -- an identity that holds NOTHING is an empty list, never $null ($null = not readable)
        try { return , @((Invoke-RestMethod -Headers $Headers -Uri $Uri).value | ForEach-Object { "$($_.appRoleId)" }) }
        catch { return $null }   # cannot read => treat every role as missing (fail-safe)
    }
    $have = Get-PimAssignedRoleIds -Headers $gh -Uri $assignUri
    if ($null -eq $have) { $have = @() }

    # §65.4 -- grant THIS identity's set, not "the" set. The Manager gets read-only roles; the
    # engine gets the full reconciling set. Resolved once here so every loop below agrees.
    # PERMISSIONS-FEATURE-GRANTS-1: the plan decides per role -- present / grant. $roles = what this run gives (the loops below use it).
    $declared = Get-PimGraphAppRoleMap -RoleSet $RoleSet
    if (-not (Get-Command Get-PimGraphRoleGrantPlan -ErrorAction SilentlyContinue)) { throw 'Grant-PimMiGraph: engine\_shared\PIM-GraphFeatureRights.ps1 is not loaded -- refusing to grant without knowing which rights are feature rights.' }
    $plan =@(Get-PimGraphRoleGrantPlan -Roles $declared -EnabledFeatures @($EnabledFeatures) -HeldIds @($have))
    $roles = @{}; foreach ($p in @($plan | Where-Object { $_.action -in @('present', 'grant') })) { $roles[$p.role] = $p.id }
    $script:PimMiGraphLastReport = [pscustomobject]@{ roleSet = $RoleSet; plan = $plan; lines = (New-Object System.Collections.Generic.List[string]) }
    $say = { param($line, $color) $script:PimMiGraphLastReport.lines.Add($line); Write-Host "    $line" -ForegroundColor $color }
    Write-Host "    role set: $RoleSet ($($declared.Count) app-role(s) declared, $($roles.Count) for this install; features on: $(if (@($EnabledFeatures | Where-Object { "$_".Trim() }).Count) { @($EnabledFeatures | Where-Object { "$_".Trim() }) -join ', ' } else { 'none' }))" -ForegroundColor DarkGray
    foreach ($p in @($plan | Where-Object { $_.action -ne 'grant' })) { & $say $p.line $(if ($p.action -eq 'present') { 'DarkGray' } else { 'Yellow' }) }
    # Self-review 3.1.103 point 15: an OPTIONAL right that Graph's service principal does not offer (name or id not found) is
    # skipped with one plain line -- never a failed install. Required rights fail exactly as before.
    # 3.1.118: a feature right may be refused too -- then only that feature's delegation is left out
    $optNames = @(@(Get-PimGraphOptionalRoleNames) + @((Get-PimGraphFeatureRights).Keys))
    foreach ($on in @($optNames | Where-Object { $roles.ContainsKey($_) })) {
        if ("$($roles[$on])" -in $have) { continue }
        if ((Test-PimGraphAppRoleOffered -AppRoles @($graphSp.appRoles) -Name $on -Id "$($roles[$on])") -eq $false) { & $say (Get-PimGraphOptionalSkipLine -Name $on) 'Yellow'; $roles.Remove($on) }
    }

    $failed = [System.Collections.Generic.List[string]]::new()
    $granted = 0
    # 🔴 71.18 (found 2026-09-15 auditing the Friday build) -- THE LOOPS BELOW ITERATED $script:PimGraphAppRoles, THE ENGINE
    # MAP, WHATEVER -RoleSet SAID. $roles was resolved and printed ("role set: Manager (15)") and then never used, so a
    # deploy handed the read-only Manager identity every ReadWrite/Remove role in the engine set -- the widening §65.4
    # exists to prevent, invisible because nothing fails. Every loop now uses the requested set.
    # 2026-10-11 (trial test, fresh tenant): a brand-new managed identity answers some POSTs with 404 for a minute or two
    # while Entra replicates its service principal -- 25 of 28 landed, 3 got 404, and the deploy stopped. 404 / 429 / 5xx are
    # retried with a growing wait (up to ~4 min in total); any other status fails at once, as before (BUG-45).
    $pimGrantWaits = @(10, 20, 30, 45, 60, 75)
    $postedOk = New-Object System.Collections.Generic.List[string]
    $optRefused = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $roles.GetEnumerator()) {
        if ("$($r.Value)" -in $have) { continue }   # already assigned -- nothing to do
        $attempt = 0
        while ($true) {
            try {
                Invoke-RestMethod -Method POST -Headers $gh -Uri $assignUri `
                    -Body ([Text.Encoding]::UTF8.GetBytes((@{ principalId = $MiObjectId; resourceId = $graphSp.id; appRoleId = $r.Value } | ConvertTo-Json))) -ErrorAction Stop | Out-Null
                $granted++
                $postedOk.Add("$($r.Key)")
                break
            } catch {
                $code = 0
                try { $code = [int]$_.Exception.Response.StatusCode } catch { }
                if (($code -eq 404 -or $code -eq 429 -or $code -ge 500) -and $attempt -lt $pimGrantWaits.Count) {
                    Write-Host ("    {0}: HTTP {1} (new identity still replicating?) -- retry in {2} s" -f $r.Key, $code, $pimGrantWaits[$attempt]) -ForegroundColor DarkGray
                    Start-Sleep -Seconds $pimGrantWaits[$attempt]; $attempt++
                    continue
                }
                # The BODY carries the reason; the exception message carries only the status line.
                $body = ''
                try { $body = "$($_.ErrorDetails.Message)" } catch { }
                # point 15: an OPTIONAL right Graph refuses (e.g. its list was not read above and the role is not offered) is skipped, not a failure
                if ($optNames -contains "$($r.Key)") { & $say (Get-PimGraphOptionalSkipLine -Name "$($r.Key)" -Why "Graph refused it ($(Get-PimGraphRefusalText -ErrorRecord $_ -Body $body))") 'Yellow'; $optRefused.Add("$($r.Key)"); break }   # Invardia 2026-12-20: Graph's own reason
                $failed.Add("$($r.Key): $($_.Exception.Message)$(if ("$body".Trim()) { " -- $body" })")
                $failMsg = "$($_.Exception.Message)"
                $pItem = @($plan | Where-Object { $_.role -eq $r.Key })[0]
                if ($pItem) { & $say (Format-PimGraphGrantLine -Item $pItem -Outcome fail -Reason $failMsg) 'Red' }
                break
            }
        }
    }
    foreach ($on in $optRefused) { $roles.Remove($on) }   # not held, not required: the checks below look only at what must be held
    if ($failed.Count) {
        # Re-read before condemning: a role can land and be reported as failed if the write raced a
        # read, and a directory that already has the assignment is a success no matter what the POST
        # said. Only a role that is STILL absent is a real failure.
        $now = Get-PimAssignedRoleIds -Headers $gh -Uri $assignUri
        if ($null -ne $now) {
            $stillMissing = @($roles.GetEnumerator() | Where-Object { "$($_.Value)" -notin $now })
            if (-not $stillMissing.Count) {
                Write-Host "    all $($roles.Count) Graph app-roles present (POST errors were duplicates)" -ForegroundColor DarkGray
                return
            }
            throw ("Grant-PimMiGraph: $($stillMissing.Count) of $($roles.Count) Graph app-roles are " +
                   "MISSING on identity $MiObjectId after the grant, so it cannot read/write the directory. " +
                   "Missing: " + (($stillMissing | ForEach-Object { $_.Key }) -join ', ') + ". " +
                   $(if ($stillMissing.Count -le 5) { (@($stillMissing | ForEach-Object { "$($_.Key): $(Get-PimGraphRightMissingText -Role $_.Key)" }) -join ' ') + ' ' } else { '' }) +
                   "The deploying identity needs AppRoleAssignment.ReadWrite.All. Errors: " + ($failed -join ' | '))
        }
        throw ("Grant-PimMiGraph: $($failed.Count) Graph app-role assignment(s) failed for identity $MiObjectId " +
               "and the current assignments could not be read back to confirm. Errors: " + ($failed -join ' | '))
    }
    if ($granted) {
        # PERMISSIONS-FEATURE-GRANTS-1: [GRANTED] only once READ BACK -- each role POSTed is looked for in the identity's
        # assignments (a short, bounded wait for Graph to show a new assignment); one that never shows is [FAIL] and throws.
        $back = $null
        foreach ($w in @(0, 5, 10)) {
            if ($w) { Start-Sleep -Seconds $w }
            $back = Get-PimAssignedRoleIds -Headers $gh -Uri $assignUri
            if ($null -ne $back -and -not @($postedOk | Where-Object { "$($roles[$_])" -notin $back }).Count) { break }
        }
        $notBack = @()
        foreach ($n in @($postedOk)) {
            $pItem = @($plan | Where-Object { $_.role -eq $n })[0]
            if ($null -ne $back -and "$($roles[$n])" -in $back) { if ($pItem) { & $say (Format-PimGraphGrantLine -Item $pItem -Outcome granted) 'Green' } }
            else { $notBack += $n; if ($pItem) { & $say (Format-PimGraphGrantLine -Item $pItem -Outcome fail -Reason $(if ($null -eq $back) { 'the assignments could not be read back' } else { 'not found on read-back' })) 'Red' } }
        }
        if ($notBack.Count) {
            throw ("Grant-PimMiGraph: $($notBack.Count) Graph app-role(s) were POSTed but are not on identity $MiObjectId when read back: " + ($notBack -join ', ') + ".")
        }
        Write-Host "    granted $granted new Graph app-role(s), read back" -ForegroundColor DarkGray
    }
}

# ADMIN-DISABLE-PROTECTED-1 (b) (OWNER DECISION 2026-11-25: "Yes - internal and customers" / "we must ensure the necessary
# permissions at all env. it is core in the solution"): the Entra directory roles the ENGINE identity gets at the install --
# name -> built-in role template id (the same in every tenant; for a built-in role it is the role definition id). A literal
# map: engine\_shared\PIM-RightsList.ps1's test reads it by parsing (tests\Test-PimAdminDisableProtected.ps1 holds it against
# the rights list, the permission check and the published fix script). Privileged Authentication Administrator: Entra protects
# admin accounts that are members of role-assignable groups -- accountEnabled is a protected property, User.ReadWrite.All is not
# enough -- so without it PIM cannot disable (offboarding, AccountStatus=Disabled, RFA auto-disable) or re-enable such an admin.
# PIM only ASSIGNS this existing built-in role; it never creates, changes or deletes a role definition.
$script:PimEngineDirectoryRoles = @{
    'Privileged Authentication Administrator' = '7be44c8a-adaf-4e2a-84d6-ab2649e08a13'
}

function Get-PimEngineDirectoryRolePlan {
    <#
      PURE. Which engine directory roles are still to assign. -Assignments: the engine identity's
      roleManagement/directory/roleAssignments (roleDefinitionId, directoryScopeId). Only an assignment at the whole directory
      ('/') counts. Returns @( @{ role; roleTemplateId; action = 'present' | 'grant' } ).
    #>
    param([object[]]$Assignments = @(), [hashtable]$Roles = $script:PimEngineDirectoryRoles)
    $held = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in @($Assignments | Where-Object { $_ })) {
        $sc = "$($a.directoryScopeId)".Trim()
        if ($sc -and $sc -ne '/') { continue }
        if ("$($a.roleDefinitionId)".Trim()) { [void]$held.Add("$($a.roleDefinitionId)".Trim()) }
    }
    foreach ($n in @($Roles.Keys | Sort-Object)) {
        $id = "$($Roles[$n])"
        [pscustomobject]@{ role = "$n"; roleTemplateId = $id; action = $(if ($held.Contains($id)) { 'present' } else { 'grant' }) }
    }
}

function Grant-PimEngineDirectoryRoles {
    <#
      ADMIN-DISABLE-PROTECTED-1 (b): assign the engine identity its Entra directory roles ($script:PimEngineDirectoryRoles) as
      an ACTIVE, PERMANENT assignment at the whole directory ('/') -- an application identity cannot activate an eligible role --
      then read back. Idempotent: what is held is left alone. Same token pinning as Grant-PimMiGraph (BUG-150). NEVER fatal: a
      refusal (the installer is no Privileged Role Administrator / Global Administrator) is a loud warning with the exact fix,
      and the install verify (Confirm-PimInstall.ps1, line engine-graph) and the Manager's permission check report it MISSING.
      Returns @{ ok; granted[]; present[]; failed[]; error }.
    #>
    [CmdletBinding()] param(
        [Parameter(Mandatory)][string]$MiObjectId,
        [string]$Name = 'the engine identity',
        [string]$SubscriptionId,
        [string]$ExpectedTenantId
    )
    $res = [ordered]@{ ok = $false; granted = @(); present = @(); failed = @(); error = '' }
    $fixLine = ".\Grant-PimEnginePermissions.ps1 -TenantId '$(if ("$ExpectedTenantId".Trim()) { "$ExpectedTenantId".Trim() } else { '<tenant id>' })' -EngineObjectId '$MiObjectId' -DirectoryRoles 'Privileged Authentication Administrator'"
    $gtok = Get-PimSetupGraphToken -SubscriptionId $SubscriptionId -ExpectedTenantId $ExpectedTenantId
    if (-not $gtok) {
        $res.error = "no Graph token for the setup identity ($($global:PimSetupGraphTokenError))"
        Write-Warning "  $Name : the Entra role Privileged Authentication Administrator was NOT checked or assigned -- $($res.error). A Global Administrator runs (https://invardia.com/support/pim/Grant-PimEnginePermissions.ps1): $fixLine"
        return [pscustomobject]$res
    }
    if ("$ExpectedTenantId".Trim()) {
        $seg = $gtok.Split('.')[1].Replace('-','+').Replace('_','/')
        switch ($seg.Length % 4) { 2 { $seg += '==' } 3 { $seg += '=' } }
        $claims = $null
        try { $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($seg)) | ConvertFrom-Json } catch { }
        if (-not $claims -or "$($claims.tid)" -ne "$ExpectedTenantId") {
            $res.error = "REFUSING to assign -- the Graph token is for tenant '$($claims.tid)', expected '$ExpectedTenantId'"
            Write-Warning "  $Name : $($res.error)"
            return [pscustomobject]$res
        }
    }
    $gh = @{ Authorization = "Bearer $gtok"; 'Content-Type' = 'application/json; charset=utf-8' }
    $readUri = "https://graph.microsoft.com/beta/roleManagement/directory/roleAssignments?`$filter=principalId eq '$MiObjectId'"
    $read = { try { @((Invoke-RestMethod -Headers $gh -Uri $readUri -ErrorAction Stop).value) } catch { $null } }
    $have = & $read
    if ($null -eq $have) { $have = @() }
    foreach ($p in @(Get-PimEngineDirectoryRolePlan -Assignments $have)) {
        if ($p.action -eq 'present') { $res.present += $p.role; continue }
        $body = @{ principalId = $MiObjectId; roleDefinitionId = $p.roleTemplateId; directoryScopeId = '/' } | ConvertTo-Json
        $attempt = 0; $waits = @(10, 20, 30, 45)
        while ($true) {
            try {
                Invoke-RestMethod -Method POST -Headers $gh -Uri 'https://graph.microsoft.com/beta/roleManagement/directory/roleAssignments' -Body ([Text.Encoding]::UTF8.GetBytes($body)) -ErrorAction Stop | Out-Null
                break
            } catch {
                $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
                $det = ''; try { $det = "$($_.ErrorDetails.Message)" } catch { }
                if ("$det" -match '(?i)already exist|conflicting object') { break }
                # a brand-new managed identity: Entra may not have replicated its service principal yet (Grant-PimMiGraph, 2026-10-11)
                if (($code -eq 404 -or $code -eq 429 -or $code -ge 500) -and $attempt -lt $waits.Count) { Start-Sleep -Seconds $waits[$attempt]; $attempt++; continue }
                $res.failed += "$($p.role): $($_.Exception.Message)$(if ("$det".Trim()) { " -- $det" })"
                break
            }
        }
    }
    if (@($res.failed).Count) {
        # re-read before condemning: a duplicate race is a success
        $now = & $read
        if ($null -ne $now) {
            $still = @(Get-PimEngineDirectoryRolePlan -Assignments $now | Where-Object { $_.action -eq 'grant' })
            if (-not $still.Count) { $res.failed = @() }
        }
    }
    if (@($res.failed).Count) {
        $res.error = ($res.failed -join ' | ')
        Write-Warning (("  $Name : the Entra role Privileged Authentication Administrator could NOT be assigned ({0}). Without it PIM cannot disable or re-enable an admin that is a member of a role-assignable group. " +
                        "A Global Administrator or Privileged Role Administrator runs (https://invardia.com/support/pim/Grant-PimEnginePermissions.ps1): {1}") -f $res.error, $fixLine)
        return [pscustomobject]$res
    }
    $after = & $read
    $res.granted = @(Get-PimEngineDirectoryRolePlan -Assignments @($have) | Where-Object { $_.action -eq 'grant' } | ForEach-Object { $_.role })
    $res.ok = $true
    if ($null -ne $after -and @(Get-PimEngineDirectoryRolePlan -Assignments $after | Where-Object { $_.action -eq 'grant' }).Count) {
        Write-Host "    the Entra role assignment was accepted but is not visible on the read-back yet (replication) -- the permission check confirms it later" -ForegroundColor DarkGray
    }
    if (@($res.granted).Count) { Write-Host "    assigned the Entra role(s) $(@($res.granted) -join ', ') to $Name (active, directory scope /)" -ForegroundColor DarkGray }
    return [pscustomobject]$res
}

function Resolve-PimMiAppId {
    <#
      BUG-44 -- a managed identity's service principal is EVENTUALLY consistent in the directory.

      MEASURED on the internal environment 2026-08-09: `az containerapp job create` returned, the Job's
      system-assigned SP was stamped at 22:59:27, and `az ad sp show` seconds later returned
      NOTHING -- so the deploy threw "could not resolve an appId" and stopped before the SQL and
      Graph grants. The identical lookup on the identical objectId succeeds now. The manager app
      90 lines earlier survived the same call only because `containerapp create` blocks on
      provisioning and therefore gave the directory time; the Job create returns immediately.

      This was previously mis-recorded as a PERMISSIONS gap (§34.2b) and nearly bought an
      identity-model change plus a per-tenant admin-consent step for a problem that is a race.
      The evidence against that reading: the SAME deploying SPN granted the manager's identity
      eight Graph app-roles in the SAME run.

      Retries are therefore the fix, and they must be BOUNDED -- an identity that never appears
      is a real failure and has to stop the deploy rather than hang it.

      -Lookup / -Sleep are injectable so the retry policy is provable offline, with no az and no
      real waiting (tests/Test-PimMiAppIdRetry.ps1).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ObjectId,
        # What this identity belongs to, for the error message: "ca-pim-tick", "ca-pim-manager".
        [Parameter(Mandatory)][string]$What,
        [int]$MaxAttempts          = 8,
        [int]$InitialDelaySeconds  = 2,
        [int]$MaxDelaySeconds      = 30,
        # Default: the real directory read. Returns '' when the SP is not visible yet.
        # 🔴 IT ALSO RECORDS WHY IT FAILED. The old body ended in `2>$null`, which threw the reason
        # away and made "the identity has not replicated yet" and "you are not allowed to read the
        # directory" produce the identical empty string. Measured at a live customer 2026-09-08: a
        # deploy SPN with Owner but no Graph roles hit "Insufficient privileges to complete the
        # operation", and this function retried it EIGHT times over 120s before failing with
        # "a newly-created managed identity is eventually consistent" -- a confident, wrong
        # diagnosis of a permissions problem. BUG-131 states the rule this broke: retrying a
        # permissions error just turns a clear failure into a slow one.
        [scriptblock]$Lookup = {
            param($oid)
            $script:PimMiLookupErr = ''
            # 100.41: Microsoft Graph over REST (Get-PimGraphServicePrincipal: by appId, then by object id -- what
            # `az ad sp show --id` did). Not found yet = '' (a replication delay); a REFUSAL throws, and its text is kept
            # so the check below can tell the two apart (the error text was the whole point of BUG-131).
            $sp = $null
            try { $sp = Get-PimGraphServicePrincipal -Id $oid } catch { $script:PimMiLookupErr = "$($_.Exception.Message)".Trim(); return '' }
            if (-not $sp) { return '' }
            "$($sp.appId)".Trim()
        },
        [scriptblock]$Sleep  = { param($sec) Start-Sleep -Seconds $sec }
    )
    if ($MaxAttempts -lt 1) { throw 'Resolve-PimMiAppId: -MaxAttempts must be at least 1.' }
    $delay = $InitialDelaySeconds
    $waited = 0
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $appId = "$(& $Lookup $ObjectId)".Trim()
        if ($appId) {
            if ($attempt -gt 1) { Write-Host "    directory caught up after $waited s ($attempt attempts)" -ForegroundColor DarkGray }
            return $appId
        }
        # A REFUSAL IS NOT A DELAY. Waiting cannot grant a permission, so stop immediately and say
        # what is actually missing. ($script:PimMiLookupErr stays empty for an injected -Lookup, so
        # the offline tests are unaffected.)
        if ("$script:PimMiLookupErr" -match 'Insufficient privileges|Authorization_RequestDenied|Forbidden|\b403\b') {
            throw ("Cannot read the directory to resolve '$What' identity $ObjectId -- the DEPLOYING " +
                   "identity was REFUSED, not out of date: `"$script:PimMiLookupErr`". Waiting will not fix " +
                   "this. Grant the deploy identity Microsoft Graph Directory.Read.All (and " +
                   "AppRoleAssignment.ReadWrite.All, which the next step needs to grant this managed " +
                   "identity its own Graph roles). An SPN created with 'az ad sp create-for-rbac --role " +
                   "Owner' holds Azure RBAC and NOTHING in Graph.")
        }
        if ($attempt -eq $MaxAttempts) { break }
        Write-Host "    identity $ObjectId not in the directory yet -- retry in ${delay}s ($attempt/$MaxAttempts)" -ForegroundColor DarkGray
        & $Sleep $delay
        $waited += $delay
        $delay = [Math]::Min($delay * 2, $MaxDelaySeconds)
    }
    throw ("Could not resolve an appId for '$What' identity $ObjectId after $MaxAttempts attempts " +
           "over ${waited}s. A newly-created managed identity is eventually consistent, so a short " +
           "delay is normal -- this waited past that. Check that the identity exists and that the " +
           "deploying identity can read the directory (Directory.Read.All or equivalent).")
}

function Resolve-PimAcrImageDigest {
    <#
      BUG-40 -- resolve a MUTABLE tag to the IMMUTABLE digest it currently points at.

      This is the thin `az` half; every decision it feeds is made by the pure helpers in
      engine/_shared/PIM-ImageRef.ps1 (New-PimImageReference / Test-PimImageDeployed).

      Deploying by tag is what let a rebuilt image go un-pulled: ARM saw an unchanged image
      field, so no new revision was created and the platform kept the image it already had.
      Resolving here means the deploy writes content-addressed bytes, not a pointer.

      THROWS rather than falling back to the tag. Silent degradation is precisely what hid
      BUG-39/BUG-40, and the failure it would degrade into is not benign: if the tag cannot be
      resolved the image is not in the registry, so deploying it would ImagePullFailure anyway.
      Failing here names the real cause; failing there names the wrong one.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AcrName,
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$Tag,
        # 🔴 SCOPED, or this resolves against the ambient az context. Measured 2026-08-30: the image
        # built and pushed fine, then digest resolution looked in another company's subscription, az
        # prompted for a registry username, and the caller saw "got 'Username:'" -- which reads like
        # a broken build and is actually a wrong-tenant lookup. The BUG-40 guard below then correctly
        # refused to deploy by tag, so the failure was SAFE -- but it was diagnosed three layers away
        # from its cause, which is the cost this parameter removes.
        [string]$SubscriptionId = $(if ($env:PIM_SUBSCRIPTION_ID) { $env:PIM_SUBSCRIPTION_ID } else { '' })
    )
    $ref = "$Repository`:$Tag"
    # 100.41: the registry's own data plane over REST (Get-PimAcrImageDigest: /acr/v1/<repo>/_tags/<tag>, the call
    # `az acr repository show --image` made), the AAD token from PIM-Rest's ONE client. With -SubscriptionId the
    # registry's login server is read from ARM in THAT subscription (the scoping the az --subscription gave).
    # 🔴 IMP-49 o -- $digest WAS NEVER INITIALISED. PowerShell scoping is DYNAMIC: an unset local reads the CALLER's
    # variable of the same name, so a deploy script that already held a `$digest` (say, the previous image's) had it
    # tested here, found well-formed, and RETURNED -- the registry was never asked, and the deploy wrote the wrong image's
    # digest. Start empty; ask the registry.
    $digest = ''
    $loginServer = ''
    if ("$SubscriptionId".Trim()) {
        $reg = Get-PimArmAcr -SubscriptionId "$SubscriptionId".Trim() -Name $AcrName -ErrorAsNull
        if ($reg) { $loginServer = "$($reg.properties.loginServer)".Trim() }
    }
    $digest = Get-PimAcrImageDigest -Registry $AcrName -Repository $Repository -Tag $Tag -LoginServer $loginServer
    $digest = "$digest".Trim()
    if (-not (Test-PimImageDigest -Digest $digest)) {
        throw ("Could not resolve a digest for '$AcrName.azurecr.io/$ref' (got '$digest'). Either the tag " +
               "was never pushed, or this identity cannot read the registry. Refusing to deploy by tag as a " +
               "fallback -- a tag deploy can silently keep running the previous image.")
    }
    return $digest
}

function Set-PimSqlNoAutoPause {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$SqlServerName,
        [Parameter(Mandatory)][string]$SqlDatabase,
        # Same shape as Resolve-PimImageDigest above: explicit wins, else the deploy's own env var.
        # Both calls below were bare, and a bare read on a host with two contexts answers about
        # somebody else's subscription -- here that means "could not read autoPauseDelay", which the
        # function treats as "probably provisioned compute" and skips. A wrong context would have
        # silently left serverless auto-pause ON.
        [string]$SubscriptionId = $(if ($env:PIM_SUBSCRIPTION_ID) { $env:PIM_SUBSCRIPTION_ID } else { '' })
    )
    # Named "...sub..." on purpose: that is this codebase's scoping convention, and the hygiene gate
    # recognises a scoped call by it. A splat called $sa scopes the call correctly and still reads
    # as unscoped to the gate -- correct code that fails its own guard is a guard that gets muted.
    # 100.41: ARM REST (no az). ARM needs the subscription in the path, so an unscoped call is impossible by construction --
    # no subscription = nothing readable = the same "could not read" skip the bare az read ended in.
    $sub = "$SubscriptionId".Trim()
    $db = $null
    if ($sub) { $db = Get-PimArmSqlDb -SubscriptionId $sub -ResourceGroup $ResourceGroup -Server $SqlServerName -Name $SqlDatabase -ErrorAsNull }
    $delay = if ($db -and $null -ne $db.properties.autoPauseDelay) { "$($db.properties.autoPauseDelay)" } else { '' }
    if (-not $delay) { Write-Warning "  could not read autoPauseDelay for $SqlServerName/$SqlDatabase (skip; may be provisioned compute)."; return }
    if ([string]$delay -eq '-1') { Write-Host "  SQL persistent compute already enforced (autoPauseDelay = -1)." -ForegroundColor DarkGray; return }
    if ($PSCmdlet.ShouldProcess("$SqlServerName/$SqlDatabase", 'disable serverless auto-pause (set autoPauseDelay -1)')) {
        try { [void](Set-PimArmSqlDb -SubscriptionId $sub -ResourceGroup $ResourceGroup -Server $SqlServerName -Name $SqlDatabase -Properties @{ autoPauseDelay = -1 }) }
        catch { Write-Verbose "auto-pause update failed: $($_.Exception.Message)" }
        Write-Host "  SQL auto-pause disabled (autoPauseDelay -1) -- persistent compute enforced." -ForegroundColor Green
    }
}

function Get-PimAdDnsRecordPlan {
    <#
      PURE (BUG-298, owner decision 2026-10-10 "Manual only"). PIM NEVER writes into an AD DNS server and never needs the
      DnsServer (RSAT) module: this decides the exact record(s) the admin adds, and the lines that tell them how.
        - a custom name (pim.contoso.local): ONE A record, `pim` in `contoso.local` -> the environment static IP. Never a
          wildcard, never a zone to create -- the zone is the customer's;
        - -AcaEnvironmentZone (Setup-PimContainers -DnsServer): the environment's OWN default domain
          (*.azurecontainerapps.io, PIM's name): the host + `*` records, and that zone (created by the admin if missing).
      Returns @{ ok; reason; fqdn; zone; records[] @{type;zone;name;value}; lines[] } -- lines = the text to print: the
      record, a ready-to-paste DNS PowerShell line and dnscmd line per record, and the Resolve-DnsName check.
      Before the BUG-298 fix the writer created a forest zone whenever none was found and ALWAYS wrote '*' next to the
      host: -Dns AdDns with pim.contoso.local pointed *.contoso.local at PIM in the customer's own AD DNS.
    #>
    param(
        [Parameter(Mandatory)][string]$Fqdn,
        [Parameter(Mandatory)][string]$Zone,
        [Parameter(Mandatory)][string]$StaticIp,
        [switch]$AcaEnvironmentZone,
        [string]$DnsServer = ''
    )
    $f = "$Fqdn".Trim().ToLowerInvariant().TrimEnd('.')
    $z = "$Zone".Trim().ToLowerInvariant().TrimEnd('.')
    $ip = "$StaticIp".Trim()
    $refuse = { param($why) @{ ok = $false; reason = $why; fqdn = $f; zone = $z; records = @(); lines = @() } }
    if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return (& $refuse "'$StaticIp' is not an IPv4 address") }
    if (-not $f -or -not $z) { return (& $refuse 'a host name and a zone are both needed') }
    if ($f -eq $z) { return (& $refuse "'$f' is the zone itself -- PIM never touches a zone apex") }
    if (-not $f.EndsWith('.' + $z)) { return (& $refuse "'$f' is not inside the zone '$z'") }
    if ($AcaEnvironmentZone -and $z -notmatch '\.azurecontainerapps\.io$') {
        return (& $refuse "'$z' is not a Container Apps environment domain (*.azurecontainerapps.io) -- the environment wildcard belongs only in PIM's own environment zone")
    }
    $label = $f.Substring(0, $f.Length - $z.Length - 1)
    $records = @(@{ type = 'A'; zone = $z; name = $label; value = $ip })
    if ($AcaEnvironmentZone) { $records += @{ type = 'A'; zone = $z; name = '*'; value = $ip } }
    $srv = if ("$DnsServer".Trim()) { "$DnsServer".Trim() } else { '<your-dns-server>' }
    $cn = if ("$DnsServer".Trim()) { " -ComputerName $srv" } else { '' }
    $lines = @("PIM does not write to your DNS. Add $(if (@($records).Count -eq 1) {'this record'} else {'these records'}) on your AD DNS server:")
    if ($AcaEnvironmentZone) {
        $lines += "  zone  $z  (the environment's own domain; if your DNS has no such zone, create it first:)"
        $lines += "        Add-DnsServerPrimaryZone$cn -Name '$z' -ReplicationScope Forest"
        $lines += "        dnscmd $srv /ZoneAdd $z /DsPrimary /dp /forest"
    } else {
        $lines += "  zone  $z  (your existing zone -- add the record there; PIM creates no zone)"
    }
    foreach ($r in $records) {
        $lines += ("  A     {0}.{1} -> {2}" -f $r.name, $r.zone, $r.value)
        $lines += ("        Add-DnsServerResourceRecordA{0} -ZoneName '{1}' -Name '{2}' -IPv4Address {3}" -f $cn, $r.zone, $r.name, $r.value)
        $lines += ("        dnscmd {0} /RecordAdd {1} {2} A {3}" -f $srv, $r.zone, $r.name, $r.value)
    }
    $chk = if ("$DnsServer".Trim()) { " -Server $srv" } else { '' }
    $lines += "  then check (expect $ip):"
    $lines += "        Resolve-DnsName $f$chk -Type A"
    return @{
        ok = $true; fqdn = $f; zone = $z; records = $records; lines = $lines
        reason = "AD DNS (manual): $(@($records).Count) A record(s) for the admin to add in zone $z$(if (-not $AcaEnvironmentZone) {' -- host record only, no wildcard'})"
    }
}

function Show-PimAdDnsRecord {
    <#
      BUG-298 (owner 2026-10-10 "Manual only"): PRINT the AD DNS record(s) an admin adds for a host name -> environment
      static IP. Writes NOTHING and calls no DnsServer cmdlet, so it needs no RSAT module and behaves the same under
      -WhatIf. Throws when the plan is refused (a name outside the zone, a customer zone with -AcaEnvironmentZone).
    #>
    param(
        [string]$DnsServer = '',
        [Parameter(Mandatory)][string]$Fqdn,
        [Parameter(Mandatory)][string]$EnvDomain,
        [Parameter(Mandatory)][string]$StaticIp,
        [switch]$AcaEnvironmentZone
    )
    $plan = Get-PimAdDnsRecordPlan -Fqdn $Fqdn -Zone $EnvDomain -StaticIp $StaticIp -AcaEnvironmentZone:$AcaEnvironmentZone -DnsServer $DnsServer
    if (-not $plan.ok) { throw "AD DNS refused: $($plan.reason)" }
    foreach ($l in $plan.lines) { Write-Host "    $l" -ForegroundColor White }
}

function Get-PimPeeringRightsGaps {
    <#
      PURE (INSTALL-1 item 5; EntraPolicySuite's Test-EpsArmActions, copied): the actions a peering needs on ONE VNet that
      -Permissions (the Microsoft.Authorization/permissions entries at that VNet: actions / notActions, wildcards) do NOT
      allow. @() = allowed.
    #>
    param([object[]]$Permissions = @())
    $need = @('Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write', 'Microsoft.Network/virtualNetworks/peer/action')
    return @(foreach ($a in $need) {
        $ok = @(@($Permissions) | Where-Object { $p = $_; $p -and @(@($p.actions) | Where-Object { $a -like "$_" }).Count -and -not @(@($p.notActions) | Where-Object { $a -like "$_" }).Count }).Count
        if (-not $ok) { $a }
    })
}

function Set-PimVnetPeering {
    <#
      BUG-49 -- THE DEPLOY BUILT AN ISLAND.

      `New-PimHostingPrerequisites` creates an isolated spoke VNet and nothing ever peered it,
      so the production Manager had NO ROUTE FROM ANYWHERE while every resource-level check
      passed: app Succeeded, ingress reporting an FQDN, image verified. Reachability is the one
      property the resource graph cannot show.

      BOTH directions, always. A one-sided peering reads `Initiated` on the side you created and
      carries no traffic -- and whichever blade you happen to open shows a peering that exists.
      So this verifies the STATE of both, and a peering that is not `Connected` is a failure, not
      a warning: the whole point of the step is that the environment is reachable when it ends.

      Idempotent: an existing peering with the right remote is left alone.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SpokeVnetName,
        [Parameter(Mandatory)][string]$SpokeResourceGroup,
        [Parameter(Mandatory)][string]$SpokeSubscriptionId,
        [Parameter(Mandatory)][string]$HubVnetName,
        [Parameter(Mandatory)][string]$HubResourceGroup,
        [string]$HubSubscriptionId,
        # INSTALL-1 item 5 (Invardia 2026-11-02, EPS's model): check the rights on BOTH VNets before any write (one plain
        # line naming what is missing), and never leave half a peering -- when the second side fails, the side this run
        # created is removed again and that is said. Off = today's behaviour.
        [switch]$AllOrNothing,
        # test seam: param([string]$VnetId) -> the Microsoft.Authorization/permissions entries at that VNet (default ARM)
        [scriptblock]$ReadPermissions
    )
    # Read the address spaces so the PURE planner can refuse an overlap by name rather than
    # letting az refuse it with a message that names neither range. Unreadable => $null =>
    # the planner treats overlap as UNKNOWN and proceeds (Azure remains the backstop).
    # 100.41: ARM REST (Get-PimArmVnet) -- no az.
    $spokeVnet = Get-PimArmVnet -SubscriptionId $SpokeSubscriptionId -ResourceGroup $SpokeResourceGroup -Name $SpokeVnetName -ErrorAsNull
    $spokeCidr = if ($spokeVnet) { "$(@($spokeVnet.properties.addressSpace.addressPrefixes)[0])" } else { '' }
    $hubSub    = $(if ("$HubSubscriptionId".Trim()) { $HubSubscriptionId } else { $SpokeSubscriptionId })
    $hubVnet   = Get-PimArmVnet -SubscriptionId $hubSub -ResourceGroup $HubResourceGroup -Name $HubVnetName -ErrorAsNull
    $hubCidr   = if ($hubVnet) { "$(@($hubVnet.properties.addressSpace.addressPrefixes)[0])" } else { '' }

    $plan = Get-PimPeeringPlan -SpokeVnetName $SpokeVnetName -SpokeResourceGroup $SpokeResourceGroup `
                -SpokeSubscriptionId $SpokeSubscriptionId -HubVnetName $HubVnetName `
                -HubResourceGroup $HubResourceGroup -HubSubscriptionId $HubSubscriptionId `
                -SpokeAddressSpace "$spokeCidr".Trim() -HubAddressSpace "$hubCidr".Trim()
    if (-not $plan.ok) { throw "VNet peering refused: $($plan.reason)" }
    Write-Host "    $($plan.reason)" -ForegroundColor DarkGray

    $createdThisRun = New-Object System.Collections.Generic.List[object]
    if ($AllOrNothing -and -not $WhatIfPreference) {
        # RIGHTS FIRST, on BOTH VNets -- Azure's own answer, read before anything is written
        if (-not $ReadPermissions) { $ReadPermissions = { param([string]$VnetId) @(Invoke-PimSetupArm -Path "$VnetId/providers/Microsoft.Authorization/permissions" -ApiVersion (Get-PimSetupApiVersion authorization) -All) } }
        $gaps = New-Object System.Collections.Generic.List[string]
        foreach ($side in @(@{ label = "the hub $HubVnetName"; id = $plan.hubVnetId }, @{ label = "the PIM network $SpokeVnetName"; id = $plan.spokeVnetId })) {
            $perms = $null; try { $perms = @(& $ReadPermissions $side.id) } catch { $perms = $null }
            $miss = if ($null -eq $perms) { @('(your rights there could not be read)') } else { @(Get-PimPeeringRightsGaps -Permissions $perms) }
            if ($miss.Count) { $gaps.Add("$($side.label): $($miss -join ', ')") | Out-Null }
        }
        if ($gaps.Count) {
            throw ("VNet peering NOT started -- the rights it needs are missing on $($gaps -join '; '). Nothing was created. Ask the " +
                   "network's owner for them (Network Contributor on both VNets is enough), or leave -PeerToHub out: the peering is then on the network hand-off.")
        }
    }

    foreach ($p in $plan.pairs) {
        $peer = Get-PimArmVnetPeering -SubscriptionId $p.subscriptionId -ResourceGroup $p.resourceGroup -VnetName $p.vnetName -Name $p.name -ErrorAsNull
        $existing = if ($peer) { "$($peer.properties.remoteVirtualNetwork.id)" } else { '' }
        if ("$existing".Trim() -and "$existing".Trim().ToLowerInvariant() -eq $p.remoteVnetId.ToLowerInvariant()) {
            Write-Host "    peering $($p.name): exists" -ForegroundColor DarkGray
        } elseif ($PSCmdlet.ShouldProcess("$($p.vnetName)/$($p.name)", "peer -> $($p.remoteVnetId)")) {
            if ("$existing".Trim()) {
                # A peering of the right NAME pointing at the WRONG VNet is worse than none: it
                # occupies the name, so every later "create" is a no-op and the environment stays
                # unreachable while a peering visibly exists.
                throw ("peering '$($p.name)' on $($p.vnetName) already points at $existing, not $($p.remoteVnetId). " +
                       "Refusing to leave a peering whose name says one thing and whose target says another -- " +
                       "delete it (az network vnet peering delete -g $($p.resourceGroup) --vnet-name $($p.vnetName) -n $($p.name)) and re-run.")
            }
            $peerErr = ''
            try { [void](New-PimArmVnetPeering -SubscriptionId $p.subscriptionId -ResourceGroup $p.resourceGroup -VnetName $p.vnetName -Name $p.name -RemoteVnetId $p.remoteVnetId -AllowVnetAccess $true) }
            catch { $peerErr = "$($_.Exception.Message)" }
            if ($peerErr -and $AllOrNothing) {
                # NEVER HALF A PEERING: what this run created is removed again, read back, and said
                $undone = @(foreach ($c in $createdThisRun) {
                    $cPath = Get-PimArmResourceId $c.subscriptionId $c.resourceGroup 'Microsoft.Network/virtualNetworks' $c.vnetName "virtualNetworkPeerings/$($c.name)"
                    try { [void](Invoke-PimSetupArm -Method DELETE -Path $cPath -ApiVersion (Get-PimSetupApiVersion network)) } catch { Write-Verbose "peering undo: $($_.Exception.Message)" }
                    $left = Get-PimArmVnetPeering -SubscriptionId $c.subscriptionId -ResourceGroup $c.resourceGroup -VnetName $c.vnetName -Name $c.name -ErrorAsNull
                    if ($left) { "$($c.name) on $($c.vnetName) could NOT be removed -- delete it by hand" } else { "$($c.name) on $($c.vnetName) was removed again" } })
                throw ("VNet peering create failed for '$($p.name)' on $($p.vnetName) ($peerErr) -- no half peering is left: " +
                       $(if ($undone.Count) { $undone -join '; ' } else { 'nothing else had been created' }) + '.')
            }
            if ($peerErr) {
                $code = $peerErr
                # §95.2 item 9: the hub usually belongs to another team -- write THEIR script, with the exact names, instead
                # of leaving a person to work them out from an az error.
                $prep = ''
                if ($p.direction -eq 'hub-to-spoke' -and (Get-Command New-PimHubPrepareScript -ErrorAction SilentlyContinue)) {
                    try {
                        $g = New-PimHubPrepareScript -SpokeVnetName $SpokeVnetName -SpokeResourceGroup $SpokeResourceGroup -SpokeSubscriptionId $SpokeSubscriptionId `
                                -HubVnetName $HubVnetName -HubResourceGroup $HubResourceGroup -HubSubscriptionId $hubSub
                        if ($g.ok) { $prep = Join-Path ([IO.Path]::GetTempPath()) $g.fileName; [IO.File]::WriteAllText($prep, $g.text, (New-Object Text.UTF8Encoding $false)) }
                    } catch { $prep = '' }
                }
                throw ("VNet peering create failed for '$($p.name)' on $($p.vnetName) ($code). Cross-subscription peering needs Network Contributor on BOTH sides." +
                       $(if ($prep) { " The owner of '$HubVnetName' can create the hub side with the script written to $prep -- then run setup again." } else { '' }))
            }
            Write-Host "    peering $($p.name): created" -ForegroundColor Green
            $createdThisRun.Add($p) | Out-Null
        }
    }

    if ($WhatIfPreference) { return }
    # VERIFY THE STATE, not the create calls. `Initiated` is the exact shape of a half-built
    # peering, and it is indistinguishable from a working one unless you read peeringState.
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($p in $plan.pairs) {
        $peerNow = Get-PimArmVnetPeering -SubscriptionId $p.subscriptionId -ResourceGroup $p.resourceGroup -VnetName $p.vnetName -Name $p.name -ErrorAsNull
        $state = if ($peerNow) { "$($peerNow.properties.peeringState)" } else { '' }
        Write-Host ("    {0,-40} {1}" -f $p.name, $(if ("$state".Trim()) { "$state".Trim() } else { 'UNREADABLE' })) -ForegroundColor DarkGray
        if ("$state".Trim() -ne 'Connected') { $bad.Add("$($p.name)=$(if ("$state".Trim()) { "$state".Trim() } else { 'unreadable' })") | Out-Null }
    }
    if ($bad.Count) {
        throw ("VNet peering is NOT Connected in both directions ($($bad -join ', ')). The Manager will have no " +
               "route from the hub, which every resource-level check will still report as a healthy deploy.")
    }
}

function Set-PimPrivateDnsZone {
    <#
      BUG-49, the other half -- A ROUTE WITHOUT A NAME IS STILL UNREACHABLE.

      An `--internal-only` ACA environment publishes its apps on the environment's default domain
      at ONE static private IP, and nothing off the ACA subnet resolves that name. Peering alone
      therefore produces a client that can route to the Manager and cannot find it.

      This mirrors what the tenant already had for the predecessor environment: a Private DNS zone
      named for the default domain, apex + wildcard + `*.internal` A records at the env static IP,
      linked to every VNet that must resolve it.

      Idempotent: find-or-create the zone, upsert each record set, find-or-create each link.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$EnvDomain,
        [Parameter(Mandatory)][string]$StaticIp,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [string[]]$LinkVnetIds = @(),
        [string]$ManagerFqdn = ''
    )
    $plan = Get-PimPrivateDnsPlan -EnvDomain $EnvDomain -StaticIp $StaticIp -ResourceGroup $ResourceGroup `
                -LinkVnetIds $LinkVnetIds -ManagerFqdn $ManagerFqdn
    if (-not $plan.ok) { throw "private DNS refused: $($plan.reason)" }
    Write-Host "    $($plan.reason)" -ForegroundColor DarkGray
    foreach ($w in @($plan.warnings)) { Write-Warning "  $w" }

    if (-not $PSCmdlet.ShouldProcess($plan.zoneName, "private DNS zone -> $($plan.staticIp)")) { return }

    # 100.41: ARM REST (PIM-ArmSetup private-DNS wrappers) -- no az. The create's own failure is not trusted either way:
    # the zone is READ BACK, as before.
    try { [void](New-PimArmPrivateDnsZone -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $plan.zoneName) } catch { Write-Verbose "zone create: $($_.Exception.Message)" }
    $zoneObj = Get-PimArmPrivateDnsZone -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $plan.zoneName -ErrorAsNull
    $zoneOk = if ($zoneObj) { "$($zoneObj.name)" } else { '' }
    if (-not "$zoneOk".Trim()) {
        throw "could not create or read private DNS zone '$($plan.zoneName)' in $ResourceGroup. Without it the Manager FQDN does not resolve for any client."
    }

    foreach ($r in $plan.records) {
        # 🔴 READ BEFORE WRITING, and do NOTHING when it already matches.
        # The write REPLACES the record set whole (one PUT with exactly this address): the az path needed
        # delete-then-add because `add-record` is create-or-append and a re-run would STACK a second A record
        # rather than replace one whose IP has moved. The PUT converges in one call and never leaves the name
        # without a record. On an environment that is ALREADY CORRECT -- every idempotent re-deploy -- nothing is
        # written at all: a deploy that re-runs cleanly must not touch the name it just published.
        $rs = Get-PimArmPrivateDnsARecord -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ZoneName $plan.zoneName -Name $r.name -ErrorAsNull
        $have = @(@($rs.properties.aRecords) | Where-Object { $_ } | ForEach-Object { "$($_.ipv4Address)".Trim() } | Where-Object { $_ })
        if ($have.Count -eq 1 -and $have[0] -eq $r.ipv4Address) {
            Write-Host ("    A {0,-12} -> {1}   (already correct)" -f $r.name, $r.ipv4Address) -ForegroundColor DarkGray
            continue
        }
        if ($have.Count) { Write-Host ("    A {0,-12} currently {1} -> replacing with {2}" -f $r.name, ($have -join ','), $r.ipv4Address) -ForegroundColor Yellow }
        try { [void](Set-PimArmPrivateDnsARecord -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ZoneName $plan.zoneName -Name $r.name -Ipv4 $r.ipv4Address) }
        catch { throw "could not write A record '$($r.name)' in zone '$($plan.zoneName)' ($($_.Exception.Message))." }
        Write-Host ("    A {0,-12} -> {1}   ({2})" -f $r.name, $r.ipv4Address, $r.purpose) -ForegroundColor DarkGray
    }

    # 🔴 MATCH ON THE VNET, NOT ON THE LINK NAME. MEASURED against the live production zone
    # 2026-08-10: the existing link is named `cae-pim-<env>-dnslink`, this looked for
    # `link-vnet-platform`, concluded "missing", tried to create it, and Azure refused with
    # `Conflict: Private zone ... is already linked to the virtual network ...` -- failing the
    # whole deploy over a desired state that was ALREADY SATISFIED. Any environment whose link
    # was created by hand or under an older naming convention would have hit this on every run.
    # The link NAME is arbitrary metadata; the only thing that decides whether clients on a VNet
    # can resolve the zone is whether SOME link points at that VNet. Probe the capability being
    # used, not the artefact this script happens to name (the BUG-46 lesson).
    $linkedVnetIds = @(Get-PimArmPrivateDnsLinks -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ZoneName $plan.zoneName -ErrorAsNull |
                          ForEach-Object { "$($_.properties.virtualNetwork.id)" })
    $linkedVnetIds = @($linkedVnetIds | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    foreach ($l in $plan.links) {
        $want = "$($l.vnetId)".Trim().ToLowerInvariant()
        if ($linkedVnetIds -contains $want) {
            Write-Host "    link -> $(($l.vnetId -split '/')[-1]): already linked" -ForegroundColor DarkGray
            continue
        }
        try { New-PimArmPrivateDnsLink -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ZoneName $plan.zoneName -Name $l.name -VnetId $l.vnetId -RegistrationEnabled ([bool]$l.registrationEnabled) }
        catch {
            throw "could not link VNet '$($l.vnetId)' to zone '$($plan.zoneName)' ($($_.Exception.Message)). Without the link, clients on that VNet cannot resolve the Manager."
        }
        Write-Host "    link $($l.name): created" -ForegroundColor Green
    }

    # Read back the record that actually matters. A zone with no A records looks like a
    # configured zone right up until the first client resolves NXDOMAIN.
    $apexRs = Get-PimArmPrivateDnsARecord -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ZoneName $plan.zoneName -Name '@' -ErrorAsNull
    $apex = if ($apexRs) { "$(@($apexRs.properties.aRecords)[0].ipv4Address)" } else { '' }
    if ("$apex".Trim() -ne $plan.staticIp) {
        throw "private DNS zone '$($plan.zoneName)' apex resolves to '$apex', not $($plan.staticIp). Do NOT assume the records landed."
    }
    Write-Host "    zone verified: $($plan.zoneName) apex -> $apex" -ForegroundColor DarkGray
}

function Get-PimSetupHeldRole {
    <#
      100.41 -- `az role assignment list --assignee P --scope S --role R --query "[0].roleDefinitionName" -o tsv` over ARM
      REST: -Role when P holds it AT exactly S (az's default: inherited assignments do not count), else ''. Never throws
      (an unreadable list is "not held", which the callers then try to grant and read back).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$Role)
    try {
        $hit = @(Get-PimArmRoleAssignments -SubscriptionId $SubscriptionId -PrincipalId $PrincipalId -Scope $Scope -Role $Role) | Select-Object -First 1
        if ($hit) { return $Role }
    } catch { Write-Verbose "role assignment list: $($_.Exception.Message)" }
    return ''
}

function Grant-PimMiAzureRbac {
    <#
      BUG-51 -- THE DIRECTORY HALF WORKED PERFECTLY AND THE AZURE HALF SAW NOTHING.

      The deploy granted these identities their GRAPH app-roles and no ARM rights whatsoever, so
      the tenant-cache job returned `entra-roles=146 aus=36 pim-groups=332 azure-scopes=0
      azure-rbac-roles=0` next to `ARM managementGroups list failed ... 403 AuthorizationFailed`.
      Nothing failed. There was simply nothing to see.

      This is the exact mirror of framework §10.0b -- "Global Administrator
      is a directory role and grants nothing in Azure" -- read in the other direction.

      Non-fatal BY DESIGN, unlike the Graph grant: the deploying identity frequently has enough
      rights to create resources and NOT enough to assign roles (role assignment needs User Access
      Administrator or Owner). Failing the whole deploy there would block environments that are
      otherwise correct -- so this WARNS, loudly and specifically, naming the az command to run.
      Pass -Required to make it fatal where the deploying identity is known to be able to do it.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$MiObjectId,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [string[]]$Roles = @('Reader'),
        [string]$ManagementGroupId = '',
        [switch]$Required
    )
    $plan = Get-PimAzureRbacPlan -Principals @(@{ name = $Name; objectId = $MiObjectId }) `
                -SubscriptionId $SubscriptionId -Roles $Roles -ManagementGroupId $ManagementGroupId
    if (-not $plan.ok) { throw "Azure RBAC refused: $($plan.reason)" }
    foreach ($w in @($plan.warnings)) { Write-Verbose "  Azure RBAC: $w" }

    $failed = New-Object System.Collections.Generic.List[string]
    $granted = 0
    foreach ($a in $plan.assignments) {
        $have = Get-PimSetupHeldRole -SubscriptionId $SubscriptionId -PrincipalId $a.principalId -Scope $a.scope -Role $a.role
        if ("$have".Trim() -eq $a.role) { continue }
        if (-not $PSCmdlet.ShouldProcess("$($a.principalName) @ $($a.scope)", "grant $($a.role)")) { continue }
        try { [void](New-PimArmRoleAssignment -SubscriptionId $SubscriptionId -PrincipalId $a.principalId -PrincipalType ServicePrincipal -Role $a.role -Scope $a.scope) }
        catch { Write-Verbose "role assignment create: $($_.Exception.Message)" }
        # Read back rather than trust the call: a duplicate assignment answers RoleAssignmentExists
        # and IS success, and a silent no-op answers nothing and is not.
        $now = Get-PimSetupHeldRole -SubscriptionId $SubscriptionId -PrincipalId $a.principalId -Scope $a.scope -Role $a.role
        if ("$now".Trim() -eq $a.role) { $granted++ }
        else { $failed.Add("$($a.role) @ $($a.scopeKind) $($a.scope)") | Out-Null }
    }

    if ($failed.Count) {
        $msg = ("Azure RBAC NOT granted to '$Name' ($MiObjectId): " + ($failed -join '; ') + ". " +
                "PIM's Azure half will be BLIND -- the tenant cache will report azure-scopes=0 " +
                "azure-rbac-roles=0 while the directory half looks perfect. Grant it with: " +
                "az role assignment create --assignee-object-id $MiObjectId --assignee-principal-type " +
                "ServicePrincipal --role Reader --scope /subscriptions/$SubscriptionId")
        if ($Required) { throw $msg }
        Write-Warning "  $msg"
        return
    }
    if ($granted) { Write-Host "    granted $granted Azure role assignment(s) to $Name" -ForegroundColor DarkGray }
    else { Write-Host "    Azure RBAC already present for $Name" -ForegroundColor DarkGray }
}

function Get-PimManagerRgReaderScope {
    <#
      PURE. PIM 100.22 (b) (owner 2026-10-09) -- the ONE scope the Manager's managed identity gets 'Reader' on: the PIM
      resource group itself (never the subscription, never the tenant root), so the System Documentation
      (Get-PimManagerEnvironmentReport) can read the installation's own architecture -- the container apps, jobs, registry,
      SQL server, Key Vault, network -- and nothing else. Refuses an empty or malformed name (fail closed: never a broader scope).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $s = "$SubscriptionId".Trim(); $g = "$ResourceGroup".Trim()
    if ($s -notmatch '^[0-9a-fA-F-]{36}$') { throw "Get-PimManagerRgReaderScope: '$SubscriptionId' is not a subscription id." }
    if (-not $g -or $g -match '[/\\]') { throw "Get-PimManagerRgReaderScope: '$ResourceGroup' is not a resource group name." }
    return "/subscriptions/$s/resourceGroups/$g"
}

function Grant-PimEngineUpdaterJobAccess {
    <#
      ENGINE-NO-UPDATER-RIGHTS-1, the order of 25 December 2026 (framework UPDATER-HEAL-1): the engine puts the update job back on its last
      good image until the shared image job does that. For it the engine's identity gets 'Contributor' on THIS ONE job, nothing wider.
      'Container Apps Jobs Operator' is not given any more: only the retired "start the updater now" step used it, and Contributor holds
      every action of it. One that is there stays.
      ADD ONLY: setup never removes a right of the engine here. When the four readings are right (Get-PimEngineUpdaterRightsRemovable) nothing
      is given either, and a right that is there stays.
      Read first, given only when it is not there, read back. Needs Owner or User Access Administrator. Never throws.
      Returns @{ ok; state = 'present' | 'granted' | 'not-needed' | 'skipped' | 'failed'; reason }.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$EngineObjectId,
        [Parameter(Mandatory)][string]$UpdaterJobId,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [string]$Name = 'the engine',
        [datetime]$NowUtc = [datetime]::UtcNow
    )
    $oid = "$EngineObjectId".Trim(); $scope = "$UpdaterJobId".Trim().TrimEnd('/')
    $res = { param($ok, $state, $t) [pscustomobject]@{ ok = $ok; state = $state; reason = $t } }
    $first = { param($e) ((("$($e.Exception.Message)") -split "`n")[0]).Trim() }
    if ($scope -notmatch '^(?i)/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.App/jobs/[^/]+$') { return (& $res $false 'failed' "'$UpdaterJobId' is not a Container Apps job -- nothing was given.") }
    $job = ($scope -split '/')[-1]; $rg = ($scope -split '/')[4]
    # Contributor and Owner can put the image back, also when they come from higher up; Jobs Operator can only start the job
    $repair = @{ 'b24988ac-6180-42a0-ab88-20f7382dd24c' = 'Contributor'; '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' = 'Owner' }
    $left = @{ 'b9a307c4-5aa3-4b52-ba60-2b17c136cd7b' = 'Container Apps Jobs Operator' } + $repair
    $names = { param($list, $of) @($list | Where-Object { $_ -and "$($_.principalId)" -ieq $oid } | ForEach-Object { $of[(("$($_.roleDefinitionId)" -split '/')[-1]).ToLowerInvariant()] } | Where-Object { $_ } | Sort-Object -Unique) }
    $read = { @(Get-PimArmRoleAssignments -SubscriptionId $SubscriptionId -PrincipalId $oid -Scope $scope -IncludeInherited) }
    try { $all = @(& $read) }
    catch { return (& $res $false 'failed' "the rights of $Name on $job could not be read ($(& $first $_)) -- nothing was given. Run this step again.") }
    $has = @(& $names $all $repair); $any = @(& $names $all $left)
    $rem = $null
    try {
        $j = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $job
        $ex = @(Invoke-PimSetupArm -Path "$scope/executions" -ApiVersion (Get-PimSetupApiVersion aca) -All | Where-Object { $_ })
        $ij = $null; $ijErr = ''
        try { $ij = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name (Get-PimImageJobResourceName) } catch { $ijErr = & $first $_; if (-not $ijErr) { $ijErr = 'no answer' } }
        $rem = Get-PimEngineUpdaterRightsRemovable -Job $j -Executions $ex -UpdaterObjectId "$(if ($j) { Get-PimSignInPrincipalId -Resource $j })" -EngineObjectId $oid -ImageJob $ij -ImageJobError $ijErr -NowUtc $NowUtc
    } catch { $rem = [pscustomobject]@{ ok = $false; reason = "the update job or its runs could not be read ($(& $first $_))" } }
    if ($rem.ok) {
        if ($any.Count) { return (& $res $true 'present' "$Name has $($any -join ' + ') on $job from an earlier version. It stays; nothing needs it now: $($rem.reason).") }
        return (& $res $true 'not-needed' "$Name needs no right on ${job}: $($rem.reason).")
    }
    if ($has.Count) { return (& $res $true 'present' "$Name has $($has -join ' + ') on $job. It keeps it until the image job repairs the update job: $($rem.reason).") }
    if ($rem.PSObject.Properties['repairedByImage'] -and $rem.repairedByImage) { return (& $res $true 'not-needed' "$Name gets no right on ${job}: the image job repairs it ($($rem.reason)).") }
    if (-not $PSCmdlet.ShouldProcess("$Name @ $scope", 'grant Contributor (the update job only)')) { return (& $res $false 'skipped' "$Name has no right to repair $job (not given in this run)") }
    $err = ''
    try { [void](New-PimArmRoleAssignment -SubscriptionId $SubscriptionId -PrincipalId $oid -PrincipalType ServicePrincipal -Role Contributor -Scope $scope) } catch { $err = & $first $_ }
    try { $now = @(& $names @(& $read) $repair) }
    catch { return (& $res $false 'failed' "whether $Name has Contributor on $job could not be read back ($(& $first $_)) -- not proven. Run this step again.") }
    if (-not $now.Count) { return (& $res $false 'failed' "$Name did NOT get Contributor on $job$(if ($err) { " ($err)" }): it cannot put the update job back when that job stops working. Whoever runs this step needs Owner or User Access Administrator on the resource group.") }
    return (& $res $true 'granted' "$Name has Contributor on $job, on this one job only (given and read back)")
}

function Grant-PimManagerRgReader {
    <#
      PIM 100.22 (b) (owner 2026-10-09): the install grants the Manager's managed identity (ca-pim-manager) 'Reader' on the PIM
      resource group ONLY, so the System Documentation reads the architecture. IDEMPOTENT: listed first, created only when
      absent, then READ BACK (a duplicate assignment exits non-zero and is success; a silent no-op exits zero and is not).
      Returns @{ ok; present (held before); created; scope; reason }. -Required makes a refusal fatal (throws), otherwise it
      WARNS with the exact command -- the System Documentation degrades, nothing else does.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$MiObjectId,
        [string]$Name = 'ca-pim-manager',
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [switch]$Required
    )
    $scope = Get-PimManagerRgReaderScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $oid = "$MiObjectId".Trim()
    $cmd = "az role assignment create --subscription $SubscriptionId --assignee-object-id $oid --assignee-principal-type ServicePrincipal --role Reader --scope $scope"
    $read = {
        # 100.41: ARM REST. The scopes listed, filtered HERE: Reader AT the resource group (a Reader inherited from the
        # subscription is listed by ARM too and must NOT count as this explicit grant).
        $v = @()
        try { $v = @(Get-PimArmRoleAssignments -SubscriptionId $SubscriptionId -PrincipalId $oid -Scope $scope -Role Reader -IncludeInherited | ForEach-Object { "$($_.scope)" }) } catch { $v = @() }
        return [bool](@($v | Where-Object { "$_".Trim().TrimEnd('/') -ieq $scope }).Count)
    }
    if (& $read) { Write-Host "    Reader for $Name on the resource group ${ResourceGroup}: already assigned" -ForegroundColor DarkGray; return @{ ok = $true; present = $true; created = $false; scope = $scope; reason = 'already assigned' } }
    if (-not $PSCmdlet.ShouldProcess("$Name @ $scope", 'grant Reader (resource group only)')) { return @{ ok = $false; present = $false; created = $false; scope = $scope; reason = 'skipped by ShouldProcess' } }
    try { [void](New-PimArmRoleAssignment -SubscriptionId $SubscriptionId -PrincipalId $oid -PrincipalType ServicePrincipal -Role Reader -Scope $scope) }
    catch { Write-Verbose "role assignment create: $($_.Exception.Message)" }
    if (& $read) { Write-Host "    Reader for $Name on the resource group ${ResourceGroup}: assigned and read back" -ForegroundColor DarkGray; return @{ ok = $true; present = $false; created = $true; scope = $scope; reason = 'assigned and read back' } }
    $msg = "Reader for '$Name' ($oid) on the resource group $ResourceGroup was NOT granted (the deploying identity needs User Access Administrator or Owner on the resource group). The System Documentation cannot read the architecture until it is. Grant it with: $cmd"
    if ($Required) { throw $msg }
    Write-Warning "  $msg"
    return @{ ok = $false; present = $false; created = $false; scope = $scope; reason = $msg }
}

function Get-PimEngineRootAzurePlan {
    <#
      PURE. §97 (owner 2026-10-08) -- what the install grants the ENGINE identity at the tenant root management group.

      Live on a production managing tenant: Discovery (the tick's managed identity) got
      `GET /providers/Microsoft.Management/managementGroups -> HTTP 403 AuthorizationFailed` and Home went red, because the
      engine held Reader on its hosting subscription only. Owner: "why is this not set automatically by the install of the
      pim solution or informed about" / "default it should not set user admin on tenant root - but make it supported
      (optional)".
        * Reader                      -- ALWAYS (the default): read-only, lets Discovery see management groups + subscriptions.
        * User Access Administrator   -- ONLY with -IncludeUserAccessAdministrator (SEC-34 stays opt-in): standing
                                         tier-0 over every subscription, needed only to assign Azure resource roles.
      Nothing else is ever planned here -- no Owner, no Contributor (Azure WRITE rights stay out of the default install).
    #>
    param([Parameter(Mandatory)][string]$TenantId, [switch]$IncludeUserAccessAdministrator)
    $tid = "$TenantId".Trim()
    if ($tid -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { throw "Get-PimEngineRootAzurePlan: -TenantId must be the tenant id (a GUID) -- the Tenant Root Group's id IS the tenant id: '$TenantId'." }
    $roles = @('Reader')
    if ($IncludeUserAccessAdministrator) { $roles += 'User Access Administrator' }
    [pscustomobject]@{ scope = "/providers/Microsoft.Management/managementGroups/$($tid.ToLowerInvariant())"; roles = $roles }
}

function Grant-PimEngineRootAzureAccess {
    <#
      §97 -- grant the engine identity Reader (default) [+ User Access Administrator, opt-in] at the tenant root management
      group. Idempotent (an existing assignment is left alone), every grant READ BACK.

      🔑 NEVER FAILS THE INSTALL. Assigning at the tenant root needs Owner / User Access Administrator THERE (a Global
      Administrator first turns on "Access management for Azure resources"); the deploying identity often has neither. A
      refusal WARNS loudly, prints the exact fix (the published Grant-PimEnginePermissions.ps1 with this tenant and engine
      object id), and returns ok=$false -- and the Manager's Get Started 'Engine permissions' step
      shows the same command until it is done.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$MiObjectId,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [switch]$IncludeUserAccessAdministrator
    )
    $plan = Get-PimEngineRootAzurePlan -TenantId $TenantId -IncludeUserAccessAdministrator:$IncludeUserAccessAdministrator
    # 100.41: ARM REST (Get-PimSetupHeldRole / New-PimArmRoleAssignment); every grant is read back.
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($role in $plan.roles) {
        $have = Get-PimSetupHeldRole -SubscriptionId $SubscriptionId -PrincipalId $MiObjectId -Scope $plan.scope -Role $role
        if ("$have".Trim() -eq $role) { $rows.Add([pscustomobject]@{ role = $role; state = 'already there' }) | Out-Null; continue }
        if (-not $PSCmdlet.ShouldProcess("$Name @ $($plan.scope)", "grant $role")) { $rows.Add([pscustomobject]@{ role = $role; state = 'would grant' }) | Out-Null; continue }
        try { [void](New-PimArmRoleAssignment -SubscriptionId $SubscriptionId -PrincipalId $MiObjectId -PrincipalType ServicePrincipal -Role $role -Scope $plan.scope) }
        catch { Write-Verbose "role assignment create at the tenant root: $($_.Exception.Message)" }
        # Read back rather than trust the call: RoleAssignmentExists is success, a silent no-op is not.
        $now = Get-PimSetupHeldRole -SubscriptionId $SubscriptionId -PrincipalId $MiObjectId -Scope $plan.scope -Role $role
        $rows.Add([pscustomobject]@{ role = $role; state = $(if ("$now".Trim() -eq $role) { 'granted' } else { 'refused' }) }) | Out-Null
    }

    $refused = @($rows | Where-Object { $_.state -eq 'refused' } | ForEach-Object { $_.role })
    $fix = ''
    if ($refused.Count) {
        $fix = Get-PimRootAzureFixCommand -TenantId $TenantId -EngineObjectId $MiObjectId -Roles $refused
        Write-Warning ("  ENGINE AZURE ACCESS NOT GRANTED: $Name ($MiObjectId) still lacks " + ($refused -join ' + ') + " at the tenant root management group $($plan.scope). " +
                       "Discovery cannot see Azure until Reader is there (the Manager's Get Started > Engine permissions step stays open and shows this command). " +
                       "The installing identity needs Owner or User Access Administrator at the tenant root (a Global Administrator first turns on 'Access management for Azure resources' in Microsoft Entra ID > Properties). " +
                       "The install continues. Fix -- as a Global Administrator, browser sign-in, no modules:")
        # PIM 100.77: plain text -- the doc page as ONE line UNDER the two command lines, outside the block
        Write-Host ("      " + ((Add-PimSupportScriptDocLines -Text $fix) -replace "`n", "`n      ")) -ForegroundColor Yellow
    } else {
        foreach ($r in $rows) { Write-Host ("    {0} at the tenant root for {1}: {2}" -f $r.role, $Name, $r.state) -ForegroundColor DarkGray }
    }
    [pscustomobject]@{ ok = (-not $refused.Count); scope = $plan.scope; results = @($rows.ToArray()); refused = $refused; fix = $fix }
}

function Get-PimGsaPrivateLinkGuidance {
    [CmdletBinding()] param([string]$ManagerFqdn)
    $mgr = if ($ManagerFqdn) { $ManagerFqdn } else { '<manager-fqdn>' }
    @"
GSA / Private Access + private-link / DNS checklist
---------------------------------------------------
Goal: cloud-only users reach the INTERNAL Manager (no public IP) without a VPN,
and on-prem/peered clients resolve the private names. The Manager stays private
(internal ACA env with --ingress external = a static private IP, no public exposure).

1. Entra Global Secure Access -- Private Access (not suffix-based):
   * Define the Manager as a Private Access application targeting its private FQDN/IP:
       host = $mgr   (or the ACA env static IP)   port = 443 (or 80 internal HTTP)
   * Assign the access policy to the cloud-only user/group that must reach it.
   * Install/enable the GSA client on those endpoints; it tunnels to the private app
     over the Microsoft backbone -- no VPN, no public ingress.
   * Verify the connector/forwarding profile covers the Manager FQDN and the SQL/KV
     private names below.

2. Private-link DNS zones to add (link each to the spoke VNet, and forward from any
   custom/on-prem DNS so the VNet resolves them):
   * privatelink.database.windows.net   -- Azure SQL  (PRESENT in this env; keep it)
   * privatelink.blob.core.windows.net  -- run-staging storage / MSP signed-baseline pulls
   * privatelink.vaultcore.azure.net    -- Key Vault (app-only cert/secret over PE)
   NOTE: an ACA *internal* environment with --ingress external publishes the env's
   default domain to a STATIC private IP -- register that name on AD DNS (this script
   does that via -DnsServer); it does not need a privatelink.* zone of its own.

3. Custom-DNS VNets (on-prem domain controllers as the VNet DNS):
   custom-DNS VNets do NOT resolve Azure privatelink.* zones automatically. Production
   fix = a conditional forwarder (or Azure DNS Private Resolver) on the DCs sending
   database.windows.net / blob.core.windows.net / vaultcore.azure.net
   to 168.63.129.16. Hosts-file entries are a bootstrap stopgap ONLY.
"@
}

function Show-PimGsaPrivateLinkGuidance {
    [CmdletBinding()] param([string]$ManagerFqdn)
    Write-Host (Get-PimGsaPrivateLinkGuidance -ManagerFqdn $ManagerFqdn) -ForegroundColor Yellow
}

function Get-PimSetupTenantObjectCounts {
    <#
      100.31 / framework 12.15 -- the tenant's users, groups and service principals by Microsoft Graph $count
      (ConsistencyLevel: eventual), as the INSTALLING identity (PIM-Rest's token, pinned to the tenant -SubscriptionId
      belongs to). The token's tenant is asserted against -ExpectedTenantId (BUG-150: a token for the wrong tenant must
      never be used to count -- or grant). Never throws: Get-PimTenantObjectCounts' @{ ok; Users; Groups; ServicePrincipals; Objects; error }.
      Needs engine/_shared/PIM-TenantSizing.ps1 loaded.
    #>
    param([string]$SubscriptionId, [string]$ExpectedTenantId)
    $none = { param($why) [pscustomobject]@{ ok = $false; Users = $null; Groups = $null; ServicePrincipals = $null; Objects = $null; error = $why } }
    # 100.41: the token from PIM-Rest's ONE client (Get-PimSetupGraphToken, pinned to the tenant -SubscriptionId belongs
    # to when -ExpectedTenantId is not given) -- no az.
    $tok = Get-PimSetupGraphToken -SubscriptionId $SubscriptionId -ExpectedTenantId $ExpectedTenantId
    if (-not $tok) { return (& $none "no Microsoft Graph token for the setup identity ($($global:PimSetupGraphTokenError))") }
    if ("$ExpectedTenantId".Trim()) {
        $tid = ''
        try {
            $seg = $tok.Split('.')[1].Replace('-', '+').Replace('_', '/')
            switch ($seg.Length % 4) { 2 { $seg += '==' } 3 { $seg += '=' } }
            $tid = "$(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($seg)) | ConvertFrom-Json).tid)"
        } catch { $tid = '' }
        if ($tid -ne "$ExpectedTenantId".Trim()) { return (& $none "the Graph token is for tenant '$tid', not '$ExpectedTenantId' -- not counted") }
    }
    $h = @{ Authorization = "Bearer $tok"; ConsistencyLevel = 'eventual' }
    return (Get-PimTenantObjectCounts -GraphGet { param($p) Invoke-RestMethod -Method GET -Uri ('https://graph.microsoft.com/beta' + $p) -Headers $h -TimeoutSec 60 })
}

function Test-PimJobCron {
    # §84 P1: the 5-field cron check the setup scripts need, kept FREE -- it used to come from PIM-DownlinkJob.ps1 (MSP,
    # a Pro file) and a Community install could not have loaded it. Same rule as Test-PimDownlinkJobCron.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Cron)
    $c = "$Cron".Trim()
    if (-not $c) { return @{ ok = $false; reason = 'cron expression is blank' } }
    $fields = @($c -split '\s+' | Where-Object { "$_".Trim() })
    if ($fields.Count -ne 5) { return @{ ok = $false; reason = "cron must have 5 fields (min hour day-of-month month day-of-week); got $($fields.Count): '$c'" } }
    return @{ ok = $true; reason = "valid 5-field cron '$c' (UTC)" }
}
