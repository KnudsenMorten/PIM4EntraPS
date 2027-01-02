<#
.SYNOPSIS
  Make a tenant's PIM SQL store usable by the environment's own identity. Unattended, idempotent.

.DESCRIPTION
  Between "an Azure SQL database exists" and "the PIM engine can use it" sit the steps that
  were each done BY HAND while bringing the test estate up. They belong in a script, because a
  proof environment must be reachable only by automation:

    1. (IMP-49 d) NOTHING in `master`. This used to give the modern SPN a managing tenant user with
       **dbmanager** (create/drop ANY database on the server) "because Initialize-PimSqlDatabase
       connects to master" -- but this script never calls Initialize-PimSqlDatabase, and nothing
       in the engine does: the database already exists. A dbmanager membership an earlier run
       granted stays (NO-RIGHT-TAKEN-1); a person removes it by hand.
    2. a contained user in the PIM database -- created WITH SID from the app id, TYPE = E (never
       FROM EXTERNAL PROVIDER) -- with db_datareader + db_datawriter + db_ddladmin: exactly the
       set Grant-PimMiSql gives the hosted engine and Manager identities, proven sufficient there
       (ddladmin covers the schema apply). It used to be **db_owner** (which also manages users,
       permissions and can drop the database); a db_owner membership from then stays; a person removes it by hand. Read back.
    3. the pim schema (Rows / Settings / ChangeQueue) has to exist.
    4. (2026-09-20) the DEFAULT NAMING TEMPLATE is seeded into pim.Settings['NamingConventions'].
       Initialize-PimSqlStore does it as part of step 3, and ONLY for a store with no rows yet --
       an established estate was named by SOME convention, and writing the shipped default over it
       would rename every admin account and group the next run computes. The engine REFUSES to run
       without a stored convention rather than fall back to the defaults (Test-PimNamingConventionsUsable).

  NAMING IS PER CUSTOMER, AND THESE ARE THE VARIABLES IT UNDERSTANDS
  ------------------------------------------------------------------
  The patterns live in pim.Settings and are edited in the Manager (Settings > Naming). The two
  per-customer values have their own fields there ("Naming words"); everything else is a pattern
  built from these tokens. The SAME list is the Manager's click-to-insert legend
  (PIM_NAMING_TOKENS in tools/pim-manager/pim-manager.html), and
  tests/Test-PimNamingTokenLegend.ps1 fails if this set and the engine's resolver ever disagree.

    ADMIN ACCOUNT  (AdminAccountPattern / AdminAccountPatternHighPriv)
      {AdminWord}         the word that marks an admin account -- setting `AdminWord`, default
                          'Admin'; a customer may use any acronym ('adm', ...).
      {TenantCommonName}  this tenant's short common name -- setting `TenantCommonName`, e.g.
                          'CONTOSO' / 'FABRIKAM'. Blank = the token vanishes with no double separator,
                          so ONE template serves every tenant instead of baking the name in.
      {AdminTypePrefix}   by admin-type (internal = none, external-adminuser = 'x-').
      {Initial}           the owner's initials. {Owner} is the back-compat synonym.
      {Platform}          environment suffix (Entra '-ID', AD '-AD'). {EnvironmentSuffix} is a synonym.
    GROUP          (PimGroupPattern / PimGroupAuPattern)
      {Role} {Department} {AdminUnit}
    RESOURCE GROUP (ResourceGroupPattern)
      {Workload} {Scope} {Permission} {Level} {Tier} {Plane} {Platform}

    e.g. '{AdminTypePrefix}{AdminWord}-{TenantCommonName}-{Initial}{Platform}' with AdminWord='Admin'
         and TenantCommonName='CONTOSO'  ->  admin-contoso-mok-id
  🪤 'Environment' in this convention means the PLATFORM (entra/ad), NOT the customer -- that is why
  the per-tenant token is {TenantCommonName} and not {EnvName}.
  🔴 AD OU placement (PathAdmins / PathAdminsL0T0) is OPTIONAL: on-premises AD only, blank for a
  cloud-only tenant, and never required by the engine.

  Steps 1 and 2 connect as the server's Entra admin (the onboarding SPN). Step 3 connects AS
  THE MODERN SPN WITH ITS CERTIFICATE -- deliberately, because that is the identity the engine
  will use, so a run that succeeds here proves the path the product actually takes rather than
  a privileged shortcut.

  🪤 Cross-tenant note (BUG-34): this host's managed identity belongs to a DIFFERENT tenant.
  MI acquisition would SUCCEED and hand Azure SQL a valid token for the wrong directory, which
  fails as "Login failed ... The server is not currently configured to accept this token" and
  reads like a permissions problem. The explicit SPN globals below prevent ambient MI winning.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TenantId,
    # NOT Mandatory, because nothing here reads it. This script talks to Entra and to SQL over
    # tokens; it never calls az, so there is no subscription to scope. Demanding a value the
    # script cannot use is a lie in the contract -- it makes callers hunt for a subscription id
    # to satisfy a parameter that is then discarded. Kept as an accepted parameter so the
    # existing call sites (which pass it for symmetry with the az-calling scripts) still bind.
    # audit:unused-ok SubscriptionId
    [string]$SubscriptionId,
    [Parameter(Mandatory)][string]$SqlServerFqdn,
    [Parameter(Mandatory)][string]$ModernAppId,
    [Parameter(Mandatory)][string]$ModernThumbprint,
    [Parameter(Mandatory)][string]$AdminAppId,        # server's Entra admin (onboarding SPN)
    # ONE of these. 🔴 The secret used to be Mandatory, which made a CLIENT SECRET structurally
    # required to stand up a tenant store -- against the repo-root rule ("authenticate as its SPN
    # using a CERTIFICATE, never a client secret") and unsatisfiable where the onboarding SPN is
    # cert-only. Grant-PimMiSql was fixed for exactly this on 2026-08-09; this script was not.
    [string]$AdminSecret,
    [string]$AdminCertThumbprint,
    [string]$Database = 'PimPlatform',
    [string]$DbUserName                                # defaults to AutomateIT-Modern-<token-ish>
)
$ErrorActionPreference = 'Stop'
$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$shared = Resolve-Path (Join-Path $here '..\..\engine\_shared')
. (Join-Path $shared 'PIM-Rest.ps1')
. (Join-Path $shared 'PIM-ChangeQueue.ps1')
. (Join-Path $shared 'PIM-SqlStore.ps1')
. (Join-Path $here '_PimSetupShared.ps1')   # Get-PimSqlContainedUserSql + its read-back (IMP-49 d)
. (Join-Path $shared 'PIM-SqlAccess.ps1')   # Get-PimSqlSetupUserMarkSql

if (-not $DbUserName) { $DbUserName = "AutomateIT-Modern-$(($SqlServerFqdn -split '\.')[0] -replace '^sql-ait-','')" }
# IMP-49 d: the engine's runtime set -- never db_owner, never dbmanager.
$engineRoles = @('db_datareader', 'db_datawriter', 'db_ddladmin')
$broadRoles  = @('db_owner')

Write-Host "=== tenant store -- $SqlServerFqdn / $Database ===" -ForegroundColor Cyan
Write-Host "  modern spn : $ModernAppId"
Write-Host "  db user    : $DbUserName"

# --- admin token for the grants (Entra admin of the server) -------------------
# 🔑 Routed through Get-PimRestToken rather than a hand-rolled client_credentials POST. Two
# reasons, and the second is why it matters beyond cert support:
#   * it accepts a CERTIFICATE (JWT client assertion), which a raw client_secret POST cannot;
#   * it is the ONE token path that carries SEC-12's refusal -- an explicit identity that cannot
#     be honoured throws instead of quietly becoming an ambient one. The hand-rolled call here was
#     a second implementation that could never gain that, and a duplicate auth path is exactly
#     where a security fix goes missing.
if ($AdminSecret -and $AdminCertThumbprint) { throw 'Initialize-PimTenantStore: pass EITHER -AdminSecret OR -AdminCertThumbprint, not both.' }
if (-not $AdminSecret -and -not $AdminCertThumbprint) { throw 'Initialize-PimTenantStore: one of -AdminSecret / -AdminCertThumbprint is required.' }
if ($AdminSecret) { $global:PIM_SetupSecretSession = $true }   # SUPPORT-APP-1: the onboarding (setup) app's secret only
$adminTok = Get-PimRestToken -Resource 'https://database.windows.net' -TenantId $TenantId `
                -ClientId $AdminAppId -ClientSecret $AdminSecret -CertThumbprint $AdminCertThumbprint -Force
if (-not $adminTok) { throw 'could not obtain a SQL admin token for the onboarding SPN' }
$type = Resolve-PimSqlClientType

function Invoke-AsAdmin([string]$Db, [string]$Sql, [switch]$Row) {
    $c = $type::new("Server=tcp:$SqlServerFqdn,1433;Database=$Db;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30")
    $c.AccessToken = $adminTok
    $c.Open()
    try {
        $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql
        if (-not $Row) { [void]$cmd.ExecuteNonQuery(); return }
        $rd = $cmd.ExecuteReader()
        try {
            if (-not $rd.Read()) { return $null }
            $h = [ordered]@{}
            for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }
            return [pscustomobject]$h
        } finally { $rd.Close() }
    } finally { $c.Close() }
}

# IMP-49 d: NO dbmanager. It let the engine identity create/drop ANY database on the server, for a code path
# (Initialize-PimSqlDatabase) this script never takes. Nothing is created in master, and what an earlier run
# gave there stays (NO-RIGHT-TAKEN-1, 3.1.118).
Write-Host "[1] master: nothing is created or changed there." -ForegroundColor DarkGray

Write-Host "[2] $Database : contained user (SID from app id) + $($engineRoles -join ' + ') ..." -ForegroundColor Yellow
Invoke-AsAdmin $Database (Get-PimSqlContainedUserSql -DbUserName $DbUserName -AppId $ModernAppId -Roles $engineRoles -RevokeRoles $broadRoles)
$grantBack = Invoke-AsAdmin $Database (Get-PimSqlContainedUserReadBackSql -DbUserName $DbUserName -AppId $ModernAppId -Roles @($engineRoles + $broadRoles)) -Row
$grantVerdict = Test-PimSqlContainedUserReadBack -Row $grantBack -Roles $engineRoles -RevokeRoles $broadRoles -DbUserName $DbUserName
if (-not $grantVerdict.ok) { Write-Host "RESULT: FAILED -- the database user did not converge: $($grantVerdict.problems -join '; ')" -ForegroundColor Red; exit 1 }
Write-Host "    read back: $DbUserName = $($engineRoles -join ' + ')$(if (@($grantVerdict.extra).Count) { "; $(@($grantVerdict.extra) -join '; ')" })" -ForegroundColor DarkGray

# DATABASE-LOOK-1: the database set-up knows this user as one that setup made, whatever its name is
try { Invoke-AsAdmin $Database (Get-PimSqlSetupUserMarkSql -UserName $DbUserName) } catch { Write-Host "    the user is not marked as made by setup: $($_.Exception.Message)" -ForegroundColor Yellow }

Write-Host "[3] pim schema, connecting AS the modern SPN (certificate) ..." -ForegroundColor Yellow
$global:PIM_TenantId          = $TenantId
$global:PIM_ClientId          = $ModernAppId
$global:PIM_CertThumbprint    = $ModernThumbprint
$global:PIM_SqlClientId       = $ModernAppId
$global:PIM_SqlCertThumbprint = $ModernThumbprint
$global:PIM_ClientSecret      = $null
$global:PIM_SqlClientSecret   = $null
$global:PIM_SqlServer         = $SqlServerFqdn
$global:PIM_SqlDatabase       = $Database

$cs = Get-PimSqlConnectionString -Server $SqlServerFqdn -Database $Database
if ($cs -match '(?i)Integrated\s*Security') { throw "got an Integrated Security connection string for Azure SQL -- this store is Entra-only and needs a token, not integrated auth" }
Initialize-PimSqlStore -ConnectionString $cs

# --- VERIFY: read back as the engine identity, not as the admin ---------------
Write-Host ""
Write-Host "=== VERIFY ===" -ForegroundColor Cyan
$who = Invoke-PimSqlQuery -ConnectionString $cs -Sql "SELECT SUSER_SNAME() AS who, DB_NAME() AS db"
foreach ($r in $who) { Write-Host "  connected as : $($r.who)"; Write-Host "  database     : $($r.db)" }
$tables = @(Invoke-PimSqlQuery -ConnectionString $cs -Sql "SELECT s.name + '.' + t.name AS n FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id ORDER BY n" | ForEach-Object { $_.n })
Write-Host "  tables       : $($tables -join ', ')"
$need = @('pim.Rows','pim.Settings','pim.ChangeQueue')
$missing = @($need | Where-Object { $tables -notcontains $_ })
if ($missing.Count) { Write-Host "RESULT: FAILED -- missing $($missing -join ', ')" -ForegroundColor Red; exit 1 }
if ("$($who[0].who)" -notlike "$ModernAppId*") { Write-Host "RESULT: FAILED -- connected as the wrong identity" -ForegroundColor Red; exit 1 }
Write-Host "RESULT: OK -- store reachable over the AutomateIT chain (cert -> Azure SQL)" -ForegroundColor Green
exit 0
