<#
.SYNOPSIS
  Sets who may use PIM Manager and at what level (Reader, Admin, SuperAdmin or Delegated) by writing grants into the
  access table pim.AccessGrant through its one procedure: each person by Entra object id, it merges with what is stored,
  refuses a model with no SuperAdmin, and reads the result back.

.DESCRIPTION
  DATA-PIM-001 (framework DATA-IN-SQL-1 point 2a; 3.1.107). Manager access lives in ONE table, pim.AccessGrant (temporal:
  every change keeps its history), keyed by the person's Entra OBJECT ID + TENANT ID, written ONLY through the procedure
  pim.usp_AccessGrantSet (which holds the last-SuperAdmin guard and writes the audit row). A name never authorises: each
  identity in the input is resolved to exactly one directory user (GET /users/<sign-in name>; a guest by their mail), or the
  entry names its objectId. The container settings PIM_SuperAdmins / PIM_Admins / PIM_DelegatedAdmins and pim.Settings
  'ManagerAccess' grant nothing any more.

  SAME SAFETY RULES AS BEFORE -- this is access control:
    * MERGE by default, keyed on the person. Adding one administrator never silently revokes the others.
    * A read failure is FATAL, never "nothing was stored".
    * Input is validated (and every person resolved) BEFORE anything is written, so bad input cannot half-write.
    * It reads back and compares. A write that is not verified is a hope.
    * It refuses to leave the model with NO SuperAdmin (and the procedure refuses to remove the last one).

.PARAMETER AccessJson
  Path to a JSON file, or the raw JSON: `{ "managerAccess": [ { "identity": "...", "role": "...", "objectId": "<optional>" } ] }`
  role is one of Reader | Admin | SuperAdmin | Delegated. objectId: the person's Entra object id; when absent the identity
  (a sign-in name) is looked up in the directory and must be exactly one user.

  -WhatIf validates the input, reads the stored grants, prints the resulting model and the writes it would make, and
  writes nothing.

.EXAMPLE
  pwsh -File Set-PimManagerAccess.ps1 -TenantId <t> -SqlServerFqdn <sql-server>.database.windows.net -UseSignedInAccount `
       -AccessJson '{"managerAccess":[{"identity":"a@x.io","role":"SuperAdmin"}]}' -WhatIf

.NOTES
    PERMISSIONS AND CHANGES (from Set-PimManagerAccess.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/Set-PimManagerAccess/)
    The person running it needs:
      - Member of the environment's SQL admin group (grp-pim-sql-admins), signed in through the browser or the Invardia Support app session (no Azure CLI) [other, the environment's SQL database] -- The access table lives in the environment's SQL database and is written only through its procedure; only the SQL admin group may run it from outside PIM Manager. With -UseSignedInAccount the signed-in az user is used (asserted to be a user in -TenantId). Alternatively the admin application's certificate (-AdminAppId + -AdminCertThumbprint).
    What it creates, changes or grants:
      - update pim.AccessGrant rows through pim.usp_AccessGrantSet (one grant per person: Entra object id + tenant id = Reader, Admin, SuperAdmin, Delegated; each change audited) (Environment SQL database) @ this environment's PIM Manager -- Decides who may use PIM Manager and at what level. Merged with what is stored, keyed on the person; -Replace removes the grants of people not in the input. A model with no SuperAdmin is refused unless -AllowNoSuperAdmin, and the procedure never removes the last SuperAdmin. Undo: Run the script again with the previous entries (and -Replace to drop what was added).
      - create one alert per changed person on the engine's queue, pim.ChangeQueue (written together with the grant: both or neither) (Environment SQL database) @ this environment's PIM Manager -- Every change of who may use PIM Manager raises an alert. The engine mails it once, at its next run, to the alert recipients set in PIM Manager. Undo: None needed: an entry is sent once and then marked applied.
      - create the result file named by -OutFile (ok, reason, installed / replaced / removed identities) (Local file (only with -OutFile)) @ this computer -- For a caller that runs the script unattended and reads the outcome. Undo: Delete the file.
    -WhatIf: Validates the input, resolves every person, reads the stored grants, prints the resulting model (entries, SuperAdmin count, what -Replace would remove) and 'What if: Performing the operation "write N grant(s): <identity>=<role>, ..." on target "pim.AccessGrant in <server>/<database>"', then stops: nothing is written.
    Undo: Run the script again with the previous list and -Replace. The previous list is printed as 'already stored' at the start of every run.

.LINK
    https://invardia.com/docs/pim/scripts/Set-PimManagerAccess/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$SqlServerFqdn,
    [string]$SqlDatabase = 'PimPlatform',
    [string]$AdminAppId,
    [string]$AdminSecret,
    [string]$AdminCertThumbprint,
    # 71.33: reach the store as the SIGNED-IN az user (a member of the SQL admin group) instead of -AdminAppId.
    [switch]$UseSignedInAccount,
    [Parameter(Mandatory)][string]$AccessJson,
    [switch]$Replace,
    [switch]$AllowNoSuperAdmin,
    [string]$OutFile
)
#Requires -Version 5.1

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $PSCommandPath
$sol  = Split-Path -Parent (Split-Path -Parent $here)
. (Join-Path $sol 'engine\_shared\PIM-Rest.ps1')
. (Join-Path $sol 'engine\_shared\PIM-SqlStore.ps1')
. (Join-Path $sol 'engine\_shared\PIM-EnvSuperAdminBind.ps1')   # the directory lookup of a sign-in name (exactly one user)
. (Join-Path $sol 'engine\_shared\PIM-AccessGrant.ps1')        # DATA-PIM-001: pim.AccessGrant + its one procedure
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
$null = Start-PimScriptRun -Script 'Set-PimManagerAccess'
try {

$VALID = @('Reader','Admin','SuperAdmin','Delegated')
$result = [ordered]@{ ok = $false; reason = ''; installed = @(); replaced = @(); removed = @(); whatIf = [bool]$WhatIfPreference }
function Write-ResultFile { if ("$OutFile".Trim()) { try { $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutFile -Encoding UTF8 } catch {} } }
function Fail($m) { $result.reason = $m; Write-ResultFile; Write-Host "RESULT: FAILED -- $m" -ForegroundColor Red; exit 1 }
function Note($m, $c = 'Gray') { Write-Host "  $m" -ForegroundColor $c }

Write-Host "=== PIM Manager RBAC -> pim.AccessGrant (through pim.usp_AccessGrantSet) ===" -ForegroundColor Cyan

# --- parse + validate FIRST -------------------------------------------------
$raw = $AccessJson
if (Test-Path -LiteralPath $AccessJson) { $raw = Get-Content -LiteralPath $AccessJson -Raw -Encoding UTF8 }
$incoming = @()
try {
    $p = $raw | ConvertFrom-Json
    $incoming = @(if ($p.PSObject.Properties['managerAccess']) { $p.managerAccess } else { $p })
} catch { Fail "input is not valid JSON: $($_.Exception.Message)" }
if (-not $incoming.Count) { Fail 'no entries in the input' }
if (-not (Test-PimAccessGrantGuid $TenantId)) { Fail "-TenantId '$TenantId' is not a tenant id (a GUID) -- every grant is in the environment's own tenant" }
foreach ($e in $incoming) {
    if (-not "$($e.identity)".Trim()) { Fail "an entry has no 'identity' -- it would match nobody" }
    if ("$($e.role)".Trim() -notin $VALID) {
        # A misspelled role must not silently become Reader here: the caller thinks they granted
        # something. Fail loudly at install time instead of at sign-in time.
        Fail "identity '$($e.identity)' has role '$($e.role)' -- must be one of: $($VALID -join ', ')"
    }
    if ($e.PSObject.Properties['objectId'] -and "$($e.objectId)".Trim() -and -not (Test-PimAccessGrantGuid "$($e.objectId)")) { Fail "identity '$($e.identity)' has objectId '$($e.objectId)' -- not an Entra object id" }
}
Note ("input: " + (($incoming | ForEach-Object { "$($_.identity)=$($_.role)" }) -join ', ')) 'DarkGray'

# --- connect ----------------------------------------------------------------
$global:PIM_SqlServer   = $SqlServerFqdn
$global:PIM_SqlDatabase = $SqlDatabase
$actor = ''
if ($UseSignedInAccount) {
    if ("$AdminAppId".Trim() -or "$AdminSecret".Trim() -or "$AdminCertThumbprint".Trim()) { Fail '-UseSignedInAccount cannot be combined with -AdminAppId/-AdminSecret/-AdminCertThumbprint' }
    . (Join-Path $here '_PimSignedIn.ps1')
    try { $who = Connect-PimSignedInSql -TenantId $TenantId; $actor = "$($who.userName)"; Note "store identity: signed-in user $($who.userName)" 'DarkGray' } catch { Fail "$($_.Exception.Message)" }
} else {
$global:PIM_TenantId    = $TenantId
$global:PIM_ClientId    = $AdminAppId
if ("$AdminSecret".Trim())         { $global:PIM_ClientSecret   = $AdminSecret; $global:PIM_SetupSecretSession = $true }   # SUPPORT-APP-1: setup only
if ("$AdminCertThumbprint".Trim()) { $global:PIM_CertThumbprint = $AdminCertThumbprint }
if (-not "$AdminAppId".Trim()) { Fail 'supply -AdminAppId with -AdminCertThumbprint, or -UseSignedInAccount' }
if (-not "$AdminSecret".Trim() -and -not "$AdminCertThumbprint".Trim()) { Fail 'supply -AdminSecret or -AdminCertThumbprint' }
$actor = "app:$AdminAppId"
}
if (-not $actor) { $actor = 'Set-PimManagerAccess' }
try { $cs = Get-PimSqlConnectionString -Server $SqlServerFqdn -Database $SqlDatabase }
catch { Fail "could not build a connection string: $($_.Exception.Message)" }

# --- read what is there (a read failure is FATAL) ---------------------------
$stored = @()
$all = Get-PimAccessGrantAll -ConnectionString $cs
if (-not $all.ok) { Fail "could not read the access table (pim.AccessGrant): $($all.error)  (refusing to write over an unread access model)" }
$stored = @($all.rows | ForEach-Object { [pscustomobject](ConvertTo-PimAccessGrantEntry -Row $_) })
Note ("already stored: " + $(if (@($stored).Count) { (@($stored) | ForEach-Object { "$($_.identity)=$($_.role)" }) -join ', ' } else { '(none)' })) 'DarkGray'

# --- every person to ONE object id (before anything is written) -------------
$tidL = "$TenantId".Trim().ToLowerInvariant()
$graph = { param($m, $p, $b) Invoke-PimGraph -Method $m -Path $p }
$wanted = [System.Collections.Generic.List[object]]::new()
foreach ($i in $incoming) {
    $id = "$($i.identity)".Trim()
    $oid = if ($i.PSObject.Properties['objectId']) { "$($i.objectId)".Trim().ToLowerInvariant() } else { '' }
    if (-not $oid) {
        $hit = @($stored | Where-Object { "$($_.identity)" -ieq $id -and "$($_.tenantId)" -eq $tidL })
        if ($hit.Count -eq 1) { $oid = "$($hit[0].objectId)" }
    }
    if (-not $oid) {
        $ans = $null
        try { $ans = Resolve-PimAccessGrantBindAnswer -Graph $graph -Name $id } catch { $ans = @{ ok = $false; code = "$($_.Exception.Message)" } }
        if (-not $ans.ok) { Fail "identity '$id' is not exactly one user in the directory ($($ans.code)) -- a name never authorises; give its objectId" }
        $oid = "$($ans.objectId)"
    }
    $wanted.Add(@{ objectId = $oid; tenantId = $tidL; role = "$($i.role)".Trim(); displayName = $id })
}

# --- merge / replace --------------------------------------------------------
$curRows = @($stored | ForEach-Object { [pscustomobject]@{ PrincipalObjectId = "$($_.objectId)"; PrincipalTenantId = "$($_.tenantId)"; Role = "$($_.role)"; DisplayName = "$($_.identity)" } })
$inKeys = @{}; foreach ($w in $wanted) { $inKeys["$($w.tenantId)|$($w.objectId)"] = $true }
foreach ($w in $wanted) { if (@($curRows | Where-Object { "$($_.PrincipalTenantId)|$($_.PrincipalObjectId)" -eq "$($w.tenantId)|$($w.objectId)" }).Count) { $result.replaced += "$($w.displayName)" } else { $result.installed += "$($w.displayName)" } }
if (-not $Replace) {
    foreach ($c in $curRows) { if (-not $inKeys.ContainsKey("$($c.PrincipalTenantId)|$($c.PrincipalObjectId)")) { $wanted.Add(@{ objectId = "$($c.PrincipalObjectId)"; tenantId = "$($c.PrincipalTenantId)"; role = "$($c.Role)"; displayName = "$($c.DisplayName)" }) } }
} else {
    $dropped = @($curRows | Where-Object { -not $inKeys.ContainsKey("$($_.PrincipalTenantId)|$($_.PrincipalObjectId)") } | ForEach-Object { "$($_.DisplayName)" })
    $result.removed = $dropped
    if ($dropped.Count) { Note ("-Replace WILL REMOVE: " + ($dropped -join ', ')) 'Yellow' }
}
$plan = Get-PimAccessGrantMapPlan -Wanted @($wanted.ToArray()) -Current $curRows

# Never leave the model with no SuperAdmin.
if ([int]$plan.superAdminsAfter -lt 1 -and -not $AllowNoSuperAdmin) {
    Fail ("the resulting model has NO SuperAdmin -- that locks every human out of the tool that manages privileged access. " +
          "Add one (the procedure also refuses to remove the last one).")
}
Note ("resulting model: $($wanted.Count) grant(s), $($plan.superAdminsAfter) SuperAdmin; $(@($plan.changes).Count) change(s)") 'Gray'

# G1 (Invardia 2026-11-20, owner 2026-11-04 core rule): a SCOPED Manager user (role Delegated) is core in BOTH editions --
# no licence check. The ceilings are enforced by the Manager on every stage and commit.

$model = (@($plan.changes) | ForEach-Object { "$($_.displayName)=$(if ($_.action -eq 'remove') { '(removed)' } else { $_.role })" }) -join ', '
if (-not $PSCmdlet.ShouldProcess("pim.AccessGrant in $SqlServerFqdn/$SqlDatabase", "write $(@($plan.changes).Count) grant(s): $model")) {
    $result.ok = $true; $result.reason = 'what-if -- nothing written'; Write-ResultFile; Write-Host "RESULT: WHAT-IF -- nothing written" -ForegroundColor Yellow; exit 0
}
foreach ($ch in @($plan.changes)) {
    # each change: the procedure (last-SuperAdmin guard + audit row) and the alert
    $w = Invoke-PimAccessGrantChange -ConnectionString $cs -Action "$($ch.action)" -ObjectId "$($ch.objectId)" -TenantId "$($ch.tenantId)" -Role "$($ch.role)" -DisplayName "$($ch.displayName)" `
             -GrantedBy $actor -Reason 'Set-PimManagerAccess.ps1' -Actor $actor -ActorSource 'script:Set-PimManagerAccess'
    if (-not $w.ok) { Fail "the grant for '$($ch.displayName)' was NOT written: $($w.error)" }
    $alLine = Get-PimAccessGrantAlertLine -Result $w   # ACCESS-ALERT-QUEUE-1: queued with the change; said, never silent
    if ($alLine.text) { Note "$($ch.displayName): $($alLine.text)" $(if ($alLine.ok) { 'DarkGray' } else { 'Red' }) }
}

# --- read back --------------------------------------------------------------
$back = Get-PimAccessGrantAll -ConnectionString $cs
if (-not $back.ok) { Fail "wrote, but could not read back: $($back.error)" }
$cmp = Compare-PimAccessGrantImport -Planned @($wanted.ToArray()) -Rows @($back.rows)
if ($cmp.missing -or $cmp.differ) { Fail "read-back mismatch: $(@($cmp.differences) -join '; ')" }
$verified = @($back.rows).Count

$result.ok = $true
$result.reason = "installed $($result.installed.Count), replaced $($result.replaced.Count), removed $($result.removed.Count); the access table now holds $verified grant(s)"
Write-ResultFile
Write-Host "RESULT: OK -- $($result.reason)" -ForegroundColor Green
Write-Host "  NOTE: the Manager reads the access table on every request (cached for 15 seconds) -- no restart is needed." -ForegroundColor DarkGray
exit 0} finally { Stop-PimScriptRun -Script 'Set-PimManagerAccess' }
