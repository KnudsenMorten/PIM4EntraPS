#Requires -Version 7.0

<#
.SYNOPSIS
  Registers an issued PIM Manager licence in the environment's store: it verifies the signed licence document first,
  stores it as the License setting, reads it back and verifies it again; optionally stores the Invardia install key
  or queues its claim.

.DESCRIPTION
  IMP-42 -- import an issued PIM Manager licence into the store (pim.Settings['License']).

  PIM v2 keeps the licence in SQL, not in a file. It used to be FOUND by scanning config/ for
  *.pimlicense / *.aitlicense -- a directory the container image excludes, so every hosted
  environment read "Missing" whatever had been issued. Nothing reads such a file any more: the
  signed document (payloadB64 + signature, byte-identical to what was issued) is stored in
  pim.Settings['License'], and both containers read it from there.

  This is the supported way to put it there.
  SAME SAFETY RULES AS THE OTHER STORE-WRITING SETUP SCRIPTS:
    * The document is VERIFIED before the store is contacted for a write (Set-PimLicense refuses a
      tampered or foreign-signed document -- nothing is stored).
    * It reads back and compares. A write that is not verified is a hope.
    * Any failure says so and exits non-zero; nothing is reported as installed that is not.

  A licence that verifies but is outside its validity window (NotYetValid / Expired / Grace) is
  stored -- it is the issued document -- and the status is shown in plain words so the operator knows.

.PARAMETER LicensePath
  The issued licence file (.pimlicense / .aitlicense). Its CONTENT is imported; the file is not kept.
.PARAMETER LicenseJson
  The issued licence document as text (JSON with payloadB64 + signature), instead of -LicensePath.
.PARAMETER ConnectionString
  A ready connection string to the store (e.g. a local SQL Server with Integrated security).
.PARAMETER SqlServer
  The store's server instead of -ConnectionString. An Azure SQL FQDN connects with a token -- as the
  admin app (-TenantId -AdminAppId with -AdminCertThumbprint or -AdminSecret) or as the signed-in person
  (-UseSignedInAccount: a browser sign-in, or the Invardia Support app session open in this window; a member of the SQL
  admin group) -- exactly like Set-PimManagerAccess.ps1. No command-line tool and no PowerShell module is needed.

  -WhatIf verifies the document, reads what the store holds now, prints the licence, what it replaces and every write it
  would make (the License setting, the install key or its claim), and writes nothing.

  Published as ONE self-contained file at https://invardia.com/support/pim/Set-PimLicense.ps1 (REQUIREMENTS 100.81): it
  runs in PowerShell 7 with nothing next to it.

.EXAMPLE
  .\Set-PimLicense.ps1 -LicensePath .\licence.pimlicense -SqlServer <server>.database.windows.net -TenantId <tenant id> -UseSignedInAccount -WhatIf
  Signs you in through the browser, verifies the licence and prints what it would store ("What if: ...") -- nothing is written.
.EXAMPLE
  .\Set-PimLicense.ps1 -LicensePath .\licence.pimlicense -SqlServer <server>.database.windows.net -TenantId <tenant id> -UseSignedInAccount
  Verifies the licence, stores it, reads it back and verifies it again.

.NOTES
  Requirements:
    PowerShell: 7.0 or later (pwsh). Windows PowerShell 5.1 is not supported.
    Role: member of the environment's SQL admin group (grp-pim-sql-admins); no Microsoft Entra or Azure role.
    Hosts: login.microsoftonline.com, *.database.windows.net (port 1433)

.LINK
  https://invardia.com/docs/pim/scripts/Set-PimLicense/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$LicensePath,
    [string]$LicenseJson,
    [string]$ConnectionString,
    [Alias('SqlServerFqdn')][string]$SqlServer,
    [Alias('SqlDatabase')][string]$Database = 'PimPlatform',
    [string]$TenantId,
    [string]$AdminAppId,
    [string]$AdminCertThumbprint,
    # Operator 2026-09-23: customer environments have no certificate for the admin app on the setup host --
    # a client secret is accepted instead (same parameter name as Initialize-PimMailSender / Initialize-PimTenantStore).
    [string]$AdminSecret,
    # 71.33 / 100.41: reach the store as the SIGNED-IN person (browser sign-in, a member of the SQL admin group) instead of -AdminAppId.
    [switch]$UseSignedInAccount,
    # An Azure SQL access token the caller already holds (minted for the resource https://database.windows.net/, e.g. by
    # the environment's own operator profile). The process's managed identity is
    # switched off for this run, so the store is reached as the token's principal -- never as the machine's MI.
    [string]$SqlAccessToken,
    # 2026-10-06 (with Invardia + SI): the install key Invardia issued with this installation (its bootstrap writes
    # `installKey` to config.json). Stored as pim.Settings['InvardiaInstallKey'] so the engine does NOT claim one --
    # a claim for an environment that already has a key is refused (409). Never printed.
    [string]$InstallKey,
    # UPLINK-ENROL (PIM 99): the install key in a FILE (the MSP build's enroll step writes the one Invardia returned into its
    # restricted per-run directory), so the key is never a command-line or step argument. Stored exactly like -InstallKey,
    # and the claim state is recorded as 'claimed' (the engine's install-key job then has nothing to do).
    [string]$InstallKeyPath,
    # 2026-10-06 (install rehearsal): with no -InstallKey, queue the engine's 'install-key' job as a "Run now" trigger (the
    # same SchedulerTriggers entry the Manager writes), so the key is claimed at the next tick (5 min) -- not up to 6 h later,
    # after the first 03:00 update has already found no key.
    [switch]$QueueInstallKeyClaim,
    # 2026-10-06 (MSP rehearsal): the MSP build's licence step names the role. A licence that does not cover MSP for this
    # tenant is REFUSED before it is stored -- tonight a managed tenant got a single-tenant licence, and only its pull job
    # found out ("the licence does not include MSP"). A managed tenant runs the managing company's MSP licence.
    [ValidateSet('', 'Master', 'Slave')][string]$RequireMspRole = '',
    [string]$OutFile
)

$ErrorActionPreference = 'Stop'
# REQUIREMENTS 100.81: published as ONE standalone file (https://invardia.com/support/pim/Set-PimLicense.ps1). Every helper
# is dot-sourced by a literal path relative to this script's folder, so Build-PimSupportScripts.ps1 can inline it -- the
# built file loads nothing and needs no repository next to it. The next line tells the build to leave out the OPTIONAL
# loads the engine libraries end with (files that sit next to them in the repository) and to fail on any load left.
# BUILD-NO-OPTIONAL-LOADS
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-Rest.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-SqlStore.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-License.ps1')
. (Join-Path $PSScriptRoot '_PimSignedIn.ps1')                # -UseSignedInAccount: the Support session, else the browser

# Set-PimLicense / Get-PimLicenseFromStore speak to the store through Get-PimSetting / Set-PimSetting (the
# Manager and the scheduler bind those to their own store). Bind them here to the store this script targets.
$script:PimLicenseImportCs = ''
function Get-PimSetting { param([Parameter(Mandatory)][string]$Name) Get-PimSqlSetting -ConnectionString $script:PimLicenseImportCs -Name $Name }
function Set-PimSetting { param([Parameter(Mandatory)][string]$Name, [object]$Value) Set-PimSqlSetting -ConnectionString $script:PimLicenseImportCs -Name $Name -Value $Value }

function ConvertTo-PimStoredLicenseText {
    # The stored value comes back through ConvertFrom-Json: a string for what this script writes. Anything else
    # (a hand-written object) is re-serialised so it can still be verified.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return "$Value" }
    return (ConvertTo-Json -InputObject $Value -Depth 6 -Compress)
}

function Import-PimLicenseToStore {
    <#
      Verify, store, read back, re-verify. Returns the outcome; THROWS on any failure (a refused document,
      an unreachable store, a read-back mismatch). -PublicCertB64 is the test seam Set-PimLicense already has
      (an ephemeral test key); the script itself never passes it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][string]$LicenseText,
        [string]$PublicCertB64,
        [switch]$WhatIfOnly
    )
    $text = "$LicenseText".Trim()
    if (-not $text) { throw 'the licence document is empty' }
    $verifyArgs = @{ LicenseText = $text }
    if ($PublicCertB64) { $verifyArgs['PublicCertB64'] = $PublicCertB64 }

    # 1. Verify BEFORE touching the store: a document that does not verify is never written.
    $pre = Get-PimLicense @verifyArgs
    if ($pre.Status -in @('Invalid','Missing')) { throw "licence NOT stored: $($pre.Reason)" }

    $script:PimLicenseImportCs = $ConnectionString
    # 2. What is there now (reported, so a replacement is visible). A store that cannot be read is not written.
    $prevId = ''
    try {
        $prevText = ConvertTo-PimStoredLicenseText -Value (Get-PimSqlSetting -ConnectionString $ConnectionString -Name 'License')
        if ($prevText) {
            $pv = Get-PimLicense -LicenseText $prevText -PublicCertB64 $(if ($PublicCertB64) { $PublicCertB64 } else { '' })
            $prevId = if ("$($pv.LicenseId)".Trim()) { "$($pv.LicenseId)" } else { '(a stored document that does not verify)' }
        }
    } catch { throw "could not read the store before writing ($($_.Exception.Message)) -- nothing was stored" }

    $out = [ordered]@{ ok = $false; stored = $false; whatIf = [bool]$WhatIfOnly; status = "$($pre.Status)"; reason = "$($pre.Reason)"
                       licenseId = "$($pre.LicenseId)"; customer = "$($pre.Customer)"; sku = "$($pre.Sku)"
                       features = @($pre.Features); tenantIds = @($pre.TenantIds)
                       validTo = $(if ($pre.ValidTo) { $pre.ValidTo.ToString('yyyy-MM-dd') } else { '' }); previousLicenseId = $prevId }
    if ($WhatIfOnly) { $out.ok = $true; return [pscustomobject]$out }

    # 3. Store (Set-PimLicense verifies AGAIN and refuses before writing).
    $setArgs = @{ LicenseText = $text }
    if ($PublicCertB64) { $setArgs['PublicCertB64'] = $PublicCertB64 }
    [void](Set-PimLicense @setArgs)

    # 4. Read back what the containers will read, and verify THAT.
    $back = ''
    try { $back = ConvertTo-PimStoredLicenseText -Value (Get-PimSqlSetting -ConnectionString $ConnectionString -Name 'License') }
    catch { throw "wrote the licence, but could not read it back: $($_.Exception.Message)" }
    if ("$back".Trim() -ne $text) { throw "read-back mismatch: pim.Settings['License'] does not hold the document that was written" }
    $verifyArgs['LicenseText'] = "$back"
    $post = Get-PimLicense @verifyArgs
    if ($post.Status -in @('Invalid','Missing')) { throw "the stored licence does not verify on read-back: $($post.Reason)" }
    $out.ok = $true; $out.stored = $true; $out.status = "$($post.Status)"; $out.reason = "$($post.Reason)"
    return [pscustomobject]$out
}

# Dot-sourced (the offline test): define the functions, run nothing.
if ($MyInvocation.InvocationName -eq '.') { return }

$null = Start-PimScriptRun -Script 'Set-PimLicense'
try {
$result = [ordered]@{ ok = $false; reason = ''; whatIf = [bool]$WhatIfPreference }
function Write-ResultFile { if ("$OutFile".Trim()) { try { $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutFile -Encoding UTF8 } catch {} } }
function Fail($m) { $result.reason = $m; Write-ResultFile; Write-Host "RESULT: FAILED -- $m" -ForegroundColor Red; exit 1 }
function Note($m, $c = 'Gray') { Write-Host "  $m" -ForegroundColor $c }

Write-Host "=== PIM licence -> pim.Settings['License'] ===" -ForegroundColor Cyan

# --- the document (validated before any connection) ------------------------------------------
if ("$LicensePath".Trim() -and "$LicenseJson".Trim()) { Fail 'supply -LicensePath OR -LicenseJson, not both' }
$doc = ''
if ("$LicensePath".Trim()) {
    if (-not (Test-Path -LiteralPath $LicensePath)) { Fail "no licence file at '$LicensePath'" }
    $doc = Get-Content -LiteralPath $LicensePath -Raw -Encoding UTF8
} elseif ("$LicenseJson".Trim()) {
    $doc = "$LicenseJson"
} else { Fail 'supply -LicensePath (the issued licence file) or -LicenseJson (its content)' }

# --- the store ------------------------------------------------------------------------------
$cs = ''
if ("$ConnectionString".Trim()) {
    if ("$SqlServer".Trim()) { Fail 'supply -ConnectionString OR -SqlServer, not both' }
    $cs = "$ConnectionString"
} elseif ("$SqlServer".Trim()) {
    $global:PIM_SqlServer   = $SqlServer
    $global:PIM_SqlDatabase = $Database
    if ($SqlServer -match '(?i)database\.windows\.net') {
        if (-not "$TenantId".Trim()) { Fail 'an Azure SQL store needs -TenantId (token auth)' }
        if ("$SqlAccessToken".Trim()) {
            if ($UseSignedInAccount -or "$AdminAppId".Trim() -or "$AdminCertThumbprint".Trim() -or "$AdminSecret".Trim()) { Fail '-SqlAccessToken cannot be combined with -UseSignedInAccount or -AdminAppId/-AdminCertThumbprint/-AdminSecret' }
            $global:PIM_TenantId = $TenantId
            $global:PIM_ClientId = $null; $global:PIM_SqlClientId = $null; $global:PIM_CertThumbprint = $null; $global:PIM_SqlCertThumbprint = $null
            $global:PIM_ClientSecret = $null; $global:PIM_SqlClientSecret = $null
            $global:PIM_UseManagedIdentity = $false; $global:PIM_NoManagedIdentity = $true   # never the machine's MI
            $global:PIM_SqlAccessToken = "$SqlAccessToken".Trim()
            Note 'store identity: the supplied SQL access token' 'DarkGray'
        } elseif ($UseSignedInAccount) {
            if ("$AdminAppId".Trim() -or "$AdminCertThumbprint".Trim() -or "$AdminSecret".Trim()) { Fail '-UseSignedInAccount cannot be combined with -AdminAppId/-AdminCertThumbprint/-AdminSecret' }
            try { $who = Connect-PimSignedInSql -TenantId $TenantId; Note "store identity: signed-in user $($who.userName)" 'DarkGray' } catch { Fail "$($_.Exception.Message)" }
        } else {
            if (-not "$AdminAppId".Trim()) { Fail 'supply -AdminAppId with -AdminCertThumbprint or -AdminSecret, or -UseSignedInAccount' }
            if ("$AdminCertThumbprint".Trim() -and "$AdminSecret".Trim()) { Fail 'supply -AdminCertThumbprint OR -AdminSecret, not both' }
            if (-not "$AdminCertThumbprint".Trim() -and -not "$AdminSecret".Trim()) { Fail 'supply -AdminAppId with -AdminCertThumbprint (certificate) or -AdminSecret (client secret)' }
            $global:PIM_TenantId       = $TenantId
            $global:PIM_ClientId       = $AdminAppId
            # Set only the credential supplied and CLEAR the other: a stale global of the opposite kind would win
            # inside Get-PimRestToken's chain (same two lines as Initialize-PimMailSender / Grant-PimMiSql).
            $global:PIM_CertThumbprint = $AdminCertThumbprint
            $global:PIM_ClientSecret   = $AdminSecret
            if ("$AdminSecret".Trim()) { $global:PIM_SetupSecretSession = $true }   # SUPPORT-APP-1: a setup admin app's secret only
        }
    }
    try { $cs = Get-PimSqlConnectionString -Server $SqlServer -Database $Database }
    catch { Fail "could not build a connection string: $($_.Exception.Message)" }
} else { Fail 'supply -SqlServer (with -Database) or -ConnectionString' }

if ($RequireMspRole) {
    $msp = Test-PimMspLicense -TenantId "$TenantId".Trim() -Role $RequireMspRole -LicenseText $doc
    if (-not $msp.ok) {
        $who = if ($RequireMspRole -eq 'Slave') { 'A managed tenant runs the managing company''s MSP licence (it lists both tenants).' } else { 'The managing tenant needs an MSP licence that lists it.' }
        Fail "this licence cannot run MSP here: $($msp.reason). $who Nothing was stored."
    }
    Note "MSP: $($msp.reason)" 'DarkGray'
}

# --- verify, store, read back ----------------------------------------------------------------
$storeName = $(if ("$SqlServer".Trim()) { "$SqlServer/$Database" } else { 'the store' })
$whatIfOnly = -not $PSCmdlet.ShouldProcess("pim.Settings['License'] in $storeName", 'store the verified licence')
try { $r = Import-PimLicenseToStore -ConnectionString $cs -LicenseText $doc -WhatIfOnly:$whatIfOnly }
catch { Fail "$($_.Exception.Message)" }

foreach ($k in $r.PSObject.Properties.Name) { $result[$k] = $r.$k }
Note ("licence : $($r.licenseId) -- $($r.customer), sku $($r.sku), valid to $($r.validTo)") 'Gray'
Note ("features: " + $(if (@($r.features).Count) { @($r.features) -join ', ' } else { '(none)' })) 'DarkGray'
if (@($r.tenantIds).Count) {
    Note ("bound to: " + (@($r.tenantIds) -join ', ')) 'DarkGray'
    if ("$TenantId".Trim() -and (@($r.tenantIds) -notcontains "$TenantId".Trim())) {
        Note "WARNING: this licence is NOT bound to tenant $TenantId -- Pro features will not unlock on it." 'Yellow'
    }
}
if ("$($r.previousLicenseId)".Trim()) { Note "replaces: $($r.previousLicenseId)" 'Yellow' }
if ($r.status -ne 'Valid') { Note "STATUS: $($r.status) -- $($r.reason)" 'Yellow' }

if ($r.whatIf) {
    Note "What if: would store licence $($r.licenseId) in pim.Settings['License'] ($storeName) and read it back" 'Yellow'
    $keyGiven = [bool]("$InstallKey".Trim() -or "$InstallKeyPath".Trim())
    $claimText = $(if ("$InstallKeyPath".Trim()) { " and the claim state in pim.Settings['InstallKeyClaimState']" } else { '' })
    if ($keyGiven) { Note "What if: would store the install key in pim.Settings['InvardiaInstallKey']$claimText" 'Yellow' }
    elseif ($QueueInstallKeyClaim) { Note "What if: would queue the engine's install-key claim in pim.Settings['SchedulerTriggers']" 'Yellow' }
    $result.ok = $true; $result.reason = "what-if -- the licence verifies ($($r.status)); nothing written"
    Write-ResultFile; Write-Host "RESULT: WHAT-IF -- $($result.reason)" -ForegroundColor Yellow; exit 0
}
$keyFromFile = $false
if ("$InstallKeyPath".Trim()) {
    if ("$InstallKey".Trim()) { Fail 'supply -InstallKey OR -InstallKeyPath, not both' }
    if (-not (Test-Path -LiteralPath $InstallKeyPath)) { Fail 'the install key file does not exist -- not stored' }
    $InstallKey = "$(Get-Content -LiteralPath $InstallKeyPath -Raw)".Trim()
    $keyFromFile = $true
}
if ("$InstallKey".Trim()) {
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { Fail 'the install key is not an Invardia install key (inv-...) -- not stored' }
    try {
        Set-PimSqlSetting -ConnectionString $cs -Name 'InvardiaInstallKey' -Value "$InstallKey".Trim()
        if ("$(Get-PimSqlSetting -ConnectionString $cs -Name 'InvardiaInstallKey')".Trim() -ne "$InstallKey".Trim()) { Fail 'read-back mismatch: the install key was not stored' }
        if ($keyFromFile) {
            # The same record Invoke-PimInstallKeyClaimCycle writes after a claim (Settings > Licence shows it).
            Set-PimSqlSetting -ConnectionString $cs -Name 'InstallKeyClaimState' -Value ([pscustomobject][ordered]@{ action = 'claimed'; message = 'install key issued with the enrollment'; atUtc = [datetime]::UtcNow.ToString('o'); licenceHash = '' })
        }
    } catch { Fail "the install key could not be stored: $($_.Exception.Message)" }
    $result['installKey'] = 'stored'
    Note 'install key: stored (the engine uses it; it does not claim another)' 'Gray'
} elseif ($QueueInstallKeyClaim) {
    try {
        $cur = Get-PimSqlSetting -ConnectionString $cs -Name 'SchedulerTriggers'
        $list = @(@($cur) | Where-Object { $null -ne $_ })
        if (-not @($list | Where-Object { "$($_.type)" -eq 'install-key' }).Count) {
            $list += [pscustomobject][ordered]@{ type = 'install-key'; scope = 'All'; reason = 'run-now:install-key (setup: licence registered)'; requestedUtc = [datetime]::UtcNow.ToString('o'); job = 'install-key' }
            # IMP-39: -ValueJson -- a one-element list through -Value is stored as a bare object, not an array.
            Set-PimSqlSetting -ConnectionString $cs -Name 'SchedulerTriggers' -ValueJson (ConvertTo-Json -InputObject @($list) -Depth 6 -Compress)
        }
        $result['installKey'] = 'claim queued'
        Note 'install key: claim queued -- the engine claims it at its next run (within 5 minutes)' 'Gray'
    } catch { Note "install key: the claim could not be queued ($($_.Exception.Message)) -- the engine's install-key job claims it within 6 hours" 'Yellow' }
}
$result.ok = $true
$result.reason = "stored and read back: $($r.licenseId) ($($r.status): $($r.reason))"
Write-ResultFile
Write-Host "RESULT: OK -- $($result.reason)" -ForegroundColor Green
Write-Host "  NOTE: the containers cache the licence per process; it is picked up on the next start/roll." -ForegroundColor DarkGray
exit 0
} finally { Stop-PimScriptRun -Script 'Set-PimLicense' }
