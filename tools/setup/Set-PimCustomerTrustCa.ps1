<#
.SYNOPSIS
  Sets up, or removes, your company's CA certificate for PIM Manager, for a firewall that inspects TLS. Only with Invardia support. -WhatIf shows the plan first.

.DESCRIPTION
  CUSTOMER-TRUST-LAYER-1. OFF by default. Invardia support runs this together with you, during setup, when your firewall
  inspects TLS and PIM Manager must trust your firewall's CA certificate. There is no switch for it in PIM Manager.

  What it does, in order (every step is read back):
    1. Reads the certificate file (-PemPath) and checks it: only CA certificates, no private key, nothing expired, at most
       10 certificates. Anything else is refused and nothing is written.
    2. Finds the installation's own Key Vault and its apps and jobs, and which of them can read the vault.
    3. Writes the checked certificates (public certificates only) to the vault secret 'customer-trust-ca' and reads them back.
    4. Gives each PIM job's identity that cannot read it yet Key Vault Secrets User on the ONE secret customer-trust-ca
       (never the vault), reads it back.
    5. Adds the certificate to every PIM job (the secret reference) and to the PIM Manager web app (the certificate as a
       value: its internet-facing identity gets no Key Vault right), with a read-only folder /mnt/customer-trust and two
       settings (SSL_CERT_DIR, NODE_EXTRA_CA_CERTS). Reads each one back. The nightly update keeps the web app in step.
  -Remove takes it off every app and job, reads them back, takes the one-secret read rights off, and only then disables
  the vault secret (never deletes it) and records the removal; each step read back.
  Image updates keep the certificate: it lives outside the image.

  Sign-in: the Invardia Support app's session open in this window, otherwise your own browser sign-in. No Azure CLI, no
  PowerShell module, no secret on the command line. Exit codes: 0 done; 1 not done (the reason is printed).

.EXAMPLE
  .\Set-PimCustomerTrustCa.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -ResourceGroup rg-pim -PemPath .\firewall-ca.pem -WhatIf
  Preview: reads everything and prints what it would do. Then the same command without -WhatIf.

.EXAMPLE
  .\Set-PimCustomerTrustCa.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -ResourceGroup rg-pim -Remove
  Takes the certificate off every app and job, then disables the vault secret.

.NOTES
  Requirements:
    PowerShell: 7.0 or later (pwsh). Windows PowerShell 5.1 is not supported.
    Role: Contributor on the PIM resource group (its apps and jobs), Key Vault Secrets Officer on the installation's
          own Key Vault (the secret customer-trust-ca), and Role Based Access Control Administrator (or User Access
          Administrator / Owner) on that Key Vault (the jobs' read right on the one secret).
    Hosts: login.microsoftonline.com, management.azure.com, <vault>.vault.azure.net

.LINK
  https://invardia.com/docs/pim/scripts/Set-PimCustomerTrustCa/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$TenantId,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$SubscriptionId,
    # the PIM resource group (its apps, jobs and Key Vault)
    [Parameter(Mandatory)][string]$ResourceGroup,
    # the certificate file (PEM: one or more -----BEGIN CERTIFICATE----- blocks). Not used with -Remove.
    [string]$PemPath = '',
    # the installation's own Key Vault; without it the one Key Vault of the resource group
    [string]$KeyVaultName = '',
    # take the certificate off every app and job, then disable the vault secret
    [switch]$Remove,
    # --- test seams (tests/Test-PimCustomerTrust.ps1); omit them for a real run ---
    [scriptblock]$Arm,
    [scriptblock]$Kv,
    [scriptblock]$Sleep
)

#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
# Published as ONE standalone file (https://invardia.com/support/pim/Set-PimCustomerTrustCa.ps1): every helper is dot-sourced
# by a literal path relative to this script's folder, so Build-PimSupportScripts.ps1 inlines it.
# BUILD-NO-OPTIONAL-LOADS
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-Rest.ps1')            # the ONE token client (framework 12.17)
. (Join-Path $PSScriptRoot '_PimSignedIn.ps1')                             # the sign-in rule: the Support session, else the browser
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-CustomerTrust.ps1')    # the plan, the write, the read-back (+ Invardia's shared helper)
$null = Start-PimScriptRun -Script 'Set-PimCustomerTrustCa'
$script:sctRc = 1
try {
$tid = "$TenantId".Trim().ToLowerInvariant(); $sub = "$SubscriptionId".Trim().ToLowerInvariant()
if ("$ResourceGroup".Trim() -notmatch '^[-\w\._\(\)]{1,90}$') { throw "Set-PimCustomerTrustCa: not a resource group name: $ResourceGroup" }
if ("$KeyVaultName".Trim() -and "$KeyVaultName".Trim() -notmatch '^[a-zA-Z0-9-]{3,24}$') { throw "Set-PimCustomerTrustCa: not a Key Vault name: $KeyVaultName" }

Write-Host ('=' * 78) -ForegroundColor Cyan
Write-Host " PIM MANAGER -- CUSTOMER CA CERTIFICATE  ($ResourceGroup)$(if ($Remove) { '   REMOVE' })$(if ($WhatIfPreference) { '   PREVIEW' })" -ForegroundColor Cyan
Write-Host ('=' * 78) -ForegroundColor Cyan

$pem = ''
if (-not $Remove) {
    if (-not "$PemPath".Trim()) { throw 'Set-PimCustomerTrustCa: pass -PemPath <the CA certificate file>, or -Remove. Nothing was touched.' }
    if (-not (Test-Path -LiteralPath $PemPath -PathType Leaf)) { throw "Set-PimCustomerTrustCa: the file '$PemPath' was not found. Nothing was touched." }
    $pem = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $PemPath).Path)
}

# ---- sign-in: the Support app's session in this window, else the person's browser (asserted: this tenant, this subscription)
if (-not ($Arm -and $Kv)) {
    $who = Get-PimSignedInIdentity -TenantId $tid -SubscriptionId $sub
    if (-not $who.ok) { throw "Set-PimCustomerTrustCa: REFUSED (nothing was touched) -- $($who.reason)" }
    Write-Host "  $($who.reason)" -ForegroundColor DarkGray
}

# ---- the callers (REST / .NET only). PLAIN scriptblocks over script-level functions, never a bound closure.
$script:sctTenant = $tid
function Invoke-SctRest {
    param([string]$Resource, [string]$Method = 'GET', [string]$Url, $Body)
    $WhatIfPreference = $false   # the reads of a preview are real; every write is gated before it gets here
    $tok = "$(Get-PimRestToken -Resource $Resource -TenantId $script:sctTenant)".Trim()
    if (-not $tok) { throw "no token for $Resource in tenant $($script:sctTenant)" }
    $a = @{ Method = $Method; Uri = $Url; Headers = @{ Authorization = "Bearer $tok" } }
    if ($null -ne $Body) { $a['Body'] = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 64 -Compress)); $a['ContentType'] = 'application/json; charset=utf-8' }
    try { return (Invoke-RestMethod @a) }
    catch {
        $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
        $msg = (("$($_.ErrorDetails.Message) $($_.Exception.Message)") -replace '\s+', ' ').Trim()
        throw "$Method $(($Url -split '\?')[0]) -> HTTP $code : $msg"
    }
}
if (-not $Arm) { $Arm = { param([string]$Method = 'GET', [string]$Path, $Body) Invoke-SctRest -Resource 'https://management.azure.com' -Method $Method -Url $(if ($Path -match '^https?://') { Get-PimNextPage -Next $Path -From 'https://management.azure.com' } else { "https://management.azure.com$Path" }) -Body $Body } }
if (-not $Kv) { $Kv = { param([string]$Method = 'GET', [string]$Url, $Body) Invoke-SctRest -Resource 'https://vault.azure.net' -Method $Method -Url $Url -Body $Body } }
if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }

$what = if ($Remove) { 'take the customer CA certificate off every PIM app and job, then disable the vault secret customer-trust-ca' } else { 'write the checked customer CA certificate(s) to the vault secret customer-trust-ca and add them to every PIM app and job that can read the vault' }
$whatIfOnly = -not $PSCmdlet.ShouldProcess("PIM installation in resource group $ResourceGroup", $what)
$r = Invoke-PimCustomerTrustInstall -Arm $Arm -Kv $Kv -SubscriptionId $sub -ResourceGroup "$ResourceGroup".Trim() -VaultName "$KeyVaultName".Trim() `
        -Pem $pem -Remove:$Remove -WhatIfOnly:$whatIfOnly -Sleep $Sleep
$pem = $null
$sctColour = @{ error = 'Red'; warn = 'Yellow'; changed = 'Green'; plan = 'Cyan'; info = 'DarkGray' }
foreach ($sctLine in @($r.lines.ToArray())) {
    $c = 'DarkGray'
    if ($sctColour.ContainsKey("$($sctLine.level)")) { $c = $sctColour["$($sctLine.level)"] }
    Write-Host "  $($sctLine.text)" -ForegroundColor $c
}
Write-Host ''
$blocked = @(@($r.rows) | Where-Object { $_.state -eq 'blocked' } | ForEach-Object { $_.name })
if ($r.whatIf) { Write-Host 'RESULT: preview only -- nothing was changed.' -ForegroundColor DarkYellow }
elseif ($r.exit -ne 0) { Write-Host 'RESULT: NOT DONE (see above).' -ForegroundColor Red }
elseif ($Remove) { Write-Host 'RESULT: done -- the customer CA certificate is off every app and job, the one-secret read rights are off, and the vault secret is disabled. Each step was read back.' -ForegroundColor Green }
else {
    Write-Host "RESULT: done -- the customer CA certificate is on $(@(@($r.rows) | Where-Object { $_.state -in @('add', 'kept', 'add-value', 'grant-add') }).Count) app(s) and job(s). Each step was read back." -ForegroundColor Green
    if ($blocked.Count) { Write-Host "  Not on: $($blocked -join ', ') (see above)." -ForegroundColor Yellow }
    Write-Host '  PIM Manager shows the certificate and its expiry under Support > About, and warns 30, 14 and 7 days before it expires.' -ForegroundColor DarkGray
}
$script:sctRc = [int]$r.exit
} finally { Stop-PimScriptRun -Script 'Set-PimCustomerTrustCa' }
exit $script:sctRc
