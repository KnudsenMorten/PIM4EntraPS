<#
.SYNOPSIS
    71.36 -- the PRIVATE store's BUILD WINDOW: -Open lets THIS host reach the environment's Azure SQL server for the minutes
    the MSP build runs its store steps; -Close takes that access away again and READS IT BACK.

.DESCRIPTION
    The MSP build's store steps (access, scenario, registry, register-<n>, the downlink/publish SQL checks, and the hosting
    step's own code/update checks) connect FROM THE DEPLOY HOST, which is not in the environment's VNet.

    TWO SHAPES, decided by what the server has:
      VNET-ONLY (no private endpoint on the server -- the MSP build's default for exposure internal):
        -Open   publicNetworkAccess Enabled + firewall rule AllowSetupHost = this host's public egress IP.
        -Close  deletes AllowSetupHost (only when setup wrote it on this computer: SETUP-GAVE-IT-1; another one stays
                and is said) AND AllowAzureServices; REFUSES unless a virtual network rule remains (the
                environment's Container Apps subnet over its Microsoft.Sql service endpoint), so the Manager and the jobs
                keep their path. Result: the public endpoint accepts ONLY that subnet.
      PRIVATE ENDPOINT (the server has one):
        -Open   publicNetworkAccess Enabled + AllowSetupHost.
        -Close  publicNetworkAccess Disabled (firewall rules are then inert).
        🪤 MEASURED 2026-09-17 on the build host: once a SQL server has a private endpoint, public DNS answers its name with a CNAME
        to <server>.privatelink.database.windows.net, and the build host's own DNS servers (domain DNS) answer THAT name with
        NXDOMAIN -- so from the build host the server is unreachable even with public access Enabled ("No such host is known").
        The private-endpoint shape therefore only works from a build host whose DNS resolves privatelink names publicly
        (or to the endpoint). This script says so when it opens a window on such a server.

    Authentication stays Entra-only in both shapes (grp-pim-sql-admins). The build runs -Open before its first store
    step and -Close as its last step; a failed build leaves the window OPEN so the printed -From resume works.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][string]$SqlServerName,
    [Parameter(Mandatory)][ValidateSet('Open', 'Close', 'Show')][string]$Mode,
    [string]$HostIp,
    # SETUP-GAVE-IT-1: the database sign-in for the two audit rows, written before the rule is removed. None given = said, and the
    # rule is closed all the same. -AuditWriter: TEST seam, param($Row).
    [string]$TenantId,
    [string]$SqlDatabase = 'PimPlatform',
    [string]$ClientId,
    [string]$CertThumbprint,
    [switch]$UseSignedInAccount,
    # an earlier step of the same build wrote the two rows (it then took the build's own identity out of the database's administrators)
    [switch]$AuditRowsWritten,
    [scriptblock]$AuditWriter
)
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$solRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $solRoot 'engine\_shared\PIM-SqlBuildWindow.ps1')   # FREE (owner 2026-11-07): the one check this script uses, no Pro code
function Note($m) { Write-Host "    $m" -ForegroundColor DarkGray }
# 100.41 (framework 12.17 NO-AZ): ARM REST through PIM-Rest's one token client (engine/_shared/PIM-ArmSetup.ps1). A calling
# build's REST session is used as it is; standalone, the Invardia Support app's session or the person signed in. No az.
if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-Rest.ps1') }
if (-not (Get-Command Invoke-PimSetupArm -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-ArmSetup.ps1') }
$S = "$SubscriptionId".Trim()
$srv = ("$SqlServerName".Trim() -split '\.')[0]
if (-not "$($global:PIM_SetupRestMode)".Trim()) { [void](Connect-PimSetupRest -SubscriptionId $S) }
# BUG-215: every call below names the subscription in its ARM path, so no DEFAULT context exists to depend on.
# Assert instead that THIS subscription is visible to the signed-in identity.
$acct = "$((Get-PimArmSubscription -SubscriptionId $S -ErrorAsNull).subscriptionId)".Trim()
if ($acct -ne $S) { throw "this sign-in cannot see subscription '$SubscriptionId' (read '$acct') -- refusing." }
Write-Host "==> SQL build window: $Mode on $srv" -ForegroundColor Cyan
$readState = {
    $pna = "$((Get-PimArmSqlServer -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $srv -ErrorAsNull).properties.publicNetworkAccess)".Trim()
    $fw = @(Get-PimArmSqlFirewallRules -SubscriptionId $S -ResourceGroup $ResourceGroup -Server $srv)
    $vr = @(Get-PimArmSqlVnetRules -SubscriptionId $S -ResourceGroup $ResourceGroup -Server $srv | ForEach-Object { "$($_.name)" } | Where-Object { "$_".Trim() })
    # az network private-endpoint list: ARM nests the connection's target under .properties (az flattened it).
    $pe = @(@(Invoke-PimSetupArm -Path "/subscriptions/$S/resourceGroups/$ResourceGroup/providers/Microsoft.Network/privateEndpoints" -ApiVersion (Get-PimSetupApiVersion network) -All -ErrorAsNull) |
            Where-Object { $_ -and "$(@($_.properties.privateLinkServiceConnections)[0].properties.privateLinkServiceId)" -match "/servers/$srv$" })
    @{ publicNetworkAccess = $pna; firewallRules = @($fw | Where-Object { $_ } | ForEach-Object { "$($_.name)" }); vnetRules = $vr; privateEndpoints = @($pe | ForEach-Object { $_.name }) }
}
$cur = & $readState
if (-not $cur.publicNetworkAccess) {
    # A greenfield build opens the window before the hosting step has created the server; prereq creates it with this
    # host's AllowSetupHost rule, which is exactly what the window would add.
    if ($Mode -eq 'Open') { Write-Host "    '$srv' does not exist yet -- the hosting step creates it with this host allowed; nothing to open." -ForegroundColor DarkGray; return }
    throw "SQL server '$srv' not found in $ResourceGroup"
}
$shape = if (@($cur.privateEndpoints).Count) { 'privateEndpoint' } else { 'vnetOnly' }
Note "now: shape=$shape publicNetworkAccess=$($cur.publicNetworkAccess) firewall=[$($cur.firewallRules -join ', ')] vnetRules=[$($cur.vnetRules -join ', ')] privateEndpoints=[$($cur.privateEndpoints -join ', ')]"
if ($Mode -eq 'Show') { $v = Test-PimSqlBuildWindowState -State $cur -Want 'Closed'; Note "closed: $($v.ok) $($v.reasons -join '; ')"; return }
if ($Mode -eq 'Open') {
    # framework rule 11e (owner 2026-11-04): a PRIVATE store is NEVER opened -- no public access, no firewall / IP rule, not
    # even for minutes. This window existed to do exactly that for the MSP build's store steps, so -Open is REFUSED (both
    # shapes); the store steps run inside the network (an in-network job) or are a customer step. -Close / -Show still work,
    # so a window an older version left open can be closed.
    throw ("REFUSED (framework rule 11e): '$srv' is a private store -- the build window would turn its public access on and add a " +
           "host firewall rule, which a private install never gets, not even temporarily. Run the store steps inside the network " +
           "(an in-network job), or as a customer step. -Mode Close still closes a window an earlier version opened; a firewall rule that setup did not note as its own stays, and Close names it.")
    # IMP-49 t: SAY where the address comes from -- a third-party web service, unless -HostIp was given.
    if (-not "$HostIp".Trim()) {
        $HostIp = "$((Invoke-RestMethod -Uri 'https://api.ipify.org?format=json' -TimeoutSec 20).ip)".Trim()
        Note "this host's egress IP: $HostIp -- read from https://api.ipify.org (a third-party service; pass -HostIp to skip the lookup)"
    } else { Note "this host's egress IP: $HostIp (from -HostIp; no external lookup)" }
    if ("$HostIp" -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw "could not determine this host's egress IP ('$HostIp')" }
    if ($shape -eq 'privateEndpoint') { Write-Warning "'$srv' has a private endpoint. This computer can use the build window only if its DNS resolves the server's name in Microsoft's private zone privatelink.database.windows.net." }   # wording: Invardia 2026-11-28 (the build host's DNS does not -- measured 2026-09-17)
    if ($PSCmdlet.ShouldProcess($srv, "open build window for $HostIp")) {
        # BUG-246 (§73.9, a customer build 2026-09-23): the enable was not checked, so a policy refusal (Deny on public network
        # access) surfaced only as the firewall rule's 'DenyPublicEndpointEnabled' -- the real cause never shown.
        if ($cur.publicNetworkAccess -ne 'Enabled') {
            $enErr = ''
            try { [void](Update-PimArmSqlServer -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $srv -Properties @{ publicNetworkAccess = 'Enabled' }) } catch { $enErr = "$($_.Exception.Message)" }
            if ($enErr) {
                throw ("build window did NOT open: Azure refused to enable public network access on '$srv': " + $enErr.Trim() +
                       " -- a policy may forbid public access here; reach SQL through the private endpoint instead (run the build from a host on that network).")
            }
            $mid = & $readState
            if ($mid.publicNetworkAccess -ne 'Enabled') { throw "build window did NOT open: public network access on '$srv' reads '$($mid.publicNetworkAccess)' after the enable (a policy may reset it)." }
        }
        $fwErr = ''
        try { [void](Set-PimArmSqlFirewallRule -SubscriptionId $S -ResourceGroup $ResourceGroup -Server $srv -Name AllowSetupHost -StartIp $HostIp -EndIp $HostIp) } catch { $fwErr = "$($_.Exception.Message)" }
        if ($fwErr) { throw ("build window did NOT open: the firewall rule AllowSetupHost was refused: " + $fwErr.Trim()) }
    }
    $after = & $readState
    $fwIp = "$((Get-PimArmSqlFirewallRule -SubscriptionId $S -ResourceGroup $ResourceGroup -Server $srv -Name AllowSetupHost -ErrorAsNull).properties.startIpAddress)".Trim()
    Note "read back: publicNetworkAccess=$($after.publicNetworkAccess) AllowSetupHost=$fwIp"
    if ($after.publicNetworkAccess -ne 'Enabled' -or $fwIp -ne $HostIp) { throw 'build window did NOT open (see above)' }
    Write-Host "    OPEN for $HostIp -- 'AllowSetupHost' STAYS until -Mode Close runs (the build's last step does). A build that stops early leaves it open for the resume; close it by hand if you do not resume:" -ForegroundColor Yellow
    Write-Host "      Set-PimSqlBuildWindow.ps1 -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SqlServerName $srv -Mode Close" -ForegroundColor Yellow
    Start-Sleep -Seconds 45   # SQL firewall changes take effect within ~a minute
    return
}
# Close
$kept = ''   # the address of an AllowSetupHost that setup did not write: it stays
if ($shape -eq 'privateEndpoint') {
    if ($PSCmdlet.ShouldProcess($srv, 'close build window (public network access Disabled)') -and $cur.publicNetworkAccess -ne 'Disabled') {
        # az sql server update --enable-public-network false. A refusal is reported by the read-back below, as before.
        try { [void](Update-PimArmSqlServer -SubscriptionId $S -ResourceGroup $ResourceGroup -Name $srv -Properties @{ publicNetworkAccess = 'Disabled' }) }
        catch { Write-Host "    $($_.Exception.Message)" -ForegroundColor Red }
    }
} else {
    if (-not @($cur.vnetRules).Count) { throw "REFUSED: '$srv' has NO virtual network rule -- removing its firewall rules would cut the environment off its own database. Run the hosting step (sqlaccess) first." }
    foreach ($r in @('AllowSetupHost', 'AllowAzureServices')) {
        # SETUP-GAVE-IT-1: only the rule setup wrote on this computer is removed; one that was there before, or that cannot be told apart, stays
        $ruleNow = $(if ($r -eq 'AllowSetupHost' -and $cur.firewallRules -contains $r) { "$((Get-PimArmSqlFirewallRule -SubscriptionId $S -ResourceGroup $ResourceGroup -Server $srv -Name $r).properties.startIpAddress)".Trim() } else { '' })
        if ($ruleNow -and -not (Test-PimSetupHostRuleOurs -SubscriptionId $S -Server $srv -Ip $ruleNow)) {
            $kept = $ruleNow
            Write-Host "    'AllowSetupHost' ($ruleNow) on $srv was not written by setup on this computer -- it stays. If nobody uses it: Azure portal > SQL servers > $srv > Networking > Firewall rules, delete it." -ForegroundColor Yellow
            continue
        }
        if ($cur.firewallRules -contains $r -and $PSCmdlet.ShouldProcess("$srv/$r", 'delete firewall rule')) {
            # the rule setup itself opened (the hosting step of a new build) -- both rows in PIM's audit log first
            if ($ruleNow -and -not $AuditRowsWritten) {
                . (Join-Path $PSScriptRoot '_PimSqlAdminGroup.ps1')
                $noDb = $(if ($UseSignedInAccount -or ("$ClientId".Trim() -and "$CertThumbprint".Trim())) { '' } else { 'no sign-in for the database was given' })
                [void](Write-PimSetupHostRuleAudit -Server $srv -Ip $ruleNow -Actor "setup:$(if ("$ClientId".Trim()) { "$ClientId".Trim() } else { "$($global:PIM_SetupActor)".Trim() })" -NoDatabase $noDb -SqlServerFqdn "$srv.database.windows.net" `
                           -SqlDatabase $SqlDatabase -TenantId $TenantId -SignedIn:$UseSignedInAccount -ClientId $ClientId -CertThumbprint $CertThumbprint -Writer $AuditWriter)
            }
            try { [void](Remove-PimArmSqlFirewallRule -SubscriptionId $S -ResourceGroup $ResourceGroup -Server $srv -Name $r) }
            catch { Write-Host "    $($_.Exception.Message)" -ForegroundColor Red }
            # read as gone: setup's note goes too
            if ($ruleNow) { try { if (-not (Get-PimArmSqlFirewallRule -SubscriptionId $S -ResourceGroup $ResourceGroup -Server $srv -Name $r)) { [void](Set-PimSetupHostRuleNote -SubscriptionId $S -Server $srv) } } catch { Write-Verbose "AllowSetupHost not read after the removal: $($_.Exception.Message)" } }
        }
    }
}
$after = & $readState
$judge = $after.Clone(); if ($kept) { $judge.firewallRules = @($after.firewallRules | Where-Object { $_ -ne 'AllowSetupHost' }) }
$v = Test-PimSqlBuildWindowState -State $judge -Want 'Closed'
Note "read back: publicNetworkAccess=$($after.publicNetworkAccess) firewall=[$($after.firewallRules -join ', ')] vnetRules=[$($after.vnetRules -join ', ')]"
if (-not $v.ok) { throw "build window did NOT close: $($v.reasons -join '; ')" }
if ($kept) { Write-Host "    setup's own window is closed; the firewall rule 'AllowSetupHost' ($kept), which setup did not write, is still there" -ForegroundColor Yellow }
else { Write-Host "    CLOSED: $($v.summary)" -ForegroundColor Green }
