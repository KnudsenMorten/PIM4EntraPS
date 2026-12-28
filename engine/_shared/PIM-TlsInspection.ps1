<#
.SYNOPSIS
    PRIVATE-NO-TLS-INSPECT-1 (framework, owner 2026-12-07: "it is due to tls inspection, tell pim + invardia the cause").
    A private install behind a customer firewall that decrypts outbound HTTPS fails with no Azure reason: the registry's
    build pool sits "Creating" and ends "Deployment failed", and a pull reads "Get https://mcr.microsoft.com/v2/: EOF".

.DESCRIPTION
    ONE source for:
      1. the hosts that must be allowed outbound AND exempt from TLS inspection, per source subnet (the build pool subnet =
         the private endpoints subnet the registry's agent pool runs in; the Container Apps subnet = the apps, the engine,
         the updater). Printed by Install-PimManager -PrivateNetwork BEFORE anything is created, written in the network
         hand-off and in the private-install docs. Every host is one the install reaches:
           build pool   the agent pool's own needs (Microsoft's list for a dedicated agent pool: sign-in, managed identity,
                        Key Vault, storage blob / queue / table, Event Hubs / Service Bus, Azure Monitor incl. port 12000),
                        the base image (mcr.microsoft.com + its data endpoints, tools/pim-manager/Dockerfile FROM), the
                        NuGet restore of the pinned driver packages (api.nuget.org, Dockerfile stages sqldriver / pdflib),
                        the apt upgrade of the image (archive / security.ubuntu.com, plain HTTP on port 80), the push to
                        the install's registry (*.azurecr.io)
           apps         sign-in (login.microsoftonline.com / login.windows.net), Azure Resource Manager, Microsoft Graph,
                        Key Vault, blob storage (as-built report), invardia.com (licence, updates, heartbeat), and only
                        when used: outlook.office365.com (mail sender), Microsoft Defender and Power BI
                        (the workload connectors)
      2. the in-network verdict (framework point 2): an EOF or a reset in a TLS handshake, or a certificate that is not from
         a public certificate authority, is reported as "your firewall inspects or drops TLS to <host> - exempt these
         hosts" with the source subnet -- never only "failed, run again". Used where PIM's OWN code makes the call: the
         updater's outcome (it runs inside the Container Apps subnet; a failed image build names the pool subnet), and
         the Manager's connectivity check.
    PURE apart from Invoke-PimTlsHandshakeProbe (one TCP connect + TLS handshake, nothing sent) and the ARM reads of
    Resolve-PimTlsSourceSubnetLabel (through a seam). PS 5.1 + 7, no modules, ASCII only.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimNoTlsInspectionHosts {
    <#
      PURE, LITERAL (child-scope safe). Every host per source subnet: @{ subnet = pool | apps; host; port; when; probe }.
      when = '' (always) or the feature that needs it; probe = a concrete name the line-of-sight check may open (no wildcard).
    #>
    return @(
        [ordered]@{ subnet = 'pool'; host = 'login.microsoftonline.com';     port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'login.windows.net';             port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.identity.azure.net';          port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.vault.azure.net';             port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.blob.core.windows.net';       port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.queue.core.windows.net';      port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.table.core.windows.net';      port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.servicebus.windows.net';      port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.monitor.azure.com';           port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.ods.opinsights.azure.com';    port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.oms.opinsights.azure.com';    port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'AzureMonitor service tag';     port = '12000'; when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'mcr.microsoft.com';             port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.data.mcr.microsoft.com';      port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.azurecr.io';                  port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'api.nuget.org';                 port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'archive.ubuntu.com';            port = '80';    when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'security.ubuntu.com';           port = '80';    when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = 'login.microsoftonline.com';     port = '443';   when = ''; probe = $true }
        [ordered]@{ subnet = 'apps'; host = 'login.windows.net';             port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = 'management.azure.com';          port = '443';   when = ''; probe = $true }
        [ordered]@{ subnet = 'apps'; host = 'graph.microsoft.com';           port = '443';   when = ''; probe = $true }
        [ordered]@{ subnet = 'apps'; host = '*.vault.azure.net';             port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = '*.blob.core.windows.net';       port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = 'invardia.com';                  port = '443';   when = ''; probe = $true }
        [ordered]@{ subnet = 'apps'; host = 'outlook.office365.com';         port = '443';   when = 'the mail sender'; probe = $false }
        [ordered]@{ subnet = 'apps'; host = 'api.securitycenter.microsoft.com'; port = '443'; when = 'the Microsoft Defender connector'; probe = $false }
        [ordered]@{ subnet = 'apps'; host = 'api.powerbi.com';               port = '443';   when = 'the Power BI connector'; probe = $false }
    )
}

function Get-PimNoDecryptHosts {
    <#
      PURE, LITERAL. CUSTOMER-TRUST-LAYER-1 point 8 (framework v1): with the customer CA layer ON, PIM's own calls trust the
      customer's CA, so only Azure platform traffic stays on the short NO-DECRYPT list: the image pulls (mcr + its data
      endpoints, the install's registry + its regional data endpoint), the registry build (api.nuget.org), the build pool's
      documented service tags (AzureKeyVault / Storage / EventHub / AzureActiveDirectory / AzureMonitor on 443, AzureMonitor on
      12000) and Entra sign-in (login.*). Same shape as Get-PimNoTlsInspectionHosts.
    #>
    return @(
        [ordered]@{ subnet = 'pool'; host = 'login.microsoftonline.com';            port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'login.windows.net';                    port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'mcr.microsoft.com';                    port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '*.data.mcr.microsoft.com';             port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '<registry>.azurecr.io';                port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = '<registry>.<region>.data.azurecr.io';  port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'api.nuget.org';                        port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'AzureKeyVault service tag';            port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'Storage service tag';                  port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'EventHub service tag';                 port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'AzureActiveDirectory service tag';     port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'AzureMonitor service tag';             port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'pool'; host = 'AzureMonitor service tag';             port = '12000'; when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = 'login.microsoftonline.com';            port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = 'login.windows.net';                    port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = 'mcr.microsoft.com';                    port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = '*.data.mcr.microsoft.com';             port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = '<registry>.azurecr.io';                port = '443';   when = ''; probe = $false }
        [ordered]@{ subnet = 'apps'; host = '<registry>.<region>.data.azurecr.io';  port = '443';   when = ''; probe = $false }
    )
}

function Get-PimNoTlsInspectionSubnetText {
    <#
      PURE. One subnet's hosts as one plain line part: "a, b, c (port 80), d (only with the mail sender)". -CustomerTrust (the
      customer CA layer is ON, CUSTOMER-TRUST-LAYER-1 point 8): the short no-decrypt list instead of the full one.
    #>
    param([Parameter(Mandatory)][ValidateSet('pool', 'apps')][string]$Subnet, [bool]$CustomerTrust = $false)
    $list = if ($CustomerTrust) { @(Get-PimNoDecryptHosts) } else { @(Get-PimNoTlsInspectionHosts) }
    $parts = foreach ($h in @($list | Where-Object { $_.subnet -eq $Subnet })) {
        $t = "$($h.host)"
        if ("$($h.port)" -ne '443') { $t += " (port $($h.port))" }
        if ("$($h.when)".Trim()) { $t += " (only with $($h.when))" }
        $t
    }
    return (@($parts) -join ', ')
}

function Get-PimNoTlsInspectionLines {
    <#
      PURE. The prerequisite, per source subnet, as the lines a person reads (Install-PimManager -PrivateNetwork before
      anything is created, the network hand-off, the docs). -PoolSubnet / -AppsSubnet = the subnet's label, e.g.
      "pim-endpoints (10.220.2.0/26)".
    #>
    param([AllowEmptyString()][string]$PoolSubnet = '', [AllowEmptyString()][string]$AppsSubnet = '', [bool]$CustomerTrust = $false)
    $pl = if ("$PoolSubnet".Trim()) { "the build pool subnet $("$PoolSubnet".Trim())" } else { 'the build pool subnet (the private endpoints subnet)' }
    $al = if ("$AppsSubnet".Trim()) { "the Container Apps subnet $("$AppsSubnet".Trim())" } else { 'the Container Apps subnet' }
    if ($CustomerTrust) {
        # CUSTOMER-TRUST-LAYER-1 point 8: the layer is ON -- PIM's own calls trust the customer's CA; only Azure platform traffic stays exempt
        return @(
            'Your company''s CA certificate is set up in PIM Manager, so your firewall may inspect PIM''s own traffic. These hosts must still be allowed outbound and must NOT be decrypted (inspected): Azure platform traffic (image pulls and builds) and Microsoft sign-in.'
            "From $($pl): $(Get-PimNoTlsInspectionSubnetText -Subnet pool -CustomerTrust $true)."
            "From $($al): $(Get-PimNoTlsInspectionSubnetText -Subnet apps -CustomerTrust $true)."
            "Every other PIM host must still be allowed outbound (it may be inspected): from $($pl): $(Get-PimNoTlsInspectionSubnetText -Subnet pool); from $($al): $(Get-PimNoTlsInspectionSubnetText -Subnet apps)."
            'DNS: both subnets must resolve these names (Azure DNS 168.63.129.16, or your DNS servers forwarding to it).'
        )
    }
    return @(
        'No TLS inspection: your firewall must allow these hosts outbound and must NOT decrypt (inspect) their TLS traffic -- with TLS inspection on, the image build and the updates fail without a clear reason.'
        "From $($pl): $(Get-PimNoTlsInspectionSubnetText -Subnet pool)."
        "From $($al): $(Get-PimNoTlsInspectionSubnetText -Subnet apps)."
        'DNS: both subnets must resolve these names (Azure DNS 168.63.129.16, or your DNS servers forwarding to it).'
    )
}

function Get-PimNoTlsStepView {
    <#
      PURE. PRIVATE-NO-TLS-HOSTLIST-SURFACES (3.1.88, Invardia audit 86eb2aef; design + text approved by Invardia 2026-12-11):
      the Get Started step "No TLS inspection on the firewall (private network)" from the updater's STORED facts
      (pim.Settings 'UpdateState'.setupFacts: privateNetwork, tlsApplianceRoute, tlsPoolState, checkedUtc) -- the same rule as
      the setupSteps step 'private-no-tls-inspection' (PIM-SetupSteps.ps1). Returns @{ shown; state; note; lines; checkedUtc }:
        shown  = $true ONLY on a private install (privateNetwork = true); a public or unknown install never shows the step
        state  = 'done' (the build pool reached Succeeded through the appliance, or no default route through an appliance)
                 | 'attention' (an appliance route, the pool not Succeeded yet) | 'unknown' (not checked yet: grey, never green)
        lines  = the installer's own host lines (Get-PimNoTlsInspectionLines), the generic subnet labels (the Manager does not
                 know the subnet names), the short list when the customer CA layer is on (-CustomerTrust)
    #>
    param([AllowNull()][object]$SetupFacts, [bool]$CustomerTrust = $false)
    $get = { param($n) if ($null -eq $SetupFacts) { return $null }; if ($SetupFacts -is [System.Collections.IDictionary]) { if ($SetupFacts.Contains($n)) { return $SetupFacts[$n] }; return $null }; $p = $SetupFacts.PSObject.Properties[$n]; if ($p) { return $p.Value }; return $null }
    $bool = { param($v) if ($v -is [bool]) { return $v }; $s = "$v".Trim().ToLowerInvariant(); if ($s -eq 'true') { return $true }; if ($s -eq 'false') { return $false }; return $null }
    $pn = & $bool (& $get 'privateNetwork')
    $res = @{ shown = ($pn -eq $true); state = 'unknown'; note = ''; lines = @(); checkedUtc = "$(& $get 'checkedUtc')" }
    if ($pn -ne $true) { return $res }
    $res.lines = @(Get-PimNoTlsInspectionLines -CustomerTrust $CustomerTrust)
    $tr = & $bool (& $get 'tlsApplianceRoute')
    $tp = "$(& $get 'tlsPoolState')".Trim()
    if ($tr -eq $false) { $res.state = 'done'; $res.note = 'no outbound route goes through a firewall appliance' }
    elseif ($tr -eq $true -and $tp -eq 'Succeeded') { $res.state = 'done'; $res.note = 'outbound goes through a firewall appliance, and the image build succeeded through it' }
    elseif ($tr -eq $true) { $res.state = 'attention'; $res.note = 'An outbound route goes through a firewall appliance and the image build has not succeeded through it yet - check that the appliance does not decrypt TLS to the hosts below.' }
    else { $res.state = 'unknown'; $res.note = 'not checked yet' }
    return $res
}

function Get-PimTlsInspectionHostFromText {
    <# PURE. The host an error text names: the first https://<host> (or http://), '' when none. #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $m = [regex]::Match("$Text", '(?i)\bhttps?://([a-z0-9][a-z0-9.-]*[a-z0-9])')
    if ($m.Success) { return $m.Groups[1].Value.ToLowerInvariant() }
    return ''
}

function Test-PimTlsInspectionError {
    <#
      PURE. Does an error text show a firewall that inspects or drops TLS (framework point 2)? @{ tls; kind; host }.
        untrusted-cert  a certificate that does not chain to a trusted public certificate authority (the inspecting
                        firewall's own CA): "certificate signed by unknown authority", UntrustedRoot / PartialChain,
                        "remote certificate is invalid", "self signed certificate in certificate chain", ...
        eof / reset     an EOF or a reset IN A TLS CALL: the text also names TLS / SSL / the handshake or an https address
                        ("Get https://mcr.microsoft.com/v2/: EOF", "The SSL connection could not be established ...
                        Received an unexpected EOF", "connection reset by peer" on an https call)
      NOT tls: an empty text; a timeout; an HTTP status answer (401, 403, 404, 5xx); a reset with no TLS / https in sight.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $t = "$Text"
    $no = @{ tls = $false; kind = ''; host = '' }
    if (-not $t.Trim()) { return $no }
    $h = Get-PimTlsInspectionHostFromText -Text $t
    if ($t -match '(?i)certificate signed by unknown authority|UntrustedRoot|PartialChain|remote certificate is invalid|RemoteCertificateChainErrors|self[- ]signed certificate in (the )?certificate chain|unable to get local issuer certificate|SSL certificate problem|x509: certificate') {
        return @{ tls = $true; kind = 'untrusted-cert'; host = $h }
    }
    $tlsCtx = ($t -match '(?i)\bTLS\b|\bSSL\b|handshake|https://')
    if (-not $tlsCtx) { return $no }
    if ($t -match '(?i)unexpected EOF|:\s*EOF\b|\bEOF\b[^\r\n]{0,30}transport|0 bytes from the transport stream|response ended prematurely') { return @{ tls = $true; kind = 'eof'; host = $h } }
    if ($t -match '(?i)connection reset|forcibly closed by the remote host|ECONNRESET') { return @{ tls = $true; kind = 'reset'; host = $h } }
    return $no
}

function Get-PimTlsInspectionMessage {
    <#
      PURE. The framework point 2 sentence: "your firewall inspects or drops TLS to <host> - exempt these hosts" + the
      source subnet + that subnet's hosts. -Subnet pool | apps; -SubnetLabel e.g. "pim-endpoints (10.220.2.0/26)" ('' =
      named by its role only).
    #>
    param([AllowEmptyString()][string]$HostName = '', [Parameter(Mandatory)][ValidateSet('pool', 'apps')][string]$Subnet, [AllowEmptyString()][string]$SubnetLabel = '',
          # CUSTOMER-TRUST-LAYER-1 point 8: the customer CA layer is ON -- still TLS inspection named as the cause, the CA check
          # named first, and the short no-decrypt list
          [bool]$CustomerTrust = $false)
    $hn = if ("$HostName".Trim()) { "$HostName".Trim() } else { 'an Azure host' }
    $role = if ($Subnet -eq 'pool') { 'the build pool subnet' } else { 'the Container Apps subnet' }
    $src = if ("$SubnetLabel".Trim()) { "$role $("$SubnetLabel".Trim())" } else { $role }
    if ($CustomerTrust) {
        return "your firewall inspects or drops TLS to $hn - check that the CA certificate PIM Manager trusts (Support > About) is the one your firewall signs with, and exempt these hosts from TLS inspection for traffic from $($src): $(Get-PimNoTlsInspectionSubnetText -Subnet $Subnet -CustomerTrust $true)"
    }
    return "your firewall inspects or drops TLS to $hn - exempt these hosts from TLS inspection for traffic from $($src): $(Get-PimNoTlsInspectionSubnetText -Subnet $Subnet)"
}

function Get-PimTlsBuildPoolHint {
    <#
      PURE. The first thing to check when the registry's build pool ends not Succeeded in a private install: Azure gives no
      reason when a firewall opens the traffic, so every such failure names TLS inspection, the source subnet and its hosts.
        -ApplianceRoute $true   the subnet's 0.0.0.0/0 goes to a firewall appliance: the point 2 sentence
        otherwise               the firewall is not known (a gateway, a proxy, no route table): worded as something to check,
                                never as a fact
      Only for a pool that has already failed. The updater's note (Get-PimTlsInspectionNote) does not use it: that one stays
      silent for an error that does not show TLS inspection (401, 403, a timeout).
    #>
    param([bool]$ApplianceRoute = $false, [AllowEmptyString()][string]$SubnetLabel = '')
    if ($ApplianceRoute) {
        return 'First check TLS inspection: ' + (Get-PimTlsInspectionMessage -HostName 'the build pool''s hosts' -Subnet 'pool' -SubnetLabel $SubnetLabel) + '.'
    }
    $src = if ("$SubnetLabel".Trim()) { "the build pool subnet $("$SubnetLabel".Trim())" } else { 'the build pool subnet' }
    return "First check TLS inspection: if a firewall or proxy in your network inspects (decrypts) the traffic from $src, the build pool fails without a clear reason. Check that these hosts are allowed outbound from that subnet and are exempt from TLS inspection: $(Get-PimNoTlsInspectionSubnetText -Subnet 'pool')."
}

function Test-PimTlsPublicIssuer {
    <#
      PURE. Is -RootSubject (the subject of the chain's root certificate) a public certificate authority the Azure, Microsoft
      and invardia.com endpoints are issued under? A firewall that inspects TLS re-signs with its own CA, whose name is none
      of these. '' = not known -> $true (never a guessed finding).
    #>
    param([AllowEmptyString()][AllowNull()][string]$RootSubject)
    $s = "$RootSubject".Trim()
    if (-not $s) { return $true }
    return [bool]($s -match '(?i)DigiCert|Microsoft|Baltimore CyberTrust|GlobalSign|ISRG|Let''s Encrypt|Sectigo|USERTrust|Comodo|Amazon|Starfield|Go Daddy|GoDaddy|Entrust|Google Trust Services|GTS Root|Certum|IdenTrust|QuoVadis|SSL\.com|Buypass|Actalis|HARICA|T-TeleSec|D-TRUST')
}

function Get-PimTlsProbeVerdict {
    <#
      PURE. One line-of-sight probe result -> @{ ok; kind; host; reason }. -Probe = @{ tcp; handshake; error; chainOk;
      rootSubject } (Invoke-PimTlsHandshakeProbe's shape). kind: '' (ok) | blocked (no TCP: the firewall drops it before TLS)
      | eof | reset | untrusted-cert | unexpected-issuer.
    #>
    param([Parameter(Mandatory)][string]$HostName, [AllowNull()][object]$Probe)
    $r = { param($ok, $kind, $why) @{ ok = [bool]$ok; kind = $kind; host = $HostName; reason = $why } }
    if ($null -eq $Probe) { return (& $r $false 'blocked' 'not checked') }
    if (-not $Probe.tcp) { return (& $r $false 'blocked' "no connection to $($HostName):443 ($("$($Probe.error)".Trim()))") }
    if (-not $Probe.handshake) {
        $v = Test-PimTlsInspectionError -Text ("TLS handshake: " + "$($Probe.error)")
        if ($v.tls) { return (& $r $false $v.kind "the TLS handshake with $HostName failed ($("$($Probe.error)".Trim()))") }
        return (& $r $false 'eof' "the TLS handshake with $HostName failed ($("$($Probe.error)".Trim()))")
    }
    if ($Probe.chainOk -eq $false) { return (& $r $false 'untrusted-cert' "$HostName answered with a certificate that does not chain to a trusted public authority (root: $("$($Probe.rootSubject)".Trim()))") }
    if (-not (Test-PimTlsPublicIssuer -RootSubject "$($Probe.rootSubject)")) { return (& $r $false 'unexpected-issuer' "$HostName answered with a certificate issued under '$("$($Probe.rootSubject)".Trim())', not a public certificate authority") }
    return (& $r $true '' "$HostName answered with its own certificate")
}

function Invoke-PimTlsHandshakeProbe {
    <#
      One TCP connect + TLS handshake to -HostName:443 (nothing is sent after the handshake), -TimeoutMs per step.
      Returns @{ tcp; handshake; error; chainOk; rootSubject }. Never throws.
    #>
    param([Parameter(Mandatory)][string]$HostName, [int]$Port = 443, [int]$TimeoutMs = 5000)
    $res = @{ tcp = $false; handshake = $false; error = ''; chainOk = $null; rootSubject = '' }
    $c = $null; $ssl = $null
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $t = $c.BeginConnect($HostName, $Port, $null, $null)
        if (-not $t.AsyncWaitHandle.WaitOne($TimeoutMs) -or -not $c.Connected) { $res.error = "no answer within $([int]($TimeoutMs / 1000)) s"; return $res }
        $res.tcp = $true
        $seen = @{ errors = $null; root = '' }
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] {
            param($sender, $cert, $chain, $errors)
            $seen.errors = $errors
            try { if ($chain -and $chain.ChainElements.Count) { $seen.root = "$($chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Subject)" } } catch { }
            return $true   # read only: the verdict is ours, the connection is closed right after
        }
        $ssl = New-Object System.Net.Security.SslStream($c.GetStream(), $false, $cb)
        $c.ReceiveTimeout = $TimeoutMs; $c.SendTimeout = $TimeoutMs
        $ssl.AuthenticateAsClient($HostName)
        $res.handshake = $true
        $res.chainOk = ($null -eq $seen.errors -or "$($seen.errors)" -eq 'None' -or ([int]$seen.errors -band 4) -eq 0)
        $res.rootSubject = "$($seen.root)"
    } catch {
        $e = $_.Exception; $msg = "$($e.Message)"
        while ($e.InnerException) { $e = $e.InnerException; $msg += " -- $($e.Message)" }
        $res.error = $msg
    } finally {
        try { if ($ssl) { $ssl.Dispose() } } catch { }
        try { if ($c) { $c.Close() } } catch { }
    }
    return $res
}

function Invoke-PimTlsLineOfSight {
    <#
      The line-of-sight check of -Subnet's concrete hosts (probe = $true in the list), from where THIS code runs.
      -Probe { param($HostName) } -> Invoke-PimTlsHandshakeProbe's shape (the test seam). Returns @( verdicts ).
    #>
    param([ValidateSet('pool', 'apps')][string]$Subnet = 'apps', [scriptblock]$Probe)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($h in @(Get-PimNoTlsInspectionHosts | Where-Object { $_.subnet -eq $Subnet -and $_.probe })) {
        $p = $null
        try { $p = if ($Probe) { & $Probe "$($h.host)" } else { Invoke-PimTlsHandshakeProbe -HostName "$($h.host)" } } catch { $p = @{ tcp = $false; error = "$($_.Exception.Message)" } }
        $out.Add((Get-PimTlsProbeVerdict -HostName "$($h.host)" -Probe $p))
    }
    return @($out.ToArray())
}

function Get-PimTlsSubnetLabel {
    <# PURE. An ARM subnet -> "name (prefix)"; '' when not readable. #>
    param([AllowNull()][object]$Subnet)
    if ($null -eq $Subnet) { return '' }
    $n = "$($Subnet.name)".Trim()
    $p = "$($Subnet.properties.addressPrefix)".Trim()
    if (-not $p) { $p = (@($Subnet.properties.addressPrefixes) | Where-Object { "$_".Trim() }) -join ', ' }
    if (-not $n) { return '' }
    if ($p) { return "$n ($p)" }
    return $n
}

function Resolve-PimTlsSourceSubnetLabel {
    <#
      READ ONLY (ARM GET through -Arm { param($Path) } -- the path carries its api-version). The source subnet's label:
        apps  the Manager app -> its Container Apps environment -> infrastructureSubnetId -> the subnet
        pool  the registry's agent pool -PoolName -> virtualNetworkSubnetResourceId -> the subnet
      '' when anything could not be read. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][ValidateSet('pool', 'apps')][string]$Subnet,
          [string]$SubscriptionId = '', [string]$ResourceGroup = '', [string]$ManagerApp = 'ca-pim-manager', [string]$RegistryName = '', [string]$PoolName = '')
    $lbl = ''
    try {
        $snId = ''
        if ($Subnet -eq 'apps') {
            $app = & $Arm "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$ManagerApp`?api-version=2025-01-01"
            $envId = "$($app.properties.managedEnvironmentId)".Trim(); if (-not $envId) { $envId = "$($app.properties.environmentId)".Trim() }
            if ($envId) { $snId = "$((& $Arm "$envId`?api-version=2025-01-01").properties.vnetConfiguration.infrastructureSubnetId)".Trim() }
        } elseif ("$RegistryName".Trim() -and "$PoolName".Trim()) {
            $pool = & $Arm "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.ContainerRegistry/registries/$RegistryName/agentPools/$PoolName`?api-version=2019-06-01-preview"
            $snId = "$($pool.properties.virtualNetworkSubnetResourceId)".Trim()
        }
        if ($snId) { $lbl = Get-PimTlsSubnetLabel -Subnet (& $Arm "$snId`?api-version=2023-09-01") }
        if (-not $lbl -and $snId) { $lbl = ($snId -replace '^.*/', '') }
    } catch { $lbl = '' }
    return $lbl
}

function Get-PimTlsInspectionNote {
    <#
      The framework point 2 note for an error text PIM's own code got, or '' when the text does not show TLS inspection.
        -Subnet          pool | apps; '' = decided here: a failed image BUILD (the text names a build / the registry run, or
                         a build-only host) is the pool subnet when the install has a pool (-HasPool), else apps
        -ResolveSubnet   { param($Subnet) } -> the subnet's label ('' = named by its role)
        -LineOfSight     { param($Subnet) } -> Invoke-PimTlsLineOfSight's verdicts (apps only: the code runs there); the
                         hosts it finds inspected or dropped are named first
      Never throws.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Text, [AllowEmptyString()][string]$Subnet = '', [switch]$HasPool,
          [scriptblock]$ResolveSubnet, [scriptblock]$LineOfSight, [bool]$CustomerTrust = $false)
    $v = Test-PimTlsInspectionError -Text $Text
    if (-not $v.tls) { return '' }
    try {
        $sn = "$Subnet".Trim()
        if (-not $sn) {
            $buildHost = ($v.host -match '(?i)(^|\.)mcr\.microsoft\.com$|data\.mcr\.microsoft\.com$|api\.nuget\.org$|ubuntu\.com$')
            $sn = $(if ($HasPool -and ($buildHost -or "$Text" -match '(?i)\bimage build\b|\bbuild (run|failed)\b|\bacr (build|run)\b|agent pool')) { 'pool' } else { 'apps' })
        }
        $lbl = ''; if ($ResolveSubnet) { try { $lbl = "$(& $ResolveSubnet $sn)".Trim() } catch { $lbl = '' } }
        $hostName = $v.host
        $found = @()
        if ($sn -eq 'apps' -and $LineOfSight) {
            try { $found = @(@(& $LineOfSight $sn) | Where-Object { $_ -and -not $_.ok -and $_.kind -ne 'blocked' } | ForEach-Object { "$($_.host)" }) } catch { $found = @() }
        }
        if ($found.Count) { $hostName = (@($found) -join ', ') }
        return (Get-PimTlsInspectionMessage -HostName $hostName -Subnet $sn -SubnetLabel $lbl -CustomerTrust $CustomerTrust)
    } catch { return (Get-PimTlsInspectionMessage -HostName $v.host -Subnet 'apps' -CustomerTrust $CustomerTrust) }
}

function Get-PimTlsApplianceDefaultRoute {
    <#
      PURE. Does -RouteTable (ARM routeTables object, $null = none) send 0.0.0.0/0 to a firewall appliance (next hop
      VirtualAppliance)? @{ appliance; nextHop }. That is the shape where a TLS-inspecting firewall sees all outbound
      traffic -- the install asks the customer to confirm the exemption.
    #>
    param([AllowNull()][object]$RouteTable)
    $no = @{ appliance = $false; nextHop = '' }
    if ($null -eq $RouteTable) { return $no }
    foreach ($rt in @($RouteTable.properties.routes | Where-Object { $_ })) {
        $p = $rt.properties
        if ("$($p.addressPrefix)".Trim() -eq '0.0.0.0/0' -and "$($p.nextHopType)".Trim() -ieq 'VirtualAppliance') {
            return @{ appliance = $true; nextHop = "$($p.nextHopIpAddress)".Trim() }
        }
    }
    return $no
}
