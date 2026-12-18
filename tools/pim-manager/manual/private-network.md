# Private network install

What a private install needs from your network: the hosts your firewall must allow without TLS inspection, and DNS.
The same list is printed by the installer before it creates anything, and shown on **Get Started** under
**No TLS inspection on the firewall (private network)** while the install runs on a private network.

## No TLS inspection

Your firewall must allow these hosts outbound and must NOT decrypt (inspect) their TLS traffic -- with TLS inspection
on, the image build and the updates fail without a clear reason.

From the build pool subnet (the private endpoints subnet): login.microsoftonline.com, login.windows.net, *.identity.azure.net, *.vault.azure.net, *.blob.core.windows.net, *.queue.core.windows.net, *.table.core.windows.net, *.servicebus.windows.net, *.monitor.azure.com, *.ods.opinsights.azure.com, *.oms.opinsights.azure.com, AzureMonitor service tag (port 12000), mcr.microsoft.com, *.data.mcr.microsoft.com, *.azurecr.io, api.nuget.org, archive.ubuntu.com (port 80), security.ubuntu.com (port 80).

From the Container Apps subnet: login.microsoftonline.com, login.windows.net, management.azure.com, graph.microsoft.com, *.vault.azure.net, *.blob.core.windows.net, invardia.com, outlook.office365.com (only with the mail sender), api.securitycenter.microsoft.com (only with the Microsoft Defender connector), api.powerbi.com (only with the Power BI connector).

DNS: both subnets must resolve these names (Azure DNS 168.63.129.16, or your DNS servers forwarding to it).

## When your company's CA certificate is set up

Your company's CA certificate is set up in PIM Manager, so your firewall may inspect PIM's own traffic. These hosts must still be allowed outbound and must NOT be decrypted (inspected): Azure platform traffic (image pulls and builds) and Microsoft sign-in.

`From the build pool subnet (the private endpoints subnet): login.microsoftonline.com, login.windows.net, mcr.microsoft.com, *.data.mcr.microsoft.com, <registry>.azurecr.io, <registry>.<region>.data.azurecr.io, api.nuget.org, AzureKeyVault service tag, Storage service tag, EventHub service tag, AzureActiveDirectory service tag, AzureMonitor service tag, AzureMonitor service tag (port 12000).`

`From the Container Apps subnet: login.microsoftonline.com, login.windows.net, mcr.microsoft.com, *.data.mcr.microsoft.com, <registry>.azurecr.io, <registry>.<region>.data.azurecr.io.`

Every other PIM host must still be allowed outbound (it may be inspected), as listed under No TLS inspection above.

The CA certificate is shown, read-only, under **Support > About > Customer CA certificate**.

PIM Manager accepts a root CA certificate with a 1024-bit RSA key (with a warning; 2048 bits or more is recommended), but other tools that use OpenSSL directly may still refuse a 1024-bit root.
