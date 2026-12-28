<#
.SYNOPSIS
    The installer's last step: the PIM Manager's sign-in app offers its own API scope, and holds the consent to it.

.DESCRIPTION
    Loaded by Start-PimManagerInstall.ps1 (inlined into both published copies by Build-PimSupportScripts). It runs AFTER the
    release's installer ended well, with the same sign-in, for the ONE Manager this run installed:

      1. SCOPE     the sign-in app registration exposes api://<its own id> with the delegated scope 'user_impersonation' (the
                   sign-in asks for it). Not there -> added; everything already on the registration is kept.
      2. CONSENT   the app's service principal holds ONE tenant-wide delegated grant to ITSELF, scope 'user_impersonation'.
                   Microsoft renews the sign-in silently only with it. Not there -> made. Nothing wider, never to another API.
                   Microsoft can answer HTTP 500 for hours when this consent was deleted once; the SAME scope with a space in front
                   is accepted then (measured 2026-12-24). It is tried only after a 5xx on the plain text, never after a refusal.
    Both are read back. Idempotent: a second run changes nothing. When a part cannot be made it says so in one plain sentence.
    The HTTP calls are passed in (-Graph / -Arm), so the logic is tested without a tenant.
#>

#Requires -Version 5.1

function Complete-PimInstallSignIn {
    <#
      -Arm   { param($Method, $Path) }          -> the parsed answer (Path carries its api-version)
      -Graph { param($Method, $Path, $Body) }   -> the parsed answer of Microsoft Graph beta (Path from '/')
      @{ ok; changed[]; reason; appId; canSignIn; manual }. Never throws. canSignIn = the app exposes its scope, so people can sign in
      and only the renewal is missing. manual = the way out by hand in Microsoft Entra ('' when this is not about the consent).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph,
          [Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup = '', [int[]]$WaitSeconds = @(0, 5, 20, 40), [scriptblock]$Sleep)
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $scopeName = 'user_impersonation'
    $changed = New-Object System.Collections.Generic.List[string]
    $appId = ''; $canSignIn = $false; $manual = ''
    $stop = { param($why) @{ ok = $false; changed = @($changed.ToArray()); reason = "$why"; appId = $appId; canSignIn = $canSignIn; manual = $manual } }
    # A line on the screen at least every minute while this step waits: here between two tries, and inside one request (the REST
    # helper waits up to a minute on its own when Microsoft answers 5xx; it finds THIS function, which says so and then lets it wait).
    $clock = @{ line = [datetime]::MinValue }
    $say = { param($Text) Write-Host "    $Text" -ForegroundColor DarkGray; $clock.line = [datetime]::UtcNow }
    $restWait = Get-Command Wait-PimRestBackoff -CommandType Function -ErrorAction SilentlyContinue
    if ($restWait) { $restWait = $restWait.ScriptBlock }
    function Wait-PimRestBackoff {
        param([int]$Seconds, [string]$What = 'a backoff')
        while ($Seconds -gt 0) {
            $part = [Math]::Min($Seconds, 45)
            if (([datetime]::UtcNow - $clock.line).TotalSeconds + $part -gt 50) { & $say 'Microsoft Entra has not accepted the change yet; waiting and trying again' }
            if ($restWait) { & $restWait -Seconds $part -What $What } else { & $Sleep $part }
            $Seconds -= $part
        }
    }
    $guid = '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
    # One write, tried again with a NEW request each time (Microsoft answers a write with HTTP 429 / 5xx now and then), and read
    # back after every try: a write whose answer was lost counts when it is there. $true = read back; else the last refusal (text).
    $writeUntil = {
        param([scriptblock]$Write, [scriptblock]$IsThere, [scriptblock]$After5xx)
        $last = 'not read back'
        # a read-back that fails is 'not there yet' (the next try reads again), never the end of the tries
        $there = { try { [bool](& $IsThere) } catch { $false } }
        $try = 0
        foreach ($w in $WaitSeconds) {
            $try++
            if ($w) { & $say "not done yet; trying again in $w seconds (try $try of $($WaitSeconds.Count))"; & $Sleep $w; if (& $there) { return $true } }
            try { [void](& $Write); $last = 'written, but not read back' } catch { $last = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
            if (& $there) { return $true }
            if ($After5xx -and $last -match '\bHTTP 5\d\d\b') {
                & $say 'Microsoft Entra answered with an error of its own; trying the same consent written in another way'
                try { [void](& $After5xx); $last = 'written, but not read back' } catch { $last = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
                if (& $there) { return $true }
            }
        }
        return $last
    }
    try {
        # ---- the one Manager of this installation, and the app its sign-in uses
        # one exact resource: the resource group given, else the installer's default. Never picked from a list.
        $rg = $(if ("$ResourceGroup".Trim()) { "$ResourceGroup".Trim() } else { 'rg-pim' })
        $auth = $null
        try { $auth = & $Arm 'GET' "/subscriptions/$SubscriptionId/resourceGroups/$rg/providers/Microsoft.App/containerApps/ca-pim-manager/authConfigs/current?api-version=2025-01-01" }
        catch { return (& $stop "the PIM Manager in the resource group '$rg' could not be read ($((("$($_.Exception.Message)" -split "`n")[0]).Trim())); if it is in another one, name it with -ResourceGroup") }
        $appId = "$($auth.properties.identityProviders.azureActiveDirectory.registration.clientId)".Trim()
        if ($appId -notmatch $guid) { return (& $stop 'the sign-in app of the PIM Manager could not be read from its settings') }

        # ---- 1. the app exposes its own scope
        $uri = "api://$appId"
        $readApp = { & $Graph 'GET' "/applications(appId='$appId')?`$select=id,appId,identifierUris,api" $null }
        $has = { param($a) [bool]($a -and @($a.identifierUris) -contains $uri -and @(@($a.api.oauth2PermissionScopes) | Where-Object { $_ -and "$($_.value)" -eq $scopeName -and $_.isEnabled -eq $true }).Count) }
        $app = & $readApp
        if (-not $app -or "$($app.id)" -notmatch $guid) { return (& $stop 'the sign-in app registration could not be read') }
        if (-not (& $has $app)) {
            $uris = @(@($app.identifierUris) | Where-Object { "$_".Trim() }); if ($uris -notcontains $uri) { $uris += $uri }
            $scopes = @(@($app.api.oauth2PermissionScopes) | Where-Object { $_ })
            $mine = @($scopes | Where-Object { "$($_.value)" -eq $scopeName })
            if ($mine.Count) { foreach ($m in $mine) { $m.isEnabled = $true } }
            else {
                $scopes += [pscustomobject][ordered]@{ id = [guid]::NewGuid().ToString(); value = $scopeName; type = 'User'; isEnabled = $true
                    adminConsentDisplayName = 'Sign in to PIM Manager'; adminConsentDescription = 'Lets the signed-in person use the PIM Manager, within that person''s PIM Manager role.'
                    userConsentDisplayName = 'Sign in to PIM Manager'; userConsentDescription = 'Lets you use the PIM Manager, within your PIM Manager role.' }
            }
            $done = & $writeUntil { & $Graph 'PATCH' "/applications/$($app.id)" @{ identifierUris = @($uris); api = @{ oauth2PermissionScopes = @($scopes) } } } { & $has (& $readApp) }
            if ($done -isnot [bool]) { return (& $stop "the sign-in permission could not be added ($done)") }
            $changed.Add('scope')
        }
        $canSignIn = $true   # the sign-in finds the permission it asks for; what can still be missing is the silent renewal
        $manual = ("What an administrator can do by hand: open the Microsoft Entra admin center (https://entra.microsoft.com) > App registrations > All applications, find the app with the application (client) ID $appId, and open API permissions. " +
                   "If $scopeName of this same app is not in the list, choose Add a permission > APIs my organization uses, find the app by the same ID, select $scopeName and add it. Then press 'Grant admin consent'. This needs a Global Administrator or Privileged Role Administrator.")

        # ---- 2. the app's consent to itself, exactly this scope
        $sp = & $Graph 'GET' "/servicePrincipals(appId='$appId')?`$select=id,appId" $null
        $spId = "$($sp.id)".Trim()
        if ($spId -notmatch $guid) { return (& $stop 'the sign-in app has no enterprise application in this tenant') }
        $readOwn = {
            # an answer without a list is 'not read', never 'none'
            $all = @(); $next = "/servicePrincipals/$spId/oauth2PermissionGrants"
            foreach ($page in 1..200) {
                $r = & $Graph 'GET' $next $null
                if ($null -eq $r -or -not $r.PSObject.Properties['value']) { throw 'the consents could not be read' }
                $all += @(@($r.value) | Where-Object { $_ -and "$($_.resourceId)" -eq $spId -and "$($_.consentType)" -eq 'AllPrincipals' -and "$($_.clientId)" -in '', $spId })
                $next = $(if ($r.PSObject.Properties['@odata.nextLink']) { "$($r.'@odata.nextLink')" -replace '^https://graph\.microsoft\.com/(beta|v1\.0)', '' } else { '' })
                if (-not $next) { break }
            }
            $all
        }
        $covers = { param($g) [bool](@($g | Where-Object { @("$($_.scope)" -split '\s+') -contains $scopeName }).Count) }
        $own = @(& $readOwn)
        if (-not (& $covers $own)) {
            # -Front ' ' = the same scope text with a space in front; every reader here splits on spaces, so both forms read the same
            $write = {
                param([string]$Front = '')
                # planned from a fresh read: an earlier try may have made it, or somebody else
                $now = @(& $readOwn)
                if (& $covers $now) { return }
                if ($now.Count) { & $Graph PATCH "/oauth2PermissionGrants/$($now[0].id)" @{ scope = $Front + ("$($now[0].scope) $scopeName").Trim() } }
                else {
                    & $Graph POST "/oauth2PermissionGrants" @{ clientId = $spId; consentType = "AllPrincipals"; resourceId = $spId; scope = "$Front$scopeName"
                        startTime = [datetime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"); expiryTime = "2299-12-31T00:00:00Z" }
                }
            }
            $done = & $writeUntil $write { & $covers @(& $readOwn) } { & $write ' ' }
            if ($done -isnot [bool]) { return (& $stop "the consent could not be made ($done)") }
            $changed.Add("consent")
        }
        return @{ ok = $true; changed = @($changed.ToArray()); reason = ''; appId = $appId; canSignIn = $true; manual = '' }
    } catch { return (& $stop (("$($_.Exception.Message)" -split "`n")[0]).Trim()) }
}

function Invoke-PimInstallSignInFinish {
    <# The live run: the release's own REST helpers (loaded in this function's scope only), the identity this window already uses. #>
    param([Parameter(Mandatory)][string]$Tree, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup = '')
    try {
        . (Join-Path $Tree 'engine/_shared/PIM-Rest.ps1')       # loaded HERE: Connect-PimSetupRest would load it into its own scope only
        . (Join-Path $Tree 'engine/_shared/PIM-ArmSetup.ps1')
        . (Join-Path $Tree 'tools/setup/_PimSignedIn.ps1')      # who runs this: the person (or the open Support session), never this machine's own identity
        $who = Get-PimSignedInIdentity -TenantId $TenantId -SubscriptionId $SubscriptionId
        if (-not $who.ok) { throw "$($who.reason)" }
        [void](Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId)
        $arm = { param($m, $p) Invoke-PimSetupArm -Method $m -Path $p -ApiVersion '2025-01-01' }
        $graph = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimSetupGraph -Method $m -Path $p -Body $b -Beta } else { Invoke-PimSetupGraph -Method $m -Path $p -Beta } }
        return (Complete-PimInstallSignIn -Arm $arm -Graph $graph -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup)
    } catch { return @{ ok = $false; changed = @(); reason = (("$($_.Exception.Message)" -split "`n")[0]).Trim(); appId = '' } }
}
