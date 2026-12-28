#Requires -Version 5.1
<#
  ENV-CAPACITY-1 (2026-12-23): the ONE decision "may this install use, or must it make, its Container Apps environment?".

  Azure keeps an environment it could not make: the resource stays, provisioningState = Failed, with the reason in
  properties.deploymentErrors (measured 2026-12-23: ManagedEnvironmentCapacityHeavyUsageError). A re-run that only asked
  "is it there?" took that one for a working environment and could never finish.

  SETUP ONLY. Dot-sourced by Setup-PimContainers.ps1, Rebuild-PimEnvExternal.ps1, Deploy-PimRfaBroker.ps1 and
  Install-PimManager.ps1. The update job, the engine and the PIM Manager never load it, and Resolve-PimAcaEnvironment
  removes nothing inside a Container Apps workload (Test-PimAcaEnvironmentInWorkload). Needs engine\_shared\PIM-ArmSetup.ps1.
#>

function Test-PimAcaEnvironmentFailed {
    # PURE. Did Azure give up on this environment? Such a one is never "there".
    param([AllowNull()][object]$Environment)
    return ($null -ne $Environment -and "$($Environment.properties.provisioningState)".Trim() -match '^(?i)(Failed|Canceled)$')
}

function Test-PimAcaEnvironmentBusy {
    # PURE. Is Azure still making, changing or deleting it?
    param([AllowNull()][object]$Environment)
    return ($null -ne $Environment -and "$($Environment.properties.provisioningState)".Trim() -match '^(?i)(InProgress|Creating|Updating|Accepted|Provisioning|Waiting|Deleting|Running|ScheduledForDelete|InitializationInProgress|InfrastructureSetupInProgress|InfrastructureSetupComplete)$')
}

function Test-PimAcaEnvironmentInWorkload {
    # Does this process run inside a Container Apps app or job (the update job, the engine, the PIM Manager)?
    foreach ($n in 'CONTAINER_APP_JOB_NAME', 'CONTAINER_APP_JOB_EXECUTION_NAME', 'CONTAINER_APP_NAME') { if ("$([Environment]::GetEnvironmentVariable($n))".Trim()) { return $true } }
    return $false
}

function Get-PimAcaEnvironmentReason {
    # PURE. Azure's own reason on a failed environment, as one line ('' = none given).
    param([AllowNull()][object]$Environment)
    $e = $Environment.properties.deploymentErrors
    if ($null -eq $e) { return '' }
    $t = if ($e -is [string]) { $e } else { try { ConvertTo-Json -InputObject $e -Depth 8 -Compress } catch { "$e" } }
    return ("$t" -replace '\s+', ' ').Trim()
}

function Test-PimAcaCapacityText {
    # PURE. Is this Azure saying "no capacity in this region now"? The codes end in CapacityHeavyUsage(Error); a QUOTA answer is not one.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    return ("$Text" -match '(?i)CapacityHeavyUsage|due to high demand in the (current|selected) region')
}

function Get-PimAcaEnvironmentUse {
    <#
      What points to this environment: the container apps and the jobs, in the whole subscription (an app in another
      resource group can use it). -> names. THROWS when either list cannot be read: "not read" is never "empty".
      -Read: param([string]$Path) -> the entries; default = the setup scripts' own ARM client.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$EnvironmentId, [scriptblock]$Read)
    foreach ($kind in 'containerApps', 'jobs') {
        $path = "/subscriptions/$SubscriptionId/providers/Microsoft.App/$kind"
        $rows = if ($Read) { & $Read $path } else { Invoke-PimSetupArm -Path $path -ApiVersion (Get-PimSetupApiVersion aca) -All }
        foreach ($r in @($rows)) {
            if ($null -eq $r) { continue }
            $on = "$($r.properties.managedEnvironmentId)".Trim(); if (-not $on) { $on = "$($r.properties.environmentId)".Trim() }
            if (-not $on) { throw "Azure did not say which environment $kind '$($r.name)' runs in" }
            if ($on.TrimEnd('/') -ieq $EnvironmentId.TrimEnd('/')) { "$($r.name)" }
        }
    }
}

function Resolve-PimAcaEnvironment {
    <#
      Before an environment is made: what is there under this install's own name?
        nothing                          -> $null (the caller makes it)
        a working one                    -> it, untouched
        still being made/changed/deleted -> waited for (at most -WaitSeconds), then judged
        failed, and it holds nothing     -> removed, waited until it is gone, $null (the caller makes it again)
        failed, but it holds an app or a job / that could not be read / it is on another subnet -> THROWS, nothing removed
      Only the one id built from -SubscriptionId, -ResourceGroup and -Name is ever removed.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][string]$SubnetId, [int]$WaitSeconds = 1800, [int]$PollSeconds = 15)
    $id = Get-PimArmResourceId $SubscriptionId $ResourceGroup 'Microsoft.App/managedEnvironments' $Name
    $label = "the Container Apps environment '$Name' in '$ResourceGroup'"
    $waited = 0
    while ($true) {
        try { $found = Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name }
        catch { throw "$label could not be read ($($_.Exception.Message)) -- nothing was removed or made. Run the same command again." }
        if (-not (Test-PimAcaEnvironmentBusy $found)) { break }
        $state = "$($found.properties.provisioningState)"
        if ($waited -ge $WaitSeconds) { throw "$label is still '$state' in Azure after $([int]($waited / 60)) minutes -- nothing was removed or made. Wait, then run the same command again." }
        if ($waited % 60 -eq 0) { Write-Host "    $label is '$state' in Azure -- waiting ($waited s)" -ForegroundColor DarkGray }
        Start-Sleep -Seconds $PollSeconds; $waited += $PollSeconds
    }
    if ($null -eq $found) { return $null }
    if (-not (Test-PimAcaEnvironmentFailed $found)) { return $found }

    $why = Get-PimAcaEnvironmentReason $found
    $was = "$label was left '$($found.properties.provisioningState)' by Azure$(if ($why) { " ($why)" })"
    if (Test-PimAcaEnvironmentInWorkload) { throw "$was -- an environment is only removed by the setup scripts, never from inside a container. Nothing was removed." }
    # ours = the exact id this install makes, on the subnet this install uses
    $onSubnet = "$($found.properties.vnetConfiguration.infrastructureSubnetId)".Trim()
    if ("$($found.id)".TrimEnd('/') -ine $id -or ($onSubnet -and $onSubnet -ine "$SubnetId".Trim())) { throw "$was, and it could not be confirmed as the one this installation makes (its subnet: $(if ($onSubnet) { $onSubnet } else { 'not given' })) -- nothing was removed. Remove it in the Azure portal if it is not needed, then run the same command again." }
    try { $holds = @(Get-PimAcaEnvironmentUse -SubscriptionId $SubscriptionId -EnvironmentId $id) }
    catch { throw "$was, and what runs in it could not be read ($($_.Exception.Message)) -- nothing was removed. Run the same command again." }
    if ($holds.Count) { throw "$was, but it is not empty: it holds $($holds -join ', ') -- nothing was removed. Contact PIM Manager support with this message." }

    Write-Host "    $was. It holds nothing, so it is removed and made again (Azure takes several minutes)." -ForegroundColor Yellow
    try { Remove-PimArmResource -ResourceId $id -Kind aca } catch { throw "$was, and Azure refused to remove it ($($_.Exception.Message)). Run the same command again; if it stops here again, remove it in the Azure portal." }
    $waited = 0
    while ($true) {
        # gone = Azure ANSWERS that it is not there; a read that failed is not that
        $left = $true
        try { $left = $null -ne (Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) } catch { Write-Verbose "environment read: $($_.Exception.Message)" }
        if (-not $left) { break }
        if ($waited -ge $WaitSeconds) { throw "$label is still being removed by Azure after $([int]($waited / 60)) minutes. Wait, then run the same command again." }
        Start-Sleep -Seconds $PollSeconds; $waited += $PollSeconds
    }
    Write-Host "    removed after $waited s" -ForegroundColor DarkGray
    return $null
}

function Get-PimAcaEnvironmentCreateError {
    <#
      The sentence for a create that failed (-ErrorText = what the create threw), with Azure's reason read from the environment.
      No capacity: said in plain words. Anything else: the error and Azure's reason, unchanged.
      -Again: how THIS caller is run again. -OtherRegion: the caller's way to another region ('' = not offered).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][string]$Location, [string]$ErrorText = '', [string]$Again = 'run the same command again', [string]$OtherRegion = '')
    $why = Get-PimAcaEnvironmentReason (Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -ErrorAsNull)
    if (-not (Test-PimAcaCapacityText "$why $ErrorText")) { return "$ErrorText$(if ($why) { " Azure's reason: $why" })" }
    return "Azure has no capacity for a new Container Apps environment in the region $Location right now. Nothing in this installation is wrong and nothing has to be changed. " +
           "Wait 15 minutes or more, then ${Again}: the failed environment, which holds nothing, is removed and made again.$(if ($OtherRegion) { " $OtherRegion" }) Azure's answer: $(if ($why) { $why } else { $ErrorText })"
}
