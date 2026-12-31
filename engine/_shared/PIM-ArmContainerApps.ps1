<#
  PIM4EntraPS -- roll a Container App over ARM REST, with no `az` CLI.

  🔴 WHY THIS EXISTS (§53). PIM v2 is 100% cloud and has no unattended updater: every
  environment updates only when a human runs the deploy, which does not scale past a handful of
  customers. The updater has to run INSIDE the customer's cloud, on a schedule -- and the only
  scheduled compute a PIM environment has is Container Apps Jobs (the pattern `ca-pim-tick` and
  the MSP downlink job already use, per the operator's 2026-06-17 directive: "an Azure Container
  Apps scheduled JOB (cron), NOT a Windows scheduled task ... all run in cloud only compute").

  🪤 AND THAT IS WHY IT CANNOT REUSE Update-PimContainers.ps1. That roller drives everything
  through the `az` CLI, and the Manager image is mcr.microsoft.com/dotnet/sdk:10.0-noble (pwsh 7.6)
  with a pinned SQL driver and nothing else -- no az, no modules. Putting the Azure CLI into every
  customer's container to roll a container is a large dependency added to the one place this
  codebase has kept deliberately thin. ARM is a REST API and this solution already speaks it:
  `Invoke-PimArm` (PIM-Rest.ps1) carries the token, the retries and the api-version.

  🔑 READ-MODIFY-WRITE, NEVER A BLIND PATCH. A PATCH that sends only
  `properties.template.containers[0].image` replaces the container ARRAY, and every env var,
  resource limit and probe on that container goes with it. So the app is GET first, the image
  swapped inside the object that came back, and the whole template written again.

  A JOB MAY ROLL AN APP. They are separate ARM resources: rolling ca-pim-manager does not touch
  the container the job itself runs in, so the job completes normally. The one thing a container
  cannot do is roll the app it is *itself* running in -- which is why the updater is a Job and not
  a feature of the Manager.

  PS 5.1-safe. No modules, no az. Dot-source PIM-Rest.ps1 before this file.
#>

Set-StrictMode -Off

# Container Apps control plane. Pinned deliberately: a floating api-version turns a silent
# platform change into a broken updater in ~100 tenants at 03:00.
$script:PimAcaApi = '2025-01-01'

function Get-PimAcaAppId {
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name
    )
    "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$Name"
}

function Get-PimAcaApp {
    <# The whole app object. Everything else works from what this returns. #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name
    )
    Invoke-PimArm -Method GET -Path (Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) -ApiVersion $script:PimAcaApi
}

function Resolve-PimUpdaterManagerUrl {
    <#
      PURE. MANAGER-URL-FROM-UPDATER (owner 2026-11-03 via Invardia; framework 8.9 "endpoints reported by the install"): the
      Manager's address from what ARM says the app IS -- its custom hostname first, else the ingress FQDN -- and whether the
      updater writes it to pim.Settings 'ManagerUrl'. The SAME rule as the Manager's own first-sign-in write (Open-PimManager
      §79.3 / §80.1): written when empty; an address that was only the platform FQDN is upgraded once to the custom hostname; a
      value someone set to anything else is NEVER overwritten. An internal-only ingress is the internal address (said as
      such, never guessed); no ingress = nothing written.
      -> @{ url; write; internal; reason }
    #>
    param([AllowNull()][object]$App, [AllowEmptyString()][AllowNull()][string]$Current = '')
    $ing = $null
    try { $ing = $App.properties.configuration.ingress } catch { $ing = $null }
    $fqdn = if ($ing) { "$($ing.fqdn)".Trim().ToLowerInvariant() } else { '' }
    if (-not $fqdn) { return @{ url = ''; write = $false; internal = $false; reason = 'the Manager app has no ingress address -- nothing recorded' } }
    $internal = ($ing.PSObject.Properties['external'] -and $ing.external -eq $false)
    $custom = @(@($ing.customDomains) | Where-Object { $_ -and "$($_.name)".Trim() } | ForEach-Object { "$($_.name)".Trim().ToLowerInvariant() }) | Select-Object -First 1
    $platform = "https://$fqdn"
    $url = if ($custom) { "https://$custom" } else { $platform }
    $cur = "$Current".Trim().Trim('"').TrimEnd('/').ToLowerInvariant()
    $kind = if ($internal) { 'the internal address (the ingress is internal only)' } elseif ($custom) { 'the custom hostname' } else { 'the ingress address' }
    if (-not $cur) { return @{ url = $url; write = $true; internal = $internal; reason = "recorded: $kind" } }
    if ($cur -eq $url) { return @{ url = $url; write = $false; internal = $internal; reason = 'unchanged' } }
    if ($custom -and $cur -eq $platform) { return @{ url = $url; write = $true; internal = $internal; reason = 'upgraded from the platform address to the custom hostname' } }
    return @{ url = $url; write = $false; internal = $internal; reason = 'an address set by someone else is kept' }
}

function Get-PimAcaAuthConfig {
    <# The app's authConfigs/current (Easy Auth). Read-only. Throws like Get-PimAcaApp (a 404 = the app has none). #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name
    )
    Invoke-PimArm -Method GET -Path ((Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) + '/authConfigs/current') -ApiVersion $script:PimAcaApi
}

function Get-PimAcaAppImage {
    <#
      The image the app's template currently declares, for the container that matters.
      🪤 -ContainerName, not [0]. An app with a sidecar has more than one container and the order
      is not guaranteed, so "the first one" is a coin flip that reads as working until the day it
      is not. Falls back to the single container when there is exactly one.
    #>
    param([Parameter(Mandatory)][object]$App, [string]$ContainerName)
    $containers = @($App.properties.template.containers)
    if (-not $containers.Count) { return '' }
    if ("$ContainerName".Trim()) {
        $c = @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
        if ($c) { return "$($c.image)" }
        return ''
    }
    if ($containers.Count -eq 1) { return "$($containers[0].image)" }
    return ''
}

function Get-PimAcaManagerContainer {
    <#
      The MANAGER's container on the ca-pim-manager app, never "the first one".
      🪤 On a sign-in front install (CR7, framework 12.11g) the app carries two containers and [0] is
      'signin-front': a version read of [0] says 1.2.1, and a rollback written into [0] puts the Manager
      image into the front (2026-10-21). By name; else the only container; else the one that is not the
      front; else $null (the caller refuses to guess).
    #>
    param([Parameter(Mandatory)][AllowNull()][object]$App, [string]$ContainerName = 'ca-pim-manager')
    if (-not $App) { return $null }
    $containers = @(@($App.properties.template.containers) | Where-Object { $_ })
    if (-not $containers.Count) { return $null }
    if ("$ContainerName".Trim()) {
        $c = @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
        if ($c) { return $c }
    }
    if ($containers.Count -eq 1) { return $containers[0] }
    $notFront = @($containers | Where-Object { "$($_.name)" -ne 'signin-front' })
    if ($notFront.Count -eq 1) { return $notFront[0] }
    return $null
}

function Update-PimAcaDigestEnv {
    <#
      UPDATE-NOTICE-1 v3 / SHARED-IMAGE-JOB-ADOPT-1: a container's IU_IMAGE_DIGEST never names another image than the one it
      runs. Invardia's shared image job writes it with every image it puts on; PIM's own image write sets it when the image is
      named by its digest and REMOVES it when it is named by a tag -- in the SAME write. A container without the setting that
      gets a tagged image is left exactly as read. Every other setting stays as it is, in order. Changes -Container in place.
    #>
    param([Parameter(Mandatory)][object]$Container, [Parameter(Mandatory)][string]$Image)
    $dg = if ("$Image".Trim() -match '@(sha256:[0-9a-fA-F]{64})$') { $Matches[1].ToLowerInvariant() } else { '' }
    $have = @(@($Container.env) | Where-Object { $_ -and "$($_.name)" -ceq 'IU_IMAGE_DIGEST' })
    if (-not $have.Count -and -not $dg) { return }
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @($Container.env)) { if ($e -and "$($e.name)" -cne 'IU_IMAGE_DIGEST') { $out.Add($e) } }
    if ($dg) { $out.Add([pscustomobject]@{ name = 'IU_IMAGE_DIGEST'; value = $dg }) }
    $Container | Add-Member -NotePropertyName env -NotePropertyValue @($out.ToArray()) -Force
}

function Set-PimAcaAppImage {
    <#
      Swap the image on ONE named container and write the template back whole.
      Returns the ARM response. Does not wait -- see Wait-PimAcaProvisioned.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Image,
        [string]$ContainerName,
        [hashtable]$ExtraEnv,                     # env vars to set/replace on that container
        # PIM 100.114 (framework 12.16): the size this SAME write must carry. { param($Container, $App) } is asked with the
        # container and the app AS JUST READ and answers @{ change; Cpu; Memory; Tags } (the updater passes
        # Get-PimManagerAppResize, PIM-TenantSizing.ps1). change = $false, $null, or no -Resize at all -> the resources
        # go back EXACTLY as they were read: a roll never lowers (or changes) an app's size by itself.
        # ONE WRITE. A resize as its own PATCH right after the image PATCH is refused "HTTP 409 ...OperationInProgress"
        # (the 100.50 lesson, Invoke-PimArmBusyRetry below) and would restart the app twice.
        [scriptblock]$Resize,
        # filled with what the write carried for the size: ['applied'] = @{ app; from; cpu; memory; detail } (absent = none)
        [hashtable]$ResizeOut,
        # CR7 (framework 12.11g, PIM 100.168): OTHER named containers of the same revision whose image moves in THIS write
        # (@{ 'signin-front' = '<registry>/signin-front:1.1.0' }) -- the sign-in front rolls together with the Manager, one
        # write, one new revision. A name the template does not carry is skipped (never added). Empty = today's write.
        [hashtable]$SidecarImages,
        # SHARED-IMAGE-JOB-ADOPT-1: the code this image carries -> the app's tags invardia-image / invardia-code-version in THIS write
        [AllowEmptyString()][string]$CodeVersion = '',
        # UPDATE-KILLED-NO-WAY-BACK-1: the image this write replaces -> written down as tags in THIS write (Get-PimAcaPreviousImage)
        [AllowEmptyString()][string]$PreviousImage = ''
    )
    $app = Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
    if (-not $app) { throw "Set-PimAcaAppImage: container app '$Name' not found in $ResourceGroup." }
    $containers = @($app.properties.template.containers)
    if (-not $containers.Count) { throw "Set-PimAcaAppImage: '$Name' declares no containers." }

    $target = if ("$ContainerName".Trim()) {
                  @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
              } elseif ($containers.Count -eq 1) { $containers[0] } else { $null }
    if (-not $target) {
        throw ("Set-PimAcaAppImage: cannot tell which of $($containers.Count) containers on '$Name' to roll. " +
               "Pass -ContainerName. Refusing to guess -- rolling the wrong container is silent.")
    }
    $target.image = $Image
    Update-PimAcaDigestEnv -Container $target -Image $Image
    if ($SidecarImages -and $SidecarImages.Count) {
        foreach ($scName in @($SidecarImages.Keys)) {
            if ("$scName" -eq "$($target.name)" -or -not "$($SidecarImages[$scName])".Trim()) { continue }
            $sc = @($containers | Where-Object { "$($_.name)" -eq "$scName" }) | Select-Object -First 1
            if ($sc) { $sc.image = "$($SidecarImages[$scName])".Trim() }
        }
    }

    if ($ExtraEnv -and $ExtraEnv.Count) {
        # Read-modify-write here too: keep every variable the container already has.
        $env = New-Object System.Collections.Generic.List[object]
        foreach ($e in @($target.env)) { if ($e -and -not $ExtraEnv.ContainsKey("$($e.name)")) { [void]$env.Add($e) } }
        foreach ($k in $ExtraEnv.Keys) { [void]$env.Add([pscustomobject]@{ name = "$k"; value = "$($ExtraEnv[$k])" }) }
        $target | Add-Member -NotePropertyName env -NotePropertyValue @($env.ToArray()) -Force
    }

    # PATCH with the FULL template we just read back, not a fragment.
    $body = @{ properties = @{ template = $app.properties.template } }
    if ($Resize) {
        # A sizing answer that cannot be computed must never stop (or change) the roll: the size simply stays as read.
        $rz = $null
        try { $rz = & $Resize $target $app } catch { $rz = $null }
        $rzCpu = 0.0; $rzMem = ''
        if ($rz -and [bool]$rz.change) {
            $rzMem = "$($rz.Memory)".Trim()
            if (-not [double]::TryParse(("$($rz.Cpu)".Trim()), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$rzCpu)) { $rzCpu = 0.0 }
        }
        if ($rzCpu -gt 0 -and $rzMem -match '^\d+(\.\d+)?Gi$') {
            $was = ''; if ($target.resources) { $was = "$($target.resources.cpu) CPU / $($target.resources.memory)" }
            if ($null -eq $target.resources) { $target | Add-Member -NotePropertyName resources -NotePropertyValue ([pscustomobject]@{}) -Force }
            $target.resources | Add-Member -NotePropertyName cpu -NotePropertyValue $rzCpu -Force
            $target.resources | Add-Member -NotePropertyName memory -NotePropertyValue $rzMem -Force
            # the app's OWN tags plus the sizing record, in the same write (never a second PATCH)
            if ($rz.Tags -and $rz.Tags.Count) { $body['tags'] = $rz.Tags }
            if ($null -ne $ResizeOut) { $ResizeOut['applied'] = [pscustomobject]@{ app = $Name; from = $was; cpu = $rzCpu; memory = $rzMem; detail = "$($rz.detail)" } }
        }
    }
    $iuTg = Get-PimIuWriteTags -Existing $(if ($body['tags']) { $body['tags'] } else { $app.tags }) -CodeVersion $CodeVersion
    if ($iuTg) { $body['tags'] = $iuTg }
    if ($PreviousImage -and $PreviousImage -ine $Image -and $PreviousImage.Length -le 256 -and $Image.Length -le 256) {
        # a tag write replaces them all: every tag of the app goes with it
        $pvTg = [ordered]@{}; $pvSrc = $(if ($body['tags']) { $body['tags'] } else { $app.tags })
        if ($pvSrc -is [System.Collections.IDictionary]) { foreach ($k in @($pvSrc.Keys)) { $pvTg["$k"] = "$($pvSrc[$k])" } }
        elseif ($null -ne $pvSrc) { foreach ($pr in $pvSrc.PSObject.Properties) { $pvTg[$pr.Name] = "$($pr.Value)" } }
        $pvN = Get-PimAcaPreviousImageTags; $pvTg[$pvN.image] = $PreviousImage; $pvTg[$pvN.for] = $Image
        $body['tags'] = $pvTg
    }
    Invoke-PimArm -Method PATCH -Path (Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) `
                  -Body $body -ApiVersion $script:PimAcaApi
}

function Wait-PimAcaProvisioned {
    <#
      Poll until the app leaves 'InProgress'. Returns the final provisioningState.
      🪤 A roll that returns before ARM has finished is how a "successful" update is followed by a
      health check against the OLD revision -- the deploy path learned this the hard way (BUG-44,
      the create that returns as soon as ARM accepts it).
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [int]$TimeoutSeconds = 600,
        [int]$PollSeconds = 10
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $state = 'Unknown'
    while ((Get-Date) -lt $deadline) {
        $app = Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
        $state = "$($app.properties.provisioningState)"
        if ($state -and $state -notmatch '(?i)^(InProgress|Waiting|Deleting)$') { return $state }
        Start-Sleep -Seconds $PollSeconds
    }
    return "TimedOut($state)"
}

function Get-PimAcaRevisionHealthVerdict {
    <#
      PURE. R5-07 (review round 1): one revision's runningState -> 'healthy' | 'starting' | 'bad'.
        Failed / Degraded / ActivationFailed   bad
        Activating / Processing / Provisioning / Deprovisioning   starting -- NOT healthy yet (it used to count as healthy)
        anything else (Running, RunningAtMaxScale, and the empty state of an app scaled to zero with no traffic)  healthy
      Strictly "Running" would be wrong: a scaled app reports RunningAtMaxScale and a scale-to-zero app reports neither.
      The caller waits a bounded time while 'starting' and judges a revision still starting at the end as NOT healthy.
    #>
    param([AllowNull()][AllowEmptyString()][string]$RunningState)
    $s = "$RunningState".Trim()
    if ($s -match '(?i)^(Failed|Degraded|ActivationFailed)$') { return 'bad' }
    if ($s -match '(?i)^(Activating|Processing|Provisioning|Deprovisioning)') { return 'starting' }
    return 'healthy'
}

function Get-PimAcaActiveRevision {
    <#
      The ACTIVE revision, newest first.
      🪤 Not [0]. Measured on the az path: the API returns revisions in an order that put the
      OLDEST first, so "[0]" reported a revision that was not serving -- and the auto-rollback then
      used it as its target. Filter on active, sort by creation, take the last.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name
    )
    $appId = Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
    $path = $appId + '/revisions'
    # ROLL-HEALTH-PAGING (live 2026-11-05, internal, 3.0.43): listing EVERY revision of an app with a long history pages
    # with a skipToken that Azure expired mid-listing ("HTTP 400 PaginationTokenExpired") -- the health check threw and a
    # healthy roll was ROLLED BACK. First: the app's own latestReadyRevisionName, read with ONE GET; only when that does not
    # answer an active revision, the full list (restarted once from the beginning when its paging token expires).
    try {
        $appNow = Invoke-PimArm -Method GET -Path $appId -ApiVersion $script:PimAcaApi
        $latest = "$($appNow.properties.latestReadyRevisionName)".Trim()
        if ($latest) {
            $one = Invoke-PimArm -Method GET -Path "$path/$latest" -ApiVersion $script:PimAcaApi
            if ($one -and $one.properties -and $one.properties.active) { return $one }
        }
    } catch { }
    $revs = @(Get-PimAcaRevisionList -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name)
    @($revs | Where-Object { $_.properties.active }) |
        Sort-Object { try { [datetimeoffset]$_.properties.createdTime } catch { [datetimeoffset]::MinValue } } |
        Select-Object -Last 1
}

function Get-PimAcaRevisionReadiness {
    <#
      PURE. UPDATE-REALLY-SERVES-1: does the NEWEST version (revision) of an app serve? Azure keeps the earlier version answering until
      the new one is ready, so an update is good only when latestReadyRevisionName equals latestRevisionName.
      -> @{ read; ready; latest; latestReady; detail }. A name that is missing = not read = never ready. detail names both.
    #>
    param([AllowNull()][object]$App)
    $l = ''; $r = ''
    try { $l = "$($App.properties.latestRevisionName)".Trim(); $r = "$($App.properties.latestReadyRevisionName)".Trim() } catch { $l = ''; $r = '' }
    if (-not $l) { return @{ read = $false; ready = $false; latest = $l; latestReady = $r; detail = 'Azure did not say which version is the newest, so it is not known whether the new version answers' } }
    if ($l -ieq $r) { return @{ read = $true; ready = $true; latest = $l; latestReady = $r; detail = "the newest version ($l) is the one that answers ($r)" } }
    return @{ read = $true; ready = $false; latest = $l; latestReady = $r
              detail = "the newest version ($l) is not ready; " + $(if ($r) { "the earlier version ($r) still answers" } else { 'no version is ready' }) }
}

function Get-PimAcaRevisionList {
    <# Every revision of an app. The list is read again once from the beginning when its paging token expires (ROLL-HEALTH-PAGING). #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name)
    $path = (Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) + '/revisions'
    for ($try = 1; $try -le 2; $try++) {
        try { return @(Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi -All) }
        catch { if ($try -ge 2 -or "$($_.Exception.Message)" -notmatch '(?i)PaginationTokenExpired|pagination token') { throw } }
    }
}

function Get-PimAcaRevisionByName {
    <# One revision: asked for by its name, else looked up in the list. $null = not there. Throws when neither can be read. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Revision)
    try {
        $one = Invoke-PimArm -Method GET -Path ((Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) + "/revisions/$Revision") -ApiVersion $script:PimAcaApi
        if ($one -and $one.properties) { return $one }
    } catch { }
    @(Get-PimAcaRevisionList -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name | Where-Object { "$($_.name)" -ieq $Revision }) | Select-Object -First 1
}

function Wait-PimAcaRevisionReady {
    <#
      UPDATE-REALLY-SERVES-1: wait until the newest version of the app is the one that serves (Get-PimAcaRevisionReadiness), bounded.
      -Image: the newest version must also run that image (its own template, not the app's). -OrServes: an earlier version that runs THIS
      image and still answers is enough (after going back: people reach it). A newest version that Azure reports as failed ends the wait.
      Reads only, never throws. -> @{ read; ready; latest; latestReady; detail }. Not readable (four reads in a row) = read $false, never ready.
      -ReadApp / -ReadRevision: another client's reads (the setup scripts have their own sign-in).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name,
          [AllowEmptyString()][string]$Image = '', [AllowEmptyString()][string]$OrServes = '', [AllowEmptyString()][string]$ContainerName = '',
          [int]$TimeoutSeconds = 300, [int]$PollSeconds = 10,
          [scriptblock]$ReadApp = { Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name },
          [scriptblock]$ReadRevision = { param($Revision) Get-PimAcaRevisionByName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -Revision $Revision })
    $until = [datetime]::UtcNow.AddSeconds($TimeoutSeconds); $unread = 0
    while ($true) {
        $v = $null; $stop = $false
        try {
            $v = Get-PimAcaRevisionReadiness -App (& $ReadApp)
            if ($v.ready -and $Image) {
                $rv = & $ReadRevision $v.latest
                $ri = if ($rv) { Get-PimAcaAppImage -App $rv -ContainerName $ContainerName } else { '' }
                if (-not $rv) { $v.read = $false; $v.ready = $false; $v.detail = "the newest version ($($v.latest)) could not be read, so it is not known whether it is the new one" }
                elseif ($ri -and $ri -ine $Image) { $v.ready = $false; $v.detail = "the version that answers ($($v.latestReady)) still runs $ri" }
            }
            elseif ($v.read -and -not $v.ready) {
                if ($OrServes -and $v.latestReady) {
                    $rv = & $ReadRevision $v.latestReady
                    if ($rv -and (Get-PimAcaAppImage -App $rv -ContainerName $ContainerName) -ieq $OrServes) { $v.ready = $true; $v.detail = "the earlier version ($($v.latestReady)) answers" }
                }
                if (-not $v.ready) {
                    $rv = & $ReadRevision $v.latest
                    if ($rv -and ("$($rv.properties.runningState)" -match '(?i)^(Failed|ActivationFailed)$' -or "$($rv.properties.provisioningState)" -match '(?i)^Failed$')) { $stop = $true; $v.detail += '; Azure reports that the newest version failed to start' }
                }
            }
        } catch {
            $w = (("$($_.Exception.Message)") -split "`n")[0]
            $v = @{ read = $false; ready = $false; latest = $(if ($v) { $v.latest } else { '' }); latestReady = $(if ($v) { $v.latestReady } else { '' }); detail = "whether the new version answers could not be read from Azure ($w)" }
        }
        if ($v.ready -or $stop) { return $v }
        $unread = $(if ($v.read) { 0 } else { $unread + 1 })
        if ($unread -ge 4 -or [datetime]::UtcNow -ge $until) { return $v }
        Start-Sleep -Seconds $PollSeconds
    }
}

function Get-PimAcaPreviousImageTags { <# PURE. LITERAL. What ran before an update, and the image it was written for. #> return @{ image = 'pim-previous-image'; for = 'pim-previous-image-for' } }

function Get-PimAcaPreviousImage {
    <#
      UPDATE-KILLED-NO-WAY-BACK-1: which image ran before the one the app names now. First the note the update wrote IN THE SAME WRITE as
      the new image (so it is there however the update ended); else Azure's own list of versions: the newest one with another image, only
      when it is older than every version with this image, not a higher version, not failed (so a version that was itself put back never
      leads forward again). Reads only, never throws. -> @{ image; why }: image '' = none, why says so.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][AllowNull()][object]$App, [Parameter(Mandatory)][string]$Image, [AllowEmptyString()][string]$ContainerName = '')
    $repo = Get-PimAcaImageRepo -Image $Image; $n = Get-PimAcaPreviousImageTags
    $was = "$(Get-PimIuTagValue -Tags $App.tags -Name $n.image)".Trim(); $for = "$(Get-PimIuTagValue -Tags $App.tags -Name $n.for)".Trim()
    if ($was -and $for -ieq $Image -and $was -ine $Image -and (Get-PimAcaImageRepo -Image $was) -ieq $repo) { return @{ image = $was; why = 'written down by the update' } }
    try {
        $rows = @(foreach ($r in @(Get-PimAcaRevisionList -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name)) {
                $i = Get-PimAcaAppImage -App $r -ContainerName $ContainerName; $at = $null; try { $at = [datetimeoffset]$r.properties.createdTime } catch { $at = $null }
                if ($i -and $at) { [pscustomobject]@{ image = $i; at = $at; name = "$($r.name)"; state = "$($r.properties.runningState) $($r.properties.provisioningState)" } } })
    } catch { return @{ image = ''; why = "the earlier versions could not be read from Azure ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    $other = @($rows | Where-Object { $_.image -ine $Image } | Sort-Object at) | Select-Object -Last 1
    $first = @($rows | Where-Object { $_.image -ieq $Image } | Sort-Object at) | Select-Object -First 1
    if (-not $other) { return @{ image = ''; why = 'Azure knows no earlier version' } }
    if ((Get-PimAcaImageRepo -Image $other.image) -ine $repo) { return @{ image = ''; why = "the version before it ($($other.name)) runs an image from another place" } }
    if (-not $first -or $other.at -ge $first.at) { return @{ image = ''; why = "the version made before it ($($other.name)) is not an earlier one" } }
    if ($other.state -match '(?i)Failed') { return @{ image = ''; why = "the version before it ($($other.name)) had failed too" } }
    $va = $null; $vb = $null
    if ($other.image -notmatch '@' -and $other.image -match ':([^:/]+)$' -and [version]::TryParse($Matches[1], [ref]$va) -and $Image -notmatch '@' -and $Image -match ':([^:/]+)$' -and [version]::TryParse($Matches[1], [ref]$vb) -and $va -gt $vb) {
        return @{ image = ''; why = "the version before it ($($other.image)) is a newer one, left on purpose" }
    }
    return @{ image = $other.image; why = "from Azure's list of versions ($($other.name))" }
}

function Restore-PimAcaAppImage {
    <#
      Put an earlier image back on an app and look who answers then. Never throws. -> @{ ok; serves; detail }: ok = the write was taken and
      ended well; serves = people reach the earlier version (seen). -With: further arguments of Set-PimAcaAppImage.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][string]$Image, [AllowEmptyString()][string]$ContainerName = '', [hashtable]$With = @{}, [int]$TimeoutSeconds = 600)
    $raAt = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Name = $Name }
    try {
        [void](Invoke-PimArmBusyRetry -Write { Set-PimAcaAppImage @raAt -Image $Image -ContainerName $ContainerName @With })
        $st = Wait-PimAcaProvisioned @raAt -TimeoutSeconds $TimeoutSeconds
    } catch { $st = "error: $((("$($_.Exception.Message)") -split "`n")[0])" }
    if ($st -notmatch '(?i)^Succeeded$') { return @{ ok = $false; serves = $false; detail = $st } }
    $s = Wait-PimAcaRevisionReady @raAt -OrServes $Image -ContainerName $ContainerName -TimeoutSeconds ([Math]::Min(300, $TimeoutSeconds))
    return @{ ok = $true; serves = [bool]$s.ready; detail = $s.detail }
}

function Invoke-PimAcaRoll {    <#
      Roll one app to an image, wait, health-check, and ROLL BACK on failure.

      UPDATE-REALLY-SERVES-1: good only when the NEWEST version is the one that answers (Wait-PimAcaRevisionReady), before and
      whatever -HealthCheck says; latestRevision / latestReadyRevision name both. UPDATE-KILLED-NO-WAY-BACK-1: an app that is already
      on the image and broken (an update that was stopped, or a version that broke later) goes back to what ran before it. What
      could not be read is never called good, and is no reason to go back on an app nothing was changed on.

      -HealthCheck is a scriptblock returning $true/$false. It is deliberately injected rather than
      hard-coded: the caller owns what "healthy" means, and an offline test can drive this whole
      function with no Azure at all.

      🔒 THE ROLLBACK TARGET IS CAPTURED BEFORE ANYTHING CHANGES. Reading it afterwards means
      reading the state the failed roll just created.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Image,
        [string]$ContainerName,
        [scriptblock]$HealthCheck,
        [int]$TimeoutSeconds = 600,
        # PIM 100.114: the app's size, carried by the roll's OWN write (Set-PimAcaAppImage -Resize) and read back after it.
        # Without -Resize, and on the rollback, the template goes back with the resources it was read with -- unchanged.
        [scriptblock]$Resize,
        # CR7 (PIM 100.168): other named containers rolled in the SAME write (Set-PimAcaAppImage -SidecarImages), and put
        # back with the Manager on a rollback. Only containers the app carries count. Empty = exactly today's roll.
        [hashtable]$SidecarImages,
        # SHARED-IMAGE-JOB-ADOPT-1: the target's code version, written with the image (and the OLD one with the image put back)
        [AllowEmptyString()][string]$CodeVersion = '',
        # UPDATE-WAY-BACK-1: { param($Image) } -> '' = this earlier image may be put back, else why not (a version Invardia took back, or
        # one that stopped working here, never is). It throws = not known = not put back. Not given = every earlier image may.
        [scriptblock]$MayGoBack,
        # UPDATE-WAY-BACK-1: only look whether the app, already on -Image, works. Writes nothing; .broken = seen that it does not.
        [switch]$LookOnly
    )
    $mayNot = { param($Earlier) if (-not $MayGoBack) { return '' }; try { "$(& $MayGoBack $Earlier)" } catch { "whether it may be put back could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    $result = @{ app = $Name; from = ''; to = $Image; rolled = $false; healthy = $null
                 rolledBack = $false; state = ''; reason = ''
                 resized = $false; sizeFrom = ''; size = ''; sizeConfirmed = $null; sizeDetail = ''; sidecars = @{}; sidecarsFrom = @{}
                 latestRevision = ''; latestReadyRevision = ''; serves = '' }
    $rollAt = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Name = $Name }

    $app = Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
    if (-not $app) { $result.reason = "container app '$Name' not found"; return $result }
    $result.from = Get-PimAcaAppImage -App $app -ContainerName $ContainerName
    $scMove = @{}; $scFrom = @{}
    if ($SidecarImages -and $SidecarImages.Count) {
        foreach ($scName in @($SidecarImages.Keys)) {
            $want = "$($SidecarImages[$scName])".Trim()
            if (-not $want) { continue }
            $sc = @(@($app.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq "$scName" }) | Select-Object -First 1
            if (-not $sc) { continue }
            if ("$($sc.image)" -ne $want) { $scMove["$scName"] = $want; $scFrom["$scName"] = "$($sc.image)" }
        }
    }
    $result.sidecars = $scMove; $result.sidecarsFrom = $scFrom

    if ("$($result.from)" -eq "$Image" -and -not $scMove.Count) {
        # R5-01 (review round 1): "already on this image" is NOT proof of health. A roll that failed to provision last
        # night leaves the app NAMING the target image; returning healthy=$true here recorded that failed roll as a
        # success the next night and rolled the jobs onto it. The app's own provisioning state is read, and the
        # caller's health check runs exactly as after a real roll. No health check supplied = unverified ($null).
        $result.reason = 'already on this image -- nothing to roll'
        $result.alreadyOnImage = $true
        $result.state = "$($app.properties.provisioningState)"
        # an update that was stopped can leave Azure still at work: that is waited for, not judged
        if ($result.state -match '(?i)^(InProgress|Waiting|Updating|Provisioning)$') { $result.state = Wait-PimAcaProvisioned @rollAt -TimeoutSeconds $TimeoutSeconds }
        $broken = $false; $sv = $null
        if ($result.state -and $result.state -notmatch '(?i)^Succeeded$') {
            $result.healthy = $false; $broken = $true
            $result.reason += "; but the app's provisioning state is '$($result.state)' -- NOT healthy (an earlier roll to this image did not finish)"
        } else {
            $sv = Wait-PimAcaRevisionReady @rollAt -Image $Image -ContainerName $ContainerName -TimeoutSeconds $TimeoutSeconds
            $result.latestRevision = $sv.latest; $result.latestReadyRevision = $sv.latestReady; $result.serves = $sv.detail
            if (-not $sv.ready) {
                $result.healthy = $false; $broken = [bool]$sv.read
                $result.reason += "; NOT healthy: $($sv.detail)"
            } elseif ($HealthCheck) {
                try { $result.healthy = [bool](& $HealthCheck); $broken = (-not $result.healthy) }
                catch { $result.healthy = $false; $result.reason += "; health check threw: $($_.Exception.Message)" }
                if ($broken) { $result.reason += "; but the health check FAILED -- NOT healthy (newest version $($sv.latest), ready version $($sv.latestReady))" }
            } else {
                $result.healthy = $null
                $result.reason += '; NO health check was supplied -- unverified'
            }
        }
        if ($broken -and $HealthCheck -and -not ($sv -and $sv.ready)) {
            # SETTINGS-WRITE-FAILED-1: the version that answers runs this very image and works; only a later write of settings did not start
            $was = Wait-PimAcaRevisionReady @rollAt -OrServes $Image -ContainerName $ContainerName -TimeoutSeconds 0
            $ok = $false; if ($was.ready -and $was.latest -ine $was.latestReady) { try { $ok = [bool](& $HealthCheck) } catch { $ok = $false } }
            if ($ok) {
                $broken = $false; $result.healthy = $true; $result.latestRevision = $was.latest; $result.latestReadyRevision = $was.latestReady
                $result['settingsNotTaken'] = "PIM Manager works, but a change of its settings in Azure did not start: the newest part ($($was.latest)) is not ready, and the one before it ($($was.latestReady)), on the same version, still answers. The changed settings are not in use."
                $result.serves = $was.detail; $result.reason = "already on this image -- nothing to roll; $($result['settingsNotTaken'])"
            }
        }
        if ($LookOnly) { $result['broken'] = $broken; return $result }
        if ($broken) {
            # nobody else puts it back: the update that changed it is gone
            $prev = Get-PimAcaPreviousImage @rollAt -App $app -Image $Image -ContainerName $ContainerName
            $prNo = $(if ($prev.image) { & $mayNot $prev.image } else { '' })
            if (-not $prev.image) { $result.reason += "; NOT put back: $($prev.why)" }
            elseif ($prNo) { $result.reason += "; NOT put back to $($prev.image): $prNo" }
            else {
                $result.from = $prev.image
                $prCode = if ($CodeVersion -and $prev.image -notmatch '@' -and $prev.image -match ':([^:/]+)$') { ConvertTo-PimIuCodeVersion -Value $Matches[1] } else { '' }
                $rb = Restore-PimAcaAppImage @rollAt -Image $prev.image -ContainerName $ContainerName -With @{ CodeVersion = "$prCode" } -TimeoutSeconds $TimeoutSeconds
                $result.rolledBack = [bool]$rb.ok
                $result.reason += $(if ($rb.ok) { "; put back to $($prev.image) ($($prev.why)); $($rb.detail)" } else { "; going back to $($prev.image) FAILED ($($rb.detail))" })
            }
        }
        return $result
    }

    if ($LookOnly) { $result.reason = "the app is not on $Image"; return $result }
    $rollResizeOut = @{}
    $setArgs = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Name = $Name; Image = $Image; ContainerName = $ContainerName; Resize = $Resize; ResizeOut = $rollResizeOut; CodeVersion = $CodeVersion }
    # what the image before the roll carries: its version tag, else (an image by digest) the code tag the app has now
    $codeBefore = ''
    if ($CodeVersion) {
        $codeBefore = if ("$($result.from)" -notmatch '@' -and "$($result.from)" -match ':([^:/]+)$') { ConvertTo-PimIuCodeVersion -Value $Matches[1] } else { '' }
        if (-not $codeBefore) { $codeBefore = Get-PimIuTagValue -Tags $app.tags -Name (Get-PimIuTagNames).code }
    }
    if ($scMove.Count) { $setArgs['SidecarImages'] = $scMove }
    $setArgs['PreviousImage'] = "$($result.from)"   # in the SAME write: an update that is stopped at any moment after it leaves the way back
    try { [void](Invoke-PimArmBusyRetry -Write { Set-PimAcaAppImage @setArgs }) }
    catch {
        # refused (or the answer was lost): what the app names NOW decides. Never an update that ends without a word.
        $why = (("$($_.Exception.Message)") -split "`n")[0]; $now = ''; $nowRead = $true
        try { $now = Get-PimAcaAppImage -App (Get-PimAcaApp @rollAt) -ContainerName $ContainerName } catch { $nowRead = $false }
        if ($now -ine $Image) {
            $result.healthy = $false; $result.state = 'refused'
            $result.reason = "Azure did not take the new version: $why" + $(if (-not $nowRead -or -not $now) { ' -- and which version is set now could not be read; the next run looks again' } else { " -- $now stays" })
            return $result
        }
    }
    $rollResize = $null; if ($rollResizeOut.ContainsKey('applied')) { $rollResize = $rollResizeOut['applied'] }
    $result.state = Wait-PimAcaProvisioned -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -TimeoutSeconds $TimeoutSeconds
    if ($result.state -notmatch '(?i)^Succeeded$') {
        $result.reason = "provisioning ended '$($result.state)'"
    } else {
        $result.rolled = $true
    }
    if ($rollResize) {
        # The size went out in the SAME write as the image: read it back from the app, never assume it.
        $result.resized = $true; $result.sizeFrom = "$($rollResize.from)"; $result.sizeDetail = "$($rollResize.detail)"
        $result.size = ('{0} CPU / {1}' -f $rollResize.cpu.ToString('0.0#', [Globalization.CultureInfo]::InvariantCulture), $rollResize.memory)
        try {
            $back = Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
            $bcs = @($back.properties.template.containers)
            $bt = if ("$ContainerName".Trim()) { @($bcs | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1 } elseif ($bcs.Count -eq 1) { $bcs[0] } else { $null }
            $bCpu = 0.0; $bMem = 0.0; $wMem = 0.0
            $okC = ($bt -and $bt.resources -and [double]::TryParse("$($bt.resources.cpu)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$bCpu))
            $okM = ($bt -and $bt.resources -and [double]::TryParse(("$($bt.resources.memory)" -replace '(?i)\s*gi$', ''), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$bMem))
            [void][double]::TryParse(("$($rollResize.memory)" -replace '(?i)\s*gi$', ''), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$wMem)
            $result.sizeConfirmed = [bool]($okC -and $okM -and $bCpu -eq [double]$rollResize.cpu -and $bMem -eq $wMem)
        } catch { $result.sizeConfirmed = $false }
    }

    $sv = $null
    if ($result.rolled) {
        $sv = Wait-PimAcaRevisionReady @rollAt -Image $Image -ContainerName $ContainerName -TimeoutSeconds $TimeoutSeconds
        $result.latestRevision = $sv.latest; $result.latestReadyRevision = $sv.latestReady; $result.serves = $sv.detail
    }
    if ($result.rolled -and -not $sv.ready) {
        $result.healthy = $false
        $result.reason = $(if ($sv.read) { $sv.detail } else { "health check threw: $($sv.detail)" })
    } elseif ($result.rolled -and $HealthCheck) {
        try {
            $result.healthy = [bool](& $HealthCheck)
            if (-not $result.healthy) { $result.reason = "Azure reports that the new version does not run well (newest version $($sv.latest), ready version $($sv.latestReady))" }
        }
        catch { $result.healthy = $false; $result.reason = "health check threw: $($_.Exception.Message)" }
    } elseif ($result.rolled) {
        # No health check supplied is NOT health. Say so rather than imply a pass.
        $result.healthy = $null
        $result.reason = 'rolled, but NO health check was supplied -- this update is unverified'
    }

    # R5-01 (review round 1): a roll whose PROVISIONING failed is rolled back too. Before, only an unhealthy roll was put
    # back; a failed provision left the app naming the new image, and the next night saw "already on this image".
    $provisionFailed = (-not $result.rolled)
    if ((($result.rolled -and $result.healthy -eq $false) -or $provisionFailed) -and "$($result.from)".Trim()) {
        if ($provisionFailed) { $result.healthy = $false }
        $rbNo = & $mayNot $result.from
        if ($rbNo) { $result.reason += "; NOT put back to $($result.from): $rbNo"; return $result }
        $backArgs = @{ CodeVersion = "$codeBefore" }
        if ($scFrom.Count) { $backArgs['SidecarImages'] = $scFrom }
        $rb = Restore-PimAcaAppImage @rollAt -Image $result.from -ContainerName $ContainerName -With $backArgs -TimeoutSeconds $TimeoutSeconds
        $result.rolledBack = [bool]$rb.ok
        if (-not $result.rolledBack) {
            $result.reason += " AND THE ROLLBACK FAILED ('$($rb.detail)') -- this environment is on $Image unverified."
        } else {
            $result.reason += " -- rolled back to $($result.from)" + $(if (-not $rb.serves) { "; not seen yet that it answers: $($rb.detail)" })
        }
    }
    $result
}

function Set-PimAcaJobImage {
    <#
      The same swap for a Container Apps JOB (the tick, the downlink, and the updater itself).
      🪤 A job that stamps its OWN image takes effect on its NEXT execution -- the run in progress
      keeps the image it started with and finishes normally. That is safe, and it is why the
      updater must roll itself LAST: everything else is already on the new build by then.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Image,
        [string]$ContainerName,
        # SHARED-IMAGE-JOB-ADOPT-1: the code this image carries -> the job's tags invardia-image / invardia-code-version in THIS write
        [AllowEmptyString()][string]$CodeVersion = '',
        # the code of this image is NOT KNOWN: the tag of the image before it goes in THIS write (never a newer code's tag on it)
        [switch]$DropCodeVersion
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$Name"
    $job = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    if (-not $job) { throw "Set-PimAcaJobImage: job '$Name' not found in $ResourceGroup." }
    $containers = @($job.properties.template.containers)
    if (-not $containers.Count) { throw "Set-PimAcaJobImage: '$Name' declares no containers." }
    $target = if ("$ContainerName".Trim()) {
                  @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
              } elseif ($containers.Count -eq 1) { $containers[0] } else { $null }
    if (-not $target) { throw "Set-PimAcaJobImage: pass -ContainerName; '$Name' has $($containers.Count) containers." }
    $target.image = $Image
    Update-PimAcaDigestEnv -Container $target -Image $Image
    $jBody = @{ properties = @{ template = $job.properties.template } }
    $iuTg = Get-PimIuWriteTags -Existing $job.tags -CodeVersion $CodeVersion
    if (-not $iuTg -and $DropCodeVersion -and (Get-PimIuTagValue -Tags $job.tags -Name (Get-PimIuTagNames).code)) {
        $iuTg = [ordered]@{}; foreach ($pr in $job.tags.PSObject.Properties) { if ($pr.Name -ine (Get-PimIuTagNames).code) { $iuTg[$pr.Name] = "$($pr.Value)" } }
    }
    if ($iuTg) { $jBody['tags'] = $iuTg }
    Invoke-PimArm -Method PATCH -Path $path -Body $jBody -ApiVersion $script:PimAcaApi
}

function Get-PimAcaJobOtherVersionExecutions {
    <#
      UPDATE-NOW v4 (Invardia 2026-12-23; owner 2026-12-15: "running jobs will continue to run, as we rip and replace the image"):
      an update NEVER stops a running run. This replaces Stop-PimAcaJobOtherVersionExecutions (PIM 100.166 (b) / framework 12.24,
      which stopped a run still on the old code right after the roll): a run on the old version now FINISHES ON ITS OWN, and the
      next run starts on the new image. READ ONLY: it lists the executions of -Name that are still Running / Processing on another
      version, so the updater can say so in one line. Nothing is ever stopped or cancelled: -Arm is only ever called with GET.
      A run that makes no progress for a long time is the hung-run rule's (ROLL-HUNG-1, the quiesce), never this one's: the version
      is no reason to stop a run. A step that cannot run beside an old run (a schema step) WAITS for it (the schema quiesce).
      Classification kept: an execution on -KeepImage, one whose image cannot be read, and (with -KeepCodeVersion /-SameCode) one on
      another image of the same code are not "another version". -ImageOnly: no ARM call at all. Never throws.
      Returns @{ ok; oldVersion[]; kept[]; detail }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][string]$KeepImage, [scriptblock]$Arm, [switch]$ImageOnly, [AllowEmptyString()][string]$KeepCodeVersion = '', [switch]$SameCode)
    if ($ImageOnly) {
        return [pscustomobject]@{ ok = $true; oldVersion = @(); kept = @(); detail = "image-only update: a running run of $Name is never stopped -- it finishes on its old image, the next run starts on the new one" }
    }
    if (-not $Arm) { $Arm = { param($m, $p) if ($m -ne 'GET') { throw "a running run is never stopped by an update ($m)" }; @(Invoke-PimArm -Method GET -Path $p -ApiVersion $script:PimAcaApi -All) } }
    $jobId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$Name"
    $old = New-Object System.Collections.Generic.List[string]; $kept = New-Object System.Collections.Generic.List[string]
    $list = @()
    try { $list = @(& $Arm 'GET' "$jobId/executions?api-version=$($script:PimAcaApi)") }
    catch { return [pscustomobject]@{ ok = $false; oldVersion = @(); kept = @(); detail = "the runs of $Name could not be listed ($((("$($_.Exception.Message)") -split "`n")[0])) -- an old-version run, if any, finishes by itself" } }
    $items = @(foreach ($x in $list) { if ($x -and $x.PSObject.Properties['value']) { @($x.value) } elseif ($x) { $x } })
    foreach ($e in $items) {
        $st = "$($e.properties.status)".Trim()
        if ($st -notmatch '^(?i)(Running|Processing)$') { continue }
        $en = "$($e.name)".Trim(); if (-not $en) { continue }
        $imgs = @(@($e.properties.template.containers) | ForEach-Object { "$($_.image)".Trim() } | Where-Object { $_ })
        if (-not $imgs.Count -or ($imgs -contains "$KeepImage".Trim())) { $kept.Add($en); continue }
        if ($KeepCodeVersion) {
            $other = @($imgs | Where-Object { $ic = $(if ($_ -notmatch '@' -and $_ -match ':([^:/]+)$') { ConvertTo-PimIuCodeVersion -Value $Matches[1] } else { '' }); $(if ($ic) { $ic -cne $KeepCodeVersion } else { -not $SameCode }) })
            if (-not $other.Count) { $kept.Add($en); continue }
        }
        $old.Add("$en ($($imgs -join ', '))")
    }
    $detail = if ($old.Count) {
        'runs of {0} still on another version: {1} ({2}) -- not stopped: they finish on their own, the next run starts on the new image' -f $Name, $old.Count, ($old -join '; ')
    } else { "no run of $Name on another version" }
    return [pscustomobject]@{ ok = $true; oldVersion = @($old.ToArray()); kept = @($kept.ToArray()); detail = $detail }
}

function Get-PimUpdaterFollowUpDecision {
    <#
      §71.44 (operator, 2026-09-18) -- PURE. Should the updater start ONE more run of itself?

      🔴 WHY. An update run is executed by the updater image that was installed BEFORE it, so anything a
      release changes in the updater takes effect one run LATE. Measured 2026-09-18: the 2.4.367 updater
      rolled internal and both test tenants to 2.4.369, but the step that records the ring (§71.43) only exists
      in 2.4.369 -- so all three Managers showed "update ring: not recorded" until the next 03:00. A
      follow-up run on the NEW image closes that gap for this and every future updater change: it finds
      the same version already running (a no-op roll) and does the new work -- recording, reporting.

      Starts ONLY when this run moved the job onto a DIFFERENT image (stamped, and before != after).
      The follow-up runs that new image, finds its own image already equal to the target, and so can
      never start another: no loop by construction, not by a counter.
      Returns @{ start = [bool]; reason = [string] }.
    #>
    param(
        [AllowEmptyString()][AllowNull()][string]$SelfImageBefore,
        [AllowEmptyString()][AllowNull()][string]$TargetImage,
        [bool]$Stamped,
        # PIM_UPDATE_NO_FOLLOWUP=1 -- an explicit off switch for an operator who needs it.
        [AllowEmptyString()][AllowNull()][string]$Disable
    )
    if ("$Disable".Trim() -eq '1') { return @{ start = $false; reason = 'disabled (PIM_UPDATE_NO_FOLLOWUP=1)' } }
    if (-not $Stamped) { return @{ start = $false; reason = 'this job did not move to a new image this run' } }
    $b = "$SelfImageBefore".Trim(); $a = "$TargetImage".Trim()
    if (-not $a) { return @{ start = $false; reason = 'no target image known' } }
    if (-not $b) { return @{ start = $false; reason = 'the image this run started from is unknown -- not guessing' } }
    if ($b -ieq $a) { return @{ start = $false; reason = 'already on the target image (this IS the follow-up, or nothing changed)' } }
    return @{ start = $true; reason = "the updater moved $b -> $a; one follow-up run lets the NEW updater do its own work now, not at the next schedule" }
}

function Start-PimAcaJobExecution {
    <#
      §71.44 -- start ONE execution of a Container Apps job (ARM POST .../jobs/<name>/start).
      🪤 It runs right after this same job PATCHED its own image, so the job is often still provisioning
      and ARM answers 409 -- a wait, not a failure (the B8 lesson). Bounded backoff on 409 only.
      NEVER throws: returns @{ ok; execution; reason }. A follow-up that could not start costs one
      night's delay, and must never turn a successful update red.
      -Invoke / -Sleep are test seams (default: Invoke-PimArm / Start-Sleep).
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [int[]]$Waits = @(0, 10, 20, 40, 60),
        [scriptblock]$Invoke,
        [scriptblock]$Sleep
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$Name/start"
    if (-not $Invoke) { $Invoke = { param($p) Invoke-PimArm -Method POST -Path $p -ApiVersion $script:PimAcaApi -Body @{} } }
    if (-not $Sleep)  { $Sleep  = { param($s) Start-Sleep -Seconds $s } }
    $lastErr = ''
    foreach ($w in $Waits) {
        if ($w) { & $Sleep $w }
        try {
            $r = & $Invoke $path
            $exec = if ($r -and $r.PSObject.Properties['name']) { "$($r.name)" } else { '' }
            return @{ ok = $true; execution = $exec; reason = 'started' }
        } catch {
            $lastErr = "$($_.Exception.Message)"
            if ($lastErr -notmatch '(?i)OperationInProgress|active provisioning operation|\b409\b') { break }
        }
    }
    return @{ ok = $false; execution = ''; reason = $lastErr }
}

function Test-PimArmBusyError {
    <#
      100.50 -- PURE. Is this ARM failure "another operation on the same Container Apps job/app is still running"?
      ARM answers HTTP 409 ContainerAppsJobOperationInProgress (apps: ...OperationInProgress / "active provisioning operation")
      to a write that arrives while the previous write's provisioning is still in flight. That is a WAIT, never a failure.
      🔒 A bare 409 is NOT enough: a 409 Conflict for any other reason is a real answer, and retrying it costs two minutes.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Message)
    return ("$Message" -match '(?i)OperationInProgress|active provisioning operation')
}

function Test-PimArmNetworkError {
    <#
      2.4.649 -- PURE. Did the request never reach ARM (a socket error inside the job's container -- no HTTP status at all)?
      Live 2026-10-18 (internal, the follow-up updater run): "GET .../containerApps/ca-pim-rfa -> HTTP 0 : Cannot assign requested
      address" -- the app was already on the target and the run reported it "still on the previous build". The writes this is
      used for (an image PATCH) are idempotent, so the request is simply asked again. 🔒 Only HTTP 0 / a socket-level message:
      an ARM answer (4xx / 5xx with a status) is never treated as one.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Message)
    $m = "$Message"
    if ($m -match '(?i)-> HTTP [1-9]\d\d\b') { return $false }
    return ($m -match '(?i)-> HTTP 0\b|Cannot assign requested address|No such host is known|connection (was )?(reset|refused|forcibly closed)|An error occurred while sending the request|The SSL connection could not be established|Name or service not known|timed out')
}

function Invoke-PimArmBusyRetry {
    <#
      100.50 -- run ONE ARM write on a Container Apps job/app and wait out "an operation is in progress" (Test-PimArmBusyError),
      bounded: -Waits seconds between attempts (default 6 x 20 s), the service's Retry-After when it sent one (at most 120 s).
      Any other failure is rethrown AT ONCE; the last busy failure is rethrown after the last wait (its message still says
      OperationInProgress, so the caller can word it as "busy" -- never as a broken update).
      MEASURED 2026-10-10 (live, every updater run on a production tenant and two MSP test environments):
        sizing: ca-pim-tick not sized: PATCH .../jobs/ca-pim-tick -> HTTP 409 : ContainerAppsJobOperationInProgress
        could not record the applied Invardia sequence ...: PATCH .../jobs/ca-pim-update -> HTTP 409 : ContainerAppsJob...
      Both writes came seconds after a write to the SAME job (the tick roll; the previous env-variable PATCH).
      -Write is the write (a scriptblock; invoked in the caller's scope chain -- dynamic scope, so it sees the caller's
      variables). -Sleep is a test seam. Locals carry a __pimBr prefix so they can never shadow a variable -Write uses.
    #>
    # -NetworkWaits (2.4.649, opt-in, ONLY for an idempotent write such as an image PATCH): a request that never reached ARM
    # (Test-PimArmNetworkError) is asked again after each wait; without it such a failure is rethrown at once, as before.
    param([Parameter(Mandatory)][scriptblock]$Write, [int[]]$Waits = @(20, 20, 20, 20, 20, 20), [scriptblock]$Sleep, [int[]]$NetworkWaits = @())
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $__pimBrTry = 0; $__pimBrNet = 0
    while ($true) {
        $__pimBrT0 = [datetime]::UtcNow
        try {
            $__pimBrRes = & $Write
            return $__pimBrRes
        } catch {
            if ($__pimBrNet -lt @($NetworkWaits).Count -and (Test-PimArmNetworkError -Message "$($_.Exception.Message)")) {
                $__pimBrNw = [int]@($NetworkWaits)[$__pimBrNet]; $__pimBrNet++
                if ($__pimBrNw -gt 0) { & $Sleep $__pimBrNw }
                continue
            }
            if (-not (Test-PimArmBusyError -Message "$($_.Exception.Message)") -or $__pimBrTry -ge @($Waits).Count) { throw }
            $__pimBrWait = [int]@($Waits)[$__pimBrTry]; $__pimBrTry++
            $__pimBrLast = $global:PimLastRestError
            if ($__pimBrLast -and $__pimBrLast.PSObject.Properties['retryAfter'] -and [int]$__pimBrLast.retryAfter -gt 0 -and
                $__pimBrLast.PSObject.Properties['atUtc'] -and [datetime]$__pimBrLast.atUtc -ge $__pimBrT0) {
                $__pimBrWait = [Math]::Min(120, [int]$__pimBrLast.retryAfter)
            }
            if ($__pimBrWait -gt 0) { & $Sleep $__pimBrWait }
        }
    }
}

function Set-PimAcaJobEnvValues {
    <#
      100.50 -- set SEVERAL environment variables on a Container Apps Job in ONE read-modify-write PATCH, wait out a busy job
      (Invoke-PimArmBusyRetry), then READ EVERY ONE BACK. Same rules as Set-PimAcaJobEnvValue (never a fragment PATCH, never
      echo a value), one PATCH instead of one per variable.
      🔴 WHY ONE PATCH: the updater recorded its applied Invardia sequence as THREE back-to-back Set-PimAcaJobEnvValue calls
      (right after a fourth, PIM_UPDATE_LAST_GOOD). Every PATCH starts a provisioning operation on the job, so the next one,
      a second later, was refused "HTTP 409 ContainerAppsJobOperationInProgress" -- on every ring-1 run (2026-10-10). The
      watermark that stops a replay was therefore never (fully) written. One PATCH = nothing for it to collide with.
      -Values: an ordered dictionary name -> value. -Waits / -Sleep: passed to Invoke-PimArmBusyRetry.
      Returns @{ written = names[] }. Throws on a refused write or a read-back mismatch.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$JobName,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Values,
        [string]$ContainerName,
        [int[]]$Waits = @(20, 20, 20, 20, 20, 20),
        [scriptblock]$Sleep
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName"
    $pick = {
        param($jobObj)
        $cs = @($jobObj.properties.template.containers)
        if ("$ContainerName".Trim()) { return (@($cs | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1) }
        if ($cs.Count -eq 1) { return $cs[0] }
        return $null
    }
    if (-not $Values.Count) { return [pscustomobject]@{ written = @() } }
    # The GET is inside the retried write: a read taken BEFORE a wait would PATCH back a template that is stale by then.
    $writeAll = {
        $job = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
        if (-not $job) { throw "Set-PimAcaJobEnvValues: job '$JobName' not found in $ResourceGroup." }
        $target = & $pick $job
        if (-not $target) { throw "Set-PimAcaJobEnvValues: pass -ContainerName; '$JobName' has $(@($job.properties.template.containers).Count) containers." }
        $envList = New-Object System.Collections.Generic.List[object]
        foreach ($v in @($target.env)) { if ($v -and -not $Values.Contains("$($v.name)")) { $envList.Add($v) | Out-Null } }
        foreach ($k in @($Values.Keys)) { $envList.Add([pscustomobject]@{ name = "$k"; value = "$($Values[$k])" }) | Out-Null }
        $target | Add-Member -NotePropertyName 'env' -NotePropertyValue @($envList.ToArray()) -Force
        Invoke-PimArm -Method PATCH -Path $path -Body @{ properties = @{ template = $job.properties.template } } -ApiVersion $script:PimAcaApi
    }
    [void](Invoke-PimArmBusyRetry -Write $writeAll -Waits $Waits -Sleep $Sleep)
    $back = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    $bt = & $pick $back
    foreach ($k in @($Values.Keys)) {
        $stored = $null
        foreach ($v in @($bt.env)) { if ($v -and "$($v.name)" -eq "$k") { $stored = "$($v.value)"; break } }
        if ($null -eq $stored) { throw "Set-PimAcaJobEnvValues [$JobName]: wrote $k but it is ABSENT on read-back." }
        if ($stored -cne "$($Values[$k])") { throw "Set-PimAcaJobEnvValues [$JobName]: wrote $k but read back a DIFFERENT value (wrote $("$($Values[$k])".Length) chars, read back $($stored.Length))." }
    }
    return [pscustomobject]@{ written = @(@($Values.Keys) | ForEach-Object { "$_" }) }
}

function Get-PimAcaImageRepo {
    <#
      The REPOSITORY half of a container image reference, with the tag or digest removed.

        acr.azurecr.io/pim-manager:2.4.304        -> acr.azurecr.io/pim-manager
        acr.azurecr.io/pim-manager@sha256:abc...  -> acr.azurecr.io/pim-manager
        acr.azurecr.io/pim-manager                -> acr.azurecr.io/pim-manager

      Pure, so the comparison that decides WHICH jobs an unattended updater is allowed to touch is
      provable offline. 🪤 The colon test must be anchored past the last '/': a registry may carry a
      PORT (`registry:5000/pim-manager`), and splitting on the first colon would turn that into the
      repository "registry", matching everything and nothing.
    #>
    param([string]$Image)
    $s = "$Image".Trim()
    if (-not $s) { return '' }
    $at = $s.IndexOf('@')
    if ($at -ge 0) { return $s.Substring(0, $at) }
    $slash = $s.LastIndexOf('/')
    $colon = $s.LastIndexOf(':')
    if ($colon -gt $slash) { return $s.Substring(0, $colon) }
    $s
}

function Get-PimAcaJobRollPlan {
    <#
      §53.5 -- WHICH jobs in this environment the nightly updater should roll.

      The updater used to roll a hardcoded three: the Manager, the tick job, and itself. Every other
      job in the resource group then drifted FOREVER. Measured at a managed tenant, where a green update
      execution left `ca-pim-downlink-s6` on a digest carrying NO TAG AT ALL -- a dangling manifest
      from a build whose tag had since moved, i.e. the job was running code nobody could name. MSP
      topologies are exactly where the extra jobs live, so "the three we thought of" was never the
      right set.

      🔒 THE RULE IS "SAME REPOSITORY", NOT "EVERY JOB". An unattended process with Contributor on a
      resource group must not retag a job it knows nothing about -- a customer's own job in the same
      group is not ours to move, and pointing it at the Manager image would break it outright.
      Matching on the repository the target image comes from is the narrowest test that still covers
      every job the solution deploys, present and future.

      🪤 A MULTI-CONTAINER job is SKIPPED, not guessed at. Which container carries the solution's
      image is exactly the ambiguity that made `Set-PimAcaAppImage` refuse a bare [0].

      Returns { repo; roll[]; skip[] } -- pure; no ARM, no side effects.
    #>
    param(
        [object[]]$Jobs,
        [Parameter(Mandatory)][string]$TargetImage,
        [string[]]$Exclude = @()
    )
    $repo = Get-PimAcaImageRepo -Image $TargetImage
    $ex   = @(@($Exclude) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $roll = @(); $skip = @()
    foreach ($j in @($Jobs)) {
        $name = "$($j.name)".Trim()
        if (-not $name) { continue }
        if ($ex -contains $name) {
            $skip += [pscustomobject]@{ name = $name; reason = 'rolled separately' }
            continue
        }
        $cs = @($j.properties.template.containers)
        if ($cs.Count -ne 1) {
            $skip += [pscustomobject]@{ name = $name; reason = "has $($cs.Count) containers -- roll it explicitly" }
            continue
        }
        $cur = Get-PimAcaImageRepo -Image "$($cs[0].image)"
        if (-not $cur) {
            $skip += [pscustomobject]@{ name = $name; reason = 'declares no image' }
            continue
        }
        if ($cur -ine $repo) {
            $skip += [pscustomobject]@{ name = $name; reason = "runs '$cur', not '$repo'" }
            continue
        }
        $roll += [pscustomobject]@{ name = $name; from = "$($cs[0].image)"; state = "$($j.properties.provisioningState)" }
    }
    [pscustomobject]@{ repo = $repo; roll = @($roll); skip = @($skip) }
}

function Test-PimAcaRollNoop {
    <#
      PURE. Is a roll-plan entry ALREADY on the target image (same string, case-insensitive)? Then the updater counts it and
      does not PATCH it. Live 2026-10-24 03:00 (two customer environments, ticket SUP-2026-00307): the nightly run
      re-PATCHed ca-pim-downlink-s6, which the 23:47 roll had already moved to 2.4.672, and ARM answered "HTTP 400
      InvalidRequestContent -- Could not find member 'error' on object of type 'ResourceDefinition'"; the healthy install
      was reported pim-upd-0101 "still on the previous build". The Manager already skips this case ("already on this
      image -- nothing to roll"); the discovered jobs and apps now do the same. A digest target never matches a tag: rolled.
    #>
    # -State (re-review 2026-12-15): on the target image but its last provisioning FAILED = written again (else nothing ever repairs
    # it and every run reports it as not verified). '' = not known: as before.
    param([AllowEmptyString()][string]$From, [AllowEmptyString()][string]$TargetImage, [AllowEmptyString()][string]$State = '')
    if ("$State".Trim() -match '(?i)^(Failed|Canceled)$') { return $false }
    $f = "$From".Trim(); $t = "$TargetImage".Trim()
    return ([bool]($f -and $t -and $f -ieq $t))
}

function Get-PimAcaNotVerified {
    <#
      DEPLOY-3 v2 (3.1.93 review A1): the updater moves ITSELF only after every other component was rolled AND VERIFIED HEALTHY.
      A roll that ARM accepted proves nothing yet (Set-PimAcaAppImage / Set-PimAcaJobImage do not wait). This reads every named
      component back until it is proven or -TimeoutSeconds is over:
        job   its template names -TargetImage and its provisioning ended 'Succeeded' (a job that is gone = nothing to prove)
        app   provisioning 'Succeeded', its template names the image AND the active (latest READY) revision runs that image and
              is not Failed / Degraded / Unhealthy (the Manager's own health rule; a scale-to-zero app is healthy)
      -> @( { name; why } ), one per component that is NOT proven; empty = all verified. Never throws: a read that fails is
      asked again, and at the end it is 'could not be read' -- never taken as healthy. Reads only.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$TargetImage,
          [string[]]$Jobs = @(), [string[]]$Apps = @(), [int]$TimeoutSeconds = 300, [int]$PollSeconds = 10, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $open = New-Object System.Collections.Generic.List[object]
    foreach ($n in @($Jobs | Where-Object { "$_".Trim() } | Select-Object -Unique)) { $open.Add([pscustomobject]@{ kind = 'job'; name = "$n"; why = 'not read' }) }
    foreach ($n in @($Apps | Where-Object { "$_".Trim() } | Select-Object -Unique)) { $open.Add([pscustomobject]@{ kind = 'app'; name = "$n"; why = 'not read' }) }
    $waited = 0
    while ($open.Count) {
        foreach ($c in @($open.ToArray())) {
            $why = ''; $final = $false
            try {
                $type = if ($c.kind -eq 'job') { 'jobs' } else { 'containerApps' }
                $o = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/$type/$($c.name)"
                $img = "$(@($o.properties.template.containers)[0].image)"; $st = "$($o.properties.provisioningState)"
                if ($img -ine $TargetImage) { $why = "names '$img'" }
                elseif ($st -match '(?i)^(Failed|Canceled)$') { $why = "its provisioning ended '$st'"; $final = $true }
                elseif ($st -and $st -notmatch '(?i)^Succeeded$') { $why = "its provisioning is still '$st'" }
                elseif ($c.kind -eq 'app' -and -not (Get-PimAcaRevisionReadiness -App $o).ready) { $why = (Get-PimAcaRevisionReadiness -App $o).detail }   # UPDATE-REALLY-SERVES-1
                elseif ($c.kind -eq 'app') {
                    $rev = Get-PimAcaActiveRevision -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $c.name
                    $rImg = if ($rev) { "$(@($rev.properties.template.containers)[0].image)" } else { '' }
                    if (-not $rev) { $why = 'has no active revision' }
                    elseif ($rImg -ine $TargetImage) { $why = "the new revision is not ready: '$($rev.name)' still serves '$rImg'" }
                    elseif ("$($rev.properties.runningState)" -match '(?i)^(Failed|Degraded)$' -or "$($rev.properties.healthState)" -match '(?i)^Unhealthy$') { $why = "revision '$($rev.name)' is $($rev.properties.runningState) / $($rev.properties.healthState)" }
                    elseif ("$($rev.properties.runningState)" -match '(?i)^Activat') { $why = "revision '$($rev.name)' is still starting ($($rev.properties.runningState))" }
                }
            } catch {
                $m = (("$($_.Exception.Message)") -split "`n")[0]
                if ($c.kind -eq 'job' -and $m -match '(?i)HTTP 404|ContainerAppsJobNotFound') { $why = '' } else { $why = "could not be read ($m)" }
            }
            $c.why = $why
            if (-not $why) { [void]$open.Remove($c) } elseif ($final) { $c | Add-Member -NotePropertyName 'final' -NotePropertyValue $true -Force }
        }
        if (-not @($open | Where-Object { -not $_.PSObject.Properties['final'] }).Count -or $waited -ge $TimeoutSeconds) { break }
        & $Sleep $PollSeconds; $waited += [Math]::Max(1, $PollSeconds)
    }
    return @($open | ForEach-Object { [pscustomobject]@{ name = $_.name; why = $_.why } })
}

function Get-PimAcaJobs {
    <#
      Every Container Apps Job in a resource group. 🪤 LIST, not a per-name GET: the updater does not
      know what else was deployed alongside it, which is the entire point of §53.5.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs"
    @(Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi -All)
}

function Get-PimAcaApps {
    <#
      Every Container App in a resource group (LIST). 2026-10-02: the access request broker (ca-pim-rfa) is an APP running
      the same image as the Manager, and the updater only knew the Manager by name -- measured on internal, the broker
      stayed on 2.4.478 while ring 1 moved to 2.4.481. The apps go through the same "same repository" plan as the jobs.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps"
    @(Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi -All)
}

function Set-PimAcaJobEnvValue {
    <#
      Add or update ONE environment variable on a Container Apps Job, leaving the rest alone.

      🔴 READ-MODIFY-WRITE, NEVER A FRAGMENT PATCH. A PATCH carrying only the one variable replaces
      the whole container array and takes every other variable with it -- which on the update job
      would delete PIM_SubscriptionId / PIM_ResourceGroup / PIM_ManagerApp and leave a job that
      starts, reads nothing, and exits 2 every night. Same lesson as Set-PimAcaAppImage, and the
      same reason `az containerapp job update` gets --set-env-vars rather than --replace-env-vars.

      Used by §55 to record the version this environment last BUILT, so tomorrow night is a roll
      and not another build.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$JobName,
        [Parameter(Mandatory)][string]$VariableName,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value,
        [string]$ContainerName
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName"
    $job = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    if (-not $job) { throw "Set-PimAcaJobEnvValue: job '$JobName' not found in $ResourceGroup." }
    $containers = @($job.properties.template.containers)
    if (-not $containers.Count) { throw "Set-PimAcaJobEnvValue: '$JobName' declares no containers." }
    $target = if ("$ContainerName".Trim()) {
                  @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
              } elseif ($containers.Count -eq 1) { $containers[0] } else { $null }
    if (-not $target) { throw "Set-PimAcaJobEnvValue: pass -ContainerName; '$JobName' has $($containers.Count) containers." }

    $envList = New-Object System.Collections.Generic.List[object]
    $found = $false
    foreach ($v in @($target.env)) {
        if (-not $v) { continue }
        if ("$($v.name)" -eq $VariableName) {
            $envList.Add([pscustomobject]@{ name = $VariableName; value = $Value }) | Out-Null
            $found = $true
        } else { $envList.Add($v) | Out-Null }
    }
    if (-not $found) { $envList.Add([pscustomobject]@{ name = $VariableName; value = $Value }) | Out-Null }
    $target | Add-Member -NotePropertyName 'env' -NotePropertyValue @($envList.ToArray()) -Force

    $res = Invoke-PimArm -Method PATCH -Path $path -Body @{ properties = @{ template = $job.properties.template } } -ApiVersion $script:PimAcaApi

    # 🔴 B9 (2026-09-10) -- AN ENV VAR THAT LOOKS SET AND IS NOT IS INVISIBLE UNTIL 03:00.
    # A customer environment's PIM_UPDATE_SOURCE_URL had been TRUNCATED AT THE FIRST '&' -- stored as 88 chars
    # whose only query parameter was 'spr', with NO sig=. Every fetch went out ANONYMOUS, storage
    # answered 409 "Public access is not permitted", and the updater correctly refused to roll. The
    # environment sat a release behind and the stored value looked perfectly plausible.
    # 🪤 The cause was `az ... --set-env-vars`: az is az.cmd, cmd.exe treats '&' as a command
    # separator, and the value is cut WITHOUT ERROR. Third member of a family this repo has already
    # recorded twice (§46.1 the cost --query, §53.4c the az rest body). It fails OPEN every time.
    # 🔑 This path is ARM REST and never goes near cmd.exe, so it cannot truncate -- but "cannot"
    # was also true of the other two until it was not. A write that is not verified is a hope, so
    # READ IT BACK and compare. One GET, on a path that runs nightly at most.
    try {
        $back = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
        $bc = @($back.properties.template.containers)
        $bt = if ("$ContainerName".Trim()) {
                  @($bc | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
              } elseif ($bc.Count -eq 1) { $bc[0] } else { $null }
        $stored = $null
        foreach ($v in @($bt.env)) { if ($v -and "$($v.name)" -eq $VariableName) { $stored = "$($v.value)"; break } }
        if ($null -eq $stored) { throw "wrote $VariableName but it is ABSENT on read-back." }
        if ($stored -ne $Value) {
            # 🔒 Never echo the value -- these carry SAS signatures. Lengths localise a truncation
            # precisely enough, and a truncation is exactly what this exists to catch.
            throw ("wrote $VariableName but the store returned a DIFFERENT value (wrote " +
                   "$($Value.Length) chars, read back $($stored.Length)). A value cut at the first " +
                   '& is the known shape -- never write one through az/cmd.exe.')
        }
    } catch { throw "Set-PimAcaJobEnvValue [$JobName]: $($_.Exception.Message)" }
    return $res
}

function Set-PimAcaAppEnvValue {
    <#
      Add or update ONE environment variable on a Container APP's container, leaving the rest alone, and READ IT BACK.
      The app counterpart of Set-PimAcaJobEnvValue -- same rule, same reason: a fragment PATCH replaces the container
      array and takes every other variable with it, so the app is GET, the one variable set inside what came back,
      and the whole template written again. The write creates a new revision (that is how Container Apps applies
      an env change). REQ-F: tools/setup/Set-PimEmergencyPassphrase.ps1 sets PIM_EmergencyVault on ca-pim-manager.
      Returns @{ changed; value } -- changed=$false when the variable already held the value (nothing written).
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$VariableName,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value,
        [string]$ContainerName
    )
    $path = Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
    $pick = {
        param($appObj)
        $cs = @($appObj.properties.template.containers)
        if ("$ContainerName".Trim()) { return (@($cs | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1) }
        if ($cs.Count -eq 1) { return $cs[0] }
        return $null
    }
    $app = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    if (-not $app) { throw "Set-PimAcaAppEnvValue: container app '$Name' not found in $ResourceGroup." }
    $target = & $pick $app
    if (-not $target) { throw "Set-PimAcaAppEnvValue: pass -ContainerName; '$Name' has $(@($app.properties.template.containers).Count) containers. Refusing to guess." }
    foreach ($v in @($target.env)) { if ($v -and "$($v.name)" -eq $VariableName -and "$($v.value)" -eq $Value -and -not "$($v.secretRef)".Trim()) { return [pscustomobject]@{ changed = $false; value = $Value } } }
    $envList = New-Object System.Collections.Generic.List[object]
    $found = $false
    foreach ($v in @($target.env)) {
        if (-not $v) { continue }
        if ("$($v.name)" -eq $VariableName) { $envList.Add([pscustomobject]@{ name = $VariableName; value = $Value }) | Out-Null; $found = $true }
        else { $envList.Add($v) | Out-Null }
    }
    if (-not $found) { $envList.Add([pscustomobject]@{ name = $VariableName; value = $Value }) | Out-Null }
    $target | Add-Member -NotePropertyName 'env' -NotePropertyValue @($envList.ToArray()) -Force
    [void](Invoke-PimArm -Method PATCH -Path $path -Body @{ properties = @{ template = $app.properties.template } } -ApiVersion $script:PimAcaApi)
    $back = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    $bt = & $pick $back
    $stored = $null
    foreach ($v in @($bt.env)) { if ($v -and "$($v.name)" -eq $VariableName) { $stored = "$($v.value)"; break } }
    if ($null -eq $stored) { throw "Set-PimAcaAppEnvValue [$Name]: wrote $VariableName but it is ABSENT on read-back." }
    if ($stored -ne $Value) { throw "Set-PimAcaAppEnvValue [$Name]: wrote $VariableName but read back a DIFFERENT value (wrote $($Value.Length) chars, read back $($stored.Length))." }
    return [pscustomobject]@{ changed = $true; value = $stored }
}

# ---- SHARED-IMAGE-JOB-ADOPT-1 (PIM side): the switch, the tags and the version read --------------------------------------------
# Invardia's shared image-update job (engine/_shared/vendor/image-update) reads three tags the PRODUCT writes: invardia-image (the
# map entry the resource runs), invardia-code-version (the code it runs) and, on the updater, invardia-updater-phase (mid-roll
# marker: anything but '' / 'idle' / 'done' = the shared job waits). The job itself is made and kept by PIM-SharedImageJob.ps1.
# update-job-entry.ps1 calls all of it ONLY when Test-PimIuAdoptOn says on. Functions, not $script: tables (the child-scope
# trap). ASCII only.
function Get-PimIuMinToolVersion {
    <# PURE. LITERAL. The first shared tool version PIM runs at installs (Invardia ruling (2), 2026-12-14): it scales a private
       install's build pool, keeps the updater's last-known-good image in its clean-up and reads the Community archive. An older
       vendored tool is a placeholder: nothing of the adoption runs with it (Test-PimIuAdoptOn). #>
    return '0.2.21'
}
function Test-PimIuAdoptOn {
    <# PURE. Is the adoption on in this run? -Value = the updater's PIM_IU_ADOPT: '1' / 'true' / 'on' / 'yes' = on (a drill); any
       other value that is set = off (the support switch). Not set = on when the vendored tool (-ToolVersion, its VERSION file)
       is Get-PimIuMinToolVersion or newer; an unreadable version = off. #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [AllowNull()][AllowEmptyString()][string]$ToolVersion = '')
    $v = "$Value".Trim()
    if ($v) { return [bool]($v -match '^(?i)(1|true|on|yes)$') }
    $t = "$ToolVersion".Trim()
    if ($t -notmatch '^\d+\.\d+\.\d+$') { return $false }
    return ([version]$t -ge [version](Get-PimIuMinToolVersion))
}
function Get-PimIuTagNames {
    <# PURE. LITERAL. The tag names exactly as the shared tool reads them ($script:IuTag Component / Code / UpdaterPhase). #>
    return [ordered]@{ image = 'invardia-image'; code = 'invardia-code-version'; phase = 'invardia-updater-phase'; pending = 'invardia-updater-pending' }
}
function Get-PimIuImageId { <# PURE. LITERAL. PIM's ONE image-map entry (invardia-image-map.json components[0].component). #> return 'pim-manager' }
function Get-PimIuDefaultJobName {
    <# PURE. LITERAL. The per-install job (Invardia 2026-12-12). PIM's ops job of the same name lives in PIM's own build resource
       group and is never part of an install. #>
    return 'caj-pim-image-patch'
}
function Get-PimIuTagValue {
    <# PURE. A tag from an ARM resource's 'tags' (pscustomobject from JSON, or a hashtable); '' when absent. -Name is a tag name. #>
    param([AllowNull()][object]$Tags, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Tags) { return '' }
    if ($Tags -is [System.Collections.IDictionary]) { if ($Tags.Contains($Name)) { return "$($Tags[$Name])".Trim() }; return '' }
    $p = $Tags.PSObject.Properties[$Name]
    if ($p) { return "$($p.Value)".Trim() }
    return ''
}
function ConvertTo-PimIuCodeVersion {
    <# PURE. An image tag or version -> the THREE-PART code version (IMAGE-NO-VERSION-1: the code version is x.y.z; a four-part
       x.y.z.N image tag runs code x.y.z). Anything else (empty, a digest, text) -> ''. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $m = [regex]::Match("$Value".Trim(), '^(\d+\.\d+\.\d+)(\.\d+)?$')
    if ($m.Success) { return $m.Groups[1].Value }
    return ''
}
function Get-PimIuCodeProof {
    <#
      PURE. Which code does the Manager run, and WHAT PROVES IT? -> @{ version; source; tag; mismatch }.
        'image'    the image's own version tag (-ImageTag; a four-part tag is returned as it is)
        'updater'  an image by digest that is the very image this updater run started from (-OwnImage = -ManagerImage): its VERSION
                   file (-OwnVersion) is the Manager's code
        'record'   an image by digest whose tag invardia-code-version agrees with the install's recorded release (-RecordVersion)
        'unknown'  none of them: version '' -- never the tag alone (anybody who may write a tag could hold the install back with a
                   raised one or take it to older code with a lowered one), never the record alone (a guess)
      mismatch = the code is proven and the tag says something else. unread = not known only because the recorded release could NOT
      BE READ (-RecordUnread): that says nothing about the tag, so nobody takes it off for it.
    #>
    param([AllowNull()][object]$Tags, [AllowNull()][AllowEmptyString()][string]$ImageTag, [AllowEmptyString()][string]$ManagerImage = '', [AllowEmptyString()][string]$OwnImage = '',
          [AllowEmptyString()][string]$OwnVersion = '', [AllowEmptyString()][string]$RecordVersion = '', [bool]$RecordUnread = $false)
    $t = Get-PimIuTagValue -Tags $Tags -Name (Get-PimIuTagNames).code
    $o = @{ version = ''; source = 'unknown'; tag = $t; mismatch = $false; unread = $false }
    $own = ConvertTo-PimIuCodeVersion -Value $OwnVersion; $rec = ConvertTo-PimIuCodeVersion -Value $RecordVersion
    if (ConvertTo-PimIuCodeVersion -Value $ImageTag) { $o.version = "$ImageTag".Trim(); $o.source = 'image' }
    elseif ($own -and "$ManagerImage".Trim() -match '@sha256:[0-9a-fA-F]{64}$' -and "$OwnImage".Trim() -ieq "$ManagerImage".Trim()) { $o.version = $own; $o.source = 'updater' }
    elseif ($rec -and $t -ceq $rec) { $o.version = $rec; $o.source = 'record' }
    $o.unread = [bool](-not $o.version -and $RecordUnread)
    $o.mismatch = [bool]($o.version -and $t -and $t -cne (ConvertTo-PimIuCodeVersion -Value $o.version))
    return $o
}
function Get-PimIuRunningCodeVersion {
    <#
      PURE. The code version the Manager runs (the version the plan, the records and the reports use). -Adopt $false = -ImageTag as
      given, byte for byte (today's read). On: Get-PimIuCodeProof's version; not proven = -ImageTag as given ('' for an image by
      digest) = the code is NOT KNOWN.
    #>
    param([AllowNull()][object]$Tags, [AllowNull()][AllowEmptyString()][string]$ImageTag, [bool]$Adopt = $false, [AllowEmptyString()][string]$ManagerImage = '',
          [AllowEmptyString()][string]$OwnImage = '', [AllowEmptyString()][string]$OwnVersion = '', [AllowEmptyString()][string]$RecordVersion = '', [bool]$RecordUnread = $false)
    if (-not $Adopt) { return "$ImageTag" }
    $pf = Get-PimIuCodeProof -Tags $Tags -ImageTag $ImageTag -ManagerImage $ManagerImage -OwnImage $OwnImage -OwnVersion $OwnVersion -RecordVersion $RecordVersion
    if ($pf.version) { return "$($pf.version)" }
    return "$ImageTag"
}
function Get-PimIuCodeFloor {
    <# PURE. The highest code this install is KNOWN to have had (its recorded release, this updater's own version): what an update is
       measured against while the running code is not known -- so "not known" never becomes a downgrade. '' = nothing known. #>
    param([AllowEmptyString()][string]$OwnVersion = '', [AllowEmptyString()][string]$RecordVersion = '')
    $v = @(@($OwnVersion, $RecordVersion) | ForEach-Object { ConvertTo-PimIuCodeVersion -Value $_ } | Where-Object { $_ } | Sort-Object { [version]$_ } -Descending)
    if ($v.Count) { return "$($v[0])" }
    return ''
}
function Get-PimIuKeepImage {
    <#
      PURE. The release the ring approves is the code the Manager ALREADY runs and its image is named by digest (the shared job
      put a newer Microsoft image under the same code) -> that image = this run's target, so a nightly run never rolls an
      install back to the release's own, older image. '' = the plan stands as it is (another version, an image with a version
      tag, another repository, no version).
    #>
    param([AllowNull()][AllowEmptyString()][string]$ManagerImage, [AllowNull()][AllowEmptyString()][string]$RunningCode,
          [AllowNull()][AllowEmptyString()][string]$TargetVersion, [AllowNull()][AllowEmptyString()][string]$TargetImage)
    $img = "$ManagerImage".Trim()
    if ($img -notmatch '@sha256:[0-9a-fA-F]{64}$') { return '' }
    $run = ConvertTo-PimIuCodeVersion -Value $RunningCode
    # the code the target carries: an older image-only build of the same code (its fourth part) is the same code
    if (-not $run -or (ConvertTo-PimIuCodeVersion -Value $TargetVersion) -cne $run) { return '' }
    if ((Get-PimAcaImageRepo -Image $img) -ine (Get-PimAcaImageRepo -Image "$TargetImage")) { return '' }
    return $img
}
function ConvertTo-PimIuStage {
    <# PURE. The updater's effective ring ('0'..'3') -> IU_STAGE ('ring0'..'ring3', the shared tool's $script:IuStages); else ''. #>
    param([AllowNull()][AllowEmptyString()][string]$Ring)
    $r = "$Ring".Trim()
    if ($r -match '^[0-3]$') { return "ring$r" }
    return ''
}
function Test-PimIuPhaseStale {
    <# PURE. A mid-roll marker left by a run that ended without clearing it (a throw past every exit path): stale only when
       the marker says mid-roll AND no other updater execution runs ($false). Unreadable ($null) = kept (never guessed). With
       -RunStartUtc (when THIS run started): a marker set at or after it belongs to a run that is younger, or not seen yet = kept. #>
    param([AllowNull()][AllowEmptyString()][string]$Phase, [AllowNull()][object]$OtherRunning, [AllowNull()][object]$RunStartUtc = $null)
    $p = "$Phase".Trim()
    if ($p -in @('', 'idle', 'done')) { return $false }
    $at = [datetimeoffset]::MinValue
    if ($RunStartUtc -is [datetime] -and $p -match '^rolling\|(.+)$' -and [datetimeoffset]::TryParse($Matches[1], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at) -and $at.UtcDateTime -ge $RunStartUtc.ToUniversalTime()) { return $false }
    return ($OtherRunning -is [bool] -and $OtherRunning -eq $false)
}
function Get-PimIuResourceId {
    <# PURE. The ARM id of a PIM app ('app') or job ('job'). #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][ValidateSet('app', 'job')][string]$Kind, [Parameter(Mandatory)][string]$Name)
    $t = if ($Kind -eq 'app') { 'containerApps' } else { 'jobs' }
    "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/$t/$Name"
}
function Get-PimIuTagsNow {
    <# One read of a resource's tags (-Path = its Microsoft.Resources/tags/default); $null when it could not be read. #>
    param([Parameter(Mandatory)][string]$Path)
    try { return (Invoke-PimArm -Method GET -ApiVersion '2021-04-01' -Path $Path).properties.tags } catch { return $null }
}
function Remove-PimIuResourceTag {
    <# ONE tag taken off a resource (the tag merge's operation Delete; every other tag stays), read back. Not there = ok, nothing
       written. Never throws. -> @{ ok; changed; detail } #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][ValidateSet('app', 'job')][string]$Kind,
          [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Tag, [int[]]$Waits = @(10, 20, 30), [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $path = (Get-PimIuResourceId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind $Kind -Name $Name) + '/providers/Microsoft.Resources/tags/default'
    try {
        $now = (Invoke-PimArm -Method GET -ApiVersion '2021-04-01' -Path $path).properties.tags
        $old = Get-PimIuTagValue -Tags $now -Name $Tag
        if (-not $old) { return [pscustomobject]@{ ok = $true; changed = $false; detail = "$Name`: no tag $Tag" } }
        [void](Invoke-PimArmBusyRetry -Waits $Waits -Sleep $Sleep -Write { Invoke-PimArm -Method PATCH -ApiVersion '2021-04-01' -Path $path -Body @{ operation = 'Delete'; properties = @{ tags = @{ $Tag = $old } } } })
        foreach ($rbWait in @(0, 2, 3)) {
            if ($rbWait) { & $Sleep $rbWait }
            $back = (Invoke-PimArm -Method GET -ApiVersion '2021-04-01' -Path $path).properties.tags
            if (-not (Get-PimIuTagValue -Tags $back -Name $Tag)) { return [pscustomobject]@{ ok = $true; changed = $true; detail = "$Name`: tag $Tag removed (it said '$old'; read back)" } }
        }
        return [pscustomobject]@{ ok = $false; changed = $true; detail = "$Name`: tag $Tag is still there after it was removed" }
    } catch { return [pscustomobject]@{ ok = $false; changed = $false; detail = "$Name`: tag $Tag not removed ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}
function Set-PimIuResourceTags {
    <#
      ONE ARM tag MERGE on a resource (Microsoft.Resources/tags/default, operation Merge: the customer's own tags and every other
      tag stay; nothing of the template is sent), then READ BACK: every tag written must read back exactly. Never throws.
      A resource that is busy (409 OperationInProgress: its own write a second ago, another writer) is waited for (-Waits), and a
      read-back that still shows the old tags is asked again, three times in all -- one such answer never fails an update.
      Refused before any call: an empty name / value, or a value with a digest ('sha256:' -- design note rule 9, no digest in a tag).
      -> @{ ok; detail }
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][ValidateSet('app', 'job')][string]$Kind, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][System.Collections.IDictionary]$Tags, [int[]]$Waits = @(10, 20, 30), [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    if (-not $Tags.Count) { return [pscustomobject]@{ ok = $false; detail = "$Name`: no tag to write" } }
    $body = [ordered]@{}
    foreach ($k in @($Tags.Keys)) {
        $v = "$($Tags[$k])".Trim()
        if (-not "$k".Trim() -or -not $v) { return [pscustomobject]@{ ok = $false; detail = "$Name`: tag '$k' has no value -- nothing written" } }
        if ($v -match '(?i)sha256:') { return [pscustomobject]@{ ok = $false; detail = "$Name`: tag '$k' would carry a digest -- nothing written" } }
        $body["$k"] = $v
    }
    $path = (Get-PimIuResourceId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind $Kind -Name $Name) + '/providers/Microsoft.Resources/tags/default'
    try {
        [void](Invoke-PimArmBusyRetry -Waits $Waits -Sleep $Sleep -Write { Invoke-PimArm -Method PATCH -ApiVersion '2021-04-01' -Path $path -Body @{ operation = 'Merge'; properties = @{ tags = $body } } })
        $bad = @($body.Keys)
        foreach ($rbWait in @(0, 2, 3)) {
            if ($rbWait) { & $Sleep $rbWait }
            $bt = Get-PimIuTagsNow -Path $path
            $bad = @(@($body.Keys) | Where-Object { (Get-PimIuTagValue -Tags $bt -Name $_) -cne "$($body[$_])" })
            if (-not $bad.Count) { break }
        }
        if ($bad.Count) { return [pscustomobject]@{ ok = $false; detail = "$Name`: written but $($bad -join ', ') did not read back" } }
        return [pscustomobject]@{ ok = $true; detail = "$Name`: $(@(@($body.Keys) | ForEach-Object { "$_=$($body[$_])" }) -join ', ') (read back)" }
    } catch { return [pscustomobject]@{ ok = $false; detail = "$Name`: tags not written ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}
function Set-PimIuUpdaterPhase {
    <# The mid-roll marker on the updater job: -Phase 'rolling' before the roll, written as 'rolling|<the time, ISO UTC>' (the
       shared tool ignores one older than 6 h: a crashed roll never blocks a security image), 'idle' after it. A tag merge +
       read back (Set-PimIuResourceTags). Never throws. -> @{ ok; detail } #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$JobName, [Parameter(Mandatory)][ValidateSet('rolling', 'idle')][string]$Phase, [datetime]$NowUtc = [datetime]::UtcNow)
    $v = if ($Phase -eq 'rolling') { 'rolling|' + $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { $Phase }
    Set-PimIuResourceTags -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind job -Name $JobName -Tags ([ordered]@{ ((Get-PimIuTagNames).phase) = $v })
}
function Get-PimIuWriteTags {
    <# PURE. The FULL tag set a write that puts an image on sends with it: every tag the resource has (-Existing), -Extra over
       them, and invardia-image + invardia-code-version = -CodeVersion -- so the shared job never sees new code under an old code
       tag. $null when there is no three-part code version (then no tags are sent: the ones there stay). #>
    param([AllowNull()][object]$Existing, [AllowNull()][object]$Extra, [AllowEmptyString()][string]$CodeVersion = '')
    if ("$CodeVersion".Trim() -notmatch '^\d+\.\d+\.\d+$') { return $null }
    $t = [ordered]@{}
    foreach ($src in @($Existing, $Extra)) {
        if ($src -is [System.Collections.IDictionary]) { foreach ($k in @($src.Keys)) { $t["$k"] = "$($src[$k])" } }
        elseif ($null -ne $src) { foreach ($pr in $src.PSObject.Properties) { $t[$pr.Name] = "$($pr.Value)" } }
    }
    $n = Get-PimIuTagNames
    $t[$n.image] = Get-PimIuImageId; $t[$n.code] = "$CodeVersion".Trim()
    return $t
}
function Add-PimIuBodyTags {
    <#
      The updater's converge steps write whole job definitions (the documentation job, the wake job, the support read job, the
      database job, the sizes) -- a PUT / PATCH of a PIM job or app that carries PIM's image gets the resource's own tags + the two
      code tags IN THE SAME write; without this such a write would drop them. Any other call, another repository's image, an image
      whose code is not known = -Body as it is. One GET of the resource as it is now; never throws.
    #>
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Path, [AllowNull()][object]$Body, [AllowEmptyString()][string]$ManagerImage = '', [AllowEmptyString()][string]$ManagerCode = '')
    try {
        if ($Method -notin 'PUT', 'PATCH' -or $Body -isnot [System.Collections.IDictionary] -or $Path -notmatch '(?i)/providers/Microsoft\.App/(jobs|containerApps)/[^/?]+(\?|$)') { return $Body }
        $img = "$(@($Body['properties'].template.containers)[0].image)".Trim()
        if (-not $img -or -not $ManagerImage -or (Get-PimAcaImageRepo -Image $img) -ine (Get-PimAcaImageRepo -Image $ManagerImage)) { return $Body }
        $code = if ($img -notmatch '@' -and $img -match ':([^:/]+)$') { ConvertTo-PimIuCodeVersion -Value $Matches[1] } elseif ($img -ieq $ManagerImage) { ConvertTo-PimIuCodeVersion -Value $ManagerCode } else { '' }
        if (-not $code) { return $Body }
        # not there yet (404) = a new job; any other failed read = the tags are not known, so none are sent
        $now = $null; try { $now = Invoke-PimArm -Method GET -Path $Path } catch { if ("$($_.Exception.Message)" -notmatch '(?i)HTTP 404|NotFound') { return $Body } }
        $out = [ordered]@{}; foreach ($k in @($Body.Keys)) { $out["$k"] = $Body[$k] }
        $out['tags'] = Get-PimIuWriteTags -Existing $now.tags -Extra $Body['tags'] -CodeVersion $code
        return $out
    } catch { return $Body }
}
function Invoke-PimIuRollTags {
    <#
      After a roll: invardia-image = PIM's map entry and invardia-code-version = -CodeVersion (three-part) on every resource the
      roll put on the target (-Resources: @{ kind = app|job; name }). One tag merge + read back per resource; a failure is a line,
      never a failed update. No valid code version (a digest-only target) = nothing written, said. -> @{ tagged[]; failed[]; lines[] }
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowEmptyCollection()][object[]]$Resources = @(), [AllowNull()][AllowEmptyString()][string]$CodeVersion)
    $tagged = New-Object System.Collections.Generic.List[string]; $failed = New-Object System.Collections.Generic.List[string]; $lines = New-Object System.Collections.Generic.List[string]
    $cv = "$CodeVersion".Trim()
    if ($cv -notmatch '^\d+\.\d+\.\d+$') {
        $lines.Add("shared image update: no three-part code version for the target ('$cv') -- the invardia-image / invardia-code-version tags are not written")
        return [pscustomobject]@{ tagged = @(); failed = @(); lines = @($lines) }
    }
    $tn = Get-PimIuTagNames
    $seen = @{}
    foreach ($r in @($Resources)) {
        if ($null -eq $r) { continue }
        $n = "$($r.name)".Trim(); $k = "$($r.kind)".Trim()
        if (-not $n -or $k -notin @('app', 'job') -or $seen.ContainsKey("$k/$n")) { continue }
        $seen["$k/$n"] = 1
        $res = Set-PimIuResourceTags -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind $k -Name $n -Tags ([ordered]@{ ($tn.image) = (Get-PimIuImageId); ($tn.code) = $cv })
        if ($res.ok) { $tagged.Add($n) } else { $failed.Add($n) }
        $lines.Add("shared image update tags: $($res.detail)")
    }
    return [pscustomobject]@{ tagged = @($tagged); failed = @($failed); lines = @($lines) }
}
