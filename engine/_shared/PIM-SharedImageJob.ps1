<#
.SYNOPSIS
    SHARED-IMAGE-JOB-ADOPT-1 (framework SHARED-METHOD-1 pick 1, IMAGE-NO-VERSION-1, SEC-LANE-1): the PIM side of Invardia's
    shared image-update job at each install -- the job caj-pim-image-patch that takes Microsoft's newest image under the code
    the install already runs.

.DESCRIPTION
    PIM supplies DATA only: the image map, the job's definition, the tags and the heartbeat fields. The job's logic is
    Invardia's, vendored byte for byte in vendor/image-update (SHA256SUMS.txt, tests/Test-PimSharedImageJob.ps1) -- never edited
    here.

    >>> TO MOVE TO A NEWER SHARED TOOL VERSION (the ONLY two steps):
        1. replace the files of engine/_shared/vendor/image-update with that version's files, byte for byte (.gitattributes is
           PIM's own and stays);
        2. set tool.version in invardia-image-map.json to that version.
        The adoption is on from Get-PimIuMinToolVersion (0.2.21). PIM_IU_ADOPT=0 on the updater switches it off (support), 1 forces
        it on (a drill with an older tool). <<<

    Who does what:
      * the install's own updater (update-job-entry.ps1) makes and keeps the job, every run -- never a hand step. It writes with
        its existing Contributor on the install's resource group; it assigns NO role and creates NO identity.
      * the job runs as the updater's identity id-pim-updater. An updater that still signs in as its system-assigned identity
        cannot give the job that identity with its rights (a role assignment is needed, which the updater may not write):
        nothing is made there and the run says so; after the identity move (Move-PimIdentities.ps1, the Support app) the next
        run makes the job by itself.
      * the install key reaches the job ONLY as a Key Vault reference: the updater's own reference (PIM_UPLINK_KEY, moved by
        PIM-SecretsToKeyVault.ps1) when it has one; else the key is written to the install's own vault through the same guarded
        write and read back. Never a value in the job's definition, never in a line.
      * no install key = no job. A Community install that said no to Invardia loses a job it had.
      * the job runs the image the Manager runs, re-pointed by every run that finds it on another one, read back; equal = no
        write. Nothing is written while the job runs, or while it is between two steps under the same code (it must be able to
        roll back with the image it started with).
      * tool 1.1.0 (IMAGE-JOB-SELF-SWAP-1): the job is in its own map and swaps its OWN image last. When its new image breaks and
        it cannot put itself back (its record says broken, or its last 3 executions on it failed), the updater puts it back on
        the RELEASED image by digest and keeps it there while the Manager runs the image that broke it (IU-SELF-PUTBACK-1).

    OWNER RULE (2026-12-15): "each solution pull every 15 min and updates. running jobs will continue to run, as we rip and replace
    the image". An image swap -- the shared job's or the updater's -- changes definitions only: it never stops, cancels or restarts
    a running execution, and nothing is pushed to or forced on an install.

    ARM through Invoke-PimArm (PIM-Rest.ps1), Key Vault through -Kv { param($Method, $Url, $Body) }. No module, no az CLI. ASCII.
#>
#Requires -Version 7.0

foreach ($__pimIuDep in @(@('Get-PimIuTagNames', 'PIM-ArmContainerApps.ps1'), @('Get-PimWakeSignIn', 'PIM-Wake.ps1'), @('Get-PimSkvVaultChoice', 'PIM-SecretsToKeyVault.ps1'), @(('Test-PimKeyVault' + 'MadeByPim'), 'PIM-KeyVaultPrivate.ps1'))) {
    if (-not (Get-Command $__pimIuDep[0] -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot $__pimIuDep[1]) }
}

# ---- literals (functions: child-scope safe) -----------------------------------------------------------------------------------
function Get-PimIuVendorPath { <# PURE. The vendored shared tool's folder. #> return (Join-Path $PSScriptRoot 'vendor/image-update') }
function Get-PimIuEntryPath { <# PURE. LITERAL. The vendored tool inside PIM's image: what the job runs. #> return '/app/PIM4EntraPS/engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1' }
function Get-PimIuSecretName { <# PURE. LITERAL. The job's Container Apps secret (a Key Vault reference). #> return 'iu-install-key' }
function Get-PimIuCron {
    <# PURE. LITERAL. Every 15 minutes, 7 minutes after the quarter: the updater's own check starts on the quarter hour, so the two
       do not write the same resources in the same minute. #>
    return '7,22,37,52 * * * *'
}
function Get-PimIuEnvNames { <# PURE. LITERAL. The job's own settings (the shared tool's names). #>
    return @('IU_IMAGE_MAP', 'IU_STAGE', 'IU_CHANNEL', 'IU_SUBSCRIPTION', 'IU_RESOURCE_GROUP', 'IU_SELF_JOB', 'IU_REGISTRY', 'IU_CLIENT_ID', 'IU_ACR_AGENT_POOL', 'IU_REPORT', 'IU_INSTALL_KEY') + @(Get-PimIuReportEnvNames) }
function Get-PimIuReportEnvNames { <# PURE. LITERAL. What the job needs to ask the customer's switch itself: the file the tool runs (PIM's own, never another) and
    the store it reads. Server and database under PIM's own names: the tool never looks at them. No secret. #>
    return @('IU_REPORT_HOOK', 'PIM_SqlServer', 'PIM_SqlDatabase') }
function Get-PimIuReportHookPath { <# PURE. LITERAL. The file inside PIM's image the shared tool asks before it reports (from 1.2.5). #> return '/app/PIM4EntraPS/tools/pim-engine/image-report-hook.ps1' }

function Get-PimIuForeignEnvNames { <# PURE. LITERAL. Settings not PIM's own that the job may keep: the customer CA layer's (PIM-CustomerTrust.ps1) and
    the tool's own random start, IU_START_JITTER_SEC (1.2.4: not set = the tool's default, 0 = none). Everything else is
    removed -- IU_ARCHIVE_HOOK / IU_STEP_HOOK name files the tool would RUN. #>
    return @('SSL_CERT_DIR', 'NODE_EXTRA_CA_CERTS', 'IU_START_JITTER_SEC') }

function Get-PimIuToolVersion {
    <# The vendored tool's VERSION ('' when unreadable). #>
    param([string]$Path = (Join-Path (Get-PimIuVendorPath) 'VERSION'))
    try { return "$([IO.File]::ReadAllText($Path))".Trim() } catch { return '' }
}
function Get-PimIuBaseMapText {
    <# The shipped image map (invardia-image-map.json in the solution root; '' when unreadable). #>
    param([string]$Path = (Join-Path $PSScriptRoot '../../invardia-image-map.json'))
    try { return [IO.File]::ReadAllText($Path) } catch { return '' }
}
function Get-PimIuFirstLine { <# PURE. An error's first line. #> param([AllowNull()][object]$ErrorRecord) return (("$($ErrorRecord.Exception.Message)") -split "`n")[0] }

# ---- who and where ------------------------------------------------------------------------------------------------------------
function Get-PimIuChannel {
    <# PURE. The updater's source -> the signed set's channel: invardia = pro, invardia-community = community, anything else = ''. #>
    param([AllowNull()][AllowEmptyString()][string]$Source)
    switch ("$Source".Trim().ToLowerInvariant()) { 'invardia' { return 'pro' } 'invardia-community' { return 'community' } default { return '' } }
}

function Get-PimIuUpdaterIdentity {
    <#
      PURE. The identity the shared job runs as = the one the updater SIGNS IN AS, and only id-pim-updater (the map's job.identity).
      -> @{ ok; resourceId; clientId; reason }. A system-assigned identity or any other name = refused, said.
    #>
    param([AllowNull()][object]$UpdaterJob, [string]$IdentityName = 'id-pim-updater')
    $si = Get-PimWakeSignIn -Resource $UpdaterJob
    if ($si.kind -ne 'user') {
        $why = if ($si.kind -eq 'system') { "the updater signs in as its system-assigned identity, not $IdentityName -- the identity move (Move-PimIdentities.ps1 through the Support app) gives it $IdentityName with its rights; the next update run then makes the job by itself" } else { "the updater's identity could not be read ($($si.reason))" }
        return @{ ok = $false; resourceId = ''; clientId = ''; reason = $why }
    }
    $leaf = ("$($si.resourceId)" -split '/')[-1]
    if ($leaf -ine $IdentityName) { return @{ ok = $false; resourceId = ''; clientId = ''; reason = "the updater signs in as $leaf, not $IdentityName -- the identity move gives it $IdentityName; the next update run then makes the job by itself" } }
    return @{ ok = $true; resourceId = "$($si.resourceId)"; clientId = "$($si.clientId)"; reason = '' }
}

function Get-PimIuResources {
    <#
      PURE. The install's container apps and jobs that run PIM's image -> rows @{ kind (app|job); name; image; tags; fqdn;
      restricted }, sorted by name (the map's text must not change with the order ARM lists them in). Same rule as the updater's
      roll: ONE container, the Manager's repository. The support jobs (caj-pim-supportsql, caj-pim-supportconsent) ARE swapped
      like every other job (Invardia ruling 2026-12-17: an old image there is a security gap).
      IU-SELF-RECORD-1 (2026-12-18): the shared job ITSELF is in its own map too. Left out, the tool never swapped it and never
      read its Microsoft image; it followed only at PIM's next check, and its running-images entry kept the old base.
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [AllowEmptyCollection()][object[]]$Apps = @(), [Parameter(Mandatory)][string]$ManagerImage)
    $repo = Get-PimAcaImageRepo -Image $ManagerImage
    $never = @()
    $rows = foreach ($x in @(@($Apps | Where-Object { $_ } | ForEach-Object { @{ k = 'app'; o = $_ } }) + @($Jobs | Where-Object { $_ } | ForEach-Object { @{ k = 'job'; o = $_ } }))) {
        $n = "$($x.o.name)".Trim().ToLowerInvariant()
        if ($n -notmatch '^[a-z0-9][a-z0-9-]{0,62}$' -or $never -contains $n) { continue }
        $cs = @(@($x.o.properties.template.containers) | Where-Object { $_ })
        if ($cs.Count -ne 1 -or -not $repo -or (Get-PimAcaImageRepo -Image "$($cs[0].image)") -ine $repo) { continue }
        $ing = if ($x.k -eq 'app') { $x.o.properties.configuration.ingress } else { $null }
        [pscustomobject]@{ kind = $x.k; name = $n; image = "$($cs[0].image)"; tags = $x.o.tags; fqdn = "$($ing.fqdn)".Trim(); restricted = [bool]@(@($ing.ipSecurityRestrictions) | Where-Object { $_ }).Count }
    }
    return @(@($rows | Where-Object { $_ }) | Sort-Object -Property kind, name)
}

function New-PimIuInstallMap {
    <#
      PURE. The shipped map (-BaseMapText) for THIS install: the resources that exist here (a managing install's per-tenant jobs
      included), each app with its own health check -- the map's path and healthy codes, plus 403 for an app whose ingress lets
      only listed addresses in (the job's own address is not one of them, before and after a swap alike). An app without an
      ingress has none: the platform's revision health proves it.
      A Community install: its archive is the product's tree at the zip's root -- no archive.root, archive.mount.community applies.
      -> @{ ok; reason; json }. Refused: an unreadable map, the updater not among the resources, no mount for a Community install.
    #>
    param([AllowNull()][AllowEmptyString()][string]$BaseMapText, [AllowEmptyCollection()][object[]]$Resources = @(), [Parameter(Mandatory)][string]$UpdaterJob, [Parameter(Mandatory)][ValidateSet('pro', 'community')][string]$Channel)
    $no = { param($why) return @{ ok = $false; reason = $why; json = '' } }
    $m = $null; try { $m = "$BaseMapText" | ConvertFrom-Json } catch { $m = $null }
    $c = if ($m) { @($m.components)[0] } else { $null }
    if (-not $c) { return (& $no 'the image map could not be read') }
    if ($Channel -eq 'community' -and -not "$($m.archive.mount.community)".Trim()) { return (& $no 'the image map does not say where the Community archive goes in the build (archive.mount)') }
    $rs = @($Resources | Where-Object { $_ })
    if (-not @($rs | Where-Object { $_.kind -eq 'job' -and $_.name -ieq $UpdaterJob }).Count) { return (& $no "the update job $UpdaterJob does not run PIM's image as a single container -- the map would miss it") }
    $okCodes = @(@($c.health.ok) | ForEach-Object { [int]$_ })
    $list = foreach ($r in $rs) {
        $o = [ordered]@{ name = $r.name; kind = $r.kind }
        if ($r.kind -eq 'app' -and $r.fqdn -and "$($c.health.path)") { $o['health'] = [ordered]@{ path = "$($c.health.path)"; ok = @(@($okCodes) + @(if ($r.restricted) { 403 })) } }
        $o
    }
    $comp = [ordered]@{}
    foreach ($p in $c.PSObject.Properties) { if ($p.Name -notin 'health', 'resources') { $comp[$p.Name] = $p.Value } }
    $comp['resources'] = @($list)
    $out = [ordered]@{}
    foreach ($p in $m.PSObject.Properties) { $out[$p.Name] = $(if ($p.Name -eq 'components') { @($comp) } else { $p.Value }) }
    if ($Channel -eq 'community') {
        # the Community archive has no top folder (the tool reads only names under archive.root): no root, the mount puts the tree back
        $ar = [ordered]@{}; foreach ($p in $m.archive.PSObject.Properties) { if ($p.Name -ne 'root') { $ar[$p.Name] = $p.Value } }
        $out['archive'] = $ar
    }
    return @{ ok = $true; reason = ''; json = (ConvertTo-Json -InputObject $out -Depth 12 -Compress) }
}

# ---- the install key ------------------------------------------------------------------------------------------------------------
function Get-PimIuUpdaterKeyReference {
    <# PURE. The updater's own Key Vault reference of PIM_UPLINK_KEY, readable with a user-assigned identity ->
       @{ url; identity } or $null (no such setting, or its secret is a value). #>
    param([AllowNull()][object]$UpdaterJob)
    $names = @(Get-PimSkvUplinkKeyAcaSecrets -Resource $UpdaterJob)
    if ($names.Count -ne 1) { return $null }
    $s = @(@($UpdaterJob.properties.configuration.secrets) | Where-Object { $_ -and "$($_.name)" -ceq $names[0] })[0]
    $u = "$($s.keyVaultUrl)".Trim(); $i = "$($s.identity)".Trim()
    if ($u -notmatch '^https://[a-z0-9-]{3,24}\.vault\.azure\.net/secrets/[A-Za-z0-9-]{1,127}(/[0-9a-f]{32})?$' -or $i -notmatch '(?i)/userAssignedIdentities/[^/]+$') { return $null }
    return @{ url = $u; identity = $i }
}

function Resolve-PimIuKeyReference {
    <#
      The Key Vault reference of the install key for the shared job -> @{ ok; url; identity; reason }. The updater's own
      reference when it has one. Else the key this run uses (-Key, claimed into the store) goes into the install's OWN vault as
      <job>-pim-uplink-key through the guarded write of PIM-SecretsToKeyVault.ps1 (the same value is reused, read back by
      SHA-256), written and later read by the updater's identity -- the right it was given for exactly that (Key Vault Secrets
      Officer on that vault, given by the Support app). No right, no vault = said, nothing made. Never grants.
    #>
    param([Parameter(Mandatory)][object]$UpdaterJob, [Parameter(Mandatory)][string]$IdentityId, [Parameter(Mandatory)][AllowEmptyString()][string]$Key,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][scriptblock]$Kv, [string]$JobName = (Get-PimIuDefaultJobName),
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $no = { param($why) return @{ ok = $false; url = ''; identity = ''; reason = $why } }
    $own = Get-PimIuUpdaterKeyReference -UpdaterJob $UpdaterJob
    if ($own) { return @{ ok = $true; url = $own.url; identity = $own.identity; reason = '' } }
    try {
        $vaults = @(Invoke-PimArm -Method GET -ApiVersion (Get-PimSkvApi).kv -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults" -All | Where-Object { $_ })
        $ch = Get-PimSkvVaultChoice -Vaults $vaults -ByMarks   # VAULT-CHOICE-BY-MARKS-1: the ONE vault with PIM's marks, never another beside it
        if (-not $ch.ok) { return (& $no $ch.reason) }
        $sn = ConvertTo-PimSkvVaultSecretName -Resource $JobName -Secret 'pim-uplink-key'
        $put = { [void](Invoke-PimSkvVaultPut -Kv $Kv -VaultUri $ch.uri -Name $sn -Value $Key -Resource $JobName -OwnVaultName $ch.name -UplinkKey) }
        try { & $put }
        catch {
            # deleted with the job when this install said no, and still kept by the vault (409): recovered, then written. Never purged.
            if ("$($_.Exception.Message)" -notmatch '(?i)\b409\b|recoverable') { throw }
            $vb = "$("$($ch.uri)".TrimEnd('/'))"; $va = "api-version=$((Get-PimSkvApi).kvData)"
            [void](& $Kv 'POST' "$vb/deletedsecrets/$sn/recover?$va" $null)
            for ($t = 0; $t -lt 8 -and -not (Invoke-PimSkvGet -Seam $Kv -Path "$vb/secrets/$sn`?$va"); $t++) { & $Sleep 5 }
            & $put
        }
        return @{ ok = $true; url = "$("$($ch.uri)".TrimEnd('/'))/secrets/$sn"; identity = $IdentityId; reason = '' }
    } catch {
        $kw = Protect-PimSkvText -Text (Get-PimIuFirstLine $_) -Values @($Key)
        $kh = $(if ($kw -match '(?i)\b40[13]\b|Forbidden|Unauthorized') { "the updater's identity needs $(Get-PimSkvOfficerRoleName) on that vault, given once by the Support app" } else { 'the next check tries again' })
        # PRIVATE-NAME-CHECK-1: the vault's name is not known here = one record is missing in the customer's own zone; said with zone and record
        if ("$kw" -match '(?i)name or service not known|no such host is known' -and (Get-Command Get-PimPrivateNameTask -ErrorAction SilentlyContinue)) { return (& $no "$(Get-PimPrivateNameTask -VaultName "$($ch.name)"); then the image update job is made by itself") }
        return (& $no "the install key could not be put in the install's own Key Vault ($kw) -- $kh")
    }
}

# ---- the job --------------------------------------------------------------------------------------------------------------------
function Get-PimIuReportHook {
    <# PURE. IMAGE-STATUS-15MIN-1 point 5: what the job asks the customer's switch with, itself, at every run -> $null | @{ path; server;
       database }. The shared tool (from 1.2.5) then asks only that file and ignores IU_REPORT, which PIM therefore keeps 'off' always:
       an older tool knows no such file, so it reports nothing (Invardia 2026-12-19). The store is not known this run (-Server /
       -Database) = what the job has; not known at all = no file, no report. #>
    param([AllowNull()][object]$Job, [AllowEmptyString()][string]$Server = '', [AllowEmptyString()][string]$Database = '')
    $srv = "$Server".Trim(); $db = "$Database".Trim()
    if (-not $srv -or -not $db) {
        $have = @{}; foreach ($e in @(@(@($(if ($Job) { $Job.properties.template.containers })) | Where-Object { $_ })[0].env)) { if ($e) { $have["$($e.name)"] = "$($e.value)".Trim() } }
        $srv = "$($have['PIM_SqlServer'])"; $db = "$($have['PIM_SqlDatabase'])"
    }
    if ($srv -notmatch '^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})?\.database\.windows\.net$' -or $db -notmatch '^[A-Za-z0-9_-]{1,128}$') { return $null }
    return @{ path = (Get-PimIuReportHookPath); server = $srv; database = $db }
}
function New-PimIuJobSpec {
    <#
      PURE. The job's ARM body, derived from the updater's job (-UpdaterJob, its ARM GET): the same environment, workload profile,
      location and registry pull; schedule every 15 minutes, one replica, no retry, PIM's run limit (the tool ends itself after
      55 minutes); the updater's identity; the install key as a Key Vault reference; the IU_* settings. REFUSED: a registry
      pulled with a password or a system identity. An identity needed only by the platform (a pull, the key reference) is not
      handed to the job's code (lifecycle None). -> @{ ok; reason; resource }.
    #>
    param([Parameter(Mandatory)][object]$UpdaterJob, [Parameter(Mandatory)][hashtable]$Identity, [Parameter(Mandatory)][hashtable]$KeyReference,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][string]$MapJson,
          [Parameter(Mandatory)][string]$Stage, [Parameter(Mandatory)][string]$Channel, [Parameter(Mandatory)][string]$RegistryName, [AllowEmptyString()][string]$AgentPool = '', [AllowNull()][hashtable]$ReportHook = $null, [string]$JobName = (Get-PimIuDefaultJobName))
    $no = { param($why) return @{ ok = $false; reason = $why; resource = $null } }
    $props = $UpdaterJob.properties
    $envId = "$($props.environmentId)".Trim(); if (-not $envId) { $envId = "$($props.managedEnvironmentId)".Trim() }
    if (-not $envId) { return (& $no 'the updater job names no Container Apps environment') }
    $ids = [ordered]@{ "$($Identity.resourceId)" = @{} }
    $extra = New-Object System.Collections.Generic.List[string]
    $attach = { param($id) if (-not @($ids.Keys | Where-Object { $_ -ieq $id }).Count) { $ids["$id"] = @{}; $extra.Add("$id") } }
    $regs = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @(@($props.configuration.registries) | Where-Object { $_ })) {
        $ri = "$($r.identity)".Trim()
        if ("$($r.passwordSecretRef)".Trim() -or $ri -notmatch '(?i)/userAssignedIdentities/[^/]+$') { return (& $no "the updater job pulls its image from $($r.server) without a user-assigned identity") }
        & $attach $ri
        $regs.Add([ordered]@{ server = "$($r.server)"; identity = $ri })
    }
    if (-not $regs.Count) { return (& $no 'the updater job names no registry') }
    & $attach "$($KeyReference.identity)"
    $iuEnv = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @(@('IU_IMAGE_MAP', [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($MapJson))), @('IU_STAGE', $Stage), @('IU_CHANNEL', $Channel), @('IU_SUBSCRIPTION', $SubscriptionId),
                     @('IU_RESOURCE_GROUP', $ResourceGroup), @('IU_SELF_JOB', $JobName), @('IU_REGISTRY', $RegistryName), @('IU_CLIENT_ID', "$($Identity.clientId)"))) { $iuEnv.Add([ordered]@{ name = $p[0]; value = "$($p[1])" }) }
    if ("$AgentPool".Trim()) { $iuEnv.Add([ordered]@{ name = 'IU_ACR_AGENT_POOL'; value = "$AgentPool".Trim() }) }
    $iuEnv.Add([ordered]@{ name = 'IU_REPORT'; value = 'off' })   # always: the hook alone decides (Get-PimIuReportHook)
    if ($ReportHook) { foreach ($p in @(@('IU_REPORT_HOOK', $ReportHook.path), @('PIM_SqlServer', $ReportHook.server), @('PIM_SqlDatabase', $ReportHook.database))) { $iuEnv.Add([ordered]@{ name = $p[0]; value = "$($p[1])" }) } }
    $iuEnv.Add([ordered]@{ name = 'IU_INSTALL_KEY'; secretRef = (Get-PimIuSecretName) })
    $config = [ordered]@{
        triggerType = 'Schedule'; replicaTimeout = 604800; replicaRetryLimit = 0
        scheduleTriggerConfig = [ordered]@{ cronExpression = (Get-PimIuCron); parallelism = 1; replicaCompletionCount = 1 }
        registries = @($regs.ToArray())
        secrets = @([ordered]@{ name = (Get-PimIuSecretName); keyVaultUrl = "$($KeyReference.url)"; identity = "$($KeyReference.identity)" })
    }
    if ($extra.Count) { $config['identitySettings'] = @($extra | ForEach-Object { [ordered]@{ identity = $_; lifecycle = 'None' } }) }
    $p2 = [ordered]@{ environmentId = $envId; configuration = $config
        template = [ordered]@{ containers = @([ordered]@{ name = $JobName; image = $Image; command = @('pwsh'); args = @('-NoProfile', '-NonInteractive', '-File', (Get-PimIuEntryPath)); env = @($iuEnv.ToArray())
                    resources = [ordered]@{ cpu = 0.5; memory = '1Gi' } }) } }
    $wp = "$($props.workloadProfileName)".Trim(); if ($wp) { $p2['workloadProfileName'] = $wp }
    return @{ ok = $true; reason = ''; resource = [ordered]@{ location = "$($UpdaterJob.location)"; tags = [ordered]@{ 'pim-component' = 'image-patch' }; identity = [ordered]@{ type = 'UserAssigned'; userAssignedIdentities = $ids }; properties = $p2 } }
}

function Get-PimIuTrustSecretName { <# PURE. LITERAL. The customer CA layer's secret on an app / job. #> return 'customer-trust-ca' }
function Read-PimIuTrustValue {
    <# READ (POST listSecrets, the read the certificate step uses; no new right). The customer CA certificate the job (-JobPath) holds
       as a value, in memory only; '' = it has none, or it cannot be read. Never throws. #>
    param([Parameter(Mandatory)][string]$JobPath, [Parameter(Mandatory)][string]$ApiVersion)
    try {
        $ls = Invoke-PimArm -Method POST -Path "$JobPath/listSecrets" -Body @{} -ApiVersion $ApiVersion
        return "$(@(@($ls.value) | Where-Object { $_ -and "$($_.name)" -ceq (Get-PimIuTrustSecretName) })[0].value)"
    } catch { return '' }
}

function Test-PimIuTrustVolume {
    <# PURE. Is this volume (-Volume) or mount (-Mount) the customer CA layer's (PIM-CustomerTrust.ps1): the Secret volume
       customer-trust of the secret customer-trust-ca, mounted whole at /mnt/customer-trust? The ONLY one the job may have. #>
    param([AllowNull()][object]$Volume, [AllowNull()][object]$Mount)
    if ($Volume) { return ("$($Volume.name)" -ceq 'customer-trust' -and "$($Volume.storageType)" -ieq 'Secret' -and -not @(@($Volume.secrets) | Where-Object { $_ -and "$($_.secretRef)" -cne 'customer-trust-ca' }).Count) }
    if ($Mount) { return ("$($Mount.volumeName)" -ceq 'customer-trust' -and "$($Mount.mountPath)" -ceq '/mnt/customer-trust' -and -not "$($Mount.subPath)".Trim()) }
    return $false
}

function Get-PimIuJobPatch {
    <#
      PURE. The job as it is (-Job, ARM GET) against the spec -> @{ changed[]; body; refused; corrected[] }. changed empty = nothing
      to write. The body is a PATCH that overlays ONLY what the spec owns on what was read: the container's image, command, args
      and settings. What is neither PIM's nor the customer CA layer's is REMOVED, for it could run something else or put other files
      over the tool's: a setting, a container, an init container, a volume, a mount, an identity. And, only when they differ, the
      trigger, the run limits, the key reference and the registry pull. A size someone set goes back as read, and TAGS ARE NEVER
      SENT (the shared tool keeps its state in them).
      -Defer = parts to leave as they are now ('image', or a setting's name): the tool is between two steps.
      refused = the part that is NOT written, and why: a configuration that holds a secret VALUE is never sent (ARM does not return
      values, the write would wipe it). The other part is still in the body. The ONE exception is the customer CA layer's own
      certificate (secret customer-trust-ca beside its volume): with its value in -SecretValues (name -> value, from listSecrets)
      it goes back exactly as it is. needs[] = the values the caller must read first (then it calls again); not given = refused.
      An image of ANOTHER repository than the Manager's is never left, deferred or not: it is replaced now and listed in corrected.
      waits[] = deferred settings that differ from the install's now (the ring, the edition, the map).
      corrected[] = the differences nothing at the install explains (not the image, the ring, the edition, the map, the build
      pool, a moved key or registry identity): somebody changed the job.
    #>
    param([Parameter(Mandatory)][object]$Job, [Parameter(Mandatory)][System.Collections.IDictionary]$Resource, [AllowEmptyCollection()][string[]]$Defer = @(),
          [AllowNull()][System.Collections.IDictionary]$SecretValues = $null)
    $ch = New-Object System.Collections.Generic.List[string]
    $wantC = $Resource.properties.template.containers[0]; $wantG = $Resource.properties.configuration
    $tpl = $Job.properties.template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30
    $cs = @(@($tpl.containers) | Where-Object { $_ })
    if (-not $cs.Count) { $cs = @([pscustomobject]@{ name = "$($wantC.name)"; image = ''; env = @() }) }
    # the job's own container: the one with its name, else the first; any other goes
    $ix = 0; for ($i = 0; $i -lt $cs.Count; $i++) { if ("$($wantC.name)" -and "$($cs[$i].name)" -ceq "$($wantC.name)") { $ix = $i; break } }
    $c = $cs[$ix]; $c0Image = "$($c.image)"
    for ($i = 0; $i -lt $cs.Count; $i++) { if ($i -ne $ix) { $ch.Add("container $($cs[$i].name) removed") } }
    $foreignImage = [bool]("$($c.image)" -and (Get-PimAcaImageRepo -Image "$($c.image)") -ine (Get-PimAcaImageRepo -Image "$($wantC.image)"))
    $wantImage = $(if ($Defer -contains 'image' -and -not $foreignImage) { "$($c.image)" } else { "$($wantC.image)" })
    if ("$($c.image)" -cne $wantImage) { $ch.Add('image') }
    if ((@($c.command) -join ' ') -cne (@($wantC.command) -join ' ') -or (@($c.args) -join ' ') -cne (@($wantC.args) -join ' ')) { $ch.Add('entry') }
    $own = Get-PimIuEnvNames
    $wantEnv = @(@(@($c.env) | Where-Object { $_ -and $Defer -ccontains "$($_.name)" }) + @(@($wantC.env) | Where-Object { $Defer -cnotcontains "$($_.name)" }))
    $show = { param($e) if ("$($e.secretRef)") { "@$($e.secretRef)" } else { "$($e.value)" } }
    $have = @{}; $twice = @{}
    foreach ($e in @($c.env)) { if ($e -and $own -ccontains "$($e.name)") { if ($have.ContainsKey("$($e.name)")) { $twice["$($e.name)"] = $true }; $have["$($e.name)"] = (& $show $e) } }
    $want = @{}; foreach ($e in $wantEnv) { $want["$($e.name)"] = (& $show $e) }
    $waits = @(foreach ($n in $Defer) { if ($n -cne 'image' -and "$($have[$n])" -cne "$(@(@($wantC.env) | Where-Object { "$($_.name)" -ceq $n } | ForEach-Object { & $show $_ })[0])") { $n } })
    foreach ($n in $own) { if ("$($have[$n])" -cne "$($want[$n])" -or ($twice[$n] -and $Defer -cnotcontains $n)) { $ch.Add($n) } }
    $keepEnv = @($own) + @(Get-PimIuForeignEnvNames)
    $strange = @(@($c.env) | Where-Object { $_ -and "$($_.name)" -cne 'IU_IMAGE_DIGEST' -and $keepEnv -cnotcontains "$($_.name)" } | ForEach-Object { "$($_.name)" })
    # the digest the tool writes beside an image it put on: kept while it names the image the job gets, else it goes (no correction)
    $digest = @(@($c.env) | Where-Object { $_ -and "$($_.name)" -ceq 'IU_IMAGE_DIGEST' })
    if ($digest.Count -eq 1 -and "$($digest[0].value)" -and $wantImage.EndsWith("@$($digest[0].value)", [StringComparison]::OrdinalIgnoreCase)) { $keepEnv += 'IU_IMAGE_DIGEST' } elseif ($digest.Count) { $ch.Add('IU_IMAGE_DIGEST') }
    foreach ($n in $strange) { $ch.Add("setting $n removed") }
    if (@(@($tpl.initContainers) | Where-Object { $_ }).Count) { $ch.Add('init container removed') }
    # volumes and mounts: the customer CA layer's one, whole -- nothing else (a mount over the tool's folder would run other code)
    $volAll = @(@($tpl.volumes) | Where-Object { $_ }); $vol = @($volAll | Where-Object { Test-PimIuTrustVolume -Volume $_ } | Select-Object -First 1)
    $mntAll = @(@($c.volumeMounts) | Where-Object { $_ }); $mnt = @($mntAll | Where-Object { $vol.Count -and (Test-PimIuTrustVolume -Mount $_) } | Select-Object -First 1)
    if ($volAll.Count -ne $vol.Count) { $ch.Add("volume $(@($volAll | Where-Object { -not (Test-PimIuTrustVolume -Volume $_) } | ForEach-Object { "$($_.name)" }) -join ', ') removed") }
    if ($mntAll.Count -ne $mnt.Count) { $ch.Add("mount $(@($mntAll | Where-Object { -not (Test-PimIuTrustVolume -Mount $_) } | ForEach-Object { "$($_.mountPath)" }) -join ', ') removed") }
    $templateChanged = [bool]$ch.Count
    # ---- the configuration: only compared where the spec owns it
    $cfg = $Job.properties.configuration; $cfgWhy = New-Object System.Collections.Generic.List[string]
    if ("$($cfg.triggerType)" -ne 'Schedule' -or "$($cfg.scheduleTriggerConfig.cronExpression)" -cne "$($wantG.scheduleTriggerConfig.cronExpression)") { $cfgWhy.Add('schedule') }
    if ("$($cfg.replicaTimeout)" -ne "$($wantG.replicaTimeout)" -or "$($cfg.replicaRetryLimit)" -ne "$($wantG.replicaRetryLimit)" -or "$($cfg.scheduleTriggerConfig.parallelism)" -ne '1' -or "$($cfg.scheduleTriggerConfig.replicaCompletionCount)" -ne '1') { $cfgWhy.Add('run limits') }
    $ws = $wantG.secrets[0]; $hs = @(@($cfg.secrets) | Where-Object { $_ -and "$($_.name)" -ceq "$($ws.name)" })[0]
    if ("$($hs.keyVaultUrl)" -ine "$($ws.keyVaultUrl)" -or "$($hs.identity)" -ine "$($ws.identity)") { $cfgWhy.Add('install key reference') }
    foreach ($r in @($wantG.registries)) { $hr = @(@($cfg.registries) | Where-Object { $_ -and "$($_.server)" -ieq "$($r.server)" })[0]; if ("$($hr.identity)" -ine "$($r.identity)") { $cfgWhy.Add('registry pull') } }
    $ua = $Job.identity.userAssignedIdentities
    $haveIds = @(if ($ua -is [System.Collections.IDictionary]) { $ua.Keys } elseif ($ua) { $ua.PSObject.Properties.Name })
    $wantIds = @($Resource.identity.userAssignedIdentities.Keys)
    $missingIds = @($wantIds | Where-Object { $id = $_; -not @($haveIds | Where-Object { "$_" -ieq $id }).Count })
    $extraIds = @($haveIds | Where-Object { $id = $_; -not @($wantIds | Where-Object { $_ -ieq "$id" }).Count })
    $hasSystem = ("$($Job.identity.type)" -match '(?i)SystemAssigned')
    if ($missingIds.Count -or $extraIds.Count -or $hasSystem) { $cfgWhy.Add('identity') }
    if (-not $ch.Count -and -not $cfgWhy.Count) { return @{ changed = @(); body = $null; refused = ''; corrected = @(); waits = $waits; needs = @() } }
    $bp = [ordered]@{}; $body = [ordered]@{ properties = $bp }; $refused = ''; $needs = @(); $carry = @{}
    if ($cfgWhy.Count) {
        $valSecrets = @(@($cfg.secrets) | Where-Object { $_ -and "$($_.name)" -cne "$($ws.name)" -and -not "$($_.keyVaultUrl)".Trim() } | ForEach-Object { "$($_.name)" })
        # the customer CA layer's certificate (only beside its own volume) is known: carried as it is. Any other value = as before
        $trustName = Get-PimIuTrustSecretName
        $other = @($valSecrets | Where-Object { $_ -cne $trustName -or -not $vol.Count })
        if ($valSecrets.Count -and -not $other.Count) {
            if ($SecretValues -and "$($SecretValues[$trustName])".Trim()) { $carry[$trustName] = "$($SecretValues[$trustName])" }
            else { $needs = @($trustName); $other = @($trustName) }
        }
        if ($other.Count) { $refused = "$($cfgWhy -join ', '): it holds a secret value ($($other -join ', ')) that a configuration write would wipe"; $cfgWhy.Clear() }
    }
    if ($cfgWhy.Count) {
        $g = [ordered]@{}
        if ($cfg) { foreach ($p in $cfg.PSObject.Properties) { $g[$p.Name] = $p.Value } }
        foreach ($k in 'triggerType', 'scheduleTriggerConfig') { $g[$k] = $wantG[$k] }
        foreach ($k in 'eventTriggerConfig', 'manualTriggerConfig') { if ($g.Contains($k)) { $g.Remove($k) } }
        foreach ($k in 'replicaTimeout', 'replicaRetryLimit') { $g[$k] = $wantG[$k] }
        $g['secrets'] = @(@(@($cfg.secrets) | Where-Object { $_ -and "$($_.name)" -cne "$($ws.name)" } | ForEach-Object {
                    if ($carry.ContainsKey("$($_.name)") -and -not "$($_.keyVaultUrl)".Trim()) { [ordered]@{ name = "$($_.name)"; value = $carry["$($_.name)"] } } else { $_ } }) + @($ws))
        $ownSrv = @($wantG.registries | ForEach-Object { "$($_.server)" })
        $g['registries'] = @(@(@($cfg.registries) | Where-Object { $_ -and $ownSrv -inotcontains "$($_.server)" }) + @($wantG.registries))
        if ($wantG.Contains('identitySettings')) {
            $ownIds = @($wantG.identitySettings | ForEach-Object { "$($_.identity)" })
            $g['identitySettings'] = @(@(@($cfg.identitySettings) | Where-Object { $_ -and $ownIds -inotcontains "$($_.identity)" }) + @($wantG.identitySettings))
        }
        $bp['configuration'] = $g
        if ($missingIds.Count -or $extraIds.Count -or $hasSystem) {
            # a user-assigned identity is taken off by a null value (ARM merges the map)
            $idMap = [ordered]@{}; foreach ($i in $wantIds) { $idMap["$i"] = @{} }; foreach ($i in $extraIds) { $idMap["$i"] = $null }
            $body['identity'] = [ordered]@{ type = 'UserAssigned'; userAssignedIdentities = $idMap }
        }
        if ($g.Contains('identitySettings')) { $g['identitySettings'] = @(@($g['identitySettings']) | Where-Object { $_ -and $wantIds -icontains "$($_.identity)" }) }
    }
    foreach ($w in $cfgWhy) { $ch.Add($w) }
    if ($templateChanged) {
        $c.image = $wantImage
        $c | Add-Member -NotePropertyName command -NotePropertyValue @($wantC.command) -Force
        $c | Add-Member -NotePropertyName args -NotePropertyValue @($wantC.args) -Force
        $c | Add-Member -NotePropertyName env -NotePropertyValue @(@(@($c.env) | Where-Object { $_ -and $own -cnotcontains "$($_.name)" -and $keepEnv -ccontains "$($_.name)" }) + $wantEnv) -Force
        if ($mntAll.Count) { $c.volumeMounts = $mnt }
        if ($volAll.Count) { $tpl.volumes = $vol }
        $tpl | Add-Member -NotePropertyName containers -NotePropertyValue @($c) -Force
        if ($tpl.PSObject.Properties['initContainers']) { $tpl.initContainers = @() }
        $bp['template'] = $tpl
    }
    # what the job asks the switch with: new on it, or no longer for it = PIM's own change; another value = somebody changed it
    $ownMove = @(@(Get-PimIuReportEnvNames) + @('IU_REPORT') | Where-Object { -not "$($have[$_])" -or -not "$($want[$_])" })
    $explained = @($ownMove) + @('image', 'IU_IMAGE_DIGEST', 'IU_STAGE', 'IU_CHANNEL', 'IU_IMAGE_MAP', 'IU_ACR_AGENT_POOL', 'install key reference', 'registry pull')
    return @{ changed = @($ch.ToArray()); body = $(if ($ch.Count) { $body } else { $null }); refused = $refused; waits = $waits; needs = $needs; corrected = @(@(if ($foreignImage) { "image $($c0Image)" }) + @(@($ch) | Where-Object { $_ -notin $explained } | Select-Object -Unique)) }
}
function Get-PimIuBusyReason {
    <#
      PURE. May the job be MOVED (its image) or removed now? '' = yes; else why not. (1) an execution runs: the tool writes its own state on the job
      (one shown running with no end for more than -Hours is a dead record: the tool ends itself after 55 minutes; with no start
      time, the minute in a scheduled execution's name is its age, none = it counts as running). (2) the tool is between two
      steps (invardia-iu-phase) and the job was made or moved for the code the install still runs: it must finish -- and be able
      to roll back -- on the image it started with. A NEW code version always moves it; a code
      version that is not known never does. (What somebody changed on the job is put right in any case: a PATCH of the definition
      never touches the running execution.)
    #>
    param([Parameter(Mandatory)][object]$Job, [AllowNull()][object[]]$Executions, [AllowEmptyString()][string]$CodeVersion = '', [datetime]$NowUtc = [datetime]::UtcNow, [int]$Hours = 2)
    if ($null -eq $Executions) { return 'its executions could not be read' }
    foreach ($x in @($Executions | Where-Object { $_ })) {
        if ("$($x.properties.status)" -notin 'Running', 'Processing' -or "$($x.properties.endTime)".Trim()) { continue }
        $st = [datetimeoffset]::MinValue; $at = $null
        $raw = $x.properties.startTime
        if ($raw -is [datetime]) { $at = $raw.ToUniversalTime() }
        elseif ([datetimeoffset]::TryParse("$raw", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$st)) { $at = $st.UtcDateTime }
        elseif ("$($x.name)" -match '-(\d{8})$') { $at = [datetime]::UnixEpoch.AddMinutes([int]$Matches[1]) }
        if ($null -eq $at -or ($NowUtc - $at).TotalHours -lt $Hours) { return "it is running ($($x.name))" }
    }
    $ph = Get-PimIuTagValue -Tags $Job.tags -Name 'invardia-iu-phase'
    $jc = Get-PimIuTagValue -Tags $Job.tags -Name (Get-PimIuTagNames).code
    if ($ph -and $ph -ne 'done' -and (-not "$CodeVersion" -or ($jc -and $jc -ceq "$CodeVersion"))) { return "it is between two steps ($ph)" }
    return ''
}

function Get-PimIuPhaseKey {
    <# PURE. The unfinished step the shared job (-Job) is in, with its set: 'phase|seq'; '' = none (done, never started, no job). #>
    param([AllowNull()][object]$Job)
    $t = $(if ($Job) { $Job.tags }); $ph = Get-PimIuTagValue -Tags $t -Name 'invardia-iu-phase'
    if ($ph -in @('', 'done')) { return '' }
    return "$ph|$(Get-PimIuTagValue -Tags $t -Name 'invardia-iu-seq')"
}
function Get-PimIuUnfinished {
    <#
      PURE. Is the shared job in an unfinished step? -> @{ why ('' = no); stuck }. stuck = PIM has seen this very step (-Record, the
      stored imageUpdate record: phaseKey + phaseSinceUtc) for -Hours and no execution of the job runs now: nothing waits for it any
      more. A PROOF has no limit of its own (shared tool 1.2.5: 30 hours per image group, one after another): it is stuck only when, on
      top of that, no run of the job has succeeded for -Hours -- a run that goes on waiting for the proof ends well. Executions that cannot be read ($null), or a record that does not say since when = not stuck (keep waiting).
    #>
    param([AllowNull()][object]$Job, [AllowNull()][object[]]$Executions, [AllowNull()][object]$Record, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Hours = 24)
    $k = Get-PimIuPhaseKey -Job $Job
    if (-not $k) { return @{ why = ''; stuck = $false } }
    $o = @{ why = "the shared image update is not finished ($(($k -split '\|')[0]))"; stuck = $false }
    if ($null -eq $Executions -or (Get-PimIuBusyReason -Job ([pscustomobject]@{ tags = $null }) -Executions $Executions -NowUtc $NowUtc)) { return $o }
    if ($Record -and "$($Record.phaseKey)" -ceq $k) {
        $since = ConvertTo-PimIuUtc -Value $Record.phaseSinceUtc
        $o.stuck = [bool]($since -and ($NowUtc.ToUniversalTime() - $since).TotalHours -ge $Hours)
        if ($o.stuck -and ($k -split '\|')[0] -eq 'proving') {
            $good = @($Executions | Where-Object { $_ -and "$($_.properties.status)" -eq 'Succeeded' } | ForEach-Object { ConvertTo-PimIuUtc -Value $_.properties.startTime } | Where-Object { $_ -and ($NowUtc.ToUniversalTime() - $_).TotalHours -lt $Hours })
            if ($good.Count) { $o.stuck = $false }
        }
    }
    return $o
}
function ConvertTo-PimIuUtc {
    <# PURE. A stored time (text, or the [datetime] ConvertFrom-Json made of it) -> UTC; $null when unreadable. #>
    param([AllowNull()][object]$Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $t = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$t)) { return $t.UtcDateTime }
    return $null
}

function Get-PimIuTagPlan {
    <#
      PURE. The tags the shared job groups by, per resource row (Get-PimIuResources) -> @{ write = @(@{ kind; name; code }) (only
      the rows whose tags differ); remove = @(@{ kind; name }); unknown = names; corrected = texts }. The code a resource runs:
      its image's version tag; else (an image by digest) the Manager's PROVEN code (-ManagerCode) when it runs the very same image
      or its own tag says that same code. Anything else = not known: named, never guessed, and a code tag it has is REMOVED -- the
      shared job builds the code that tag names, and never builds for a resource without one.
      corrected = a tag that contradicted the PROVEN code (somebody changed it). One that only is not proven -- a job a partial
      roll left on older code -- is no such report.
      -Leave (the shared job is between two steps): no tag of an image by digest is written or removed -- it would roll a healthy
      swap back. -KeepUnproven (the proof could not be READ): none is removed. left = names of what was left alone for that.
    #>
    param([AllowEmptyCollection()][object[]]$Resources = @(), [AllowEmptyString()][string]$ManagerImage = '', [AllowEmptyString()][string]$ManagerCode = '', [switch]$Leave, [switch]$KeepUnproven)
    $lf = New-Object System.Collections.Generic.List[string]
    $tn = Get-PimIuTagNames; $w = [System.Collections.Generic.List[object]]::new(); $rm = [System.Collections.Generic.List[object]]::new()
    $u = New-Object System.Collections.Generic.List[string]; $co = New-Object System.Collections.Generic.List[string]
    $mc = ConvertTo-PimIuCodeVersion -Value $ManagerCode
    foreach ($r in @($Resources | Where-Object { $_ })) {
        $noDigest = ("$($r.image)" -split '@')[0]
        $code = if ($noDigest -match ':([^:/]+)$') { ConvertTo-PimIuCodeVersion -Value $Matches[1] } else { '' }
        $named = [bool]$code
        $hasCode = Get-PimIuTagValue -Tags $r.tags -Name $tn.code
        if (-not $code -and $mc -and (($ManagerImage -and "$($r.image)" -ieq $ManagerImage) -or $hasCode -ceq $mc)) { $code = $mc }
        if (-not $code) {
            $u.Add("$($r.name)")
            if ($hasCode) { if ($Leave -or $KeepUnproven) { $lf.Add("$($r.name)") } else { $rm.Add(@{ kind = $r.kind; name = $r.name }) } }
            continue
        }
        if (-not $named -and $Leave) { if ($hasCode -cne $code) { $lf.Add("$($r.name)") }; continue }
        if (-not $named -and $hasCode -and $hasCode -cne $code) { $co.Add("the code version of $($r.name) (it said $hasCode, it runs $code)") }
        if ($hasCode -cne $code -or (Get-PimIuTagValue -Tags $r.tags -Name $tn.image) -cne (Get-PimIuImageId)) { $w.Add(@{ kind = $r.kind; name = $r.name; code = $code }) }
    }
    return @{ write = @($w.ToArray()); remove = @($rm.ToArray()); unknown = @($u.ToArray()); corrected = @($co.ToArray()); left = @($lf.ToArray()) }
}

function Test-PimIuPendingDone {
    <# PURE. Is the release the updater marked as built-not-yet-rolled (-Pending, an image by its version tag) done with: the
       Manager runs it, or the code that runs (-Code, proven) is that version on another image, or newer? #>
    param([AllowEmptyString()][string]$Pending = '', [AllowEmptyString()][string]$ManagerImage = '', [AllowEmptyString()][string]$Code = '')
    if (-not $Pending) { return $false }
    if ($Pending -ieq $ManagerImage) { return $true }
    $pc = if ($Pending -match ':([^:/@]+)$') { ConvertTo-PimIuCodeVersion -Value $Matches[1] } else { '' }
    $rc = ConvertTo-PimIuCodeVersion -Value $Code
    if (-not $pc -or -not $rc) { return $false }
    if ($pc -ceq $rc) { return ($ManagerImage -match '@sha256:') }
    return ([version]$rc -gt [version]$pc)
}

function Get-PimIuPruneHold {
    <# PURE. Why PIM's own registry clean-up must wait ('' = it may run): the shared job (-Job, as read now; $null = there is none)
       is in ANY unfinished step -- its build and its rollback anchors are then tags nothing runs yet -- and not stuck in it
       (Get-PimIuUnfinished). #>
    param([AllowNull()][object]$Job, [AllowNull()][object[]]$Executions = $null, [AllowNull()][object]$Record = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $u = Get-PimIuUnfinished -Job $Job -Executions $Executions -Record $Record -NowUtc $NowUtc
    if ($u.stuck) { return '' }
    return $u.why
}
function Remove-PimIuCopiedKey {
    <#
      The ONE vault secret this file made (Resolve-PimIuKeyReference: the install key's copy for the shared job) -- deleted with the
      job at an install that says no to Invardia. Only when the job's key reference (-Job) names exactly that secret in the
      install's OWN vault; the updater's own secret is never touched. Never throws. -> @{ removed; failed; detail } (detail '' = there was none;
      failed = it is still there: the job stays too, and the next check tries again -- never a copy nobody knows of)
    #>
    param([AllowNull()][object]$Job, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][scriptblock]$Kv,
          [string]$JobName = (Get-PimIuDefaultJobName), [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $sn = ConvertTo-PimSkvVaultSecretName -Resource $JobName -Secret 'pim-uplink-key'
    $u = "$(@(@($Job.properties.configuration.secrets) | Where-Object { $_ -and "$($_.name)" -ceq (Get-PimIuSecretName) })[0].keyVaultUrl)".Trim()
    if ($u -notmatch ('^https://[^/]+/secrets/' + [regex]::Escape($sn) + '(/[0-9a-f]{32})?$')) { return @{ removed = $false; failed = $false; detail = '' } }
    try {
        $vaults = @(Invoke-PimArm -Method GET -ApiVersion (Get-PimSkvApi).kv -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults" -All | Where-Object { $_ })
        $ch = Get-PimSkvVaultChoice -Vaults $vaults -ByMarks   # the same choice the copy was written with (Resolve-PimIuKeyReference)
        $base = "$("$($ch.uri)".TrimEnd('/'))/secrets/$sn"
        if (-not $ch.ok -or -not $u.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) { return @{ removed = $false; failed = $false; detail = "the secret $sn is not in this install's own Key Vault -- left" } }
        for ($try = 1; ; $try++) {
            try { [void](& $Kv 'DELETE' "$base`?api-version=$((Get-PimSkvApi).kvData)" $null); break }
            catch { if ("$($_.Exception.Message)" -match '(?i)HTTP 404|NotFound') { break }; if ($try -ge 3) { throw }; & $Sleep 5 }
        }
        return @{ removed = $true; failed = $false; detail = "its copy of the install key ($sn) is deleted from the Key Vault" }
    } catch { return @{ removed = $false; failed = $true; detail = "its copy of the install key ($sn) could NOT be deleted from the Key Vault ($(Get-PimIuFirstLine $_))" } }
}

# ---- IU-SELF-PUTBACK-1: the job's OWN image (shared tool 1.1.0, IMAGE-JOB-SELF-SWAP-1) ---------------------------------------------
# From tool 1.1.0 the job swaps its OWN image last, after every other resource was swapped and proven; its next execution checks
# itself first and rolls itself back when it can. When it cannot, the PRODUCT's updater puts it back on the released image: the
# fallback below. The tool's own record of it is the tag invardia-iu-self "<seq>|<state>|<time>[|...]": read by position, whatever follows (1.2.3 adds a short digest mark).
function Get-PimIuSelfTagNames { <# PURE. LITERAL. The shared tool's own tags of its self-swap ($script:IuTag Self / SelfWarn / Seq). #>
    return [ordered]@{ self = 'invardia-iu-self'; warn = 'invardia-iu-selfwarn'; seq = 'invardia-iu-seq' } }

function Get-PimIuPutBackTag { <# PURE. LITERAL. PUT-BACK-FINISH-1: PIM's OWN tag on the job: the image that broke it, written with the 'back' record BEFORE the
    released image goes on (Get-PimIuImageMark). While the job still runs exactly that image the put-back has not landed: the next check finishes it. #> return 'pim-iu-putback' }
function Get-PimIuImageMark {
    <# PURE. A short fingerprint of an image reference (16 hex of its SHA-256), for a tag: no digest ever stands in a tag
       (Set-PimIuResourceTags refuses one). '' for no image. #>
    param([AllowNull()][AllowEmptyString()][string]$Image)
    $i = "$Image".Trim(); if (-not $i) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($i))[0..7] | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Test-PimIuPutBackMark {
    <# PURE. Does PIM's own tag name -Image as the one that broke the job in set -Seq? "<set>-<mark>" (BUG-IU-PUTBACK-MARK-1: the mark of
       one set says nothing about a later one, where the same image may be the good one); "<mark>" alone = written by 3.1.101, any set. #>
    param([AllowNull()][object]$Job, [AllowEmptyString()][string]$Image, [long]$Seq)
    $v = Get-PimIuTagValue -Tags $(if ($Job) { $Job.tags }) -Name (Get-PimIuPutBackTag); $m = Get-PimIuImageMark -Image $Image
    return [bool]($v -and $m -and ($v -ceq "$Seq-$m" -or $v -ceq $m))
}

function ConvertFrom-PimIuSelfTag {
    <# PURE. invardia-iu-self -> @{ seq; state } or $null (none / malformed); the same shape the tool reads (ConvertFrom-IuSelfTag). #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ("$Value".Trim() -notmatch '^(\d{1,18})\|(swapped|ok|failed|broken|back)\|[^|]+(\|.*)?$') { return $null }
    return @{ seq = [long]$Matches[1]; state = $Matches[2] }
}

function Get-PimIuReleasedRef {
    <# PURE. The RELEASED image of the code the install runs: the Manager's repository (-ManagerImage, by tag or by digest) at the
       release's version tag (-Code) -> '<registry>/<repository>:<x.y.z>'; '' when the code is not known or the image is not read. #>
    param([AllowEmptyString()][string]$ManagerImage = '', [AllowEmptyString()][string]$Code = '')
    $c = ConvertTo-PimIuCodeVersion -Value $Code
    $repo = Get-PimAcaImageRepo -Image "$ManagerImage".Trim()
    if (-not $c -or -not $repo -or $repo -notmatch '/') { return '' }
    return "$repo`:$c"
}

function Get-PimIuJobImage {
    <# PURE. The image the shared job's tool container runs: the container that carries IU_SELF_JOB / IU_IMAGE_MAP, else the first. #>
    param([AllowNull()][object]$Job)
    $cs = @(@($(if ($Job) { $Job.properties.template.containers })) | Where-Object { $_ })
    if (-not $cs.Count) { return '' }
    $c = @($cs | Where-Object { @(@($_.env) | Where-Object { $_ -and "$($_.name)" -in 'IU_SELF_JOB', 'IU_IMAGE_MAP' }).Count })[0]
    return "$($(if ($c) { $c } else { $cs[0] }).image)".Trim()
}

function Get-PimIuPutBack {
    <#
      PURE. IU-SELF-PUTBACK-1 (shared tool 1.1.0, Invardia item 3): must the updater put the shared job back on the RELEASED image?
      -> @{ go; trigger; why; seq; failures } (trigger = the first two points hold). go = yes ONLY when ALL hold:
        * no execution of the job runs (an image write never cancels one -- the owner rule), its executions were read, and no write
          of the job is pending (its provisioningState is not in progress);
        * the job's own record (invardia-iu-self) says 'broken' (its new image failed its self-check and it could not put itself
          back), OR it says 'swapped' (its new image has not passed its self-check yet) and its last -Failures (3) finished
          executions on the image it runs now -- since that change -- all failed, OR a put-back of PIM has not landed: it still runs
          the very image PIM wrote down as the one that broke it (Get-PimIuPutBackTag). Any other record ('ok', 'failed', 'back',
          none) = not put back (BUG-IU-PUTBACK-ANY-1, Invardia ruling 2026-12-18); three failed runs are then in failing;
        * -ReleasedImage (by digest) is given and the job does not already run it. Not given = the trigger is checked alone (the
          caller reads the released image only then).
      seq = the set the tool's 'back' record is written for: its own record's, else the job's invardia-iu-seq, else 0.
    #>
    param([AllowNull()][object]$Job, [AllowNull()][object[]]$Executions, [AllowEmptyString()][string]$ReleasedImage = '', [int]$Failures = 3, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = @{ go = $false; trigger = $false; why = ''; seq = 0L; failures = 0; failing = ''; pending = ''; allFailed = $false }
    if (-not $Job) { $o.why = 'there is no job'; return $o }
    $tn = Get-PimIuSelfTagNames
    $rec = ConvertFrom-PimIuSelfTag -Value (Get-PimIuTagValue -Tags $Job.tags -Name $tn.self)
    $sq = 0L; [void][long]::TryParse((Get-PimIuTagValue -Tags $Job.tags -Name $tn.seq), [ref]$sq)
    $o.seq = $(if ($rec) { $rec.seq } else { $sq })
    if ($null -eq $Executions) { $o.why = 'its executions could not be read'; return $o }
    $run = Get-PimIuBusyReason -Job ([pscustomobject]@{ tags = $null }) -Executions $Executions -NowUtc $NowUtc
    if ($run) { $o.why = $run; return $o }
    $ps = "$($Job.properties.provisioningState)".Trim()
    if ($ps -and $ps -notin 'Succeeded', 'Failed', 'Canceled') { $o.why = "a write of the job is still pending ($ps)"; if ($rec -and $rec.state -in 'broken', 'back', 'swapped') { $o.pending = $o.why }; return $o }
    $img = Get-PimIuJobImage -Job $Job
    if (-not $img) { $o.why = 'its image could not be read'; return $o }
    # its finished executions on the image it runs NOW (= since that change), newest first
    $at = { param($x) $t = ConvertTo-PimIuUtc -Value $x.properties.startTime; if ($t) { $t } else { [datetime]::MinValue } }
    $onIt = @(@($Executions | Where-Object { $_ -and "$($_.properties.status)" -notin 'Running', 'Processing' -and @(@($_.properties.template.containers) | Where-Object { $_ -and "$($_.image)".Trim() -ceq $img }).Count }) | Sort-Object -Property @{ Expression = { & $at $_ } } -Descending | Select-Object -First $Failures)
    $bad = @($onIt | Where-Object { "$($_.properties.status)" -in 'Failed', 'Degraded' })
    $o.failures = $bad.Count
    $failed = ($onIt.Count -ge $Failures -and $bad.Count -eq $onIt.Count); $o.allFailed = $failed
    $broken = ($rec -and $rec.state -eq 'broken')
    $open = [bool]($rec -and $rec.state -eq 'back' -and (Test-PimIuPutBackMark -Job $Job -Image $img -Seq $rec.seq))
    # BUG-IU-PUTBACK-ANY-1 (Invardia ruling 2026-12-18): the failed runs count only while the new image is unproven -- but they are SAID
    if ($failed -and -not $broken -and -not $open -and -not ($rec -and $rec.state -eq 'swapped')) { $o.failing = "its last $Failures runs failed"; $o.why = "$($o.failing), but its record does not say that its own image broke"; return $o }
    if (-not $broken -and -not $failed -and -not $open) { $o.why = 'its own image is not broken and fewer than ' + $Failures + ' executions in a row failed on it'; return $o }
    $o.why = $(if ($broken) { 'its own new image failed its self-check and it could not put itself back' } elseif ($open) { 'an earlier put-back did not land, it still runs the image that broke it' } else { "its last $Failures executions on its own image failed" })
    $o.trigger = $true
    if ("$ReleasedImage".Trim()) {
        $rd = if ("$ReleasedImage" -match '@(sha256:[0-9a-fA-F]{64})$') { $Matches[1].ToLowerInvariant() } else { '' }
        $jd = if ($img -match '@(sha256:[0-9a-fA-F]{64})$') { $Matches[1].ToLowerInvariant() } else { '' }
        if (-not $rd) { $o.why = 'the released image is not named by its digest'; return $o }
        if ($jd -and $jd -ceq $rd -and (Get-PimAcaImageRepo -Image $img) -ieq (Get-PimAcaImageRepo -Image $ReleasedImage)) { $o.why = 'it runs the released image'; return $o }
        $o.go = $true
    }
    return $o
}

function Test-PimIuSelfHold {
    <# PURE. IU-SELF-PUTBACK-1: does the job keep the image it was put back on (by itself or by the updater), instead of following
       the Manager's image? While its own record says 'broken' or 'back' and it was made / moved for the code that runs (-Code;
       not known = held): the Manager then runs the very image that broke the job. A new code version, or a newer set that moves
       it again (its record is then 'swapped' / 'ok'), ends the hold. No code version tag on the job = not held: nothing says it
       was made for this code, and a hold would keep it off every new release (BUG-IU-HOLD-NOTAG-1) -- except from the very image
       PIM wrote down as the one that broke it (-Want, Get-PimIuPutBackTag): never back onto that one. #>
    param([AllowNull()][object]$Job, [AllowEmptyString()][string]$Code = '', [AllowEmptyString()][string]$Want = '')
    if (-not $Job) { return $false }
    $rec = ConvertFrom-PimIuSelfTag -Value (Get-PimIuTagValue -Tags $Job.tags -Name (Get-PimIuSelfTagNames).self)
    if (-not $rec -or $rec.state -notin 'broken', 'back') { return $false }
    $c = ConvertTo-PimIuCodeVersion -Value $Code
    $jc = Get-PimIuTagValue -Tags $Job.tags -Name (Get-PimIuTagNames).code
    if (-not $c -or ($jc -and $jc -ceq $c)) { return $true }
    return [bool](-not $jc -and "$Want".Trim() -and (Test-PimIuPutBackMark -Job $Job -Image $Want -Seq $rec.seq))
}

function Invoke-PimIuConverge {
    <#
      The whole PIM side for ONE run of the updater (every run, the 15-minute check included): the tags on every resource, then
      the job -- made when it is missing, put right where it differs, left alone when equal, removed at a Community install with
      no key. Every write is read back. NEVER throws, never fails the update.
        -Manager        the Manager app as read; -ManagerImage its image now; -RunningCode the code it runs
        -Image          the image the job shall run (default: the Manager's)
        -Record         the stored imageUpdate record (since when the job is in its step); -CodeUnread: what proves the code was not readable
        -SqlServer, -SqlDatabase   the store, so that the job can ask the customer's report switch itself (Get-PimIuReportHook)
        -KeyState       'present' (-Key) | 'none' (this install has no key, or said no) | 'unknown' (the store was not read)
      -> @{ state (ok | changed | waiting | none | removed | error); detail (one line, no value); lines[]; job (as last read);
            corrected[] (what somebody changed, put right now); refused (what could not be put right, and why);
            waits[] (settings that wait for its running step); tagsOk } -- tagsOk = every resource's code version tag is right now. The shared job builds the code that tag names, so
      the updater keeps its mid-roll marker (the shared job waits) until it is. putBack = the released image (by digest) the job
      was put back on this run (IU-SELF-PUTBACK-1, Get-PimIuPutBack), else ''. -ResolveDigest: an image by tag -> its digest
      (the install's registry; a seam for the tests). held = why it keeps another image than the install's on purpose, else ''.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$UpdaterJobName,
          [Parameter(Mandatory)][AllowEmptyString()][string]$ManagerImage, [AllowEmptyString()][string]$RunningCode = '', [AllowEmptyString()][string]$Image = '',
          [AllowEmptyString()][string]$Ring = '', [AllowEmptyString()][string]$Source = '', [ValidateSet('present', 'none', 'unknown')][string]$KeyState = 'unknown', [AllowEmptyString()][string]$Key = '',
          [AllowEmptyString()][string]$AgentPool = '', [Parameter(Mandatory)][scriptblock]$Kv, [AllowEmptyString()][string]$BaseMapText = (Get-PimIuBaseMapText),
          [AllowNull()][object]$Record = $null, [switch]$CodeUnread, [AllowEmptyString()][string]$SqlServer = '', [AllowEmptyString()][string]$SqlDatabase = '', [datetime]$NowUtc = [datetime]::UtcNow, [int[]]$Waits = @(20, 20, 20), [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [scriptblock]$ResolveDigest = { param($i) if (-not (Get-Command Resolve-PimRegistryImage -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-RunningImages.ps1') }; "$((Resolve-PimRegistryImage -Image $i).digest)" })
    $jn = Get-PimIuDefaultJobName
    $L = [System.Collections.Generic.List[object]]::new()
    $res = [ordered]@{ state = 'error'; detail = ''; lines = @(); job = $null; tagsOk = $false; corrected = @(); refused = ''; waits = @(); putBack = ''; held = ''; lastRun = $null }
    $say = { param($text, $level = 'info') $L.Add([pscustomobject]@{ text = $text; level = $level }) }
    $end = { param($state, $detail, $level = 'info') $res.state = $state; $res.detail = $detail; & $say "$jn`: $detail" $level; $res.lines = $L.ToArray(); return [pscustomobject]$res }   # an ARRAY: @() around a New-Object List[object] throws in the caller (PS-LIST-1)
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"; $jp = "$rg/providers/Microsoft.App/jobs/$jn"; $api = $script:PimAcaApi
    $trustPem = ''   # the customer's certificate, only when a correction must carry it
    try {
        if (-not "$ManagerImage".Trim()) { return (& $end 'error' 'the Manager''s image could not be read -- nothing checked' 'warn') }
        $want = if ("$Image".Trim()) { "$Image".Trim() } else { "$ManagerImage".Trim() }
        $code = ConvertTo-PimIuCodeVersion -Value $RunningCode
        $jobs = @(Get-PimAcaJobs -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup); $apps = @(Get-PimAcaApps -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup)
        $rows = @(Get-PimIuResources -Jobs $jobs -Apps $apps -ManagerImage $ManagerImage)
        $cur = @($jobs | Where-Object { $_ -and "$($_.name)" -ieq $jn })[0]
        $res.job = $cur
        # ---- the tags: written whether or not the job can be made (the job reads them from its first run)
        $ex = $null; if ($cur) { try { $ex = @(Invoke-PimArm -Method GET -Path "$jp/executions" -ApiVersion $api -All | Where-Object { $_ }) } catch { $ex = $null } }
        $res.lastRun = Get-PimIuLastRun -Executions $ex -NowUtc $NowUtc
        $unf = Get-PimIuUnfinished -Job $cur -Executions $ex -Record $Record -NowUtc $NowUtc
        if ($unf.stuck) { & $say "$($unf.why) for too long and it does not run -- not waited for any more" 'warn' }
        # the job's OWN code tag is the code it was made / moved for (Get-PimIuBusyReason reads it): written only below, never by the plan
        $tp = Get-PimIuTagPlan -Resources @($rows | Where-Object { -not ($_.kind -eq 'job' -and $_.name -ieq $jn) }) -ManagerImage $ManagerImage -ManagerCode $code -Leave:([bool]($unf.why -and -not $unf.stuck)) -KeepUnproven:$CodeUnread
        if (@($tp.left).Count) { & $say "the code version tag of $(@($tp.left) -join ', ') is left as it is -- $(if ($unf.why -and -not $unf.stuck) { $unf.why } else { 'what proves the code could not be read' }); the next check looks again" }
        $tagBad = 0
        foreach ($t in @($tp.write)) {
            $tw = Invoke-PimIuRollTags -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Resources @(@{ kind = $t.kind; name = $t.name }) -CodeVersion $t.code
            $tagBad += @($tw.failed).Count
            foreach ($x in @($tw.lines)) { & $say $x $(if (@($tw.failed).Count) { 'warn' } else { 'changed' }) }
        }
        foreach ($t in @($tp.remove)) {
            $tx = Remove-PimIuResourceTag -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind $t.kind -Name $t.name -Tag (Get-PimIuTagNames).code
            if (-not $tx.ok) { $tagBad++ }
            & $say $tx.detail $(if ($tx.ok) { 'changed' } else { 'warn' })
        }
        $res.tagsOk = (-not $tagBad); $res.corrected = @($tp.corrected)
        foreach ($t in @($tp.corrected)) { & $say "put right: $t" 'warn' }
        if (@($tp.unknown).Count -and -not @($tp.left).Count) {
            # without an install key no full update run comes (the updater ends before its plan), so none is promised
            $uk = if ($KeyState -eq 'unknown') { 'the install key could not be read this run, so it is not known whether an update run will put the approved release on' }
                  elseif ($KeyState -eq 'none' -or -not "$Key".Trim()) { 'this install has no install key, so no update run puts a release on: it stays like this until it has a licence and an install key' }
                  else { 'the next full update run puts the approved release on' }
            & $say "the code version of $(@($tp.unknown) -join ', ') is not known (an image by digest, nothing proves its code) -- not tagged, so no newer Microsoft image is built for it; $uk" 'warn'
        }
        # a release that was built here and waited for its roll: marked until it runs (the shared job's clean-up keeps it)
        $pt = (Get-PimIuTagNames).pending
        $pv = Get-PimIuTagValue -Tags $(@($jobs | Where-Object { $_ -and "$($_.name)" -ieq $UpdaterJobName })[0]).tags -Name $pt
        if (Test-PimIuPendingDone -Pending $pv -ManagerImage "$ManagerImage" -Code $code) {
            $px = Remove-PimIuResourceTag -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind job -Name $UpdaterJobName -Tag $pt
            & $say $px.detail $(if ($px.ok) { 'info' } else { 'warn' })
        }
        # ---- may this install have the job?
        $channel = Get-PimIuChannel -Source $Source
        if (-not $channel) { return (& $end 'none' 'not set up -- this updater takes no releases from Invardia') }
        if ($KeyState -eq 'unknown') { return (& $end 'waiting' 'not checked -- the install key could not be read this run' 'warn') }
        if ($KeyState -eq 'none' -or -not "$Key".Trim()) {
            if ($cur -and $channel -eq 'community') {
                # never in the middle of a step: it must finish, or roll back, first
                $busy = $(if ($unf.stuck) { '' } else { Get-PimIuBusyReason -Job $cur -Executions $ex -NowUtc $NowUtc })
                if ($busy) { return (& $end 'waiting' "not removed now -- $busy; the next check looks again") }
                # its copied key FIRST: while that is still there the job stays, so the next check knows of it
                $ck = Remove-PimIuCopiedKey -Job $cur -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kv $Kv -Sleep $Sleep
                if ($ck.failed) { $res.refused = "$($ck.detail)"; return (& $end 'error' "not removed yet -- $($ck.detail); the next check tries again" 'warn') }
                if ($ck.detail) { & $say $ck.detail $(if ($ck.removed) { 'changed' } else { 'warn' }) }
                [void](Invoke-PimArm -Method DELETE -Path $jp -ApiVersion $api)
                $res.job = $null
                return (& $end 'removed' 'removed -- this Community install is not connected to Invardia (it sends nothing to Invardia)' 'changed')
            }
            return (& $end 'none' 'not set up -- this install has no Invardia install key; it takes Microsoft''s newest image with its next code update')
        }
        $stage = ConvertTo-PimIuStage -Ring $Ring
        if (-not $stage) { return (& $end 'waiting' "not checked -- no valid update ring ('$Ring')" 'warn') }
        # IU-SELF-RECORD-1: the job's own entry is NEVER left out of its map -- also before it exists (it is made below with this
        # map) and while it runs another image (put right below): else its map changes at the next run and it is swapped by nobody
        $mapRows = @($rows)
        if (-not @($rows | Where-Object { $_.kind -eq 'job' -and $_.name -ieq $jn }).Count) {
            $mapRows = @(@($rows) + @([pscustomobject]@{ kind = 'job'; name = $jn; image = $want; tags = $null; fqdn = ''; restricted = $false }) | Sort-Object -Property kind, name)
        }
        $map = New-PimIuInstallMap -BaseMapText $BaseMapText -Resources $mapRows -UpdaterJob $UpdaterJobName -Channel $channel
        if (-not $map.ok) { return (& $end 'none' "not set up -- $($map.reason)" $(if ($channel -eq 'community') { 'info' } else { 'warn' })) }
        $upd = @($jobs | Where-Object { $_ -and "$($_.name)" -ieq $UpdaterJobName })[0]
        $id = Get-PimIuUpdaterIdentity -UpdaterJob $upd
        if (-not $id.ok) { return (& $end 'none' "not set up -- $($id.reason)" 'warn') }
        $ls = (("$ManagerImage" -split '/')[0]).ToLowerInvariant()
        $reg = @(Invoke-PimArm -Method GET -ApiVersion '2023-07-01' -Path "$rg/providers/Microsoft.ContainerRegistry/registries" -All | Where-Object { $_ -and "$($_.properties.loginServer)" -ieq $ls })[0]
        if (-not $reg) { return (& $end 'none' "not set up -- the registry $ls is not in this install's own resource group (the shared job builds only there)" 'warn') }
        # ---- busy? then its image (one of the Manager's repository), its map, its ring and its edition stay for now (the next run, 15 minutes later, moves them); what
        #      somebody changed is put right all the same: a PATCH of the definition never touches a running execution
        $busy = ''; $defer = @()
        if ($cur) {
            $busy = Get-PimIuBusyReason -Job $cur -Executions $ex -CodeVersion $code -NowUtc $NowUtc
            if ($busy) { $defer = @('image', 'IU_STAGE', 'IU_CHANNEL', 'IU_IMAGE_MAP') }
        }
        # ---- IU-SELF-PUTBACK-1 (shared tool 1.1.0): the job's OWN new image broke (its record says broken) or its last 3 executions
        #      on it failed -> the RELEASED image, by digest. Its 'back' record is written FIRST (a failed write = no image write): the
        #      tool then never moves itself again on that set and skips its self-check. Never while an execution runs or a write of
        #      the job is pending; never when it runs the released image already (Get-PimIuPutBack).
        $putBack = ''; $pbOpen = ''   # pbOpen: what is still wrong with the job -- the check then never ends as "ok" (review D7)
        if ($cur) {
            $pb = Get-PimIuPutBack -Job $cur -Executions $ex -NowUtc $NowUtc
            if ($pb.failing) { $pbOpen = "$($pb.failing) -- its record does not say that its image broke, so it is not put back; its run log says why" }
            if ($pb.trigger) {
                $relRef = Get-PimIuReleasedRef -ManagerImage $ManagerImage -Code $code; $relDg = ''; $relErr = ''
                if ($relRef) { try { $relDg = "$(& $ResolveDigest $relRef)".Trim().ToLowerInvariant() } catch { $relErr = Get-PimIuFirstLine $_ } }
                if ($relDg -notmatch '^sha256:[0-9a-f]{64}$') {
                    $pbOpen = "$($pb.why); it must be put back on the released image, which could not be read"
                    & $say "$jn`: $($pb.why) -- NOT put back: the released image $(if ($relRef) { "$code could not be read in the registry$(if ($relErr) { " ($relErr)" })" } else { 'is not known (the code that runs is not proven)' }); the next check tries again" 'warn'
                } else {
                    $relImg = "$(Get-PimAcaImageRepo -Image $relRef)@$relDg"
                    $pb = Get-PimIuPutBack -Job $cur -Executions $ex -NowUtc $NowUtc -ReleasedImage $relImg
                    if ($pb.go) {
                        $stn = Get-PimIuSelfTagNames
                        $bt = Set-PimIuResourceTags -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind job -Name $jn -Waits $Waits -Sleep $Sleep -Tags ([ordered]@{
                                (Get-PimIuPutBackTag) = "$($pb.seq)-$(Get-PimIuImageMark -Image (Get-PimIuJobImage -Job $cur))"
                                ($stn.self) = "$($pb.seq)|back|$($NowUtc.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture))"
                                ($stn.warn) = "$(if ($pb.why -like 'an earlier put-back*') { 'its own new image broke' } else { $pb.why }) - the product updater put it back on its released image $code; moved again with the next set" })
                        if (-not $bt.ok) { $pbOpen = "$($pb.why); it must be put back, but its record could not be written"; & $say "$jn`: $($pb.why) -- NOT put back: its record could not be written first ($($bt.detail)); the next check tries again" 'warn' }
                        else { $putBack = $relImg; $want = $relImg; $busy = ''; $defer = @() }
                    }
                    elseif ($pb.allFailed) { $pbOpen = "its last 3 runs failed and it already runs the released image $code, so there is nothing to put back; its run log says why" }
                }
            }
            # the image it was put back on stays while the Manager runs the very image that broke it (Test-PimIuSelfHold)
            if (-not $putBack -and $defer -notcontains 'image' -and (Test-PimIuSelfHold -Job $cur -Code $code -Want $want)) {
                $defer = @(@($defer) + @('image'))
                if ((Get-PimIuJobImage -Job $cur) -cne $want) { $res.held = 'its own newer image broke'; & $say "$jn`: keeps the image it was put back on (its own new image broke) -- it moves again with a newer set or code version" }
            }
        }
        $kr = Resolve-PimIuKeyReference -UpdaterJob $upd -IdentityId $id.resourceId -Key "$Key".Trim() -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kv $Kv -Sleep $Sleep
        $krWhy = ''
        if (-not $kr.ok -and $cur) {
            # the key reference cannot be renewed: the one the job has stays, everything else is still checked
            $cs0 = @(@($cur.properties.configuration.secrets) | Where-Object { $_ -and "$($_.name)" -ceq (Get-PimIuSecretName) })[0]
            if ("$($cs0.keyVaultUrl)" -and "$($cs0.identity)") { $krWhy = "$($kr.reason)"; $kr = @{ ok = $true; url = "$($cs0.keyVaultUrl)"; identity = "$($cs0.identity)"; reason = '' } }
        }
        if (-not $kr.ok) { return (& $end 'none' "not set up -- $($kr.reason)" 'warn') }
        $spec = New-PimIuJobSpec -ReportHook (Get-PimIuReportHook -Job $cur -Server $SqlServer -Database $SqlDatabase) -UpdaterJob $upd -Identity $id -KeyReference $kr -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Image $want -MapJson $map.json -Stage $stage -Channel $channel -RegistryName "$($reg.name)" -AgentPool $AgentPool
        if (-not $spec.ok) { return (& $end 'none' "not set up -- $($spec.reason)" 'warn') }
        # ---- make it, or put right what differs
        if (-not $cur) {
            if ($code) { $spec.resource.tags[(Get-PimIuTagNames).code] = $code }
            $spec.resource.tags[(Get-PimIuTagNames).image] = Get-PimIuImageId   # IU-SELF-RECORD-1: in its own map, so tagged like every entry
            [void](Invoke-PimArmBusyRetry -Waits $Waits -Sleep $Sleep -Write { Invoke-PimArm -Method PUT -Path $jp -Body $spec.resource -ApiVersion $api })
            $what = @('made')
        } else {
            $patch = Get-PimIuJobPatch -Job $cur -Resource $spec.resource -Defer $defer
            if (@($patch.needs).Count) {
                # the customer's certificate is on the job as a value: read it, so the correction sends it back unchanged
                $trustPem = Read-PimIuTrustValue -JobPath $jp -ApiVersion $api
                if ($trustPem.Trim()) { $patch = Get-PimIuJobPatch -Job $cur -Resource $spec.resource -Defer $defer -SecretValues @{ (Get-PimIuTrustSecretName) = $trustPem } }
            }
            $res.refused = (@($krWhy, "$($patch.refused)") | Where-Object { $_ }) -join '; '
            $what = @($patch.changed); $res.waits = @($patch.waits)
            # busy and nothing somebody changed in it: nothing is written (a write now can cost the tool the write of its own state)
            if ($busy -and -not @($patch.corrected).Count) { $res.waits = @($res.waits + $what); $what = @() }
            # IU-SELF-PUTBACK-1: the released image goes on with its digest beside it (UPDATE-NOTICE-1 v3), in the same write
            if ($putBack -and $patch.body -and $patch.body.properties.Contains('template')) { Update-PimAcaDigestEnv -Container @($patch.body.properties.template.containers)[0] -Image $putBack }
            if (@($patch.corrected).Count) { & $say "$jn`: somebody changed $(@($patch.corrected) -join ', ') -- put right" 'warn' }
            if ($what.Count) { [void](Invoke-PimArmBusyRetry -Waits $Waits -Sleep $Sleep -Write { Invoke-PimArm -Method PATCH -Path $jp -Body $patch.body -ApiVersion $api }) }
        }
        # the code it was made / moved for: what Get-PimIuBusyReason reads (a tag merge; the tool's own tags stay)
        if ($cur -and -not $busy -and $code -and (Get-PimIuTagValue -Tags $cur.tags -Name (Get-PimIuTagNames).code) -cne $code) {
            $ct = Set-PimIuResourceTags -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind job -Name $jn -Tags ([ordered]@{ ((Get-PimIuTagNames).code) = $code })
            if (-not $ct.ok) { & $say "$($ct.detail)" 'warn' }
        }
        if (-not $what.Count) {
            if ($res.refused) { return (& $end 'error' "not put right -- $($res.refused)" 'warn') }
            if ($pbOpen) { return (& $end 'error' $pbOpen 'warn') }   # before the wait: an unfinished step never hides it
            if ($busy) { return (& $end 'waiting' "not moved now -- $busy$(if (@($res.waits).Count) { " (waits: $(@($res.waits) -join ', '))" }); the next check looks again") }
            if ($cur -and $pb.pending) { return (& $end 'waiting' "not checked to the end -- $($pb.pending); the next check looks again") }
            return (& $end 'ok' "as set ($stage), $(if ($res.held) { 'on the image it was put back on' } else { 'on the image the install runs' })")
        }
        $back = Invoke-PimArm -Method GET -Path $jp -ApiVersion $api
        $res.job = $back
        if ($cur) { $res.corrected = @(@($res.corrected) + @($patch.corrected)) }
        $left = if ($back) { Get-PimIuJobPatch -Job $back -Resource $spec.resource -Defer $defer } else { @{ changed = @('not readable'); refused = '' } }
        if (@($left.changed).Count) { return (& $end 'error' "$($what -join ', ') written but it does not read back ($(@($left.changed) -join ', ')) -- the next run tries again" 'warn') }
        if ($putBack) { $res.putBack = $putBack; & $say "$jn`: $($pb.why) -- put back on the released image $code by its digest (read back); no execution was stopped" 'changed' }
        if ("$trustPem".Trim() -and (Read-PimIuTrustValue -JobPath $jp -ApiVersion $api) -cne $trustPem) { return (& $end 'error' "$($what -join ', ') written but the customer's certificate does not read back as it was -- the updater's certificate step puts it back on its next run" 'warn') }
        if ($res.refused) { return (& $end 'error' "put right: $($what -join ', '); NOT put right -- $($res.refused)" 'warn') }
        if ($pbOpen -and -not ($pb.failing -and $what -contains 'image')) { return (& $end 'error' "put right: $($what -join ', '); $pbOpen" 'warn') }   # the failed runs were the old image's
        return (& $end 'changed' "$(if ($cur) { "put right: $($what -join ', ')$(if (@($res.waits).Count) { "; waits for its running step: $(@($res.waits) -join ', ')" })" } else { 'made: every 15 minutes' }) ($stage, as id-pim-updater) -- read back" 'changed')
    } catch {
        return (& $end 'error' "not checked to the end ($(Protect-PimSkvText -Text (Get-PimIuFirstLine $_) -Values @($Key))) -- the next run tries again" 'warn')
    }
}

# ---- the heartbeat --------------------------------------------------------------------------------------------------------------
function Get-PimIuHeartbeat {
    <#
      The shared tool's own heartbeat fields (its Get-IuHeartbeat, vendored): loaded with -Library under the JOB's settings (-Job,
      as read) and this run's key, the signed set read with it, PIM's running-images entries MERGED, never replaced. Only inside
      the updater's job (it holds the same identity). The environment is put back. Never throws: the fields or $null -- why not is then in
      $script:PimIuBaseWhy, and also why a resource names no Microsoft image ('' = every one does); the caller says it.
    #>
    param([AllowNull()][object]$Job, [AllowEmptyString()][string]$Key = '', [AllowEmptyCollection()][object[]]$Existing = @(), [string]$ToolPath = (Join-Path (Get-PimIuVendorPath) 'Invoke-SharedImageUpdate.ps1'))
    $script:PimIuBaseWhy = ''
    if (-not $Job -or -not "$($env:IDENTITY_ENDPOINT)") { return $null }
    $own = @(Get-PimIuEnvNames | Where-Object { $_ -notin (Get-PimIuReportEnvNames) })   # this process keeps its own store; the hook is never run here
    $names = @($own + @('IU_REPORT_HOOK', 'IU_ARCHIVE_HOOK', 'IU_STEP_HOOK', 'IU_INSTALL_KEY_SECRET', 'IU_INVARDIA_URL', 'IU_HARD_STOP_MINUTES'))
    $saved = @{}; foreach ($k in $names) { $saved[$k] = [Environment]::GetEnvironmentVariable($k) }
    try {
        foreach ($k in $names) { [Environment]::SetEnvironmentVariable($k, $null) }
        foreach ($e in @(@($Job.properties.template.containers)[0].env)) { if ($e -and $own -ccontains "$($e.name)" -and "$($e.value)") { [Environment]::SetEnvironmentVariable("$($e.name)", "$($e.value)") } }
        if ("$Key".Trim()) { [Environment]::SetEnvironmentVariable('IU_INSTALL_KEY', "$Key".Trim()) }
        . $ToolPath -Library
        [void](Initialize-IuConfig)
        $bsErr = ''; $bs = try { @(Get-IuBaseSet)[-1] } catch { $bsErr = Get-PimIuFirstLine $_; $null }
        $hb = @(Get-IuHeartbeat -Set $(if ($bs -and $bs.Ok) { $bs.Set }) -Existing @($Existing) | Where-Object { $_ -is [System.Collections.IDictionary] })[-1]
        $why = if (-not $bs) { "the signed set could not be read ($bsErr)" } elseif (-not $bs.Ok) { "$($bs.Why)" } elseif ($hb -and @($hb.runningImages | Where-Object { $_ -and -not "$($_.baseDigest)" }).Count) { 'an image or a Microsoft image could not be read, or the signed set does not name the one that runs' } else { '' }
        $script:PimIuBaseWhy = "$(Protect-PimSkvText -Text $why -Values @($Key))"
        return $hb
    } catch { $script:PimIuBaseWhy = "what the job says about itself could not be read ($(Protect-PimSkvText -Text (Get-PimIuFirstLine $_) -Values @($Key)))"; return $null }
    finally { foreach ($k in $names) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) } }
}

function Merge-PimIuImageBase {
    <#
      PURE. PIM's running-images entries (-Items) with baseRepo + baseDigest added where the Microsoft image is KNOWN for exactly
      that image (the same repository AND digest): from what the shared tool read now (-Ours), else from the stored entries
      (-Previous) -- the base of an unchanged digest never changes, so a failed read never blanks it. Never by the component's name
      alone: the resource may run another image by now. Every other field, and an entry with no known base, as it is.
    #>
    param([AllowEmptyCollection()][object[]]$Items = @(), [AllowEmptyCollection()][object[]]$Ours = @(), [AllowEmptyCollection()][object[]]$Previous = @())
    $get = { param($x, $k) if ($x -is [System.Collections.IDictionary]) { "$($x[$k])" } else { "$($x.$k)" } }
    $by = @{}
    foreach ($i in @($Previous) + @($Ours)) { if ($i -and (& $get $i 'digest') -and (& $get $i 'baseRepo') -and (& $get $i 'baseDigest')) { $by["$(& $get $i 'repo')@$(& $get $i 'digest')"] = $i } }
    return @(foreach ($i in $Items) {
        if (-not $i) { continue }
        $c = [ordered]@{}
        if ($i -is [System.Collections.IDictionary]) { foreach ($k in $i.Keys) { $c[$k] = $i[$k] } } else { foreach ($q in $i.PSObject.Properties) { $c[$q.Name] = $q.Value } }
        $from = $(if (& $get $i 'digest') { $by["$(& $get $i 'repo')@$(& $get $i 'digest')"] })
        if ($from) { $c['baseRepo'] = (& $get $from 'baseRepo'); $c['baseDigest'] = (& $get $from 'baseDigest') }
        $c
    })
}
function Get-PimIuLastRun {
    <# PURE. IMAGE-JOB-SHOWN-1: the job's newest execution (-Executions, as read) -> @{ startedUtc; status running | ok | failed }, or $null
       (none, or not read: never a guess). #>
    param([AllowNull()][object[]]$Executions, [datetime]$NowUtc = [datetime]::UtcNow)
    $n = @(@($Executions) | Where-Object { $_ -and (ConvertTo-PimIuUtc -Value $_.properties.startTime) } | Sort-Object -Property @{ Expression = { ConvertTo-PimIuUtc -Value $_.properties.startTime } } -Descending)[0]
    if (-not $n) { return $null }
    $st = switch ("$($n.properties.status)") { 'Succeeded' { 'ok' } { $_ -in 'Running', 'Processing' } { 'running' } { $_ -in 'Failed', 'Degraded' } { 'failed' } default { '' } }
    if (-not $st) { return $null }
    return [ordered]@{ startedUtc = (ConvertTo-PimIuUtc -Value $n.properties.startTime).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture); status = $st; readUtc = $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
}

function ConvertTo-PimIuStateRecord {
    <#
      PURE. UpdateState.imageUpdate: the shared job's own fields (-Heartbeat, Get-IuHeartbeat's answer) under Invardia's names,
      plus the key the next run compares (Get-PimIuStateKey) and the read time. No job = -Note as the warning (why there is none).
      -Corrected: settings of the job somebody changed and this run put right -- said in the warning for 24 hours (kept from
      -Previous, the stored record). -Refused: what could not be put right -- in the warning whatever else the record says.
      -Waits: its settings that are not the install's and wait for its running step -- in the warning too. -PhaseKey
      (Get-PimIuPhaseKey): the unfinished step it is in, kept with the time PIM first saw it.
    #>
    param([AllowNull()][object]$Heartbeat, [AllowEmptyString()][string]$StateKey = '', [AllowEmptyString()][string]$Note = '', [datetime]$NowUtc = [datetime]::UtcNow,
          [AllowEmptyCollection()][string[]]$Corrected = @(), [AllowNull()][object]$Previous = $null, [AllowEmptyString()][string]$Refused = '',
          [AllowEmptyCollection()][string[]]$Waits = @(), [AllowEmptyString()][string]$PhaseKey = '', [AllowNull()][object]$LastRun = $null)
    $o = [ordered]@{ key = $StateKey; readUtc = $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    foreach ($k in 'imageUpdatePhase', 'imageUpdateResult', 'imageUpdateSequence', 'imageUpdateError', 'imageUpdateWarning', 'imageUpdateTool') {
        $v = if ($Heartbeat -is [System.Collections.IDictionary]) { $Heartbeat[$k] } elseif ($Heartbeat) { $Heartbeat.$k } else { $null }
        if ($null -ne $v -and "$v" -ne '') { $o[$k] = $v }
    }
    # IU-WARNING-KEPT-1: the note (any state but "set up and runs") is the warning, also when the job exists and says something itself
    if ($Note) { $o['note'] = $Note; $o['imageUpdateWarning'] = (@("the image update job: $Note", "$($o['imageUpdateWarning'])") | Where-Object { $_ }) -join ' | ' }
    $cTxt = (@($Corrected | Where-Object { $_ }) -join ', '); $cAt = $NowUtc.ToUniversalTime()
    if (-not $cTxt -and $Previous -and "$($Previous.corrected)") {
        $pt = [datetimeoffset]::MinValue
        if ($Previous.correctedUtc -is [datetime]) { $cAt = $Previous.correctedUtc.ToUniversalTime(); $cTxt = "$($Previous.corrected)" }
        elseif ([datetimeoffset]::TryParse("$($Previous.correctedUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$pt)) { $cAt = $pt.UtcDateTime; $cTxt = "$($Previous.corrected)" }
        if (($NowUtc - $cAt).TotalHours -ge 24) { $cTxt = '' }
    }
    if ($cTxt) {
        $o['corrected'] = $cTxt; $o['correctedUtc'] = $cAt.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        $o['imageUpdateWarning'] = (@("changed at the install and put right: $cTxt", "$($o['imageUpdateWarning'])") | Where-Object { $_ }) -join ' | '
    }
    $wTxt = (@($Waits | Where-Object { $_ }) -join ', ')
    if ($wTxt) { $o['waits'] = $wTxt; $o['imageUpdateWarning'] = (@("not the install's settings, put right when its running step is done: $wTxt", "$($o['imageUpdateWarning'])") | Where-Object { $_ }) -join ' | ' }
    if ($PhaseKey) {
        $ps = $null; if ($Previous -and "$($Previous.phaseKey)" -ceq $PhaseKey) { $ps = ConvertTo-PimIuUtc -Value $Previous.phaseSinceUtc }
        if (-not $ps) { $ps = $NowUtc.ToUniversalTime() }
        $o['phaseKey'] = $PhaseKey; $o['phaseSinceUtc'] = $ps.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($LastRun) { $o['lastRun'] = $LastRun }   # IMAGE-JOB-SHOWN-1: for PIM's own page only, never in the heartbeat
    if ($Refused) { $o['refused'] = $Refused; $o['imageUpdateWarning'] = (@("the image update job could not be put right: $Refused", "$($o['imageUpdateWarning'])") | Where-Object { $_ }) -join ' | ' }
    if ($o.Contains('imageUpdateWarning')) { $o['imageUpdateWarning'] = Format-PimIuStatusFirst -Text "$($o['imageUpdateWarning'])" }
    return $o
}

function Format-PimIuStatusFirst {
    <# PURE. IU-WARNING-STATUS-FIRST-1: the heartbeat cuts imageUpdateWarning at 200 characters (ConvertTo-PimUplinkImageUpdate), so an
       HTTP status at the end of a long reason was never seen. Every HTTP status the text names ('HTTP 403', in order, each once) goes
       FIRST: 'HTTP 403: <text>'. A text that already starts with them, or names none, is returned as it is. #>
    param([AllowEmptyString()][string]$Text = '')
    # PRIVATE-NAME-CHECK-1: the fixed words Invardia matches go before everything else, once
    $dns = [regex]::Match("$Text", 'private DNS record missing: \S+ \S+')
    if ($dns.Success) {
        if ($dns.Index -eq 0) { return "$Text" }
        $rest = ("$Text".Remove($dns.Index, $dns.Length) -replace '\s+--\s+--\s+', ' -- ').Trim()
        return "$($dns.Value) -- $rest"
    }
    $codes = @([regex]::Matches("$Text", '(?i)\bHTTP\s*:?\s*([1-5]\d\d)\b') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    if (-not $codes.Count) { return "$Text" }
    $head = (@($codes | ForEach-Object { "HTTP $_" }) -join ', ')
    if ("$Text".StartsWith("$head`:", [StringComparison]::Ordinal)) { return "$Text" }
    return "$head`: $Text"
}

function Get-PimIuStateKey {
    <# PURE. What the heartbeat says about the job, as one string: its phase, result and set (its own tags), or why there is none. #>
    param([AllowNull()][object]$Job, [AllowEmptyString()][string]$Note = '', [bool]$Unread = $false)
    if (-not $Job) { return "$(if ($Unread) { 'unread' } else { 'none' })|$Note" }   # unread = the check could not read it: never "there is none"
    $k = (@('phase', 'result', 'seq', 'open' | ForEach-Object { Get-PimIuTagValue -Tags $Job.tags -Name "invardia-iu-$_" }) -join '|')
    if ($Note) { $k += "|note|$Note" }   # a note while the job stands (it waits, it could not be checked) is a change of state too
    return $k
}

function Get-PimIuStateNote {
    <# PURE. The note a stored UpdateState.imageUpdate record was written with: its 'note', else (a record of 3.1.95) what its key
       says after 'none|'. '' = none. #>
    param([AllowNull()][object]$Record)
    if ($null -eq $Record) { return '' }
    $n = $(if ($Record -is [System.Collections.IDictionary]) { $Record['note'] } else { $Record.note })
    if ("$n".Trim()) { return "$n" }
    $k = "$(if ($Record -is [System.Collections.IDictionary]) { $Record['key'] } else { $Record.key })"
    if ($k.StartsWith('none|')) { return $k.Substring(5) }
    return ''
}

function Test-PimIuStateDue {
    <# PURE. Read the fields again? When the job's state changed since the stored record, or the record is -Minutes old / unreadable. #>
    param([AllowNull()][object]$Stored, [AllowEmptyString()][string]$StateKey = '', [datetime]$NowUtc = [datetime]::UtcNow, [int]$Minutes = 60)
    if (-not $Stored -or "$($Stored.key)" -cne $StateKey) { return $true }
    $t = [datetimeoffset]::MinValue
    if ($Stored.readUtc -is [datetime]) { return (($NowUtc - $Stored.readUtc.ToUniversalTime()).TotalMinutes -ge $Minutes) }
    if (-not [datetimeoffset]::TryParse("$($Stored.readUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$t)) { return $true }
    return (($NowUtc - $t.UtcDateTime).TotalMinutes -ge $Minutes)
}

function Test-PimIuOwnRecordStale {
    <#
      PURE. IU-SELF-RECORD-1: is the stored running-images record (-RunningImages, UpdateState.runningImages) behind the shared job
      ITSELF (-Job, as read)? Yes when the job runs an image by digest that its own entry does not name, or when a record exists and
      the job's own entry is missing from it -- the record is then read again at once (the tool's live layer read gives its
      Microsoft image), never at the next hourly read. An image by tag cannot be compared here: no (the hourly read covers it).
      No job, or no record at all: no (the normal path reads it).
    #>
    param([AllowNull()][object]$Job, [AllowEmptyCollection()][object[]]$RunningImages = @())
    if (-not $Job) { return $false }
    $n = "$($Job.name)".Trim().ToLowerInvariant(); if (-not $n) { return $false }
    $rs = @($RunningImages | Where-Object { $_ }); if (-not $rs.Count) { return $false }
    $get = { param($x, $k) if ($x -is [System.Collections.IDictionary]) { "$($x[$k])" } else { "$($x.$k)" } }
    $own = @($rs | Where-Object { $c = (& $get $_ 'component').ToLowerInvariant(); $c -ceq $n -or $c.StartsWith("$n.") })
    if (-not $own.Count) { return $true }
    $img = "$(@(@($Job.properties.template.containers) | Where-Object { $_ })[0].image)".Trim()
    if ($img -notmatch '@(sha256:[0-9a-fA-F]{64})$') { return $false }
    $dg = $Matches[1].ToLowerInvariant()
    return (-not @($own | Where-Object { (& $get $_ 'digest').ToLowerInvariant() -ceq $dg }).Count)
}

function Test-PimIuPoolInUse {
    <# PURE. The shared job scales a private install's build pool up BEFORE its first build is queued and sets it back itself: while
       its record of that stands (invardia-iu-pool) or it builds (its phase), the updater's pool check leaves the pool alone. #>
    param([AllowNull()][object]$Job)
    $t = $(if ($Job) { $Job.tags })
    return ([bool](Get-PimIuTagValue -Tags $t -Name 'invardia-iu-pool') -or (Get-PimIuTagValue -Tags $t -Name 'invardia-iu-phase') -eq 'building')
}

function Test-PimIuMidSwap {
    <# PURE. Is the shared job between its first swap and the end of its proof or rollback (its phase tag)? #>
    param([AllowNull()][object]$Job)
    return ((Get-PimIuTagValue -Tags $(if ($Job) { $Job.tags }) -Name 'invardia-iu-phase') -in @('swapping', 'proving', 'rollingback'))
}

function Get-PimIuRollDecision {
    <#
      PURE. What the updater may do NOW, from what was re-read after its mid-roll marker stood (minutes may have passed since it
      planned: a build, running jobs): the Manager's image and code (-ManagerImage / -RunningCode) and the shared job (-Job).
      -> @{ go; same; keep; reason }
        same = the target is the code that runs; keep = the image to keep as this run's target ('' = the planned one)
        the same code, the shared job between its swap and its proof  -> go false: the images are its own to keep or put back
        the same code on an image by digest                           -> keep that image, whatever was planned
        another code version                                          -> go: a release replaces the image (the shared job sees the
                                                                         change and starts over)
        what runs could not be proven because the proof was not READABLE (-CodeUnread), the shared job between its swap and its
        proof                                                         -> go false: it may be the same code; the next run looks again
      With the ConvergeOnly switch (no version moves, only the defaults): go unless the shared job is between swap and proof.
    #>
    param([AllowEmptyString()][string]$ManagerImage = '', [AllowEmptyString()][string]$RunningCode = '', [AllowEmptyString()][string]$TargetVersion = '', [AllowEmptyString()][string]$TargetImage = '', [AllowNull()][object]$Job, [switch]$ConvergeOnly, [switch]$CodeUnread)
    $run = ConvertTo-PimIuCodeVersion -Value $RunningCode; $to = ConvertTo-PimIuCodeVersion -Value $TargetVersion
    $same = [bool]($ConvergeOnly -or ($run -and $to -ceq $run))
    if (($same -or ($CodeUnread -and -not $run)) -and (Test-PimIuMidSwap -Job $Job)) { return @{ go = $false; same = $same; keep = ''; reason = 'the shared image update is proving a newer Microsoft image under the same code' } }
    $keep = if ($same -and -not $ConvergeOnly) { Get-PimIuKeepImage -ManagerImage $ManagerImage -RunningCode $run -TargetVersion $to -TargetImage $TargetImage } else { '' }
    # planned on an image by digest that the Manager no longer runs: what runs now, never the earlier image
    if ($same -and -not $ConvergeOnly -and -not $keep -and "$TargetImage" -match '@sha256:') { $keep = "$ManagerImage".Trim() }
    return @{ go = $true; same = $same; keep = $keep; reason = '' }
}
