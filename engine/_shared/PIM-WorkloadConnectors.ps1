#Requires -Version 5.1
<#
  PIM4EntraPS v2 -- WORKLOAD CONNECTOR RUNTIME (REST, no modules).

  WHY THIS FILE EXISTS
    v1 applied PIM-Assignments-Workloads with Apply-PimWorkloadAssignments (PIM-Functions.psm1
    ~L2825-3004): one generic, data-driven applier that dispatched every row by its Workload
    column to a declarative connector (workloads/connectors/<id>.connector.json), for BOTH the
    flat model (list roles + list assignments + POST/DELETE) and the nested-membership model
    (resolve the group's container, then attach/detach the role on it). The v1 CSV engine ran it
    whenever the CSV existed (PIM-Baseline-Management-CSV.ps1 L1426-1436).

    v2 never ported it. The v2 engine is REST-only (Invoke-PimRest, app-only certificate / MI
    token for any audience) and does not load PIM-Functions.psm1, whose applier also depended on
    Get-AzAccessToken / Get-MgGroup. Migration imports PIM-Assignments-Workloads into pim.Rows and
    NOTHING read it -- every migrated workload row was silently never applied.

    This file is that applier's v2 runtime: the same connector definitions, the same token
    expansion, the same role / assignment / container resolution, through Invoke-PimRest. The
    engine provider that drives it is New-PimWorkloadConnectorsProvider (PIM-EngineProviders.ps1).

  WHAT IS READ FROM DISK, AND WHY IT IS NOT A SETTINGS FILE
    workloads/connectors/*.connector.json are PRODUCT CODE shipped in the image (API descriptors:
    paths, token names, body templates) -- the same class of artefact as a .ps1. They carry no
    customer state and no configuration. Customer data (the rows) and customer decisions
    (exemptions, crawl results) are SQL only. Tests inject definitions through
    $global:PIM_WorkloadConnectorDefinitions.

  PS 5.1 compatible; pure ASCII.
#>
Set-StrictMode -Off

# The v1 connector auth adapters -> the token AUDIENCE Invoke-PimRest mints for. v1
# (Get-PimWorkloadToken, PIM-Functions.psm1 ~L2687-2707) used the same resources with
# Get-AzAccessToken; v2 mints them with the engine identity instead. A FUNCTION, not a $script:
# table: $script: in a dot-sourced function binds to the CALLER's script scope (see PIM-Rest.ps1).
function Get-PimWorkloadConnectorAudienceMap {
    @{
        graph           = 'graph'
        arm             = 'arm'
        powerbi         = 'powerbi'
        devops          = '499b84ac-1321-427f-aa17-267ca6975798'
        businesscentral = 'https://api.businesscentral.dynamics.com'
        powerplatform   = 'https://service.powerapps.com'
    }
}

function Get-PimWorkloadConnectorProp {
    # Read a possibly-dotted property path ('properties.roleName') off an object or dictionary.
    param([object]$Object, [string]$Path)
    if (-not $Path) { return $null }
    $cur = $Object
    foreach ($seg in ($Path -split '\.')) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) { if ($cur.Contains($seg)) { $cur = $cur[$seg] } else { return $null } }
        else { $p = $cur.PSObject.Properties[$seg]; if ($p) { $cur = $p.Value } else { return $null } }
    }
    return $cur
}

function Expand-PimWorkloadConnectorTokens {
    # PURE. {token} / {token|default} -> value from $Tokens (v1 Expand-PimWorkloadTokens semantics).
    param([AllowEmptyString()][string]$Text, [hashtable]$Tokens = @{})
    if ($null -eq $Text) { return '' }
    return ([regex]::Replace($Text, '\{([A-Za-z][A-Za-z0-9]*)(\|([^}]*))?\}', {
        param($m)
        $k = $m.Groups[1].Value
        if ($Tokens.ContainsKey($k) -and $null -ne $Tokens[$k] -and "$($Tokens[$k])" -ne '') { return "$($Tokens[$k])" }
        if ($m.Groups[2].Success) { return $m.Groups[3].Value }
        return ''
    }))
}

function Get-PimWorkloadConnectorDirectory {
    if ("$($global:PIM_WorkloadConnectorsDir)".Trim()) { return "$($global:PIM_WorkloadConnectorsDir)".Trim() }
    # $PSScriptRoot inside a function = the directory of the file that DEFINES it (engine/_shared).
    $solutionRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    return (Join-Path (Join-Path $solutionRoot 'workloads') 'connectors')
}

function Read-PimWorkloadConnectors {
    <#
      The SHIPPED connector descriptors in a directory, sorted by file name (no custom workloads, no injection) --
      the list the Manager's Templates > Workloads picker shows. REQ 100.42: moved here, module-free, from the deleted
      v1 library (PIM-Functions.psm1), same name and result shape so its callers did not change. A descriptor that
      does not parse is reported and skipped.
    #>
    param([Parameter(Mandatory)][string]$ConnectorsDir)
    $out = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $ConnectorsDir)) { return $out.ToArray() }
    foreach ($f in @(Get-ChildItem -LiteralPath $ConnectorsDir -Filter '*.connector.json' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
        try {
            $raw = [System.IO.File]::ReadAllText($f.FullName, (New-Object System.Text.UTF8Encoding($false)))
            if ($raw.Length -gt 0 -and [int][char]$raw[0] -eq 0xFEFF) { $raw = $raw.Substring(1) }
            [void]$out.Add(($raw | ConvertFrom-Json))
        } catch {
            Write-Warning ("  [workloads] connector definition {0} could not be parsed: {1}" -f $f.Name, $_.Exception.Message)
        }
    }
    # Plain return (callers collect with @()); a comma-wrap would nest.
    return $out.ToArray()
}

function Get-PimWorkloadConnectorCatalog {
    <#
      id (lower-case) -> connector definition. Injected definitions win (tests); otherwise the
      shipped descriptors. A descriptor that does not parse is reported and skipped -- a row that
      references it then fails as an UNKNOWN connector, which is visible, rather than silently.
    #>
    param([string]$Directory)
    $defs = @()
    if ($null -ne $global:PIM_WorkloadConnectorDefinitions) {
        $defs = @($global:PIM_WorkloadConnectorDefinitions)
    } else {
        $dir = if ("$Directory".Trim()) { "$Directory".Trim() } else { Get-PimWorkloadConnectorDirectory }
        $list = New-Object System.Collections.ArrayList
        if ($dir -and (Test-Path -LiteralPath $dir)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.connector.json' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
                try {
                    $raw = [System.IO.File]::ReadAllText($f.FullName, (New-Object System.Text.UTF8Encoding($false)))
                    if ($raw.Length -gt 0 -and [int][char]$raw[0] -eq 0xFEFF) { $raw = $raw.Substring(1) }
                    [void]$list.Add(($raw | ConvertFrom-Json))
                } catch {
                    Write-Warning ("  [workloads] connector definition {0} could not be parsed: {1}" -f $f.Name, $_.Exception.Message)
                }
            }
        }
        $defs = $list.ToArray()
    }
    $h = @{}
    foreach ($c in @($defs)) {
        if ($null -eq $c) { continue }
        $id = "$($c.id)".Trim().ToLowerInvariant()
        if ($id) { $h[$id] = $c }
    }
    # 100.17 CUSTOM-WORKLOAD: the environment's custom workloads (pim.Settings['CustomWorkloads'], PIM-CustomWorkloads.ps1)
    # join the catalog as GROUP-ONLY entries. A shipped connector id always wins (custom ids carry the 'custom-' prefix,
    # so the two never meet). Resolve-PimWorkloadBinding never calls an API for a group-only entry.
    if (Get-Command Get-PimCustomWorkloadConnectors -ErrorAction SilentlyContinue) {
        $custom = @{}
        try { $custom = Get-PimCustomWorkloadConnectors } catch { Write-Warning ("  [workloads] custom workloads could not be read: {0}" -f $_.Exception.Message); $custom = @{} }
        foreach ($k in @($custom.Keys)) { if (-not $h.ContainsKey($k)) { $h[$k] = $custom[$k] } }
    }
    return $h
}

function Get-PimWorkloadConnectorAudience {
    # The token audience for a connector's auth adapter. Throws on an adapter this engine cannot
    # mint for, so a new connector type fails loudly instead of calling an API with no token.
    param([Parameter(Mandatory)][object]$Connector, [hashtable]$Tokens = @{})
    $auth = "$($Connector.auth)".Trim().ToLowerInvariant()
    $map = Get-PimWorkloadConnectorAudienceMap
    if ($map.ContainsKey($auth)) { return $map[$auth] }
    if ($auth -eq 'dataverse') {
        # Per-environment audience = the org host. v1 expected a launcher-minted token here.
        if ("$($Connector.tokenResource)".Trim()) { return (Expand-PimWorkloadConnectorTokens -Text "$($Connector.tokenResource)" -Tokens $Tokens) }
        $base = Expand-PimWorkloadConnectorTokens -Text "$($Connector.api.baseUrl)" -Tokens $Tokens
        if ($base -match '^(https://[^/{}]+)') { return $Matches[1] }
        throw ("WORKLOAD-RESOURCE-MISSING: connector '{0}' needs the Dataverse org host in the row's Resource column to request a token." -f $Connector.id)
    }
    throw ("WORKLOAD-CONNECTOR-AUTH: connector '{0}' uses auth adapter '{1}', which this engine has no token audience for." -f $Connector.id, $auth)
}

function Invoke-PimWorkloadConnectorApi {
    <#
      Execute one connector API descriptor through the engine's REST client. A GET whose items
      live under 'value' is PAGED (@odata.nextLink / nextLink) and returned as @{ value = @(...) }
      so itemsPath still applies -- v1 read only the first page.
    #>
    param(
        [Parameter(Mandatory)][object]$Connector,
        [object]$Op,
        [hashtable]$Tokens = @{},
        [object]$Body = $null
    )
    if (-not $Op) { throw ("connector '{0}' does not define the API operation this step needs." -f $Connector.id) }
    # PIM 100.142b: an operation may name its own baseUrl (the powerbi ADD goes to api.fabric.microsoft.com, its READ to
    # api.powerbi.com); without one the connector's baseUrl applies, as before.
    $base = if ("$($Op.baseUrl)".Trim()) { "$($Op.baseUrl)" } else { "$($Connector.api.baseUrl)" }
    $uri = (Expand-PimWorkloadConnectorTokens -Text $base -Tokens $Tokens) + (Expand-PimWorkloadConnectorTokens -Text "$($Op.path)" -Tokens $Tokens)
    $method = if ("$($Op.method)".Trim()) { "$($Op.method)".Trim().ToUpperInvariant() } else { 'GET' }
    # PIM 100.142b (owner 2026-10-14, "One script run"): the powerbi ADD -- Fabric's Add Workspace Role Assignment, as the
    # engine identity, which is a workspace Admin once Initialize-PimWorkloadPrereqs.ps1 -AddEngineToWorkspaces ran. Its own
    # client: POST to /v1/workspaces/{ws}/roleAssignments only (never a DELETE), token resource api.fabric.microsoft.com.
    if ("$($Op.transport)".Trim() -ieq 'fabric-workspace') {
        return (Invoke-PimFabricWorkspaceRequest -Method $method -Url $uri -Body $Body)
    }
    # PIM 100.142: the Power BI connector READS through the ADMIN api only, through its own rate-aware client (200 requests per
    # hour per tenant; a 429 is waited out, never hammered; a refusal is tagged POWERBI-ADMIN-NOT-GRANTED).
    if ("$($Connector.transport)".Trim() -ieq 'powerbi-admin') {
        if ($method -eq 'GET' -and "$($Op.itemsPath)" -eq 'value') {
            $items = @(Invoke-PimPowerBiAdminRequest -Method 'GET' -Url $uri -All)
            return [pscustomobject]@{ value = $items }
        }
        return (Invoke-PimPowerBiAdminRequest -Method $method -Url $uri -Body $Body)
    }
    $aud = Get-PimWorkloadConnectorAudience -Connector $Connector -Tokens $Tokens
    if (-not (Get-Command Invoke-PimRest -ErrorAction SilentlyContinue)) {
        throw ("connector '{0}' cannot run: the REST client (Invoke-PimRest, PIM-Rest.ps1) is not loaded in this process." -f $Connector.id)
    }
    if ($method -eq 'GET' -and "$($Op.itemsPath)" -eq 'value') {
        $items = @(Invoke-PimRest -Method 'GET' -Url $uri -Resource $aud -All)
        return [pscustomobject]@{ value = $items }
    }
    if ($null -ne $Body) { return (Invoke-PimRest -Method $method -Url $uri -Resource $aud -Body $Body) }
    return (Invoke-PimRest -Method $method -Url $uri -Resource $aud)
}

# ---------------------------------------------------------------------------
# PIM 100.142 (owner 2026-10-13: "Admin API, no membership") -- the Power BI ADMIN api client.
#   GetGroupUsersAsAdmin   GET    /v1.0/myorg/admin/groups/{workspace}/users
# PIM 100.142b: READ ONLY. The admin WRITE (AddUserAsAdmin) answered HTTP 401 to a service principal live (2026-10-14), so the
# add goes through the Fabric workspace api (Invoke-PimFabricWorkspaceRequest below) and this client refuses every non-GET.
# Fabric must let service principals use the read-only admin APIs; the admin api allows
# 200 requests per hour per tenant. So: a process-wide budget below that limit (calls past it are not made), a 429 waited
# out ONCE or twice when Power BI asks for a short wait (Retry-After), and otherwise a pause for the rest of the run -- the
# remaining rows are retried on the next run. Never hammered. State lives in $global: (never $script:, BUG-79-6b).
# ---------------------------------------------------------------------------
function Get-PimPowerBiAdminHourlyBudget { return 180 }        # Microsoft's limit is 200/hour; discovery reads the same api
function Get-PimPowerBiAdminMaxWaitSeconds { return 120 }      # a longer Retry-After pauses the api for the run instead

function ConvertTo-PimPowerBiAdminError {
    <#
      PURE. A failed admin-api call's message -> the message the engine records. 401 / 403, or Power BI's own
      "PowerBINotAuthorized" / "API is not accessible for application" answer -> tagged POWERBI-ADMIN-NOT-GRANTED (the
      failure catalog's class: the identity is not a Fabric Administrator yet, or Fabric does not let it use the admin
      API). Anything else (a 404 PowerBIEntityNotFound = POWERBI-WORKSPACE-NOT-FOUND, a 400, a 5xx) is returned unchanged.
    #>
    param([AllowNull()][string]$Message)
    $m = "$Message"
    if ($m -match 'POWERBI-ADMIN-NOT-GRANTED') { return $m }
    if ($m -match '(?i)HTTP 40[13]\b|PowerBINotAuthorized|API is not accessible for application') {
        # Power BI's own answer goes FIRST (2026-10-14, internal): the engine shortens long item lines, and with the answer at
        # the end every log line was cut before it -- nobody could see WHY Power BI refused.
        $said = ("$m" -replace '\s+', ' ').Trim(); if ($said.Length -gt 300) { $said = $said.Substring(0, 300) + ' ...' }
        return ("POWERBI-ADMIN-NOT-GRANTED (Power BI answered: {0}) -- PIM Manager's identity is not a Fabric Administrator yet, or Fabric does not let it use the admin API (run Initialize-PimWorkloadPrereqs.ps1 -Workload PowerBI -GrantFabricAdministrator once)" -f $said)
    }
    return $m
}

function Invoke-PimPowerBiAdminRequest {
    <#
      ONE Power BI admin-api call for the powerbi connector. -Url is the full https://api.powerbi.com/v1.0/myorg/admin/...
      url. Goes through Invoke-PimPowerBI (PIM-Rest.ps1; its own retry switched OFF with -MaxRetry 0, so THIS function owns
      the 429 handling) -- or Invoke-PimRest -Resource powerbi where PIM-Rest's wrapper is not loaded.
      $global:PIM_PowerBiAdminSleep (a scriptblock taking seconds) replaces Start-Sleep in tests.
    #>
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Url, [object]$Body = $null, [switch]$All)
    if ("$Url" -notmatch '(?i)^https://api\.powerbi\.com/v1\.0/myorg/admin/') {
        throw ("POWERBI-ADMIN-ONLY: the Power BI connector calls only the admin api (/v1.0/myorg/admin/...); refused: {0} {1}" -f $Method, $Url)
    }
    # PIM 100.142b: the admin api is READ only now (its write answers 401 to a service principal), and Power BI is add-only
    # (owner 2026-10-13/14): no DELETE and no write is ever sent through this client.
    if ("$Method".Trim().ToUpperInvariant() -ne 'GET') {
        throw ("POWERBI-ADD-ONLY: the Power BI admin api is only READ by PIM Manager (the add goes through the Fabric workspace api; nothing is ever removed); refused: {0} {1}" -f $Method, $Url)
    }
    $now = [datetime]::UtcNow
    if ($global:PIM_PowerBiAdminPauseUntilUtc -is [datetime] -and $now -lt $global:PIM_PowerBiAdminPauseUntilUtc) {
        throw ("POWERBI-ADMIN-THROTTLED: the Power BI admin API answered HTTP 429 (Too Many Requests) earlier in this run; PIM Manager does not call it again before {0:HH:mm:ss} UTC. Not called: {1} {2}" -f $global:PIM_PowerBiAdminPauseUntilUtc, $Method, $Url)
    }
    if (-not ($global:PIM_PowerBiAdminCallLog -is [System.Collections.Generic.List[datetime]])) { $global:PIM_PowerBiAdminCallLog = New-Object 'System.Collections.Generic.List[datetime]' }
    $log = $global:PIM_PowerBiAdminCallLog
    $cut = $now.AddHours(-1)
    for ($i = $log.Count - 1; $i -ge 0; $i--) { if ($log[$i] -lt $cut) { $log.RemoveAt($i) } }
    $budget = [int](Get-PimPowerBiAdminHourlyBudget); if ($budget -lt 1) { $budget = 180 }   # literal floor
    $maxWait = [int](Get-PimPowerBiAdminMaxWaitSeconds); if ($maxWait -lt 1) { $maxWait = 120 }
    $sleep = if ($global:PIM_PowerBiAdminSleep -is [scriptblock]) { $global:PIM_PowerBiAdminSleep } else { { param($s) Start-Sleep -Seconds $s } }
    $attempt = 0
    while ($true) {
        if ($log.Count -ge $budget) {
            throw ("POWERBI-ADMIN-THROTTLED: PIM Manager made {0} Power BI admin API calls in the last hour (Power BI allows 200 per hour per tenant), so it does not call it again now (429 avoided). Not called: {1} {2}" -f $log.Count, $Method, $Url)
        }
        $log.Add([datetime]::UtcNow)
        try {
            if (Get-Command Invoke-PimPowerBI -ErrorAction SilentlyContinue) {
                if ($null -ne $Body) { return (Invoke-PimPowerBI -Method $Method -Path $Url -Body $Body -All:$All -MaxRetry 0) }
                return (Invoke-PimPowerBI -Method $Method -Path $Url -All:$All -MaxRetry 0)
            }
            if (-not (Get-Command Invoke-PimRest -ErrorAction SilentlyContinue)) { throw 'the REST client (Invoke-PimRest, PIM-Rest.ps1) is not loaded in this process' }
            if ($null -ne $Body) { return (Invoke-PimRest -Method $Method -Url $Url -Resource 'powerbi' -Body $Body -All:$All -MaxRetry 0) }
            return (Invoke-PimRest -Method $Method -Url $Url -Resource 'powerbi' -All:$All -MaxRetry 0)
        } catch {
            $m = "$($_.Exception.Message)"
            if ($m -match '(?i)HTTP 429\b|TooManyRequests') {
                $ra = 0
                $le = $global:PimLastRestError
                if ($le -and $le.PSObject.Properties['retryAfter']) { [void][int]::TryParse("$($le.retryAfter)", [ref]$ra) }
                $wait = if ($ra -gt 0) { $ra } else { [int](30 * [Math]::Pow(2, $attempt)) }
                if ($attempt -lt 2 -and $wait -le $maxWait) {
                    Write-Host ("    [powerbi-admin] HTTP 429 -- waiting {0} s as Power BI asks, then one more try ({1} {2})" -f $wait, $Method, $Url) -ForegroundColor DarkYellow
                    & $sleep $wait
                    $attempt++
                    continue
                }
                $pause = [Math]::Max($wait, 60)
                $global:PIM_PowerBiAdminPauseUntilUtc = [datetime]::UtcNow.AddSeconds($pause)
                throw ("POWERBI-ADMIN-THROTTLED: the Power BI admin API answered HTTP 429 (Too Many Requests; 200 requests per hour per tenant). PIM Manager does not call it again for {0} s; this and the remaining Power BI workspace roles are retried on the next run. {1}" -f $pause, $m)
            }
            throw (ConvertTo-PimPowerBiAdminError -Message $m)
        }
    }
}

# ---------------------------------------------------------------------------
# PIM 100.142b (owner 2026-10-14, "One script run") -- the Fabric workspace api client: the powerbi connector's ADD.
#   Add Workspace Role Assignment   POST https://api.fabric.microsoft.com/v1/workspaces/{workspace}/roleAssignments
#                                   { principal = { id = <PIM group object id>; type = 'Group' }; role = Viewer|Contributor|Member|Admin }
# Live 2026-10-14 (internal): the Power BI admin WRITE (AddUserAsAdmin) answers HTTP 401 to a service principal (Microsoft:
# the "admin APIs used for updates" setting covers Fabric admin APIs only). Fabric's own call supports managed identities,
# but only for a caller that is already a member/admin of the workspace -- the customer's Fabric administrator adds the engine
# identity as Admin ONCE (Initialize-PimWorkloadPrereqs.ps1 -Workload PowerBI -AddEngineToWorkspaces). A 401 / 403 here =
# POWERBI-ENGINE-NOT-IN-WORKSPACE. ONLY that POST is ever sent: no DELETE, no PATCH (add-only, owner 2026-10-13/14).
# ---------------------------------------------------------------------------
function Get-PimFabricApiResource { return 'https://api.fabric.microsoft.com' }   # the token resource (audience) of the Fabric api

function Get-PimFabricWorkspaceIdFromUrl {
    # PURE. '.../v1/workspaces/<ws>/roleAssignments' -> '<ws>' ('' when the url is not that path).
    param([AllowNull()][string]$Url)
    if ("$Url" -match '(?i)/v1/workspaces/([^/?\s]+)/roleAssignments') { return $Matches[1] }
    return ''
}

function ConvertTo-PimFabricWorkspaceError {
    <#
      PURE. A failed Fabric workspace call's message -> the message the engine records. 401 / 403 (or Fabric's own
      "InsufficientPrivileges" / "Unauthorized" answer) -> tagged POWERBI-ENGINE-NOT-IN-WORKSPACE (the failure catalog's
      class: PIM Manager's identity is not a member/admin of this workspace yet). Fabric's answer goes FIRST after the tag
      (as 2.4.625 did for the admin api): the engine shortens long item lines, and the reason must never be the part cut off.
      Anything else (a 404 = POWERBI-WORKSPACE-NOT-FOUND by the catalog, a 400, a 409, a 5xx) is returned unchanged.
    #>
    param([AllowNull()][string]$Message, [string]$WorkspaceId = '')
    $m = "$Message"
    if ($m -match 'POWERBI-ENGINE-NOT-IN-WORKSPACE') { return $m }
    if ($m -match '(?i)HTTP 40[13]\b|InsufficientPrivileges|\bUnauthorized\b') {
        $said = ("$m" -replace '\s+', ' ').Trim(); if ($said.Length -gt 300) { $said = $said.Substring(0, 300) + ' ...' }
        $ws = "$WorkspaceId".Trim(); if (-not $ws) { $ws = Get-PimFabricWorkspaceIdFromUrl -Url $m }
        return ("POWERBI-ENGINE-NOT-IN-WORKSPACE (Fabric answered: {0}) -- PIM Manager's identity is not in this Power BI workspace yet (workspace {1}; a Fabric administrator runs Initialize-PimWorkloadPrereqs.ps1 -Workload PowerBI -AddEngineToWorkspaces once)" -f $said, $(if ($ws) { $ws } else { '<unknown>' }))
    }
    return $m
}

function Invoke-PimFabricWorkspaceRequest {
    <#
      ONE Fabric workspace-api call for the powerbi connector's ADD, as the engine identity (Invoke-PimRest, token resource
      https://api.fabric.microsoft.com, its own retry OFF with -MaxRetry 0 so THIS function owns the 429). Refuses anything
      but POST https://api.fabric.microsoft.com/v1/workspaces/{ws}/roleAssignments -- the connector never removes.
      429: a Retry-After <= Get-PimPowerBiAdminMaxWaitSeconds is waited out (max 2 tries), a longer one pauses the Fabric api
      for the rest of the run (the remaining adds are retried on the next run -- THROTTLED). Never hammered.
      $global:PIM_PowerBiAdminSleep (a scriptblock taking seconds) replaces Start-Sleep in tests, as for the admin client.
    #>
    param([string]$Method = 'POST', [Parameter(Mandatory)][string]$Url, [object]$Body = $null)
    $verb = "$Method".Trim().ToUpperInvariant()
    if ($verb -ne 'POST' -or "$Url" -notmatch '(?i)^https://api\.fabric\.microsoft\.com/v1/workspaces/[^/?\s]+/roleAssignments$') {
        throw ("POWERBI-ADD-ONLY: the Power BI connector only ADDS a workspace role through POST https://api.fabric.microsoft.com/v1/workspaces/{{workspace}}/roleAssignments (nothing is ever removed); refused: {0} {1}" -f $Method, $Url)
    }
    $ws = Get-PimFabricWorkspaceIdFromUrl -Url $Url
    if ($global:PIM_FabricWorkspacePauseUntilUtc -is [datetime] -and [datetime]::UtcNow -lt $global:PIM_FabricWorkspacePauseUntilUtc) {
        throw ("POWERBI-FABRIC-THROTTLED: the Fabric api answered HTTP 429 (Too Many Requests) earlier in this run; PIM Manager does not call it again before {0:HH:mm:ss} UTC. Not called: {1} {2}" -f $global:PIM_FabricWorkspacePauseUntilUtc, $verb, $Url)
    }
    $maxWait = [int](Get-PimPowerBiAdminMaxWaitSeconds); if ($maxWait -lt 1) { $maxWait = 120 }   # literal floor
    $sleep = if ($global:PIM_PowerBiAdminSleep -is [scriptblock]) { $global:PIM_PowerBiAdminSleep } else { { param($s) Start-Sleep -Seconds $s } }
    $resource = Get-PimFabricApiResource
    if (-not (Get-Command Invoke-PimRest -ErrorAction SilentlyContinue)) { throw 'the REST client (Invoke-PimRest, PIM-Rest.ps1) is not loaded in this process' }
    $attempt = 0
    while ($true) {
        try {
            return (Invoke-PimRest -Method 'POST' -Url $Url -Resource $resource -Body $Body -MaxRetry 0)
        } catch {
            $m = "$($_.Exception.Message)"
            if ($m -match '(?i)HTTP 429\b|TooManyRequests') {
                $ra = 0
                $le = $global:PimLastRestError
                if ($le -and $le.PSObject.Properties['retryAfter']) { [void][int]::TryParse("$($le.retryAfter)", [ref]$ra) }
                $wait = if ($ra -gt 0) { $ra } else { [int](30 * [Math]::Pow(2, $attempt)) }
                if ($attempt -lt 2 -and $wait -le $maxWait) {
                    Write-Host ("    [fabric] HTTP 429 -- waiting {0} s as Fabric asks, then one more try (POST {1})" -f $wait, $Url) -ForegroundColor DarkYellow
                    & $sleep $wait
                    $attempt++
                    continue
                }
                $pause = [Math]::Max($wait, 60)
                $global:PIM_FabricWorkspacePauseUntilUtc = [datetime]::UtcNow.AddSeconds($pause)
                throw ("POWERBI-FABRIC-THROTTLED: the Fabric api answered HTTP 429 (Too Many Requests). PIM Manager does not call it again for {0} s; this and the remaining Power BI workspace roles are retried on the next run. {1}" -f $pause, $m)
            }
            throw (ConvertTo-PimFabricWorkspaceError -Message $m -WorkspaceId $ws)
        }
    }
}

function New-PimWorkloadConnectorBody {
    # PURE. A connector body template with its {tokens} expanded. Values are JSON-escaped before
    # substitution, so a role name carrying a quote cannot break the document.
    param([object]$Template, [hashtable]$Tokens = @{})
    if ($null -eq $Template) { return $null }
    $esc = @{}
    foreach ($k in @($Tokens.Keys)) {
        $j = ConvertTo-Json -InputObject ("$($Tokens[$k])") -Compress
        $esc[$k] = $j.Substring(1, $j.Length - 2)
    }
    $json = ConvertTo-Json -InputObject $Template -Depth 10 -Compress
    $json = Expand-PimWorkloadConnectorTokens -Text $json -Tokens $esc
    return ($json | ConvertFrom-Json)
}

function Get-PimWorkloadConnectorItems {
    param([object]$Response, [object]$Op)
    if ($Op -and "$($Op.itemsPath)".Trim()) { return @(Get-PimWorkloadConnectorProp -Object $Response -Path "$($Op.itemsPath)") }
    return @($Response)
}

function Get-PimWorkloadConnectorRoles {
    # Live role definitions: @( @{ id; name; description } ). Static roles[] when there is no API.
    param([Parameter(Mandatory)][object]$Connector, [hashtable]$Tokens = @{})
    $op = $Connector.api.listRoles
    $out = New-Object System.Collections.ArrayList
    if (-not $op) {
        foreach ($r in @($Connector.roles)) {
            if ($null -eq $r) { continue }
            [void]$out.Add(@{ id = "$($r.id)"; name = "$($r.name)"; description = "$($r.description)" })
        }
        return $out.ToArray()
    }
    $resp = Invoke-PimWorkloadConnectorApi -Connector $Connector -Op $op -Tokens $Tokens
    foreach ($r in @(Get-PimWorkloadConnectorItems -Response $resp -Op $op)) {
        if ($null -eq $r) { continue }
        [void]$out.Add(@{
            id          = "$(Get-PimWorkloadConnectorProp -Object $r -Path "$($op.roleId)")"
            name        = "$(Get-PimWorkloadConnectorProp -Object $r -Path "$($op.roleName)")"
            description = $(if ($op.roleDescription) { "$(Get-PimWorkloadConnectorProp -Object $r -Path "$($op.roleDescription)")" } else { '' })
        })
    }
    return $out.ToArray()
}

function Get-PimWorkloadConnectorAssignments {
    <#
      FLAT model current state: the assignment objects for one role, each normalised to
      @{ id; principals = string[]; displayName }. v1 L2940-2956: list, keep items whose roleId
      contains the role id (when the descriptor names one), and fetch the detail record when the
      list shape omits the members (Intune).
    #>
    param([Parameter(Mandatory)][object]$Connector, [hashtable]$Tokens = @{}, [string]$RoleId)
    $la = $Connector.api.listAssignments
    if (-not $la) { throw ("connector '{0}' has no listAssignments operation." -f $Connector.id) }
    $resp = Invoke-PimWorkloadConnectorApi -Connector $Connector -Op $la -Tokens $Tokens
    $items = @(Get-PimWorkloadConnectorItems -Response $resp -Op $la)
    if ($la.roleId -and "$RoleId".Trim()) {
        $items = @($items | Where-Object { "$(Get-PimWorkloadConnectorProp -Object $_ -Path "$($la.roleId)")" -match [regex]::Escape("$RoleId") })
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($it in $items) {
        if ($null -eq $it) { continue }
        $id = "$(Get-PimWorkloadConnectorProp -Object $it -Path "$($la.assignmentId)")"
        $principals = @()
        $pv = $null
        if ($la.principalIds) { $pv = Get-PimWorkloadConnectorProp -Object $it -Path "$($la.principalIds)" }
        if ($null -ne $pv) {
            $principals = @(@($pv) | ForEach-Object { "$_" })
        } elseif ($Connector.api.getAssignment) {
            $ga = $Connector.api.getAssignment
            $t2 = @{} + $Tokens; $t2['assignmentId'] = $id
            $detail = Invoke-PimWorkloadConnectorApi -Connector $Connector -Op $ga -Tokens $t2
            $dv = $null
            if ($ga.principalIds) { $dv = Get-PimWorkloadConnectorProp -Object $detail -Path "$($ga.principalIds)" }
            if ($null -ne $dv) { $principals = @(@($dv) | ForEach-Object { "$_" }) }
        }
        [void]$out.Add(@{ id = $id; principals = @($principals); displayName = "$(Get-PimWorkloadConnectorProp -Object $it -Path 'displayName')"; roleId = $(if ($la.roleId) { "$(Get-PimWorkloadConnectorProp -Object $it -Path "$($la.roleId)")" } else { '' }) })
    }
    return $out.ToArray()
}

function Select-PimWorkloadConnectorContainerItem {
    # PURE (v1 Select-PimWorkloadContainerItem): client-side match when the descriptor names one.
    param([Parameter(Mandatory)][object]$Op, [object[]]$Items = @(), [hashtable]$Tokens = @{})
    $items = @($Items | Where-Object { $null -ne $_ })
    if ($Op.matchField) {
        $want = if ($Op.matchToken -and $Tokens.ContainsKey("$($Op.matchToken)")) { "$($Tokens["$($Op.matchToken)"])" } else { '' }
        $items = @($items | Where-Object { "$(Get-PimWorkloadConnectorProp -Object $_ -Path "$($Op.matchField)")" -ieq $want })
    }
    return (@($items) | Select-Object -First 1)
}

function Get-PimWorkloadConnectorContainerId {
    # NESTED-MEMBERSHIP model: the group's container id (team / security group / subject), or $null.
    param([Parameter(Mandatory)][object]$Connector, [Parameter(Mandatory)][hashtable]$Tokens)
    $op = $Connector.api.resolveContainer
    if (-not $op) { return $null }
    $resp = Invoke-PimWorkloadConnectorApi -Connector $Connector -Op $op -Tokens $Tokens
    $first = Select-PimWorkloadConnectorContainerItem -Op $op -Items @(Get-PimWorkloadConnectorItems -Response $resp -Op $op) -Tokens $Tokens
    if (-not $first) { return $null }
    $idf = if ($op.idField) { "$($op.idField)" } else { 'id' }
    $id = "$(Get-PimWorkloadConnectorProp -Object $first -Path $idf)"
    if ([string]::IsNullOrWhiteSpace($id)) { return $null }
    return $id
}

function Get-PimWorkloadConnectorContainerRoleIds {
    # NESTED-MEMBERSHIP model: role ids already attached to the container (lower-case set).
    param([Parameter(Mandatory)][object]$Connector, [Parameter(Mandatory)][hashtable]$Tokens)
    $lc = $Connector.api.listContainerRoles
    if (-not $lc) { throw ("connector '{0}' has no listContainerRoles operation." -f $Connector.id) }
    $resp = Invoke-PimWorkloadConnectorApi -Connector $Connector -Op $lc -Tokens $Tokens
    $set = @{}
    foreach ($ci in @(Get-PimWorkloadConnectorItems -Response $resp -Op $lc)) {
        if ($null -eq $ci) { continue }
        $v = "$(Get-PimWorkloadConnectorProp -Object $ci -Path "$($lc.roleId)")".ToLowerInvariant()
        if ($v) { $set[$v] = $true }
    }
    return $set
}

# ---------------------------------------------------------------------------
# Row model
# ---------------------------------------------------------------------------
function Get-PimWorkloadRowField {
    param([object]$Row, [string[]]$Names)
    foreach ($n in $Names) {
        if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($n)) { return "$($Row[$n])".Trim() } }
        elseif ($null -ne $Row) { $p = $Row.PSObject.Properties[$n]; if ($p) { return "$($p.Value)".Trim() } }
    }
    return ''
}

function ConvertTo-PimWorkloadRow {
    # PURE. A PIM-Assignments-Workloads row -> the normalised binding row, or $null when it lacks
    # the three columns v1 required (Workload, RoleName, GroupTag -- v1 L2845).
    param([object]$Row)
    $wl  = Get-PimWorkloadRowField -Row $Row -Names @('Workload')
    $rn  = Get-PimWorkloadRowField -Row $Row -Names @('RoleName')
    $gt  = Get-PimWorkloadRowField -Row $Row -Names @('GroupTag')
    if (-not $wl -or -not $rn -or -not $gt) { return $null }
    $act = Get-PimWorkloadRowField -Row $Row -Names @('Action')
    if (-not $act) { $act = 'Assign' }
    $o = [pscustomobject]@{
        Workload = $wl
        RoleName = $rn
        GroupTag = $gt
        Resource = (Get-PimWorkloadRowField -Row $Row -Names @('Resource'))
        Scope    = (Get-PimWorkloadRowField -Row $Row -Names @('Scope'))
        Company  = (Get-PimWorkloadRowField -Row $Row -Names @('Company'))
        Action   = $act
        Notes    = (Get-PimWorkloadRowField -Row $Row -Names @('Notes'))
    }
    # WORKLOAD-DUPKEY-1: the live role's id, when the row names one (Discovery & gaps / the role picker store it for a name
    # several live roles share). Resolve-PimWorkloadBinding then binds THAT role, never the first of the name. Added only
    # when present, so a row without one keeps exactly today's shape.
    $rid = Get-PimWorkloadRowField -Row $Row -Names @('RoleDefinitionId', 'RoleId')
    if ($rid) { $o | Add-Member -NotePropertyName RoleDefinitionId -NotePropertyValue $rid }
    return $o
}

function Select-PimWorkloadConnectorRole {
    <#
      PURE. WORKLOAD-DUPKEY-1. The live role a binding row names, from a role listing (@{ id; name }):
        -RoleId given      -> the role with that id (by id ONLY; '' when the listing has none -- the caller reports it)
        no -RoleId, 1 name -> that role (today's behaviour, unchanged)
        no -RoleId, 2+     -> NOTHING: { ambiguous = $true; ids } -- the row is reported, never resolved to one of them
      Returns { role; ambiguous; ids; byId }.
    #>
    param([AllowNull()][object[]]$Roles, [AllowNull()][string]$RoleName, [AllowNull()][string]$RoleId)
    $rid = "$RoleId".Trim(); $rn = "$RoleName".Trim()
    if ($rid) {
        $hit = @(@($Roles) | Where-Object { $_ -and "$($_.id)".Trim() -ieq $rid }) | Select-Object -First 1
        return [pscustomobject]@{ role = $hit; ambiguous = $false; ids = @(); byId = $true }
    }
    $named = @(@($Roles) | Where-Object { $_ -and "$($_.name)" -ieq $rn })
    $ids = @($named | ForEach-Object { "$($_.id)".Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if ($ids.Count -gt 1) { return [pscustomobject]@{ role = $null; ambiguous = $true; ids = @($ids); byId = $false } }
    return [pscustomobject]@{ role = ($named | Select-Object -First 1); ambiguous = $false; ids = @($ids); byId = $false }
}

function Get-PimWorkloadConnectorKey {
    # PURE. One binding = workload + group + resource + scope + role (case-insensitive).
    param([object]$Row)
    $parts = @(
        (Get-PimWorkloadRowField -Row $Row -Names @('Workload')),
        (Get-PimWorkloadRowField -Row $Row -Names @('GroupTag')),
        (Get-PimWorkloadRowField -Row $Row -Names @('Resource')),
        (Get-PimWorkloadRowField -Row $Row -Names @('Scope')),
        (Get-PimWorkloadRowField -Row $Row -Names @('RoleName'))
    )
    return (($parts -join '|').ToLowerInvariant())
}

# ---------------------------------------------------------------------------
# REQ-U (2026-09-19) -- which definition Workloads have a WORKLOAD BINDING, and where it lives.
# Operator: "otherwise we will end with orphaned permission groups that are not connected with the actual
# workload". A definition row's Workload is free text ('Intune', 'Defender-XDR', 'PowerBI', ...); a binding row is
# a PIM-Assignments-Intune / -Defender row, or a PIM-Assignments-Workloads row whose Workload is a connector id
# ('intune', 'defender-xdr', 'powerbi', ...). Both spellings map to ONE kind here, so the Groups provider's gate
# warning and the validator's PIM-WL-004 pair them the same way. Workloads bound by other entities (Entra-ID ->
# PIM-Assignments-Roles-*, Azure-RBAC -> PIM-Assignments-Azure-Resources, Exchange, Sentinel) are not in scope: ''.
# ---------------------------------------------------------------------------
function ConvertTo-PimWorkloadBindingKind {
    # PURE. A Workload value -> 'intune' | 'defender' | a generic connector id | '' (no workload binding).
    param([AllowNull()][string]$Workload)
    $w = ("$Workload".Trim().ToLowerInvariant()) -replace '[^a-z0-9]', ''
    if (-not $w) { return '' }
    if ($w -in @('intune', 'microsoftintune', 'endpointmanager', 'mem', 'intunerbac')) { return 'intune' }
    if ($w -in @('defender', 'defenderxdr', 'microsoftdefender', 'microsoftdefenderxdr', 'm365defender', 'microsoft365defender', 'mde', 'defenderforendpoint')) { return 'defender' }
    switch ($w) {
        'powerbi'         { return 'powerbi' }
        'azuredevops'     { return 'azure-devops' }
        'azdevops'        { return 'azure-devops' }
        'dataverse'       { return 'dataverse' }
        'businesscentral' { return 'business-central' }
        'powerplatform'   { return 'power-platform' }
        'entraapprole'    { return 'entra-approle' }
    }
    return ''
}

function Get-PimWorkloadBindingEntities {
    # PURE. The entities that can hold a binding row for a kind (ConvertTo-PimWorkloadBindingKind).
    param([AllowNull()][string]$Kind)
    switch ("$Kind") {
        ''         { return @() }
        'intune'   { return @('PIM-Assignments-Intune', 'PIM-Assignments-Workloads') }
        'defender' { return @('PIM-Assignments-Defender', 'PIM-Assignments-Workloads') }
        default    { return @('PIM-Assignments-Workloads') }
    }
}

function Get-PimWorkloadGateWarnings {
    <#
      REQ-U. PURE over its inputs. Definition rows ({ GroupName; GroupTag; Workload }) whose Workload has a binding
      provider -> one warning line per group whose workload ROLE is not assigned by this run, naming every reason:
        * the binding provider is GATED OFF (-BindingAvailable $false, -Reason);
        * REQ-W: NO binding row names the group (-BoundTagsByKind: kind -> tag(lower) -> $true; a kind absent from the
          map is not judged);
        * REQ-W: the kind's workload prerequisites are not green (-PrereqHeldByKind: kind -> the held gate, or $null).
      REQ-W (operator 2026-09-19: "it should be possible to deploy groups"): the group is CREATED (or kept) either
      way -- the REQ-U wave-2 create hold is gone. Without this line the group would exist with no workload role and
      nobody told; the orphan / coverage warnings show the same gap from the live side.
    #>
    param([object[]]$Rows = @(), [bool]$BindingAvailable = $true, [string]$Reason = '', [hashtable]$BoundTagsByKind = @{}, [hashtable]$PrereqHeldByKind = @{})
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $kind = ConvertTo-PimWorkloadBindingKind -Workload "$(Get-PimWorkloadRowField -Row $r -Names @('Workload'))"
        if (-not $kind) { continue }
        $gn = Get-PimWorkloadRowField -Row $r -Names @('GroupName')
        $gt = Get-PimWorkloadRowField -Row $r -Names @('GroupTag')
        $ents = (Get-PimWorkloadBindingEntities -Kind $kind) -join ' / '
        $why = New-Object System.Collections.Generic.List[string]
        if (-not $BindingAvailable) { $why.Add($(if ("$Reason".Trim()) { "$Reason" } else { 'the workload connectors are gated off' })) }
        if ($BoundTagsByKind -and $BoundTagsByKind.ContainsKey($kind) -and $BoundTagsByKind[$kind] -is [hashtable] -and -not ($gt -and $BoundTagsByKind[$kind].ContainsKey($gt.ToLowerInvariant()))) {
            $why.Add("no binding row names it ($ents)")
        }
        $hg = if ($PrereqHeldByKind -and $PrereqHeldByKind.ContainsKey($kind)) { $PrereqHeldByKind[$kind] } else { $null }
        if ($hg -and $hg.held) { $why.Add(("the {0} prerequisites are not green ({1}) -- run Initialize-PimWorkloadPrereqs.ps1 -Workload {0}" -f $hg.workload, $hg.state)) }
        if (-not $why.Count) { continue }
        $out.Add(("group '{0}' (tag '{1}', workload {2}) is created (an existing one is kept); its {2} role is NOT assigned by this run: {3}. It is assigned on the first run where its binding ({4}) can be applied." -f $gn, $gt, $kind, ($why.ToArray() -join '; '), $ents))
    }
    return @($out.ToArray())
}

function Resolve-PimWorkloadGroupId {
    <#
      GroupTag -> live Entra group id, by EXACT name only, in this order:
        1. the GroupName the tag's DEFINITION ROW names ($TagToName, from the definition entities);
        2. the tag itself as a name (v1 L2863 -- a v1 tag was often the full group name);
        3. the tag under the TENANT's naming pattern (Resolve-PimGroupNameFromTag, PimGroupPattern).
      REQ-U (2026-09-19). Step 3 used to be a hard-coded 'PIM-' + tag, and after the exact names came v1's
      last resort: the first cached group whose display name CONTAINED the tag (v1 L2859-2861). That bound the
      WRONG group whenever another name merely included the tag ('Intune-Reader' inside
      'PIM-Intune-Reader-Legacy') -- a workload role granted to a group nobody asked for. "Is this ours" is
      decided by the definition row / the tag, never by a substring or a generic prefix.
    #>
    param([string]$Tag, [hashtable]$TagToName = @{})
    $t = "$Tag".Trim()
    if (-not $t) { return $null }
    $names = New-Object System.Collections.Generic.List[string]
    if ($TagToName -and $TagToName.ContainsKey($t.ToLowerInvariant()) -and "$($TagToName[$t.ToLowerInvariant()])".Trim()) { $names.Add("$($TagToName[$t.ToLowerInvariant()])".Trim()) }
    if (-not $names.Contains($t)) { $names.Add($t) }
    # 2026-09-21: the pattern now fills its tokens, so a group named under the OLD rule (tokens deleted) carries a
    # different name than the pattern gives today -- try both (Get-PimGroupNameCandidatesFromTag), current first.
    if (Get-Command Get-PimGroupNameCandidatesFromTag -ErrorAction SilentlyContinue) {
        foreach ($byPattern in @(Get-PimGroupNameCandidatesFromTag -Tag $t)) { if ($byPattern -and -not $names.Contains($byPattern)) { $names.Add($byPattern) } }
    } elseif (Get-Command Resolve-PimGroupNameFromTag -ErrorAction SilentlyContinue) {
        $byPattern = "$(Resolve-PimGroupNameFromTag -Tag $t)".Trim()
        if ($byPattern -and -not $names.Contains($byPattern)) { $names.Add($byPattern) }
    }
    if (Get-Command Resolve-PimLiveGroupIdByName -ErrorAction SilentlyContinue) {
        foreach ($n in $names) {
            $gid = Resolve-PimLiveGroupIdByName $n; if ($gid) { return "$gid" }
            # UNKNOWN-IS-NOT-EMPTY-1: this name could not be looked up: never on to the next one, that can be another group. The row waits.
            $why = if ($global:PIM_LookupsRefused -is [hashtable]) { $global:PIM_LookupsRefused["group|$n".ToLowerInvariant()] }
            if ($why) { $global:PIM_LookupsRefused["group|$t".ToLowerInvariant()] = $why; return $null }
        }
    } else {
        foreach ($n in $names) {
            $g = @($Global:Groups_All_ID) | Where-Object { $null -ne $_ -and "$($_.DisplayName)" -ieq $n } | Select-Object -First 1
            if ($g) { return "$($g.Id)" }
        }
    }
    return $null
}

function Test-PimWorkloadCreatedByTool {
    # v1 L2983-2988 refused to delete a FLAT assignment it had not created (display name prefix
    # 'PIM4EntraPS:'). v2's own Defender/Intune providers name theirs 'PIM4EntraPS - <role>'.
    param([string]$DisplayName)
    $d = "$DisplayName"
    return ($d -like 'PIM4EntraPS:*' -or $d -like 'PIM4EntraPS - *')
}

function Resolve-PimWorkloadBinding {
    <#
      Resolve ONE normalised row against the live workload: connector, group, role, container and
      whether the binding is present. Never throws -- a problem is returned as .error, carrying a
      code the failure catalog classifies, so the engine turns it into a visible failure item
      instead of a skipped row. $Cache is a per-run hashtable (roles, assignment lists, groups).
    #>
    param(
        [Parameter(Mandatory)][object]$Row,
        [Parameter(Mandatory)][hashtable]$Connectors,
        [hashtable]$TagToName = @{},
        [hashtable]$Cache = @{}
    )
    foreach ($k in @('roles','assign','groups','containers')) { if (-not $Cache.ContainsKey($k)) { $Cache[$k] = @{} } }
    $b = [pscustomobject]@{
        key = (Get-PimWorkloadConnectorKey -Row $Row); row = $Row; action = "$($Row.Action)"; error = ''
        connector = $null; tokens = @{}; role = $null; groupId = ''; membership = $false
        container = ''; present = $false; existing = $null
    }
    $wid = "$($Row.Workload)".Trim().ToLowerInvariant()
    $conn = $Connectors[$wid]
    if (-not $conn) {
        $known = (@($Connectors.Keys) | Sort-Object) -join ', '
        $b.error = ("WORKLOAD-CONNECTOR-UNKNOWN: the row names workload '{0}', but no connector with that id exists (supported: {1})." -f $Row.Workload, $known)
        return $b
    }
    $b.connector = $conn
    $b.membership = [bool]$conn.membershipModel
    if ($b.action -notin @('Assign','Remove')) {
        $b.error = ("WORKLOAD-ACTION-UNKNOWN: Action '{0}' is not supported (expected Assign or Remove)." -f $Row.Action)
        return $b
    }
    if ($conn.perRowResource -and -not "$($Row.Resource)".Trim()) {
        $b.error = ("WORKLOAD-RESOURCE-MISSING: connector '{0}' needs a per-row Resource (see the connector's prerequisites), but the row has none." -f $wid)
        return $b
    }
    $tagKey = "$($Row.GroupTag)".ToLowerInvariant()
    if ($Cache.groups.ContainsKey($tagKey)) { $gid = $Cache.groups[$tagKey] }
    else { $gid = Resolve-PimWorkloadGroupId -Tag $Row.GroupTag -TagToName $TagToName; $Cache.groups[$tagKey] = $gid }
    if (-not $gid) {
        $b.error = ("WORKLOAD-GROUP-UNRESOLVED: GroupTag '{0}' could not be resolved to an Entra group." -f $Row.GroupTag)
        return $b
    }
    $b.groupId = "$gid"
    $tokens = @{ groupId = "$gid"; groupTag = "$($Row.GroupTag)"; resource = "$($Row.Resource)"; scope = "$($Row.Scope)"; company = "$($Row.Company)" }
    # 100.17 CUSTOM-WORKLOAD -- a GROUP-ONLY workload: the application consumes the Entra group's membership (SSO claim,
    # SCIM, its own role mapping), so the binding IS the group. It is satisfied once the group exists; the role is checked
    # against the workload's DEFINITION, never a live listing. No token, no API call.
    if ($conn.groupOnly) {
        $role = @(@($conn.roles) | Where-Object { "$($_.name)" -ieq "$($Row.RoleName)".Trim() }) | Select-Object -First 1
        if (-not $role) {
            $b.error = ("WORKLOAD-ROLE-NOT-FOUND: custom workload '{0}' defines no role named '{1}'. Valid: {2}" -f $wid, $Row.RoleName, ((@($conn.roles) | ForEach-Object { "$($_.name)" }) -join ', '))
            return $b
        }
        $b.role = $role
        $tokens['roleId'] = "$($role.id)"; $tokens['roleName'] = "$($role.name)"
        $b.tokens = $tokens
        $b.present = $true
        return $b
    }

    $rk = "$wid|$($Row.Resource)|$($Row.Scope)|$($Row.Company)".ToLowerInvariant()
    if (-not $Cache.roles.ContainsKey($rk)) {
        try { $Cache.roles[$rk] = @{ ok = $true; roles = @(Get-PimWorkloadConnectorRoles -Connector $conn -Tokens $tokens) } }
        catch { $Cache.roles[$rk] = @{ ok = $false; error = "$($_.Exception.Message)" } }
    }
    $rc = $Cache.roles[$rk]
    if (-not $rc.ok) {
        $b.error = ("workload '{0}' role listing failed: {1}" -f $wid, $rc.error)
        return $b
    }
    # WORKLOAD-DUPKEY-1: by the stored role id when the row has one; a name several live roles share and NO id is reported
    # (DEFENDER-ROLE-AMBIGUOUS for Defender XDR), never resolved to the first role of that name.
    $__rid = Get-PimWorkloadRowField -Row $Row -Names @('RoleDefinitionId', 'RoleId')
    $__sel = Select-PimWorkloadConnectorRole -Roles @($rc.roles) -RoleName "$($Row.RoleName)" -RoleId $__rid
    if ($__sel.ambiguous) {
        if ((ConvertTo-PimWorkloadBindingKind -Workload $wid) -eq 'defender') {
            $b.error = ("DEFENDER-ROLE-AMBIGUOUS: {0} live Defender XDR roles are named '{1}' (ids {2}) and the row names no role id -- PIM will not pick one. Stage the role again from Discovery & gaps (it stores the role id), or rename or delete the extra role in the Defender portal (Settings > Permissions > Roles)." -f @($__sel.ids).Count, $Row.RoleName, (@($__sel.ids) -join ', '))
        } else {
            $b.error = ("WORKLOAD-ROLE-NOT-FOUND: workload '{0}' has {1} roles named '{2}' (ids {3}) and the row names no role id (RoleDefinitionId) -- PIM will not pick one." -f $wid, @($__sel.ids).Count, $Row.RoleName, (@($__sel.ids) -join ', '))
        }
        return $b
    }
    $role = $__sel.role
    if (-not $role -and $__sel.byId) {
        $b.error = ("WORKLOAD-ROLE-NOT-FOUND: workload '{0}' has no role with the id '{1}' (the row's RoleDefinitionId, role '{2}') -- the role was deleted or the id is wrong." -f $wid, $__rid, $Row.RoleName)
        return $b
    }
    if (-not $role) {
        $valid = @($rc.roles | ForEach-Object { "$($_.name)" } | Select-Object -First 25) -join ', '
        $b.error = ("WORKLOAD-ROLE-NOT-FOUND: workload '{0}' has no role named '{1}'{2}. Valid: {3}" -f $wid, $Row.RoleName, $(if ("$($Row.Resource)".Trim()) { " on resource '$($Row.Resource)'" } else { '' }), $valid)
        return $b
    }
    $b.role = $role
    $tokens['roleId'] = "$($role.id)"; $tokens['roleName'] = "$($role.name)"

    if ($b.membership) {
        try {
            $ck = "$wid|$($Row.Resource)|$($Row.Company)|$gid".ToLowerInvariant()
            if ($Cache.containers.ContainsKey($ck)) { $container = $Cache.containers[$ck] }
            else { $container = Get-PimWorkloadConnectorContainerId -Connector $conn -Tokens $tokens; $Cache.containers[$ck] = $container }
        } catch {
            $b.error = ("workload '{0}' could not resolve the container for '{1}': {2}" -f $wid, $Row.GroupTag, $_.Exception.Message)
            return $b
        }
        if (-not $container) {
            $kind = if ("$($conn.containerKind)".Trim()) { "$($conn.containerKind)" } else { 'membership container' }
            $b.error = ("WORKLOAD-CONTAINER-MISSING: {0}: group '{1}' has no {2} yet -- provision it in the workload first." -f $conn.name, $Row.GroupTag, $kind)
            return $b
        }
        $b.container = "$container"; $tokens['container'] = "$container"
        try { $present = Get-PimWorkloadConnectorContainerRoleIds -Connector $conn -Tokens $tokens }
        catch {
            $b.error = ("workload '{0}' could not list the roles on the container of '{1}': {2}" -f $wid, $Row.GroupTag, $_.Exception.Message)
            return $b
        }
        $b.present = $present.ContainsKey("$($role.id)".ToLowerInvariant())
    } else {
        # PIM 100.142: a connector marked listOncePerPath (powerbi -- the admin api allows 200 requests per hour) reads each
        # listing ONCE per run, whatever the role; the role filter is applied here instead of in a second call.
        $once = [bool]$conn.listOncePerPath
        $ak = ("$wid|$($Row.Resource)|$($Row.Scope)|$($Row.Company)|" + (Expand-PimWorkloadConnectorTokens -Text "$($conn.api.listAssignments.path)" -Tokens $tokens) + "|$(if ($once) { '*' } else { "$($role.id)" })").ToLowerInvariant()
        if (-not $Cache.assign.ContainsKey($ak)) {
            try { $Cache.assign[$ak] = @{ ok = $true; items = @(Get-PimWorkloadConnectorAssignments -Connector $conn -Tokens $tokens -RoleId $(if ($once) { '' } else { "$($role.id)" })) } }
            catch { $Cache.assign[$ak] = @{ ok = $false; error = "$($_.Exception.Message)" } }
        }
        $ac = $Cache.assign[$ak]
        if (-not $ac.ok) {
            $b.error = ("workload '{0}' assignment listing failed: {1}" -f $wid, $ac.error)
            return $b
        }
        $listed = @($ac.items)
        if ($once -and "$($conn.api.listAssignments.roleId)".Trim()) { $listed = @($listed | Where-Object { $_ -and "$($_.roleId)" -ieq "$($role.id)" }) }
        foreach ($it in $listed) {
            if (@($it.principals) -contains "$gid") { $b.existing = $it; break }
        }
        $b.present = ($null -ne $b.existing)
    }
    $b.tokens = $tokens
    return $b
}

# ---------------------------------------------------------------------------
# 100.26 WIZARD-RESOURCE-REQUIRED (owner 2026-10-09, internal: two business-central rows staged by the wizard with no
# Resource -> WORKLOAD-RESOURCE-MISSING on every run). A connector with perRowResource carries resourceFormat
# { label; format; example; prefill; pattern } -- {tenantId} in example / prefill is this tenant's id. The wizard makes the
# field REQUIRED and checks the pattern before staging; the validator flags a missing Resource at commit.
# ---------------------------------------------------------------------------
function Get-PimWorkloadResourceFormat {
    # PURE. The connector's per-row Resource format with {tenantId} filled in; $null for a connector without perRowResource.
    param([AllowNull()][object]$Connector, [string]$TenantId = '')
    if (-not $Connector -or -not $Connector.perRowResource) { return $null }
    $rf = $Connector.resourceFormat
    $tid = "$TenantId".Trim(); if (-not $tid) { $tid = '<tenant-id>' }
    $fill = { param($v) ("$v" -replace '\{tenantId\}', $tid) }
    $text = if ($Connector.prerequisites -and "$($Connector.prerequisites.perRowResource)".Trim()) { "$($Connector.prerequisites.perRowResource)" } else { '' }
    return [ordered]@{
        label   = $(if ($rf -and "$($rf.label)".Trim()) { "$($rf.label)" } else { 'Resource' })
        format  = $(if ($rf) { "$($rf.format)" } else { '' })
        example = $(if ($rf) { & $fill $rf.example } else { '' })
        prefill = $(if ($rf -and "$TenantId".Trim()) { & $fill $rf.prefill } else { '' })
        pattern = $(if ($rf) { "$($rf.pattern)" } else { '' })
        text    = $text
    }
}

function Test-PimWorkloadResourceValue {
    <#
      PURE. A Resource value against the connector's format: @{ ok; error }. Empty on a perRowResource connector = not ok
      (the engine fails WORKLOAD-RESOURCE-MISSING on every run). A value that does not match the pattern = not ok, with the
      format and example in the message. A connector without perRowResource accepts anything.
    #>
    param([AllowNull()][object]$Connector, [AllowNull()][string]$Value, [string]$TenantId = '')
    $f = Get-PimWorkloadResourceFormat -Connector $Connector -TenantId $TenantId
    if (-not $f) { return [pscustomobject]@{ ok = $true; error = '' } }
    $v = "$Value".Trim()
    $hint = $(if ($f.format) { " Format: $($f.format)$(if ($f.example) { ", e.g. $($f.example)" })." } else { '' })
    if (-not $v) { return [pscustomobject]@{ ok = $false; error = ("{0} is required for '{1}' -- the engine cannot apply (or later remove) the binding without it.{2}" -f $f.label, "$($Connector.id)", $hint) } }
    if ($f.pattern) {
        $m = $false; try { $m = [bool]($v -match $f.pattern) } catch { $m = $true }
        if (-not $m) { return [pscustomobject]@{ ok = $false; error = ("'{0}' is not a valid {1}.{2}" -f $v, $f.label, $hint) } }
    }
    return [pscustomobject]@{ ok = $true; error = '' }
}

# ---------------------------------------------------------------------------
# 100.27 REMOVE-NEVER-APPLIED (owner 2026-10-09: "i have said remove + cmmit + rerun jobs" / "it will not go away in
# internal"). A Remove row whose binding cannot even be RESOLVED because the row lacks data (no Resource, an unknown
# connector, a role or group that does not exist) used to fail on every run: removing needs the same missing data as
# assigning. When the engine's own records show the binding was NEVER applied, there is nothing in the workload to take
# away -- the Remove is done without calling the workload. When it WAS applied (or that cannot be read), it fails with a
# plain message that says what to fill in.
# ---------------------------------------------------------------------------
function Test-PimWorkloadRemoveDataError {
    # PURE. TRUE for a resolution error caused by the ROW's own data (never a listing / permission / service failure,
    # which can hide a binding that IS live and must keep failing until the removal really happens).
    param([string]$Message)
    return [bool]("$Message" -match '^(WORKLOAD-RESOURCE-MISSING|WORKLOAD-CONNECTOR-UNKNOWN|WORKLOAD-ROLE-NOT-FOUND|WORKLOAD-GROUP-UNRESOLVED):')
}

function Format-PimWorkloadRemoveNeedsData {
    <#
      PURE. The message for a Remove that needs data the row lacks and that was (or may have been) applied.
      -AppliedBy: 'ledger' | 'created' | 'updated' | 'already present' (the record that proves it), or '' when the records
      could not be read (-ReadError says why).
    #>
    param([string]$Message, [string]$AppliedBy = '', [string]$ReadError = '', [AllowNull()][object]$Connector, [string]$Workload = '')
    $name = if ($Connector -and "$($Connector.name)".Trim()) { "$($Connector.name)" } elseif ("$Workload".Trim()) { "$Workload" } else { 'the workload' }
    $rerr = if ("$ReadError".Trim()) { "$ReadError" } else { 'no record store' }
    $why = "PIM Manager could not read whether it ever applied this binding ($rerr), so it does not skip the removal"
    if ("$AppliedBy".Trim()) { $why = "PIM Manager APPLIED this binding (its records say: $AppliedBy)" }
    $fix = switch -Regex ("$Message") {
        '^WORKLOAD-RESOURCE-MISSING' {
            $fmt = if ($Connector -and $Connector.prerequisites -and "$($Connector.prerequisites.perRowResource)".Trim()) { " ($($Connector.prerequisites.perRowResource))" } else { '' }
            "fill in the row's Resource with the target it was applied in$fmt and commit -- the next run removes it"
        }
        '^WORKLOAD-ROLE-NOT-FOUND' { "correct RoleName to the role it was applied with and commit -- the next run removes it" }
        '^WORKLOAD-GROUP-UNRESOLVED' { "correct GroupTag to the group it was applied to and commit -- the next run removes it" }
        default { "correct the Workload column to the connector it was applied through and commit -- the next run removes it" }
    }
    return ("WORKLOAD-REMOVE-NEEDS-DATA: removing this binding has to call {0}, and the row lacks what that call needs. {1}. Fix: {2}. Or remove the access in {0} yourself and then stop managing the binding (delete this row). Cause: {3}" -f $name, $why, $fix, "$Message")
}

# ---------------------------------------------------------------------------
# WORKLOAD-ROLE-GONE-1 (internal 2026-11-16, owner: "fix it so i dont have to click"). Two Assign rows bound Defender
# roles that were deleted in Defender AFTER PIM Manager had applied them; every run then FAILED with
# WORKLOAD-ROLE-NOT-FOUND and alerted. When the engine's own records (the same ledger + applied outcomes 100.27 reads,
# Get-PimEverAppliedKeys) show the binding WAS applied, a role that is no longer in the workload is not a failure: there
# is nothing to assign. It is a WARNING (WORKLOAD-ROLE-GONE) -- the job does not fail and does not alert. A role never
# applied before, or records that cannot be read, still fail as WORKLOAD-ROLE-NOT-FOUND.
# ---------------------------------------------------------------------------
function Test-PimWorkloadRoleGoneCandidate {
    # PURE. TRUE for the WORKLOAD-ROLE-NOT-FOUND a DELETED role produces: the workload's live role listing has no role of
    # that name (or of the row's stored role id). Never the ambiguous-name case (the role exists, several times) and never a
    # custom workload's own role list (that is the customer's definition, not a role deleted in a workload).
    param([string]$Message)
    return [bool]("$Message" -match "^WORKLOAD-ROLE-NOT-FOUND: workload '[^']+' has no role (named|with the id) '")
}

function Format-PimWorkloadRoleGone {
    <#
      PURE. The warning for a binding whose role was deleted in the workload after PIM Manager had applied it.
      -AppliedBy: the record that proves it was applied ('ledger' | 'created' | 'updated' | 'already present').
    #>
    param([string]$RoleName, [AllowNull()][object]$Connector, [string]$Workload = '', [string]$GroupTag = '', [string]$AppliedBy = '', [string]$Key = '')
    $name = if ($Connector -and "$($Connector.name)".Trim()) { "$($Connector.name)" } elseif ("$Workload".Trim()) { "$Workload" } else { 'the workload' }
    $grp = if ("$GroupTag".Trim()) { " for group '$GroupTag'" } else { '' }
    $rec = if ("$AppliedBy".Trim()) { " (PIM Manager's records: $AppliedBy)" } else { '' }
    $k = if ("$Key".Trim()) { " [binding $Key]" } else { '' }
    return ("WORKLOAD-ROLE-GONE: the role '{0}'{1} this row binds was deleted in {2} after PIM Manager had assigned it{3} -- nothing to assign. Delete the row to stop managing it, or recreate the role.{4}" -f "$RoleName", $grp, $name, $rec, $k)
}

function Resolve-PimWorkloadRoleGone {
    <#
      PURE. Splits role-not-found Assign bindings into GONE (applied before -> a warning) and the rest (still failing).
      -Candidates: @{ key; ... } items; -EverApplied: the Get-PimEverAppliedKeys result (@{ ok; applied; error }).
      Returns @{ gone = @(@{ candidate; appliedBy }); failing = @(candidates) }. Records unreadable (ok false / $null) =
      every candidate keeps failing (the fail-safe: "applied before" is only concluded from a complete read).
    #>
    param([object[]]$Candidates = @(), [AllowNull()][object]$EverApplied)
    $gone = New-Object System.Collections.Generic.List[object]; $failing = New-Object System.Collections.Generic.List[object]
    foreach ($c in @($Candidates)) {
        if ($null -eq $c) { continue }
        $k = "$($c.key)".Trim().ToLowerInvariant()
        if ($k -and $EverApplied -and $EverApplied.ok -and $EverApplied.applied -and $EverApplied.applied.ContainsKey($k)) {
            $gone.Add([pscustomobject]@{ candidate = $c; appliedBy = "$($EverApplied.applied[$k])" })
        } else { $failing.Add($c) }
    }
    return [pscustomobject]@{ gone = @($gone.ToArray()); failing = @($failing.ToArray()) }
}

function Invoke-PimWorkloadBindingAssign {
    # Create the binding (v1 L2921-2926 membership, L2967-2976 flat).
    param([Parameter(Mandatory)][object]$Binding)
    $conn = $Binding.connector
    # 100.17: a group-only workload has nothing to create in the application -- the group is the binding.
    if ($conn -and $conn.groupOnly) { return [pscustomobject]@{ pimApplied = $false; reason = ("custom workload '{0}' is group-only -- the application reads the group's membership; PIM calls no API" -f $conn.id) } }
    $tokens = @{} + $Binding.tokens
    $tokens['newId'] = [guid]::NewGuid().ToString()
    $body = $null
    if ($conn.api.assign -and $null -ne $conn.api.assign.body) { $body = New-PimWorkloadConnectorBody -Template $conn.api.assign.body -Tokens $tokens }
    # CONNECTOR-REDIRECT-1 (internal 2026-11-16, 3.1.27): Graph answers a SUCCESSFUL Defender XDR assignment POST with a
    # redirect to an http:// location, which pwsh 7 refuses to follow ("Cannot follow an insecure redirection") -- the same
    # answer Invoke-PimDefenderAssignmentCreate (PIM-WorkloadRoles.ps1) already handles. The insecure hop is never followed:
    # the assignment is READ BACK through the connector's own listAssignments (role + group), and only a read-back that
    # finds nothing is a failure.
    try { return (Invoke-PimWorkloadConnectorApi -Connector $conn -Op $conn.api.assign -Tokens $tokens -Body $body) }
    catch {
        $m = "$($_.Exception.Message)$(if ($_.ErrorDetails) { ' ' + $_.ErrorDetails.Message })"
        if ($m -notmatch '(?i)insecure redirection') { throw }
    }
    return (Find-PimWorkloadAssignedAfterRedirect -Connector $conn -Tokens $tokens)
}

function Find-PimWorkloadAssignedAfterRedirect {
    <#
      CONNECTOR-REDIRECT-1. After an assign POST answered with a redirect the engine does not follow: list the connector's
      assignments (listAssignments) and return the one that binds -Tokens' roleId to its groupId. Up to -Tries reads,
      -WaitSeconds apart (the workload may list the new assignment a moment later). None found -> throws a plain message;
      the next run retries (an assign of a binding that exists is reported as already present).
    #>
    param([Parameter(Mandatory)][object]$Connector, [hashtable]$Tokens = @{}, [int]$Tries = 4, [int]$WaitSeconds = 3)
    $la = $Connector.api.listAssignments
    $rid = "$($Tokens['roleId'])"; $gid = "$($Tokens['groupId'])"
    if (-not $la -or -not $rid -or -not $gid) {
        throw ("connector '{0}': the assignment was answered with a redirect PIM does not follow, and the connector has no way to read it back (listAssignments, roleId, groupId) -- the next run retries" -f "$($Connector.id)")
    }
    $roleField = if ("$($la.roleId)".Trim()) { "$($la.roleId)" } else { 'roleDefinitionId' }
    $prinField = if ("$($la.principalIds)".Trim()) { "$($la.principalIds)" } elseif ("$($la.principalId)".Trim()) { "$($la.principalId)" } else { 'principalIds' }
    for ($i = 0; $i -lt [Math]::Max(1, $Tries); $i++) {
        if ($i -and $WaitSeconds -gt 0) { Start-Sleep -Seconds $WaitSeconds }
        $items = @()
        try {
            $resp = Invoke-PimWorkloadConnectorApi -Connector $Connector -Op $la -Tokens $Tokens
            $items = if ("$($la.itemsPath)".Trim() -and $resp -and $resp.PSObject.Properties["$($la.itemsPath)"]) { @($resp."$($la.itemsPath)") } else { @($resp) }
        } catch { $items = @() }
        $hit = @($items | Where-Object {
            $_ -and $_.PSObject.Properties[$roleField] -and "$($_.$roleField)" -ieq $rid -and
            $_.PSObject.Properties[$prinField] -and @(@($_.$prinField) | Where-Object { "$_" -ieq $gid }).Count
        }) | Select-Object -First 1
        if ($hit) { return $hit }
    }
    throw ("connector '{0}': the assignment of role {1} to group {2} was answered with a redirect PIM does not follow, and it could not be read back -- the next run retries" -f "$($Connector.id)", $rid, $gid)
}

function Invoke-PimWorkloadBindingRemove {
    <#
      Remove the binding exactly as v1 did: a NESTED-MEMBERSHIP role is detached (v1 L2928-2934);
      a FLAT assignment is deleted only when this tool created it, otherwise it is REPORTED and left
      for a human (v1 L2983-2988). Returns the API response, or a pimApplied=$false report.
    #>
    param([Parameter(Mandatory)][object]$Binding)
    $conn = $Binding.connector
    # 100.17: a group-only workload has nothing to detach in the application. Access ends with the group's membership and
    # eligibility (offboarding / review / a removed delegation), which the group providers handle like any permission group.
    if ($conn -and $conn.groupOnly) { return [pscustomobject]@{ pimApplied = $false; reason = ("custom workload '{0}' is group-only -- nothing to detach in the application; remove the group's membership or definition to end the access" -f $conn.id) } }
    $tokens = @{} + $Binding.tokens
    # PIM 100.142b: an ADD-ONLY connector (powerbi; owner 2026-10-13/14 "Keep refusing for now") never removes -- refused and
    # reported in today's words BEFORE anything else is looked at, whatever the assignment is called. It has no remove op.
    if ($conn -and [bool]$conn.addOnly) {
        $ex = $Binding.existing
        $exName = if ($ex -and "$($ex.displayName)".Trim()) { "$($ex.displayName)" } elseif ($ex) { "$($ex.id)" } else { "$($Binding.groupId)" }
        $msg = ("{0} assignment '{1}' for '{2}' was not created by PIM4EntraPS -- remove it in the workload's portal (shared or manual assignments are never deleted)." -f $conn.name, $exName, $Binding.row.GroupTag)
        Write-Host ("    [workloads] {0}" -f $msg) -ForegroundColor Yellow
        return [pscustomobject]@{ pimApplied = $false; reason = $msg }
    }
    if (-not $Binding.membership) {
        $ex = $Binding.existing
        # PIM 100.142: where the "assignment" IS the row's own group (a connector flag assignmentIsRowPrincipal), deleting it
        # would touch exactly what the row names. NO shipped connector sets the flag: owner 2026-10-14 "Keep refusing for
        # now" -- Power BI only ADDS until the add path is proven live; its Remove rows keep v1's refusal below.
        $rowPrincipal = ([bool]$conn.assignmentIsRowPrincipal -and $ex -and "$($Binding.groupId)".Trim() -and "$($ex.id)" -ieq "$($Binding.groupId)" -and @($ex.principals).Count -le 1)
        if (-not $rowPrincipal -and -not (Test-PimWorkloadCreatedByTool -DisplayName "$($ex.displayName)")) {
            $msg = ("{0} assignment '{1}' for '{2}' was not created by PIM4EntraPS -- remove it in the workload's portal (shared or manual assignments are never deleted)." -f $conn.name, $(if ("$($ex.displayName)".Trim()) { $ex.displayName } else { $ex.id }), $Binding.row.GroupTag)
            Write-Host ("    [workloads] {0}" -f $msg) -ForegroundColor Yellow
            return [pscustomobject]@{ pimApplied = $false; reason = $msg }
        }
        $tokens['assignmentId'] = "$($ex.id)"
    }
    # A removal that is itself a REQUEST (PIM: adminRemove / AdminRemove schedule requests) has a body and, for ARM,
    # a client-chosen request id -- the same shape as the assign.
    $tokens['newId'] = [guid]::NewGuid().ToString()
    if ($conn.api.remove -and $null -ne $conn.api.remove.body) {
        $body = New-PimWorkloadConnectorBody -Template $conn.api.remove.body -Tokens $tokens
        return (Invoke-PimWorkloadConnectorApi -Connector $conn -Op $conn.api.remove -Tokens $tokens -Body $body)
    }
    return (Invoke-PimWorkloadConnectorApi -Connector $conn -Op $conn.api.remove -Tokens $tokens)
}
