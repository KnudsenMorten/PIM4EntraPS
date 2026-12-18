<#
.SYNOPSIS
    SECPACK-SQL-AUDIT (owner 2026-10-23 wizard, "SQL auditing at install"): the install's SQL server audits to the install's
    own Log Analytics workspace, kept 90 days -- what the security pack says ("SQL auditing is on (90 days)"; "every schema
    change is in the SQL audit, outside the database"). Before this, no installer step configured it: the claim was false.

.DESCRIPTION
    ONE converge, two call sites: the installer (New-PimHostingPrerequisites, after the SQL server exists) and the in-cloud
    updater (an EXISTING install, on its next update -- framework 12.16 CONVERGE-DEFAULTS). Three idempotent ARM writes, each
    only when the read differs:
      1. Microsoft.Sql/servers/<srv>/extendedAuditingSettings/default -- state Enabled, isAzureMonitorTargetEnabled true, the
         action groups below, and an EMPTY predicateExpression (below). framework SECURITY-BASELINE-1 "the ONE form" (2026-12-04,
         proven by SI at its internal install): the predicate exists ONLY on extendedAuditingSettings, and a PUT there also
         updates auditingSettings. A customer's OWN action groups are kept (added to); NO storage field is ever sent (a disabled
         storage target is never switched back on); the PUT carries back every field it read and does not set
         (isDevopsAuditEnabled, queueDelayMs -- SECURITY-BASELINE-1: "a PUT resets what it omits"). Read back after the write;
         with nothing to write, what is there is still read and said every run (drift).
      0. FOREIGN TARGET (as SI / EPS, 3.1.82 review C + D): when the customer already sends the audit somewhere that is NOT this
         install's workspace (a storage target on the server's auditingSettings OR extendedAuditingSettings, or a diagnostic
         setting carrying the audit to another workspace, an event hub or a storage account), NOTHING is written to the
         server's audit -- said in plain words. A setting that cannot be READ (anything but an HTTP 404 / ResourceNotFound)
         = a warning and nothing written.
      2. Microsoft.Sql/servers/<srv>/databases/master/providers/Microsoft.Insights/diagnosticSettings/pim-sql-audit -- category
         SQLSecurityAuditEvents to the workspace, resource-specific tables (Azure sends SERVER audit to Log Analytics only
         through the master database's diagnostic setting). NOT added when another diagnostic setting of the master database
         already sends SQLSecurityAuditEvents to a workspace (the customer's own target -- never a second one).
      3. The workspace table SQLSecurityAuditEvents kept 90 days (raise only; a longer retention is the customer's).
    GROUPS (framework SECURITY-BASELINE-1, owner 2026-12-04 via SI: "most important is that we can troubleshoot in full and can
    show who made wht change"): the framework's 10 -- sign-ins (success + failure), BATCH_COMPLETED_GROUP (every statement, so
    "who made what change" is answerable), principal / role-member / permission / object-permission changes, object / schema
    changes, audit changes. The UPDATER converges EXISTING installs to this form on its next run (framework 12.23 P8).
    THE FILTER (lead decision 2026-12-05 round 4, agreed by Invardia; as EPS 2.1.89): the predicateExpression PIM writes is
    ALWAYS EMPTY -- every statement of every identity is audited. A read of the database cannot prove an identity changes
    no rights (signed / EXECUTE AS procedures, the server's Entra admin group, Entra group users, public grants, ownership,
    server logins), the support-grant sweep still runs as engine / web, and no install deploys id-pim-mcp. framework
    SECURITY-BASELINE-1: "A predicate found on the product's own server that is not the product's form is REPLACED by it
    (logged; a filter only ever removes audit, so replacing it never hides more)" -- so ANY filter that is set is cleared,
    and the log names only its length. A foreign audit TARGET still = nothing written; a failed read still = nothing
    written. 3.1.83: Invardia's principal-AND-action form once proven (SUPPORT-SWEEP-TO-UPDATER-1).
    Seam: -Arm { param($method, $path, $body) } with the api-version IN the path (the installer's $prereqArm and the updater's
    $armSeam both have this shape). Rights: Contributor on the resource group is enough for all three (+ Managed Identity
    read, which Contributor / Reader include).
    Returns @{ ok; changed; warnings; lines = @(@{ id; level = info | changed | warn; text }); workspaceId; foreignTarget }.
    NEVER throws.
#>
#Requires -Version 5.1

$script:PimSqlAuditSettingName = 'pim-sql-audit'

function Get-PimSqlAuditFrameworkGroups {
    <# PURE. framework SECURITY-BASELINE-1 "the ONE form" (Invardia 2026-12-04): the 10 groups every product switches on (literals). #>
    @('SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP',
      'FAILED_DATABASE_AUTHENTICATION_GROUP',
      'BATCH_COMPLETED_GROUP',
      'DATABASE_ROLE_MEMBER_CHANGE_GROUP',
      'DATABASE_PERMISSION_CHANGE_GROUP',
      'DATABASE_PRINCIPAL_CHANGE_GROUP',
      'SCHEMA_OBJECT_PERMISSION_CHANGE_GROUP',
      'DATABASE_OBJECT_CHANGE_GROUP',
      'SCHEMA_OBJECT_CHANGE_GROUP',
      'AUDIT_CHANGE_GROUP')
}

function Get-PimSqlAuditActionGroups {
    <# PURE. The audit action groups PIM switches on = exactly the framework's 10 (no product-private group). #>
    @(Get-PimSqlAuditFrameworkGroups)
}

function Get-PimSqlAuditForeignTarget {
    <#
      PURE (as SI's Get-SISqlAuditForeignTarget, EPS's Get-EpsSqlAuditPlan 'Keep'). Does the server already send its audit
      somewhere that is NOT this install's workspace? -Extended: the server's extendedAuditingSettings ($null = none);
      -DiagnosticSettings: the master database's diagnostic settings (the list's items). A storage target on the server's own
      audit (state Enabled), or a diagnostic setting that carries the audit (SQLSecurityAuditEvents, or the audit / allLogs
      group) to another workspace, a storage account, an event hub (rule id or name) or a marketplace partner -- the ONE list of
      SECURITY-BASELINE-1. '' = none; else one plain line naming it. Owner 2026-12-04
      (SECURITY-BASELINE-1): such a server is left as it is -- no second target, no change to the customer's own audit.
    #>
    param([AllowNull()][object]$Extended, [object[]]$DiagnosticSettings = @(), [Parameter(Mandatory)][string]$WorkspaceResourceId,
          [AllowNull()][object]$Auditing)   # review round 2 M2 (as SI): the server's auditingSettings/default is read too
    foreach ($a in @($Auditing, $Extended)) {
        $ep = if ($a -and $a.properties) { "$($a.properties.storageEndpoint)".Trim() } else { '' }
        if ($ep -and "$($a.properties.state)" -eq 'Enabled') { return "the server's auditing already writes to the storage account $ep" }
    }
    $mine = "$WorkspaceResourceId".Trim().TrimEnd('/').ToLowerInvariant()
    foreach ($s in @($DiagnosticSettings | Where-Object { $null -ne $_ })) {
        if ("$($s.name)" -ieq $script:PimSqlAuditSettingName) { continue }   # PIM's OWN setting is not a foreign target (it is moved to the workspace)
        $audit =@(@($s.properties.logs) | Where-Object { $_ -and $_.enabled -eq $true -and ("$($_.category)" -eq 'SQLSecurityAuditEvents' -or "$($_.categoryGroup)" -in @('audit', 'allLogs')) }).Count
        if (-not $audit) { continue }
        # framework SECURITY-BASELINE-1 (round 5): the foreign target kinds are ONE list -- workspaceId (another workspace),
        # storageAccountId, eventHubAuthorizationRuleId / eventHubName, marketplacePartnerId (and the audit's storageEndpoint above)
        $name = "$($s.name)"
        $ws = "$($s.properties.workspaceId)".Trim().TrimEnd('/'); $st = "$($s.properties.storageAccountId)".Trim()
        $eh = "$($s.properties.eventHubAuthorizationRuleId)".Trim(); $ehn = "$($s.properties.eventHubName)".Trim(); $mp = "$($s.properties.marketplacePartnerId)".Trim()
        if ($ws -and $ws.ToLowerInvariant() -ne $mine) { return "the diagnostic setting '$name' already sends the SQL audit to the workspace $(($ws -split '/')[-1])" }
        if ($eh -or $ehn) { return "the diagnostic setting '$name' already sends the SQL audit to an event hub" }
        if ($st) { return "the diagnostic setting '$name' already sends the SQL audit to the storage account $(($st -split '/')[-1])" }
        if ($mp) { return "the diagnostic setting '$name' already sends the SQL audit to a partner solution (marketplace)" }
    }
    return ''
}

function Get-PimSqlAuditRetentionDays { return 90 }

function Test-PimSqlAuditNotFound {
    <#
      PURE (review round 2 M3). Is an ARM error "this resource is not there"? ONLY an HTTP 404 or the exact code ResourceNotFound
      -- and NEVER SubscriptionNotFound / ResourceGroupNotFound / ParentResourceNotFound (those arrive as 404 too, but say the
      PATH is wrong or unreadable, not that the setting is absent: treating them as "none" would write over an audit unread).
    #>
    param([AllowNull()][string]$Message)
    $m = "$Message"
    if ($m -match '(?i)\b(SubscriptionNotFound|ResourceGroupNotFound|ParentResourceNotFound)\b') { return $false }
    # review round 3 (4): never a bare "404" -- it also matches inside a URL (rg-404); only the status ("HTTP 404") or the code
    return [bool]($m -match '(?i)\bHTTP 404\b|(?<![A-Za-z])ResourceNotFound\b')
}

function Get-PimSqlAuditPlan {
    <#
      PURE. The current extendedAuditingSettings resource ($null = none read) -> @{ write; body; reason }. write = $false when it
      already audits to Azure Monitor with every PIM group and NO filter. The body is state Enabled, isAzureMonitorTargetEnabled
      true, the union of the action groups (a customer's own group kept) and NO predicateExpression key -- ALWAYS no filter, never '' (AUDIT-EMPTY-FILTER-1 below) (lead
      decision 2026-12-05 round 4, as EPS 2.1.89 Get-EpsSqlAuditPlan; framework SECURITY-BASELINE-1 "a predicate found on the
      product's own server that is not the product's form is REPLACED by it ... a filter only ever removes audit"). Any filter
      that is set -- any form, anyone's -- is cleared; the reason names only its LENGTH (never its content).
      review round 2 B1 (as SI Get-SISqlAuditSettingBody / EPS Get-EpsSqlAuditPlan): NO storage field is ever sent. A LIVE
      storage target is a foreign target and nothing is written at all (Get-PimSqlAuditForeignTarget); a storage endpoint left
      on a DISABLED audit is not copied back -- that would switch the customer's old target on again (managed identity) or fail
      the PUT (a key is never returned).
    #>
    param([object]$Current)
    $want = @(Get-PimSqlAuditActionGroups)
    $cp = $(if ($Current -and $Current.properties) { $Current.properties } else { $null })
    $props = [ordered]@{ state = "$($cp.state)"; isAzureMonitorTargetEnabled = $cp.isAzureMonitorTargetEnabled; auditActionsAndGroups = @($cp.auditActionsAndGroups) }
    # framework SECURITY-BASELINE-1 (Invardia 2026-12-05): "The PUT carries back every field it read and does not set
    # (isDevopsAuditEnabled, queueDelayMs, ...) - a PUT resets what it omits." Leaving them out would switch a customer's
    # Microsoft-support-operations audit OFF and reset their queue delay. Only ever the values just read, never set by PIM.
    if ($cp -and $null -ne $cp.isDevopsAuditEnabled) { $props['isDevopsAuditEnabled'] = $cp.isDevopsAuditEnabled }
    if ($cp -and [int]"$($cp.queueDelayMs)" -gt 0) { $props['queueDelayMs'] = [int]$cp.queueDelayMs }
    $haveGroups = @(@($props['auditActionsAndGroups']) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToUpperInvariant() })
    $missing = @($want | Where-Object { $haveGroups -notcontains $_ })
    $reasons = @()
    if ("$($props['state'])" -ne 'Enabled') { $reasons += "state $(if ("$($props['state'])".Trim()) { "$($props['state'])" } else { 'not set' })" }
    if ($props['isAzureMonitorTargetEnabled'] -ne $true) { $reasons += 'no Log Analytics target' }
    if ($missing.Count) { $reasons += "$($missing.Count) action group(s) missing" }
    $havePred = "$($cp.predicateExpression)".Trim()
    if ($havePred) { $reasons += "a filter of $($havePred.Length) characters was cleared (everything is audited)" }
    if (-not $reasons.Count) { return @{ write = $false; body = $null; reason = 'already on' } }
    $props['state'] = 'Enabled'
    $props['isAzureMonitorTargetEnabled'] = $true
    $props['auditActionsAndGroups'] = @(@($haveGroups) + @($missing))
    # 🔴 AUDIT-EMPTY-FILTER-1 (2026-12-05, live on a ring-1 install with 3.1.82): Azure REFUSES predicateExpression = ''
    # (HTTP 400 BlobAuditingPredicateExpressionEmpty, "value can not be empty"), so the whole PUT failed. "No filter" is
    # written by LEAVING THE KEY OUT: the PUT resets what it omits, so a filter set before is cleared, and
    # Test-PimSqlAuditReadBackOk proves "no filter" on the read-back. ⛔ SUPERSEDED: $props['predicateExpression'] = ''
    # A storage target the customer did not set must not be half-configured: no storage fields are invented here.
    return @{ write = $true; body = @{ properties = $props }; reason = ($reasons -join ', ') }
}

function Get-PimSqlAuditDiagnosticBody {
    <# PURE. The master database's diagnostic setting: SQLSecurityAuditEvents -> the workspace, resource-specific tables. #>
    param([Parameter(Mandatory)][string]$WorkspaceResourceId)
    @{ properties = @{ workspaceId = $WorkspaceResourceId; logAnalyticsDestinationType = 'Dedicated'
                       logs = @(@{ category = 'SQLSecurityAuditEvents'; enabled = $true }) } }
}

function Test-PimSqlAuditReadBackOk {
    <# PURE. Does a read-back of extendedAuditingSettings carry what was written (state, Azure Monitor, every group, NO filter)? #>
    param([object]$ReadBack, [Parameter(Mandatory)][hashtable]$Body)
    if (-not $ReadBack -or -not $ReadBack.properties) { return $false }
    $p = $ReadBack.properties; $w = $Body.properties
    if ("$($p.state)" -ne 'Enabled' -or $p.isAzureMonitorTargetEnabled -ne $true) { return $false }
    $have = @(@($p.auditActionsAndGroups) | ForEach-Object { "$_".Trim().ToUpperInvariant() })
    if (@(@($w['auditActionsAndGroups']) | Where-Object { $have -notcontains "$_".ToUpperInvariant() }).Count) { return $false }
    return (-not "$($p.predicateExpression)".Trim())
}

function Test-PimSqlAuditOtherWorkspaceTarget {
    <#
      PURE. The master database's diagnostic settings list -> the name of ANOTHER setting (not PIM's) that already sends
      SQLSecurityAuditEvents to a Log Analytics workspace, or ''. framework SECURITY-BASELINE-1: where an audit target already
      exists (a customer's own workspace), the product does not add a second one.
    #>
    param([AllowNull()][object]$List)
    foreach ($s in @(@($List.value) | Where-Object { $_ })) {
        if ("$($s.name)" -ieq $script:PimSqlAuditSettingName) { continue }
        if (-not "$($s.properties.workspaceId)".Trim()) { continue }
        if (@(@($s.properties.logs) | Where-Object { $_ -and ("$($_.category)" -eq 'SQLSecurityAuditEvents' -or "$($_.categoryGroup)" -in @('audit', 'allLogs')) -and $_.enabled -eq $true }).Count) { return "$($s.name)" }
    }
    return ''
}

function Test-PimSqlAuditDiagnosticOk {
    <# PURE. Does a diagnostic setting already send SQLSecurityAuditEvents to this workspace? #>
    param([object]$Current, [Parameter(Mandatory)][string]$WorkspaceResourceId)
    if (-not $Current -or -not $Current.properties) { return $false }
    if ("$($Current.properties.workspaceId)".Trim().ToLowerInvariant() -ne "$WorkspaceResourceId".Trim().ToLowerInvariant()) { return $false }
    $cat = @(@($Current.properties.logs) | Where-Object { $_ -and "$($_.category)" -eq 'SQLSecurityAuditEvents' -and $_.enabled -eq $true })
    return [bool]$cat.Count
}

function Select-PimSqlAuditWorkspace {
    <#
      PURE. SQL-AUDIT-WS-CHOICE-1 (Invardia ruling 2026-12-17): which workspace of the resource group (-Workspaces, the ARM list)
      the audit goes to when none is named -- never "the first of the list". -> @{ ws; how; reason } (ws $null + reason = refused,
      nothing is written; ws $null + no reason = there is none).
        1. the record: the workspace whose customerId the install's Container Apps environment(s) here write to (setup gives them
           law-pim-<token>; workspaces carry no tag of PIM's). All of them name ONE workspace of this group = that one; several = refused.
        2. none recorded: exactly ONE law-pim-* (law-pim-sentinel is the separate Sentinel workspace, never PIM's log workspace) =
           that one; two or more = refused, said.
        3. no law-pim-*: the ONE workspace of the group (as before); several = none.
    #>
    param([AllowEmptyCollection()][object[]]$Workspaces = @(), [AllowEmptyCollection()][string[]]$EnvironmentCustomerIds = @())
    $all = @($Workspaces | Where-Object { $_ -and "$($_.id)".Trim() })
    $cids = @(@($EnvironmentCustomerIds) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Select-Object -Unique)
    $rec = @($all | Where-Object { $c = "$($_.properties.customerId)".Trim().ToLowerInvariant(); $c -and $cids -contains $c })
    if ($rec.Count -eq 1) { return @{ ws = $rec[0]; how = 'the workspace the install''s Container Apps environment writes to'; reason = '' } }
    if ($rec.Count -gt 1) { return @{ ws = $null; how = ''; reason = "the install's Container Apps environments write to $($rec.Count) workspaces ($((@($rec | ForEach-Object { "$($_.name)" })) -join ', ')) -- none is chosen" } }
    $byName = @($all | Where-Object { "$($_.name)" -like 'law-pim-*' -and "$($_.name)" -ine 'law-pim-sentinel' })
    if ($byName.Count -eq 1) { return @{ ws = $byName[0]; how = 'the one law-pim-* workspace'; reason = '' } }
    if ($byName.Count -gt 1) { return @{ ws = $null; how = ''; reason = "the resource group has $($byName.Count) law-pim-* workspaces ($((@($byName | ForEach-Object { "$($_.name)" })) -join ', ')) and none is recorded as the install's -- none is chosen" } }
    if ($all.Count -eq 1) { return @{ ws = $all[0]; how = 'the only workspace of the resource group'; reason = '' } }
    return @{ ws = $null; how = ''; reason = '' }
}

function Invoke-PimSqlAuditConverge {
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [AllowEmptyString()][string]$SqlServer,
        [Parameter(Mandatory)][scriptblock]$Arm,
        [string]$Workspace = '',              # the workspace NAME; '' = Select-PimSqlAuditWorkspace (the record, then ONE law-pim-*; never the first of a list)
        [string]$SqlResourceGroup = ''        # '' = -ResourceGroup
    )
    $lines = New-Object System.Collections.Generic.List[object]
    $add = { param($id, $level, $text) $lines.Add([pscustomobject]@{ id = $id; level = $level; text = $text }) }
    $get = { param($p) try { & $Arm 'GET' $p $null } catch { $null } }
    # review C (3): a READ that says WHY -- only a 404 (or no answer) is "not there"; any other failure is ok = $false
    $read = {
        param($p)
        try { return @{ ok = $true; value = (& $Arm 'GET' $p $null); notFound = $false; error = '' } }
        catch {
            $m = (("$($_.Exception.Message)" -split "`n")[0]).Trim()
            if (Test-PimSqlAuditNotFound -Message $m) { return @{ ok = $true; value = $null; notFound = $true; error = '' } }
            return @{ ok = $false; value = $null; notFound = $false; error = $m }
        }
    }
    $changed = 0; $wsId = ''; $foreign = ''
    $done = { [pscustomobject]@{ ok = -not @($lines | Where-Object { $_.level -eq 'warn' }).Count; changed = $changed
                                 warnings = @($lines | Where-Object { $_.level -eq 'warn' }).Count; lines = @($lines.ToArray()); workspaceId = $wsId
                                 foreignTarget = $foreign } }
    # an FQDN (tcp:x.database.windows.net,1433) or a name -> the name
    $srv = ("$SqlServer".Trim() -replace '^tcp:', '' -replace ',\d+$', '').Split('.')[0].ToLowerInvariant()
    if (-not $srv) { & $add 'sql-audit' 'warn' 'SQL auditing: no SQL server named -- not checked'; return (& $done) }
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $srg = if ("$SqlResourceGroup".Trim()) { "/subscriptions/$SubscriptionId/resourceGroups/$("$SqlResourceGroup".Trim())" } else { $rg }
    $srvPath = "$srg/providers/Microsoft.Sql/servers/$srv"
    $sqlApi = 'api-version=2021-11-01'; $diagApi = 'api-version=2021-05-01-preview'; $lawApi = 'api-version=2022-10-01'
    try {
        # The server is usually in the install's resource group; an install whose SQL lives elsewhere is found in the subscription.
        if (-not (& $get "$srvPath`?$sqlApi")) {
            $sl = & $get "/subscriptions/$SubscriptionId/providers/Microsoft.Sql/servers?$sqlApi"
            $hit = @(@($sl.value) | Where-Object { $_ -and "$($_.name)".ToLowerInvariant() -eq $srv }) | Select-Object -First 1
            if (-not $hit) { & $add 'sql-audit' 'warn' "SQL auditing: SQL server '$srv' is not visible to this identity -- not checked"; return (& $done) }
            $srvPath = "$($hit.id)"
        }
        # ---- the workspace -------------------------------------------------------------------------------------------------
        $ws = $null
        if ("$Workspace".Trim()) { $ws = & $get "$rg/providers/Microsoft.OperationalInsights/workspaces/$("$Workspace".Trim())`?$lawApi" }
        if (-not $ws) {
            $list = & $get "$rg/providers/Microsoft.OperationalInsights/workspaces`?$lawApi"
            $all = @(@($list.value) | Where-Object { $_ -and "$($_.id)" })
            # SQL-AUDIT-WS-CHOICE-1: never "the first of the list". The record first: the workspace the install's Container Apps
            # environment(s) in this resource group write to (setup points them at law-pim-<token>); then by name.
            $envs = & $get "$rg/providers/Microsoft.App/managedEnvironments`?api-version=2025-01-01"
            $envLaw = @(@($envs.value) | Where-Object { $_ } | ForEach-Object { "$($_.properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)".Trim() } | Where-Object { $_ })
            $pickWs = Select-PimSqlAuditWorkspace -Workspaces $all -EnvironmentCustomerIds $envLaw
            if (-not $pickWs.ws -and $pickWs.reason) {
                & $add 'sql-audit' 'warn' "SQL auditing: $($pickWs.reason) -- the audit setting of $srv is left as it is (name one with -Workspace)"
                return (& $done)
            }
            $ws = $pickWs.ws
        }
        if (-not $ws -or -not "$($ws.id)".Trim()) {
            & $add 'sql-audit' 'warn' "SQL auditing: no Log Analytics workspace found in $ResourceGroup -- SQL auditing was NOT switched on (name one with -Workspace)"
            return (& $done)
        }
        $wsId = "$($ws.id)".Trim()
        # ---- 0. what is there: the server's EXTENDED auditing setting and the master database's diagnostic settings --------------
        # review C (3): only a 404 is "none"; any other read error = a warning and NOTHING is written (never a write over an
        # audit we could not read).
        $extPath = "$srvPath/extendedAuditingSettings/default`?$sqlApi"
        $curR = & $read $extPath
        if (-not $curR.ok) { & $add 'sql-audit-server' 'warn' "SQL auditing: the auditing setting of $srv could not be read ($($curR.error)) -- nothing was changed; the next update tries again"; return (& $done) }
        $cur = $curR.value
        $audR = & $read "$srvPath/auditingSettings/default`?$sqlApi"   # review round 2 M2 (as SI): the plain setting too
        if (-not $audR.ok) { & $add 'sql-audit-server' 'warn' "SQL auditing: the auditing setting of $srv could not be read ($($audR.error)) -- nothing was changed; the next update tries again"; return (& $done) }
        $dlR = & $read "$srvPath/databases/master/providers/Microsoft.Insights/diagnosticSettings`?$diagApi"
        if (-not $dlR.ok) { & $add 'sql-audit-target' 'warn' "SQL auditing: the audit targets of $srv could not be read ($($dlR.error)) -- nothing was changed; the next update tries again"; return (& $done) }
        # review C (2) / D (as SI Get-SISqlAuditForeignTarget, EPS 'Keep'): the customer already sends the audit somewhere that is
        # not this install's workspace -> NOTHING is written to the server's audit (no second target, no change to theirs), said.
        $foreign = Get-PimSqlAuditForeignTarget -Extended $cur -Auditing $audR.value -DiagnosticSettings @(@($dlR.value.value) | Where-Object { $_ }) -WorkspaceResourceId $wsId
        if ($foreign) {
            & $add 'sql-audit-foreign' 'info' "SQL auditing: $foreign -- kept as it is: PIM adds no second audit target and does not change the customer's own audit (nothing was written)"
            return (& $done)
        }
        # ---- 1. the server's EXTENDED auditing settings (framework SECURITY-BASELINE-1 "the ONE form") ---------------------------
        # lead decision 2026-12-05 round 4 (as EPS 2.1.89 Get-EpsSqlAuditPlan): the filter is ALWAYS empty -- every statement of
        # every identity is audited. A filter that is set (any form, anyone's) is cleared; the log says only its length.
        $plan = Get-PimSqlAuditPlan -Current $cur
        if ($plan.write) {
            [void](& $Arm 'PUT' $extPath $plan.body)
            $changed++; & $add 'sql-audit-server' 'changed' "SQL auditing: switched on for $srv ($($plan.reason)); no filter (everything audited)"
            # Read back (framework: "Read back after every change") -- a write Azure took but did not keep is a warning.
            $back = & $get $extPath
            if (Test-PimSqlAuditReadBackOk -ReadBack $back -Body $plan.body) { & $add 'sql-audit-readback' 'info' "SQL auditing: read back on $srv -- $(@($plan.body.properties['auditActionsAndGroups']).Count) groups, the filter as written" }
            else { & $add 'sql-audit-readback' 'warn' "SQL auditing: the read-back of $srv does not show what was written (state, groups or filter) -- the next update tries again" }
        } else {
            # review D (9): no write needed is still a READ-BACK of what is there (drift is seen every run, as EPS)
            & $add 'sql-audit-server' 'info' "SQL auditing: on for $srv (read: $(@($cur.properties.auditActionsAndGroups).Count) groups, no filter -- everything audited)"
        }
        # ---- 2. the master database's diagnostic setting -> the workspace --------------------------------------------------------
        $dsPath = "$srvPath/databases/master/providers/Microsoft.Insights/diagnosticSettings/$($script:PimSqlAuditSettingName)`?$diagApi"
        # review round 3 (5): PIM's own setting is READ (a failed read is a warning and nothing more is written -- never a PUT
        # over a setting that could not be read)
        $dsR = & $read $dsPath
        if (-not $dsR.ok) { & $add 'sql-audit-target' 'warn' "SQL auditing: the diagnostic setting $($script:PimSqlAuditSettingName) of $srv could not be read ($($dsR.error)) -- not changed; the next update tries again"; return (& $done) }
        $ds = $dsR.value
        $otherTarget = ''
        if (-not $ds) { $otherTarget = Test-PimSqlAuditOtherWorkspaceTarget -List $dlR.value }
        if ($otherTarget) {
            & $add 'sql-audit-target' 'info' "SQL auditing: audit events of $srv already go to a workspace through the diagnostic setting '$otherTarget' -- no second target added"
        } elseif (-not (Test-PimSqlAuditDiagnosticOk -Current $ds -WorkspaceResourceId $wsId)) {
            # Reached on a new install AND on every run where the setting drifted (missing, another workspace, the audit category
            # switched off) -- the read above is this run's own (as EPS Test-EpsSqlAuditReadBack). Review round 5 D1: READ BACK.
            [void](& $Arm 'PUT' $dsPath (Get-PimSqlAuditDiagnosticBody -WorkspaceResourceId $wsId))
            $changed++
            $dsBack = $null; try { $dsBack = & $Arm 'GET' $dsPath $null } catch { $dsBack = $null }
            if (Test-PimSqlAuditDiagnosticOk -Current $dsBack -WorkspaceResourceId $wsId) { & $add 'sql-audit-target' 'changed' "SQL auditing: audit events of $srv go to the workspace $($ws.name) (read back)" }
            else { & $add 'sql-audit-target' 'warn' "SQL auditing: the diagnostic setting $($script:PimSqlAuditSettingName) of $srv was written but the read-back does not show the audit events going to $($ws.name) -- the next update tries again" }
        } else { & $add 'sql-audit-target' 'info' "SQL auditing: audit events go to the workspace $($ws.name) (read this run)" }
        # ---- 3. 90 days in the workspace (raise only) -----------------------------------------------------------------------------
        $days = Get-PimSqlAuditRetentionDays
        $tPath = "$wsId/tables/SQLSecurityAuditEvents`?$lawApi"
        # REVIEW-3182-MINORS B1: through $read -- only a 404 means "the table is not there yet"; a 403 / 5xx / no answer is a
        # WARNING that names the error (it was swallowed as "not there yet" through $get)
        $tR = & $read $tPath
        $t = $tR.value
        if (-not $tR.ok) {
            & $add 'sql-audit-retention' 'warn' "SQL auditing: the audit table's retention could not be read ($($tR.error)) -- not checked this run; the next update tries again"
        } elseif (-not $t) {
            & $add 'sql-audit-retention' 'info' "SQL auditing: the audit table is not in the workspace yet (it appears with the first event) -- the next update sets $days days"
        } elseif ([int]"$($t.properties.retentionInDays)" -lt $days) {
            try {
                [void](& $Arm 'PATCH' $tPath @{ properties = @{ retentionInDays = $days } })
                $changed++
                # review round 5 D1: READ BACK -- the table must now keep at least $days days
                $tBack = $null; try { $tBack = & $Arm 'GET' $tPath $null } catch { $tBack = $null }
                if ($tBack -and [int]"$($tBack.properties.retentionInDays)" -ge $days) { & $add 'sql-audit-retention' 'changed' "SQL auditing: audit events kept $days days (was $([int]"$($t.properties.retentionInDays)"); read back)" }
                else { & $add 'sql-audit-retention' 'warn' "SQL auditing: the $days-day retention was sent but the read-back shows $(if ($tBack) { [int]"$($tBack.properties.retentionInDays)" } else { 'nothing' }) -- the next update tries again" }
            } catch { & $add 'sql-audit-retention' 'warn' "SQL auditing: the $days-day retention was refused: $($_.Exception.Message)" }
        } else { & $add 'sql-audit-retention' 'info' "SQL auditing: audit events kept $([int]"$($t.properties.retentionInDays)") days" }
    } catch {
        & $add 'sql-audit' 'warn' "SQL auditing: not completed: $($_.Exception.Message)"
    }
    return (& $done)
}
