<#
.SYNOPSIS
    PRIVATE-SUPPORT-READ-1 point 4 / 10 -- builds PIM's support query pack (engine/_shared/support-query/pim-support-query-pack.json)
    from the view texts in engine/_shared/PIM-SupportQuery.ps1, and prints its SHA-256.

.DESCRIPTION
    A BUILD step, never run in an install. Each query's viewSha256 is the shared helper's Get-SupportQueryViewHash of its view's
    source text (computed HERE, at build time); the pack itself is signed inside the image by its SHA-256, which is a LITERAL
    in tools/pim-engine/support-query-job-entry.ps1 ($script:PimSupportQueryPackSha256). After a change to a view or a query:
    run this, then paste the printed SHA-256 into that literal. tests/Test-PimSupportQuery.ps1 recomputes both (a view text, a
    pack or a literal that drifted is a red test). The pack changes only in a product release -- never through a request.
    The pack's shape is checked by the helper's own Test-SupportQueryPack before it is written.

.EXAMPLE
    pwsh -File tools/setup/Build-PimSupportQueryPack.ps1            # writes the pack, prints the SHA-256
    pwsh -File tools/setup/Build-PimSupportQueryPack.ps1 -Check     # writes nothing; exit 1 when the file differs
#>
[CmdletBinding()]
param([switch]$Check)
#Requires -Version 7.2
$ErrorActionPreference = 'Stop'
$solRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $solRoot 'engine/_shared/vendor/support-query/SupportQuery.ps1')
. (Join-Path $solRoot 'engine/_shared/PIM-SupportQuery.ps1')

function Get-PimSupportQueryPackDefinition {
    <# PURE. LITERAL. PIM's query pack v1 (owner decision 15f4b90b; pack draft AGREED by Invardia 2026-12-09): the queries, their views, columns, typed params. #>
    $q = { param($name, $view, [string[]]$cols, $consent, $params, $where, $order, [switch]$Export)
        $o = [ordered]@{ name = $name; view = $view; viewSha256 = ''; columns = $cols; consent = $consent }
        if ($Export) { $o['export'] = $true }
        if ($params) { $o['params'] = $params }
        if ($where) { $o['where'] = $where }
        if ($order) { $o['orderBy'] = $order }
        $o }
    $setCols = @('Name', 'ValueJson', 'ValueCut', 'UpdatedUtc')
    $nameParam = [ordered]@{ name = [ordered]@{ type = 'string'; maxLength = 200; pattern = '[A-Za-z][A-Za-z0-9._:-]{0,199}' } }
    $byName = @([ordered]@{ column = 'Name'; op = '='; param = 'name' })
    $byNameOrder = @([ordered]@{ column = 'Name' })
    # 3.1.92 (PRIVATE-SUPPORT-READ-1 3d/3e): run history, failing items and alerts are metadata columns, never ValueJson
    # fix round 2: the scheduler state and the update facts are metadata columns too (MetaValue only for allow-listed keys)
    $metaCols = @('Name', 'EntryKey', 'SubKey', 'ValueType', 'ValueLength', 'MetaValue', 'UpdatedUtc')
    $runCols = @('Name', 'RunId', 'JobName', 'JobType', 'JobScope', 'Status', 'Ok', 'Held', 'HeldCount', 'Warning', 'WarningKind', 'StartedUtc', 'FinishedUtc', 'DurationMs', 'Version', 'UpdatedUtc')
    return @(
        (& $q 'jobs.runHistory' 'v_JobRunHistory' $runCols 'metadata' $null $null @([ordered]@{ column = 'StartedUtc'; desc = $true }))
        (& $q 'scheduler.state' 'v_SchedulerState' $metaCols 'metadata' $nameParam $byName $byNameOrder)
        (& $q 'engine.itemFailures' 'v_EngineItemFailures' @('Scope', 'Entity', 'Op', 'Code', 'Severity', 'Retryable', 'FirstSeenUtc', 'LastSeenUtc', 'Occurrences', 'UpdatedUtc') 'metadata' $null $null @([ordered]@{ column = 'LastSeenUtc'; desc = $true }))
        (& $q 'alerts.open' 'v_OpenAlerts' @('AlertId', 'Ts', 'AlertEvent', 'SendState', 'Sent', 'Fired', 'WhatIf', 'UpdatedUtc') 'metadata' $null $null @([ordered]@{ column = 'Ts'; desc = $true }))
        (& $q 'settings.safe' 'v_SettingsSafe' $setCols 'metadata' $nameParam $byName $byNameOrder)
        (& $q 'changes.pending' 'v_PendingSummary' @('Section', 'Entity', 'Op', 'Kind', 'Status', 'Items', 'OldestUtc', 'NewestUtc', 'CommitId', 'ChangeSource') 'metadata' $null $null @([ordered]@{ column = 'Section' }, [ordered]@{ column = 'NewestUtc'; desc = $true }))
        (& $q 'schema.version' 'v_SchemaVersion' @('SchemaName', 'TableName', 'CreatedUtc', 'ModifiedUtc', 'ColumnCount') 'metadata' $null $null @([ordered]@{ column = 'SchemaName' }, [ordered]@{ column = 'TableName' }))
        (& $q 'update.facts' 'v_UpdateFacts' $metaCols 'metadata' $null $null $byNameOrder)
        (& $q 'accessMap.counts' 'v_AccessMapCounts' @('SnapshotId', 'CompletedUtc', 'Kind', 'PrincipalKind', 'State', 'Managed', 'Items') 'metadata' $null $null @([ordered]@{ column = 'Kind' }, [ordered]@{ column = 'PrincipalKind' }))
        (& $q 'definitions.counts' 'v_DefinitionCounts' @('Entity', 'Items', 'LastUpdatedUtc') 'metadata' $null $null @([ordered]@{ column = 'Entity' }))
        (& $q 'audit.recent' 'v_AuditRecent' @('Id', 'Ts', 'RunId', 'CorrelationId', 'ActorSource', 'Action', 'Result', 'WhatIf') 'metadata' `
            ([ordered]@{ action = [ordered]@{ type = 'string'; maxLength = 100; pattern = '[A-Za-z][A-Za-z0-9._:-]{0,99}' } }) @([ordered]@{ column = 'Action'; op = 'prefix'; param = 'action' }) @([ordered]@{ column = 'Id'; desc = $true }))
        (& $q 'accessMap.rowsExport' 'v_AccessMapRows_export' @('SnapshotId', 'Seq', 'Kind', 'PrincipalId', 'PrincipalKind', 'GroupId', 'Role', 'Scope', 'StartUtc', 'EndUtc', 'Managed', 'OwnKind', 'State') 'troubleshoot' $null $null @([ordered]@{ column = 'Seq' }) -Export)
        (& $q 'audit.export' 'v_Audit_export' @('Id', 'Ts', 'RunId', 'CorrelationId', 'ActorSource', 'Action', 'Result', 'WhatIf') 'troubleshoot' `
            ([ordered]@{ fromUtc = [ordered]@{ type = 'datetime' } }) @([ordered]@{ column = 'Ts'; op = '>='; param = 'fromUtc' }) @([ordered]@{ column = 'Id' }) -Export)
        (& $q 'jobs.runHistoryExport' 'v_JobRunHistory_export' $runCols 'troubleshoot' $null $null @([ordered]@{ column = 'StartedUtc' }) -Export)
        (& $q 'changes.queueExport' 'v_ChangeQueue_export' @('Id', 'Entity', 'Op', 'Kind', 'Origin', 'Status', 'EnqueuedUtc', 'CommittedUtc') 'troubleshoot' `
            ([ordered]@{ status = [ordered]@{ type = 'string'; maxLength = 20; pattern = '[a-z]{1,20}' } }) @([ordered]@{ column = 'Status'; op = '='; param = 'status' }) @([ordered]@{ column = 'EnqueuedUtc' }) -Export)
    )
}

$views = Get-PimSupportQueryViews
$queries = @(Get-PimSupportQueryPackDefinition)
foreach ($qq in $queries) {
    if (-not $views.Contains($qq.view)) { throw "pack query '$($qq.name)' names the view '$($qq.view)', which PIM-SupportQuery.ps1 does not define" }
    $qq.viewSha256 = Get-SupportQueryViewHash -Definition $views[$qq.view]
}
$n = Get-PimSupportQueryNames
$pack = [ordered]@{ schema = 'invardia.support-query-pack/1'; product = $n.product; packVersion = '2'; viewSchema = $n.readSchema; queries = $queries }
$json = ($pack | ConvertTo-Json -Depth 10).Replace("`r`n", "`n") + "`n"
$bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($json)
# the helper's own strict parser + shape check: the pack is never written in a shape the job would refuse
$parsed = ConvertFrom-SupportQueryJsonBytes -Bytes $bytes
$errs = Test-SupportQueryPack -Pack $parsed
if ($errs.Count) { throw "the pack is not valid: $($errs -join '; ')" }
$path = Get-PimSupportQueryPackPath
$sha = Get-SupportQuerySha256 -Bytes $bytes
if ($Check) {
    $have = if (Test-Path -LiteralPath $path) { Get-SupportQuerySha256 -Path $path } else { '' }
    if ($have -cne $sha) { Write-Host "the pack file differs from its build ($have vs $sha) -- run this script without -Check" -ForegroundColor Yellow; exit 1 }
    Write-Host "pack current: $sha" -ForegroundColor Green; exit 0
}
[void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $path))
[System.IO.File]::WriteAllBytes($path, $bytes)
Write-Host "pack written: $path ($($queries.Count) queries)"
Write-Host "PackSha256: $sha  (paste into tools/pim-engine/support-query-job-entry.ps1 `$script:PimSupportQueryPackSha256)"
