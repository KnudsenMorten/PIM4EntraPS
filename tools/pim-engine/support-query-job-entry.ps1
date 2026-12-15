<#
.SYNOPSIS
    PRIVATE-SUPPORT-READ-1 v4 -- the in-container entry point of caj-pim-support-query: ONE signed support read, inside the install.

.DESCRIPTION
    The platform starts this job when a message arrives on the install's queue 'pim-support-query' (Container Apps event
    trigger, KEDA azure-queue rule as id-pim-support-read). Invardia's Invoke-InvardiaSupportQuery puts that message there
    through the Support app, which holds Storage Queue Data Message Sender on THIS queue only -- no job right, no ARM start,
    so no start override exists. The message text IS the signed request { envelopeB64, signature, keyId } (v4 wire format:
    XML-escaped by the REST API, NOT base64): it is handed to the shared helper AS IS.

    WHAT RUNS (engine/_shared/PIM-SupportQuery.ps1 Invoke-PimSupportQueryJob; the verifier, the journal, the caps and the post
    are the vendored helper engine/_shared/vendor/support-query/SupportQuery.ps1, byte for byte):
      1. take the message, delete it;
      2. a SQL session AS id-pim-support-read (its managed-identity token; SELECT on the pimsupportread views, EXECUTE on the
         journal procedure + the read-only state procedure, VIEW DEFINITION, DENY on PIM's base schemas -- nothing else);
      3. the install's OWN install id, environment id, recorded support level and Support app id, read through that session;
      4. verify (signature with the pinned support-query key, schema, own product / environment / install / job, expiry,
         pack query, typed params, consent), the job-start re-check, the nonce + audit row in the journal, ONE pack query;
      5. the result or the refusal posted to Invardia with the job's managed-identity token for the Support app's audience --
         no install key, no SAS, no secret.
    Read-only by construction: the SQL text is built from the signed pack only (SELECT TOP ... FROM [pimsupportread].[view]),
    and the identity can write nothing but the journal procedure's row. Nothing opens the network.

.NOTES
    BUILD-TIME LITERALS (never from anything a request or an override can set): the pack's SHA-256, Invardia's base URL.
    The job's own STORED definition (written by setup / the updater; nobody holds a start right that could override it):
    PIM_SUPPORT_QUERY_STORAGE (the queue's account), PIM_SUPPORT_QUERY_CLIENT_ID (the read identity, for its tokens),
    PIM_SqlServer / PIM_SqlDatabase. The install values and the consent level come from the database (step 3).
    The platform's replica timeout (15 min) is the hard stop of an EXPORT (one job serves both modes); an INLINE run is
    stopped at 120 s by this entry's own watchdog (the request runs in a child process; the parent stops it and posts the
    refusal 'timeout'), and the run itself never posts an inline result ready after 120 s.
    ASCII only.
#>
[CmdletBinding()]
param(
    # INTERNAL: the entry runs the request in a CHILD process of itself (-WatchedChild); the parent is the HARD 120 s inline
    # watchdog (framework point 1; 3.1.92 release review E). Never set by the job definition.
    [switch]$WatchedChild
)
#Requires -Version 7.2
$ErrorActionPreference = 'Stop'
# PRIVATE-SUPPORT-READ-1 point 10: the pack's SHA-256 is a LITERAL fixed at build time (tools/setup/Build-PimSupportQueryPack.ps1
# prints it); tests/Test-PimSupportQuery.ps1 recomputes it from the pack file. Never computed from the file at run time.
$script:PimSupportQueryPackSha256 = '7c6cd95a12b50c4cd7c0f31085a113315bf4bbab9275aadc2f01fba0992fc809'
# Invardia's API (the result route): a build-time literal, https only (the helper refuses anything else)
$script:PimSupportQueryBaseUrl = 'https://invardia.com'

function JobLog { param([string]$m, [string]$lvl = 'INFO') Write-Host ("[{0}] [support-query] [{1}] {2}" -f ([datetime]::UtcNow.ToString('o')), $lvl, $m) }
$here    = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$solRoot = Split-Path -Parent (Split-Path -Parent $here)
$shared  = Join-Path $solRoot 'engine/_shared'
JobLog '==== PIM Manager support query job starting ===='
. (Join-Path $shared 'vendor/support-query/SupportQuery.ps1')
. (Join-Path $shared 'PIM-SupportQuery.ps1')
. (Join-Path $shared 'PIM-Rest.ps1')
. (Join-Path $shared 'PIM-SqlStore.ps1')

$acct = "$($env:PIM_SUPPORT_QUERY_STORAGE)".Trim()
$cid  = "$($env:PIM_SUPPORT_QUERY_CLIENT_ID)".Trim()
$srv  = "$($env:PIM_SqlServer)".Trim()
$db   = "$($env:PIM_SqlDatabase)".Trim(); if (-not $db) { $db = 'PimPlatform' }
if (-not (Test-PimSupportQueryStorageAccountName $acct)) { JobLog 'REFUSED: PIM_SUPPORT_QUERY_STORAGE is not a storage account name' 'ERROR'; exit 2 }
if (-not (Test-PimSupportQueryGuid $cid)) { JobLog 'REFUSED: PIM_SUPPORT_QUERY_CLIENT_ID is not the read identity''s client id' 'ERROR'; exit 2 }
if ($srv -notmatch '^[a-z0-9-]+\.database\.(windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)$') { JobLog 'REFUSED: PIM_SqlServer is not an Azure SQL server' 'ERROR'; exit 2 }
if (-not "$($env:IDENTITY_ENDPOINT)".Trim()) { JobLog 'REFUSED: no managed identity endpoint -- this entry runs inside a Container Apps job with its managed identity' 'ERROR'; exit 2 }
# every token of this run is the READ identity's own (never the engine's): PIM-Rest's managed-identity source, pinned to its client id
$global:PIM_ManagedIdentityClientId = $cid
$global:PIM_UseManagedIdentity = $true
$global:PIM_UseGraphSdk = $false

# the inline job time (framework point 1: 120 s, HARD): ONE job serves inline and export, so the platform's hard stop is the
# export's 15 min. The inline budget is enforced twice: (1) the run itself never posts an inline result ready after 120 s (it
# posts the refusal 'timeout' -- Invoke-PimSupportQueryJob); (2) THIS process is a watchdog: it runs the request in a child
# process of this entry, reads its marker line (PIMSQ-WATCH: the request's mode, read from the pack, never trusted), and at 120 s
# of a run that is not an export it STOPS the child and posts the refusal 'timeout' (trusted false: audit only) -- no partial
# result is ever posted, also when a SQL / HTTP call hangs.
$watch = [System.Diagnostics.Stopwatch]::StartNew()
$budget = Get-PimSupportQueryInlineBudgetSec
$baseUrl = $script:PimSupportQueryBaseUrl
if (-not $WatchedChild) {
    $exe = [System.Environment]::ProcessPath; if (-not $exe) { $exe = (Get-Process -Id $PID).Path }
    $psi = [System.Diagnostics.ProcessStartInfo]::new($exe)
    foreach ($a in @('-NoProfile', '-NonInteractive', '-File', $PSCommandPath, '-WatchedChild')) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true
    # fix round 2: the child measures its inline budget on THIS clock (it refuses at 110 s; this parent stops it at 120 s)
    $psi.Environment['PIM_SQ_PARENT_START_UTC'] = [datetime]::UtcNow.ToString('o')
    $child = [System.Diagnostics.Process]::Start($psi)
    $mark = $null; $eof = $false; $postingSeen = $false
    $next = $child.StandardOutput.ReadLineAsync()
    while ($true) {
        if (-not $eof) {
            if ($next.Wait(250)) {
                $line = $next.Result
                if ($null -eq $line) { $eof = $true }
                else {
                    Write-Host $line
                    $mm = ConvertFrom-PimSupportQueryWatchMarker -Line $line
                    if ($mm) { if ($mark -and -not $mm.audience -and $mark.audience) { $mm.audience = $mark.audience }; $mark = $mm }
                    if (Test-PimSupportQueryPostingMarker -Line $line) { $postingSeen = $true }
                    $next = $child.StandardOutput.ReadLineAsync()
                }
            }
        } elseif ($child.WaitForExit(250)) { break }
        $mode = if ($mark) { $mark.mode } else { 'inline' }
        if (Test-PimSupportQueryInlineOverBudget -Mode $mode -ElapsedSec $watch.Elapsed.TotalSeconds -BudgetSec $budget) {
            try { $child.Kill($true) } catch { }
            JobLog "the inline run passed its $budget s budget -- STOPPED" 'WARN'
            $act = Get-PimSupportQueryWatchdogAction -Mark $mark -PostingSeen $postingSeen
            if ($postingSeen) { JobLog 'the child had started posting its outcome -- no second outcome is posted' 'WARN' }
            elseif ($act -eq 'post') {
                try {
                    # the audience (the Support app id): from the child's marker, else read here as the read identity
                    $aud = "$($mark.audience)".Trim()
                    if (-not $aud) {
                        $global:PIM_ManagedIdentityClientId = $cid; $global:PIM_UseManagedIdentity = $true
                        $pcs = "Server=tcp:$srv,1433;Database=$db;Encrypt=True;TrustServerCertificate=False;Connection Timeout=15"
                        $pc = New-PimSqlConnection -ConnectionString $pcs; $pc.Open()
                        try { $ps = New-SupportQuerySqlSession -Connection $pc; $pr = & $ps @{ Op = 'Rows'; Kind = 'SupportState'; Text = 'EXEC [pimsupport].[usp_SupportState];'; Parameters = @(); TimeoutSeconds = 15 }
                              $pst = if (@($pr).Count) { "$(@(@($pr)[0].PSObject.Properties)[0].Value)" } else { '' }
                              $aud = "$((Get-PimSupportQueryInstallState -SettingsRows @() -SupportState $pst).appId)".Trim() } finally { try { $pc.Close() } catch { } }
                    }
                    if (-not $aud) { throw 'the Support app id (the post audience) is not recorded' }
                    $tout = New-SupportQueryRefusedOutcome -RequestId $mark.requestId -Code 'timeout' -Reason 'the inline job time elapsed - no partial result' -Trusted $false
                    $tok = Get-SupportQueryManagedIdentityToken -Audience $aud -ClientId $cid
                    [void](Send-SupportQueryOutcome -Outcome $tout -Product (Get-PimSupportQueryNames).product -Token $tok -BaseUrl $baseUrl)
                    JobLog "the refusal 'timeout' posted for request $($mark.requestId)"
                } catch { JobLog "the refusal 'timeout' could not be posted -- $((("$($_.Exception.Message)") -split "`n")[0])" 'WARN' }
            } else { JobLog 'no request was taken yet -- nothing to answer' 'WARN' }
            exit 1
        }
    }
    exit ([int]$child.ExitCode)
}

$http = {
    param($m, $u, $h, $b)
    try {
        $r = if ($null -ne $b) { Invoke-WebRequest -UseBasicParsing -Method $m -Uri $u -Headers $h -Body $b -ContentType 'application/xml' -TimeoutSec 30 -MaximumRedirection 0 }
             else { Invoke-WebRequest -UseBasicParsing -Method $m -Uri $u -Headers $h -TimeoutSec 30 -MaximumRedirection 0 }
        return @{ Status = [int]$r.StatusCode; Body = "$($r.Content)" }
    } catch {
        $sc = 0; try { $sc = [int]$_.Exception.Response.StatusCode } catch { $sc = 0 }
        if ($sc) { return @{ Status = $sc; Body = '' } }
        throw
    }
}
$storageToken = { Get-PimRestToken -Resource 'https://storage.azure.com' }
$openSql = {
    $cs = "Server=tcp:$srv,1433;Database=$db;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
    $conn = New-PimSqlConnection -ConnectionString $cs
    $conn.Open()
    New-SupportQuerySqlSession -Connection $conn
}
$post = {
    param($outcome, $audience)
    $tok = Get-SupportQueryManagedIdentityToken -Audience $audience -ClientId $cid
    Send-SupportQueryOutcome -Outcome $outcome -Product (Get-PimSupportQueryNames).product -Token $tok -BaseUrl $baseUrl
}
$packPath = Get-PimSupportQueryPackPath
# fix round 2: the child's inline budget runs on the PARENT's clock and ends at 110 s (the parent stops it at 120 s), so the
# child's own 'timeout' post always lands before the parent's stop
$parentStart = Get-PimSupportQueryParentStartUtc -Value "$($env:PIM_SQ_PARENT_START_UTC)"
$elapsedFn = if ($parentStart) { { ([datetime]::UtcNow - $parentStart).TotalSeconds }.GetNewClosure() } else { { $watch.Elapsed.TotalSeconds }.GetNewClosure() }
$res = Invoke-PimSupportQueryJob -StorageAccount $acct -Http $http -StorageToken $storageToken -OpenSql $openSql -Post $post `
           -PackPath $packPath -PackSha256 $script:PimSupportQueryPackSha256 -Say { param($m) JobLog $m } `
           -Elapsed $elapsedFn -InlineBudgetSec (Get-PimSupportQueryChildBudgetSec)
if ($res.outcome -eq 'inline' -and $watch.Elapsed.TotalSeconds -gt $budget) { JobLog "the inline run took $([int]$watch.Elapsed.TotalSeconds) s (budget $budget s)" 'WARN' }
JobLog "==== support query job done: $($res.outcome)$(if ($res.refused) { " ($($res.refused))" }), posted $($res.posted), exit $($res.exitCode) ===="
exit ([int]$res.exitCode)
