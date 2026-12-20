<#
  PIM4EntraPS -- 97.1 WORKLOAD PREREQUISITES, CHECKED BY PIM ITSELF (scheduler job 'workload-prereqs').

  Owner 2026-10-08, on the Templates page of a new production managing tenant: "we dont support certificates. furthermore
  i dont understand the need to onboard entra id roles, azure roles, etc. does the engine not have the necessary
  permissions for this". The engine there held all 28 Graph application roles, and still every template said "not
  checked -- run Initialize-PimWorkloadPrereqs.ps1 ..." with a management app id and a certificate thumbprint to fill in,
  and the Intune role assignment was HELD until a person had run that script.

  What this file does: the tick runs every prerequisite an API can answer AS THE ENGINE ITSELF -- the same checks
  (tools\setup\_PimWorkloadPrereqRunner.ps1, in its read-only self-check mode: it never grants, creates or changes
  anything) -- and records the result in the SAME pim.Settings 'WorkloadPrereqs' (ranBy 'engine self-check'), MERGED with
  what a person recorded (Merge-PimWorkloadPrereqRecord: a portal confirmation is kept, a verified result the engine
  cannot read itself is kept), read back and audited. A check the engine cannot read stays "not checked" with the reason
  -- never green by assumption. The assignment gate (Get-PimWorkloadAssignmentGate) is unchanged: hold until green; green
  now comes from here, so Entra roles and Intune on a fully permissioned engine turn green with no human step.

  Cadence: daily (the job catalog, Jobs page) + "Check again" on the prerequisite chips (Run now on this job). The job only
  READS the tenant and writes one pim.Settings row, so it holds no engine area (job:workload-prereqs only).

  Every live call is through the seams the runner already uses (Invoke-PimGraph / Invoke-PimArm / Invoke-PimRest /
  Get-PimRestToken), so tests\Test-PimWorkloadPrereqSelfCheck.ps1 runs the whole job offline against stubs.
  PS 5.1-safe.
#>

Set-StrictMode -Off

$script:PimWorkloadPrereqSelfCheckJobType = 'workload-prereqs'
$script:PimWorkloadPrereqSelfCheckActor   = 'engine self-check'

function Get-PimWorkloadPrereqSelfCheckRoot {
    # The solution root (engine\_shared -> ..\..). A function: a dot-sourced file's $PSScriptRoot is only valid at load.
    if ($script:PimWorkloadPrereqSelfCheckSolRoot) { return $script:PimWorkloadPrereqSelfCheckSolRoot }
    return (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
}
$script:PimWorkloadPrereqSelfCheckSolRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
# PIM-CUSTOM-EXT-1: the optional read rights (pure functions only) -- the context below leaves them out of the required roles
if (-not (Get-Command Get-PimGraphOptionalReadRights -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-GraphFeatureRights.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-GraphFeatureRights.ps1') }

function Get-PimWorkloadPrereqRoleMapFromSource {
    <#
      The Engine Graph application role map (name -> id) READ from tools\setup\_PimSetupShared.ps1 by parsing it (the
      $script:PimGraphAppRoles hashtable) -- never dot-sourced: that file is a 1,000-line setup helper with side effects
      the tick must not take on, and copying the list here would be a second role map (BUG-147 / BUG-181: two lists drift).
      Returns an ordered hashtable; THROWS when the map is not found (a self-check against no list proves nothing).
    #>
    param([string]$Path = (Join-Path (Get-PimWorkloadPrereqSelfCheckRoot) 'tools\setup\_PimSetupShared.ps1'))
    if (-not (Test-Path -LiteralPath $Path)) { throw "the Graph role map source is missing: $Path" }
    $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$errs)
    $asg = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left.Extent.Text)" -ieq '$script:PimGraphAppRoles' }, $true))
    if (-not $asg.Count) { throw "no `$script:PimGraphAppRoles map in $Path" }
    $ht = @($asg[0].Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true))[0]
    if (-not $ht) { throw "`$script:PimGraphAppRoles in $Path is not a hashtable literal" }
    $map = [ordered]@{}
    foreach ($kv in $ht.KeyValuePairs) {
        $k = if ($kv.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst]) { "$($kv.Item1.Value)" } else { "$($kv.Item1.Extent.Text)".Trim("'", '"') }
        $v = "$($kv.Item2.Extent.Text)".Trim().Trim("'", '"')
        if ($k) { $map[$k] = $v }
    }
    if (-not $map.Count) { throw "`$script:PimGraphAppRoles in $Path is empty" }
    return $map
}

function Get-PimWorkloadPrereqSelfCheckToolVersion {
    try { return "$(Get-Content -Raw -LiteralPath (Join-Path (Get-PimWorkloadPrereqSelfCheckRoot) 'VERSION'))".Trim() } catch { return '' }
}

# ---- WORKLOAD-PREREQS-AFTER-UPDATE-1 (internal 2026-11-16, owner: "upd it at <customer> so it clears", "keep pushing") ----
# The daily 'workload-prereqs' job is due AT ONCE on the first tick on a new version (the scheduler's due-now resolver, the
# uplink's mechanism), so a new version's prerequisite rules are recorded within minutes, not up to a day later. Once per
# version: a stored record stamped with the running version (toolVersion, written by this job) = done.
function Test-PimWorkloadPrereqVersionCheckDue {
    <#
      PURE. Due now when: a version is known, something is stored (never run = the normal cadence -- no extra run on a doubt),
      NO stored workload record carries -Version as its toolVersion yet, and the job did not START within -RetryMinutes (a run
      that failed on this version is retried at most that often, never on every tick).
    #>
    param([AllowNull()][object]$Stored, [string]$Version = '', [AllowNull()][object]$Job, [Parameter(Mandatory)][datetime]$NowUtc, [int]$RetryMinutes = 60)
    $v = "$Version".Trim(); if (-not $v -or $null -eq $Stored) { return $false }
    $recs = @(foreach ($w in (Get-PimWorkloadPrereqWorkloads)) { $r = Get-PimWorkloadPrereqStoredRecord -Stored $Stored -Workload $w; if ($r) { $r } })
    if (-not $recs.Count) { return $false }
    if (@($recs | Where-Object { "$(Get-PimWorkloadPrereqRecordField -Object $_ -Name 'toolVersion')".Trim() -eq $v }).Count) { return $false }
    if ($null -ne $Job) {
        foreach ($n in @('lastRunUtc', 'lastStartedUtc')) {
            $raw = Get-PimWorkloadPrereqRecordField -Object $Job -Name $n
            $t = ConvertTo-PimWorkloadPrereqUtcText -Value $raw
            if ($t) {
                $at = [datetime]::Parse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
                if ($at -gt $NowUtc.ToUniversalTime().AddMinutes(-1 * [Math]::Max(1, $RetryMinutes))) { return $false }
            }
        }
    }
    return $true
}
function Get-PimWorkloadPrereqDueNowAfterUpdate {
    <#
      The scheduler's due-now resolver for 'workload-prereqs' (registered in Start-PimScheduler.ps1). Reads pim.Settings
      'WorkloadPrereqs' and the running version (the VERSION file the job stamps). NEVER throws: $false.
      -GetStored / -Version are test seams.
    #>
    param([AllowNull()][object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][scriptblock]$GetStored = $null, [AllowNull()][object]$Version = $null)
    try {
        $ver = if ($null -ne $Version) { "$Version".Trim() } else { Get-PimWorkloadPrereqSelfCheckToolVersion }
        if (-not $ver) { return $false }
        $st = $null
        if ($GetStored) { $st = & $GetStored }
        elseif ("$($global:PIM_SqlConnectionString)".Trim() -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { $st = Get-PimSqlSetting -ConnectionString $global:PIM_SqlConnectionString -Name 'WorkloadPrereqs' }
        elseif (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { $st = Get-PimSetting -Name 'WorkloadPrereqs' }
        else { return $false }
        if ($st -is [string]) { if ("$st".Trim()) { try { $st = $st | ConvertFrom-Json } catch { return $false } } else { $st = $null } }
        return [bool](Test-PimWorkloadPrereqVersionCheckDue -Stored $st -Version $ver -Job $Job -NowUtc $NowUtc)
    } catch { return $false }
}

function Import-PimWorkloadPrereqRunner {
    # The runner's functions, loaded when the tick has not loaded them yet. Returns $true when they are available.
    if (Get-Command Invoke-PimWorkloadPrereqRun -ErrorAction SilentlyContinue) { return $true }
    $p = Join-Path (Get-PimWorkloadPrereqSelfCheckRoot) 'tools\setup\_PimWorkloadPrereqRunner.ps1'
    if (-not (Test-Path -LiteralPath $p)) { return $false }
    . $p
    # Dot-sourced inside a function the definitions are local to it -- re-export the ones the job calls.
    foreach ($f in @(Get-Command -CommandType Function | Where-Object { $_.ScriptBlock.File -and "$($_.ScriptBlock.File)" -ieq $p })) {
        Set-Item -Path "function:global:$($f.Name)" -Value $f.ScriptBlock
    }
    return [bool](Get-Command Invoke-PimWorkloadPrereqRun -ErrorAction SilentlyContinue)
}

function Get-PimWorkloadPrereqSelfCheckIdentity {
    <#
      WHO the engine is, from its own Graph token (oid / appid / tid / roles) -- the identity the checks are about and
      the caller at the same time. displayName from Graph when readable. THROWS when no token can be had: a self-check
      that cannot even sign in has nothing to record.
    #>
    $tok = Get-PimRestToken -Resource 'graph'
    $claims = ConvertFrom-PimPrereqJwt -Token $tok
    if (-not $claims -or -not "$($claims.oid)".Trim()) { throw 'the engine''s Graph token could not be read (no object id) -- nothing was checked' }
    $oid = "$($claims.oid)".Trim().ToLowerInvariant()
    $sp = $null
    try { $sp = Invoke-PimGraph -Path "/servicePrincipals/$oid`?`$select=id,appId,displayName,servicePrincipalType,alternativeNames" } catch { $sp = $null }
    $kind = if ($sp -and "$($sp.servicePrincipalType)" -ieq 'ManagedIdentity') { 'managedIdentity' } elseif ($sp) { 'application' } elseif ("$($claims.xms_mirid)".Trim()) { 'managedIdentity' } else { 'application' }
    # PIM 100.108 (d): this token's identity IS the one every call of this process is made as, the Power BI call included
    # (PIM-Rest asks for the identity PIM_ManagedIdentityClientId names, else the system-assigned one) -- so it is the ONE
    # identity the Power BI group needs. identityKind says which of the job's identities it is.
    $miCid = if ("$($global:PIM_ManagedIdentityClientId)".Trim()) { "$($global:PIM_ManagedIdentityClientId)".Trim() } else { "$($env:PIM_ManagedIdentityClientId)".Trim() }
    $fallbackKind = if ($kind -ne 'managedIdentity') { 'application' } elseif ($miCid) { 'user-assigned' } else { 'system-assigned' }
    $identityKind = if ($sp -and (Get-Command Get-PimPrereqIdentityKind -ErrorAction SilentlyContinue)) { Get-PimPrereqIdentityKind -ServicePrincipal $sp -Fallback $fallbackKind } else { $fallbackKind }
    $engine = @{ objectId = $oid; appId = $(if ($sp -and "$($sp.appId)") { "$($sp.appId)" } else { "$($claims.appid)" })
                 displayName = $(if ($sp -and "$($sp.displayName)") { "$($sp.displayName)" } else { 'PIM engine' }); kind = $kind; identityKind = $identityKind }
    return [pscustomobject]@{ claims = $claims; engine = $engine; tenantId = "$($claims.tid)".Trim().ToLowerInvariant(); tokenRoles = @($claims.roles | Where-Object { "$_".Trim() }) }
}

function New-PimWorkloadPrereqSelfCheckContext {
    # The runner context for the read-only self-check: the engine is both the caller and the identity checked.
    param([Parameter(Mandatory)][object]$Identity, [hashtable]$RoleMap = @{}, [object[]]$AzureRows = @(), [string]$PowerBiGroupName = 'grp-pim-powerbi-admin-api')
    # PIM-CUSTOM-EXT-1: an OPTIONAL read right (Get-PimGraphOptionalReadRights) is never required here -- without it only its one
    # read-only view says "not read", so it must not turn entra.engineRoles into 'failed' (RIGHTS-NO-GAPS-1)
    $opt = @(); if (Get-Command Get-PimGraphOptionalReadRights -ErrorAction SilentlyContinue) { $opt = @((Get-PimGraphOptionalReadRights).Keys) }
    $names = @(@($RoleMap.Keys) | Where-Object { "$_" -and "$_" -ne 'Mail.Send' -and $opt -notcontains "$_" } | Sort-Object)
    return @{
        tenantId = "$($Identity.tenantId)"; engine = $Identity.engine; callerClaims = $Identity.claims; ranBy = $script:PimWorkloadPrereqSelfCheckActor
        roleMap = $RoleMap; engineRoleNames = $names; tokenRoles = @($Identity.tokenRoles)
        confirm = @(); skipDataOperations = $false; sentinelWorkspaceId = ''; enableSentinel = $false
        hostingSubscriptionId = ''; hostingResourceGroup = ''; pollSeconds = 5
        powerBiGroupName = $(if ("$PowerBiGroupName".Trim()) { "$PowerBiGroupName".Trim() } else { 'grp-pim-powerbi-admin-api' })
        azureScopes = @(); grantUaa = $false; engineCertThumbprint = ''; graphSp = $null; engineAssignments = $null; azureRows = @($AzureRows)
        selfCheck = $true
        should = { param($t, $a) $false }
    }
}

function Get-PimWorkloadPrereqSelfCheckGroupName {
    # The Power BI admin-API group a person's run used (a -PowerBiSecurityGroupName other than the default is kept).
    param([object]$Stored)
    $r = Get-PimWorkloadPrereqStoredRecord -Stored $Stored -Workload 'PowerBI'
    foreach ($c in @(Get-PimWorkloadPrereqRecordField -Object $r -Name 'checks')) {
        if ($c -and "$($c.id)" -in @('powerbi.group', 'powerbi.groupMember')) {
            $g = "$(Get-PimWorkloadPrereqRecordField -Object $c -Name 'groupName')".Trim()
            if ($g) { return $g }
            if ("$($c.id)" -eq 'powerbi.group' -and "$($c.detail)" -match "^(created )?'([^']+)'") { return $Matches[2] }
        }
    }
    return 'grp-pim-powerbi-admin-api'
}

# ---- WORKLOAD-PREREQS-BUDGET-1 (3.1.93, CAPACITY-WATCH-1 task 5838d97d) -------------------------------------------------
# A customer's daily run of this job took 17.1 h (its 14-day median: 1 min) with NOTHING in the log between start and end,
# holding the area lock; the PowerBI / AzureRbac calls were the suspects. Now:
#   (1) every workload check has a time budget (10 min) and the whole run one too (30 min): over budget = that workload is
#       recorded 'notChecked: took too long (budget)' (a stored DECIDED check is kept by Merge-PimWorkloadPrereqRecord) and
#       the run goes on to the next workload -- never a 17 h hold;
#   (2) one log line per workload at its start and at its end (with the duration), and a progress line at least every
#       3 minutes inside a long check (the framework PROGRESS rule) at every call and every wait;
#   (3) a wait inside a check (Retry-After / throttle backoff / a read-back retry) counts against the budget: one that would
#       pass it is never slept -- it ends the check.
# HOW it is enforced (no thread is killed): the budget is a hashtable set on Ctx.budget (the runner's waits,
# Wait-PimPrereqDelay) and $global:PIM_RestBudget (Invoke-PimRest: checked before every call / page / retry, every
# backoff through it, and each call's HTTP timeout clamped to the time left). One call that never answers is therefore cut
# by its own timeout at the latest when the budget ends. Limit: a token request (Get-PimRestToken, 60 s bound) and the
# in-memory verdicts are not clamped -- both are short and bounded on their own.
function Get-PimWorkloadPrereqBudgetSeconds {
    # LITERALS (child-scope safe): per workload, the whole run, the progress line period.
    return @{ workload = 600; run = 1800; progress = 180 }
}

function Get-PimWorkloadPrereqBudgetLeft {
    # Seconds the budget has left (negative = spent). The clock is the budget's own seam.
    param([Parameter(Mandatory)][hashtable]$Budget)
    return ([datetime]$Budget.deadlineUtc - [datetime](& $Budget.clock)).TotalSeconds
}

function Write-PimWorkloadPrereqBudgetProgress {
    # The PROGRESS line, at most every progressSeconds: which workload, how long it has run, what it is doing now.
    param([Parameter(Mandatory)][hashtable]$Budget, [string]$What = '')
    $now = [datetime](& $Budget.clock)
    if (($now - [datetime]$Budget.lastProgressUtc).TotalSeconds -lt [double]$Budget.progressSeconds) { return }
    $Budget.lastProgressUtc = $now
    $ran = [int]($now - [datetime]$Budget.startedUtc).TotalSeconds
    $left = [int][Math]::Max(0, ([datetime]$Budget.deadlineUtc - $now).TotalSeconds)
    try { & $Budget.log "[workload-prereqs] $($Budget.workload): still running after $ran s (budget left $left s)$(if ("$What".Trim()) { " -- $What" })" } catch { }
}

function Get-PimWorkloadPrereqBudgetMessage {
    param([Parameter(Mandatory)][hashtable]$Budget, [string]$What = '')
    return "not checked: took too long (budget $([int]$Budget.budgetSeconds) s) -- $(if ("$What".Trim()) { "$What" } else { 'the check' }) was not started/waited because the budget was spent"
}

function Assert-PimWorkloadPrereqBudget {
    # Before a call: THROWS 'took too long (budget)' when the budget is spent (and marks it spent).
    param([Parameter(Mandatory)][hashtable]$Budget, [string]$What = '')
    Write-PimWorkloadPrereqBudgetProgress -Budget $Budget -What $What
    if ((Get-PimWorkloadPrereqBudgetLeft -Budget $Budget) -le 0) {
        $Budget.spent = $true; $Budget.spentAt = "$What"
        throw (Get-PimWorkloadPrereqBudgetMessage -Budget $Budget -What $What)
    }
}

function Wait-PimWorkloadPrereqBudget {
    # A wait that counts against the budget: one that would reach or pass it is NOT slept (THROWS); otherwise it is slept
    # in pieces of at most progressSeconds, with the progress line between them.
    param([Parameter(Mandatory)][hashtable]$Budget, [int]$Seconds, [string]$What = 'a wait')
    if ($Seconds -le 0) { return }
    Write-PimWorkloadPrereqBudgetProgress -Budget $Budget -What $What
    $left = Get-PimWorkloadPrereqBudgetLeft -Budget $Budget
    if ([double]$Seconds -ge $left) {
        $Budget.spent = $true; $Budget.spentAt = "$What ($Seconds s wait, $([int][Math]::Max(0, $left)) s left)"
        throw (Get-PimWorkloadPrereqBudgetMessage -Budget $Budget -What "$What ($Seconds s wait, $([int][Math]::Max(0, $left)) s left)")
    }
    $rest = $Seconds
    while ($rest -gt 0) {
        $piece = [int][Math]::Min($rest, [Math]::Max(1, [int]$Budget.progressSeconds))
        & $Budget.sleep $piece
        $rest -= $piece
        Write-PimWorkloadPrereqBudgetProgress -Budget $Budget -What $What
    }
}

function New-PimWorkloadPrereqBudget {
    <#
      One workload check's budget: deadline = the earlier of now + -Seconds and -RunDeadlineUtc. The shape
      $global:PIM_RestBudget / Ctx.budget take (see PIM-Rest.ps1 Get-PimRestBudget): left / check / wait scriptblocks that
      take the budget itself as their first argument. -Clock / -Sleep / -Log are seams (tests); the defaults are the real ones.
    #>
    param([Parameter(Mandatory)][string]$Workload, [int]$Seconds = 600, [Nullable[datetime]]$RunDeadlineUtc = $null,
          [scriptblock]$Clock = { [datetime]::UtcNow }, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [scriptblock]$Log = { param($line) Write-Host $line }, [int]$ProgressSeconds = 180)
    $now = [datetime](& $Clock)
    $dl = $now.AddSeconds([Math]::Max(1, $Seconds))
    if ($null -ne $RunDeadlineUtc -and [datetime]$RunDeadlineUtc -lt $dl) { $dl = [datetime]$RunDeadlineUtc }
    return @{
        workload = $Workload; startedUtc = $now; deadlineUtc = $dl; budgetSeconds = [int][Math]::Max(0, ($dl - $now).TotalSeconds)
        lastProgressUtc = $now; progressSeconds = [Math]::Max(1, $ProgressSeconds); spent = $false; spentAt = ''
        clock = $Clock; sleep = $Sleep; log = $Log
        left  = { param($B) Get-PimWorkloadPrereqBudgetLeft -Budget $B }
        check = { param($B, $What) Assert-PimWorkloadPrereqBudget -Budget $B -What $What }
        wait  = { param($B, $Seconds, $What) Wait-PimWorkloadPrereqBudget -Budget $B -Seconds $Seconds -What $What }
    }
}

function New-PimWorkloadPrereqBudgetChecks {
    # The record of a workload cut at its budget: every catalog check of it NOT CHECKED with the reason (a portal step stays
    # 'manual' -- the budget says nothing about it). Merge-PimWorkloadPrereqRecord keeps a stored DECIDED check over these.
    param([Parameter(Mandatory)][string]$Workload, [Parameter(Mandatory)][string]$Reason, [string]$By = '', [string]$CheckedUtc = '')
    $cat = Get-PimWorkloadPrereqCatalog -Workload $Workload
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($d in @($cat[@($cat.Keys)[0]].checks)) {
        $st = if ("$($d.kind)" -eq 'portal') { 'manual' } else { 'notChecked' }
        $out.Add((New-PimWorkloadPrereqCheck -Id "$($d.id)" -Status $st -Detail $Reason -By $By -CheckedUtc $CheckedUtc))
    }
    return $out.ToArray()
}

function Invoke-PimWorkloadPrereqSelfCheck {
    <#
      The self-check, every seam injected (the job handler passes the live ones; the tests pass stubs):
        -ReadStored  { }            -> the current pim.Settings 'WorkloadPrereqs' value (parsed) or $null; THROW = unreadable
        -WriteStored { param($v) }  -> write the whole value (and nothing else)
        -Audit       { param($action, $target, $before, $after) }
        -AzureRows   { }            -> the PIM-Assignments-Azure-Resources rows; THROW = unreadable (AzureRbac stays as stored)
      Returns @{ ok; whatIf; results = @{ <workload> = <merged record> }; errors = @{ <workload> = <message> }; budget = @{ <workload> = <reason> }; detail }.
      A workload whose run throws keeps its stored record (the error is reported, never recorded as a result).
      WORKLOAD-PREREQS-BUDGET-1: each workload runs under a budget (-WorkloadBudgetSeconds, the run under -RunBudgetSeconds);
      one cut at it is recorded with its checks 'notChecked: took too long (budget)' (listed in .budget) and the run goes on.
      -Clock / -Sleep / -Log are seams (tests); the defaults are the real clock, Start-Sleep and Write-Host.
    #>
    param([Parameter(Mandatory)][object]$Identity, [hashtable]$RoleMap = @{}, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf,
          [string[]]$Workloads = @(), [Parameter(Mandatory)][scriptblock]$ReadStored, [Parameter(Mandatory)][scriptblock]$WriteStored,
          [scriptblock]$Audit = { param($a, $t, $b, $f) }, [scriptblock]$AzureRows = { @() },
          [int]$WorkloadBudgetSeconds = (Get-PimWorkloadPrereqBudgetSeconds).workload, [int]$RunBudgetSeconds = (Get-PimWorkloadPrereqBudgetSeconds).run,
          [int]$ProgressSeconds = (Get-PimWorkloadPrereqBudgetSeconds).progress,
          [scriptblock]$Clock = { [datetime]::UtcNow }, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Log = { param($line) Write-Host $line })
    $want = @(if (@($Workloads | Where-Object { "$_".Trim() }).Count) { @($Workloads | Where-Object { (Get-PimWorkloadPrereqWorkloads) -contains "$_" }) } else { Get-PimWorkloadPrereqWorkloads })
    $stored = & $ReadStored
    $rowsErr = ''; $rows = @()
    try { $rows = @(& $AzureRows | Where-Object { $null -ne $_ }) } catch { $rowsErr = "$($_.Exception.Message)" }
    $ctx = New-PimWorkloadPrereqSelfCheckContext -Identity $Identity -RoleMap $RoleMap -AzureRows $rows -PowerBiGroupName (Get-PimWorkloadPrereqSelfCheckGroupName -Stored $stored)
    $ver = Get-PimWorkloadPrereqSelfCheckToolVersion
    $fresh = [ordered]@{}; $errors = [ordered]@{}; $overBudget = [ordered]@{}
    $runStart = [datetime](& $Clock); $runDeadline = $runStart.AddSeconds([Math]::Max(1, $RunBudgetSeconds))
    $at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $mkRecord = {
        param($wl, $checks)
        Get-PimWorkloadPrereqResult -Workload $wl -Checks $checks -RanUtc $NowUtc -RanBy $script:PimWorkloadPrereqSelfCheckActor -ToolVersion $ver `
            -TenantId "$($Identity.tenantId)" -EngineIdentity "$($Identity.engine.displayName) ($($Identity.engine.objectId))" -EngineObjectId "$($Identity.engine.objectId)"
    }
    foreach ($w in $want) {
        if ($w -eq 'AzureRbac' -and $rowsErr) { $errors[$w] = "the delegation rows (PIM-Assignments-Azure-Resources) could not be read: $rowsErr"; continue }
        $t0 = [datetime](& $Clock)
        if ($t0 -ge $runDeadline) {
            # The RUN's budget is spent: this workload is not started at all (recorded, logged) -- the run never overstays.
            $why = "not checked: took too long (budget) -- the run's $RunBudgetSeconds s budget was spent before $w could start"
            $overBudget[$w] = $why
            $fresh[$w] = & $mkRecord $w @(New-PimWorkloadPrereqBudgetChecks -Workload $w -Reason $why -By $script:PimWorkloadPrereqSelfCheckActor -CheckedUtc $at)
            try { & $Log "[workload-prereqs] ${w}: not started -- the run's budget ($RunBudgetSeconds s) is spent" } catch { }
            continue
        }
        $budget = New-PimWorkloadPrereqBudget -Workload $w -Seconds $WorkloadBudgetSeconds -RunDeadlineUtc $runDeadline -Clock $Clock -Sleep $Sleep -Log $Log -ProgressSeconds $ProgressSeconds
        try { & $Log "[workload-prereqs] ${w}: start (budget $($budget.budgetSeconds) s)" } catch { }
        $outcome = ''
        $prevBudget = $global:PIM_RestBudget
        $global:PIM_RestBudget = $budget; $ctx.budget = $budget
        try {
            $checks = @(Invoke-PimWorkloadPrereqRun -Workload $w -Ctx $ctx)
            if ($budget.spent) { throw (Get-PimWorkloadPrereqBudgetMessage -Budget $budget -What "$($budget.spentAt)") }
            $checks = @($checks | ForEach-Object { Copy-PimWorkloadPrereqCheck -Check $_ -Set @{ by = $script:PimWorkloadPrereqSelfCheckActor; checkedUtc = $at } })
            $fresh[$w] = & $mkRecord $w $checks
            $outcome = "$($fresh[$w].state)"
        } catch {
            $m = "$($_.Exception.Message)"
            if ($budget.spent -or (Test-PimPrereqBudgetError -Message $m)) {
                # Cut at the budget: recorded NOT CHECKED with the reason (never failed, never green), the run goes on.
                $why = if (Test-PimPrereqBudgetError -Message $m) { $m } else { Get-PimWorkloadPrereqBudgetMessage -Budget $budget -What "$($budget.spentAt)" }
                $overBudget[$w] = $why
                $fresh[$w] = & $mkRecord $w @(New-PimWorkloadPrereqBudgetChecks -Workload $w -Reason $why -By $script:PimWorkloadPrereqSelfCheckActor -CheckedUtc $at)
                $outcome = 'notChecked (took too long: budget)'
            } else { $errors[$w] = $m; $outcome = "error: $m" }
        } finally {
            $global:PIM_RestBudget = $prevBudget; $ctx.budget = $null
        }
        $secs = [int][Math]::Round(([datetime](& $Clock) - $t0).TotalSeconds)
        try { & $Log "[workload-prereqs] ${w}: end -- $outcome after $secs s" } catch { }
    }
    $res = [ordered]@{ ok = $true; whatIf = [bool]$WhatIf; results = [ordered]@{}; errors = $errors; budget = $overBudget; detail = '' }
    if (-not $fresh.Count) {
        $res.ok = $false
        $res.detail = "workload-prereqs: nothing could be checked -- $(@($errors.Keys | ForEach-Object { "${_}: $($errors[$_])" }) -join '; ')"
        return $res
    }
    if (-not $WhatIf) {
        # Re-read right before the write: a person may have pressed Confirm while the checks ran (seconds to minutes).
        $cur = & $ReadStored
        $value = $cur; $before = [ordered]@{}; $after = [ordered]@{}
        foreach ($w in @($fresh.Keys)) {
            $old = Get-PimWorkloadPrereqStoredRecord -Stored $cur -Workload $w
            $before[$w] = $(if ($old) { "$($old.state)" } else { 'notRun' })
            $m = Merge-PimWorkloadPrereqRecord -Stored $old -Fresh $fresh[$w]
            $value = Merge-PimWorkloadPrereqsSetting -Current $value -Result $m
            $res.results[$w] = $m; $after[$w] = "$($m.state)"
        }
        & $WriteStored $value
        $back = & $ReadStored
        foreach ($w in @($res.results.Keys)) {
            $b = Get-PimWorkloadPrereqStoredRecord -Stored $back -Workload $w
            $bRan = ConvertTo-PimWorkloadPrereqUtcText -Value (Get-PimWorkloadPrereqRecordField -Object $b -Name 'ranUtc')
            if (-not $b -or "$($b.state)" -ne "$($res.results[$w].state)" -or $bRan -ne "$($res.results[$w].ranUtc)") {
                throw "[workload-prereqs] read-back FAILED: pim.Settings WorkloadPrereqs.$w is '$($b.state)' @ '$bRan', expected '$($res.results[$w].state)' @ '$($res.results[$w].ranUtc)'"
            }
        }
        try { & $Audit 'settings.workloadprereqs.selfcheck' 'WorkloadPrereqs' $before $after } catch { Write-Warning "[workload-prereqs] the audit event could not be written: $($_.Exception.Message)" }
    } else {
        foreach ($w in @($fresh.Keys)) { $res.results[$w] = Merge-PimWorkloadPrereqRecord -Stored (Get-PimWorkloadPrereqStoredRecord -Stored $stored -Workload $w) -Fresh $fresh[$w] }
    }
    $parts = @($res.results.Keys | ForEach-Object { "$_=$($res.results[$_].state)" })
    $errTxt = if ($errors.Count) { " | not checked: $(@($errors.Keys | ForEach-Object { "${_} ($($errors[$_]))" }) -join '; ')" } else { '' }
    # WORKLOAD-PREREQS-BUDGET-1: a workload cut at its budget is named as such (its record says notChecked with the reason).
    $budTxt = if ($overBudget.Count) { " | not checked, took too long (budget): $(@($overBudget.Keys) -join ', ')" } else { '' }
    $res.detail = "workload-prereqs: $($parts -join ', ') (checked as $($Identity.engine.displayName))$errTxt$budTxt$(if ($WhatIf) { ' (what-if: nothing written)' })"
    # Every workload cut at the budget (or failed) and none checked = the run did not check anything: not ok (the job fails,
    # visibly) -- the budget records are still written so the page says why.
    if (($fresh.Count - $overBudget.Count) -le 0) { $res.ok = $false }
    return $res
}

function Invoke-PimWorkloadPrereqSelfCheckJob {
    <#
      The scheduler handler for 'workload-prereqs' (registered by tools\pim-scheduler\Start-PimScheduler.ps1; the Manager
      only QUEUES it -- "Check again" is Run now on this job). Live seams: the tick's own identity (managed identity or the
      engine SPN), the SQL settings store, pim.AuditEvents. A store that cannot be read or written FAILS the run.
    #>
    param([object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf)
    if (-not (Import-PimWorkloadPrereqRunner)) { throw '[workload-prereqs] the prerequisite runner (tools\setup\_PimWorkloadPrereqRunner.ps1) is not in this image -- nothing was checked' }
    $cs = "$($global:PIM_SqlConnectionString)".Trim()
    $read = if ($cs -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { { $v = Get-PimSqlSetting -ConnectionString $global:PIM_SqlConnectionString -Name 'WorkloadPrereqs'; if ($v -is [string] -and "$v".Trim()) { $v = $v | ConvertFrom-Json }; $v } }
            elseif (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { { $v = Get-PimSetting -Name 'WorkloadPrereqs'; if ($v -is [string] -and "$v".Trim()) { $v = $v | ConvertFrom-Json }; $v } }
            else { $null }
    if (-not $read) { throw '[workload-prereqs] no settings store is wired in this process -- nothing was checked' }
    $write = if ($cs -and (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) { { param($v) Set-PimSqlSetting -ConnectionString $global:PIM_SqlConnectionString -Name 'WorkloadPrereqs' -ValueJson (ConvertTo-Json -InputObject $v -Depth 12 -Compress) } }
             else { { param($v) Set-PimSetting -Name 'WorkloadPrereqs' -Value $v } }
    $audit = {
        param($a, $t, $b, $f)
        if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) { Write-PimAuditEvent -Action $a -Target $t -Before $b -After $f -Actor 'job:workload-prereqs' }
        elseif ("$($global:PIM_SqlConnectionString)".Trim() -and (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue)) { Write-PimSqlAuditEvent -ConnectionString $global:PIM_SqlConnectionString -Actor 'job:workload-prereqs' -Action $a -Target $t -Before $b -After $f }
    }
    $rowsFn = {
        if ($global:PIM_DesiredResolved -is [hashtable]) { [void]$global:PIM_DesiredResolved.Remove('PIM-Assignments-Azure-Resources') }
        $got = @()
        if (Get-Command Get-PimDesiredRows -ErrorAction SilentlyContinue) { $got = @(Get-PimDesiredRows -Entity 'PIM-Assignments-Azure-Resources' | Where-Object { $null -ne $_ }) }
        elseif ("$($global:PIM_SqlConnectionString)".Trim() -and (Get-Command Get-PimSqlRows -ErrorAction SilentlyContinue)) { $got = @(Get-PimSqlRows -ConnectionString $global:PIM_SqlConnectionString -Entity 'PIM-Assignments-Azure-Resources') }
        else { throw 'no delegation store is wired in this process' }
        if ($global:PIM_DesiredResolved -is [hashtable] -and $global:PIM_DesiredResolved.ContainsKey('PIM-Assignments-Azure-Resources') -and -not $global:PIM_DesiredResolved['PIM-Assignments-Azure-Resources']) { throw 'the store read did not resolve' }
        $got
    }
    # WORKLOAD-PREREQS-BUDGET-1: reading who the engine is (one token + one Graph read) runs under a budget too (5 min) --
    # a throttled read there must not hold the job either. Over it = the job fails with the reason (nothing was checked).
    $prevB = $global:PIM_RestBudget
    $global:PIM_RestBudget = New-PimWorkloadPrereqBudget -Workload 'engine identity' -Seconds 300
    try { $id = Get-PimWorkloadPrereqSelfCheckIdentity } finally { $global:PIM_RestBudget = $prevB }
    $map = @{}; $m = Get-PimWorkloadPrereqRoleMapFromSource; foreach ($k in $m.Keys) { $map[$k] = $m[$k] }
    $r = Invoke-PimWorkloadPrereqSelfCheck -Identity $id -RoleMap $map -NowUtc $NowUtc -WhatIf:$WhatIf -ReadStored $read -WriteStored $write -Audit $audit -AzureRows $rowsFn
    if (-not $r.ok) { throw "[workload-prereqs] $($r.detail)" }
    return [pscustomobject]@{ ran = $true; whatIf = [bool]$WhatIf; detail = "$($r.detail)" }
}
