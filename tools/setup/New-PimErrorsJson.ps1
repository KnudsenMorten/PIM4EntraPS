<#
.SYNOPSIS
    PIM 100.167 / framework 8.16 UPLINK-CAUSES -- PIM's ERROR CATALOGUE for Invardia: errors.json (one
    entry per stable code pim-<area>-<nnnn>) + SHA256SUMS.txt, built from the product's own failure catalog
    (engine/_shared/PIM-FailureCatalog.ps1: Get-PimFailureCodeTable, the rules' title / cause / remedy, the customer-ready
    solutions). Handed over per release to C:\ProgramData\Invardia\handover\errors\pim-manager\<version>\ (the release step
    copies it there; this script writes only where -OutDir says). Invardia renders a page per code at
    https://invardia.com/docs/pim-manager/errors/<code>, its support agent answers from it, and alerts group by code.

.DESCRIPTION
    The shape is SecurityInsight's (the first catalogue, 2026-10-15): [ { code, title, causeClass, appliesTo { capabilities,
    licences }, customerText, internalNote, whoActs, priority, opensTicket, action, fixedIn, waitForFix, steps [ { who, text }
    | { who, script, params } ], lesson, since } ].
      customerText / steps  CUSTOMER words only -- checked by Test-PimErrorTextCustomerSafe (no GUID, no script or function
                            name, no table name, no internal or customer handle, no class id in brackets, no foreign URL,
                            no mail address); one unsafe text = nothing is written, exit 1.
      internalNote          the class id, its cause and remedy as the engine knows them -- INTERNAL (support, owner).
    Deterministic: the same catalog gives the same bytes (LF line ends, UTF-8 without BOM), so the checksum is stable.

.EXAMPLE
    pwsh -NoProfile -File tools\setup\New-PimErrorsJson.ps1 -OutDir C:\temp\errors\2.4.638
#>
[CmdletBinding()]
param(
    [string]$OutDir = '',
    # the version that carries this catalogue; default: the solution's VERSION file
    [string]$Version = ''
)
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$script:PimErrSol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command Get-PimFailureCodeTable -ErrorAction SilentlyContinue)) { . (Join-Path $script:PimErrSol 'engine\_shared\PIM-FailureCatalog.ps1') }

function Test-PimErrorTextCustomerSafe {
    <#
      PURE. Is a text safe to show a customer? @{ ok; reasons[] }. Refused: a GUID, a script file (.ps1), a PIM function
      (Verb-Pim...), a store table (pim.Settings / pim.Rows / dbo.), a class id in brackets ([SOME-CLASS]), a mail address,
      a URL that is not invardia.com, an internal handle. PIM-local on purpose (never widen the shared
      TOOLS/Test-PublicDocSanitization.ps1 for one solution).
      A script name IS allowed when it is a CUSTOMER-RUN script (-AllowedScripts: the files of tools/setup, published at
      https://invardia.com/support/pim/<Script>.ps1 -- the customer runs it); any other .ps1 name is internal.
    #>
    param([AllowNull()][string]$Text, [string[]]$AllowedScripts = @())
    $t = "$Text"; $why = New-Object System.Collections.Generic.List[string]
    if ($t -match '(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b') { $why.Add('a GUID') }
    $okScripts = @{}; foreach ($s in @($AllowedScripts)) { if ("$s".Trim()) { $okScripts["$s".Trim().ToLowerInvariant()] = $true } }
    foreach ($m in [regex]::Matches($t, '(?i)[A-Za-z0-9_.-]+\.ps1\b')) {
        $nm = ($m.Value -split '[/\\]')[-1].ToLowerInvariant()
        if (-not $okScripts.ContainsKey($nm)) { $why.Add("a script file name that is not a customer-run script ($($m.Value))") }
    }
    # a function name -- not the customer-run SCRIPT of the same spelling (Set-PimSqlTier.ps1 is judged by the rule above)
    if ($t -match '\b(Get|Set|Invoke|New|Remove|Approve|Update|Test|Add|Start|Stop|Grant)-Pim[A-Za-z]+\b(?!\.ps1)') { $why.Add('a PIM function name') }
    if ($t -match '(?i)\bpim\.(Settings|Rows|vw_\w+)\b|\bdbo\.') { $why.Add('a store table name') }
    if ($t -match '\[[A-Z][A-Z0-9]*(-[A-Z0-9]+)+\]') { $why.Add('a class id in brackets') }
    if ($t -match '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}') { $why.Add('a mail address') }
    foreach ($m in [regex]::Matches($t, '(?i)https?://[^\s)]+')) { if ($m.Value -notmatch '(?i)^https://(portal\.)?invardia\.com(/|$)') { $why.Add("a URL ($($m.Value))") } }
    # DOC-18: internal handles, customer and person names come from the internal denylist -- no name is written in this
    # file (it ships); Test-PimSourceSanitization scans the whole shipped tree for them, this file included
    foreach ($rx in @(Get-PimErrorPrivateNamePatterns)) { if ([regex]::IsMatch($t, $rx)) { $why.Add('an internal handle'); break } }
    return [pscustomobject]@{ ok = ($why.Count -eq 0); reasons = @($why.ToArray()) }
}

function Get-PimErrorPrivateNamePatterns {
    <#
      DOC-18: the private names (internal/REAL-IDENTIFIERS.md denylist: `word:` any case, `case:` exact case, `value:` a
      substring) as regexes, read once. FAILS CLOSED: without the list no text is judged safe, so nothing is written.
    #>
    if ($script:PimErrPrivateNames) { return $script:PimErrPrivateNames }
    $p = Join-Path "$script:PimErrSol" 'internal\REAL-IDENTIFIERS.md'
    if (-not "$script:PimErrSol" -or -not (Test-Path -LiteralPath $p)) { throw "cannot judge the error texts without the private name list (internal\REAL-IDENTIFIERS.md not found: $p)" }
    $out = New-Object System.Collections.Generic.List[string]
    $in = $false
    foreach ($line in [IO.File]::ReadAllLines($p)) {
        if ($line -match '^##\s*DENYLIST-BEGIN') { $in = $true; continue }
        if ($line -match '^##\s*DENYLIST-END') { $in = $false; continue }
        if (-not $in) { continue }
        $m = [regex]::Match($line, '^\s*(?<k>word|case|value):\s*(?<v>[^#]+?)\s*(?:#.*)?$')
        if (-not $m.Success) { continue }
        $k = $m.Groups['k'].Value; $v = $m.Groups['v'].Value.Trim().Trim('"', "'")
        if ($k -ne 'value' -and $v -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') { continue }
        $out.Add($(switch ($k) {
            'word'  { '(?i)(?<![A-Za-z0-9])' + [regex]::Escape($v) + '(?![A-Za-z0-9])' }
            'case'  { '(?<![A-Za-z0-9])' + [regex]::Escape($v) + '(?![A-Za-z0-9])' }
            default { '(?i)' + [regex]::Escape($v) }
        }))
    }
    if (-not $out.Count) { throw "cannot judge the error texts: the private name list ($p) has no entries" }
    $script:PimErrPrivateNames = @($out.ToArray())
    return $script:PimErrPrivateNames
}

function Get-PimErrorCustomerScripts {
    <# The customer-run scripts (the top-level .ps1 files of tools/setup and tools/pim-hybrid-worker -- not the _helpers), names only. #>
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($sub in 'tools\setup', 'tools\pim-hybrid-worker') {
        $d = Join-Path $script:PimErrSol $sub
        if (Test-Path -LiteralPath $d) { foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter '*.ps1' -File | Where-Object { $_.Name -notlike '_*' })) { $out.Add($f.Name) } }
    }
    return @($out.ToArray())
}

function Get-PimErrorCodeArea {
    <# PURE. pim-<area>-<nnnn> -> area. #>
    param([string]$Code)
    if ("$Code" -match '^pim-([a-z]+)-[0-9]{4}$') { return $Matches[1] }
    return ''
}

# Get-PimErrorDefaultText + Get-PimFailureCustomerText live in engine/_shared/PIM-FailureCatalog.ps1 (PIM 100.167, lane G):
# the customer alert mail says the same sentence as errors.json, from ONE source.

function New-PimErrorsCatalogue {
    <#
      PURE (reads the loaded catalog only). The errors.json entries, in the order of Get-PimFailureCodeTable.
    #>
    param([string]$Version = '')
    $rules = @{}; foreach ($r in $script:PimFailureRules) { $rules["$($r.code)"] = $r }
    $sol = Get-PimFailureSolutionCatalog
    $capsByArea = @{ az = @('azureRbac'); def = @('defenderXdr'); pbi = @('powerBi'); ad = @('hybridAd'); tap = @('tapPolicy'); entra = @('entraP2Pim'); grp = @('entraP2Pim') }
    $titleOf = @{ 'CONVERGENCE' = 'A committed change is not in place in the tenant'; 'UNCLASSIFIED' = 'An engine problem PIM Manager has not classified yet'
                  'RUN-STALLED' = 'A run has made no progress for a while, or runs far longer than usual'
                  'WEB-IDENTITY-EXCESS' = 'The web app identity holds a right outside its approved set'
                  'SQL-SUPPORT-OWNER' = 'Support database access holds standing full rights'
                  'SQL-SUPPORT-OWNER-PROOF' = 'Standing support database rights stay: a check is not in place'
                  'SQL-SUPPORT-OWNER-FAILED' = 'Removing the standing support database rights did not complete'
                  'SQL-SUPPORT-OWNER-REMOVED' = 'Standing support database rights removed'
                  'AA-SOURCE-STALE' = 'Part of the active-assignments view not read for a week'
                  'DRIFT-SOURCE-STALE' = 'Part of the drift view not read for a week'
                  'COVERAGE-SOURCE-STALE' = 'Part of the coverage view not read for a week'
                  'COVERAGE-RIGHT-MISSING' = 'The engine lacks a right to read part of the coverage view'
                  'UPDATE-RUN-HUNG-STOPPED' = 'A hung job run was stopped so the update could go ahead'
                  'UPDATE-RUN-HUNG-STOP-FAILED' = 'A hung job run could not be stopped; the update waits'
                  'UPDATE-RUN-NEVER-STARTED' = 'A job run the platform never started was stopped'
                  'FORCE-CANCELLED' = 'A forced update stopped a job run so the new version could start'
                  'UPDATE-SELF-STAMP-DEFERRED' = 'The update job could not move itself to the new version yet'
                  'UPDATE-SETTINGS-COPY-FAILED' = 'The settings of the update job could not be copied to the database'
                  'MAIL-SETTINGS-UNREAD' = 'A mail was not sent: the mail settings could not be read'
                  'UPDATE-ACCESS-COPY-FAILED' = 'The list of who may use PIM Manager could not be copied completely'
                  'UPDATE-ACCESS-REFUSAL-MISSING' = 'A database setting of PIM Manager must be put back'
                  'UPDATE-ACCESS-REFUSAL-UNREAD' = 'A database setting of PIM Manager could not be checked'
                  'UPDATE-DATABASE-STEP-PENDING' = 'A step of the database upkeep of PIM Manager is not finished'
                  'WEB-LICENCE-CHECK-NOT-LOADED' = 'PIM Manager could not check the licence because a part of it did not load'
                  # 3.1.93 RUN-REPORT-CATALOGUE-CODE-1: the fallback code of a failed job run per job kind
                  'JOB-FAILED-ENGINE' = 'An engine job failed for a reason not classified yet'
                  'JOB-FAILED-HYBRID-AD' = 'A hybrid worker job failed for a reason not classified yet'
                  'JOB-FAILED-REPORTS' = 'A report or check job failed for a reason not classified yet'
                  'JOB-FAILED-UPDATES' = 'An update or licence job failed for a reason not classified yet'
                  'JOB-FAILED-MAINTENANCE' = 'A maintenance job failed for a reason not classified yet' }
    # 3.1.54: the internal note of the register-once run report's own classes (no engine rule carries a cause / remedy)
    $noteOf = @{
        'WEB-IDENTITY-EXCESS' = ' The updater''s least-privilege trim found a right of the internet-facing web identity outside its approved set that the updater may not remove itself. One fix request per item (FailedStep = the item); support removes it through the Support app; the update run lists it.'
        'SQL-SUPPORT-OWNER' = ' SECAUDIT-1a 4a: the Support app''s database user holds db_owner with no open support grant. The updater may not change db_owner membership; the database job removes it once both proofs hold.'
        'SQL-SUPPORT-OWNER-PROOF' = ' SECAUDIT-1a 4a: the legacy standing db_owner stays because a proof precondition is missing (FailedStep part p1 = the read-only user is not in pim_support_read, module = time-limited support access not set up, consent = the recorded support consent not set up). Asked again after 24 h.'
        'SQL-SUPPORT-OWNER-FAILED' = ' SECAUDIT-1a 4a: the database job''s removal of the legacy standing db_owner did not complete (failed proof, refused, or restore pending); what was removed is put back and read back. The update run lists why.'
        'SQL-SUPPORT-OWNER-REMOVED' = ' SECAUDIT-1a 4a: a NOTE, not a failure -- legacy standing db_owner removed and a JIT add + take-back proved, read back. Sent once (pim.Settings SupportLegacyOwnerNotes); no ticket.'
        'AA-SOURCE-STALE' = ' TRUST-1 point 8: a surface of the active-assignments snapshot was not read for more than 7 days (FailedStep = the part). One fix request per part and since-date; its last findings stay listed with their date.'
        'DRIFT-SOURCE-STALE' = ' TRUST-1 point 8: a scope of the drift snapshot was not read for more than 7 days (FailedStep = the scope). One fix request per part and since-date.'
        'COVERAGE-SOURCE-STALE' = ' TRUST-1 point 8: a workload of the coverage job was not read for more than 7 days (FailedStep = the workload). One fix request per part and since-date.'
        'COVERAGE-RIGHT-MISSING' = ' RIGHTS-LIVE-1 (round 6 F9): an APPROVED right of a coverage source was refused (HTTP 401 / 403) on a source never read before, its feature on (Power BI without Fabric Administrator; Azure Reader). ONE fix request per workload, no since-date.'
        'UPDATE-RUN-HUNG-STOPPED' = ' ROLL-HUNG-1: the updater''s schema quiesce found a job execution Running more than 10x its usual length AND at least 120 min with NO log line since its start; it stopped that one execution, read back Stopped and rolled. ONE fix request per execution (FailedStep = <job>.<execution>, since = its start); the run is recorded in UpdateState hungStops. Find out why the run hung.'
        'UPDATE-RUN-NEVER-STARTED' = ' STUCK-RUN-TELEMETRY-1 (3.1.74): the updater''s 15-minute run found a job execution Running at least 10 min whose Container Apps system log has its scheduling line (AssigningReplica) but no container created or started (a pulled image alone is not a start) and no console line -- the platform never started it, so no PIM code ran. The updater stopped that one execution and read back Stopped. ONE fix request per execution (FailedStep ends .notstarted); recorded in UpdateState hungStops (kind never-started). A platform fault, not PIM code: watch for a repeat on the same install.'
        'FORCE-CANCELLED' = ' UPLINK-CAUSES / UPDATE-NOW point 7 (3.1.88): a FORCED update (update now with force) stopped this run so the new version could start. Reported as a warning with ErrorClass force-cancelled, never a failure: no alert, ticket or fix request. Invardia believes it only with a force order of the last 24 h (else force-cancelled-unproven). The updater records the stopped executions (pim.Settings ForceCancelledRuns, 24 h); the scheduler closes their run records with this cause.'
        'UPDATE-SELF-STAMP-DEFERRED' = ' DEPLOY-3 (3.1.93, Invardia 2026-12-14): the update completed and the install is healthy, but the updater''s LAST step -- setting its own job image for its next execution -- did not land (the PATCH failed after the bounded wait, or the read-back named another image). The job keeps its previous image and re-stamps on its next run; the run outcome stays ok. One warning per run (FailedStep self.<version>); two runs in a row with this code = the updater is stuck on the old image: check the job''s ARM write rights / a provisioning lock.'
        'UPDATE-SETTINGS-COPY-FAILED' = ' DATA-PIM-011 (3.1.109): the updater''s copy of its own settings (hold, window, nightly time and days, update now, step switches) to pim.Setting failed: the database or the update job could not be read, a write failed, or a value is not usable. The update is not affected -- the job''s own values decide. One warning a day (FailedStep settings-copy); the update run lists why.'
        'UPDATE-ACCESS-COPY-FAILED' = ' ACCESS-COPY-WARN-REPORT-1 (3.1.109): the updater''s copy of Manager access into pim.AccessGrant (step 0-ag: before the roll, on a run that rolls nothing, in the converge) did not complete with zero differences. One warning a day (FailedStep access-copy; access-copy.over-a-day = never complete for more than a day). Until the first complete copy the Manager uses the earlier access list (only a Manager older than 3.1.109 is held back); after it the table decides. No later version is held. The update run lists why.'
        'UPDATE-ACCESS-REFUSAL-MISSING' = ' ACCESS-ROLL-STUCK-1 (3.1.109): the updater found a database setting that must be put back. No customer action. The update goes on; the updater starts the database job, which puts it back (three starts per release at once, then one a day), and every later run checks again. One warning a day while it lasts, with one item for the fix request; what was found is in that report only. Still there the next day = run the database job through the Support app and check again.'
        'UPDATE-ACCESS-REFUSAL-UNREAD' = ' ACCESS-ROLL-STUCK-1 (3.1.109): the updater could not check one of its database settings. The update goes on and every later run checks again. One warning a day while it lasts; from the third update run in a row it carries one item for the fix request. The update run says why.'
        'UPDATE-DATABASE-STEP-PENDING' = ' SCHEMA-OWNER-1 (3.1.109): a step the database job makes was still open in three update runs in a row, or the updater found a protection of PIM''s own tables that is not as PIM made it (reported from the first run on). No customer action. The update goes on; the updater starts the database job for an open step (three starts per release at once, then one a day), which tries it again or says in its log why not. One warning a day while it lasts, with one item for the fix request; what is open is in that report only.'
        'WEB-LICENCE-CHECK-NOT-LOADED' = ' R9-10 (3.1.111): the licence library was not loaded in the running Manager, so no licence could be checked. Every Pro feature answers HTTP 500 with this code and the audit trail says license.fault; the Manager''s log names what did not load. It is never a missing licence. A restart loads it again; if it comes back, the image is damaged: update or roll back.'
        'MAIL-SETTINGS-UNREAD' = ' DATA-PIM-011 (3.1.109): a real send was refused because a store is configured and this process never read its settings (mode, sender and kill switch unknown = no send). One warning per mail type and day (FailedStep mail.<type>), registered as soon as the database answers in the same process. The mail is not sent again by itself: check if the customer missed something.'
        'JOB-FAILED-ENGINE' = ' RUN-REPORT-CATALOGUE-CODE-1 (3.1.93): a FAILED run of an engine job (Jobs page group Engine: engine-delta / engine-full / queue-apply / msp-pull / rfa-sync ...) whose text names no catalogue class -- the run report''s Code instead of pim-gen-0001 (its ErrorClass stays unclassified). Give the failure its own class from the text.'
        'JOB-FAILED-HYBRID-AD' = ' RUN-REPORT-CATALOGUE-CODE-1 (3.1.93): a FAILED run of a hybrid worker job (hybrid-ad-*) whose text names no catalogue class -- the run report''s Code instead of pim-gen-0001. Give the failure its own class from the text.'
        'JOB-FAILED-REPORTS' = ' RUN-REPORT-CATALOGUE-CODE-1 (3.1.93): a FAILED run of a report / check job (Jobs page group Reports: workload-prereqs, coverage, trust-check, reminders ...) whose text names no catalogue class -- the run report''s Code instead of pim-gen-0001 (Invardia task e2b96a6a: workload-prereqs sent code "-"). Give the failure its own class from the text.'
        'JOB-FAILED-UPDATES' = ' RUN-REPORT-CATALOGUE-CODE-1 (3.1.93): a FAILED run of an update / licence / telemetry job (Jobs page group Updates, and the updater''s own run pim-update) whose text names no catalogue class -- the run report''s Code instead of pim-gen-0001. Give the failure its own class from the text.'
        'JOB-FAILED-MAINTENANCE' = ' RUN-REPORT-CATALOGUE-CODE-1 (3.1.93): a FAILED run of any other scheduler job (Jobs page group Maintenance -- also the group of a job type not listed yet) whose text names no catalogue class -- the run report''s Code instead of pim-gen-0001. Give the failure its own class from the text.'
        'UPDATE-RUN-HUNG-STOP-FAILED' = ' ROLL-HUNG-1: the same hung execution, but the stop call failed or the read-back was not Stopped (e.g. a 403 on Microsoft.App/jobs/stop/action). Nothing rolled; the quiesce keeps holding and the 15-minute retry tries again. ONE fix request per execution (FailedStep ends .held); recorded in UpdateState hungStops. Stop it through the Support app (stop-job-execution) and check the updater''s rights.'
    }
    $genericTitle = @{ 'customer-config' = 'A row or setting cannot be applied as written'; 'target-missing' = 'A row names something that does not exist in the tenant'
        'replication-delay' = 'An object is not visible at Microsoft yet'; 'throttled' = 'Microsoft asked PIM Manager to slow down'; 'upstream-error' = 'A Microsoft service error'
        'held-for-approval' = 'A large change is held for approval'; 'not-converged' = 'A committed change is not in place in the tenant'; 'permission' = 'A permission is missing'
        'platform-timeout' = 'A run was stopped before it finished'; 'too-large' = 'The engine job needs more resources'; 'missing-licence' = 'The tenant lacks the Microsoft service a step needs'
        'no-data-source' = 'The tenant lacks the data a step reads'; 'settings-unreachable' = 'A run result could not be saved in the store'
        'force-cancelled' = 'A run was stopped before it finished'; 'platform-5xx' = 'A Microsoft service error' }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($row in @(Get-PimFailureCodeTable)) {
        $info = if ("$($row.class)" -like 'GENERIC:*') { Get-PimFailureCodeInfo -Class '' -CauseClass "$($row.causeClass)" } else { Get-PimFailureCodeInfo -Class "$($row.class)" }
        $rule = $rules["$($row.class)"]
        $title = if ($rule) { "$($rule.title)" } elseif ($titleOf.ContainsKey("$($row.class)")) { $titleOf["$($row.class)"] } elseif ($genericTitle.ContainsKey("$($row.causeClass)")) { $genericTitle["$($row.causeClass)"] } else { "$($row.class)" }
        $def = Get-PimErrorDefaultText -CauseClass "$($row.causeClass)" -WhoActs "$($row.whoActs)"
        $ct = if ("$($row.class)" -like 'GENERIC:*') { Get-PimFailureCustomerText -Class '' -CauseClass "$($row.causeClass)" } else { Get-PimFailureCustomerText -Class "$($row.class)" }
        $customer = "$($ct.customerText)"; $steps = New-Object System.Collections.Generic.List[object]
        if ($sol.ContainsKey("$($row.class)")) {
            $s = $sol["$($row.class)"]
            foreach ($st in @($s.steps)) { if ("$st".Trim()) { $steps.Add([ordered]@{ who = 'customer'; text = "$st".Trim() }) } }
            if ("$($s.after)".Trim()) { $steps.Add([ordered]@{ who = 'nobody'; text = "$($s.after)".Trim() }) }
        } else {
            $own = Get-PimFailureClassOwnText -Class "$($row.class)"
            $stepText = if ($own) { "$($own[1])" } else { "$($def[1])" }
            $steps.Add([ordered]@{ who = $(if ("$($row.whoActs)" -eq 'customer') { 'customer' } elseif ("$($row.whoActs)" -in @('support', 'product')) { 'support' } else { 'nobody' }); text = $stepText })
        }
        $note = "Class $($row.class)."
        if ($rule) { $note += " Cause: $("$($rule.cause)".Trim()) Remedy: $("$($rule.remedy)".Trim())" }
        elseif ($noteOf.ContainsKey("$($row.class)")) { $note += $noteOf["$($row.class)"] }
        elseif ("$($row.class)" -eq 'RUN-STALLED') { $note += ' STALL-1 (framework 8.18): the engine found a live run with no progress mark for 60 min, or running longer than max(2 x the median of its job''s last 10 successful runs, 10 min). ONE warning run report per stall (FailedStep = the area it works on; the text names the trigger and the minutes). PIM never stops it (100.166 (c)); the ticket resolves on the next OK run of the same job + step.' }
        elseif ("$($row.class)" -eq 'CONVERGENCE') { $note += ' The convergence check (pim-verify-convergence) found definitions in the Manager that are not in the tenant past the grace window; the engine item failures name the cause per item.' }
        elseif ("$($row.class)" -eq 'UNCLASSIFIED') { $note += ' No catalog rule matched the error text: give it its own class and code (framework 8.16: a failure without a cause is a PIM defect).' }
        else { $note += " The generic code of cause class $($row.causeClass): a failure of this kind that has no own code yet." }
        if ($note.Length -gt 1200) { $note = $note.Substring(0, 1197) + '...' }
        $area = Get-PimErrorCodeArea "$($row.code)"
        $prio = switch ("$($row.whoActs)") { 'product' { 'P2' } 'support' { 'P2' } 'customer' { 'P3' } default { 'P4' } }
        $fixedIn = if ("$($row.fixedIn)".Trim()) { "$($row.fixedIn)".Trim() } else { $null }
        $out.Add([ordered]@{
            code = "$($row.code)"; title = $title; causeClass = "$($row.causeClass)"
            appliesTo = [ordered]@{ capabilities = @($(if ($capsByArea.ContainsKey($area)) { $capsByArea[$area] } else { @() })); licences = @() }
            customerText = $customer; internalNote = $note; whoActs = "$($row.whoActs)"; priority = $prio
            opensTicket = [bool]("$($row.whoActs)" -in @('support', 'product')); action = "$($info.action)"
            fixedIn = $fixedIn; waitForFix = [bool]($info.action -eq 'fixed-in'); steps = @($steps.ToArray()); lesson = $null
            since = $(if ("$($row.since)".Trim()) { "$($row.since)".Trim() } else { "$Version" })
            # ERROR-GENERIC-FLAG (framework 8.16 UPLINK-CAUSES, 2026-12-05): a GENERIC code (pim-gen-*: the catch-all
            # UNCLASSIFIED and the one per cause class) says so, so Invardia splits its fix requests by job + step +
            # normalised text instead of grouping unrelated failures under one code. Every own code: false.
            generic = [bool]("$($row.code)" -like 'pim-gen-*')
        })
    }
    return @($out.ToArray())
}

function Test-PimErrorsCatalogueSafe {
    <# PURE. Every customerText and every step text of the entries -> @{ ok; problems[] } ("<code> customerText: a GUID"). #>
    param([object[]]$Entries, [AllowNull()][string[]]$AllowedScripts = $null)
    if ($null -eq $AllowedScripts) { $AllowedScripts = @(Get-PimErrorCustomerScripts) }
    $p = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($Entries)) {
        $r = Test-PimErrorTextCustomerSafe -Text "$($e.customerText)" -AllowedScripts $AllowedScripts
        foreach ($x in $r.reasons) { $p.Add("$($e.code) customerText: $x") }
        foreach ($s in @($e.steps)) { $r2 = Test-PimErrorTextCustomerSafe -Text "$($s.text)" -AllowedScripts $AllowedScripts; foreach ($x in $r2.reasons) { $p.Add("$($e.code) step: $x") } }
    }
    return [pscustomobject]@{ ok = ($p.Count -eq 0); problems = @($p.ToArray()) }
}

function Write-PimErrorsJson {
    <# Writes errors.json + SHA256SUMS.txt into -OutDir (LF, UTF-8 without BOM). Refuses (throws) on an unsafe customer text. #>
    param([Parameter(Mandatory)][string]$OutDir, [string]$Version = '')
    $entries = @(New-PimErrorsCatalogue -Version $Version)
    $safe = Test-PimErrorsCatalogueSafe -Entries $entries
    if (-not $safe.ok) { throw ("errors.json NOT written -- customer text is not safe: " + (@($safe.problems) -join '; ')) }
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $json = (ConvertTo-Json -InputObject @($entries) -Depth 10) -replace "`r`n", "`n"
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $path = Join-Path $OutDir 'errors.json'
    [IO.File]::WriteAllText($path, $json + "`n", $utf8)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = -join ($sha.ComputeHash([IO.File]::ReadAllBytes($path)) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
    [IO.File]::WriteAllText((Join-Path $OutDir 'SHA256SUMS.txt'), "$hash *errors.json`n", $utf8)
    return [pscustomobject]@{ path = $path; count = $entries.Count; sha256 = $hash }
}

if ("$OutDir".Trim()) {
    $v = "$Version".Trim()
    if (-not $v) { $vf = Join-Path $script:PimErrSol 'VERSION'; if (Test-Path -LiteralPath $vf) { $v = "$(Get-Content -Raw -LiteralPath $vf)".Trim() } }
    try { $w = Write-PimErrorsJson -OutDir $OutDir -Version $v }
    catch { Write-Host "[errors.json] $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
    Write-Host ("[errors.json] {0} codes -> {1} (sha256 {2})" -f $w.count, $w.path, $w.sha256) -ForegroundColor Green
}
