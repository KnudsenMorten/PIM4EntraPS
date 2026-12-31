<#
.SYNOPSIS
  SECAUDIT-1a 4c (framework) / WEBAPP-ONDEMAND-1 point 3 (3.1.84) -- the UPDATER is an independent sweeper of ended
  time-limited support grants, on EVERY run (the 15-minute check too), so an ended grant stands at most ~15 minutes now
  that the web app no longer sweeps (it may sleep: on demand).

.DESCRIPTION
  The SAME sweep every other sweeper runs (the grant job, the uplink job -- Invoke-PimSupportJitSweep in PIM-SupportJit.ps1):
  ONE call of the SIGNED procedure [pimsupport].[usp_SupportRevoke] @Mode = 'expired'. The role changes and the session ends
  are made by the procedure's in-database signer; the caller needs EXECUTE on the procedure only. The updater's OWN contained
  user holds exactly that through its role pim_updater (UPDATER-REVOKE-GRANT-IN-SETUP-1, 3.1.97, owner decision 4d0824ec): the
  support SQL grants it (PIM-SupportJit.ps1 Get-PimSupportJitExecuteGrants), and the refresh brings it to every existing install.
  NO right is added here. An install whose updater user cannot EXECUTE it is REPORTED, never built around.
  A SMALL COPY of the call + answer parsing (the same small-copy pattern the updater's other support reads use): the updater's load closure
  carries NO security SQL (Test-PimSqlAccess L2) -- PIM-SupportJit.ps1, which holds the install batches, is never loaded here.
  The answer is the procedure's ONE JSON scalar { found; revoked[]; failed[]; open[]; sessionsEnded; sessionsChecked;
  sessionsNotEnded; sessionError } (PIM-SupportJit.ps1 Get-PimSupportJitProcedureText).
  NEVER throws, never fails the update. Silent when nothing ended and nothing is wrong (the quick check stays one line).
  A problem is REPORTED ONCE: said when it first appears or changes (pim.Settings 'UpdaterSupportSweepProblem'), not on
  every 15-minute check; cleared (and said) when a later sweep is clean. Every revoke (and failed revoke) is audited.
  ASCII; PS 5.1 + 7; no modules.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimUpdaterSupportSweepSettingName { <# PURE. LITERAL. The last reported problem (reported once). #> return 'UpdaterSupportSweepProblem' }
function Get-PimUpdaterSupportSweepSql { <# PURE. LITERAL. The one statement: EXEC of the signed revoke procedure (no security statement). #> return "EXEC [pimsupport].[usp_SupportRevoke] @Mode = N'expired', @Source = N'updater';" }
function Test-PimUpdaterSupportSweepNotInstalled {
    <# PURE. The procedure (or its schema) is missing: the support-session step was never run on this install -- nothing to sweep. #>
    param([AllowNull()][string]$Message)
    return [bool]("$Message" -match '(?i)Could not find stored procedure|Msg 2812|Invalid object name .pimsupport')
}

# ---- UPDATER-SWEEP-RIGHT-1 (Invardia 2026-12-08; framework RIGHTS-1.8) -- the updater's OWN right to run the sweep, READ ----
# Every updater run (step 2g) reads whether its database user may EXECUTE the signed procedure, and records it in the run
# record (UpdateState.setupFacts updaterSweepRight = ok | missing | n/a | unknown + updaterSweepRightDetail); the heartbeat sends
# it as the setup step 'live-rights-updater' (the RIGHTS-1.8 key), so every install reports it in its next run. READ ONLY:
# one SELECT (OBJECT_ID + HAS_PERMS_BY_NAME), no right is added; a missing right is named for the Support app, never built around.
function Get-PimUpdaterSupportSweepRightSql {
    <# PURE. LITERAL. One scalar: n/a (the procedure is not installed here) | ok (EXECUTE held) | missing. #>
    return "SELECT CASE WHEN OBJECT_ID(N'[pimsupport].[usp_SupportRevoke]', N'P') IS NULL THEN N'n/a' WHEN HAS_PERMS_BY_NAME(N'[pimsupport].[usp_SupportRevoke]', N'OBJECT', N'EXECUTE') = 1 THEN N'ok' ELSE N'missing' END;"
}
function Read-PimUpdaterSupportSweepRightFact {
    <#
      -SqlScalar { param($q) } one scalar from PIM's database AS THE UPDATER ($null = no database session this run).
      Returns [ordered]@{ updaterSweepRight = ok | missing | n/a | unknown; updaterSweepRightDetail = text }. Never throws.
    #>
    param([AllowNull()][scriptblock]$SqlScalar)
    $o = [ordered]@{ updaterSweepRight = 'unknown'; updaterSweepRightDetail = '' }
    if (-not $SqlScalar) { $o.updaterSweepRightDetail = 'not read: no database session this run'; return $o }
    try {
        $v = "$(& $SqlScalar (Get-PimUpdaterSupportSweepRightSql))".Trim().ToLowerInvariant()
        switch ($v) {
            'ok'      { $o.updaterSweepRight = 'ok';      $o.updaterSweepRightDetail = 'it may run the support-grant sweep (EXECUTE on [pimsupport].[usp_SupportRevoke])' }
            'missing' { $o.updaterSweepRight = 'missing'; $o.updaterSweepRightDetail = 'missing (Invardia support grants it): EXECUTE on [pimsupport].[usp_SupportRevoke]' }
            'n/a'     { $o.updaterSweepRight = 'n/a';     $o.updaterSweepRightDetail = 'the support-session procedures are not installed here: no sweep to run' }
            default   { $o.updaterSweepRightDetail = 'not read: the database gave no answer' }
        }
    } catch { $o.updaterSweepRightDetail = 'not read: the database could not be read this run' }   # no server text goes on the heartbeat
    return $o
}

# ---- R8-06: a change of the support access that nobody wrote to the audit list (Grant-PimSupportAccess.ps1 could not) -----------
function Get-PimUpdaterSupportAccessSeenName { <# PURE. LITERAL. The support access as last recorded or recognised. #> return 'SupportAccessSeen' }
function Get-PimUpdaterSupportAccessStateSql { <# PURE. LITERAL. The signed read procedure; pim_updater holds EXECUTE on it. #> return 'EXEC [pimsupport].[usp_SupportState];' }
function Get-PimUpdaterSupportAccessLastSql {
    <# PURE. LITERAL. The support access the newest audit row names: '<level>|<1 = withdrawn by the customer>', nothing when no row names one. #>
    return @'
SELECT TOP (1) LOWER(v.consented) + N'|' + CASE WHEN v.withdrawn = N'true' THEN N'1' ELSE N'0' END
  FROM pim.AuditEvents a
 CROSS APPLY (SELECT CASE WHEN ISJSON(a.AfterJson) = 1 THEN JSON_VALUE(a.AfterJson, '$.consented') END AS consented,
                     CASE WHEN ISJSON(a.AfterJson) = 1 THEN JSON_VALUE(a.AfterJson, '$.withdrawn') END AS withdrawn) v
 WHERE (a.Action IN (N'support.access.give', N'support.access.take', N'support.access.found')
        OR (a.Action IN (N'support.access.install', N'support.consent.apply') AND a.Result = N'ok'))
   AND v.consented <> N''
 ORDER BY a.Id DESC;
'@
}
function Invoke-PimUpdaterSupportAccessRecord {
    <#
      Reads the support access as it is now (level, withdrawn by the customer, the app). The same as last time = nothing more is read or
      written. Changed, and the newest audit row names it = recognised. Changed and NOT in the audit list = ONE row
      'support.access.found' (who: not known), then remembered. A row that could not be written is tried again at the next run.
      Seams as Invoke-PimUpdaterSupportSweep. Never throws. Returns { read; changed; recorded; state; problem }.
    #>
    param([AllowNull()][scriptblock]$Sql, [AllowNull()][scriptblock]$Audit, [AllowNull()][scriptblock]$GetSetting, [AllowNull()][scriptblock]$SetSetting, [AllowNull()][scriptblock]$Say = $null)
    $out = [ordered]@{ read = $false; changed = $false; recorded = $false; state = ''; problem = '' }
    if (-not ($Sql -and $Audit -and $GetSetting -and $SetSetting)) { $out.problem = 'no database session'; return [pscustomobject]$out }
    try {
        $raw = "$(& $Sql (Get-PimUpdaterSupportAccessStateSql))".Trim()
        if (-not $raw.StartsWith('{')) { throw 'the database did not answer the support access state' }
        $a = $raw | ConvertFrom-Json
        $level = "$($a.consented)".Trim().ToLowerInvariant()
        if (-not $level) { throw 'the support access state names no level' }
        $out.read = $true
        $wd = [bool]("$($a.withdrawn)" -eq '1'); $app = "$($a.appId)".Trim().ToLowerInvariant()
        $access = "$level|$([int]$wd)"
        $out.state = "$access|$app"
        $seen = "$(& $GetSetting (Get-PimUpdaterSupportAccessSeenName))".Trim().Trim('"')
        if ($seen -eq 'null') { $seen = '' }
        if ($seen -ceq $out.state) { return [pscustomobject]$out }
        $out.changed = $true
        $last = "$(& $Sql (Get-PimUpdaterSupportAccessLastSql))".Trim()
        $never = [bool](-not $last -and $access -eq 'none|0')   # support never had access here: no row about nothing
        if ($last -cne $access -and -not $never) {
            & $Audit ([pscustomobject][ordered]@{ action = 'support.access.found'; target = "Invardia Support app $(if ($app) { $app } else { '(not named)' })"; source = 'updater'; consented = $level; withdrawn = $wd; userExists = ("$($a.userExists)" -eq '1')
                before = $last; who = 'not known: found by the installation, nobody had written it to the audit list'; result = 'ok' })
            $out.recorded = $true
            if ($Say) { try { & $Say "  support access: it is now '$level'$(if ($wd) { ' (taken away by the customer)' }) and nobody had written that to the audit list -- written now" 'Cyan' } catch { } }
        }
        & $SetSetting (Get-PimUpdaterSupportAccessSeenName) (ConvertTo-Json -InputObject $out.state -Compress)
    } catch { $out.problem = (("$($_.Exception.Message)") -split "`n")[0].Trim() }   # not installed, not readable, not written: the next run tries again
    return [pscustomobject]$out
}

function Invoke-PimUpdaterSupportSweep {
    <#
      -Sql { param($q) } one scalar from PIM's database AS THE UPDATER; -Audit { param($record) } one record per grant closed
      or failed ({ action = support.access.revoke; target; source = updater; role; grantId; expiresUtc; preExisting;
      roleRemoved; sessionsEnded; result ok | failed; detail }); -GetSetting { param($n) } / -SetSetting { param($n, $json) }
      the store seams for "reported once"; -Say { param($text, $color) }.
      Returns @{ ran; ok; installed; revoked; failed; problem; said }.
    #>
    param([AllowNull()][scriptblock]$Sql, [AllowNull()][scriptblock]$Audit = $null, [AllowNull()][scriptblock]$GetSetting = $null,
          [AllowNull()][scriptblock]$SetSetting = $null, [AllowNull()][scriptblock]$Say = $null)
    $out = [ordered]@{ ran = $false; ok = $false; installed = $null; revoked = 0; failed = 0; problem = ''; said = $false }
    $sayIt = { param($t, $c) if ($Say) { try { & $Say $t $c } catch { } } }
    $probs = New-Object System.Collections.Generic.List[string]
    try {
        if (-not $Sql) { $out.problem = 'no database session'; return [pscustomobject]$out }
        $a = $null
        $out.ran = $true
        try {
            $raw = "$(& $Sql (Get-PimUpdaterSupportSweepSql))".Trim()
            if (-not $raw.StartsWith('{')) { throw 'the database did not answer the support access procedure' }
            $a = $raw | ConvertFrom-Json
        } catch {
            $m = (("$($_.Exception.Message)") -split "`n")[0].Trim()
            if (Test-PimUpdaterSupportSweepNotInstalled $m) { $out.installed = $false; $out.ok = $true; return [pscustomobject]$out }   # not set up here: silent
            $probs.Add($m)
        }
        if ($a) {
            $out.installed = $true
            foreach ($r in @(@($a.revoked) | Where-Object { $_ })) {
                $out.revoked++
                $pre = ([int]$r.preExisting -eq 1)
                if ($Audit) {
                    $rec = [pscustomobject][ordered]@{ action = 'support.access.revoke'; target = "database user [$($r.userName)]"; source = 'updater'; role = "$($r.role)"; grantId = "$($r.grantId)"
                        expiresUtc = "$($r.expiresUtc)"; preExisting = $pre; roleRemoved = ([int]$r.removed -eq 1); sessionsEnded = [int]$a.sessionsEnded; result = 'ok'; detail = '' }
                    try { & $Audit $rec } catch { $probs.Add("the audit record of the revoke of $($r.role) for database user [$($r.userName)] could not be written") }
                }
                & $sayIt ("  support access: an ended grant was closed by the updater -- $($r.role) of database user [$($r.userName)] (ended $($r.expiresUtc))$(if ($pre) { '; held before the grant, kept' } else { '; taken back' })") 'Green'
            }
            foreach ($f in @(@($a.failed) | Where-Object { $_ })) {
                $out.failed++
                if ($Audit) {
                    $rec = [pscustomobject][ordered]@{ action = 'support.access.revoke'; target = "database user [$($f.userName)]"; source = 'updater'; role = "$($f.role)"; grantId = "$($f.grantId)"
                        expiresUtc = "$($f.expiresUtc)"; preExisting = $null; roleRemoved = $false; sessionsEnded = [int]$a.sessionsEnded; result = 'failed'; detail = "$($f.error)" }
                    try { & $Audit $rec } catch { $probs.Add("the audit record of the failed revoke of $($f.role) for database user [$($f.userName)] could not be written") }
                }
                $probs.Add("$($f.role) of database user [$($f.userName)] (end $($f.expiresUtc)) could NOT be taken back ($($f.error)) -- the access is still in place")
            }
            if ($out.revoked) {
                if ($a.PSObject.Properties['sessionsChecked'] -and [int]$a.sessionsChecked -ne 1) { $probs.Add("the Support app's open database sessions could not be seen -- a session opened before the end may keep the admin right until it reconnects") }
                if ($a.PSObject.Properties['sessionsNotEnded'] -and [int]$a.sessionsNotEnded -gt 0) { $probs.Add("$([int]$a.sessionsNotEnded) open database session(s) of the Support app could NOT be ended ($("$($a.sessionError)".Trim()))") }
            } elseif ($a.PSObject.Properties['cutPending'] -and [int]$a.cutPending -gt 0) { $probs.Add("an open database session of the Support app from before the end could NOT be ended -- it may keep the admin right until it reconnects") }
        }
        $out.problem = ($probs.ToArray() -join '; ')
        $out.ok = (-not $out.problem)
        # REPORTED ONCE: said when new or changed; a clean sweep after a problem says so once
        $prev = ''
        if ($GetSetting) { try { $pv = & $GetSetting (Get-PimUpdaterSupportSweepSettingName); if ($null -ne $pv) { $prev = "$pv".Trim().Trim('"') } } catch { $prev = '' } }
        if ($prev -eq 'null') { $prev = '' }
        $now = "$($out.problem)".Trim()
        if ($now -and $now -cne $prev) {
            & $sayIt ("  support access: the updater's sweep of ended grants did not complete -- $now. The grant job and the hourly heartbeat job sweep too; this is reported once until it changes. The update is not affected.") 'Yellow'
            $out.said = $true
            if ($SetSetting) { try { & $SetSetting (Get-PimUpdaterSupportSweepSettingName) (ConvertTo-Json -InputObject $now -Compress) } catch { } }
        } elseif (-not $now -and $prev) {
            & $sayIt '  support access: the updater''s sweep of ended grants works again.' 'Cyan'
            $out.said = $true
            if ($SetSetting) { try { & $SetSetting (Get-PimUpdaterSupportSweepSettingName) 'null' } catch { } }
        }
    } catch { $out.problem = (("$($_.Exception.Message)") -split "`n")[0]; $out.ok = $false }
    return [pscustomobject]$out
}
