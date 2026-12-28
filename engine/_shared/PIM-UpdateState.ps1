#Requires -Version 5.1
<#
  Sec.71.43 -- WHICH UPDATE RING IS THIS ENVIRONMENT ON? Recorded IN the environment, in SQL.

  THE PROBLEM THIS SOLVES. The ring is an environment variable on the UPDATE JOB
  (`tools/pim-engine/update-job-entry.ps1` reads $env:PIM_UPDATE_RING; `tools/setup/Deploy-PimUpdateJob.ps1`
  writes it onto `ca-pim-update`). The MANAGER container does not carry it, so the GUI had no honest way
  to say which ring the environment is on -- an operator had to read the job's env over `az`.

  WHY NOT THE TELEMETRY RECORD. Sec.56.6 telemetry (PIM-UpdateTelemetry.ps1) already carries the ring on
  every run -- but it is written OUT of the tenant to a blob the environment CANNOT read back
  ("WRITE-ONLY FROM THE CUSTOMER'S SIDE ... It cannot list, read or delete"). It answers the VENDOR's
  fleet question, not the environment's own. So the same run also records the state HERE, in the
  environment's own store, where the Manager already reads everything else.

  WHY SQL AND NOT A FILE. PIM v2 is SQL-only: there is no settings file and no file fallback. This is one
  bounded JSON document in pim.Settings, the same shape as CutoverState / AlertFeed / FeatureGates.

  THE HONESTY RULE, and it is the whole design. An environment whose updater has never run since this
  shipped has NO record, and the answer is "not recorded yet" -- never a guessed ring, never a default.
  A ring the Manager invented would be worse than no ring at all: the operator would act on it.

  2026-10-08 -- THE DEPLOYMENT RECORDS THE RING TOO. A fresh install has no update run until its nightly
  schedule, so its header said "not recorded" although the ring was set on the update job minutes earlier
  (owner: "you need to apply that as part of the deployment"). Deploy-PimUpdateJob.ps1 therefore writes a
  record of kind 'deploy' (New-PimUpdateStateDeployRecord) with the ring it has just written AND read back
  off the job -- a fact, not a guess -- which the verdict shows as "installed -- no update run yet", labelled
  as coming from the deployment. It never replaces a real run record: over one it only sets configured*.

  IT MUST NEVER AFFECT THE UPDATE. The writer is best-effort in exactly the way Sec.56.6's blob write is:
  it never throws, and a store that cannot be written is reported to the job log and nothing else. A
  reporting feature that could stop the fleet updating is strictly worse than no reporting.

  READ-ONLY IN THE GUI. Nothing here writes a ring. Moving an environment between rings is an operator
  act performed on the update job (Deploy-PimUpdateJob.ps1), never a click in a web page.
#>

function Get-PimUpdateStateSettingName { 'UpdateState' }

# Current record schema. Bumped only when a reader has to tell old records from new ones.
function Get-PimUpdateStateSchema { 1 }

function ConvertTo-PimUpdateStateVersion {
    <#
      PURE. The comparable [version] behind a version string, a tag or a full image reference
      ('reg.azurecr.io/pim-manager:2.4.367' -> 2.4.367; 'v2.4.367' -> 2.4.367). $null when the value is
      absent or is not a version number (a digest pin, 'latest', a branch name). NEVER throws.

      Deliberately duplicated from ConvertTo-PimUpdateVersion (PIM-UpdateSource.ps1) rather than taken
      as a dependency: this file is loaded by the MANAGER, which does not dot-source the updater's
      source-plan library, and widening a shared file so one surface can reach it is the trade this
      solution has repeatedly decided against. A dozen lines of parsing is the cheaper half.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Value)
    $s = "$Value".Trim()
    if (-not $s) { return $null }
    if ($s -match '@') { $s = ($s -split '@')[0] }
    if ($s -match '[:/]') { $s = ($s -split ':')[-1] }
    $s = $s -replace '^(?i)v', ''
    if ($s -notmatch '^\d+(\.\d+){1,3}$') { return $null }
    $v = $null
    if ([version]::TryParse($s, [ref]$v)) { return $v }
    return $null
}

function Get-PimUpdateRingLabel {
    <#
      PURE. How a ring is SPOKEN. The channel accepts '2' or 'ring2' (Get-PimRingVersion normalises
      both), so the label must too -- otherwise the same environment reads as 'ring ring2' on one
      deploy and 'ring 2' on another, and an operator comparing two environments sees a difference
      that is not there.
      An absent ring is NOT 'ring 0' and NOT 'ring -': it is 'not recorded', which is a different fact.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Ring)
    $r = "$Ring".Trim()
    if (-not $r) { return 'not recorded' }
    $r = $r -replace '^(?i)ring[\s_-]*', ''
    if (-not $r) { return 'not recorded' }
    return ('ring ' + $r)
}

function New-PimUpdateStateRecord {
    <#
      PURE. The one document an update run records in its own environment. No I/O, no clock unless
      injected -- which is what makes the shape provable offline, and the shape is the part that has to
      be right before the fleet grows.

      -Previous is the record this run is replacing, and it exists for ONE reason: lastSuccess*. A
      failing environment must still be able to say when it last succeeded, and that fact lives only in
      a record this run is about to overwrite. Carrying it forward is the difference between "this
      environment is stuck" and "this environment has never worked".
    #>
    param(
        # AllowEmptyString for the same reason Sec.56.6's builder has it: the FIRST exit path in the
        # update job fires when PIM_ResourceGroup is unset, so Environment arrives as '' -- and the
        # misconfigured environment is precisely the one whose state most needs recording.
        [Parameter(Mandatory)][AllowEmptyString()][string]$Environment,
        [AllowEmptyString()][AllowNull()][string]$Ring,
        [bool]$Hold = $false,
        [AllowEmptyString()][AllowNull()][string]$ApprovedVersion,   # what the ring approved THIS run
        [AllowEmptyString()][AllowNull()][string]$ApprovedReason,    # Get-PimRingVersion's own wording
        [AllowEmptyString()][AllowNull()][string]$RunningVersion,    # the Manager image's tag at run start
        [AllowEmptyString()][AllowNull()][string]$LastBuiltVersion,  # PIM_UPDATE_LAST_BUILT
        [AllowEmptyString()][AllowNull()][string]$TargetVersion,     # what this run tried to move to
        [ValidateSet('none','built','rolled','schema','failed')][string]$Action = 'none',
        # 2026-10-09: 'ahead' = the environment runs a NEWER version than its ring approves (rolled ahead on purpose) --
        # a healthy run that changed nothing. 'attention' = the run stopped on something an operator must decide (e.g. the
        # Invardia replay watermark belongs to another ring) -- not a product failure, and PIM keeps running.
        # 100.69: 'waiting' = an Invardia update run before the engine claimed the install key (within ~5 min of install):
        # nothing is wrong, nothing moved, the next run proceeds. Not a success (lastSuccess* carry forward), not a failure.
        [ValidateSet('ok','failed','skipped','ahead','attention','waiting')][string]$Outcome = 'ok',
        [AllowEmptyString()][AllowNull()][string]$ErrorText,
        # 100.69: since when this environment has been waiting for its install key (Get-PimInvardiaNoKeyOutcome), so the
        # next run can tell "a few minutes after install" from "a day and still no key". '' on every other run.
        [AllowEmptyString()][AllowNull()][string]$WaitingSinceUtc,
        [AllowEmptyString()][AllowNull()][string]$RunId,
        [int]$DurationSeconds = 0,
        [object]$Previous,
        # 2026-10-08: where this environment's updates come from (PIM_UPDATE_SOURCE: 'invardia' / 'pim-src').
        # Optional; an older caller that does not pass it records ''.
        [AllowEmptyString()][AllowNull()][string]$Source,
        # §33.0 MORE TELEMETRY (SqlAccess): the updater's access verdict of THIS run (New-PimSqlAccessVerdict); $null = this
        # run did not converge access -> the previous record's verdict is carried forward. The key is written only when known.
        [AllowNull()][object]$SqlAccess = $null,
        # framework 8.17 SignIn: the Manager's sign-in layer read THIS run (Get-PimSignInLayer); $null = not read -> carried.
        [AllowNull()][object]$SignIn = $null,
        # PIM 95.2i: the updater's check of the engine identity's rights for the version it rolled to
        # (Invoke-PimUpdaterEnginePermissionCheck .record); $null = not checked this run -> the previous record's carried.
        [AllowNull()][object]$EnginePermissions = $null,
        # FLEET-SETUPSTEPS: the one-time steps' facts read THIS run (Get-PimSetupStepUpdaterFacts); $null = not read -> carried.
        [AllowNull()][object]$SetupFacts = $null,
        # BUILDPOOL-11G: the build pool read THIS run (New-PimAcrBuildPoolState); $null = not read -> carried.
        # -NoBuildPool = this install has no pool (a public install): the key is never written, nothing is carried.
        [AllowNull()][object]$BuildPool = $null,
        [switch]$NoBuildPool,
        # BUILD-TRANSIENT-1 (2026-11-17): Invardia's TRANSIENT-RETRY-1 statement of a build that failed on a passing registry
        # fault (New-PimUpdateBuildRetryInfo). Written on a FAILED run only and NEVER carried forward: the next record has none,
        # so a success (or any other outcome) clears it.
        [AllowNull()][object]$Retry = $null,
        # A PARTIAL roll (the Manager rolled, a job stayed on the previous build): { attempt; targetVersion }
        # (New-PimUpdateRollRetryInfo), the counter that bounds the 15-minute retries. Written on a FAILED 'rolled' run only and
        # NEVER carried forward, like -Retry.
        [AllowNull()][object]$RollRetry = $null,
        # Why a 'waiting' run waited, when it is not the install key: 'image-proof' = the shared image update job was between its
        # swap and its proof, so the run left the images and the approved release is not fully applied yet. Written with
        # outcome 'waiting' only; '' = the key is left out (the install-key wait, as before). Never carried forward.
        [AllowEmptyString()][AllowNull()][string]$WaitReason = '',
        # RING-AUTHORITY-1 point 4(d) (framework, owner 2026-11-30): where THIS run's ring came from -- 'record' (the ring /head
        # named: Invardia's record of the install) or 'own' (PIM_UPDATE_RING, on a fallback). '' / anything else = not asked
        # (a Community install, an early exit): the key is then left out and the heartbeat sends no Update.ringSource.
        [AllowEmptyString()][AllowNull()][string]$UpdateRingSource = '',
        # UPDATES-SWITCH-WORKS-1: why this run moved no version: 'off' (the customer's updates switch) or 'unreadable' (the switches could
        # not be read); '' = the key is left out. THIS run's fact -- never carried forward.
        [AllowEmptyString()][AllowNull()][string]$UpdatesOff = '',
        # UPDATE-HOLD-REPORT-1: the install's code update days in plain words (Get-PimUpdateNowDaysText); '' = could not be read:
        # the key is left out. THIS run's fact -- never carried forward.
        [AllowEmptyString()][AllowNull()][string]$UpdateDays = '',
        [datetime]$NowUtc = [datetime]::UtcNow
    )
    $ts = $NowUtc.ToUniversalTime().ToString('o')
    if (-not "$RunId".Trim()) { $RunId = [guid]::NewGuid().ToString('N').Substring(0, 12) }

    # Carry the last KNOWN GOOD run forward. A run that succeeded is its own last success.
    $lastSuccessUtc = ''; $lastSuccessVersion = ''; $lastSuccessAction = ''
    if ($Previous) {
        $lastSuccessUtc     = "$(Get-PimUpdateStateField -Object $Previous -Key 'lastSuccessUtc')"
        $lastSuccessVersion = "$(Get-PimUpdateStateField -Object $Previous -Key 'lastSuccessVersion')"
        $lastSuccessAction  = "$(Get-PimUpdateStateField -Object $Previous -Key 'lastSuccessAction')"
    }
    if ($Outcome -in @('ok', 'ahead')) {   # ahead of the ring is a healthy run
        $lastSuccessUtc     = $ts
        $lastSuccessVersion = "$TargetVersion".Trim()
        if (-not $lastSuccessVersion) { $lastSuccessVersion = "$RunningVersion".Trim() }
        $lastSuccessAction  = "$Action"
    }

    $sqlAcc = $SqlAccess
    if ($null -eq $sqlAcc -and $Previous) { $sqlAcc = Get-PimUpdateStateField -Object $Previous -Key 'sqlAccess' }
    $signIn = $SignIn
    if ($null -eq $signIn -and $Previous) { $signIn = Get-PimUpdateStateField -Object $Previous -Key 'signIn' }
    $engPerm = $EnginePermissions
    if ($null -eq $engPerm -and $Previous) { $engPerm = Get-PimUpdateStateField -Object $Previous -Key 'enginePermissions' }
    $setupF = $SetupFacts
    if ($null -eq $setupF -and $Previous) { $setupF = Get-PimUpdateStateField -Object $Previous -Key 'setupFacts' }
    $bPool = $null
    if (-not $NoBuildPool) {
        $bPool = $BuildPool
        if ($null -eq $bPool -and $Previous) { $bPool = Get-PimUpdateStateField -Object $Previous -Key 'buildPool' }
    }
    $rec = [ordered]@{
        schema             = (Get-PimUpdateStateSchema)
        # 'run' = written by an update run. The deployment writes kind 'deploy' (New-PimUpdateStateDeployRecord)
        # until the first run replaces it. A record with no kind (written before 2026-10-08) is a run record.
        kind               = 'run'
        runId              = "$RunId"
        tsUtc              = $ts
        environment        = "$Environment".Trim()
        ring               = "$Ring".Trim()
        source             = "$Source".Trim().ToLowerInvariant()
        hold               = [bool]$Hold
        approvedVersion    = "$ApprovedVersion".Trim()
        approvedReason     = (Format-PimShownReason "$ApprovedReason".Trim())   # R5-04: a text a person reads -- no four-part number stored
        runningVersion     = "$RunningVersion".Trim()
        lastBuiltVersion   = "$LastBuiltVersion".Trim()
        targetVersion      = "$TargetVersion".Trim()
        action             = "$Action"
        outcome            = "$Outcome"
        durationSec        = [int]$DurationSeconds
        # Only ever populated on a failure. An 'ok' record carrying error text is a contradiction the
        # GUI would have to guess about. Redacted through the SAME scrubber the blob record uses when
        # it is available -- error text from a failed source fetch routinely contains a SAS.
        waitingSinceUtc    = "$WaitingSinceUtc".Trim()
        error              = $(if ($Outcome -in @('failed', 'attention', 'waiting')) {
                                  if (Get-Command Remove-PimTelemetrySecret -ErrorAction SilentlyContinue) {
                                      Remove-PimTelemetrySecret -Text $ErrorText
                                  } else {
                                      $t = "$ErrorText"
                                      $t = [regex]::Replace($t, '(?i)(https?://[^\s"'']+)\?[^\s"'']*', '$1?<redacted>')
                                      $t = [regex]::Replace($t, '(?i)(sig|sv|se|st|sp|skoid|sktid|password|pwd|secret|token)=[^&\s;"'']+', '$1=<redacted>')
                                      if ($t.Length -gt 900) { $t = $t.Substring(0, 900) + ' ...[truncated]' }
                                      $t
                                  }
                              } else { '' })
        lastSuccessUtc     = "$lastSuccessUtc"
        lastSuccessVersion = "$lastSuccessVersion"
        lastSuccessAction  = "$lastSuccessAction"
    }
    if ($null -ne $sqlAcc) { $rec['sqlAccess'] = $sqlAcc }
    if ($null -ne $signIn) { $rec['signIn'] = $signIn }
    if ($null -ne $engPerm) { $rec['enginePermissions'] = $engPerm }
    if ($null -ne $setupF) { $rec['setupFacts'] = $setupF }
    if ($null -ne $bPool) { $rec['buildPool'] = $bPool }
    if ($null -ne $Retry -and $Outcome -eq 'failed') { $rec['retry'] = $Retry }
    if ($null -ne $RollRetry -and $Outcome -eq 'failed' -and "$Action" -eq 'rolled') { $rec['rollRetry'] = $RollRetry }
    if ($Outcome -eq 'waiting' -and "$WaitReason".Trim() -eq 'image-proof') { $rec['waitReason'] = 'image-proof' }
    $urs = "$UpdateRingSource".Trim().ToLowerInvariant()
    if ($urs -in @('record', 'own')) { $rec['updateRingSource'] = $urs }
    if ("$UpdatesOff" -in @('off', 'unreadable')) { $rec['updatesOff'] = "$UpdatesOff" }
    # UPDATE-HOLD-REPORT-1: PIM_UPDATE_HOLD carries no date, so the record remembers the first run that saw it. Not held = no key,
    # so a hold that was released and set again starts with a new time.
    if ($Hold) { $rec['holdFirstSeenUtc'] = Get-PimUpdateStateHoldFirstSeen -Previous $Previous -NowText $ts }
    if ("$UpdateDays".Trim()) { $rec['updateDays'] = "$UpdateDays".Trim() }
    # SEC-LANE-1 / IMAGE-PRUNE point 5: written AFTER the outcome by the run that read them (read-modify-write of this record),
    # so every later record carries them on -- a 15-minute "nothing to do" run must not wipe what the heartbeat reports
    # (Update.runningImages / Update.imagePrune). Each says its own read time.
    # ROLL-HUNG-1 (3.1.60): 'hungStops' -- the hung runs the updater stopped (or failed to stop), newest first
    # (New-PimRollHungStopRecord), written by the quiesce right after the stop and carried the same way.
    # SEC-PATCH-PIPELINE-1 pt 6 (3.1.70): 'revisions' -- the updater's last read of the apps' revision mode (Save-PimUpdaterRevisions),
    # carried the same way (Update.revisions on the heartbeat).
    # SHARED-IMAGE-JOB-ADOPT-1: 'imageUpdate' -- the shared image-update job's own fields (Save-PimUpdaterRunningImages), carried too.
    if ($Previous) {
        foreach ($ck in 'runningImages', 'imagePrune', 'hungStops', 'revisions', 'imageUpdate') {
            $cv = Get-PimUpdateStateField -Object $Previous -Key $ck
            if ($null -ne $cv -and -not ($cv -is [string] -and -not $cv.Trim())) { $rec[$ck] = $(if ($ck -in @('runningImages', 'hungStops')) { @($cv) } else { $cv }) }
        }
    }
    return $rec
}

function Get-PimUpdateStateHoldFirstSeen {
    <# PURE. UPDATE-HOLD-REPORT-1: when the hold that is on now was first seen, ISO UTC. The previous record was held too and has a
       readable time = that time; anything else (not held then, no record, an older record without the time) = -NowText. #>
    param([AllowNull()][object]$Previous, [Parameter(Mandatory)][string]$NowText)
    $was = Get-PimUpdateStateField -Object $Previous -Key 'hold'
    if (-not ($was -is [bool] -and $was)) { return $NowText }
    $v = Get-PimUpdateStateField -Object $Previous -Key 'holdFirstSeenUtc'
    $t = [datetimeoffset]::MinValue
    if ("$v".Trim() -and [datetimeoffset]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$t)) { return $t.UtcDateTime.ToString('o') }
    return $NowText
}

function Get-PimUpdateStateField {
    <#
      One reader for both shapes. Get-PimSqlSetting hands back a PSCustomObject; an in-process caller
      may still hold the [ordered] hashtable it wrote. A reader that handles only one of them reports a
      populated record as empty, which here would read as "not recorded yet" -- the exact wrong answer.
    #>
    param([object]$Object, [Parameter(Mandatory)][string]$Key)
    if ($null -eq $Object) { return $null }
    $v = $null
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Key)) { $v = $Object[$Key] }
        else { foreach ($k in $Object.Keys) { if ("$k" -eq $Key) { $v = $Object[$k]; break } } }
    } else {
        $p = $Object.PSObject.Properties[$Key]
        if ($p) { $v = $p.Value }
    }
    # 2026-10-07 (operator, in a customer environment:"why is time shown wrong and not in local time ... it doesnt even show it is utc"):
    # pwsh 7's ConvertFrom-Json turns the stored ISO text into a [datetime], and "$value" then prints it in invariant
    # US format ("10/07/2026 11:16:16") -- the GUI cannot parse that, so it showed the UTC clock as if it were local.
    # A time leaves this reader as ISO 8601 UTC, which the GUI shows in the viewer's local zone.
    if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    if ($v -is [datetimeoffset]) { return $v.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    return $v
}

function Test-PimUpdateStateRunRecord {
    <#
      PURE. Is this stored value a record written by an UPDATE RUN (as opposed to nothing, a corrupt value, or the
      deployment's initial record)? A record with no 'kind' was written before 2026-10-08 and is a run record.
      This is the guard behind "the deployment never overwrites a real run record".
    #>
    param([object]$Record)
    if ($null -eq $Record -or $Record -is [string]) { return $false }
    $isObj = ($Record -is [System.Collections.IDictionary]) -or ($Record.PSObject -and @($Record.PSObject.Properties).Count -gt 0)
    if (-not $isObj) { return $false }
    if ("$(Get-PimUpdateStateField -Object $Record -Key 'kind')".Trim() -ieq 'deploy') { return $false }
    $ts   = "$(Get-PimUpdateStateField -Object $Record -Key 'tsUtc')".Trim()
    $ring = "$(Get-PimUpdateStateField -Object $Record -Key 'ring')".Trim()
    return [bool]($ts -or $ring)
}

function New-PimUpdateStateDeployRecord {
    <#
      PURE. 2026-10-08 (owner, on a freshly installed production environment whose header said "Update ring: not
      recorded"): "you need to apply that as part of the deployment". The deployment KNOWS the ring -- it has just
      written PIM_UPDATE_RING onto the update job and read it back -- so it records it in the environment's own store,
      instead of the Manager saying "not recorded" until the first nightly run.

      Returns @{ mode; record }:
        mode 'seed'     -- there was no record (or a corrupt one, or an earlier deployment record): a new deployment
                           record (kind 'deploy'), which the verdict shows as "installed -- no update run yet".
        mode 'annotate' -- a REAL run record exists. It is NEVER replaced: its run fields stay exactly as the updater
                           wrote them, and only the configured* fields are set, so a ring changed by this deploy shows
                           as "set at deployment, not run yet" until the next run.

      Still "never a guess": every field here is a fact the deployment itself just wrote and verified, and the
      record says it came from the deployment (kind 'deploy' / configured*), not from an update run.
    #>
    param(
        [object]$Existing,
        [AllowEmptyString()][string]$Environment = '',
        [Parameter(Mandatory)][AllowEmptyString()][string]$Ring,
        [AllowEmptyString()][AllowNull()][string]$Source,
        [AllowEmptyString()][AllowNull()][string]$InstalledVersion,
        [bool]$Hold = $false,
        [datetime]$NowUtc = [datetime]::UtcNow,
        # The deploy's own clock when it is carried into an in-cloud job (dbinit): the record says WHEN the deploy set
        # the ring, not when a later job happened to apply it.
        [AllowEmptyString()][AllowNull()][string]$ConfiguredUtc
    )
    $ts = if ("$ConfiguredUtc".Trim()) { "$ConfiguredUtc".Trim() } else { $NowUtc.ToUniversalTime().ToString('o') }
    $src = "$Source".Trim().ToLowerInvariant()
    $ver = "$InstalledVersion".Trim()
    if (Test-PimUpdateStateRunRecord -Record $Existing) {
        $copy = [ordered]@{}
        if ($Existing -is [System.Collections.IDictionary]) { foreach ($k in $Existing.Keys) { $copy["$k"] = $Existing[$k] } }
        else { foreach ($p in $Existing.PSObject.Properties) { $copy[$p.Name] = $p.Value } }
        # Times out of pwsh 7's ConvertFrom-Json come back as [datetime]; keep them ISO so the record round-trips.
        foreach ($k in @($copy.Keys)) {
            if ($copy[$k] -is [datetime]) { $copy[$k] = $copy[$k].ToUniversalTime().ToString('o') }
            elseif ($copy[$k] -is [datetimeoffset]) { $copy[$k] = $copy[$k].UtcDateTime.ToString('o') }
        }
        $copy['configuredRing']    = "$Ring".Trim()
        $copy['configuredSource']  = $src
        $copy['configuredVersion'] = $ver
        $copy['configuredUtc']     = $ts
        return [pscustomobject]@{ mode = 'annotate'; record = $copy }
    }
    $rec = [ordered]@{
        schema            = (Get-PimUpdateStateSchema)
        kind              = 'deploy'
        runId             = ''
        tsUtc             = ''            # NO update run yet -- deliberately empty, never the deploy time
        recordedUtc       = $ts
        environment       = "$Environment".Trim()
        ring              = "$Ring".Trim()
        source            = $src
        hold              = [bool]$Hold
        installedVersion  = $ver
        runningVersion    = $ver
        lastBuiltVersion  = $ver
        approvedVersion   = ''
        approvedReason    = ''
        targetVersion     = ''
        action            = ''
        outcome           = ''
        error             = ''
        lastSuccessUtc    = ''
        lastSuccessVersion = ''
        lastSuccessAction = ''
        configuredRing    = "$Ring".Trim()
        configuredSource  = $src
        configuredVersion = $ver
        configuredUtc     = $ts
    }
    return [pscustomobject]@{ mode = 'seed'; record = $rec }
}

function Invoke-PimUpdateStateDeploySeed {
    <#
      Write the deployment's update-state record (New-PimUpdateStateDeployRecord) into pim.Settings['UpdateState'].
      Returns @{ ok; mode; reason }. NEVER throws -- a deploy must not fail because a reporting record did not land.

      RULE -- A READ FAILURE REFUSES THE WRITE. Read-PimUpdateState returns $null for "no record" AND for "the read
      failed"; treating the second as the first would overwrite a real run record with a seed. So the read here
      is strict: it throws on failure, and a throw means nothing is written.
      Used by the deploy host (Deploy-PimUpdateJob, public SQL) and by the in-cloud bootstrap job (private SQL).
    #>
    param(
        [AllowEmptyString()][AllowNull()][string]$ConnectionString,
        [AllowEmptyString()][string]$Environment = '',
        [AllowEmptyString()][string]$Ring = '',
        [AllowEmptyString()][AllowNull()][string]$Source,
        [AllowEmptyString()][AllowNull()][string]$InstalledVersion,
        [bool]$Hold = $false,
        [AllowEmptyString()][AllowNull()][string]$ConfiguredUtc,
        [datetime]$NowUtc = [datetime]::UtcNow,
        # Test seams. Reader: { param($cs, $name) } returns the stored value (throw = read failed).
        # Writer: { param($cs, $name, $value) } (throw = write failed).
        [scriptblock]$Reader,
        [scriptblock]$Writer
    )
    try {
        if (-not "$ConnectionString".Trim()) { return [pscustomobject]@{ ok = $false; mode = ''; reason = 'no SQL store to record it in' } }
        if (-not "$Ring".Trim()) { return [pscustomobject]@{ ok = $false; mode = ''; reason = 'no ring to record (the update job carries none)' } }
        $r = $Reader
        if (-not $r) {
            if (-not (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
                return [pscustomobject]@{ ok = $false; mode = ''; reason = 'the SQL settings store is not loaded in this process' }
            }
            $r = { param($cs, $n) Get-PimSqlSetting -ConnectionString $cs -Name $n }
        }
        $existing = $null
        try { $existing = & $r $ConnectionString (Get-PimUpdateStateSettingName) }
        catch { return [pscustomobject]@{ ok = $false; mode = ''; reason = "the existing record could not be read, so nothing was written (a real run record must never be overwritten): $($_.Exception.Message)" } }
        if ($existing -is [string]) { try { $existing = $existing | ConvertFrom-Json } catch { } }
        $plan = New-PimUpdateStateDeployRecord -Existing $existing -Environment $Environment -Ring $Ring -Source $Source `
                    -InstalledVersion $InstalledVersion -Hold $Hold -NowUtc $NowUtc -ConfiguredUtc $ConfiguredUtc
        $saved = Save-PimUpdateState -ConnectionString $ConnectionString -Record $plan.record -Writer $Writer
        if (-not $saved.ok) { return [pscustomobject]@{ ok = $false; mode = $plan.mode; reason = "$($saved.reason)" } }
        # Read it back: a write that silently did nothing looks exactly like one that worked.
        $back = $null
        try { $back = & $r $ConnectionString (Get-PimUpdateStateSettingName) } catch { $back = $null }
        if ($back -is [string]) { try { $back = $back | ConvertFrom-Json } catch { } }
        $key = if ($plan.mode -eq 'seed') { 'ring' } else { 'configuredRing' }
        if ($null -ne $back -and "$(Get-PimUpdateStateField -Object $back -Key $key)".Trim() -ne "$Ring".Trim()) {
            return [pscustomobject]@{ ok = $false; mode = $plan.mode; reason = "written, but the read-back carries $key '$(Get-PimUpdateStateField -Object $back -Key $key)', not '$Ring'" }
        }
        $why = if ($plan.mode -eq 'seed') { "recorded ring $Ring (installed, no update run yet)" } else { "a real update-run record exists and was kept; ring $Ring recorded as the configured ring" }
        return [pscustomobject]@{ ok = $true; mode = $plan.mode; reason = $why }
    } catch {
        return [pscustomobject]@{ ok = $false; mode = ''; reason = "$($_.Exception.Message)" }
    }
}

function Invoke-PimRunningReleaseDeployRecord {
    <#
      The deployment's side of pim.Settings['RunningRelease'] (@{ version; provenBy; atUtc }): the release this install runs, which
      together with the Manager's tag invardia-code-version proves the code of an image named by its digest (Get-PimIuCodeProof).
      The updater writes it from its own proofs; a new install has none of them yet.
      Written ONLY when -InstalledVersion (what the setup says it deployed) and -DeployedVersion (what was read off the deployment:
      the VERSION file of the image that runs, or the Manager's own tag) are the SAME three-part version, and only over no record
      or an OLDER one -- a newer one is the updater's and stays. A record that cannot be read = nothing is written. Read back.
      NEVER throws. -> @{ ok; written; reason }
    #>
    param(
        [AllowEmptyString()][AllowNull()][string]$ConnectionString,
        [AllowEmptyString()][AllowNull()][string]$InstalledVersion,
        [AllowEmptyString()][AllowNull()][string]$DeployedVersion,
        [datetime]$NowUtc = [datetime]::UtcNow,
        # Test seams. Reader: { param($cs, $name) } = the stored TEXT ($null = none; throw = read failed). Writer: { param($cs, $name, $json) }.
        [scriptblock]$Reader = { param($cs, $n) Get-PimSqlSettingRaw -ConnectionString $cs -Name $n },
        [scriptblock]$Writer = { param($cs, $n, $j) Set-PimSqlSetting -ConnectionString $cs -Name $n -ValueJson $j }
    )
    $no = { param($why) [pscustomobject]@{ ok = $false; written = $false; reason = $why } }
    # x.y.z; a four-part image tag x.y.z.N carries the code x.y.z
    $three = { param($v) if ("$v".Trim() -match '^(\d+\.\d+\.\d+)(\.\d+)?$') { $Matches[1] } else { '' } }
    # the version of a stored record; none = ''; text that is not such a record throws
    $verOf = {
        param($raw)
        if (-not "$raw".Trim()) { return '' }
        $v = & $three (("$raw" | ConvertFrom-Json).version)
        if (-not $v) { throw 'the stored record names no version' }
        return $v
    }
    try {
        if (-not "$ConnectionString".Trim()) { return (& $no 'no SQL store to record it in') }
        $want = & $three $InstalledVersion; $has = & $three $DeployedVersion
        if (-not $want) { return (& $no 'the deployed version is not known') }
        if ($has -cne $want) { return (& $no "the setup names $want, the deployment itself says $(if ($has) { $has } else { 'nothing' })") }
        try { $old = & $verOf (& $Reader $ConnectionString 'RunningRelease') }
        catch { return (& $no "the existing record could not be read, so nothing was written: $($_.Exception.Message)") }
        if ($old -and [version]$old -ge [version]$want) { return [pscustomobject]@{ ok = $true; written = $false; reason = "the recorded release is $old already" } }
        $rec = ConvertTo-Json -Compress -InputObject ([ordered]@{ version = $want; provenBy = 'setup'; atUtc = $NowUtc.ToUniversalTime().ToString('o') })
        [void](& $Writer $ConnectionString 'RunningRelease' $rec)
        $back = & $verOf (& $Reader $ConnectionString 'RunningRelease')
        if ($back -cne $want) { return (& $no "written, but the read-back says '$back', not $want") }
        return [pscustomobject]@{ ok = $true; written = $true; reason = "recorded release $want (read back)" }
    } catch { return (& $no "$($_.Exception.Message)") }
}

function Test-PimUpdateStateUnsignedSource {
    <# PURE. SEC-95: is the recorded update source a storage container (no signature) rather than Invardia's signed releases? #>
    param([AllowEmptyString()][AllowNull()][string]$Source)
    return ("$Source".Trim().ToLowerInvariant() -in @('pim-src', 'blob'))
}
function Get-PimUpdateStateHeldText {
    # PURE. SEC-LANE-HOLD-1 (framework SEC-LANE-1 v2): the one sentence for a HELD environment. The hold stops feature releases
    # only -- an image-only security patch of the running version is still applied, so the text never claims "does not move".
    'This environment is HELD (PIM_UPDATE_HOLD=1): new versions are not installed on schedule. Microsoft image updates are still installed, and an update forced by Invardia still is.'
}
function Get-PimUpdateStateSwitchedOffText {
    # PURE. UPDATES-SWITCH-WORKS-1: the sentence for an installation that switched updates off (-Reason off) or whose switches could not be read.
    param([AllowEmptyString()][string]$Reason = 'off', [AllowEmptyString()][string]$Version = '')
    $v = if ("$Version".Trim()) { "Version $("$Version".Trim()) is available" } else { 'New versions are not installed' }
    if ($Reason -eq 'unreadable') { return "$v. Your update switches could not be read, so no new version was installed. The next run tries again." }
    return "$v. Updates are switched off at this installation, so it is not installed. Microsoft image updates and health checks go on. Switch updates on under Settings > Features & edition > Feature customization."
}
function Get-PimUpdateStateUnsignedSourceText {
    # PURE. The one sentence every view of the update status carries for an unsigned source (plain words, no setting named).
    'Unsigned update source: this environment takes its updates from a storage container chosen for it, not from the signed release service -- what is installed is not checked against a signature.'
}

function Format-PimShownVersion {
    <# PURE. NO-FOURPART-1 (owner 2026-12-15 "stop to mention that number"; framework SEC-LANGUAGE-1, IMAGE-NO-VERSION-1): a version
       a PERSON reads, as its first three parts -- '3.1.95.2' -> '3.1.95', 'v3.1.95.2' -> 'v3.1.95', an image reference
       '...pim-manager:3.1.95.2' -> '...pim-manager:3.1.95'. For a VERSION value only (an address in a text is not one). Display
       only: what is stored, sent and compared keeps every part. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $Value }
    return ([regex]::Replace("$Value", '(?<![\d.])(\d+\.\d+\.\d+)\.\d+(?![\d.])', '$1'))
}

function Format-PimShownReason {
    <# PURE. R5-04 (review round 1, NO-FOURPART-1): the ring's reason text (approvedReason) names an image-only patch by its own
       number ("takes the image-only patch 3.1.95.2 of the running 3.1.95"), which is none of the view's version fields, so the
       per-field cut never reached it. In THIS text every four-part number becomes its release + "(security update)". Only the
       reason is scrubbed this way -- an address in an error text (10.0.4.12) is not a version and is left to the per-field cut. #>
    param([AllowNull()][object]$Text)
    if ($null -eq $Text) { return $Text }
    return ([regex]::Replace("$Text", '(?<![\d.])v?(\d+\.\d+\.\d+)\.\d+(?![\d.])', '$1 (security update)'))
}

function Get-PimImageJobView {
    <#
      PURE. IMAGE-JOB-SHOWN-1: what the Updates page says about the job that installs Microsoft's security updates, from the stored record
      (UpdateState.imageUpdate, written by the updater) -> @{ state ok | attention | missing | unknown; lastRunUtc; lastRunStatus; result;
      detail; checkedUtc }. No record = unknown, never "fine". The page reads nothing in Azure.
    #>
    param([AllowNull()][object]$Record)
    $o = [ordered]@{ state = 'unknown'; lastRunUtc = ''; lastRunStatus = ''; result = ''; detail = ''; checkedUtc = '' }
    $iso = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { "$v" } }
    $r = $(if ($null -ne $Record -and $Record -isnot [string]) { Get-PimUpdateStateField -Object $Record -Key 'imageUpdate' })
    $key = $(if ($r -and $r -isnot [string]) { "$(Get-PimUpdateStateField -Object $r -Key 'key')" } else { '' })
    if (-not $key) { return [pscustomobject]$o }
    $o.checkedUtc = (& $iso (Get-PimUpdateStateField -Object $r -Key 'readUtc'))
    $o.detail = "$(Get-PimUpdateStateField -Object $r -Key 'imageUpdateWarning')"
    if (-not $o.detail) { $o.detail = "$(Get-PimUpdateStateField -Object $r -Key 'imageUpdateError')" }
    if ($key.StartsWith('none|')) { $o.state = 'missing'; return [pscustomobject]$o }
    if ($key.StartsWith('unread|')) { return [pscustomobject]$o }   # unknown, with the reason
    $o.result = "$(Get-PimUpdateStateField -Object $r -Key 'imageUpdateResult')"
    if ($o.result -eq 'failed' -and -not "$($o.detail)".Trim()) { $o.detail = 'no reason was recorded' }   # given up (shared tool 1.2.5): never shown as fine
    $lr = Get-PimUpdateStateField -Object $r -Key 'lastRun'
    if ($lr -and $lr -isnot [string]) { $o.lastRunUtc = (& $iso (Get-PimUpdateStateField -Object $lr -Key 'startedUtc')); $o.lastRunStatus = "$(Get-PimUpdateStateField -Object $lr -Key 'status')" }
    # it starts every 15 minutes: more than an hour between its newest run and the moment that was read = it stands still
    if (-not $o.detail -and $o.lastRunUtc) {
        $rd = [datetimeoffset]::MinValue; $st0 = [datetimeoffset]::MinValue; $iv = [Globalization.CultureInfo]::InvariantCulture; $au = [Globalization.DateTimeStyles]::AssumeUniversal
        if ([datetimeoffset]::TryParse((& $iso (Get-PimUpdateStateField -Object $lr -Key 'readUtc')), $iv, $au, [ref]$rd) -and [datetimeoffset]::TryParse($o.lastRunUtc, $iv, $au, [ref]$st0) -and ($rd - $st0).TotalMinutes -gt $(if ($o.lastRunStatus -eq 'running') { 120 } else { 60 })) { $o.detail = $(if ($o.lastRunStatus -eq 'running') { 'its last run has not ended for more than two hours' } else { 'it has not run for more than an hour' }) }
    }
    $o.state = $(if ($o.detail -or $o.lastRunStatus -eq 'failed') { 'attention' } else { 'ok' })
    return [pscustomobject]$o
}

function ConvertTo-PimShownUpdateView {
    <# PURE. NO-FOURPART-1: the update view a person reads (GET /api/update-ring, the environment report) with every version field cut
       by Format-PimShownVersion, and each of THOSE values cut where a text (message, headline, approvedReason, lastError) repeats it
       -- nothing else in a text is touched. A copy: the verdict itself is unchanged. #>
    param([AllowNull()][object]$View)
    if ($null -eq $View) { return $View }
    $o = [ordered]@{}
    if ($View -is [System.Collections.IDictionary]) { foreach ($k in $View.Keys) { $o["$k"] = $View[$k] } } else { foreach ($p in $View.PSObject.Properties) { $o[$p.Name] = $p.Value } }
    $pairs = [System.Collections.Generic.List[object]]::new()
    foreach ($f in 'runningVersion', 'approvedVersion', 'lastBuiltVersion', 'targetVersion', 'lastSuccessVersion', 'installedVersion', 'guardModeVersion', 'configuredVersion') {
        if (-not $o.Contains($f) -or -not ($o[$f] -is [string]) -or -not $o[$f]) { continue }
        $cut = Format-PimShownVersion $o[$f]
        if ($cut -cne $o[$f]) { $pairs.Add([pscustomobject]@{ raw = "$($o[$f])"; cut = "$cut" }); $o[$f] = $cut }
    }
    foreach ($t in 'message', 'headline', 'approvedReason', 'lastError') {
        if (-not $o.Contains($t) -or -not ($o[$t] -is [string])) { continue }
        foreach ($pr in @($pairs | Sort-Object { - $_.raw.Length })) {
            $o[$t] = $o[$t].Replace($pr.raw, $pr.cut)
            $bare = $pr.raw -replace '^(?i)v', ''; if ($bare -cne $pr.raw) { $o[$t] = $o[$t].Replace($bare, ($pr.cut -replace '^(?i)v', '')) }
        }
    }
    # R5-04: what is left in the reason (an image-only patch's own number) is cut too
    if ($o.Contains('approvedReason') -and $o['approvedReason'] -is [string]) { $o['approvedReason'] = Format-PimShownReason $o['approvedReason'] }
    return [pscustomobject]$o
}

function Get-PimUpdateStateVerdict {
    <#
      PURE. Everything the GUI shows about this environment's ring, from the recorded document plus the
      version the Manager is ACTUALLY running right now.

      -RunningVersion is the Manager's OWN version (Get-PimSolutionVersion), not the record's. The
      record says what was running when the updater last ran, which can be hours or weeks stale; the
      process answering the request knows what is running NOW, with no Azure call and no guess. Using
      the stale one is how a GUI reports an environment as current after it has been rolled by hand.

      Returns a flat object the endpoint can serialise as-is:
        recorded / malformed / ring / ringLabel / hold / held / behind / failing / stale
        runningVersion / approvedVersion / lastBuiltVersion / targetVersion
        lastRunUtc / lastOutcome / lastAction / lastError / lastSuccessUtc / lastSuccessVersion
        state ('unknown'|'installed'|'current'|'ahead'|'behind'|'held'|'waiting'|'attention'|'failing') / headline / message / recordedAgeHours
        attention / ahead (2026-10-09)
        ringSource ('update run'|'deployment'|'') / noRunYet / ringPending / lastRunRing / configuredRing /
        configuredUtc / source / installedVersion
    #>
    param(
        [object]$Record,
        [AllowEmptyString()][AllowNull()][string]$RunningVersion,
        # A nightly updater that has not reported in this long is not evidence of anything current.
        [int]$StaleAfterHours = 48,
        [datetime]$NowUtc = [datetime]::UtcNow
    )
    $out = [ordered]@{
        recorded           = $false
        malformed          = $false
        ring               = ''
        ringLabel          = (Get-PimUpdateRingLabel -Ring '')
        hold               = $false
        held               = $false
        behind             = $false
        failing            = $false
        attention          = $false   # 2026-10-09: the last run stopped on an operator decision (not a failure)
        ahead              = $false   # 2026-10-09: runs a NEWER version than its ring approves (healthy, green)
        waiting            = $false   # 100.69: the last run waited for the install key (fresh install; not a failure)
        waitReason         = ''       # 'image-proof': the last run waited for the shared image update's proof (not the install key)
        updatesOff         = ''       # UPDATES-SWITCH-WORKS-1: 'off' (the customer's switch) | 'unreadable' | ''
        stale             = $false
        runningVersion     = "$RunningVersion".Trim()
        approvedVersion    = ''
        approvedReason     = ''
        lastBuiltVersion   = ''
        targetVersion      = ''
        lastRunUtc         = ''
        lastOutcome        = ''
        lastAction         = ''
        lastError          = ''
        lastSuccessUtc     = ''
        lastSuccessVersion = ''
        recordedAgeHours   = $null
        state              = 'unknown'
        headline           = 'ring not recorded'
        message            = ''
        # 2026-10-08 -- WHERE the ring shown came from, so the label is never a guess:
        #   'update run' (the updater recorded it) / 'deployment' (the deploy set it on the update job and recorded
        #   it; no run on it yet) / '' (not recorded). noRunYet = installed, the update job has not run yet.
        ringSource         = ''
        noRunYet           = $false
        ringPending        = $false
        lastRunRing        = ''
        configuredRing     = ''
        configuredUtc      = ''
        source             = ''
        # SEC-95: the recorded source is a storage container chosen for this environment (PIM_UPDATE_SOURCE pim-src / blob):
        # its archives carry no signature. Shown on every view of the update status, never only in the job log.
        unsignedSource     = $false
        installedVersion   = ''
        # PIM 95.2i: the update run's check of the engine identity after its last roll (the recorded object, or
        # $null), and whether it found a permission missing. The update itself is not coloured by it -- the roll succeeded;
        # the Home permission banner is where a missing permission turns red.
        enginePermissions  = $null
        permissionsMissing = $false
    }

    if ($null -eq $Record -or ("$Record".Trim() -eq '' -and -not ($Record -is [System.Collections.IDictionary]))) {
        $out.message = 'This environment has not recorded an update run yet, so its ring is not known here. ' +
                       'It is recorded by the nightly update job the first time it runs on a build that reports it.'
        return [pscustomobject]$out
    }

    # A value that is neither a dictionary nor an object with properties is a corrupt store entry.
    $isObj = ($Record -is [System.Collections.IDictionary]) -or ($Record.PSObject -and @($Record.PSObject.Properties).Count -gt 0)
    if (-not $isObj) {
        $out.malformed = $true
        $out.message   = 'The recorded update state could not be read (the stored value is not an update record). ' +
                         'The next update run overwrites it; until then the ring is not known here.'
        return [pscustomobject]$out
    }

    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal

    # ---- 2026-10-08: the DEPLOYMENT's record -- installed, no update run yet ----------------------------------
    # Written by the deploy (New-PimUpdateStateDeployRecord) with the ring it just set on the update job and read
    # back. It answers "which ring" truthfully, and NOTHING else: no approved version, no outcome, no behind.
    if ("$(Get-PimUpdateStateField -Object $Record -Key 'kind')".Trim() -ieq 'deploy') {
        $dRing = "$(Get-PimUpdateStateField -Object $Record -Key 'ring')".Trim()
        if (-not $dRing) {
            $out.malformed = $true
            $out.message   = 'The deployment record carries no ring, so nothing about this environment can be read from it. ' +
                             'The next update run overwrites it.'
            return [pscustomobject]$out
        }
        $dUtc = "$(Get-PimUpdateStateField -Object $Record -Key 'recordedUtc')".Trim()
        $out.recorded         = $true
        $out.noRunYet         = $true
        $out.ringSource       = 'deployment'
        $out.ring             = $dRing
        $out.ringLabel        = (Get-PimUpdateRingLabel -Ring $dRing)
        $out.configuredRing   = $dRing
        $out.configuredUtc    = $dUtc
        $out.hold             = [bool](Get-PimUpdateStateField -Object $Record -Key 'hold')
        $out.held             = $out.hold
        $out.source           = "$(Get-PimUpdateStateField -Object $Record -Key 'source')".Trim()
        $out.installedVersion = "$(Get-PimUpdateStateField -Object $Record -Key 'installedVersion')".Trim()
        $out.lastBuiltVersion = "$(Get-PimUpdateStateField -Object $Record -Key 'lastBuiltVersion')".Trim()
        if (-not $out.runningVersion) { $out.runningVersion = $out.installedVersion }
        $p = [datetime]::MinValue
        if ($dUtc -and [datetime]::TryParse($dUtc, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$p)) {
            $age = ($NowUtc.ToUniversalTime() - $p).TotalHours
            if ($age -lt 0) { $age = 0 }
            $out.recordedAgeHours = [math]::Round($age, 1)
            # A nightly job that has not run in this long after its deployment is itself a finding.
            $out.stale = ($age -gt $StaleAfterHours)
        } else { $out.stale = $true }
        $out.state    = if ($out.held) { 'held' } else { 'installed' }
        $out.headline = $out.ringLabel
        $dBits = New-Object System.Collections.Generic.List[string]
        $dBits.Add("$($out.ringLabel) was set on the update job when this environment was deployed. The update job has not run yet, " +
                   'so no approved version or update outcome is known here; its first scheduled run records them.')
        $out.unsignedSource = (Test-PimUpdateStateUnsignedSource -Source $out.source)
        if ($out.unsignedSource) { $dBits.Add((Get-PimUpdateStateUnsignedSourceText)) }
        if ($out.held) { $dBits.Add((Get-PimUpdateStateHeldText)) }
        if ($out.stale) { $dBits.Add('The update job has not reported since this environment was deployed -- check its executions.') }
        $out.message = ($dBits -join ' ')
        return [pscustomobject]$out
    }

    $ts = "$(Get-PimUpdateStateField -Object $Record -Key 'tsUtc')".Trim()
    $ring = "$(Get-PimUpdateStateField -Object $Record -Key 'ring')".Trim()
    # A record with neither a stamp nor a ring is a document that happens to be stored under this key,
    # not an update record. Saying "ring not recorded" about it is the honest answer.
    if (-not $ts -and -not $ring) {
        $out.malformed = $true
        $out.message   = 'The recorded update state is missing both its timestamp and its ring, so nothing about ' +
                         'this environment can be read from it. The next update run overwrites it.'
        return [pscustomobject]$out
    }

    $out.recorded           = $true
    $out.ring               = $ring
    $out.ringLabel          = (Get-PimUpdateRingLabel -Ring $ring)
    $out.hold               = [bool](Get-PimUpdateStateField -Object $Record -Key 'hold')
    $out.held               = $out.hold
    $out.approvedVersion    = "$(Get-PimUpdateStateField -Object $Record -Key 'approvedVersion')".Trim()
    $out.approvedReason     = "$(Get-PimUpdateStateField -Object $Record -Key 'approvedReason')".Trim()
    $out.lastBuiltVersion   = "$(Get-PimUpdateStateField -Object $Record -Key 'lastBuiltVersion')".Trim()
    $out.targetVersion      = "$(Get-PimUpdateStateField -Object $Record -Key 'targetVersion')".Trim()
    $out.lastRunUtc         = $ts
    $out.lastOutcome        = "$(Get-PimUpdateStateField -Object $Record -Key 'outcome')".Trim()
    $out.lastAction         = "$(Get-PimUpdateStateField -Object $Record -Key 'action')".Trim()
    $out.lastError          = "$(Get-PimUpdateStateField -Object $Record -Key 'error')".Trim()
    $out.lastSuccessUtc     = "$(Get-PimUpdateStateField -Object $Record -Key 'lastSuccessUtc')".Trim()
    $out.lastSuccessVersion = "$(Get-PimUpdateStateField -Object $Record -Key 'lastSuccessVersion')".Trim()
    if (-not $out.runningVersion) { $out.runningVersion = "$(Get-PimUpdateStateField -Object $Record -Key 'runningVersion')".Trim() }

    # A ring recorded as empty is a real, reportable state: the environment updates on a local pin,
    # not on a ring. It is NOT the same as "no record".
    if (-not $ring) { $out.ringLabel = 'no ring (pinned)' }

    # ---- age. Invariant-culture parse only: an ambient-culture parse turns 2026-03-04 into 3 April on
    # a de-DE host, and this value decides whether the GUI calls the record stale.
    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if ($ts -and [datetime]::TryParse($ts, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        $age = ($NowUtc.ToUniversalTime() - $parsed).TotalHours
        if ($age -lt 0) { $age = 0 }
        $out.recordedAgeHours = [math]::Round($age, 1)
        $out.stale = ($age -gt $StaleAfterHours)
    } else {
        # An unreadable stamp is stale by definition: we cannot say the record is recent.
        $out.stale = $true
    }

    $out.ringSource  = 'update run'
    $out.lastRunRing = $ring
    $out.source      = "$(Get-PimUpdateStateField -Object $Record -Key 'source')".Trim()

    # ---- 2026-10-08: a deploy AFTER the last run that changed the ring. The run record is kept as the updater
    # wrote it (New-PimUpdateStateDeployRecord 'annotate'); the ring shown is the one the deploy set, labelled as
    # coming from the deployment, because that is the ring the next run uses.
    $cfgRing = "$(Get-PimUpdateStateField -Object $Record -Key 'configuredRing')".Trim()
    $cfgUtc  = "$(Get-PimUpdateStateField -Object $Record -Key 'configuredUtc')".Trim()
    if ($cfgRing) {
        $out.configuredRing = $cfgRing
        $out.configuredUtc  = $cfgUtc
        $cfgParsed = [datetime]::MinValue
        $cfgLater  = $true
        if ($cfgUtc -and [datetime]::TryParse($cfgUtc, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$cfgParsed) -and
            $parsed -ne [datetime]::MinValue) { $cfgLater = ($cfgParsed -gt $parsed) }
        # RING-AUTHORITY-1 4(d): a run record that says where its ring came from
        # (updateRingSource record | own) holds the EFFECTIVE ring -- a deploy writes the OWN ring, which is not "the ring the
        # next run uses" any more (Invardia's record is). So no "deployment" override then; the configured ring is still shown.
        $runRs = "$(Get-PimUpdateStateField -Object $Record -Key 'updateRingSource')".Trim().ToLowerInvariant()
        if ($runRs -notin @('record', 'own') -and $cfgLater -and (Get-PimUpdateRingLabel -Ring $cfgRing) -ne (Get-PimUpdateRingLabel -Ring $ring)) {
            $out.ringPending = $true
            $out.ring        = $cfgRing
            $out.ringLabel   = (Get-PimUpdateRingLabel -Ring $cfgRing)
            $out.ringSource  = 'deployment'
        }
    }

    $out.failing   = ($out.lastOutcome -eq 'failed')
    $out.attention = ($out.lastOutcome -eq 'attention')
    $out.waiting   = ($out.lastOutcome -eq 'waiting')
    if ($out.waiting -and "$(Get-PimUpdateStateField -Object $Record -Key 'waitReason')".Trim() -eq 'image-proof') { $out.waitReason = 'image-proof' }
    $uoV = "$(Get-PimUpdateStateField -Object $Record -Key 'updatesOff')".Trim().ToLowerInvariant(); if ($uoV -in @('off', 'unreadable')) { $out.updatesOff = $uoV }

    # ---- behind. Only ever asserted when BOTH versions parse. "I cannot compare these" is not "behind",
    # and an environment wrongly painted amber teaches an operator to ignore the colour.
    $rv = ConvertTo-PimUpdateStateVersion -Value $out.runningVersion
    $av = ConvertTo-PimUpdateStateVersion -Value $out.approvedVersion
    if ($rv -and $av -and $rv -lt $av) { $out.behind = $true }
    # ---- 2026-10-09: AHEAD. An environment rolled ahead of its ring on purpose runs the approved version or newer --
    # owner's rule: green when running the latest approved or newer. Asserted from the versions when both parse, else
    # from the run's own 'ahead' outcome (the updater compared them with the highest version it knows).
    if ($rv -and $av) { $out.ahead = ($rv -gt $av) } elseif ($out.lastOutcome -eq 'ahead') { $out.ahead = $true }

    # ---- one state for the colour. Precedence: failure first (something went wrong), then HOLD, then
    # behind, then current.
    # TRAP -- HOLD OUTRANKS BEHIND DELIBERATELY. A held environment is behind BECAUSE it is held; that is
    # what a hold does. Painting it amber-behind reports the consequence and hides the cause, and sends
    # an operator to investigate a state they created on purpose. `behind` stays true as its own flag,
    # so nothing is hidden; only the headline colour changes.
    # 2026-10-09: attention after failing (an operator decision, not a fault); ahead is a GREEN state after behind.
    if     ($out.failing)   { $out.state = 'failing' }
    elseif ($out.attention) { $out.state = 'attention' }
    elseif ($out.waiting)   { $out.state = 'waiting' }   # 100.69: neutral -- a fresh install whose key is not claimed yet
    elseif ($out.held)      { $out.state = 'held' }
    elseif ($out.updatesOff -and $out.behind) { $out.state = 'updates-off' }   # behind BECAUSE updates are switched off (as a hold)
    elseif ($out.behind)    { $out.state = 'behind' }
    elseif ($out.ahead)     { $out.state = 'ahead' }
    else                    { $out.state = 'current' }

    $out.headline = $out.ringLabel

    $bits = New-Object System.Collections.Generic.List[string]
    # The approved version belongs to the ring the last run READ -- name that ring, not a newer configured one.
    $apprLabel = if ($out.ringPending) { Get-PimUpdateRingLabel -Ring $out.lastRunRing } else { $out.ringLabel }
    if ($out.ringPending) {
        $bits.Add("$($out.ringLabel) was set on the update job by a deployment after the last update run, which ran on " +
                  "$(Get-PimUpdateRingLabel -Ring $out.lastRunRing); the next run is the first on $($out.ringLabel). " +
                  'The values below are from that last run.')
    }
    if ($out.held) {
        $bits.Add((Get-PimUpdateStateHeldText))
    }
    if ($out.updatesOff -and $out.behind) { $bits.Add((Get-PimUpdateStateSwitchedOffText -Reason $out.updatesOff -Version $out.approvedVersion)) }
    $runTxt = ("$($out.runningVersion)" -replace '^(?i)v', '')
    if ($out.behind) {
        $bits.Add("It runs $($out.runningVersion); $apprLabel approves $($out.approvedVersion).")
    } elseif ($out.ahead -and $out.approvedVersion) {
        # 2026-10-09 (owner): calm, and true -- rolled ahead of the ring is healthy.
        $bits.Add("Running $runTxt, newer than $apprLabel's approved $($out.approvedVersion).")
    } elseif ($out.approvedVersion -and $out.runningVersion -and $out.approvedVersion -eq $out.runningVersion) {
        $bits.Add("It runs $($out.runningVersion), which is what $apprLabel approves.")
    } elseif (-not $out.approvedVersion) {
        $bits.Add("The last update run read no approved version for $apprLabel.")
    }
    # 2026-10-09 (owner: "i had 3 customer calling me already saying it had failed"): never alarm when PIM keeps running.
    # The step and the recorded detail stay available (lastAction / lastError) for an admin on the Jobs page.
    $keeps = if ($runTxt) { "PIM keeps running $runTxt" } else { 'PIM keeps running its current version' }
    if ($out.failing) {
        $bits.Add("Last update check did not complete (at the '$($out.lastAction)' step) -- $keeps; nothing to do.")
    } elseif ($out.attention) {
        $bits.Add("Last update check needs a look -- $keeps. The details below name the one setting to change.")
    } elseif ($out.waiting -and $out.lastAction -eq 'schema') {
        # SCHEMA-QUIESCE-818: the update waited for a running PIM job and deferred -- the database is never changed under a run.
        $bits.Add("Waiting for a running PIM job to finish -- the database is never changed under a run, and the update is tried again within 15 minutes; $keeps.")
    } elseif ($out.waiting -and $out.waitReason -eq 'image-proof') {
        $bits.Add("Waiting for the image update to finish proving a newer Microsoft image -- the approved release is not fully applied yet, and the next update run finishes it; $keeps.")
    } elseif ($out.waiting) {
        $bits.Add("Waiting for the install key -- the engine claims it within about 5 minutes of install, and the next update run proceeds; $keeps.")
    }
    # 95.2i: the update run checked the engine identity's rights for the version it rolled to.
    $ep = Get-PimUpdateStateField -Object $Record -Key 'enginePermissions'
    if ($null -ne $ep) {
        $out.enginePermissions = $ep
        if ("$(Get-PimUpdateStateField -Object $ep -Key 'state')" -eq 'missing') {
            $out.permissionsMissing = $true
            $epMiss = @(@(Get-PimUpdateStateField -Object $ep -Key 'missingGraph') + @(Get-PimUpdateStateField -Object $ep -Key 'missingAzure') | Where-Object { "$_".Trim() })
            $bits.Add("After the update the engine is missing $($epMiss.Count) permission(s) this version needs ($($epMiss -join ', ')) -- " +
                      'Home > Permissions shows the command a Privileged Role Administrator runs to grant them.')
        }
    }
    $out.unsignedSource = (Test-PimUpdateStateUnsignedSource -Source $out.source)
    if ($out.unsignedSource) { $bits.Add((Get-PimUpdateStateUnsignedSourceText)) }
    if ($out.stale) {
        $bits.Add('The values below are what was last RECORDED, not a live reading -- the update job has not reported recently.')
    }
    $out.message = ($bits -join ' ')

    return [pscustomobject]$out
}

function Read-PimUpdateState {
    <#
      Read the recorded document from pim.Settings. Returns $null when there is none, when there is no
      store, or when the read fails -- the CALLER decides what to say about that, and every caller here
      says "not recorded yet" rather than inventing a ring.
      NEVER throws: this sits behind a GUI panel and behind an unattended job, and neither may die
      because a settings read did.
    #>
    param([AllowEmptyString()][AllowNull()][string]$ConnectionString)
    try {
        if (-not "$ConnectionString".Trim()) { return $null }
        if (-not (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { return $null }
        $v = Get-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimUpdateStateSettingName)
        if (-not $v) { return $null }
        if ($v -is [string]) { try { $v = $v | ConvertFrom-Json } catch { return $v } }   # corrupt => hand it up as-is; the verdict reports malformed
        return $v
    } catch { return $null }
}

function Save-PimUpdateState {
    <#
      Write the record. Returns @{ ok; reason }. NEVER throws, for the same reason Sec.56.6's blob write
      never throws: this runs inside the job that keeps a customer's privileged-access platform current,
      and a reporting write that could fail the run would be strictly worse than no reporting.
    #>
    param(
        [AllowEmptyString()][AllowNull()][string]$ConnectionString,
        [Parameter(Mandatory)][object]$Record,
        # Test seam: inject the writer so the fail-safe behaviour is provable offline with no SQL.
        # Signature: { param($cs, $name, $value) } -- throw to simulate a store failure.
        [scriptblock]$Writer
    )
    try {
        if (-not "$ConnectionString".Trim()) { return @{ ok = $false; reason = 'no SQL store is configured for this job' } }
        $w = $Writer
        if (-not $w) {
            if (-not (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) {
                return @{ ok = $false; reason = 'the SQL settings store is not loaded in this process' }
            }
            $w = { param($cs, $n, $v) Set-PimSqlSetting -ConnectionString $cs -Name $n -Value $v }
        }
        & $w $ConnectionString (Get-PimUpdateStateSettingName) $Record
        return @{ ok = $true; reason = 'recorded' }
    } catch {
        return @{ ok = $false; reason = "$($_.Exception.Message)" }
    }
}

function Get-PimUpdaterSelfRecordWrites {
    <#
      100.50 -- PURE. What the updater records on ITS OWN job at the end of a good run, as ONE ordered set of variables that
      Set-PimAcaJobEnvValues (PIM-ArmContainerApps.ps1) writes in ONE PATCH ("after a good roll the job records the
      applied sequence on itself"):
        PIM_UPDATE_LAST_GOOD          the image this run started from, when the job is about to move off it (§56.5)
        PIM_UPDATE_INVARDIA_SEQ_R<n>  the applied Invardia sequence for THIS ring (§95.4; per ring since 2026-10-09)
        PIM_UPDATE_INVARDIA_SEQ       + the legacy pair beside it, so an older updater image still reads the value and it
        PIM_UPDATE_INVARDIA_SEQ_RING    always says which ring it belongs to
      The sequence is recorded only when it is HIGHER than the one this ring already applied, for a ring 0-3.
      🪤 Lives HERE, not in PIM-InvardiaUpdate.ps1: the updater loads that file only on the Invardia path, and the per-ring
      name rule it used at this step (Get-PimInvardiaSequenceVariableName, 2026-10-09) was therefore UNDEFINED on a pim-src
      environment -- a CommandNotFound that skipped the self-stamp. The name rule (PIM_UPDATE_INVARDIA_SEQ_R<0-3>) is
      repeated below on purpose; Test-PimUpdaterArmBusy proves both give the same name.
      Returns @{ writes = [ordered]; lastGood = [bool]; sequence = [bool]; variable = 'PIM_UPDATE_INVARDIA_SEQ_R<n>' | '' }.
    #>
    param([AllowEmptyString()][AllowNull()][string]$SelfImageNow, [AllowEmptyString()][AllowNull()][string]$TargetImage,
          [AllowEmptyString()][AllowNull()][string]$Ring, [int]$Sequence = 0, [int]$AppliedSequence = 0,
          # COMMUNITY-INCLOUD-UPDATER: the Community channel's counter is its own -> PIM_UPDATE_INVARDIA_CSEQ_R<n>, no legacy pair
          [ValidateSet('code', 'community')][string]$Kind = 'code',
          # SHARED-IMAGE-JOB-ADOPT-1: the code version the image of PIM_UPDATE_LAST_GOOD carries -> PIM_UPDATE_LAST_GOOD_CODE, in the
          # same write ('unknown' when it is not three-part); not passed = not recorded (the adoption is off)
          [AllowNull()][object]$SelfCodeVersion = $null)
    $w = [ordered]@{}
    $lg = [bool]("$SelfImageNow".Trim() -and "$SelfImageNow".Trim() -ne "$TargetImage".Trim())
    if ($lg) { $w['PIM_UPDATE_LAST_GOOD'] = "$SelfImageNow".Trim() }
    if ($lg -and $null -ne $SelfCodeVersion) { $w['PIM_UPDATE_LAST_GOOD_CODE'] = $(if ("$SelfCodeVersion".Trim() -match '^\d+\.\d+\.\d+$') { "$SelfCodeVersion".Trim() } else { 'unknown' }) }
    $n = -1; $var = ''
    if ([int]::TryParse("$Ring".Trim(), [ref]$n) -and $n -ge 0 -and $n -le 3) { $var = $(if ($Kind -eq 'community') { "PIM_UPDATE_INVARDIA_CSEQ_R$n" } else { "PIM_UPDATE_INVARDIA_SEQ_R$n" }) }
    $sq = [bool]($var -and $Sequence -gt 0 -and $Sequence -gt $AppliedSequence)
    if ($sq) {
        $w[$var] = "$Sequence"
        if ($Kind -ne 'community') {
            $w['PIM_UPDATE_INVARDIA_SEQ'] = "$Sequence"
            $w['PIM_UPDATE_INVARDIA_SEQ_RING'] = "$n"
        }
    }
    return @{ writes = $w; lastGood = $lg; sequence = $sq; variable = $var }
}
