# _PimUpdaterJobAlone.ps1 -- ENGINE-NO-UPDATER-RIGHTS-1 (3.1.118): is it read that the update job looks for updates by itself, and that
# the shared image job repairs it? One place for setup (_PimSetupShared.ps1), the updater's converge step, the engine's watchdog and the
# tests.
# PURE: functions only, no side effect on load, no engine file. PS 5.1 + 7. ASCII.

function Get-PimUpdaterJobStandsAlone {
    <#
      PURE. ENGINE-NO-UPDATER-RIGHTS-1 (3.1.118): is it READ, not assumed, that this update job looks for updates by itself? All of it:
        its trigger is a schedule with four starts an hour; it signs in as an identity of its own (not the engine's); its last FINISHED
        execution succeeded, on the image the job has now, and started within the last two hours.
      setup = the first two (schedule and identity) are right: what is left is a run that failed, is old or is still to come.
      -Job: the job as ARM returns it. -Executions: its executions ($null = not readable). Returns @{ ok; reason; setup }; ok only when every part is known.
    #>
    param([AllowNull()][object]$Job, [AllowNull()][object[]]$Executions, [AllowEmptyString()][string]$UpdaterObjectId, [Parameter(Mandatory)][string]$EngineObjectId,
          [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeMinutes = 120)
    $setup = $false
    $no = { param($t) [pscustomobject]@{ ok = $false; reason = $t; setup = $setup } }
    if ($null -eq $Job) { return (& $no 'the update job could not be read') }
    $c = $Job.properties.configuration
    $minutes = @((("$($c.scheduleTriggerConfig.cronExpression)".Trim() -split '\s+')[0]) -split ',' | Where-Object { $_ -match '^\d{1,2}$' })
    $everyHour = "$($c.scheduleTriggerConfig.cronExpression)".Trim() -match '^\S+\s+\*\s+\*\s+\*\s+\*$'
    if ("$($c.triggerType)" -ne 'Schedule' -or -not $everyHour -or $minutes.Count -lt 4) { return (& $no 'the update job does not start by itself every 15 minutes') }
    if (-not "$UpdaterObjectId".Trim()) { return (& $no 'the identity the update job signs in as could not be read') }
    if ("$UpdaterObjectId".Trim() -ieq "$EngineObjectId".Trim()) { return (& $no 'the update job signs in as the engine, not as an identity of its own') }
    $setup = $true
    if ($null -eq $Executions) { return (& $no 'the runs of the update job could not be read') }
    $toUtc = { param($v) if ($v -is [datetime]) { return $v.ToUniversalTime() }; if ($v -is [datetimeoffset]) { return $v.UtcDateTime }
        $d = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d.UtcDateTime }; return $null }
    $runs = [System.Collections.Generic.List[object]]::new()
    foreach ($x in $Executions) {
        if ($null -eq $x -or "$($x.properties.status)" -in @('Running', 'Processing')) { continue }
        $runs.Add([pscustomobject]@{ status = "$($x.properties.status)"; startUtc = (& $toUtc $x.properties.startTime); image = "$(@($x.properties.template.containers)[0].image)".Trim() })
    }
    if (-not $runs.Count) { return (& $no 'the update job has no finished run yet') }
    if (@($runs.ToArray() | Where-Object { $null -eq $_.startUtc }).Count) { return (& $no 'the start time of a run of the update job could not be read') }
    $last = @($runs.ToArray() | Sort-Object startUtc -Descending)[0]
    if ($last.status -ne 'Succeeded') { return (& $no "the last run of the update job ended as '$($last.status)'") }
    if ($last.startUtc -lt $NowUtc.ToUniversalTime().AddMinutes(-$MaxAgeMinutes)) { return (& $no "the last run of the update job started at $($last.startUtc.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC, too long ago") }
    $jobImage = "$(@($Job.properties.template.containers)[0].image)".Trim()
    if (-not $jobImage -or -not $last.image -or $last.image -ine $jobImage) { return (& $no 'the update job has not run on its present image yet') }
    return [pscustomobject]@{ ok = $true; setup = $true; reason = "it starts itself every 15 minutes, signs in as itself, and its last run succeeded ($($last.startUtc.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC)" }
}

function Get-PimImageJobResourceName { <# PURE. LITERAL. The shared image job, the same name as Get-PimIuDefaultJobName (PIM-ArmContainerApps.ps1). #> return 'caj-pim-image-patch' }
function Get-PimImageJobHealsTagName { <# PURE. LITERAL. The tag the shared image job writes on ITSELF at the end of each good run. #> return 'invardia-iu-healsupdater' }

function Get-PimImageJobHealsUpdater {
    <#
      PURE. UPDATER-HEAL-1: does the shared image job say that it repairs the update job, and is that fresh? -Job: the image job as ARM returns
      it ($null with no -ReadError = there is none). The tag's value is exactly 'yes;yyyy-MM-ddTHH:mm:ssZ' (the end of its last good run, UTC).
      Anything else -- no job, no tag, another text, older than two hours, more than five minutes ahead -- counts as not there.
      Returns @{ heals; state = 'yes' | 'missing' | 'unread'; reason; lastGoodUtc }. 'unread' = Azure did not answer: never taken for a yes.
    #>
    param([AllowNull()][object]$Job, [AllowEmptyString()][string]$ReadError = '', [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeMinutes = 120)
    $out = { param($h, $s, $t, $at) [pscustomobject]@{ heals = $h; state = $s; reason = $t; lastGoodUtc = $at } }
    if ("$ReadError" -match '\b404\b|ResourceNotFound') { return (& $out $false 'missing' 'there is no image job here' $null) }   # Azure's own "does not exist"
    if ("$ReadError".Trim()) { return (& $out $false 'unread' "the image job could not be read ($("$ReadError".Trim()))" $null) }
    if ($null -eq $Job) { return (& $out $false 'missing' 'there is no image job here' $null) }
    $tags = $null
    if ($Job -is [System.Collections.IDictionary]) { $tags = $Job['tags'] } elseif ($Job.PSObject.Properties['tags']) { $tags = $Job.tags }
    $v = $null; $n = Get-PimImageJobHealsTagName
    if ($tags -is [System.Collections.IDictionary]) { $v = $tags[$n] } elseif ($null -ne $tags -and $tags.PSObject.Properties[$n]) { $v = $tags.$n }
    if (-not "$v") { return (& $out $false 'missing' 'the image job does not say yet that it repairs the update job' $null) }
    $m = [regex]::Match("$v", '\Ayes;([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)\z'); $at = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if (-not $m.Success -or -not [datetime]::TryParseExact($m.Groups[1].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$at)) {
        return (& $out $false 'missing' 'the image job does not say that it repairs the update job' $null)
    }
    $now = $NowUtc.ToUniversalTime(); $when = $at.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    if ($at -gt $now.AddMinutes(5)) { return (& $out $false 'missing' "the time of the image job's last good run lies in the future ($when UTC)" $at) }
    if ($at -lt $now.AddMinutes(-$MaxAgeMinutes)) { return (& $out $false 'missing' "the image job's last good run was at $when UTC, too long ago" $at) }
    return (& $out $true 'yes' "the image job repairs the update job (its last good run: $when UTC)" $at)
}

function Get-PimEngineUpdaterRightsRemovable {
    <#
      PURE. The FOUR readings: the three of Get-PimUpdaterJobStandsAlone, and Get-PimImageJobHealsUpdater. Only when all four are read as right
      may a right of the engine on the update job be taken away. repairedByImage = the image job repairs the update job and that job is set up
      right, whatever its last run says: a right that is NOT there is then not missed and never given back.
      Returns @{ ok; reason; image = the image job's own answer; repairedByImage }.
    #>
    param([AllowNull()][object]$Job, [AllowNull()][object[]]$Executions, [AllowEmptyString()][string]$UpdaterObjectId, [Parameter(Mandatory)][string]$EngineObjectId,
          [AllowNull()][object]$ImageJob, [AllowEmptyString()][string]$ImageJobError = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $img = Get-PimImageJobHealsUpdater -Job $ImageJob -ReadError $ImageJobError -NowUtc $NowUtc
    $one = Get-PimUpdaterJobStandsAlone -Job $Job -Executions $Executions -UpdaterObjectId $UpdaterObjectId -EngineObjectId $EngineObjectId -NowUtc $NowUtc
    $by = [bool]($img.heals -and $one.setup)
    if (-not $one.ok) { return [pscustomobject]@{ ok = $false; reason = $one.reason; image = $img; repairedByImage = $by } }
    if (-not $img.heals) { return [pscustomobject]@{ ok = $false; reason = $img.reason; image = $img; repairedByImage = $by } }
    return [pscustomobject]@{ ok = $true; reason = "$($one.reason); $($img.reason)"; image = $img; repairedByImage = $by }
}
