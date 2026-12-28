<#
.SYNOPSIS
    DB-JOB-ALERT-1 -- says when the database setup job was started or changed outside an update: when, and by whom if known.

.DESCRIPTION
    The scheduler job 'database-job-check' (every 15 minutes, every edition) reads, with GET only and with rights the engine already has:
      * the jobs of the installation's own resource group: the database setup job, and any other job that has the same identity;
      * Azure's activity log of those jobs: who started or changed them. An entry arrives a few minutes after the event;
      * the runs of those jobs and the time of their last change, to see whether the log is complete.
    Not said, because it is an update:
      * what the updater's identity did while the updater or the image-update job was running (an update, a retry, a rollback, new
        images on all jobs). The same identity at another time is said. The image-update job changes the image only: a command, setting
        or identity that it changed is said;
      * the installer run again: a person who made the installation or is a SuperAdmin, who changed the web app, the engine job or the
        updater job (two of them) around the same time;
      * the runs of a job on a schedule.
    The record is pim.Settings 'DatabaseJobCheck'. The first run writes the time the check begins; nothing before it is ever said.
    Each event is a line on the Dashboard for 7 days. At most one mail a day, with everything since the last one; what a mail could not
    say stays open for the next one. Work by Invardia support is a line, but alone it sends no mail.
    A log that cannot be read, or that lacks what the job itself shows, is "could not be checked" -- never "nothing happened".
    PURE functions first; the job takes its readers and writers as script blocks. ASCII only; PS 5.1 + 7; no modules.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimDbJobWatchSettingName { <# PURE. LITERAL. The pim.Settings row the job writes and the Manager reads. #> return 'DatabaseJobCheck' }
function Get-PimDbJobWatchJobType { <# PURE. LITERAL. #> return 'database-job-check' }
function Get-PimDbJobWatchAlertEvent { <# PURE. LITERAL. The alert's own switch on the Alerting page. #> return 'database-job' }
function Get-PimDbJobWatchTimes {
    <# PURE. LITERAL. Minutes / days: overlap = read again behind the last good check (the log lags); settle = how long an entry may be
       missing before that counts; match = an entry and a run this close are the same event; setup = a new installation's own setup. #>
    return @{ overlapMinutes = 360; settleMinutes = 30; matchMinutes = 10; setupMinutes = 120; staleMinutes = 120; showDays = 7; keepDays = 30; goneDays = 1; maxLogDays = 85
        mailEveryHours = 24; mailRetryMinutes = 60; openKeepDays = 90      # one mail a day; a mail that did not go out is tried again; an event no mail has said is kept
        installBeforeMinutes = 120; installAfterMinutes = 60               # the installer's other changes around an event
        runBeforeMinutes = 2; runAfterMinutes = 3; runReachHours = 12 }    # an entry belongs to a run
}

function Get-PimDbJobWatchField {
    # PURE. A property of an object or a dictionary ($null when absent).
    param([AllowNull()][object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function ConvertTo-PimDbJobWatchTime {
    # PURE. A stored or received time -> [datetime] in UTC, or $null. (PowerShell 7 turns a JSON time into a [datetime] by itself.)
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    $o = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse("$Value".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $o.UtcDateTime }
    return $null
}
function ConvertTo-PimDbJobWatchStamp {
    # PURE. A time as 'yyyy-MM-ddTHH:mm:ssZ'; '' = none.
    param([AllowNull()][object]$Value)
    $t = ConvertTo-PimDbJobWatchTime $Value
    if ($null -eq $t) { return '' }
    return $t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Get-PimDbJobWatchIdentities {
    # PURE. A resource's user-assigned identities as @( @{ id; clientId; principalId } ).
    param([AllowNull()][object]$Resource)
    $ua = Get-PimDbJobWatchField (Get-PimDbJobWatchField $Resource 'identity') 'userAssignedIdentities'
    if ($null -eq $ua) { return @() }
    $names = if ($ua -is [System.Collections.IDictionary]) { @($ua.Keys) } else { @($ua.PSObject.Properties | ForEach-Object { $_.Name }) }
    return @(foreach ($n in $names) { $v = Get-PimDbJobWatchField $ua "$n"; @{ id = "$n"; clientId = "$(Get-PimDbJobWatchField $v 'clientId')".Trim(); principalId = "$(Get-PimDbJobWatchField $v 'principalId')".Trim() } })
}
function Get-PimDbJobWatchEnv {
    # PURE. One setting of a job (any container); '' when absent.
    param([AllowNull()][object]$Job, [string]$Name)
    foreach ($c in @(Get-PimDbJobWatchField (Get-PimDbJobWatchField (Get-PimDbJobWatchField $Job 'properties') 'template') 'containers')) {
        foreach ($e in @(Get-PimDbJobWatchField $c 'env')) { if ($e -and "$(Get-PimDbJobWatchField $e 'name')" -eq $Name) { return "$(Get-PimDbJobWatchField $e 'value')".Trim() } }
    }
    return ''
}

function Get-PimDbJobWatchShape {
    # PURE. What an image update never changes on a job -- commands, arguments, settings, identities -- as one hash (no value is kept).
    param([AllowNull()][object]$Job)
    $t = Get-PimDbJobWatchField (Get-PimDbJobWatchField $Job 'properties') 'template'; $out = [System.Collections.Generic.List[string]]::new()
    foreach ($set in 'initContainers', 'containers') {
        foreach ($c in @(Get-PimDbJobWatchField $t $set | Where-Object { $_ })) {
            $out.Add("$set|$(Get-PimDbJobWatchField $c 'name')")
            foreach ($n in 'command', 'args') { foreach ($v in @(Get-PimDbJobWatchField $c $n | Where-Object { $null -ne $_ })) { $out.Add("$n|$v") } }
            foreach ($l in @(@(Get-PimDbJobWatchField $c 'env' | Where-Object { $_ -and "$(Get-PimDbJobWatchField $_ 'name')" -cne 'IU_IMAGE_DIGEST' }) |
                ForEach-Object { "env|$(Get-PimDbJobWatchField $_ 'name')=$(Get-PimDbJobWatchField $_ 'value')|$(Get-PimDbJobWatchField $_ 'secretRef')" } | Sort-Object)) { $out.Add($l) }
        }
    }
    $id = Get-PimDbJobWatchField $Job 'identity'; $out.Add("identity|$("$(Get-PimDbJobWatchField $id 'type')" -replace '\s', '')".ToLowerInvariant())
    foreach ($l in @(Get-PimDbJobWatchIdentities -Resource $Job | ForEach-Object { "identity|$($_.id)".ToLowerInvariant() } | Sort-Object)) { $out.Add($l) }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($out.ToArray() -join "`n")))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function Select-PimDbJobWatchJobs {
    <#
      PURE. The jobs to look at: the database setup job (-JobName) and every other job that has the identity it signs in to the
      database with (PIM_DBINIT_MI_CLIENT_ID; not set = its one user-assigned identity). -Known: jobs an earlier run looked at that
      no longer have the identity or are gone (their record rows) -- still looked at for a day.
      Returns @( @{ id; name; main; manual; shape; modifiedUtc; modifiedBy; modifiedByType; createdUtc; createdBy } ), the database job first.
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [Parameter(Mandatory)][string]$JobName, [AllowEmptyCollection()][object[]]$Known = @())
    $all = @($Jobs | Where-Object { $_ -and "$(Get-PimDbJobWatchField $_ 'id')".Trim() })
    $mainJob = @($all | Where-Object { "$(Get-PimDbJobWatchField $_ 'name')" -ieq $JobName })[0]
    $identity = ''
    if ($mainJob) {
        $ids = @(Get-PimDbJobWatchIdentities -Resource $mainJob); $cid = Get-PimDbJobWatchEnv -Job $mainJob -Name 'PIM_DBINIT_MI_CLIENT_ID'
        $hit = @($ids | Where-Object { $cid -and $_.clientId -ieq $cid })[0]
        if (-not $hit -and -not $cid -and $ids.Count -eq 1) { $hit = $ids[0] }
        if ($hit) { $identity = "$($hit.id)" }
    }
    $knownIds = @($Known | Where-Object { $_ } | ForEach-Object { "$(Get-PimDbJobWatchField $_ 'id')" })
    $rows = foreach ($j in $all) {
        $isMain = ($mainJob -and "$(Get-PimDbJobWatchField $j 'id')" -ieq "$(Get-PimDbJobWatchField $mainJob 'id')")
        $same = ($identity -and @(Get-PimDbJobWatchIdentities -Resource $j | Where-Object { $_.id -ieq $identity }).Count -gt 0)
        if (-not $isMain -and -not $same -and $knownIds -notcontains "$(Get-PimDbJobWatchField $j 'id')") { continue }
        $sd = Get-PimDbJobWatchField $j 'systemData'
        $trig = "$(Get-PimDbJobWatchField (Get-PimDbJobWatchField (Get-PimDbJobWatchField $j 'properties') 'configuration') 'triggerType')"
        [pscustomobject]@{ id = "$(Get-PimDbJobWatchField $j 'id')"; name = "$(Get-PimDbJobWatchField $j 'name')"; main = [bool]$isMain; has = [bool]($isMain -or $same); manual = ($trig -ieq 'Manual'); shape = (Get-PimDbJobWatchShape -Job $j)
            modifiedUtc = (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $sd 'lastModifiedAt')); modifiedBy = "$(Get-PimDbJobWatchField $sd 'lastModifiedBy')".Trim(); modifiedByType = "$(Get-PimDbJobWatchField $sd 'lastModifiedByType')".Trim()
            createdUtc = (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $sd 'createdAt')); createdBy = "$(Get-PimDbJobWatchField $sd 'createdBy')".Trim() }
    }
    $rows = @($rows | Where-Object { $_ })
    foreach ($k in @($Known | Where-Object { $_ })) {
        $kid = "$(Get-PimDbJobWatchField $k 'id')"; if (-not $kid -or @($rows | Where-Object { $_.id -ieq $kid }).Count) { continue }
        $rows += [pscustomobject]@{ id = $kid; name = "$(Get-PimDbJobWatchField $k 'name')"; main = [bool](Get-PimDbJobWatchField $k 'main'); has = $false; manual = $false; shape = ''
            modifiedUtc = $null; modifiedBy = ''; modifiedByType = ''; createdUtc = $null; createdBy = '' }
    }
    return @($rows | Sort-Object -Property @{ Expression = 'main'; Descending = $true }, @{ Expression = 'name'; Descending = $false })
}

function Get-PimDbJobWatchUpdater {
    <#
      PURE. The identity the updater signs in as, in both forms Azure uses: @{ ok; id (the job's); principals[]; clients[]; reason }. The activity log's
      caller is the principal id; the job's "last changed by" is the client id. A system-assigned identity shows only its principal id.
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [string[]]$Names = @())
    $job = $null
    foreach ($n in @($Names | Where-Object { "$_".Trim() })) { $job = @($Jobs | Where-Object { $_ -and "$(Get-PimDbJobWatchField $_ 'name')" -ieq $n })[0]; if ($job) { break } }
    if (-not $job) { return @{ ok = $false; principals = @(); clients = @(); reason = 'the updater of this installation was not found' } }
    $cid = Get-PimDbJobWatchEnv -Job $job -Name 'PIM_ManagedIdentityClientId'
    if ($cid) {
        $hit = @(Get-PimDbJobWatchIdentities -Resource $job | Where-Object { $_.clientId -ieq $cid })[0]
        if ($hit -and $hit.principalId) { return @{ ok = $true; id = "$(Get-PimDbJobWatchField $job 'id')"; principals = @($hit.principalId); clients = @($cid); reason = '' } }
        return @{ ok = $false; principals = @(); clients = @(); reason = 'the identity of the updater could not be read' }
    }
    $sys = "$(Get-PimDbJobWatchField (Get-PimDbJobWatchField $job 'identity') 'principalId')".Trim()
    if ($sys) { return @{ ok = $true; id = "$(Get-PimDbJobWatchField $job 'id')"; principals = @($sys); clients = @(); reason = '' } }
    return @{ ok = $false; principals = @(); clients = @(); reason = 'the identity of the updater could not be read' }
}

function ConvertTo-PimDbJobWatchRuns {
    # PURE. A job's executions -> @( @{ kind (updater|image); fromUtc; toUtc } ). A run that is still going lasts until now.
    param([AllowEmptyCollection()][object[]]$Executions = @(), [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][datetime]$NowUtc)
    return @(foreach ($x in @($Executions | Where-Object { $_ })) {
        $p = Get-PimDbJobWatchField $x 'properties'; $s = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $p 'startTime'); if ($null -eq $s) { continue }
        $e = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $p 'endTime')
        [pscustomobject]@{ kind = $Kind; fromUtc = $s; toUtc = $(if ($null -eq $e) { $NowUtc } else { $e }) }
    })
}
function Get-PimDbJobWatchRunAt {
    <#
      PURE. Which recorded run a moment belongs to: 'updater' | 'image' | 'none' | 'before' (its run is not in the list any
      more) | 'unknown' (the runs could not be read, or none are listed). -Runs: @{ ok; rows = ConvertTo-PimDbJobWatchRuns of both jobs }.
    #>
    param([Parameter(Mandatory)][hashtable]$Runs, [Parameter(Mandatory)][datetime]$AtUtc, [Parameter(Mandatory)][datetime]$NowUtc)
    $tm = Get-PimDbJobWatchTimes; $rows = @($Runs.rows | Where-Object { $_ })
    $in = @($rows | Where-Object { $AtUtc -ge $_.fromUtc.AddMinutes(-$tm.runBeforeMinutes) -and $AtUtc -le $_.toUtc.AddMinutes($tm.runAfterMinutes) } | ForEach-Object { $_.kind })
    if ($in -contains 'updater') { return 'updater' }
    if (-not $Runs.ok) { return 'unknown' }
    if ($in -contains 'image') { return 'image' }
    $first = @($rows | Where-Object { $_.kind -eq 'updater' } | ForEach-Object { $_.fromUtc } | Sort-Object)
    if (-not $first.Count) { return 'unknown' }
    if ($AtUtc -lt $first[0] -or $AtUtc -lt $NowUtc.AddHours(-$tm.runReachHours)) { return 'before' }
    return 'none'
}

function Get-PimDbJobWatchInstall {
    <#
      PURE. Was an event made by the installer run again? 'yes' | 'wait' (its other changes may still come) | 'no' | 'unknown'. Both
      are needed: who it was (-Installers.ids: who made the installation and the SuperAdmins, by sign-in name, object id or app id),
      and the same one's changes of at least two of the web app, the engine job and the updater job around it, in Azure's own log
      (-Installers.writes: @( @{ target; caller; appId; oid; atUtc } )). -Installers.idsRead / .writesRead: could they be read.
    #>
    param([AllowNull()][hashtable]$Installers, [string]$Caller = '', [string]$AppId = '', [string]$ObjectId = '', [Parameter(Mandatory)][datetime]$AtUtc, [Parameter(Mandatory)][datetime]$NowUtc)
    if ($null -eq $Installers) { return 'no' }
    $tm = Get-PimDbJobWatchTimes; $c = "$Caller".Trim(); $o = "$ObjectId".Trim()
    $me = @(@($c, $o) + $(if ($c -notmatch '@') { "$AppId".Trim() }) | Where-Object { $_ })   # a person's app id is only the tool the person used
    if (-not $me.Count) { return 'no' }
    $is = [bool]@($me | Where-Object { @($Installers.ids) -contains $_ }).Count
    if (-not $is -and $Installers.idsRead) { return 'no' }
    if (-not $Installers.writesRead) { return 'unknown' }
    $did = @($Installers.writes | Where-Object { $_ -and $_.atUtc -ge $AtUtc.AddMinutes(-$tm.installBeforeMinutes) -and $_.atUtc -le $AtUtc.AddMinutes($tm.installAfterMinutes) -and
        (($c -and "$($_.caller)" -ieq $c) -or ($o -and "$($_.oid)" -ieq $o)) } | ForEach-Object { $_.target } | Select-Object -Unique)
    if ($did.Count -ge 2) { return $(if ($is) { 'yes' } else { 'unknown' }) }
    if ($is -and $NowUtc -lt $AtUtc.AddMinutes($tm.installAfterMinutes)) { return 'wait' }
    return 'no'
}

function Get-PimDbJobWatchLogPath {
    # PURE. The activity log of ONE job or app from -FromUtc to -ToUtc.
    param([Parameter(Mandatory)][string]$JobId, [Parameter(Mandatory)][datetime]$FromUtc, [Parameter(Mandatory)][datetime]$ToUtc)
    $sub = if ($JobId -match '(?i)^/subscriptions/([^/]+)/') { $Matches[1] } else { throw 'the job id is not an Azure resource id' }
    $f = "eventTimestamp ge '$(ConvertTo-PimDbJobWatchStamp $FromUtc)' and eventTimestamp le '$(ConvertTo-PimDbJobWatchStamp $ToUtc)' and resourceUri eq '$JobId'"
    return "/subscriptions/$sub/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&`$filter=$([uri]::EscapeDataString($f))"
}

function ConvertFrom-PimDbJobWatchLog {
    <#
      PURE. The log's entries of one job or app -> one row per start or change: @{ key; kind (start|change); atUtc; caller; appId; oid; name }.
      One operation writes several entries (Started, Accepted, Succeeded) with the same operation id: one row, at its first time.
      Azure refused it (Failed and never accepted) = no row. Only 'Started' so far = no row until -SettleMinutes have passed.
    #>
    param([AllowEmptyCollection()][object[]]$Entries = @(), [Parameter(Mandatory)][datetime]$NowUtc, [int]$SettleMinutes = 30)
    $by = [ordered]@{}
    foreach ($e in @($Entries | Where-Object { $_ })) {
        $op = "$(Get-PimDbJobWatchField (Get-PimDbJobWatchField $e 'operationName') 'value')"
        $kind = if ($op -match '(?i)^Microsoft\.App/jobs/start/action$') { 'start' } elseif ($op -match '(?i)^Microsoft\.App/(jobs|containerApps)/write$') { 'change' } else { continue }
        $at = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $e 'eventTimestamp'); if ($null -eq $at) { continue }
        $id = "$(Get-PimDbJobWatchField $e 'operationId')".Trim(); if (-not $id) { $id = "$(Get-PimDbJobWatchField $e 'correlationId')".Trim() }
        if (-not $id) { $id = ConvertTo-PimDbJobWatchStamp $at }
        $k = "$kind|$id".ToLowerInvariant()
        if (-not $by.Contains($k)) { $by[$k] = @{ key = $k; kind = $kind; atUtc = $at; caller = ''; appId = ''; oid = ''; name = ''; states = @() } }
        $r = $by[$k]; if ($at -lt $r.atUtc) { $r.atUtc = $at }
        $r.states += "$(Get-PimDbJobWatchField (Get-PimDbJobWatchField $e 'status') 'value')"
        $cl = Get-PimDbJobWatchField $e 'claims'
        if (-not $r.caller) { $r.caller = "$(Get-PimDbJobWatchField $e 'caller')".Trim() }
        if (-not $r.appId) { $r.appId = "$(Get-PimDbJobWatchField $cl 'appid')".Trim() }
        if (-not $r.oid) { $r.oid = "$(Get-PimDbJobWatchField $cl 'http://schemas.microsoft.com/identity/claims/objectidentifier')".Trim() }
        if (-not $r.name) { $r.name = "$(Get-PimDbJobWatchField $cl 'name')".Trim() }
    }
    return @(foreach ($r in @($by.Values)) {
        $done = @($r.states | Where-Object { $_ -match '(?i)^(Accepted|Succeeded)$' }).Count
        if (-not $done) {
            if (@($r.states | Where-Object { $_ -match '(?i)^Failed$' }).Count) { continue }
            if (($NowUtc - $r.atUtc).TotalMinutes -lt $SettleMinutes) { continue }
        }
        [pscustomobject]@{ key = $r.key; kind = $r.kind; atUtc = $r.atUtc; caller = $r.caller; appId = $r.appId; oid = $r.oid; name = $r.name }
    })
}

function Test-PimDbJobWatchSupport {
    # PURE. Was it the Invardia Support app? By its app id only, never by a name.
    param([string]$Caller = '', [string]$AppId = '', [string]$SupportAppId = '')
    $s = "$SupportAppId".Trim(); $c = "$Caller".Trim()
    return [bool]($s -and $c -notmatch '@' -and ("$AppId".Trim() -ieq $s -or $c -ieq $s))
}
function Get-PimDbJobWatchWho {
    # PURE. The name a line shows: a person's sign-in name; Invardia support; else the app's id; '' = not known.
    param([string]$Caller = '', [string]$AppId = '', [string]$Name = '', [string]$SupportAppId = '')
    $c = "$Caller".Trim(); $a = "$AppId".Trim()
    if ($c -match '@') { return ($c -replace '(?i)^live\.com#', '') }
    if (Test-PimDbJobWatchSupport -Caller $c -AppId $a -SupportAppId $SupportAppId) { return 'Invardia support' }
    if ("$Name".Trim() -and "$Name" -notmatch '(?i)invardia') { return "$Name".Trim() }   # that name is for the Support app only
    if ($a) { return "the app with application id $a" }
    if ($c) { return "the app with object id $c" }
    return ''
}

function Get-PimDbJobWatchTimeText { <# PURE. A time as the lines show it. #> param([AllowNull()][object]$Value) $t = ConvertTo-PimDbJobWatchTime $Value; if ($null -eq $t) { return '' }; return ($t.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC') }

function Get-PimDbJobWatchText {
    # PURE. One event in one line.
    param([Parameter(Mandatory)][object]$Row)
    $did = $(if ("$(Get-PimDbJobWatchField $Row 'kind')" -eq 'change') { 'changed' } else { 'started' })
    $what = $(if ([bool](Get-PimDbJobWatchField $Row 'main')) { 'The database setup job' } else { "The job $(Get-PimDbJobWatchField $Row 'job'), which uses the same database identity," })
    $who = "$(Get-PimDbJobWatchField $Row 'who')".Trim()
    return "$what was $did outside an update on $(Get-PimDbJobWatchTimeText (Get-PimDbJobWatchField $Row 'atUtc'))" + $(if ($who) { " by $who." } else { '. We could not see who did it.' })
}
function Get-PimDbJobWatchCollectedText {
    # PURE. Several events in one line.
    param([Parameter(Mandatory)][object[]]$Rows)
    $s = @($Rows | Sort-Object -Property @{ Expression = { ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'atUtc') } })
    return "The database setup job was started or changed $($s.Count) times outside an update between $(Get-PimDbJobWatchTimeText (Get-PimDbJobWatchField $s[0] 'atUtc')) and $(Get-PimDbJobWatchTimeText (Get-PimDbJobWatchField $s[-1] 'atUtc'))."
}

function Get-PimDbJobWatchMails {
    # PURE. The ONE mail for the events no mail has said yet: @( @{ Title; Detail; Findings[] } ), empty without an event that asks for one.
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $r = @($Rows | Where-Object { $_ })
    if (-not @($r | Where-Object { -not [bool](Get-PimDbJobWatchField $_ 'support') }).Count) { return @() }   # Invardia support alone sends no mail
    if ($r.Count -gt 1) {
        $lines = @($r | Sort-Object -Property @{ Expression = { ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'atUtc') } } | ForEach-Object { Get-PimDbJobWatchText -Row $_ })
        return @(@{ Title = 'The database setup job was started or changed several times outside an update'; Detail = (Get-PimDbJobWatchCollectedText -Rows $r)
            Findings = @($lines | Select-Object -Last 50 | ForEach-Object { @{ kind = 'Database setup job'; name = $_ } }) })
    }
    $did = $(if ("$(Get-PimDbJobWatchField $r[0] 'kind')" -eq 'change') { 'changed' } else { 'started' })
    return @(@{ Title = "The database setup job was $did outside an update"; Detail = (Get-PimDbJobWatchText -Row $r[0]); Findings = @() })
}
function Test-PimDbJobWatchMailDue {
    <#
      PURE. May a mail go out now? At most one in 24 hours. -Mail: @{ lastUtc; tryUtc; tryState }. tryState 'sending' = a run ended before
      it knew whether its mail went out: that day is counted as used, and the events go into the next day's mail. 'notSent' = tried again after an hour.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Mail, [Parameter(Mandatory)][datetime]$NowUtc)
    $tm = Get-PimDbJobWatchTimes; $last = ConvertTo-PimDbJobWatchTime $Mail.lastUtc; $try = ConvertTo-PimDbJobWatchTime $Mail.tryUtc
    if ($null -ne $last -and ($NowUtc - $last).TotalHours -lt $tm.mailEveryHours) { return $false }
    if ($null -ne $try -and "$($Mail.tryState)" -eq 'sending' -and ($NowUtc - $try).TotalHours -lt $tm.mailEveryHours) { return $false }
    if ($null -ne $try -and "$($Mail.tryState)" -eq 'notSent' -and ($NowUtc - $try).TotalMinutes -lt $tm.mailRetryMinutes) { return $false }
    return $true
}
function Get-PimDbJobWatchTodo { <# PURE. LITERAL. What the mail asks for. #> return 'If this was planned, nothing needs to be done. If nobody knows about it, contact Invardia support.' }

function Resolve-PimDbJobWatchRecord {
    # PURE. The stored value (text or object) -> object, or $null when nothing is stored. Text that is not JSON throws.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { if (-not $Value.Trim() -or $Value.Trim() -eq 'null') { return $null }; return ($Value | ConvertFrom-Json) }
    return $Value
}

function Get-PimDbJobWatchNotice {
    <#
      PURE. What the Dashboard shows from the stored record: @{ notices[] (@{ id; sev; tab; blocking; text }); notChecked }. Events of the
      last 7 days, more than 3 = one line. notChecked = no good check for 2 hours. Nothing stored = nothing, and not counted.
    #>
    param([AllowNull()][object]$Record, [datetime]$NowUtc = [datetime]::UtcNow)
    $rec = Resolve-PimDbJobWatchRecord $Record; $tm = Get-PimDbJobWatchTimes
    if ($null -eq $rec -or $null -eq (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $rec 'startUtc'))) { return @{ notices = @(); notChecked = $false } }
    $now = ConvertTo-PimDbJobWatchTime $NowUtc
    $ok = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $rec 'lastOkUtc'); if ($null -eq $ok) { $ok = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $rec 'startUtc') }
    $rows = @(@(Get-PimDbJobWatchField $rec 'events') | Where-Object { $_ -and $null -ne (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'atUtc')) -and ($now - (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'atUtc'))).TotalDays -le $tm.showDays })
    $lines = if ($rows.Count -gt 3) { @([ordered]@{ id = 'database-job-many'; sev = 'amber'; tab = 'jobs'; blocking = $false; text = (Get-PimDbJobWatchCollectedText -Rows $rows) }) }
             else { @($rows | ForEach-Object { [ordered]@{ id = "database-job-$("$(Get-PimDbJobWatchField $_ 'key')" -replace '[^A-Za-z0-9-]', '-')"; sev = 'amber'; tab = 'jobs'; blocking = $false; text = (Get-PimDbJobWatchText -Row $_) } }) }
    return @{ notices = @($lines); notChecked = (($now - $ok).TotalMinutes -gt $tm.staleMinutes) }
}

function Compare-PimDbJobWatch {
    <#
      PURE. One job's log rows and what the job itself shows -> @{ events[]; gap; shape; shapeUtc }. events = the starts and changes that are
      not an update: @{ key; kind; job; main; atUtc; who; support; src }. gap = '' or why the log cannot be complete.
      -UpdateRuns: the runs of the updater and the image-update job. -Installers: Get-PimDbJobWatchInstall. -Seen: the job's row of the
      record (shape = Get-PimDbJobWatchShape at shapeUtc); shape / shapeUtc = what to keep.
      A run or change the job shows and the log does not have, after -SettleMinutes: the log is known to answer (-LogAnswers) = an event
      without a name (a change: the name the job itself carries); else a gap. A scheduled job's runs are never compared.
    #>
    param([Parameter(Mandatory)][object]$Job, [AllowEmptyCollection()][object[]]$LogRows = @(), [AllowNull()][object[]]$Runs = $null, [bool]$LogAnswers,
          [Parameter(Mandatory)][hashtable]$Updater, [Parameter(Mandatory)][datetime]$SinceUtc, [Parameter(Mandatory)][datetime]$NowUtc, [string]$SupportAppId = '', [AllowNull()][object]$Setup = $null,
          [hashtable]$UpdateRuns = @{ ok = $false; rows = @() }, [AllowNull()][hashtable]$Installers = $null, [AllowNull()][object]$Seen = $null)
    $tm = Get-PimDbJobWatchTimes; $out = [System.Collections.Generic.List[object]]::new(); $gap = ''
    $isSetup = {
        param($who, $app, $at)
        if ($null -eq $Setup) { return $false }
        $u = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $Setup 'untilUtc'); $b = "$(Get-PimDbJobWatchField $Setup 'by')".Trim()
        return ($b -and $null -ne $u -and $at -le $u -and ("$who".Trim() -ieq $b -or "$app".Trim() -ieq $b))
    }
    # an identity the updater had until it was moved to another one: its own work up to the last time it was seen as the updater (one check later)
    $isEarlier = { param($who, $app, $at) foreach ($e in @($Updater['earlier'] | Where-Object { $_ })) {
        $s = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $e 'seenUtc'); if ($null -eq $s -or $at -gt $s.AddMinutes(20)) { continue }
        $ids = @(@(Get-PimDbJobWatchField $e 'principals') + @(Get-PimDbJobWatchField $e 'clients') | Where-Object { "$_".Trim() })
        if ("$who".Trim() -notmatch '@' -and ($ids -contains "$who".Trim() -or $ids -contains "$app".Trim())) { return $true } }; return $false }
    $isUpdater = { param($who, $app) ($Updater.principals -contains "$who".Trim()) -or ("$who".Trim() -notmatch '@' -and (($Updater.clients -contains "$app".Trim()) -or ($Updater.clients -contains "$who".Trim()))) }
    $settled = $NowUtc.AddMinutes(-$tm.settleMinutes)
    # '' = said; 'quiet' = an update, the setup, or decided at a later check; else why it could not be checked
    $judge = {
        param($who, $app, $oid, $at)
        if (& $isUpdater $who $app) {
            $run = Get-PimDbJobWatchRunAt -Runs $UpdateRuns -AtUtc $at -NowUtc $NowUtc
            if ($run -eq 'unknown') { return 'the runs of the updater could not be read' }
            if ($run -ne 'none' -or $at -gt $settled) { return 'quiet' }
            return ''
        }
        if ((& $isEarlier $who $app $at) -or (& $isSetup $who $app $at)) { return 'quiet' }
        if (Test-PimDbJobWatchSupport -Caller $who -AppId $app -SupportAppId $SupportAppId) { return '' }
        switch (Get-PimDbJobWatchInstall -Installers $Installers -Caller $who -AppId $app -ObjectId $oid -AtUtc $at -NowUtc $NowUtc) {
            'yes' { return 'quiet' } 'wait' { return 'quiet' } 'unknown' { return 'whether the installer was run could not be read' } }
        return ''
    }
    foreach ($r in $LogRows) {
        if ($r.atUtc -lt $SinceUtc) { continue }
        $j = & $judge $r.caller $r.appId $r.oid $r.atUtc
        if ($j) { if ($j -ne 'quiet') { $gap = $j }; continue }
        $out.Add([pscustomobject]@{ key = "$($r.key)"; kind = $r.kind; job = $Job.name; main = [bool]$Job.main; atUtc = $r.atUtc; src = 'log'
            support = (Test-PimDbJobWatchSupport -Caller $r.caller -AppId $r.appId -SupportAppId $SupportAppId)
            who = (Get-PimDbJobWatchWho -Caller $r.caller -AppId $r.appId -Name $r.name -SupportAppId $SupportAppId) })
    }
    if ($Job.manual) {
        if ($null -eq $Runs) { if (-not $LogAnswers) { $gap = 'the runs of the database setup job could not be read' } }
        else {
            $free = [System.Collections.Generic.List[object]]::new(); foreach ($r in @($LogRows | Where-Object { $_.kind -eq 'start' })) { $free.Add($r) }
            foreach ($x in @($Runs | Where-Object { $_ })) {
                $st = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField (Get-PimDbJobWatchField $x 'properties') 'startTime')
                if ($null -eq $st -or $st -lt $SinceUtc) { continue }
                $near = @($free | Where-Object { [Math]::Abs(($_.atUtc - $st).TotalMinutes) -le $tm.matchMinutes } | Sort-Object -Property @{ Expression = { [Math]::Abs(($_.atUtc - $st).TotalMinutes) } })[0]
                if ($near) { [void]$free.Remove($near); continue }
                if ($st -gt $settled) { continue }
                if (-not $LogAnswers) { $gap = "Azure's activity log does not show a run the job itself shows"; continue }
                $out.Add([pscustomobject]@{ key = "run|$(Get-PimDbJobWatchField $x 'name')".ToLowerInvariant(); kind = 'start'; job = $Job.name; main = [bool]$Job.main; atUtc = $st; src = 'job'; support = $false; who = '' })
            }
        }
    }
    if ($null -ne $Job.modifiedUtc -and $Job.modifiedUtc -ge $SinceUtc -and $Job.modifiedUtc -le $settled) {
        $m = $Job.modifiedUtc; $by = "$($Job.modifiedBy)"
        $inLog = [bool]@($LogRows | Where-Object { $_.kind -eq 'change' -and [Math]::Abs(($_.atUtc - $m).TotalMinutes) -le $tm.matchMinutes }).Count
        $jm = $(if ($inLog) { 'quiet' } else { & $judge $by $by '' $m }); if ($jm -and $jm -ne 'quiet') { $gap = $jm }
        if (-not $jm) {
            $person = ($by -match '@')
            if ($person -or $LogAnswers) {
                if (-not $person -and -not @($Updater.clients).Count) { $gap = 'who changed the database setup job could not be read' }   # it may be the updater
                else { $out.Add([pscustomobject]@{ key = "change|$($Job.name)|$(ConvertTo-PimDbJobWatchStamp $m)".ToLowerInvariant(); kind = 'change'; job = $Job.name; main = [bool]$Job.main; atUtc = $m; src = 'job'
                    support = (Test-PimDbJobWatchSupport -Caller $by -AppId $by -SupportAppId $SupportAppId)
                    who = (Get-PimDbJobWatchWho -Caller $(if ($person) { $by } else { '' }) -AppId $(if ($person) { '' } else { $by }) -SupportAppId $SupportAppId) }) }
            } else { $gap = "Azure's activity log does not show a change the job itself shows" }
        }
    }
    # the image-update job changes the image only: anything else it changed is said
    $shape = "$($Job.shape)"; $shapeAt = $NowUtc; $was = "$(Get-PimDbJobWatchField $Seen 'shape')"; $wasAt = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $Seen 'shapeUtc')
    if ($shape -and $was -and $null -ne $wasAt -and $was -cne $shape) {
        $ch = @(@($LogRows | Where-Object { $_.kind -eq 'change' -and $_.atUtc -ge $wasAt.AddMinutes(-1) } | ForEach-Object { @{ who = $_.caller; app = $_.appId; name = $_.name; at = $_.atUtc } }))
        if ($null -ne $Job.modifiedUtc -and $Job.modifiedUtc -ge $wasAt.AddMinutes(-1)) { $ch += @{ who = "$($Job.modifiedBy)"; app = "$($Job.modifiedBy)"; name = ''; at = $Job.modifiedUtc } }
        $runOf = @($ch | ForEach-Object { if (& $isUpdater $_.who $_.app) { Get-PimDbJobWatchRunAt -Runs $UpdateRuns -AtUtc $_.at -NowUtc $NowUtc } else { 'other' } })   # 'other' and 'none' are said above
        $keep = $false
        if (@($ch | Where-Object { $_.at -gt $settled }).Count) { $keep = $true }   # its entries may still come
        elseif (-not $ch.Count) { $keep = ($wasAt -gt $NowUtc.AddDays(-1)) }
        elseif ($runOf -contains 'unknown') { $keep = $true; $gap = 'the runs of the updater could not be read' }
        elseif (@($runOf | Where-Object { $_ -ne 'image' }).Count -eq 0) {
            $x = $ch[0]
            $out.Add([pscustomobject]@{ key = "shape|$($Job.name)|$(ConvertTo-PimDbJobWatchStamp $x.at)".ToLowerInvariant(); kind = 'change'; job = $Job.name; main = [bool]$Job.main; atUtc = $x.at; src = 'job'; support = $false
                who = (Get-PimDbJobWatchWho -Caller $x.who -AppId $(if ($x.app) { $x.app } else { @($Updater.clients)[0] }) -Name $x.name) })
        }
        if ($keep) { $shape = $was; $shapeAt = $wasAt }
    }
    return @{ events = @($out.ToArray()); gap = $gap; shape = $shape; shapeUtc = (ConvertTo-PimDbJobWatchStamp $shapeAt) }
}

function Invoke-PimDbJobWatchJob {
    <#
      The scheduler job 'database-job-check'. Seams:
        -Arm          { param($path) }   GET, every page; returns the entries (throws when refused)
        -JobId        this scheduler job's own Azure resource id ('' = not hosted in Azure Container Apps: nothing to look at)
        -DatabaseJobName / -UpdaterJobNames / -ImageJobName / -ManagerApp   the installation's own names
        -SupportAppId { }                the Invardia Support app's id, '' when none
        -SuperAdminIds { }               the object ids of the SuperAdmins (throws when they cannot be read)
        -ReadStored { } / -WriteStored { param($record) }   pim.Settings 'DatabaseJobCheck'
        -SendAlert    { param($mail) }   -> @{ sent; held; failed; ... } (PIM-MailCount.ps1)
      A read that fails is "could not be checked" with its reason and the run is a good run. A record that cannot be read or written
      fails the run: the check never begins again from now over a record it could not read.
    #>
    param([object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf, [Parameter(Mandatory)][scriptblock]$Arm, [AllowEmptyString()][string]$JobId = '',
          [Parameter(Mandatory)][string]$DatabaseJobName, [string[]]$UpdaterJobNames = @(), [string]$ImageJobName = '', [string]$ManagerApp = '',
          [scriptblock]$SupportAppId = $null, [scriptblock]$SuperAdminIds = $null,
          [Parameter(Mandatory)][scriptblock]$ReadStored, [Parameter(Mandatory)][scriptblock]$WriteStored, [scriptblock]$SendAlert = $null)
    if ("$JobId".Trim() -notmatch '(?i)^(/subscriptions/[^/]+/resourceGroups/[^/]+)/providers/Microsoft\.App/jobs/[^/]+$') {
        return [pscustomobject]@{ ran = $true; whatIf = [bool]$WhatIf; detail = 'database-job-check: this installation has no Azure jobs to look at'; record = $null }
    }
    $group = $Matches[1]; $tm = Get-PimDbJobWatchTimes; $now = ConvertTo-PimDbJobWatchTime $NowUtc
    $old = Resolve-PimDbJobWatchRecord (& $ReadStored)
    $start = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $old 'startUtc')
    if ($null -ne $old -and $null -eq $start) { throw '[database-job-check] the stored record has no start time -- it is not replaced' }
    $first = ($null -eq $start); if ($first) { $start = $now }
    $lastOk = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $old 'lastOkUtc'); $why = ''
    # behind the last good check, never before the check began, never older than the log keeps
    $since = $start; if ($null -ne $lastOk -and $lastOk.AddMinutes(-$tm.overlapMinutes) -gt $since) { $since = $lastOk.AddMinutes(-$tm.overlapMinutes) }
    if ($now.AddDays(-$tm.maxLogDays) -gt $since) { $since = $now.AddDays(-$tm.maxLogDays) }
    $said = @(@(Get-PimDbJobWatchField $old 'events') | Where-Object { $_ })
    $setup = Get-PimDbJobWatchField $old 'setup'; $answers = [bool](Get-PimDbJobWatchField $old 'logAnswers')
    $known = @(@(Get-PimDbJobWatchField $old 'jobs') | Where-Object { $_ -and $null -ne (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'seenUtc')) -and ($now - (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'seenUtc'))).TotalDays -le $tm.goneDays })
    $short = { param($e) $t = "$($e.Exception.Message)"; if ($t -match '(?i)\b403\b|AuthorizationFailed|Forbidden') { 'PIM Manager has no right to read it' } else { 'Azure did not answer' } }

    $updaters = @(@(Get-PimDbJobWatchField $old 'updaters') | Where-Object { $_ -and $null -ne (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'seenUtc')) -and ($now - (ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'seenUtc'))).TotalDays -le $tm.goneDays })
    $found = @(); $watched = @(); $all = $null; $upd = $null; $shapes = @{}; $support = "$(Get-PimDbJobWatchField $old 'supportAppId')".Trim()
    try { $all = @(& $Arm "$group/providers/Microsoft.App/jobs?api-version=2025-01-01" | Where-Object { $_ }) } catch { $why = "the jobs of the installation could not be read: $(& $short $_)" }
    if (-not $why) {
        $watched = @(Select-PimDbJobWatchJobs -Jobs $all -JobName $DatabaseJobName -Known $known)
        $mainJob = @($watched | Where-Object { $_.main })[0]
        if ($first -and $mainJob -and $null -ne $mainJob.createdUtc -and $mainJob.createdBy -and ($now - $mainJob.createdUtc).TotalMinutes -lt $tm.setupMinutes) {
            $setup = [ordered]@{ by = $mainJob.createdBy; untilUtc = (ConvertTo-PimDbJobWatchStamp $mainJob.createdUtc.AddMinutes($tm.setupMinutes)) }   # an installation just made: its own setup
        }
        $upd = Get-PimDbJobWatchUpdater -Jobs $all -Names $UpdaterJobNames
        if (-not $upd.ok) { $why = $upd.reason }
        $upd['earlier'] = $updaters
    }
    if (-not $why -and $watched.Count) {
        if ($SupportAppId) { try { $s = "$(& $SupportAppId)".Trim(); if ($s) { $support = $s } } catch { } }   # not read = the one of the last check
        $logs = @{}; $runs = @{}
        foreach ($j in $watched) {
            try {
                $en = @(& $Arm (Get-PimDbJobWatchLogPath -JobId $j.id -FromUtc $since.AddMinutes(-15) -ToUtc $now) | Where-Object { $_ })
                if ($en.Count) { $answers = $true }
                $logs[$j.id] = @(ConvertFrom-PimDbJobWatchLog -Entries $en -NowUtc $now -SettleMinutes $tm.settleMinutes)
            } catch { $why = "Azure's activity log could not be read: $(& $short $_)"; break }
            $runs[$j.id] = $null
            if ($j.manual) { try { $runs[$j.id] = @(& $Arm "$($j.id)/executions?api-version=2025-01-01" | Where-Object { $_ }) } catch { $runs[$j.id] = $null } }
        }
        if (-not $why) {
            # the updater's own entries carry its client id too (a system-assigned identity shows it nowhere else)
            foreach ($j in $watched) { foreach ($r in $logs[$j.id]) { if ($r.appId -and $upd.principals -contains $r.caller -and $upd.clients -notcontains $r.appId) { $upd.clients = @($upd.clients) + $r.appId } } }
            $seenOf = { param($id) @($known | Where-Object { "$(Get-PimDbJobWatchField $_ 'id')" -ieq $id })[0] }
            $rowsAll = @(foreach ($j in $watched) { $logs[$j.id] })
            # the runs of the updater and of the image-update job (it must have the updater's identity), when there is something to judge
            $upRuns = @{ ok = $true; rows = @() }
            if ($rowsAll.Count -or @($watched | Where-Object { ($null -ne $_.modifiedUtc -and $_.modifiedUtc -ge $since) -or $_.shape -cne "$(Get-PimDbJobWatchField (& $seenOf $_.id) 'shape')" }).Count) {
                $img = @($all | Where-Object { $ImageJobName -and "$(Get-PimDbJobWatchField $_ 'name')" -ieq $ImageJobName -and @(Get-PimDbJobWatchIdentities -Resource $_ | Where-Object { $upd.principals -contains $_.principalId }).Count })[0]
                foreach ($p in @(@{ kind = 'updater'; id = $upd.id }, @{ kind = 'image'; id = "$(Get-PimDbJobWatchField $img 'id')" })) {
                    if (-not $p.id) { continue }
                    try { $upRuns.rows += @(ConvertTo-PimDbJobWatchRuns -Executions @(& $Arm "$($p.id)/executions?api-version=2025-01-01" | Where-Object { $_ }) -Kind $p.kind -NowUtc $now) } catch { $upRuns.ok = $false }
                }
            }
            # who may run the installer: who made the installation, and the SuperAdmins; and what they changed around the events
            $core = @(@($mainJob.id, $upd.id, $JobId) | Where-Object { "$_".Trim() })
            $inst = @{ ids = @($all | Where-Object { $core -contains "$(Get-PimDbJobWatchField $_ 'id')" } | ForEach-Object { "$(Get-PimDbJobWatchField (Get-PimDbJobWatchField $_ 'systemData') 'createdBy')".Trim() } | Where-Object { $_ }); idsRead = $true; writes = @(); writesRead = $true }
            if ($SuperAdminIds) { try { $inst.ids += @(& $SuperAdminIds | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) } catch { $inst.idsRead = $false } }
            $oldIds = @($updaters | ForEach-Object { @(Get-PimDbJobWatchField $_ 'principals') + @(Get-PimDbJobWatchField $_ 'clients') })
            $inst.ids = @($inst.ids | Where-Object { $_ -ne $support -and $upd.principals -notcontains $_ -and $upd.clients -notcontains $_ -and $oldIds -notcontains $_ } | Select-Object -Unique)
            $cand = @(@($rowsAll | Where-Object { $_.atUtc -ge $since -and $upd.principals -notcontains $_.caller }) + @($watched | Where-Object { $null -ne $_.modifiedUtc -and $_.modifiedUtc -ge $since } | ForEach-Object { @{ atUtc = $_.modifiedUtc; caller = $_.modifiedBy; appId = $_.modifiedBy; oid = '' } }) |
                Where-Object { $w = $_; -not $inst.idsRead -or @(@($w.caller, $w.oid, $w.appId) | Where-Object { $_ -and $inst.ids -contains $_ }).Count })
            if ($cand.Count) {
                $from = @($cand | ForEach-Object { $_.atUtc } | Sort-Object)[0].AddMinutes(-$tm.installBeforeMinutes)
                foreach ($p in @(@('app', $(if ("$ManagerApp".Trim()) { "$group/providers/Microsoft.App/containerApps/$("$ManagerApp".Trim())" })), @('engine', "$JobId".Trim()), @('updater', $upd.id))) {
                    if (-not $p[1]) { continue }
                    try { $inst.writes += @(ConvertFrom-PimDbJobWatchLog -Entries @(& $Arm (Get-PimDbJobWatchLogPath -JobId $p[1] -FromUtc $from -ToUtc $now) | Where-Object { $_ }) -NowUtc $now -SettleMinutes $tm.settleMinutes |
                        Where-Object { $_.kind -eq 'change' } | ForEach-Object { @{ target = $p[0]; caller = $_.caller; appId = $_.appId; oid = $_.oid; atUtc = $_.atUtc } }) } catch { $inst.writesRead = $false }
                }
            }
            foreach ($j in $watched) {
                $c = Compare-PimDbJobWatch -Job $j -LogRows $logs[$j.id] -Runs $runs[$j.id] -LogAnswers $answers -Updater $upd -SinceUtc $since -NowUtc $now -SupportAppId $support -Setup $setup `
                    -UpdateRuns $upRuns -Installers $inst -Seen (& $seenOf $j.id)
                $shapes[$j.id] = @{ shape = $c.shape; shapeUtc = $c.shapeUtc }; $found += @($c.events); if ($c.gap) { $why = $c.gap }
            }
        }
    }
    # who the updater is now, for the time after it is moved to another identity
    if ($upd -and $upd.ok) { $updaters = @(@($updaters | Where-Object { @(Get-PimDbJobWatchField $_ 'principals') -notcontains $upd.principals[0] }) + @([pscustomobject]@{ principals = @($upd.principals); clients = @($upd.clients); seenUtc = (ConvertTo-PimDbJobWatchStamp $now) })) }
    $updaters = @($updaters | ForEach-Object { [pscustomobject]@{ principals = @(Get-PimDbJobWatchField $_ 'principals'); clients = @(Get-PimDbJobWatchField $_ 'clients'); seenUtc = (ConvertTo-PimDbJobWatchStamp (Get-PimDbJobWatchField $_ 'seenUtc')) } })
    # once per event: by its key; and an entry that arrives after the job's own trace was already said is the same event
    $new = @(foreach ($f in $found) {
        if (@($said | Where-Object { "$(Get-PimDbJobWatchField $_ 'key')" -ieq $f.key }).Count) { continue }
        if ($f.src -eq 'log' -and @($said | Where-Object { "$(Get-PimDbJobWatchField $_ 'src')" -eq 'job' -and "$(Get-PimDbJobWatchField $_ 'kind')" -eq $f.kind -and "$(Get-PimDbJobWatchField $_ 'job')" -ieq $f.job -and
            [Math]::Abs(((ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'atUtc')) - $f.atUtc).TotalMinutes) -le $tm.matchMinutes }).Count) { continue }
        [pscustomobject]@{ key = $f.key; kind = $f.kind; job = $f.job; main = $f.main; atUtc = (ConvertTo-PimDbJobWatchStamp $f.atUtc); who = $f.who; support = [bool]$f.support; src = $f.src; foundUtc = (ConvertTo-PimDbJobWatchStamp $now); mail = 'open' }
    })
    $keepFrom = $now.AddDays(-$tm.keepDays); if ($since.AddDays(-1) -lt $keepFrom) { $keepFrom = $since.AddDays(-1) }
    $rows = @(@($said | Where-Object { $t = ConvertTo-PimDbJobWatchTime (Get-PimDbJobWatchField $_ 'atUtc'); $null -ne $t -and ($t -ge $keepFrom -or ("$(Get-PimDbJobWatchField $_ 'mail')" -eq 'open' -and $t -ge $now.AddDays(-$tm.openKeepDays))) } | ForEach-Object {
        $x = $_; $o = [ordered]@{}; foreach ($n in 'key', 'kind', 'job', 'main', 'atUtc', 'who', 'support', 'src', 'foundUtc', 'mail') { $o[$n] = Get-PimDbJobWatchField $x $n }
        $o.atUtc = ConvertTo-PimDbJobWatchStamp $o.atUtc; $o.foundUtc = ConvertTo-PimDbJobWatchStamp $o.foundUtc; [pscustomobject]$o }) + $new)
    $seen = @(@($watched | Where-Object { $_.has } | ForEach-Object {
                  $i = $_.id; $k = @($known | Where-Object { "$(Get-PimDbJobWatchField $_ 'id')" -ieq $i })[0]; $sh = $shapes[$i]   # not judged in this run: what was kept stays
                  if (-not $sh) { $sh = @{ shape = "$(Get-PimDbJobWatchField $k 'shape')"; shapeUtc = (ConvertTo-PimDbJobWatchStamp (Get-PimDbJobWatchField $k 'shapeUtc')) } }
                  [pscustomobject]@{ id = $i; name = $_.name; main = [bool]$_.main; seenUtc = (ConvertTo-PimDbJobWatchStamp $now); shape = $sh.shape; shapeUtc = $sh.shapeUtc } }) +
              @($known | Where-Object { $k = "$(Get-PimDbJobWatchField $_ 'id')"; -not @($watched | Where-Object { $_.has -and $_.id -ieq $k }).Count } | ForEach-Object { [pscustomobject]@{ id = "$(Get-PimDbJobWatchField $_ 'id')"; name = "$(Get-PimDbJobWatchField $_ 'name')"; main = [bool](Get-PimDbJobWatchField $_ 'main'); seenUtc = (ConvertTo-PimDbJobWatchStamp (Get-PimDbJobWatchField $_ 'seenUtc'))
                  shape = "$(Get-PimDbJobWatchField $_ 'shape')"; shapeUtc = (ConvertTo-PimDbJobWatchStamp (Get-PimDbJobWatchField $_ 'shapeUtc')) } }))
    $om = Get-PimDbJobWatchField $old 'mail'
    $mail = [ordered]@{ lastUtc = (ConvertTo-PimDbJobWatchStamp (Get-PimDbJobWatchField $om 'lastUtc')); tryUtc = (ConvertTo-PimDbJobWatchStamp (Get-PimDbJobWatchField $om 'tryUtc')); tryState = "$(Get-PimDbJobWatchField $om 'tryState')" }
    $rec = [ordered]@{ startUtc = (ConvertTo-PimDbJobWatchStamp $start); checkedUtc = (ConvertTo-PimDbJobWatchStamp $now); lastOkUtc = $(if ($why) { ConvertTo-PimDbJobWatchStamp $lastOk } else { ConvertTo-PimDbJobWatchStamp $now })
        notChecked = $why; logAnswers = $answers; setup = $setup; jobs = @($seen); updaters = @($updaters); supportAppId = $support; mail = $mail; events = @($rows) }
    $detail = "database-job-check: $($watched.Count) job(s) looked at, $($new.Count) new start(s) or change(s) outside an update$(if ($first) { '; the check begins now' })$(if ($why) { "; could not be checked: $why" })"
    if ($WhatIf) { return [pscustomobject]@{ ran = $true; whatIf = $true; detail = $detail; record = $rec; mails = 0 } }

    $save = {
        & $WriteStored $rec
        $b = Resolve-PimDbJobWatchRecord (& $ReadStored)
        if ((ConvertTo-PimDbJobWatchStamp (Get-PimDbJobWatchField $b 'checkedUtc')) -ne $rec.checkedUtc) { throw "[database-job-check] the result was written but did not read back -- $detail" }
    }
    # An event stays open until a mail that said it went out. "sending" is stored BEFORE the mail: a run that stops half way never mails twice in a day.
    $toMail = @($rows | Where-Object { "$($_.mail)" -eq 'open' }); $m = @(Get-PimDbJobWatchMails -Rows $toMail)[0]; $mails = 0
    if ($m -and (Test-PimDbJobWatchMailDue -Mail $mail -NowUtc $now)) {
        $mail.tryUtc = ConvertTo-PimDbJobWatchStamp $now; $mail.tryState = 'sending'
        & $save
        $mails = 1; $c = $null
        if ($SendAlert) { try { $c = @(& $SendAlert $m) | Select-Object -Last 1 } catch { $c = $null } }
        if ($c -and [int]$c.sent -gt 0) { $mail.lastUtc = $mail.tryUtc; $mail.tryUtc = ''; $mail.tryState = ''; foreach ($r in $toMail) { $r.mail = 'done' } }
        elseif ($c -and [int]$c.off -gt 0 -and -not [int]$c.failed -and -not [int]$c.held) { $mail.tryUtc = ''; $mail.tryState = ''; foreach ($r in $toMail) { $r.mail = 'done' } }   # the customer switched this alert off
        else { $mail.tryState = 'notSent'; $detail += '; the mail did not go out and is tried again' }
    }
    & $save
    return [pscustomobject]@{ ran = $true; whatIf = $false; detail = $detail; record = $rec; mails = $mails }
}
