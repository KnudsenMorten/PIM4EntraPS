<#
  PIM-EngineAudience.ps1 (3.1.97) -- every job that runs the engine carries the sign-in audience in its OWN configuration
  (PIM_SIGNED_REQUEST_AUDIENCE), so the engine verifies a sign-in proof against its job's settings. The updater sets it from the
  web app's own configuration (PIM_HOSTED_EASYAUTH_AUD, read from Azure), reads it back, and does so before it rolls the engine.

  PS 5.1 + 7. REST only. Tests: tests/Test-PimEngineAudience.ps1.
#>
Set-StrictMode -Off

function Get-PimEngineAudienceEnvName { <# PURE. LITERAL. #> return 'PIM_SIGNED_REQUEST_AUDIENCE' }

function Get-PimEngineAudienceEnv {
    <# PURE. One plain environment value of a container app / job resource ('' when absent or a secret reference). #>
    param([AllowNull()][object]$Resource, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Resource) { return '' }
    foreach ($c in @($Resource.properties.template.containers)) { foreach ($e in @($c.env)) { if ($e -and "$($e.name)" -eq $Name) { return "$($e.value)".Trim() } } }
    return ''
}

function Test-PimJobRunsEngine {
    <# PURE. Does this Container Apps job run PIM's engine? By what it starts, never by its name alone (-TickJob is the engine job). #>
    param([AllowNull()][object]$Job, [string]$TickJob = '')
    if ($null -eq $Job) { return $false }
    if ("$TickJob".Trim() -and "$($Job.name)" -ieq "$TickJob".Trim()) { return $true }
    foreach ($c in @($Job.properties.template.containers)) {
        if ((@(@($c.command) + @($c.args)) -join ' ') -match '(?i)(Start-PimScheduler|wake-job-entry|downlink-job-entry|Invoke-PimEngineCore)\.ps1') { return $true }
    }
    return $false
}

function Set-PimEngineAudience {
    <#
      Sets the audience on every engine job that does not carry it yet. -ManagerApp: the web app's ARM resource. -Jobs: the resource
      group's jobs. -SetEnv { param($jobName, $values) }: writes AND reads back, throws when either fails (Set-PimAcaJobEnvValues).
      -> @{ ok; state (ok | failed | unknown); set; already; failed; line }. ok only when every engine job is known to carry it.
      Never throws; nothing is written where the value is right already.
    #>
    param([AllowNull()][object]$ManagerApp, [AllowNull()][object[]]$Jobs = @(), [string]$TickJob = '', [Parameter(Mandatory)][scriptblock]$SetEnv)
    $r = { param($ok, $state, $line, $s = @(), $a = @(), $f = @()) @{ ok = $ok; state = $state; set = @($s); already = @($a); failed = @($f); line = "sign-in audience on the engine jobs: $line" } }
    $want = Get-PimEngineAudienceEnv -Resource $ManagerApp -Name 'PIM_HOSTED_EASYAUTH_AUD'
    if (-not $want) { return (& $r $false 'unknown' 'could not be set, the web app''s configuration names none') }
    $eng = @(@($Jobs) | Where-Object { Test-PimJobRunsEngine -Job $_ -TickJob $TickJob })
    if (-not $eng.Count) { return (& $r $false 'unknown' 'could not be set, no engine job was found') }
    $set = New-Object System.Collections.Generic.List[string]; $have = New-Object System.Collections.Generic.List[string]; $bad = New-Object System.Collections.Generic.List[string]; $why = ''
    foreach ($j in $eng) {
        if ((Get-PimEngineAudienceEnv -Resource $j -Name (Get-PimEngineAudienceEnvName)) -ceq $want) { $have.Add("$($j.name)"); continue }
        try { [void](& $SetEnv "$($j.name)" ([ordered]@{ (Get-PimEngineAudienceEnvName) = $want })); $set.Add("$($j.name)") }
        catch { $bad.Add("$($j.name)"); if (-not $why) { $why = ((("$($_.Exception.Message)") -split "`n")[0]) } }
    }
    if ($bad.Count) { return (& $r $false 'failed' "could not be set on $($bad.ToArray() -join ', ') ($why)" $set.ToArray() $have.ToArray() $bad.ToArray()) }
    return (& $r $true 'ok' $(if ($set.Count) { "set and read back on $($set.ToArray() -join ', ')" } else { "in place on $($have.Count) job(s)" }) $set.ToArray() $have.ToArray())
}

function Get-PimEngineRollHold {
    <# PURE. May the engine roll after Set-PimEngineAudience? '' = yes. Off and observe = yes: nothing is refused there, and an
       install must always get its update (the finding is said). On enforce, or a mode that cannot be read, the engine keeps its
       version until the audience is there. #>
    param([AllowNull()][object]$Result, [string]$Mode = 'unknown')
    if ($null -ne $Result -and $Result.ok) { return '' }
    if ("$Mode" -in @('off', 'observe')) { return '' }
    return "ENGINE-AUDIENCE-NOT-SET: $(if ($null -ne $Result) { $Result.line } else { 'the sign-in audience was not checked' })"
}
