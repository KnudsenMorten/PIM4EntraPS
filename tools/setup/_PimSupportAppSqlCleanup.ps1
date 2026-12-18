#Requires -Version 5.1
<#
  PIM4EntraPS -- SQLADMIN-SUPPORT-NEVER-1 (decision 2e3e8e43): the Invardia Support app is NEVER a member of the SQL admin group,
  also not during an installation; an installation's database steps go through the install's own database job. This file is the
  cleanup every way an installation run by the Support app ends goes through:

    * Invoke-PimSupportAppSqlCleanup -- takes out ANY SQL admin group access the Support app holds (membership, PIM-for-Groups
      assignment or eligibility, a pending request, an owner entry) through the ONE reviewed close
      (Invoke-PimSupportSqlAdminGroupClose, read back from the member side). Proven = the marker is removed; not proven = the
      marker stays (with the reason) and the answer says so.
    * a MARKER file (Write-PimSupportAppCleanupMarker) is written when the run starts, before any change: a run that is killed and
      never reaches its end leaves it behind, and so does a cleanup that could not be proven.
    * Resume-PimSupportAppSqlCleanup -- the NEXT run reads a marker it finds and finishes that cleanup FIRST, before anything else.

  Dot-sourced by Install-PimManager.ps1 and Invoke-PimDeployAll.ps1. Loads _PimSupportSqlAccess.ps1 on demand.
  ASCII only; Windows PowerShell 5.1 + PowerShell 7; no modules, no az.
#>
Set-StrictMode -Off

function Get-PimSupportAppCleanupMarkerName { <# PURE. LITERAL. #> return 'support-sqladmin-cleanup.json' }

function Get-PimSupportAppCleanupMarkerPath {
    <#
      PURE. Where the marker of one installation lives: -StatePath (the guided install's state folder) when given, else a per-user
      folder keyed by subscription + resource group (a deploy run on its own).
    #>
    param([AllowEmptyString()][string]$StatePath = '', [AllowEmptyString()][string]$SubscriptionId = '', [AllowEmptyString()][string]$ResourceGroup = '')
    if ("$StatePath".Trim()) { return (Join-Path "$StatePath".Trim() (Get-PimSupportAppCleanupMarkerName)) }
    $base = [Environment]::GetFolderPath('LocalApplicationData'); if (-not "$base".Trim()) { $base = [IO.Path]::GetTempPath() }
    $key = (("$SubscriptionId".Trim() + '-' + "$ResourceGroup".Trim()).ToLowerInvariant() -replace '[^a-z0-9-]', '-')
    return (Join-Path (Join-Path $base 'PIM4EntraPS') ("support-sqladmin-cleanup-$key.json"))
}

function ConvertFrom-PimSupportAppCleanupMarker {
    <# PURE. The marker's text -> @{ ok; marker; reason }. A marker that cannot be read is never ignored: ok = $false. #>
    param([AllowEmptyString()][string]$Text)
    if (-not "$Text".Trim()) { return @{ ok = $false; marker = $null; reason = 'the marker is empty' } }
    $m = $null
    try { $m = $Text | ConvertFrom-Json } catch { return @{ ok = $false; marker = $null; reason = "the marker is not readable: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    $guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    if ("$($m.supportAppId)" -notmatch $guid -or "$($m.subscriptionId)" -notmatch $guid -or -not "$($m.resourceGroup)".Trim()) {
        return @{ ok = $false; marker = $m; reason = 'the marker does not name the Support app, the subscription and the resource group' }
    }
    return @{ ok = $true; marker = $m; reason = '' }
}

function Write-PimSupportAppCleanupMarker {
    <#
      Write (or overwrite) the marker: the run that wrote it, the Support app, where (subscription, resource group, SQL server,
      group), when, and why it is there (state 'due' = the run has started and has not proven the cleanup yet; 'not-proven' = a
      cleanup ran and could not prove it). Returns @{ ok; path; reason }. Never throws.
      A marker that is already there is never forgotten: a new run's marker ('due') carries the earlier run's id, reason and time in
      'earlier' (the last 10); a 'not-proven' rewrite keeps the id of the run whose marker it is, and its 'earlier'.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)][string]$SupportAppId,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$SqlServerName = '',
          [AllowEmptyString()][string]$SqlSubscriptionId = '', [AllowEmptyString()][string]$SqlResourceGroup = '',   # where the server is, when known
          [string]$GroupName = 'grp-pim-sql-admins', [ValidateSet('due', 'not-proven')][string]$State = 'due', [AllowEmptyString()][string]$Reason = '',
          [datetime]$NowUtc = [datetime]::UtcNow)
    # review 2: a marker without the SQL server could never be finished (the close must SEE that server's administrator)
    if (-not "$SqlServerName".Trim()) { return @{ ok = $false; path = $Path; reason = 'the SQL server is not named' } }
    try {
        $earlier = @()
        if (Test-Path -LiteralPath $Path) {
            $old = (ConvertFrom-PimSupportAppCleanupMarker -Text ([IO.File]::ReadAllText($Path))).marker
            if ($old) {
                $earlier = @(@($old.earlier) | Where-Object { $_ -and "$($_.runId)".Trim() })
                if ($State -eq 'not-proven') { if ("$($old.runId)".Trim()) { $RunId = "$($old.runId)" } }
                else { $earlier = @($earlier + [pscustomobject]@{ runId = "$($old.runId)"; reason = "$($old.reason)"; writtenUtc = $(if ($old.writtenUtc -is [datetime]) { $old.writtenUtc.ToUniversalTime().ToString('o') } else { "$($old.writtenUtc)" }) } | Select-Object -Last 10) }
            }
        }
        $dir = Split-Path -Parent $Path
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
        $doc = [ordered]@{ runId = "$RunId"; supportAppId = "$SupportAppId".Trim().ToLowerInvariant(); subscriptionId = "$SubscriptionId".Trim().ToLowerInvariant()
                           resourceGroup = "$ResourceGroup".Trim(); sqlServer = "$SqlServerName".Trim()
                           sqlSubscriptionId = "$SqlSubscriptionId".Trim().ToLowerInvariant(); sqlResourceGroup = "$SqlResourceGroup".Trim(); groupName = "$GroupName".Trim(); state = $State
                           reason = "$Reason"; writtenUtc = $NowUtc.ToUniversalTime().ToString('o'); earlier = $earlier }
        [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $doc -Compress -Depth 5), (New-Object Text.UTF8Encoding $false))
        return @{ ok = $true; path = $Path; reason = '' }
    } catch { return @{ ok = $false; path = $Path; reason = "the marker could not be written: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Invoke-PimSupportAppSqlCleanup {
    <#
      THE cleanup at the end of an installation run by the Invardia Support app (every way it ends). Runs the ONE reviewed close
      (Invoke-PimSupportSqlAdminGroupClose: membership, assignments, eligibilities, pending requests, owner entry -- the Support
      app's OWN service principal only, read back from the member side). Proven -> the marker at -MarkerPath is removed. Not
      proven -> the marker stays, state 'not-proven' with the reason, so the next run finishes it.
      -Close: test seam param([hashtable]$A) -> the close's answer { ok; state; detail }. Never throws.
      Returns @{ ok; state; detail; markerLeft; groupClean; serverRead } (the last two: the close's own fields, see there).
    #>
    param([AllowNull()][scriptblock]$Graph, [AllowNull()][scriptblock]$Arm, [Parameter(Mandatory)][string]$SupportAppId,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$SqlServerName = '',
          [AllowEmptyString()][string]$SqlSubscriptionId = '', [AllowEmptyString()][string]$SqlResourceGroup = '',
          [string]$GroupName = 'grp-pim-sql-admins', [AllowEmptyString()][string]$MarkerPath = '', [AllowEmptyString()][string]$RunId = '',
          [scriptblock]$Close, [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds })
    $gc = $null
    try {
        if ($Close) {
            $gc = & $Close @{ SupportAppId = $SupportAppId; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; SqlServerName = $SqlServerName; GroupName = $GroupName
                            SqlSubscriptionId = $SqlSubscriptionId; SqlResourceGroup = $SqlResourceGroup }
        } elseif (-not $Graph) {
            $gc = [pscustomobject]@{ ok = $false; state = 'unread'; detail = 'no Microsoft Graph session in this run -- the Support app''s SQL admin group access was not checked' }
        } else {
            if (-not (Get-Command Invoke-PimSupportSqlAdminGroupClose -ErrorAction SilentlyContinue)) { $saLib = Join-Path $PSScriptRoot '_PimSupportSqlAccess.ps1'; . $saLib }
            # the close calls Graph / ARM positionally (method, path, body)
            $g2 = { param($m, $p, $b) if ($null -ne $b) { & $Graph -Method $m -Path $p -Body $b } else { & $Graph -Method $m -Path $p } }.GetNewClosure()
            # review 2: -InstallCleanup = the ONE caller for which a server that does not exist (yet) can be an answer
            $ca = @{ Graph = $g2; SupportAppId = $SupportAppId; GroupName = $GroupName; Sleep = $Sleep; InstallCleanup = $true
                     SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; SqlServerName = $SqlServerName; SqlSubscriptionId = $SqlSubscriptionId; SqlResourceGroup = $SqlResourceGroup }
            if ($Arm) {
                $a2 = { param($m, $p, $b) if ($null -ne $b) { & $Arm -Method $m -Path $p -Body $b } else { & $Arm -Method $m -Path $p } }.GetNewClosure()
                $ca['Arm'] = $a2
            }
            $gc = Invoke-PimSupportSqlAdminGroupClose @ca
        }
    } catch { $gc = [pscustomobject]@{ ok = $false; state = 'unread'; detail = "the cleanup stopped: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    $ok = [bool]($gc -and $gc.ok)
    $state = "$(if ($gc) { $gc.state })"; $detail = "$(if ($gc) { $gc.detail })"
    $left = $false
    if ("$MarkerPath".Trim()) {
        if ($ok) {
            try { if (Test-Path -LiteralPath $MarkerPath) { Remove-Item -LiteralPath $MarkerPath -Force } }
            catch { $detail += " (the marker $MarkerPath could not be removed: $((("$($_.Exception.Message)") -split "`n")[0]))" }
            $left = [bool](Test-Path -LiteralPath $MarkerPath)
        } else {
            $w = Write-PimSupportAppCleanupMarker -Path $MarkerPath -RunId $(if ("$RunId".Trim()) { $RunId } else { 'unknown' }) -SupportAppId $SupportAppId -SubscriptionId $SubscriptionId `
                     -ResourceGroup $ResourceGroup -SqlServerName $SqlServerName -SqlSubscriptionId $SqlSubscriptionId -SqlResourceGroup $SqlResourceGroup -GroupName $GroupName -State 'not-proven' -Reason $detail
            # a marker already there is never lost because a new one could not be written
            $left = [bool]($w.ok -or (Test-Path -LiteralPath $MarkerPath))
            if (-not $w.ok) { $detail += " ($($w.reason))" }
        }
    }
    return [pscustomobject]@{ ok = $ok; state = $state; detail = $detail; markerLeft = $left
                              groupClean = [bool]($gc -and $gc.groupClean -eq $true); groupState = "$(if ($gc) { $gc.groupState })"; serverRead = "$(if ($gc) { $gc.serverRead })" }
}

function Get-PimSupportAppCleanupNextStep {
    <#
      PURE. 3.1.99 (review 3): what to DO about an earlier run's cleanup that is not finished, by its state -- never one sentence for
      all. -Resumed: Resume-PimSupportAppSqlCleanup's answer. One plain sentence.
    #>
    param([Parameter(Mandatory)]$Resumed)
    $r = $Resumed.result; $m = $Resumed.marker
    $srvN = "$(if ($m) { $m.sqlServer })".Trim(); $grpN = "$(if ($m) { $m.groupName })".Trim(); if (-not $grpN) { $grpN = 'grp-pim-sql-admins' }
    if (-not $r) { return 'Run it from the machine and folder of the earlier run, or ask Invardia support to check the installation.' }
    if ("$($r.state)" -eq 'server-admin') { return "An Owner of the SQL server '$srvN' makes the group $grpN its Microsoft Entra administrator." }
    if ("$($r.state)" -eq 'still-member') { return "A Privileged Role Administrator removes the Invardia Support app from the group $grpN." }
    if (-not $r.groupClean -and "$($r.groupState)" -eq 'unread') { return "Let this identity read the group $grpN and its members in Microsoft Graph." }
    if ("$($r.serverRead)" -eq 'absent') { return "Run it for the SQL server of the earlier run, '$srvN', in the same subscription." }
    if ("$($r.serverRead)" -eq 'none') { return 'Name the SQL server of this installation.' }
    return "Let this identity read the SQL server '$srvN' and its whole subscription."
}

function Start-PimSupportAppSqlCleanup {
    <#
      The start of a deploy run the Invardia Support app owns the end of, BEFORE anything is changed, in this order:
        1. no SQL server named -> refused (no marker is written: it could never be finished)
        2. a marker an earlier run left is finished first (Resume-PimSupportAppSqlCleanup); not finished -> refused, except when that
           run stopped before its SQL server existed (goesOn, see there): this run creates the server, and its end must prove it
        3. the SQL server is looked up in its subscription (-SqlSubscriptionId, else -SubscriptionId); a lookup that could not be
           read to its end -> refused. "Not there" = this run creates it
        4. this run's marker, with the server's subscription and resource group in it
      Returns @{ ok; resumed; reason; sqlSubscriptionId; sqlResourceGroup }. Never throws.
    #>
    param([Parameter(Mandatory)][string]$MarkerPath, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)][string]$SupportAppId, [AllowNull()][scriptblock]$Graph,
          [AllowNull()][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$SqlServer = '',
          [AllowEmptyString()][string]$SqlSubscriptionId = '', [string]$GroupName = 'grp-pim-sql-admins', [scriptblock]$Close,
          [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds })
    $o = [ordered]@{ ok = $false; resumed = $null; reason = ''; sqlSubscriptionId = $(if ("$SqlSubscriptionId".Trim()) { "$SqlSubscriptionId".Trim() } else { "$SubscriptionId".Trim() }); sqlResourceGroup = '' }
    $srv = ("$SqlServer".Trim() -split '\.')[0]
    if (-not $srv) { $o.reason = 'The parameter -SqlServerFqdn is missing. Name the SQL server of this installation and run again.'; return [pscustomobject]$o }
    $o.resumed = Resume-PimSupportAppSqlCleanup -MarkerPath $MarkerPath -Graph $Graph -Arm $Arm -Close $Close -Sleep $Sleep -SupportAppId $SupportAppId -SubscriptionId $SubscriptionId -SqlServerName $srv -SqlSubscriptionId $SqlSubscriptionId
    if (-not $o.resumed.ok -and -not $o.resumed.goesOn) { $o.reason = "$($o.resumed.detail). $(Get-PimSupportAppCleanupNextStep -Resumed $o.resumed) Then run again."; return [pscustomobject]$o }
    if (-not (Get-Command Find-PimSupportSqlServer -ErrorAction SilentlyContinue)) { $saLib2 = Join-Path $PSScriptRoot '_PimSupportSqlAccess.ps1'; . $saLib2 }
    $a3 = $null; if ($Arm) { $a3 = { param($m, $p, $b) & $Arm -Method $m -Path $p }.GetNewClosure() }
    $f = Find-PimSupportSqlServer -Arm $a3 -SubscriptionIds @($o.sqlSubscriptionId) -SqlServerName $srv
    if ("$($f.state)" -notin @('found', 'absent')) { $o.reason = "It could not be read where the SQL server '$srv' is ($($f.detail)). Let this identity read the subscription, then run again."; return [pscustomobject]$o }
    if ("$($f.state)" -eq 'found') { $o.sqlResourceGroup = "$($f.resourceGroup)" }
    $mk = Write-PimSupportAppCleanupMarker -Path $MarkerPath -RunId $RunId -SupportAppId $SupportAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SqlServerName $srv `
              -SqlSubscriptionId $o.sqlSubscriptionId -SqlResourceGroup $o.sqlResourceGroup -GroupName $GroupName -State 'due'
    if (-not $mk.ok) { $o.reason = "$($mk.reason): without it a stopped run could not hand its cleanup to the next one."; return [pscustomobject]$o }
    $o.ok = $true
    return [pscustomobject]$o
}

function Resume-PimSupportAppSqlCleanup {
    <#
      The FIRST thing a run does: a marker left by an earlier run (killed, or a cleanup it could not prove) is finished now, for the
      installation the marker names. No marker = nothing to do (ok). A marker that cannot be read stays and the answer is NOT ok
      (never ignored). Returns @{ ok; goesOn; found; marker; result; detail }.
      goesOn (ok stays $false, the marker stays): the ONE case in which this run may go on with the cleanup unproven -- the SQL server
      is in no list after a COMPLETE lookup, the SQL admin group is proven clean, and the marker names the same server, subscription
      and Support app as this run (-SqlServerName, -SubscriptionId / -SqlSubscriptionId, -SupportAppId). Such a run stopped before its
      server was created, and only a run can create it; the end of THIS run must prove the cleanup with the server's administrator
      seen. Read from the close's own fields, never from its text.
    #>
    param([Parameter(Mandatory)][string]$MarkerPath, [AllowNull()][scriptblock]$Graph, [AllowNull()][scriptblock]$Arm, [scriptblock]$Close,
          [AllowEmptyString()][string]$SupportAppId = '', [AllowEmptyString()][string]$SubscriptionId = '', [AllowEmptyString()][string]$SqlServerName = '', [AllowEmptyString()][string]$SqlSubscriptionId = '',
          [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds })
    if (-not (Test-Path -LiteralPath $MarkerPath)) { return [pscustomobject]@{ ok = $true; goesOn = $false; found = $false; marker = $null; result = $null; detail = '' } }
    $txt = ''
    try { $txt = [IO.File]::ReadAllText($MarkerPath) } catch { $txt = '' }
    $p = ConvertFrom-PimSupportAppCleanupMarker -Text $txt
    if (-not $p.ok) { return [pscustomobject]@{ ok = $false; goesOn = $false; found = $true; marker = $p.marker; result = $null; detail = "a cleanup marker of an earlier run is there ($MarkerPath), but $($p.reason) -- it is left in place" } }
    $m = $p.marker
    $grp = if ("$($m.groupName)".Trim()) { "$($m.groupName)".Trim() } else { 'grp-pim-sql-admins' }
    $r = Invoke-PimSupportAppSqlCleanup -Graph $Graph -Arm $Arm -SupportAppId "$($m.supportAppId)" -SubscriptionId "$($m.subscriptionId)" -ResourceGroup "$($m.resourceGroup)" `
             -SqlServerName "$($m.sqlServer)" -SqlSubscriptionId "$($m.sqlSubscriptionId)" -SqlResourceGroup "$($m.sqlResourceGroup)" -GroupName $grp -MarkerPath $MarkerPath -RunId "$($m.runId)" -Close $Close -Sleep $Sleep
    $d = if ($r.ok) { "the cleanup an earlier run ($($m.runId)) left open is finished: $($r.detail)" } else { "the cleanup an earlier run ($($m.runId)) left open could NOT be finished: $($r.detail)" }
    # the same installation? server, the server's subscription, the install's subscription, the Support app -- each named on both sides
    $nrm = { param($v) ("$v".Trim() -replace '^tcp:', '' -replace ',\d+$', '').Split('.')[0].ToLowerInvariant() }
    $mSqlSub = if ("$($m.sqlSubscriptionId)".Trim()) { "$($m.sqlSubscriptionId)".Trim() } else { "$($m.subscriptionId)".Trim() }
    $rSqlSub = if ("$SqlSubscriptionId".Trim()) { "$SqlSubscriptionId".Trim() } else { "$SubscriptionId".Trim() }
    $same = [bool]((& $nrm $SqlServerName) -and (& $nrm $SqlServerName) -eq (& $nrm $m.sqlServer) -and "$SupportAppId".Trim() -and "$SupportAppId".Trim() -ieq "$($m.supportAppId)".Trim() -and
                   "$SubscriptionId".Trim() -and "$SubscriptionId".Trim() -ieq "$($m.subscriptionId)".Trim() -and $rSqlSub -ieq $mSqlSub)
    $goesOn = [bool](-not $r.ok -and $same -and $r.groupClean -and "$($r.serverRead)" -eq 'absent' -and $r.markerLeft)
    if ($goesOn) { $d = "An earlier run stopped before the SQL server '$(& $nrm $m.sqlServer)' was created. This run goes on. At its end it checks that the Invardia Support app has no access." }
    return [pscustomobject]@{ ok = [bool]$r.ok; goesOn = $goesOn; found = $true; marker = $m; result = $r; detail = $d }
}
