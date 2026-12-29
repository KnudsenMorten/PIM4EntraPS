<#
  Framework SUPPORT-CHANGE-SIGNED-1 point 6 -- the ENGINE half. PIM Manager checks a signed Support-app request when it arrives
  (PIM-SupportChangeSigned.ps1, point 5); that check is never the proof. Before the engine carries a support change out it verifies
  Invardia's signature ITSELF, from what it is about to run:

    a. the stored signed request (pim.SupportChangeRequests): signature, schema, this product / environment / install;
    b. the stored body bytes: their hash is the signed one, action + target are read from THOSE bytes, and the change at hand (the
       stored row, the queued action, the setting) is what they ask for;
    c. the time the DATABASE wrote the request in lies inside issuedAt .. expiresAt, and it is at most 24 hours past its end until
       the change is APPLIED (pim.CommitApplied: what the engine really did for it) -- taking its one use is not applying it: a
       change that keeps failing is tried until then, and then no more, with one alert. Applied in time = confirmed for good;
    d. one use: nonce and requestId belong to ONE change (pim.SupportChangeUses). The same request under another change is refused.

  Which changes: a commit the Invardia Support app made itself (InitiatedBy 'app:<id>', no approver), and one a person of the install
  approved (SUPPORT-APPROVED-VERIFIED-1, Invardia ruling 2026-12-28: the person's approval does not replace the signature). That commit
  is the person's and carries a pointer to the signed request, which was kept when it arrived; the 24 hours then count from the
  approval, and the engine checks who approved it (Test-PimSupportChangeApproval). A commit made before this install had the store is not judged, nor one approved before 3.1.120 (it has no pointer).
  A change that does not verify is held with its reason; the rest of the run goes on. In every signed-request mode.

  SUPPORT-ADD-PERSON-1 + SUPPORT-SETTABLE-1 run here too, as the queued engine action 'support-request': the engine reads what to do
  from the signed body, never from the queue entry, and writes it in ONE transaction with the use of the request and its audit row.

  PS 7.2+ (the vendored helper); below that every support change is held. REST / .NET only.
  Tests: tests/Test-PimSupportChangeEngine.ps1.
#>

Set-StrictMode -Off

foreach ($__sceL in @(@('Test-PimSupportChangeRequest', 'PIM-SupportChangeSigned.ps1'), @('Get-PimManagerAppSupportSettableList', 'PIM-ManagerApiApps.ps1'), @('Get-PimAccessEntryField', 'PIM-ManagerAccessIdentity.ps1'), @('Get-PimSupportChangeStoreSql', 'PIM-SignedRequests.ps1'),
                        @('Test-PimLastSuperAdminRemoval', 'PIM-LastPrivileged.ps1'), @('ConvertTo-PimAdminDomainHistory', 'PIM-Naming.ps1'), @('Set-PimAccessGrant', 'PIM-AccessGrant.ps1'),
                        @('Get-PimCommitAppliedOutcomes', 'PIM-CommitJournal.ps1'))) {
    if (-not (Get-Command $__sceL[0] -ErrorAction SilentlyContinue)) { $__sceP = Join-Path $PSScriptRoot $__sceL[1]; if (Test-Path -LiteralPath $__sceP) { . $__sceP } }
}
if ($PSVersionTable.PSVersion -ge [version]'7.2' -and -not (Get-Command Test-SupportChangeSignature -ErrorAction SilentlyContinue)) {
    $__sceP = Join-Path $PSScriptRoot 'vendor/support-query/SupportQuery.ps1'; if (Test-Path -LiteralPath $__sceP) { . $__sceP }
}

function Get-PimSupportChangeLateHours { <# PURE. LITERAL (framework point 6c). #> return 24 }
function Get-PimSupportApprovedMaxDays { <# PURE. LITERAL. The longest a signed request may wait for a person's approval and its execution. #> return 14 }
function Get-PimSupportApprovedHardDays { <# PURE. LITERAL. No approved change is carried out later than this many days past the signed expiresAt. #> return 15 }
function Get-PimSupportApprovedEnd {
    <# PURE. When an approved change's time is over: 24 hours after the approval, and never later than 15 days past the signed expiresAt (Invardia ruling 2026-12-29). #>
    param([Parameter(Mandatory)][datetime]$ApprovedUtc, [Parameter(Mandatory)][datetime]$ExpiresUtc)
    $a = $ApprovedUtc.AddHours((Get-PimSupportChangeLateHours)); $h = $ExpiresUtc.AddDays((Get-PimSupportApprovedHardDays))
    if ($h -lt $a) { return $h }; return $a
}
function Get-PimSupportApprovedRequestId {
    <# PURE. The request id a kept record points to when a person approved the change ('approved:<requestId>'), else ''. #>
    param([AllowNull()][object]$Evidence)
    if ($null -ne $Evidence -and "$($Evidence.SignedRequest)" -match '^approved:([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$') { return $Matches[1] }
    return ''
}
function Get-PimSupportChangeEndedReason { <# PURE. #> param([bool]$Approved = $false) if ($Approved) { return "it was approved more than $(Get-PimSupportChangeLateHours) hours ago and was not carried out in that time" }; return "its signed request ended more than $(Get-PimSupportChangeLateHours) hours ago and the change was not carried out in that time" }
function Get-PimSupportChangeHeldSettingName { <# PURE. LITERAL. The support commits the engine holds, so each is audited once. #> return 'SupportChangeHeld' }
function Get-PimSupportApprovedCommitId { <# PURE. The evidence key of a queued support action a person approved: when that was. #> param([Parameter(Mandatory)][string]$RequestId) return ('approved:' + "$RequestId".Trim().ToLowerInvariant()) }
function Get-PimSupportActionCommitId { <# PURE. The evidence key of a queued support action. #> param([Parameter(Mandatory)][string]$RequestId) return ('action:' + "$RequestId".Trim().ToLowerInvariant()) }

function Test-PimSupportAppCommit {
    <# PURE. Did the Support app make this commit itself? Only its own route commits as 'app:<id>' without an approver (an application's proposal carries the person who approved it). #>
    param([AllowNull()][object]$Commit)
    return [bool]($Commit -and "$($Commit.InitiatedBy)".Trim() -match '^(?i)app:' -and -not "$($Commit.ApprovedBy)".Trim())
}

function ConvertTo-PimSupportUtc { <# PURE. A database time (no kind) is UTC. #> param([AllowNull()][object]$Value) if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }; return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $null }

function ConvertFrom-PimSupportChangeBody {
    <#
      PURE. What the received BYTES ask for -> @{ ok; reason; kind (fix | rows | setting | access-add); action; target; ticket; body }.
      The same closed body forms the route takes (Get-PimManagerAppSupportBodyKeys); anything else is nothing the engine carries out.
    #>
    param([AllowNull()][byte[]]$Bytes)
    $o = @{ ok = $false; reason = ''; kind = ''; action = ''; target = [ordered]@{}; ticket = ''; body = $null }
    $b = $null
    try { $b = [System.Text.UTF8Encoding]::new($false, $true).GetString([byte[]]$Bytes) | ConvertFrom-Json } catch { $o.reason = 'the stored body is not JSON'; return $o }
    if ($null -eq $b -or $b -is [string] -or $b -is [array] -or $b -is [ValueType]) { $o.reason = 'the stored body is not one object'; return $o }
    $n = @($b.PSObject.Properties | ForEach-Object { $_.Name }); $g = { param($x) "$($b.$x)".Trim() }
    if ($n -ccontains 'fixId') { $o.kind = 'fix'; $o.action = 'fix'; $o.target = [ordered]@{ fixId = (& $g 'fixId'); failureId = (& $g 'failureId'); itemKey = (& $g 'itemKey') } }
    elseif ($n -ccontains 'setting') { $o.kind = 'setting'; $o.action = 'setting'; $o.target = [ordered]@{ name = (& $g 'setting') } }
    elseif ($n -ccontains 'entity') { $o.kind = 'rows'; $o.action = 'setting'; $o.target = [ordered]@{ name = (& $g 'entity') } }
    elseif ($n -ccontains 'principal') { $o.kind = 'access-add'; $o.action = 'access-add'; $o.target = [ordered]@{}; foreach ($k in 'principal', 'principalType', 'role', 'scope') { $o.target[$k] = "$($b.$k)" } }
    else { $o.reason = 'the stored body asks for nothing a support change can be'; return $o }
    $path = switch ($o.kind) { 'fix' { '/api/support/fix' } 'setting' { '/api/support/change:setting' } 'rows' { '/api/support/change' } default { '/api/support/access-add' } }
    if (@($n | Where-Object { $_ -cnotin @(Get-PimManagerAppSupportBodyKeys -Path $path) }).Count) { $o.reason = 'the stored body carries a field no support change has'; return $o }
    if ($n -ccontains 'reason') { $o.ticket = "$(Test-PimManagerAppSupportTicket -Reason (& $g 'reason'))" }
    $o.body = $b; $o.ok = $true
    return $o
}

# ---- the store --------------------------------------------------------------------------------------------------------------------

function Get-PimSupportChangeEvidence {
    <# The evidence of one change ($null = none). Test seam: $global:PIM_SupportChangeStore (commit id -> row). THROWS on a failed read. #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][string]$CommitId)
    if ($global:PIM_SupportChangeStore -is [hashtable]) { return $global:PIM_SupportChangeStore[$CommitId] }
    return @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Parameters @{ c = $CommitId } -Sql 'SELECT TOP 1 CommitId, AppId, SignedRequest, BodyB64, ReceivedUtc FROM pim.SupportChangeRequests WHERE CommitId = @c ORDER BY Id;')[0]
}

function Get-PimSupportChangeUseSql {
    <# PURE. The one use: written when neither the nonce nor the requestId was used before, then who holds them (two rows = two different changes). #>
    return @"
INSERT INTO pim.SupportChangeUses (Nonce, RequestId, CommitId)
SELECT @n, @r, @c WHERE NOT EXISTS (SELECT 1 FROM pim.SupportChangeUses WITH (UPDLOCK, HOLDLOCK) WHERE Nonce = @n OR RequestId = @r);
SELECT CommitId, Nonce, RequestId FROM pim.SupportChangeUses WHERE Nonce = @n OR RequestId = @r;
"@
}

function Get-PimSupportChangeUse {
    <# Who used this request: '' = nobody; else the change it belongs to ('?' when nonce and requestId belong to two). -Claim takes it for -CommitId first. THROWS on a failed call. #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][string]$Nonce, [Parameter(Mandatory)][string]$RequestId, [string]$CommitId = '', [switch]$Claim)
    if ($global:PIM_SupportChangeUseStore -is [hashtable]) {
        $hit = @(@("n:$Nonce", "r:$RequestId") | ForEach-Object { $global:PIM_SupportChangeUseStore[$_] } | Where-Object { $_ })
        if (-not $hit.Count -and $Claim) { $global:PIM_SupportChangeUseStore["n:$Nonce"] = $CommitId; $global:PIM_SupportChangeUseStore["r:$RequestId"] = $CommitId; $hit = @($CommitId, $CommitId) }
        if (-not $hit.Count) { return '' }
        return $(if ($hit.Count -eq 2 -and $hit[0] -ceq $hit[1]) { $hit[0] } else { '?' })
    }
    $sql = if ($Claim) { Get-PimSupportChangeUseSql } else { 'SELECT CommitId, Nonce, RequestId FROM pim.SupportChangeUses WHERE Nonce = @n OR RequestId = @r;' }
    $p = @{ n = $Nonce; r = $RequestId }; if ($Claim) { $p['c'] = $CommitId }
    $rows = @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Parameters $p -Sql $sql | Where-Object { $_ })
    if (-not $rows.Count) { if ($Claim) { throw 'the use of the request could not be recorded' }; return '' }
    if ($rows.Count -ne 1 -or "$($rows[0].Nonce)" -cne $Nonce -or "$($rows[0].RequestId)" -ine $RequestId) { return '?' }
    return "$($rows[0].CommitId)"
}

function Get-PimSupportChangeInstall {
    <# This install's own ids and its support level, read by the engine itself. THROWS on a failed read of the ids. The level comes
       from the signed state procedure ([pimsupport].[Consent]), never from pim.Settings; not readable = '' (refused). #>
    param([string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $r = { param($n) Get-PimSqlSetting -ConnectionString $ConnectionString -Name $n }
    return @{ ids = @{ product = (Get-PimSupportChangeProduct); environmentId = "$(& $r 'InvardiaEnvironmentId')".Trim(); installId = "$(& $r 'InstallId')".Trim() }
              level = (Get-PimSupportChangeStateLevel -State (Read-PimSupportChangeState -ConnectionString $ConnectionString)) }
}

# ---- the checks -------------------------------------------------------------------------------------------------------------------

function Test-PimSupportChangeApproval {
    <#
      SUPPORT-APPROVED-VERIFIED-1 (Invardia ruling 2026-12-29, condition 3): did a person whose role allows it approve THIS request? Read by
      the engine itself: the approval request that names -RequestId (approved, asked for by the application, decided by a person), and the
      role that person (-ApproverObjectId, kept with the approval) has NOW in pim.AccessGrant: Admin or SuperAdmin, only SuperAdmin for a
      change that adds a person or that only a SuperAdmin may decide (its kind ends in '-superadmin').
      -> '' = yes, else the reason. THROWS on a failed read (the change waits).
    #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][string]$RequestId, [AllowEmptyString()][string]$ApproverObjectId = '', [string]$Action = '')
    if (-not (Test-PimGuidText "$ApproverObjectId".Trim())) { return 'it is not known who approved it' }
    $all = Get-PimSqlSetting -ConnectionString $ConnectionString -Name 'ApprovalRequests'; if ($all -is [string]) { $all = $all | ConvertFrom-Json }
    $rq = @(@($all) | Where-Object { $_ -and $_.detail -and ("$($_.detail.requestId)".Trim() -ieq $RequestId -or "$($_.detail.payload.requestId)".Trim() -ieq $RequestId) -and "$($_.status)" -cin @('Approved', 'Executed') })[0]
    if ($null -eq $rq) { return 'no approved request in PIM Manager names it' }
    $by = "$($rq.approver)".Trim()
    if ("$($rq.requestor)" -notlike 'app:*' -or -not $by -or $by -like 'app:*') { return 'it was not approved by a person' }
    $tid = "$(Get-PimTenantId)".Trim(); if (-not (Test-PimGuidText $tid)) { throw 'the id of this tenant is not known' }
    $g = Find-PimAccessGrant -ConnectionString $ConnectionString -ObjectId "$ApproverObjectId".Trim() -TenantId $tid
    if (-not $g.ok) { throw "the approver's role could not be read: $($g.error)" }
    $need = if ($Action -ceq 'access-add' -or $rq.detail.personOnly -eq $true -or "$($rq.detail.kind)" -like '*-superadmin') { @('SuperAdmin') } else { @('Admin', 'SuperAdmin') }
    if (-not $g.found -or "$($g.role)" -cnotin $need) { return "the person who approved it does not have the role for it ($($need -join ' or '))" }
    return ''
}

function Test-PimSupportChangeEvidence {
    <#
      Points a - d for ONE change (-CommitId), from its evidence. -> @{ ok; reason; first (this is its first use); parsed (what the
      bytes ask for); requestId; requestedBy; ticket; nonce }. -NoClaim: everything but taking the use (a queued action takes it in
      the same transaction as its write). -Applied: asked only when the request was used and is more than 24 hours past its end --
      was the change carried out? $true = it stays confirmed; anything else (also: not given) = its time is over (ended).
      late: past those 24 hours. Never throws: a check that cannot run is a refusal.
    #>
    param([AllowNull()][object]$Evidence, [Parameter(Mandatory)][string]$CommitId, [Parameter(Mandatory)][hashtable]$Install, [string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow, [switch]$NoClaim, [scriptblock]$Applied = $null)
    $o = @{ ok = $false; reason = ''; first = $false; late = $false; ended = $false; approved = $false; parsed = $null; requestId = ''; requestedBy = ''; ticket = ''; nonce = ''; statedReason = '' }
    try {
        if ($null -eq $Evidence) { $o.reason = 'no signed request from Invardia is kept for it'; return $o }
        # a person approved it: the record points to the signed request, kept when it arrived. THAT one is verified, at ITS time of arrival.
        $apprRid = Get-PimSupportApprovedRequestId $Evidence; $apprUtc = $null; $apprBy = ''
        if ($apprRid) {
            $apprBy = "$($Evidence.AppId)"
            $o.approved = $true; $apprUtc = ConvertTo-PimSupportUtc $Evidence.ReceivedUtc
            if ($null -eq $apprUtc) { $o.reason = 'the time it was approved is not known'; return $o }
            $Evidence = Get-PimSupportChangeEvidence -ConnectionString $ConnectionString -CommitId (Get-PimSupportActionCommitId -RequestId $apprRid)
            if ($null -eq $Evidence -or (Get-PimSupportApprovedRequestId $Evidence)) { $o.reason = 'no signed request from Invardia is kept for what was approved'; return $o }
        }
        $got = ConvertTo-PimSupportUtc $Evidence.ReceivedUtc
        if ($null -eq $got) { $o.reason = 'the time it was received is not known'; return $o }
        $bytes = $null; try { $bytes = [Convert]::FromBase64String("$($Evidence.BodyB64)") } catch { $o.reason = 'its stored body cannot be read'; return $o }
        $ask = ConvertFrom-PimSupportChangeBody -Bytes $bytes
        if (-not $ask.ok) { $o.reason = $ask.reason; return $o }
        # a + b + the receipt time: the web's own verifier again, at the moment the DATABASE says it arrived. Used before = the level
        # was judged then; a customer who lowers it later stops what was not carried out yet, never takes back what was.
        $held = @{ nonce = ''; requestId = ''; exp = $null }
        $note = { param($n, $r, $x) $held.nonce = "$n"; $held.requestId = "$r"; $held.exp = $x; return $true }
        $v = Test-PimSupportChangeRequest -Header "$($Evidence.SignedRequest)" -BodyBytes $bytes -Action $ask.action -Target $ask.target -Install $Install.ids -ConsentLevel 'setup' -BodyTicket $ask.ticket -NowUtc $got -ClaimNonce $note
        if (-not $v.ok) { $o.reason = "Invardia's signature on it does not verify: $($v.reason)"; return $o }
        $o.requestId = "$($v.requestId)"; $o.requestedBy = "$($v.requestedBy)"; $o.ticket = "$($v.ticket)"; $o.nonce = "$($held.nonce)"; $o.statedReason = "$($v.statedReason)"; $o.parsed = $ask
        if ($o.approved) {
            if ($o.requestId.Trim() -ine $apprRid) { $o.reason = 'the approval names another request than the one Invardia signed'; return $o }
            if ($apprUtc -lt $got -or $apprUtc -gt $got.AddDays((Get-PimSupportApprovedMaxDays))) { $o.reason = "it was not approved within $(Get-PimSupportApprovedMaxDays) days after the signed request arrived"; return $o }
            if ($apprUtc -gt $NowUtc.ToUniversalTime()) { throw 'the approval is dated after now' }   # never carried out before its approval; the next run looks again
        }
        # d. whose request is it?
        $by = Get-PimSupportChangeUse -ConnectionString $ConnectionString -Nonce $held.nonce -RequestId $held.requestId
        if ($by -and $by -cne $CommitId) { $o.reason = 'its signed request was already used for another change'; return $o }
        $o.first = (-not $by)
        # c. the 24 hours, until it is applied: used but never carried out = its time ends as well
        $end = if ($o.approved) { Get-PimSupportApprovedEnd -ApprovedUtc $apprUtc -ExpiresUtc ([datetime]$held.exp) } else { ([datetime]$held.exp).AddHours((Get-PimSupportChangeLateHours)) }
        $o.late = ($NowUtc.ToUniversalTime() -gt $end)
        if ($o.late -and ($o.first -or -not $Applied -or -not (& $Applied))) { $o.ended = $true; $o.reason = (Get-PimSupportChangeEndedReason -Approved $o.approved); return $o }
        # who approved it, until it is carried out (late here = it was carried out in time)
        if ($o.approved -and -not $o.late -and ($o.first -or -not $Applied -or -not (& $Applied))) {
            $why = Test-PimSupportChangeApproval -ConnectionString $ConnectionString -RequestId $apprRid -ApproverObjectId $apprBy -Action $ask.action
            if ($why) { $o.reason = $why; return $o }
        }
        if ($o.first) {
            # today's level, before its first use only
            if (-not (Test-PimSupportChangeLevel -Level $Install.level -Action $ask.action)) { $o.reason = "this install's support level ('$("$($Install.level)")') does not allow it"; return $o }
            if (-not $NoClaim -and (Get-PimSupportChangeUse -ConnectionString $ConnectionString -Nonce $held.nonce -RequestId $held.requestId -CommitId $CommitId -Claim) -cne $CommitId) { $o.reason = 'its signed request was already used for another change'; return $o }
        }
        $o.ok = $true; $o.reason = "signed by Invardia (request $($o.requestId), ticket $($o.ticket), by $($o.requestedBy))"
        return $o
    } catch { $o.ok = $false; $o.reason = "the check could not run ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $o }
}

function Get-PimSupportRowFields {
    <# PURE. A row (object, dictionary or its JSON) as name -> text, empty values left out, names lower-case. #>
    param([AllowNull()][object]$Row)
    $h = @{}; $r = $Row
    if ($r -is [string]) { if (-not $r.Trim()) { return $h }; $r = $r | ConvertFrom-Json }
    if ($null -eq $r) { return $h }
    $put = { param($n, $v) $t = if ($v -is [datetime]) { $v.ToUniversalTime().ToString('o') } elseif ($v -is [bool]) { "$v".ToLowerInvariant() } elseif ($v -is [array] -or $v -is [pscustomobject]) { ConvertTo-Json -InputObject $v -Depth 6 -Compress } else { "$v".Trim() }; if ($t) { $h["$n".ToLowerInvariant()] = $t } }
    if ($r -is [System.Collections.IDictionary]) { foreach ($k in @($r.Keys)) { & $put $k $r[$k] } } else { foreach ($p in $r.PSObject.Properties) { & $put $p.Name $p.Value } }
    return $h
}

function Test-PimSupportRowSame {
    <#
      PURE. Is -A the row -B, field by field? What PIM Manager itself does to a saved row is the only difference allowed: the memory of
      an old name (Previous...), and a sign-in name written out in full ('ada' = 'ada@contoso.com'). -Except: fields not compared.
    #>
    param([AllowNull()][object]$A, [AllowNull()][object]$B, [string[]]$Except = @())
    $x = Get-PimSupportRowFields $A; $y = Get-PimSupportRowFields $B
    $skip = @($Except | ForEach-Object { $_.ToLowerInvariant() }) + @('previousgroupname', 'previousaudisplayname')
    foreach ($k in @(@($x.Keys) + @($y.Keys) | Select-Object -Unique)) {
        if ($skip -contains $k) { continue }
        $p = "$($x[$k])"; $q = "$($y[$k])"
        if ($p -ceq $q) { continue }
        if ($k -in @('username', 'userprincipalname') -and $p -and $q -and (("$p" -match '@') -ne ("$q" -match '@')) -and (($p -split '@')[0]) -ieq (($q -split '@')[0])) { continue }
        return $false
    }
    return $true
}

function Test-PimSupportChangeRow {
    <#
      PURE. Point b for a stored row: -Asked (ConvertFrom-PimSupportChangeBody) against what the commit wrote (-Journal: Entity, Key, Op,
      BeforeJson, AfterJson) and what the row holds now (-CurrentJson, '' = no row).
        rows   the entity is the one named, and the row as written is in the signed rows; a row taken out is not in them
        fix    exactly the fix: the row taken out, or set to Eligible and nothing else. On its first use (-First) the failure it names
               (-Failure, from the engine's own record) must be about this very row.
      -> @{ ok; reason }.
    #>
    param([Parameter(Mandatory)][hashtable]$Asked, [Parameter(Mandatory)][object]$Journal, [AllowEmptyString()][AllowNull()][string]$CurrentJson = '', [bool]$First = $false, [AllowNull()][object]$Failure = $null)
    $no = { param($w) @{ ok = $false; reason = $w } }
    $op = "$($Journal.Op)"; $after = "$($Journal.AfterJson)"; $before = "$($Journal.BeforeJson)"
    if ($op -eq 'Remove') { if ("$CurrentJson".Trim()) { return (& $no 'the row it took out is there again') } }
    elseif (-not "$CurrentJson".Trim()) { return (& $no 'the row it wrote is not in the store') }
    elseif (-not (Test-PimSupportRowSame $after $CurrentJson)) { return (& $no 'the row no longer holds what was saved then') }
    $gone = ($op -eq 'Remove' -or ("$((Get-PimSupportRowFields $after)['action'])" -ieq 'Remove' -and (Test-PimSupportRowSame $after $before @('Action'))))
    if ($Asked.kind -eq 'rows') {
        if ("$($Journal.Entity)".Trim() -ine "$($Asked.target['name'])") { return (& $no "the signed request is about $($Asked.target['name']), not $($Journal.Entity)") }
        $want = @(@($Asked.body.rows) | Where-Object { $null -ne $_ })
        if ($gone) { if (@($want | Where-Object { Test-PimSupportRowSame $_ $before }).Count) { return (& $no 'the signed request keeps the row this change takes out') }; return @{ ok = $true; reason = '' } }
        if (-not @($want | Where-Object { Test-PimSupportRowSame $_ $after }).Count) { return (& $no 'the row is not one the signed request asked for') }
        return @{ ok = $true; reason = '' }
    }
    if ($Asked.kind -eq 'fix') {
        $fx = @(Get-PimManagerAppSupportFixCatalog | Where-Object { $_.fixId -ceq "$($Asked.target['fixId'])" })[0]
        if (-not $fx -or $fx.kind -notin @('delete-row', 'set')) { return (& $no 'the signed request names no fix that changes a row') }
        if ($fx.kind -eq 'delete-row' -and -not $gone) { return (& $no 'the signed fix takes the row out; this change does something else') }
        if ($fx.kind -eq 'set') {
            $af = Get-PimSupportRowFields $after
            foreach ($k in $fx.set.Keys) { if ("$($af[$k.ToLowerInvariant()])" -cne "$($fx.set[$k])") { return (& $no 'the signed fix sets another value') } }
            if ($op -ne 'Modify' -or -not (Test-PimSupportRowSame $after $before @($fx.set.Keys))) { return (& $no 'this change does more than the signed fix') }
        }
        if ($First) {
            if ($null -eq $Failure) { return (& $no 'the failure the signed fix names is not recorded') }
            if ("$($Failure.entity)".Trim() -ine "$($Journal.Entity)".Trim()) { return (& $no 'the failure the signed fix names is about another list') }
            $fr = Get-PimSupportRowFields $Failure.row; $bf = Get-PimSupportRowFields $before
            $keys = @((Get-PimManagerAppFailureRowKeys)["$($Failure.entity)"] | Where-Object { $_ }); if (-not $keys.Count) { $keys = @($fr.Keys) }
            $crit = @($keys | ForEach-Object { $_.ToLowerInvariant() } | Where-Object { $fr[$_] })
            if (-not $crit.Count -or @($crit | Where-Object { "$($fr[$_])" -cne "$($bf[$_])" }).Count) { return (& $no 'the failure the signed fix names is about another row') }
        }
        return @{ ok = $true; reason = '' }
    }
    return (& $no 'the signed request asks for no change of a row')
}

# ---- the engine's question, per change ----------------------------------------------------------------------------------------------

function Get-PimSupportChangeRowsSql {
    <# PURE. Per row a support commit EVER touched: the latest commit on it (a system write is none), with what it wrote, what the row holds now and since when this store keeps evidence.
       -OneRow: the same answer for ONE stored row (@e, @k), for a run that could not read the whole list. #>
    param([switch]$OneRow)
    $from = if ($OneRow) { '(SELECT @e AS Entity, @k AS [Key]) k' } else { "(SELECT Entity, [Key] FROM pim.CommitJournal WHERE InitiatedBy LIKE N'app:%'
      UNION SELECT c.Entity, c.[Key] FROM pim.CommitJournal c JOIN pim.SupportChangeRequests s ON s.CommitId = c.CommitId) k" }
    return @"
IF OBJECT_ID('pim.CommitJournal') IS NOT NULL AND OBJECT_ID('pim.SupportChangeRequests') IS NOT NULL
SELECT l.Entity, l.[Key], l.CommitId, l.CommittedUtc, l.Op, l.BeforeJson, l.AfterJson, l.InitiatedBy, l.ApprovedBy, r.DataJson, ISNULL(e.Linked, 0) AS SupportApproved,
       (SELECT TOP 1 DATEADD(MINUTE, DATEDIFF(MINUTE, GETDATE(), GETUTCDATE()), create_date) FROM sys.tables WHERE object_id = OBJECT_ID('pim.SupportChangeRequests')) AS StoreSince
FROM $from
CROSS APPLY (SELECT TOP 1 c.* FROM pim.CommitJournal c WHERE c.Entity = k.Entity AND c.[Key] = k.[Key] AND LOWER(LTRIM(RTRIM(ISNULL(c.Source, N'')))) NOT IN (N'', N'system') ORDER BY c.Id DESC) l
LEFT JOIN pim.Rows r ON r.Entity = l.Entity AND r.[Key] = l.[Key]
OUTER APPLY (SELECT TOP 1 1 AS Linked FROM pim.SupportChangeRequests s WHERE s.CommitId = l.CommitId AND s.SignedRequest LIKE N'approved:%') e
WHERE e.Linked = 1 OR (l.InitiatedBy LIKE N'app:%' AND LTRIM(RTRIM(ISNULL(l.ApprovedBy, N''))) = N'');
"@
}

function Get-PimSupportChangeRun {
    <# Once per scope pass, AFTER its desired rows were read (the core clears it where the pass starts to write, so a row saved meanwhile is in it): the stored rows whose latest commit the Support app made ('entity|key' -> row). Usually none, and then nothing else is read. error = they could not be read. #>
    $st = $global:PIM_SupportChangeRun
    if ($st -is [hashtable]) { return $st }
    $st = @{ rows = @{}; error = ''; verdicts = @{}; install = $null; cs = ''; held = $null; applied = $null; endedAlerts = $null }
    try {
        $st.cs = "$(Get-PimSignedRequestStoreCs)"
        $rows = @(if ($global:PIM_SupportChangeRowSeam) { $global:PIM_SupportChangeRowSeam } elseif ($st.cs.Trim()) { Invoke-PimSqlQuery -ConnectionString $st.cs -Sql (Get-PimSupportChangeRowsSql) })
        foreach ($r in $rows) { if ($r -and ((Test-PimSupportAppCommit $r) -or "$($r.SupportApproved)" -in @('1', 'True'))) { $st.rows[(ConvertTo-PimSignedRequestRowRef -Entity "$($r.Entity)" -Key "$($r.Key)")] = $r } }
    } catch { $st.error = ("$($_.Exception.Message)" -split "`n")[0] }
    $global:PIM_SupportChangeRun = $st
    return $st
}

function Read-PimSupportChangeOneRow {
    <# The list could not be read for this scope: asks the store about ONE row and keeps the answer for the scope. -> '' (read: what support asked for is in
       the run's rows, nothing there = not support's), or why it could not be read. After two rows in a row that could not be read, or six in all, no more are
       asked in this scope, so a store that is down does not hold the run up. Test seam: $global:PIM_SupportChangeOneRowSeam (entity, key -> row). Never throws. #>
    param([Parameter(Mandatory)][hashtable]$State, [Parameter(Mandatory)][string]$Entity, [Parameter(Mandatory)][string]$Key)
    $rk = ConvertTo-PimSignedRequestRowRef -Entity $Entity -Key $Key
    if ($null -eq $State.asked) { $State.asked = @{} }
    if ($State.asked[$rk]) { return '' }
    if ([int]$State.oneFails -ge 2 -or [int]$State.allFails -ge 6) { return "$($State.error)" }
    try {
        $rows = @(if ($global:PIM_SupportChangeOneRowSeam -is [scriptblock]) { & $global:PIM_SupportChangeOneRowSeam $Entity $Key }
                  elseif ("$($State.cs)".Trim()) { Invoke-PimSqlQuery -ConnectionString $State.cs -Sql (Get-PimSupportChangeRowsSql -OneRow) -Parameters @{ e = $Entity; k = $Key } }
                  else { throw "$($State.error)" })
        foreach ($r in $rows) { if ($r) { $State.rows[$rk] = $r } }
        $State.asked[$rk] = $true; $State.oneFails = 0
        return ''
    } catch { $State.oneFails = 1 + [int]$State.oneFails; $State.allFails = 1 + [int]$State.allFails; return ("$($_.Exception.Message)" -split "`n")[0] }
}

function Test-PimEngineSupportChange {
    <#
      Right before a handler acts: does this change come from a row the Support app saved, and does Invardia's signature cover it?
      -Refs: the stored rows it comes from; -Commit: the commit that asked for it. -> $null (not a support change), or
      @{ ok; reason; commitId; entity; key; new (the first run that holds it); ended (its time is over: never tried again); refs (the
      support rows that were confirmed, for the applied record) }. Never throws.
    #>
    param([object[]]$Refs = @(), [AllowNull()][object]$Commit = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $st = Get-PimSupportChangeRun
    # a failed read is tried again, three times in a run
    if ($st.error -and [int]$st.tries -lt 3) { $n = [int]$st.tries + 1; $global:PIM_SupportChangeRun = $null; $st = Get-PimSupportChangeRun; $st.tries = $n }
    $ask = @(@($Refs) | Where-Object { $null -ne $_ }); if ($Commit -and "$($Commit.Entity)" -and "$($Commit.Key)") { $ask += @{ entity = "$($Commit.Entity)"; key = "$($Commit.Key)" } }
    if ($st.error) {
        # still not read: every stored row behind THIS change is asked about by itself, with the same question. One of them not to be read = nobody
        # knows if support asked for it, so the change waits for the next run; all of them read = judged below as always.
        foreach ($r in $ask) {
            if (-not "$($r.entity)".Trim() -or -not "$($r.key)".Trim()) { continue }
            $w = Read-PimSupportChangeOneRow -State $st -Entity "$($r.entity)" -Key "$($r.key)"
            if (-not $w) { continue }
            if (-not $st.warned) { $st.warned = $true; Write-Warning "[support-change] what Invardia support asked for could not be read ($w): a change that may be support's waits for the next run" }
            return @{ ok = $false; unread = $true; reason = "it could not be checked if Invardia support asked for this change ($w)"; commitId = "$(if ($Commit) { $Commit.CommitId })"; entity = "$($r.entity)"; key = "$($r.key)"; new = $false }
        }
    }
    if (-not $st.rows.Count) { return $null }
    $seen = @{}; $ans = $null; $good = @()
    foreach ($r in $ask) {
        if ($null -eq $r) { continue }
        $rk = ConvertTo-PimSignedRequestRowRef -Entity "$($r.entity)" -Key "$($r.key)"
        if ($seen[$rk] -or -not $st.rows.ContainsKey($rk)) { continue }
        $seen[$rk] = $true; $j = $st.rows[$rk]; $cid = "$($j.CommitId)"
        $since = ConvertTo-PimSupportUtc $j.StoreSince; $at = ConvertTo-PimSupportUtc $j.CommittedUtc
        if ($since -and $at -and $at -lt $since) { continue }   # saved before this install kept evidence
        try {
            if (-not $st.verdicts.ContainsKey($cid)) {
                if ($null -eq $st.install) { $st.install = Get-PimSupportChangeInstall -ConnectionString $st.cs -NowUtc $NowUtc }
                $st.verdicts[$cid] = Test-PimSupportChangeEvidence -Evidence (Get-PimSupportChangeEvidence -ConnectionString $st.cs -CommitId $cid) -CommitId $cid -Install $st.install -ConnectionString $st.cs -NowUtc $NowUtc `
                    -Applied { (Get-PimSupportChangeAppliedRows -State $st -CommitId $cid).Count -gt 0 }
            }
            $v = $st.verdicts[$cid]
            if ($v.ok -and $v.late -and -not (Get-PimSupportChangeAppliedRows -State $st -CommitId $cid).ContainsKey($rk)) {
                # another row of the same change was carried out in time; this one never was
                $ans = @{ ok = $false; ended = $true; reason = (Get-PimSupportChangeEndedReason -Approved ([bool]$v.approved)); commitId = $cid; entity = "$($j.Entity)"; key = "$($j.Key)"; new = $false }
            } elseif ($v.ok) {
                $fl = $null
                if ($v.first -and $v.parsed.kind -eq 'fix') { $fk = "$($v.parsed.target['failureId'])"; if (-not $fk) { $fk = "$($v.parsed.target['itemKey'])" }; $fl = @(@(Get-PimEngineItemFailures) | Where-Object { $_ -and "$($_.key)" -ceq $fk })[0] }
                $rv = Test-PimSupportChangeRow -Asked $v.parsed -Journal $j -CurrentJson "$($j.DataJson)" -First $v.first -Failure $fl
                $ans = @{ ok = $rv.ok; reason = $(if ($rv.ok) { $v.reason } else { $rv.reason }); commitId = $cid; entity = "$($j.Entity)"; key = "$($j.Key)"; new = $false }
                $good += @{ CommitId = $cid; Entity = "$($j.Entity)"; Key = "$($j.Key)" }
            } else { $ans = @{ ok = $false; ended = [bool]$v.ended; reason = $v.reason; commitId = $cid; entity = "$($j.Entity)"; key = "$($j.Key)"; new = $false } }
        } catch { $ans = @{ ok = $false; reason = "the check could not run ($((("$($_.Exception.Message)") -split "`n")[0]))"; commitId = $cid; entity = "$($j.Entity)"; key = "$($j.Key)"; new = $false } }
        if (-not $ans.ok) {
            $ans.new = (Add-PimSupportChangeHeld -State $st -Ref "$cid|$rk" -Reason $ans.reason)
            if ($ans.ended) { Send-PimSupportChangeEndedAlert -State $st -CommitId $cid -Ticket $(if ($st.verdicts[$cid]) { "$($st.verdicts[$cid].ticket)" } else { '' }) -Entity $ans.entity -Key $ans.key }
            return $ans
        }
    }
    if ($ans) { $ans['refs'] = $good }
    return $ans
}

function Get-PimSupportChangeAppliedRows {
    <# The stored rows of one support change the engine carried out (or found in place), 'entity|key' -> $true, from pim.CommitApplied. Read once per run, and only when a used request is past its 24 hours. THROWS on a failed read. #>
    param([Parameter(Mandatory)][hashtable]$State, [Parameter(Mandatory)][string]$CommitId)
    if ($null -eq $State.applied) { $State.applied = @{} }
    if (-not $State.applied.ContainsKey($CommitId)) {
        $h = @{}
        if ("$($State.cs)".Trim() -or $global:PIM_CommitAppliedStore -is [System.Collections.Generic.List[object]]) {
            $rows = @(Get-PimCommitAppliedOutcomes -ConnectionString $(if ("$($State.cs)".Trim()) { $State.cs } else { 'none' }) -CommitId $CommitId)
            foreach ($a in $rows) { if ($a -and "$($a.Result)" -in @('created', 'updated', 'removed', 'already present')) { $h[(ConvertTo-PimSignedRequestRowRef -Entity "$($a.Entity)" -Key "$($a.Key)")] = $true } }
        }
        $State.applied[$CommitId] = $h
    }
    return $State.applied[$CommitId]
}

function Send-PimSupportChangeEndedAlert {
    <#
      ONE alert per support change whose 24 hours passed before it was carried out: the engine does not try it any more. Remembered
      beside the held changes once it was sent (or nobody is there to send it to); a mail that failed is tried on the next run. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$State, [Parameter(Mandatory)][string]$CommitId, [string]$Ticket = '', [string]$Entity = '', [string]$Key = '')
    try {
        $k = Get-PimSupportChangeSha256Hex -Bytes ([Text.Encoding]::UTF8.GetBytes("$CommitId|ended-alert"))
        if ($State.held -and $State.held.Contains($k)) { return }
        if ($null -eq $State.endedAlerts) { $State.endedAlerts = @{} }
        if ($State.endedAlerts[$CommitId]) { return }   # once per run, whatever happens to the mail
        $State.endedAlerts[$CommitId] = $true
        if (-not (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)) { return }
        $tk = if ("$Ticket".Trim()) { " (ticket $("$Ticket".Trim()))" } else { '' }
        $d = "A change Invardia support saved$tk was not carried out within $(Get-PimSupportChangeLateHours) hours after its signed request ended: $Entity, $Key. PIM Manager does not try it any more. Nothing else is stopped."
        $r = Send-PimSafetyAlert -Title "A change by Invardia support was not carried out$tk" -Headline 'A change asked for on a support ticket was never carried out, and is not tried any more.' -Detail ([System.Net.WebUtility]::HtmlEncode($d)) `
                 -Event 'support-change' -Tab 'audit' -DebounceMinutes 1440 -SwallowScope 'support-change-mail' -Who 'Invardia support' -Status 'Not carried out' -Problem $d `
                 -Action 'If the change is still needed, save it in PIM Manager, or ask on the support ticket to have it sent again.' -Todo 'Save it in PIM Manager if it is still needed, or ask on the support ticket to have it sent again.'
        if ("$($r.status)" -ne 'failed') { [void](Add-PimSupportChangeHeld -State $State -Ref $CommitId -Reason 'ended-alert') }
    } catch { Write-Warning "[support-change] the alert about a change that ended could not be sent: $((("$($_.Exception.Message)") -split "`n")[0])" }
}

function Add-PimSupportChangeHeld {
    <# Remembers a held support change (pim.Settings 'SupportChangeHeld', the newest 100) -> $true the first time, so its audit row is written once, not every five minutes. Not stored = $true. Never throws. #>
    param([Parameter(Mandatory)][hashtable]$State, [string]$Ref = '', [string]$Reason = '')
    try {
        $n = Get-PimSupportChangeHeldSettingName
        if ($null -eq $State.held) { $cur = Get-PimSqlSetting -ConnectionString $State.cs -Name $n; $State.held = [ordered]@{}; if ($cur -is [string]) { $cur = $cur | ConvertFrom-Json }; if ($cur) { foreach ($p in $cur.PSObject.Properties) { $State.held[$p.Name] = "$($p.Value)" } } }
        $k = Get-PimSupportChangeSha256Hex -Bytes ([Text.Encoding]::UTF8.GetBytes("$Ref|$Reason"))
        if ($State.held.Contains($k)) { return $false }
        $State.held[$k] = [datetime]::UtcNow.ToString('o')
        while ($State.held.Count -gt 100) { $State.held.RemoveAt(0) }
        Set-PimSqlSetting -ConnectionString $State.cs -Name $n -ValueJson (ConvertTo-Json -InputObject $State.held -Compress)
        return $true
    } catch { Write-Warning "[support-change] a held change could not be remembered: $((("$($_.Exception.Message)") -split "`n")[0])"; return $true }
}

# ---- the queued action 'support-request': a setting, or a person added on the Access page ---------------------------------------------

function Format-PimSupportChangeLine {
    <#
      PURE. SUPPORT-ADD-PERSON-1 point 6: the one line Invardia's tool reads back from the install's log -- the form every product writes
      (the plain reason is the line before it). -Row: the stored row, as base64 of its compact JSON.
    #>
    param([Parameter(Mandatory)][ValidateSet('intake', 'apply')][string]$Stage, [Parameter(Mandatory)][string]$Action, [string]$RequestId = '', [Parameter(Mandatory)][string]$Result,
          [string]$Principal = '', [string]$Role = '', [string]$ChangeId = '', [AllowNull()][object]$Row = $null)
    $w = { param($v) $t = ("$v".Trim() -replace '\s+', '-'); if ($t) { $t } else { 'none' } }
    $b64 = if ($null -ne $Row) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Row -Depth 6 -Compress))) } else { 'none' }
    return "SUPPORT-CHANGE stage=$Stage action=$(& $w $Action) requestId=$(& $w $RequestId) result=$(& $w $Result) principal=$(& $w $Principal) role=$(& $w $Role) changeId=$(& $w $ChangeId) row=$b64"
}

function Get-PimSupportAccessRoleRank { <# PURE. LITERAL. PIM Manager's roles, lowest first. Support gives Reader, Admin or SuperAdmin -- the same names here; never Delegated (it needs a scope). #> return @('Reader', 'Delegated', 'Admin', 'SuperAdmin') }

function Resolve-PimSupportAccessAdd {
    <#
      PURE. SUPPORT-ADD-PERSON-1 points 1 + 4: what adding -Person (@{ id; upn }) with -Role does to the stored Manager access (-Map, the
      setting as stored). Only ever adds an entry or raises its role; every other entry, and every other field of this one, stays.
      -> @{ result (added | raised | already | would-lower | no-map | last-superadmin); was; list; row }
    #>
    param([AllowNull()][object]$Map, [Parameter(Mandatory)][hashtable]$Person, [Parameter(Mandatory)][ValidateSet('Reader', 'Admin', 'SuperAdmin')][string]$Role, [string]$Ticket = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $rank = Get-PimSupportAccessRoleRank
    $v = $Map; if ($v -is [string]) { try { $v = $v | ConvertFrom-Json } catch { $v = $null } }
    if ($v -and $v -isnot [array] -and $v.PSObject.Properties['managerAccess']) { $v = $v.managerAccess }
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @($v)) { if ($null -ne $e) { $list.Add((ConvertTo-PimAccessEntryObject -Entry $e)) } }
    $no = { param($r, $was) @{ result = $r; was = "$was"; list = @($list.ToArray()); row = $null } }
    # an access list that reads as empty, or without a SuperAdmin, is not one support may write (a failed read looks the same)
    if (-not @($list.ToArray() | Where-Object { "$($_['role'])" -eq 'SuperAdmin' }).Count) { return (& $no 'no-map' '') }
    $oid = "$($Person.id)".Trim().ToLowerInvariant(); $upn = "$($Person.upn)".Trim()
    $hit = $null
    foreach ($e in $list) { $eo = "$($e['objectId'])".Trim().ToLowerInvariant(); if ($eo) { if ($eo -eq $oid) { $hit = $e; break } } elseif ("$($e['identity'])".Trim() -ieq $upn) { $hit = $e; break } }
    $mark = @{ supportAddedUtc = $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); supportTicket = "$Ticket" }
    if ($hit) {
        $was = "$($hit['role'])"; $a = [array]::IndexOf($rank, $was); $b = [array]::IndexOf($rank, $Role)
        if ($a -eq $b) { $r = & $no 'already' $was; $r.row = $hit; return $r }
        if ($a -lt 0 -or $a -gt $b) { return (& $no 'would-lower' $was) }
        $hit['role'] = $Role; if (-not "$($hit['objectId'])".Trim()) { $hit['objectId'] = $oid }
        foreach ($k in $mark.Keys) { $hit[$k] = $mark[$k] }
        $res = @{ result = 'raised'; was = $was; list = @($list.ToArray()); row = $hit }
    } else {
        $n = [ordered]@{ identity = $upn; role = $Role; objectId = $oid; supportAddedUtc = $mark.supportAddedUtc; supportTicket = $mark.supportTicket }
        $list.Add($n); $res = @{ result = 'added'; was = ''; list = @($list.ToArray()); row = $n }
    }
    $lsa = Test-PimLastSuperAdminRemoval -Before $Map -After ([pscustomobject]@{ managerAccess = @($res.list | ForEach-Object { [pscustomobject]$_ }) })
    if ($lsa.block -or @($lsa.removed).Count) { return (& $no 'last-superadmin' $res.was) }
    return $res
}

function Resolve-PimSupportSettingWrites {
    <#
      PURE. SUPPORT-SETTABLE-1: the stored settings ONE signed setting changes, in the shape a person's save gives them.
      -Current: name -> the setting as stored (parsed); -Value: the rule's normalised value. -> ordered name -> value.
    #>
    param([Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Value, [hashtable]$Current = @{}, [string]$By = '', [string]$DefaultDomain = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $at = $NowUtc.ToUniversalTime().ToString('o'); $o = [ordered]@{}
    switch ($Name) {
        'AdminDomain' {
            $h = [ordered]@{}; $nc = $Current['NamingConventions']
            if ($nc) { foreach ($p in $nc.PSObject.Properties) { $h[$p.Name] = $p.Value } }
            $was = "$($h['AdminAccountUpnSuffix'])".Trim().TrimStart('@'); if (-not $was) { $was = $DefaultDomain }
            $h['AdminAccountUpnSuffix'] = $(if ("$Value") { '@' + "$Value" } else { $null })
            $o['AdminDomainHistory'] = @(ConvertTo-PimAdminDomainHistory -History $Current['AdminDomainHistory'] -Previous $was -New "$Value")
            $o['NamingConventions'] = $h
        }
        'PendingSecondApprover' { $o[$Name] = "$Value" }
        'ApprovalSelfApprove' {
            # SECOND-PERSON-OPTIONAL-1: "may approve their own" OFF = the second person ON. The new setting decides when it is
            # there, so it is written too; support can only tighten this, never the other way.
            $o[$Name] = [ordered]@{ enabled = $false; by = $By; atUtc = $at }
            $o['SecondPersonApproval'] = [ordered]@{ enabled = $true; by = $By; atUtc = $at }
        }
        'GuardReleaseSecondPerson' { $o[$Name] = [ordered]@{ enabled = $true; by = $By; atUtc = $at } }
        'DiscoveryAutoCreate' { $o[$Name] = [ordered]@{} }
        'DemoMode' { $o[$Name] = 'false' }
    }
    return $o
}

function Save-PimSupportChangeApplied {
    <#
      One transaction: the request's one use, the settings (each only when it still holds what was read), a person's grant and the
      audit row. All or nothing. -> @{ ok; why ('' | used | changed | last-superadmin); auditId; grant }. THROWS when the store fails.
      -Writes: @( @{ name; json; expected } ). -Grant: New-PimAccessGrantCall -- pim.usp_AccessGrantSet (still the only writer of the
      access table) runs INSIDE this transaction: its own BEGIN / COMMIT nest in it, and its refusal rolls everything back.
      Test seam: $global:PIM_SupportApplySeam { param($Use, $Writes, $Audit, $Grant) -> the same }.
    #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][hashtable]$Use, [object[]]$Writes = @(), [Parameter(Mandatory)][hashtable]$Audit, [hashtable]$Grant = $null)
    if ($Grant -and -not $Grant.ok) { throw "the grant cannot be written: $($Grant.error)" }
    if ($global:PIM_SupportApplySeam -is [scriptblock]) { return (& $global:PIM_SupportApplySeam $Use $Writes $Audit $Grant) }
    $p = @{ n = $Use.nonce; r = $Use.requestId; c = $Use.commitId; aa = "$($Audit.action)"; at = "$($Audit.target)"; ab = $Audit.before; af = $Audit.after; ac = "$($global:PIM_JobCorrelationId)"; au = "$($Audit.actor)" }
    $sql = New-Object System.Text.StringBuilder
    [void]$sql.AppendLine('SET NOCOUNT ON; SET XACT_ABORT ON; BEGIN TRANSACTION;')
    [void]$sql.AppendLine('INSERT INTO pim.SupportChangeUses (Nonce, RequestId, CommitId) SELECT @n, @r, @c WHERE NOT EXISTS (SELECT 1 FROM pim.SupportChangeUses WITH (UPDLOCK, HOLDLOCK) WHERE Nonce = @n OR RequestId = @r);')
    [void]$sql.AppendLine("IF @@ROWCOUNT = 0 BEGIN ROLLBACK TRANSACTION; SELECT 'used' AS why, CAST(0 AS BIGINT) AS auditId; RETURN; END")
    $i = 0
    foreach ($w in @($Writes)) {
        $p["wn$i"] = "$($w.name)"; $p["wv$i"] = "$($w.json)"; $p["we$i"] = $(if ("$($w.expected)") { "$($w.expected)" } else { $null })
        [void]$sql.AppendLine("IF @we$i IS NULL INSERT INTO pim.Settings (Name, ValueJson, UpdatedUtc) SELECT @wn$i, @wv$i, SYSUTCDATETIME() WHERE NOT EXISTS (SELECT 1 FROM pim.Settings WITH (UPDLOCK, HOLDLOCK) WHERE Name = @wn$i)")
        [void]$sql.AppendLine("ELSE UPDATE pim.Settings SET ValueJson = @wv$i, UpdatedUtc = SYSUTCDATETIME() WHERE Name = @wn$i AND CAST(ValueJson AS VARBINARY(MAX)) = CAST(@we$i AS VARBINARY(MAX));")
        [void]$sql.AppendLine("IF @@ROWCOUNT = 0 BEGIN ROLLBACK TRANSACTION; SELECT 'changed' AS why, CAST(0 AS BIGINT) AS auditId; RETURN; END")
        $i++
    }
    if ($Grant) { foreach ($k in $Grant.parameters.Keys) { $p["g_$k"] = $Grant.parameters[$k] }; [void]$sql.AppendLine(($Grant.sql -creplace '@([a-z]+)\b', '@g_$1')) }
    [void]$sql.AppendLine("INSERT INTO pim.AuditEvents (CorrelationId, Actor, ActorSource, Action, Target, BeforeJson, AfterJson, Result) VALUES (@ac, @au, 'engine', @aa, @at, @ab, @af, 'ok'); DECLARE @aid BIGINT = SCOPE_IDENTITY();")
    [void]$sql.AppendLine("COMMIT TRANSACTION; SELECT '' AS why, @aid AS auditId;")
    # every result set is read to the end: the procedure answers first, and an error after it (the audit row, the commit) must throw
    try { $all = @(foreach ($set in (Invoke-PimSqlQuerySets -ConnectionString $ConnectionString -Sql $sql.ToString() -Parameters $p)) { foreach ($x in @($set)) { if ($x) { $x } } }) }
    catch { if ($Grant -and (Get-PimAccessGrantErrorCode -Message "$($_.Exception.Message)") -eq 'last-superadmin') { return @{ ok = $false; why = 'last-superadmin'; auditId = ''; grant = $null } }; throw }
    $row = @($all | Where-Object { $_.PSObject.Properties['why'] })[-1]
    if (-not $row) { throw 'the store gave no answer' }
    $gr = if ($Grant -and -not "$($row.why)") { ConvertFrom-PimAccessGrantAnswer -Row (@($all | Where-Object { $_.PSObject.Properties['beforeJson'] })[0]) } else { $null }
    return @{ ok = (-not "$($row.why)"); why = "$($row.why)"; auditId = "$($row.auditId)"; grant = $gr }
}

function Get-PimSupportAccessPerson {
    <#
      SUPPORT-ADD-PERSON-1 point 1: the account in THIS tenant, read by the engine. -> @{ ok; result (not-found | guest | group | unread);
      reason; id; upn; name }. A guest, an account of another tenant, or a group (PIM Manager's Access page holds people only) is refused.
    #>
    param([Parameter(Mandatory)][string]$Principal, [string]$PrincipalType = 'User', [Parameter(Mandatory)][scriptblock]$Graph)
    $no = { param($r, $w) @{ ok = $false; result = $r; reason = $w; id = ''; upn = ''; name = '' } }
    if ($PrincipalType -cne 'User') { return (& $no 'group' "PIM Manager's Access page holds people only, so a group cannot be added") }
    $p = "$Principal".Trim()
    if ($p -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\z' -and $p -notmatch '^[^\s@/?#&]{1,113}@[A-Za-z0-9.-]{1,140}\z') { return (& $no 'not-found' 'that is no account id and no sign-in name') }
    try { $u = & $Graph 'GET' ("/users/{0}?`$select=id,userPrincipalName,displayName,userType" -f [uri]::EscapeDataString($p)) $null $false }
    catch { if ("$($_.Exception.Message)" -match '(?i)\b404\b|Request_ResourceNotFound|does not exist') { return (& $no 'not-found' 'there is no such account in this tenant') }; return (& $no 'unread' "the account could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))") }
    if (-not $u -or -not (Test-PimGuidText "$($u.id)") -or -not "$($u.userPrincipalName)".Trim()) { return (& $no 'not-found' 'there is no such account in this tenant') }
    if ("$($u.userType)" -ine 'Member' -or "$($u.userPrincipalName)" -match '#EXT#') { return (& $no 'guest' 'the account belongs to another organization (a guest); only an account of this tenant can be added') }
    return @{ ok = $true; result = ''; reason = ''; id = "$($u.id)".ToLowerInvariant(); upn = "$($u.userPrincipalName)".Trim(); name = "$($u.displayName)".Trim() }
}

function Test-PimSupportAccessAddRecheck {
    <#
      PURE. SUPPORT-ADD-PERSON-1, 3.1.99 security review S6-2 (finding 1): what the web app checked at intake, checked AGAIN by the
      engine from the install's record as it is NOW (-Record: pim.Settings SupportConsentState, read right before the write), because
      the engine carries the request out later and retries it: the level is 'setup', and a support session of that level is open for
      the SAME ticket as the signed request (-Ticket). The person is read in this tenant in the same pass (Get-PimSupportAccessPerson).
      Modelled on EPS Test-EpsSupportAccessAddSession. -> @{ ok; code ('' | consent | session); reason }. Fails closed.
    #>
    # -SupportState: the JSON scalar of [pimsupport].[usp_SupportState] read NOW (Read-PimSupportChangeState) -- the level comes
    # from it, never from -Record (pim.Settings, writable by the runtime identities); $null / unreadable = refused 'consent'.
    param([AllowNull()][object]$Record, [AllowEmptyString()][string]$Ticket = '', [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][object]$SupportState = $null)
    $lv = Get-PimSupportChangeStateLevel -State $SupportState
    if (-not (Test-PimSupportChangeLevel -Level $lv -Action 'access-add')) { return @{ ok = $false; code = 'consent'; reason = "this install's support level is no longer setup ('$lv' now)" } }
    if (-not "$Ticket".Trim()) { return @{ ok = $false; code = 'session'; reason = 'the signed request names no support ticket' } }
    $s = Test-PimManagerAppSupportSessionOpen -Record $Record -NowUtc $NowUtc -Ticket "$Ticket".Trim() -Level 'setup'
    if (-not $s.open) { return @{ ok = $false; code = 'session'; reason = "no support session is open now for ticket $("$Ticket".Trim()) ($($s.reason))" } }
    return @{ ok = $true; code = ''; reason = '' }
}

function Write-PimSupportAccessAddRefusedAudit {
    <# The audit row of an access-add the engine refused at the re-check (nothing was written). Best effort: never throws. #>
    param([Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)][System.Collections.IDictionary]$After)
    try {
        if ($global:PIM_SupportRefusedAuditSeam -is [scriptblock]) { & $global:PIM_SupportRefusedAuditSeam $Target $After; return }
        if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) { Write-PimAuditEvent -Action 'access.map.support-add' -Target $Target -After $After -Result 'refused' -Actor 'Invardia support' }
    } catch { Write-Host "  [support-change] the refusal could not be audited: $((("$($_.Exception.Message)") -split "`n")[0])" -ForegroundColor Yellow }
}

function Send-PimSupportChangeAppliedMail {
    <# The customer's mail about what support changed: the alert recipients, for an added person also every SuperAdmin. Names are HTML-encoded. Never throws; -> the status. #>
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Detail, [string]$Ticket = '', [string[]]$SuperAdmins = @(), [scriptblock]$Send = $null, [string]$Reason = '')
    if ("$Reason".Trim()) { $Detail = "$Detail Reason given by support: $("$Reason".Trim())" }   # signed by Invardia; encoded with the rest below
    $a = @{ Title = $Title; Headline = "Invardia support made the change asked for on support ticket $Ticket."; Detail = [System.Net.WebUtility]::HtmlEncode($Detail); Event = 'support-change'; Tab = 'audit'
            Action = 'Open PIM Manager > Audit to see it. Reply to the support ticket if nobody in your organization asked for this.'; Who = 'Invardia support'; Status = 'Changed'; Problem = $Detail; Todo = 'Nothing, if you asked for it.'
            DebounceMinutes = 0; SwallowScope = 'support-change-mail'; AlsoTo = @($SuperAdmins | Where-Object { "$_" -match '@' }) }
    try {
        if ($Send) { return "$(& $Send $a)" }
        if (-not (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue)) { return 'no-mailer' }
        return "$((Send-PimSafetyAlert @a).status)"
    } catch { return "failed: $((("$($_.Exception.Message)") -split "`n")[0])" }
}

function Invoke-PimQueueSupportRequest {
    <#
      The ENGINE half of a signed support request that changes PIM Manager itself. The queue entry names only the request
      (payload.requestId); what to do comes from the signed body. Verified (points a - d), then:
        setting     SUPPORT-SETTABLE-1: the closed list and its tightening rule again, the domain against the tenant's own verified ones
        access-add  SUPPORT-ADD-PERSON-1: the account is read in this tenant, the role is only added or raised, the last-SuperAdmin guard
      and written in ONE transaction with the use of the request and its audit row. Then mailed. The result is printed as the
      SUPPORT-CHANGE line, its reason on the line before. A second run of the same entry after a success = done, nothing written.
      -> the queue's @{ ok; terminal; verification; detail }.
    #>
    param([Parameter(Mandatory)][object]$Payload, [scriptblock]$Graph = $null, [string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$SendMail = $null, [scriptblock]$AssignSignIn = $null)
    $g = { param($n) if ($Payload -is [System.Collections.IDictionary]) { $Payload[$n] } elseif ($Payload.PSObject.Properties[$n]) { $Payload.$n } else { $null } }
    $rid = "$(& $g 'requestId')".Trim().ToLowerInvariant()
    $script:__srAct = 'unknown'; $script:__srWho = ''; $script:__srRole = ''
    $end = {
        param($result, $why, $ok = $false, $retry = $false, $chg = '', $row = $null)
        Write-Host "  [support-change] $why" -ForegroundColor $(if ($ok) { 'Cyan' } else { 'Yellow' })
        Write-Host (Format-PimSupportChangeLine -Stage apply -Action $script:__srAct -RequestId $rid -Result $result -Principal $script:__srWho -Role $script:__srRole -ChangeId $chg -Row $row)
        return [pscustomobject]@{ ok = [bool]$ok; terminal = (-not $retry); verification = $(if ($ok) { 'verified' } else { 'none' }); detail = "support request ${result}: $why" }
    }
    if (-not (Test-PimGuidText $rid)) { return (& $end 'refused' 'the queue entry names no signed request -- nothing was changed') }
    $cid = Get-PimSupportActionCommitId -RequestId $rid
    $call = if ($Graph) { $Graph } else { { param($m, $path, $body, $all) if ($all) { Invoke-PimGraph -All -Path $path } else { Invoke-PimGraph -Method $m -Path $path } } }
    try {
        $inst = Get-PimSupportChangeInstall -ConnectionString $ConnectionString -NowUtc $NowUtc
        # SUPPORT-APPROVED-VERIFIED-1: a person approved it = its 24 hours count from the approval; the signed request itself is verified either way
        $ev = Get-PimSupportChangeEvidence -ConnectionString $ConnectionString -CommitId (Get-PimSupportApprovedCommitId -RequestId $rid)
        if ($null -eq $ev) { $ev = Get-PimSupportChangeEvidence -ConnectionString $ConnectionString -CommitId $cid }
        $v = Test-PimSupportChangeEvidence -Evidence $ev -CommitId $cid -Install $inst -ConnectionString $ConnectionString -NowUtc $NowUtc -NoClaim
        if (-not $v.ok) { return (& $end 'refused' "$($v.reason) -- nothing was changed" $false ($v.reason -match '^the check could not run')) }
        if ($v.requestId -ine $rid) { return (& $end 'refused' 'the signed request is another one than the queue entry names -- nothing was changed') }
        $script:__srAct = $v.parsed.action
        if ($v.parsed.kind -notin @('setting', 'access-add')) { return (& $end 'refused' 'the signed request asks for another kind of change than this one -- nothing was changed') }
        if (-not $v.first) { return (& $end 'already' 'this request was carried out before -- nothing was written again' $true) }
        $use = @{ nonce = $v.nonce; requestId = $v.requestId; commitId = $cid }
        $by = "Invardia support (ticket $($v.ticket))"; $aud = @{ actor = 'Invardia support'; before = $null; after = $null; action = ''; target = '' }
        $read = { param($n) $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name $n; @{ raw = "$raw"; value = $(if ("$raw".Trim()) { "$raw" | ConvertFrom-Json } else { $null }) } }
        $common = [ordered]@{ ticket = $v.ticket; requestId = $v.requestId; requestedBy = $v.requestedBy; reason = $v.statedReason }

        if ($v.parsed.kind -eq 'setting') {
            $name = "$($v.parsed.target['name'])"; $script:__srWho = $name
            if ((Get-PimManagerAppSupportNeverSettable) -contains $name) { return (& $end 'refused' "support may not change $name -- nothing was changed") }
            $cur = @{}; $raws = @{}; $need = if ($name -eq 'AdminDomain') { @('NamingConventions', 'AdminDomainHistory') } elseif ($name -eq 'ApprovalSelfApprove') { @('ApprovalSelfApprove', 'SecondPersonApproval') } else { @($name) }
            foreach ($n in $need) { $x = & $read $n; $cur[$n] = $x.value; $raws[$n] = $x.raw }
            $chk = Test-PimManagerAppSupportSettable -Name $name -Value $v.parsed.body.value -Current $(if ($name -eq 'PendingSecondApprover') { "$($cur[$name])" } else { $null })
            if (-not $chk.ok) { return (& $end 'refused' "$($chk.reason) -- nothing was changed") }
            $def = ''
            if ($name -eq 'AdminDomain') {
                $dom = @(@(& $call 'GET' '/domains?$select=id,isDefault,isVerified' $null $true) | Where-Object { $_ -and $_.isVerified -ne $false })
                $def = "$(@($dom | Where-Object { $_.isDefault })[0].id)"
                if ("$($chk.value)" -and -not @($dom | Where-Object { "$($_.id)" -ieq "$($chk.value)" }).Count) { return (& $end 'refused' "'$($chk.value)' is not a verified domain of this tenant -- nothing was changed") }
            }
            $new = Resolve-PimSupportSettingWrites -Name $name -Value $chk.value -Current $cur -By $by -DefaultDomain $def -NowUtc $NowUtc
            $writes = @(foreach ($n in $new.Keys) { $j = ConvertTo-Json -InputObject $new[$n] -Depth 12 -Compress; if ($j -cne $raws[$n]) { @{ name = $n; json = $j; expected = $raws[$n] } } })
            $aud.action = 'support.setting.applied'; $aud.target = $name; $aud.before = $(if ($raws[$need[0]]) { $raws[$need[0]] } else { $null }); $common['value'] = $chk.value; $aud.after = ConvertTo-Json -InputObject $common -Depth 6 -Compress
            $sv = Save-PimSupportChangeApplied -ConnectionString $ConnectionString -Use $use -Writes $writes -Audit $aud
            if (-not $sv.ok) { return (& $end $(if ($sv.why -eq 'used') { 'already' } else { 'waits' }) $(if ($sv.why -eq 'used') { 'this request was carried out before -- nothing was written again' } else { 'the setting was changed by somebody else at that moment -- nothing was written, it is tried again' }) ($sv.why -eq 'used') ($sv.why -ne 'used')) }
            $m = Send-PimSupportChangeAppliedMail -Title "Invardia support changed $name (ticket $($v.ticket))" -Detail "$name is now '$($chk.value)'." -Ticket $v.ticket -Reason $v.statedReason -Send $SendMail
            return (& $end 'applied' "$name set to '$($chk.value)' (mail: $m)" $true $false $sv.auditId)
        }

        # access-add
        $t = $v.parsed.target; $role = "$($t['role'])"; $script:__srRole = $role; $script:__srWho = "$($t['principal'])"
        if ($role -cnotin @('Reader', 'Admin', 'SuperAdmin') -or "$($t['scope'])" -cne 'all') { return (& $end 'refused' "the role is Reader, Admin or SuperAdmin and the scope is 'all' -- nothing was changed") }
        $who = Get-PimSupportAccessPerson -Principal "$($t['principal'])" -PrincipalType "$($t['principalType'])" -Graph $call
        if (-not $who.ok) { return (& $end $who.result "$($who.reason) -- nothing was changed" $false ($who.result -eq 'unread')) }
        $script:__srWho = $who.id
        # DATA-PIM-001: the access list is pim.AccessGrant (active grants by object id); a failed read = no map (nothing written)
        $map = @{ raw = ''; value = $null }
        $agAll = Get-PimAccessGrantAll -ConnectionString $ConnectionString -ActiveOnly
        if ($agAll.ok) { $map.value = [pscustomobject]@{ managerAccess = @($agAll.rows | ForEach-Object { $ce = ConvertTo-PimAccessGrantEntry -Row $_; [pscustomobject]@{ identity = $ce.identity; role = $ce.role; objectId = $ce.objectId } }) } }
        $plan = Resolve-PimSupportAccessAdd -Map $map.value -Person $who -Role $role -Ticket $v.ticket -NowUtc $NowUtc
        $say = switch ($plan.result) {
            'would-lower'     { "$($who.upn) already has a higher role ($($plan.was)); support never lowers one" }
            'no-map'          { 'the Access page could not be read, or it names no SuperAdmin' }
            'last-superadmin' { 'it would leave PIM Manager without one of its SuperAdmins' }
        }
        # ACCESS-UPGRADE-GAP-1: a list that could not be read, or one Manager access is not copied into yet, is no final answer: tried again
        $later = ($plan.result -eq 'no-map' -and (-not $agAll.ok -or "$((Get-PimAccessGrantStorePhase -ConnectionString $ConnectionString).phase)" -ne 'table'))
        if ($say) { return (& $end $plan.result "$say -- nothing was changed$(if ($later) { '; it is tried again' })" $false $later) }
        $pub = [ordered]@{ identity = "$($plan.row['identity'])"; role = "$($plan.row['role'])"; objectId = $who.id }
        $common['person'] = $who.upn; $common['objectId'] = $who.id; $common['role'] = $role; $common['was'] = $plan.was; $common['result'] = $plan.result
        $aud.action = 'access.map.support-add'; $aud.target = $who.upn; $aud.after = ConvertTo-Json -InputObject $common -Depth 6 -Compress
        if ($plan.was) { $aud.before = ConvertTo-Json -InputObject ([ordered]@{ identity = $pub.identity; role = $plan.was }) -Compress }

        # S6-2 finding 1: the level and the open session of the SAME ticket, again NOW, right before the write (the intake check was
        # minutes, a retry or an approval ago). Refused = final, audited, nothing written; the run goes on.
        $rc = Test-PimSupportAccessAddRecheck -Record (Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name 'SupportConsentState') -Ticket $v.ticket -NowUtc $NowUtc -SupportState (Read-PimSupportChangeState -ConnectionString $ConnectionString)
        if (-not $rc.ok) {
            Write-PimSupportAccessAddRefusedAudit -Target $who.upn -After ([ordered]@{ ticket = $v.ticket; requestId = $v.requestId; requestedBy = $v.requestedBy; person = $who.upn; objectId = $who.id; role = $role; statedReason = $v.statedReason; result = 'refused'; code = $rc.code; reason = $rc.reason })
            return (& $end 'refused' "$($rc.reason): nothing was changed")
        }
        # a proposal a SuperAdmin of the install approved (SupportFixMode approve, Invardia ruling 2026-12-18): who, in the audit row
        if ("$(& $g 'approvedBy')".Trim()) { $common['approvedBy'] = "$(& $g 'approvedBy')".Trim(); $common['proposalId'] = "$(& $g 'proposalId')".Trim(); $aud.after = ConvertTo-Json -InputObject $common -Depth 6 -Compress }
        # DATA-PIM-001 + SUPPORT-CHANGE-SIGNED-1 point 6d: the grant, through the ONE procedure, in the install's tenant and in the SAME
        # transaction as the use of the request and its audit row -- "it waits" is only ever said when the person has nothing yet.
        $grant = $null
        if ($plan.result -ne 'already') {
            $agTid = "$($global:PIM_TenantId)".Trim(); if (-not $agTid) { $agTid = "$env:PIM_TenantId".Trim() }
            $grant = New-PimAccessGrantCall -Action 'set' -ObjectId $who.id -TenantId $agTid -Role $role -DisplayName $who.upn `
                       -GrantedBy "support: $by" -Reason "support ticket $($v.ticket): $($v.statedReason)" -Actor 'Invardia support' -ActorSource "support:$($v.requestedBy)" -CorrelationId $cid
            if (-not $grant.ok) { return (& $end 'waits' "the grant could not be written ($($grant.error)) -- nothing was changed") }
        }
        $sv = $null; $svErr = ''
        try { $sv = Save-PimSupportChangeApplied -ConnectionString $ConnectionString -Use $use -Audit $aud -Grant $grant } catch { $svErr = ("$($_.Exception.Message)" -split "`n")[0] }
        if ($svErr) { return (& $end 'waits' "the grant could not be written ($svErr) -- nothing was changed" $false $true) }
        if (-not $sv.ok) {
            if ($sv.why -eq 'used') { return (& $end 'already' 'this request was carried out before -- nothing was written again' $true) }
            if ($sv.why -eq 'last-superadmin') { return (& $end 'last-superadmin' 'it would leave PIM Manager without one of its SuperAdmins -- nothing was changed') }
            return (& $end 'waits' 'the Access page was saved by somebody else at that moment -- nothing was written, it is tried again' $false $true)
        }
        if ($sv['grant'] -and "$($sv.grant.action)" -in @('added', 'changed')) { [void](Send-PimAccessGrantAlert -Change $sv.grant -Actor 'Invardia support' -Source "support:$($v.requestedBy)") }
        if ($plan.result -eq 'already') { return (& $end 'already' "$($who.upn) already has the role $role -- nothing was changed" $true $false $sv.auditId $pub) }
        $sa = @($plan.list | Where-Object { "$($_['role'])" -eq 'SuperAdmin' } | ForEach-Object { if ("$($_['mail'])".Trim()) { "$($_['mail'])" } else { "$($_['identity'])" } })
        $m = Send-PimSupportChangeAppliedMail -Title "Invardia support $(if ($plan.result -eq 'raised') { 'raised' } else { 'added' }) $($who.upn) (ticket $($v.ticket))" -Ticket $v.ticket -SuperAdmins $sa -Reason $v.statedReason -Send $SendMail `
                -Detail $(if ($plan.result -eq 'raised') { "$($who.upn) is now $role in PIM Manager (was $($plan.was))." } else { "$($who.upn) can now use PIM Manager as $role." })
        $si = ''
        if ($role -eq 'SuperAdmin' -and "$(& $g 'signinAppId')".Trim()) {
            $sp = [pscustomobject]@{ type = 'manager-signin-assign'; identity = $who.upn; objectId = $who.id; appId = "$(& $g 'signinAppId')".Trim(); requestedBy = $by }
            try { $sr = if ($AssignSignIn) { & $AssignSignIn $sp } else { Invoke-PimQueueManagerSigninAssign -Payload $sp -Graph $Graph -ConnectionString $ConnectionString }; $si = "; sign-in: $($sr.detail)" } catch { $si = "; sign-in: not assigned ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        }
        return (& $end $plan.result "$($who.upn) $(if ($plan.result -eq 'raised') { "raised from $($plan.was) to $role" } else { "added as $role" }) on ticket $($v.ticket) (mail: $m$si)" $true $false $sv.auditId $pub)
    } catch { return (& $end 'error' "it could not be carried out ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was changed, it is tried again" $false $true) }
}

function Test-PimSupportDefenderRoleAction {
    <#
      Point b for the one directory action support can queue itself ('create-defender-role'): the role and its permissions are worked
      out AGAIN from the failure the signed request names and PIM's own definition, and must be exactly what the queue entry says.
      -Entry: the queue entry. One a person approved is verified the same way (SUPPORT-APPROVED-VERIFIED-1), its 24 hours from the
      approval; one that names no signed request is refused, whoever queued it. -> @{ ok; retry; reason }.
    #>
    param([Parameter(Mandatory)][object]$Entry, [string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $p = $Entry.payload; $rid = "$($p.requestId)".Trim().ToLowerInvariant()
    $no = { param($w, $r = $false) @{ ok = $false; retry = $r; reason = $w } }
    if (-not (Test-PimGuidText $rid)) { return (& $no 'no signed request from Invardia is kept for it') }
    try {
        $cid = Get-PimSupportActionCommitId -RequestId $rid
        $inst = Get-PimSupportChangeInstall -ConnectionString $ConnectionString -NowUtc $NowUtc
        $ev = Get-PimSupportChangeEvidence -ConnectionString $ConnectionString -CommitId (Get-PimSupportApprovedCommitId -RequestId $rid)
        if ($null -eq $ev) { $ev = Get-PimSupportChangeEvidence -ConnectionString $ConnectionString -CommitId $cid }
        $v = Test-PimSupportChangeEvidence -Evidence $ev -CommitId $cid -Install $inst -ConnectionString $ConnectionString -NowUtc $NowUtc -NoClaim
        if (-not $v.ok) { return (& $no $v.reason ($v.reason -match '^the check could not run')) }
        if ($v.parsed.kind -ne 'fix' -or "$($v.parsed.target['fixId'])" -cne 'create-defender-role') { return (& $no 'the signed request asks for another change') }
        $fk = "$($v.parsed.target['failureId'])"; if (-not $fk) { $fk = "$($v.parsed.target['itemKey'])" }
        $fl = @(@(Get-PimEngineItemFailures) | Where-Object { $_ -and "$($_.key)" -ceq $fk })[0]
        $d = Resolve-PimManagerAppDefenderRoleFix -Item $fl -FixId 'create-defender-role' -Rows @(if ($fl) { Get-PimSqlRows -ConnectionString $ConnectionString -Entity "$($fl.entity)" })
        if (-not $d.ok) { return (& $no $d.reason) }
        if ("$($p.name)" -cne $d.name -or ((@($p.actions | ForEach-Object { "$_" } | Sort-Object) -join '|') -cne (@($d.actions | Sort-Object) -join '|'))) { return (& $no 'the queue entry names another role, or other permissions, than the signed request leads to') }
        if ((Get-PimSupportChangeUse -ConnectionString $ConnectionString -Nonce $v.nonce -RequestId $v.requestId -CommitId $cid -Claim) -cne $cid) { return (& $no 'its signed request was already used for another change') }
        return @{ ok = $true; retry = $false; reason = $v.reason }
    } catch { return (& $no "the check could not run ($((("$($_.Exception.Message)") -split "`n")[0]))" $true) }
}
