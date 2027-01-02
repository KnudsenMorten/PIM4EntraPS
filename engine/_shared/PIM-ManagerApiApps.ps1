<#
  PIM-ManagerApiApps.ps1 -- SCRIPT / SERVICE SIGN-IN for the PIM Manager REST API (PIM 93.4 / 93.5, framework
  APIDOC-1 "Who may call": "A product REST API offers script / service sign-in mapped to a product role").

  🔒 THE OWNER, binding (2026-11-01): "dont expose ways a hacker can gain access to customer". This IS a new way in, so
  everything here is DENY BY DEFAULT:
    * OFF until a SuperAdmin lists an application (its Entra app id) in Manager Settings with a role. With the setting
      SecondPersonApproval ON another SuperAdmin approves that change; OFF (the default) one SuperAdmin saves it and every
      SuperAdmin gets a mail (PIM-SecondPerson.ps1). The break-glass shape: one request open at a time, 72 h expiry,
      compare-and-set, every step audited. No list = no application is accepted, before any token is even looked at.
      An application can never add, change or approve an entry of this list.
    * An application may hold Reader or Admin. NEVER SuperAdmin -- refused when the list is written and capped again
      when the role is read.
    * The token is verified IN THIS PROCESS: signature against the tenant's keys, issuer = this Manager's own tenant,
      audience = the pinned value (PIM_API_APP_AUDIENCE), exp / nbf, application-only (no delegated scope, no user
      claims), and it must carry this Manager's application role. No edge header (X-MS-CLIENT-PRINCIPAL ...) is read.
    * What an application may call is an explicit ALLOW-LIST of routes (Get-PimManagerAppRouteAllowList). Anything not on
      it is refused -- the GUI-only / Tier-0 actions, licence / access / MSP changes, approval decisions (a second PERSON
      approves), support bundles, diagnostics and API keys are simply not on it.
    * SETTINGS-API-1 (framework 12.31, owner 2026-11-16) + SUPPORT-FIX-API-1 (12.30): the THREE TIERS of
      Get-PimManagerAppTierMap -- tier 1 settings an Admin app changes and commits through the same guards, tier 2 grants an
      Admin app proposes and a person approves (the Support role commits on a ticket), tier 3 person only.
    * The MCP server is untouched: it stays person-only.

  Applications call the SAME routes as the page under the prefix /api/app/ (GET /api/app/drift = GET /api/drift). That
  prefix is the only place an application token is looked at; the page's /api/* is unchanged (the page token + the signed-in
  person), and the page token never opens /api/app/*.

  PURE core (no I/O): ConvertTo-PimManagerApiAppList, Get-PimManagerApiAppListHash, Get-PimManagerApiAppDiff,
  Resolve-PimManagerApiAppChangeCreate, Resolve-PimManagerApiAppChangeDecision, Resolve-PimManagerAppBearer,
  Get-PimManagerAppRouteAllowList, Test-PimManagerAppRouteAllowed, Resolve-PimManagerAppRequest.
  Store adapter (compare-and-set over pim.Settings): Get-PimManagerApiAppState, New-PimManagerApiAppChangeRequest,
  Close-PimManagerApiAppChangeRequest, Invoke-PimManagerApiAppChangeApproval. Every store call THROWS on a store failure
  (PIM v2 is SQL-only). PS 5.1-safe (no ?./??, no ternary).
  Needs PIM-HostedAuth.ps1 (Get-PimJwtParts; Invoke-PimTokenValidation from PIM-TokenValidation.ps1 -- Microsoft.IdentityModel) for the token check.
#>

Set-StrictMode -Off
if (-not (Get-Command Test-PimSamePerson -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-SecondPerson.ps1') }   # Test-PimSamePerson: one person can have two accounts

function Get-PimManagerApiAppSettingName { 'ManagerApiApps' }
function Get-PimManagerApiAppChangeSettingName { 'ManagerApiAppsChange' }
function Get-PimManagerApiAppPrefix { '/api/app' }
function Get-PimManagerApiAppRoleValue { 'PimManager.Api' }
function Get-PimManagerAppBodyLimit { 1048576 }                    # framework 12.32 T29: an application's request body, at most 1 MB
function Get-PimManagerAppSupportBodyKeys {
    # PURE. framework 12.32 T30: the ONLY fields a Support body may carry (strict schema: anything else = 400, never ignored)
    param([string]$Path = '')
    if ($Path -eq '/api/support/fix') { return @('failureId', 'itemKey', 'fixId', 'reason') }
    if ($Path -eq '/api/support/change') { return @('entity', 'rows', 'baseRowsHash', 'reason') }
    if ($Path -eq '/api/support/change:setting') { return @('setting', 'value', 'reason') }   # SUPPORT-SETTABLE-1: the setting form
    if ($Path -eq '/api/support/access-add') { return @('principal', 'principalType', 'role', 'scope') }   # SUPPORT-ADD-PERSON-1: the body IS the signed target
    return @()
}

function Get-PimManagerAppSupportSettableList {
    <#
      PURE. LITERAL. SUPPORT-SETTABLE-1 (framework; owner decision 371072cf-d9f2-f111-b1a0-00224884baf1, 2026-12-08: "A) Approve
      the lists, WITHOUT items 1-3"): the ONLY person-only settings the Invardia Support app may change -- through the SIGNED
      change route (SUPPORT-CHANGE-SIGNED-1), with the customer's support level at troubleshoot or above, inside an open support
      session, ticket + reason, audited + mailed. Every other setting is refused, even when signed. Code, never a setting.
        AdminDomain               any verified domain of this tenant, or '' (the tenant's default domain)
        PendingSecondApprover     tightening only: off -> sensitive -> all (never back)
        ApprovalSelfApprove       OFF only: "a person may approve their own" goes off, so the second person goes ON
                                  (SecondPersonApproval is written with it; support can never switch the second person off)
        GuardReleaseSecondPerson  ON only
        DiscoveryAutoCreate       OFF only (every type back to 'flag')
        DemoMode                  OFF only
      Scenario (install type) and ManagerAccess ADD were DROPPED by the owner -- they are on the NEVER list.
    #>
    return [ordered]@{
        AdminDomain              = @{ rule = 'verified-domain' }
        PendingSecondApprover    = @{ rule = 'rank'; rank = @('off', 'sensitive', 'all') }
        ApprovalSelfApprove      = @{ rule = 'only'; value = 'off' }
        GuardReleaseSecondPerson = @{ rule = 'only'; value = 'on' }
        DiscoveryAutoCreate      = @{ rule = 'only'; value = 'off' }
        DemoMode                 = @{ rule = 'only'; value = 'off' }
    }
}

function Get-PimManagerAppSupportNeverSettable {
    <# PURE. LITERAL. SUPPORT-SETTABLE-1: settings that may NEVER be on the support-settable list (a test enforces it):
       anything that widens the Support app's own reach, changes who signs in, or the owner dropped. #>
    return @('InvardiaConnect', 'SupportFixMode', 'ManagerApiApps', 'ManagerApiAppsChange', 'ManagerAccess', 'Scenario', 'BreakGlassAccounts', 'Approvers',
             'Departments', 'DepartmentOwnersGetReader', 'FeatureGates', 'HybridAd', 'RfaSettings', 'Edition', 'License', 'SmtpRelayPassword', 'SupportConsentState', 'SupportChangeNonces', 'SupportChangeHeld',
             # who is told: an alert, a mail or a job that support could switch off or send elsewhere
             'Alerting', 'EmailControls', 'MailNotifications', 'MailTemplates', 'MailboxSetup', 'PendingReminders', 'JobSchedule', 'DriftAlertCadence', 'BreakGlassAccountsChange',
             # the second person: support switches it on through ApprovalSelfApprove = off, and never off
             'SecondPersonApproval', 'SecondPersonApprovalChange',
             # a guard: only a SuperAdmin of this install lets accounts go off without a yes
             'GuardLeaverFirstTime')
}

function Test-PimManagerAppSupportSettable {
    <#
      PURE. SUPPORT-SETTABLE-1: may Support set -Name to -Value (given -Current)? -> @{ ok; status; reason; value (normalised) }.
      Not on the list = 403; a value outside its rule (a loosening, an unknown word) = 409 held; AdminDomain's domain check is
      the caller's (it needs the tenant's verified domains).
    #>
    param([string]$Name = '', [AllowNull()][object]$Value, [AllowNull()][object]$Current)
    $list = Get-PimManagerAppSupportSettableList
    if (-not $Name -or -not $list.Contains($Name) -or (Get-PimManagerAppSupportNeverSettable) -contains $Name) {
        return @{ ok = $false; status = 403; reason = "'$Name' is not a setting support may change -- a person of this install changes it"; value = $null }
    }
    $r = $list[$Name]
    $txt = if ($Value -is [bool]) { if ($Value) { 'on' } else { 'off' } } else { "$Value".Trim().ToLowerInvariant() }
    if ($txt -in @('true', 'enabled')) { $txt = 'on' } elseif ($txt -in @('false', 'disabled')) { $txt = 'off' }
    switch ("$($r.rule)") {
        'verified-domain' {
            $d = "$Value".Trim().TrimStart('@')
            if ($d -and $d -notmatch '^[A-Za-z0-9]([A-Za-z0-9\-]{0,62}\.)+[A-Za-z]{2,63}$') { return @{ ok = $false; status = 400; reason = "'$d' is not a domain name"; value = $null } }
            return @{ ok = $true; status = 200; reason = ''; value = $d }
        }
        'only' {
            if ($txt -ne "$($r.value)") { return @{ ok = $false; status = 409; reason = "support may only switch $Name $($r.value) (tightening only) -- a person of this install makes any other change"; value = $null } }
            return @{ ok = $true; status = 200; reason = ''; value = $txt }
        }
        'rank' {
            $rk = @($r.rank); $i = [array]::IndexOf($rk, $txt)
            # fails CLOSED: a current value never set ('') is the setting's documented default, the first
            # rank; a stored value that is NOT on the rank (unknown) is never read as the loosest -- support cannot know which way
            # is stricter, so the change is held for a person (409)
            $curTxt = "$Current".Trim().ToLowerInvariant()
            $ci = if (-not $curTxt) { 0 } else { [array]::IndexOf($rk, $curTxt) }
            if ($i -lt 0) { return @{ ok = $false; status = 400; reason = "$Name must be one of $($rk -join ', ')"; value = $null } }
            if ($ci -lt 0) { return @{ ok = $false; status = 409; reason = "the stored $Name ('$curTxt') is not one of $($rk -join ', ') -- support cannot tell which way is stricter; a person of this install changes it"; value = $null } }
            if ($i -lt $ci) { return @{ ok = $false; status = 409; reason = "support may only make $Name stricter ($($rk -join ' -> ')) -- a person of this install loosens it"; value = $null } }
            return @{ ok = $true; status = 200; reason = ''; value = $txt }
        }
    }
    return @{ ok = $false; status = 403; reason = "'$Name' has no rule -- refused"; value = $null }
}

function Test-PimManagerAppSupportSessionOpen {
    <#
      PURE. SUPPORT-SETTABLE-1: is a support session open NOW, per the updater's record (pim.Settings SupportConsentState: its
      'session' is "open until <ISO UTC> ..." or 'closed'; written by the updater only, from Invardia's answer)? Missing,
      unreadable, closed or ended = $false (fails closed). -> @{ open; untilUtc; reason }.
      -Ticket / -Level (SUPPORT-ADD-PERSON-1 point 3): also a session in the record's own list, not closed, not ended, of THAT ticket and level.
    #>
    param([AllowNull()][object]$Record, [datetime]$NowUtc = ([datetime]::UtcNow), [string]$Ticket = '', [string]$Level = '')
    $rec = $Record
    if ($rec -is [string]) { try { $rec = $rec | ConvertFrom-Json } catch { $rec = $null } }
    $s = ''
    if ($null -ne $rec) { if ($rec -is [System.Collections.IDictionary]) { $s = "$($rec['session'])" } elseif ($rec.PSObject.Properties['session']) { $s = "$($rec.session)" } }
    $m = [regex]::Match($s, '^open until (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z)')
    if (-not $m.Success) { return @{ open = $false; untilUtc = ''; reason = 'no support session is open on this install' } }
    $u = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($m.Groups[1].Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$u)) { return @{ open = $false; untilUtc = ''; reason = 'the support session end cannot be read' } }
    if ($u.UtcDateTime -le $NowUtc.ToUniversalTime()) { return @{ open = $false; untilUtc = $m.Groups[1].Value; reason = "the support session ended at $($m.Groups[1].Value)" } }
    if ($Ticket -or $Level) {
        $mine = @(@($(if ($rec -is [System.Collections.IDictionary]) { $rec['sessions'] } elseif ($rec.PSObject.Properties['sessions']) { $rec.sessions })) | Where-Object {
            $x = $_; if (-not $x -or "$($x.closedUtc)".Trim()) { return $false }
            $xe = if ($x.untilUtc -is [datetime]) { $x.untilUtc.ToUniversalTime() } else { $xo = [DateTimeOffset]::MinValue; if ([DateTimeOffset]::TryParse("$($x.untilUtc)", [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$xo)) { $xo.UtcDateTime } else { [datetime]::MinValue } }
            $xe -gt $NowUtc.ToUniversalTime() -and (-not $Ticket -or "$($x.ticket)".Trim() -ieq $Ticket.Trim()) -and (-not $Level -or "$($x.level)".Trim() -ieq $Level.Trim()) })
        if (-not $mine.Count) { return @{ open = $false; untilUtc = $m.Groups[1].Value; reason = "the open support session is not one of ticket $Ticket$(if ($Level) { " with the level $Level" })" } }
    }
    return @{ open = $true; untilUtc = $m.Groups[1].Value; reason = '' }
}       # the application role a calling app must hold (Entra app role)
function Get-PimManagerApiAppRoles { @('Reader', 'Admin', 'Support') }   # never SuperAdmin. Support = SUPPORT-FIX-API-1 (framework 12.30): the tag-discovered support app only

function ConvertTo-PimManagerApiAppUtcText {
    # PURE. A time (a [datetime] or text) -> ISO 8601 UTC text; '' when absent / unreadable.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return ([datetime]$Value).ToUniversalTime().ToString('o') }
    $s = "$Value".Trim(); if (-not $s) { return '' }
    $dt = [datetime]::MinValue
    $st = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse($s, [System.Globalization.CultureInfo]::InvariantCulture, $st, [ref]$dt)) { return $dt.ToUniversalTime().ToString('o') }
    return ''
}

function Get-PimManagerApiAppProp {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

# ---- the list ---------------------------------------------------------------------------------------------------------
function ConvertTo-PimManagerApiAppList {
    <#
      PURE. Any shape (the stored { apps:[...] }, a bare array, JSON text) -> @{ ok; apps; errors }. Each app is
      [ordered]@{ appId (lower-case GUID); role (Reader | Admin); name (<= 100 chars) }, sorted by appId, one entry per app.
      -Strict (the write path): any invalid entry -- a non-GUID id, a role that is not Reader / Admin (SuperAdmin included),
      a duplicate -- makes ok = $false with the reasons. Not strict (the read path): an invalid entry is DROPPED, never
      widened (a SuperAdmin entry written by hand is not an application with SuperAdmin; it is no application at all).
    #>
    param([AllowNull()][object]$Value, [switch]$Strict)
    $errors = New-Object System.Collections.Generic.List[string]
    $v = $Value
    if ($v -is [string]) {
        $s = "$v".Trim()
        if (-not $s -or $s -eq 'null') { $v = $null }
        else { try { $v = $s | ConvertFrom-Json } catch { return [pscustomobject]@{ ok = $false; apps = @(); errors = @('the stored application list is not valid JSON') } } }
    }
    $raw = @()
    if ($null -ne $v) {
        $inner = Get-PimManagerApiAppProp -Object $v -Name 'apps'
        if ($null -ne $inner) { $raw = @($inner) }
        elseif ($v -is [System.Collections.IDictionary]) { if ($v.Contains('appId')) { $raw = @($v) } }
        elseif ($v -is [System.Collections.IEnumerable]) { $raw = @($v) }
        elseif ($v.PSObject.Properties['appId']) { $raw = @($v) }
    }
    $seen = @{}
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($e in $raw) {
        if ($null -eq $e) { continue }
        $id = "$(Get-PimManagerApiAppProp -Object $e -Name 'appId')".Trim().ToLowerInvariant()
        $role = "$(Get-PimManagerApiAppProp -Object $e -Name 'role')".Trim()
        $name = "$(Get-PimManagerApiAppProp -Object $e -Name 'name')".Trim()
        $g = [guid]::Empty
        if (-not [guid]::TryParse($id, [ref]$g) -or $id -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $errors.Add("'$id' is not an application (client) id"); continue }
        $canon = @(Get-PimManagerApiAppRoles | Where-Object { $_ -ieq $role })[0]
        if (-not $canon) { $errors.Add("application $id : the role must be Reader, Admin or Support (an application can never be SuperAdmin)"); continue }
        if ($name.Length -gt 100) { $name = $name.Substring(0, 100) }
        if ($seen.ContainsKey($id)) { $errors.Add("application $id is listed twice"); continue }
        $seen[$id] = $true
        $out.Add([ordered]@{ appId = $id; role = $canon; name = $name })
    }
    $sorted = @($out.ToArray() | Sort-Object { $_.appId })
    $ok = (-not $Strict) -or ($errors.Count -eq 0)
    return [pscustomobject]@{ ok = [bool]$ok; apps = @($sorted); errors = @($errors.ToArray()) }
}

function Get-PimManagerApiAppListHash {
    # PURE. A stable hash of a list (appId|role|name per app, sorted) -- the snapshot a change request is made against.
    param([AllowNull()][AllowEmptyCollection()][object]$Apps)
    $l = (ConvertTo-PimManagerApiAppList -Value @($Apps)).apps
    $text = (@($l | ForEach-Object { "$($_.appId)|$($_.role)|$($_.name)" }) -join "`n")
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) | ForEach-Object { $_.ToString('x2') })) } finally { $sha.Dispose() }
}

function Get-PimManagerApiAppDiff {
    # PURE. added / removed / changed (role or name) between two lists, as plain lines for the request and the audit.
    param([AllowNull()][AllowEmptyCollection()][object]$Current, [AllowNull()][AllowEmptyCollection()][object]$Proposed)
    $cur = @{}; foreach ($a in (ConvertTo-PimManagerApiAppList -Value @($Current)).apps) { $cur[$a.appId] = $a }
    $new = @{}; foreach ($a in (ConvertTo-PimManagerApiAppList -Value @($Proposed)).apps) { $new[$a.appId] = $a }
    $added = @(); $removed = @(); $changed = @()
    foreach ($k in @($new.Keys | Sort-Object)) {
        if (-not $cur.ContainsKey($k)) { $added += ("{0} ({1}){2}" -f $k, $new[$k].role, $(if ($new[$k].name) { " $($new[$k].name)" } else { '' })) }
        elseif ($cur[$k].role -ne $new[$k].role -or $cur[$k].name -ne $new[$k].name) { $changed += ("{0}: {1} -> {2}" -f $k, $cur[$k].role, $new[$k].role) }
    }
    foreach ($k in @($cur.Keys | Sort-Object)) { if (-not $new.ContainsKey($k)) { $removed += ("{0} ({1})" -f $k, $cur[$k].role) } }
    return [pscustomobject]@{ added = @($added); removed = @($removed); changed = @($changed); any = [bool]($added.Count -or $removed.Count -or $changed.Count) }
}

# ---- the change request (maker / checker) -----------------------------------------------------------------------------
function ConvertTo-PimManagerApiAppChangeRecord {
    # PURE. A stored request in any parsed shape -> one canonical ordered hashtable ($null in -> $null out).
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) {
        $s = "$Value".Trim(); if (-not $s -or $s -eq 'null') { return $null }
        try { $Value = $s | ConvertFrom-Json } catch { throw "the stored application change request is not valid JSON: $($_.Exception.Message)" }
        if ($null -eq $Value) { return $null }
    }
    $g = { param($n) Get-PimManagerApiAppProp -Object $Value -Name $n }
    $lst = { param($v) $o = @(); foreach ($x in @($v)) { if ($null -ne $x -and "$x".Trim()) { $o += "$x".Trim() } }; return ,$o }
    $r = [ordered]@{}
    $r.id = "$(& $g 'id')"; $r.status = "$(& $g 'status')".Trim().ToLowerInvariant()
    $r.proposed = @((ConvertTo-PimManagerApiAppList -Value @(& $g 'proposed')).apps)
    $r.snapshot = @((ConvertTo-PimManagerApiAppList -Value @(& $g 'snapshot')).apps)
    $r.snapshotHash = "$(& $g 'snapshotHash')".Trim().ToLowerInvariant()
    $r.added = & $lst (& $g 'added'); $r.removed = & $lst (& $g 'removed'); $r.changed = & $lst (& $g 'changed')
    $r.justification = "$(& $g 'justification')"; $r.maker = "$(& $g 'maker')"
    $r.createdUtc = ConvertTo-PimManagerApiAppUtcText (& $g 'createdUtc'); $r.expiresUtc = ConvertTo-PimManagerApiAppUtcText (& $g 'expiresUtc')
    $r.checker = "$(& $g 'checker')"; $r.decidedUtc = ConvertTo-PimManagerApiAppUtcText (& $g 'decidedUtc')
    $r.closedBy = "$(& $g 'closedBy')"; $r.closedUtc = ConvertTo-PimManagerApiAppUtcText (& $g 'closedUtc'); $r.closeNote = "$(& $g 'closeNote')"
    $r.selfApproved = [bool](& $g 'selfApproved')
    # the mail to every SuperAdmin about an applied change: its queue entry, or why none was queued
    $r.noticeId = "$(& $g 'noticeId')".Trim(); $r.noticeNote = "$(& $g 'noticeNote')".Trim()
    return $r
}

function ConvertTo-PimManagerApiAppChangeJson {
    param([AllowNull()][object]$Request)
    if ($null -eq $Request) { return $null }
    return (ConvertTo-Json -InputObject (ConvertTo-PimManagerApiAppChangeRecord -Value $Request) -Depth 6 -Compress)
}

function Test-PimManagerApiAppChangeOpen {
    # PURE. Pending AND inside its window. An unreadable expiry is expired (it can never be approved).
    param([AllowNull()][object]$Request, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Request) { return $false }
    $r = ConvertTo-PimManagerApiAppChangeRecord -Value $Request
    if ($r.status -ne 'pending') { return $false }
    $t = "$($r.expiresUtc)"; if (-not $t) { return $false }
    $exp = [datetime]::Parse($t, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    return ($NowUtc.ToUniversalTime() -lt $exp)
}

function Resolve-PimManagerApiAppChangeCreate {
    <#
      PURE maker decision -> @{ ok; code; reason; request; expiredPrevious }.
        code: created | invalid | no-justification | no-maker | no-change | open-request
    #>
    param([AllowNull()][object]$Existing, [AllowNull()][AllowEmptyCollection()][object]$Current, [AllowNull()][AllowEmptyCollection()][object]$Proposed,
          [string]$Maker, [string]$Justification, [datetime]$NowUtc = [datetime]::UtcNow, [int]$TtlHours = 72)
    $out = { param($ok, $code, $reason, $req, $prev) [pscustomobject]@{ ok = [bool]$ok; code = $code; reason = $reason; request = $req; expiredPrevious = $prev } }
    if (-not "$Maker".Trim()) { return (& $out $false 'no-maker' 'the request must name who raised it' $null $null) }
    if (-not "$Justification".Trim()) { return (& $out $false 'no-justification' 'a justification is required -- this list decides which applications may use the PIM Manager API' $null $null) }
    $p = ConvertTo-PimManagerApiAppList -Value @($Proposed) -Strict
    if (-not $p.ok) { return (& $out $false 'invalid' ($p.errors -join '; ') $null $null) }
    $cur = @((ConvertTo-PimManagerApiAppList -Value @($Current)).apps)
    $prev = $null
    $ex = ConvertTo-PimManagerApiAppChangeRecord -Value $Existing
    if ($ex) {
        if (Test-PimManagerApiAppChangeOpen -Request $ex -NowUtc $NowUtc) {
            return (& $out $false 'open-request' ("a change to the API applications is already waiting (raised by {0}, expires {1}) -- it must be approved, rejected or cancelled first" -f $ex.maker, $ex.expiresUtc) $ex $null)
        }
        if ($ex.status -eq 'pending') {
            $ex.status = 'expired'; $ex.closedUtc = $NowUtc.ToUniversalTime().ToString('o'); $ex.closeNote = 'expired before it was approved'
            $prev = $ex
        }
    }
    $d = Get-PimManagerApiAppDiff -Current $cur -Proposed $p.apps
    if (-not $d.any) { return (& $out $false 'no-change' 'the proposed list is the list already saved -- there is nothing to approve' $null $prev) }
    if ($TtlHours -lt 1 -or $TtlHours -gt 168) { $TtlHours = 72 }
    $now = $NowUtc.ToUniversalTime()
    $req = [ordered]@{
        id = [guid]::NewGuid().ToString(); status = 'pending'
        proposed = @($p.apps); snapshot = @($cur); snapshotHash = (Get-PimManagerApiAppListHash -Apps $cur)
        added = @($d.added); removed = @($d.removed); changed = @($d.changed)
        justification = "$Justification".Trim(); maker = "$Maker".Trim()
        createdUtc = $now.ToString('o'); expiresUtc = $now.AddHours($TtlHours).ToString('o')
        checker = ''; decidedUtc = ''; closedBy = ''; closedUtc = ''; closeNote = ''; selfApproved = $false
    }
    return (& $out $true 'created' ("request raised -- it applies when it is approved (expires {0})" -f $req.expiresUtc) (ConvertTo-PimManagerApiAppChangeRecord -Value $req) $prev)
}

function Resolve-PimManagerApiAppChangeDecision {
    <#
      PURE checker decision. -Decision approve | reject | cancel -> @{ ok; code; reason; request }.
        approve: a SuperAdmin who is NOT the maker (the maker only with -AllowSelfApprove = no second person is needed); the saved
                 list must still hash to the request's snapshot, else the request closes as 'stale'.
        reject : a SuperAdmin who is not the maker.   cancel: the maker only.
      Role checks are the caller's; this decides identity and state.
    #>
    param([AllowNull()][object]$Request, [string]$RequestId, [Parameter(Mandatory)][string]$Actor,
          [Parameter(Mandatory)][ValidateSet('approve', 'reject', 'cancel')][string]$Decision,
          [string]$CurrentHash = '', [string]$Note = '', [datetime]$NowUtc = [datetime]::UtcNow, [switch]$AllowSelfApprove)
    $o = { param($ok, $code, $reason, $req) [pscustomobject]@{ ok = [bool]$ok; code = $code; reason = $reason; request = $req } }
    $r = ConvertTo-PimManagerApiAppChangeRecord -Value $Request
    if ($null -eq $r) { return (& $o $false 'not-found' 'there is no change request for the API applications' $null) }
    if ("$RequestId".Trim() -and "$RequestId".Trim() -ne $r.id) { return (& $o $false 'wrong-request' 'that is not the current change request -- reload' $r) }
    if ($r.status -ne 'pending') { return (& $o $false 'not-pending' ("the request is already {0}" -f $r.status) $r) }
    $now = $NowUtc.ToUniversalTime()
    if (-not (Test-PimManagerApiAppChangeOpen -Request $r -NowUtc $now)) {
        $r.status = 'expired'; $r.closedUtc = $now.ToString('o'); $r.closeNote = 'expired before it was approved'
        return (& $o $false 'expired' 'the request expired -- raise a new one' $r)
    }
    $isMaker = (Test-PimSamePerson -A $Actor -B "$($r.maker)")   # OTHER-ACCOUNT-SAME-PERSON-1: the person, not only the sign-in name
    $n = [ordered]@{}; foreach ($k in $r.Keys) { $n[$k] = $r[$k] }
    if ($Decision -eq 'cancel') {
        if (-not $isMaker) { return (& $o $false 'not-maker' 'only the SuperAdmin who raised the request can cancel it -- reject it instead' $r) }
        $n.status = 'cancelled'; $n.closedBy = "$Actor"; $n.closedUtc = $now.ToString('o'); $n.closeNote = "$Note"
        return (& $o $true 'cancelled' 'request cancelled -- nothing was changed' $n)
    }
    $self = [bool]($isMaker -and $Decision -eq 'approve' -and $AllowSelfApprove)
    if ($isMaker -and -not $self) {
        return (& $o $false 'same-person' $(if ($Decision -eq 'approve') { 'you raised this request, so another SuperAdmin must approve it' } else { 'you raised this request -- cancel it instead' }) $r)
    }
    if ($Decision -eq 'reject') {
        $n.status = 'rejected'; $n.checker = "$Actor"; $n.decidedUtc = $now.ToString('o'); $n.closedBy = "$Actor"; $n.closedUtc = $now.ToString('o'); $n.closeNote = "$Note"
        return (& $o $true 'rejected' 'request rejected -- nothing was changed' $n)
    }
    if ("$CurrentHash".Trim().ToLowerInvariant() -ne $r.snapshotHash) {
        $n.status = 'stale'; $n.checker = "$Actor"; $n.decidedUtc = $now.ToString('o'); $n.closedBy = "$Actor"; $n.closedUtc = $now.ToString('o'); $n.closeNote = 'the list changed since the request was made'
        return (& $o $false 'stale' 'the list changed since the request was made -- raise a new request' $n)
    }
    $n.status = 'approved'; $n.checker = "$Actor"; $n.decidedUtc = $now.ToString('o'); $n.closeNote = "$Note"; $n.selfApproved = $self
    return (& $o $true 'approved' 'approved -- applying' $n)
}

# ---- the token ---------------------------------------------------------------------------------------------------------
function Resolve-PimManagerAppBearer {
    <#
      PURE given its inputs. Is 'Authorization: Bearer <JWT>' a genuine APPLICATION token for this Manager?
        Microsoft.IdentityModel: signature against -Jwks (RS256 only) -> exp / nbf / issuer (-ExpectedIssuers = this tenant) / audience
        (-ExpectedAudiences, pinned) -> application-only: no 'scp', no upn / preferred_username / unique_name, idtyp (when
        present) = 'app' -> it carries -RequiredRole in 'roles' -> it names its application (appid / azp, a GUID).
      -> @{ ok; status (401 = no / bad token, 403 = genuine but not an application token for this API, 503 = not set up);
            appId; reason }. The reason is for the log and the audit -- never sent to the caller.
    #>
    param([string]$Authorization = '', [AllowNull()][object]$Jwks, [string[]]$ExpectedIssuers = @(), [string[]]$ExpectedAudiences = @(),
          [string]$RequiredRole = '', [datetime]$NowUtc = ([datetime]::UtcNow),
          # framework 12.31 rule 4 (2026-11-16): the install tenant, pinned on the token's tid as well as through the issuer
          [string]$ExpectedTenantId = '',
          # framework 12.31 rule 2 (owner 2026-11-16 "Strict everywhere at once"): idtyp = app is REQUIRED from 3.1.31,
          # unconditionally. The switch is kept only so older callers bind; it changes nothing.
          [switch]$RequireIdtyp)
    $no = { param($s, $r, $a = '') @{ ok = $false; status = $s; appId = $a; reason = $r } }
    if (-not "$RequiredRole".Trim()) { $RequiredRole = Get-PimManagerApiAppRoleValue }
    $iss = @($ExpectedIssuers | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $aud = @($ExpectedAudiences | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if (-not $iss.Count -or -not $aud.Count) { return (& $no 503 'application sign-in is not set up on this Manager (no pinned tenant / audience)') }
    if ("$Authorization" -notmatch '^\s*Bearer\s+(\S+)\s*$') { return (& $no 401 'no bearer token') }
    if (-not (Get-Command Invoke-PimTokenValidation -ErrorAction SilentlyContinue)) { return (& $no 503 'the token library is not loaded (refused)') }
    $tok = $Matches[1]
    if ($null -eq (Get-PimJwtParts -Token $tok)) { return (& $no 401 'not a well-formed JWT') }
    if ($null -eq $Jwks) { return (& $no 503 'the tenant signing keys could not be fetched (refused)') }
    # AUTH-MODERN-1: signature (RS256), issuer, audience and lifetime by Microsoft.IdentityModel (Invoke-PimTokenValidation)
    $vv = Invoke-PimTokenValidation -Token $tok -Jwks $Jwks -ExpectedIssuers $iss -ExpectedAudiences $aud
    if (-not $vv.valid) { return (& $no 401 "token: $($vv.reason)") }
    $jwt = [pscustomobject]@{ payload = $vv.payload }
    $p = $jwt.payload
    $app = "$(if ("$($p.appid)".Trim()) { $p.appid } else { $p.azp })".Trim().ToLowerInvariant()
    if ($app -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return (& $no 401 'the token names no application') }
    if ("$($p.scp)".Trim()) { return (& $no 403 'a delegated (person) token is not an application token' $app) }
    foreach ($c in @('upn', 'preferred_username', 'unique_name')) { if ("$($p.$c)".Trim()) { return (& $no 403 'the token carries user claims' $app) } }
    if ("$($p.idtyp)".Trim() -and "$($p.idtyp)".Trim() -ne 'app') { return (& $no 403 "the token type is '$($p.idtyp)', not app" $app) }
    if ("$($p.idtyp)".Trim() -ne 'app') { return (& $no 403 'the token does not say it is an application token (idtyp) -- run Set-PimManagerApiAuth.ps1 -Apply once' $app) }
    if ("$ExpectedTenantId".Trim() -and "$($p.tid)".Trim().ToLowerInvariant() -ne "$ExpectedTenantId".Trim().ToLowerInvariant()) { return (& $no 401 'the token is from another tenant' $app) }
    $roles = @(@($p.roles) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if ($roles -notcontains $RequiredRole) { return (& $no 403 'the token does not carry the PIM Manager API application role' $app) }
    # SECURITY-BASELINE-1: a nonce claim -- a warning, or 403, as the one literal in PIM-TokenValidation.ps1 says
    $nc = Test-PimAppTokenNonce -Payload $p
    if (-not $nc.ok) { return (& $no 403 $nc.warning $app) }
    return @{ ok = $true; status = 200; appId = $app; reason = 'application token verified'; warning = "$($nc.warning)" }
}

# ---- what an application may call (ALLOW-LIST, deny by default) --------------------------------------------------------
# SETTINGS-API-1 (framework 12.31, owner 2026-11-16 "it should be possible to manage settings using code, not only gui";
# wizard "All but security controls"): THREE TIERS, one fixed literal map (Get-PimManagerAppTierMap), code -- never a
# setting, and no route changes it:
#   tier 1  settings + routine operations: an Admin application changes them and commits, through the SAME handler and
#           guards as a person (a mass / weakening change is still held for a SuperAdmin; an application never approves).
#   tier 2  grants (accounts, role / group / workload assignments, the groups that carry roles): an Admin application
#           PROPOSES (POST /api/approvals/app-submit/<entity>, PEOPLE-API-APPROVAL-1) and a PERSON approves and executes.
#           The Support role (SUPPORT-DIRECT-GRANT-1) commits tier 2 directly, on a ticket, with mail + rate limit.
#   tier 3  security controls: person only (who signs in, approves or acts; break-glass; licence / edition; API
#           application enrolment; second-person rules; anything that shrinks or switches off the audit trail; the
#           tier map and the lists themselves).
# A route or entity NOT in the map is never "allowed by default": tier 2 when it touches people or access, else tier 3.
# The map covers the WRITE routes (PUT / POST / DELETE / PATCH). Reads are the explicit read allow-list below.

function Get-PimManagerAppTierMap {
    <#
      PURE. THE LITERAL TIER MAP (framework 12.31). First match wins, so a specific entry precedes a broader one. Each entry:
      method, pattern (anchored regex over the page route), tier (1 | 2 | 3 | 'entity' = the tier of the entity in the path),
      kind, appRole (the application role that may call it: 'Admin' | 'Support' | '' = no application), reason.
    #>
    $e = { param($m, $p, $t, $k, $ar, $why) [pscustomobject]@{ method = $m; pattern = $p; tier = $t; kind = $k; appRole = $ar; reason = $why } }
    $stage = ((@(Get-PimManagerAppStageEntities) | ForEach-Object { [regex]::Escape($_) }) -join '|')
    $submit = ((@(Get-PimManagerAppSubmitEntities) | ForEach-Object { [regex]::Escape($_) }) -join '|')
    return @(
        # ===== TIER 1: settings an Admin application may change (the handler's own SuperAdmin gate is met by an Admin app on THESE routes only) =====
        (& $e 'PUT'    '^/api/settings/(?:naming|filters)$'        1 'setting'   'Admin' 'naming conventions and filters (the admin account domain inside naming stays person-only, refused by the handler)')
        (& $e 'PUT'    '^/api/settings/environment-name$'          1 'setting'   'Admin' 'the display name of this environment')
        (& $e 'PUT'    '^/api/settings/number-format$'             1 'setting'   'Admin' 'the number format for people who have not chosen one')
        (& $e 'PUT'    '^/api/settings/hide-names$'                1 'setting'   'Admin' 'how names are shown in the page')
        (& $e 'PUT'    '^/api/settings/portal-branding$'           1 'setting'   'Admin' 'company name and support address shown in the portal')
        (& $e 'PUT'    '^/api/settings/pending-reminders$'         1 'setting'   'Admin' 'reminders about uncommitted changes')
        (& $e 'PUT'    '^/api/settings/activator-targets$'         1 'setting'   'Admin' 'the tenants the activator lists')
        (& $e 'PUT'    '^/api/settings/mail$'                      3 'security' '' 'how all mail is sent (one-time passes go this way): a SuperAdmin, never an application')
        (& $e 'PUT'    '^/api/settings/mail/mailbox$'              3 'security' '' 'how all mail is sent (one-time passes go this way): a SuperAdmin, never an application')
        (& $e 'POST'   '^/api/settings/mail/mailbox/use$'          3 'security' '' 'how all mail is sent (one-time passes go this way): a SuperAdmin, never an application')
        (& $e 'POST'   '^/api/settings/mail/test$'                 1 'setting'   'Admin' 'send a test mail')
        (& $e 'PUT'    '^/api/settings/email-controls$'            1 'setting'   'Admin' 'which product mails are sent')
        (& $e 'PUT'    '^/api/reports/management/settings$'        1 'setting'   'Admin' 'the management report')
        (& $e 'PUT'    '^/api/mail-notifications$'                 1 'setting'   'Admin' 'per-person mail notification choices')
        (& $e 'PUT'    '^/api/mail-template$'                      1 'setting'   'Admin' 'a mail template text')
        (& $e 'DELETE' '^/api/mail-template$'                      1 'setting'   'Admin' 'reset a mail template to the default')
        (& $e 'PUT'    '^/api/job-schedule$'                       1 'setting'   'Admin' 'when the engine jobs run')
        (& $e 'PUT'    '^/api/drift/settings$'                     1 'setting'   'Admin' 'how often drift is mailed')
        (& $e 'POST'   '^/api/settings/import$'                    1 'setting'   'Admin' 'settings import (refuses every person-only setting, 403 with the list)')
        (& $e 'POST'   '^/api/jobs/run$'                           1 'operation' 'Admin' 'run one engine job now')
        # owner 2026-11-16 ("goal is to adjust and baseline customers", "so i can script 10+ things"): RECLASSIFIED to tier 1 WITH a
        # DIRECTION RULE per setting key (Get-PimManagerAppSettingDirectionMap): enabling / adding / tightening applies; a WEAKENING
        # (a protection off, MFA / approval / justification lower, retention shorter, auditing off) is HELD for a SuperAdmin (409).
        (& $e 'PUT'    '^/api/settings/feature-flags$'             1 'setting'   'Admin' 'feature flags (switching one off = held)')
        (& $e 'PUT'    '^/api/settings/(?:feature-settings|auto-offboarding|reconcile-removal)$' 1 'setting' 'Admin' 'feature settings and the offboarding / removal protection switches (a protection off = held)')
        (& $e 'PUT'    '^/api/settings/ai-chat$'                   1 'setting'   'Admin' 'the AI chat (its endpoint / keys = held)')
        (& $e 'PUT'    '^/api/settings/autoextend$'                1 'setting'   'Admin' 'auto-extend (switching it on keeps access without a person = held)')
        (& $e 'PUT'    '^/api/settings/group-retirement$'          1 'setting'   'Admin' 'group deletion (switching deletion on = held)')
        (& $e 'PUT'    '^/api/settings/operational-policy$'        1 'setting'   'Admin' 'MFA on activation (off = held) and the longest activation / eligibility (longer = held)')
        (& $e 'PUT'    '^/api/settings/policy-template-defaults$'  1 'setting'   'Admin' 'role activation policy defaults (a requirement off or a longer duration = held)')
        (& $e 'PUT'    '^/api/policy-templates/rules$'             1 'setting'   'Admin' 'role activation policy rules (a requirement off or a longer duration = held)')
        (& $e 'PUT'    '^/api/template-state$'                     1 'setting'   'Admin' 'permission packs (enabling a pack applies, disabling = held)')
        (& $e 'PUT'    '^/api/settings/governance-preview$'        1 'setting'   'Admin' 'the approval surfaces (off = held)')
        (& $e 'PUT'    '^/api/alerting$'                           1 'setting'   'Admin' 'security alerting (a recipient removed / an event off / the webhook changed = held)')
        (& $e 'POST'   '^/api/alerting/test$'                      1 'setting'   'Admin' 'send a test alert')
        (& $e 'PUT'    '^/api/settings/audit-retention$'           1 'setting'   'Admin' 'audit retention (raise = applies, lower = held)')
        (& $e 'PUT'    '^/api/settings/config-backup-retention$'   1 'setting'   'Admin' 'configuration backup retention (raise = applies, lower = held)')
        # ===== entity writes: the tier of the ENTITY decides (Get-PimManagerAppEntityTier) =====
        (& $e 'PUT'    ('^/api/(?:csv|data)/(?:' + $stage + ')$')  1 'commit'    'Admin' 'commit a tier-1 entity through the same commit path and guards as a person')
        (& $e 'PUT'    ('^/api/pending/(?:' + $stage + ')$')       1 'stage'     'Admin' 'stage a tier-1 entity')
        (& $e 'POST'   ('^/api/approvals/app-submit/(?:' + $submit + ')$') 2 'submit' 'Admin' 'propose a tier-2 change; a person approves and executes it')
        (& $e 'POST'   '^/api/support/fix$'                        2 'support-fix'    'Support' 'only a fix the failure catalog offers for that failure, on a SUP ticket')
        (& $e 'POST'   '^/api/support/change$'                     2 'support-change' 'Support' 'a tier-1/2 change on a SUP ticket, mailed to the admins, rate limited')
        (& $e 'POST'   '^/api/support/access-add$'                 2 'support-access-add' 'Support' 'add an account of this tenant on the Access page, or raise its role; level setup + an open session for the same ticket; carried out by the engine')
        (& $e 'PUT'    '^/api/(?:csv|data)/[\w\.-]+$'              'entity' 'commit' '' 'a commit of any other entity: its tier decides (tier 2 = propose through app-submit, tier 3 = person only)')
        (& $e 'PUT'    '^/api/pending/[\w\.-]+$'                   'entity' 'stage'  '' 'staging any other entity: its tier decides')
        (& $e 'POST'   '^/api/diff/[\w\.-]+$'                      'entity' 'page'   '' 'the page preview of a commit')
        # ===== TIER 3: person only (security controls) -- the reasons are the owner's 2026-11-16 list + the 12.31 refinements =====
        (& $e 'PUT'    '^/api/settings/api-applications$'          3 'security' '' 'API-application enrolment: which applications may use the API (the listed-applications store)')
        (& $e 'ANY'    '^/api/settings/api-applications/request(?:/[\w\.-]+)?$' 3 'security' '' 'API-application enrolment requests and decisions')
        (& $e 'PUT'    '^/api/settings/breakglass-accounts$'       3 'security' '' 'break-glass accounts')
        (& $e 'POST'   '^/api/signed-requests/mode$'               3 'security' '' 'signed requests: the request-signing mode (off / observe / enforce) -- SuperAdmin only')
        (& $e 'ANY'    '^/api/settings/breakglass-accounts/request(?:/[\w\.-]+)?$' 3 'security' '' 'break-glass change requests and decisions')
        (& $e 'PUT'    '^/api/license$'                            3 'security' '' 'licence')
        (& $e 'POST'   '^/api/license/request$'                    3 'security' '' 'a person asks Invardia for a licence')
        (& $e 'PUT'    '^/api/settings/edition$'                   3 'security' '' 'edition')
        (& $e 'PUT'    '^/api/settings/approvers$'                 3 'security' '' 'approvers (who approves)')
        (& $e 'POST'   '^/api/settings/approvers/import$'          3 'security' '' 'approvers import (who approves)')
        (& $e 'PUT'    '^/api/settings/approval-self-approve$'     3 'security' '' 'second-person rule: may a maker approve their own request')
        (& $e 'PUT'    '^/api/settings/second-person$'             3 'security' '' 'second-person rule: does an approval need another person')
        (& $e 'ANY'    '^/api/settings/second-person/request(?:/[\w\.-]+)?$' 3 'security' '' 'second-person rule: the request to switch it off, and its decision')
        (& $e 'PUT'    '^/api/settings/pending-second-approver$'   3 'security' '' 'second-person rule: a second administrator commits staged changes')
        (& $e 'PUT'    '^/api/settings/guard-release-second-person$' 3 'security' '' 'second-person rule: releasing a guard')
        (& $e 'PUT'    '^/api/settings/guard-leaver-first-time$'   3 'security' '' 'a guard: are accounts seen for the first time switched off without a yes')
        (& $e 'PUT'    '^/api/settings/invardia-connect$'          3 'security' '' 'the support connection (who from outside may act)')
        (& $e 'POST'   '^/api/settings/mail/relay-password$'       3 'security' '' 'a secret value: a SuperAdmin hands the relay password over sealed, never an application')
        (& $e 'PUT'    '^/api/settings/admin-domain$'              3 'security' '' 'the domain admin accounts sign in with')
        (& $e 'PUT'    '^/api/settings/department-owners-reader$'  3 'security' '' 'gives department owners sign-in to the Manager')
        (& $e 'ANY'    '^/api/settings/owner-identities(?:/confirm)?$' 3 'security' '' 'ties an owner, who approves, to one account')
        (& $e 'PUT'    '^/api/settings/departments$'               3 'security' '' 'department owners approve and act as delegated administrators')
        (& $e 'POST'   '^/api/settings/departments/import$'        3 'security' '' 'department owners import (who approves and acts)')
        (& $e 'PUT'    '^/api/settings/demo-mode$'                 3 'security' '' 'demo mode lets a guest group sign in')
        (& $e 'PUT'    '^/api/settings/hybrid-ad$'                 3 'security' '' 'the hybrid worker that creates on-premises accounts (Tier 0)')
        (& $e 'PUT'    '^/api/rfa/settings$'                       3 'security' '' 'request-for-access settings name the applications that may call it')
        (& $e 'PUT'    '^/api/settings/scenario$'                  3 'security' '' 'the deployment scenario decides which tenant governs this one')
        (& $e 'PUT'    '^/api/settings/feature-gates$'             3 'security' '' 'feature gates hold the second-approver (maker / checker) switch')
        (& $e 'PUT'    '^/api/settings/support-fix-mode$'          3 'security' '' 'who may act without approval (SupportFixMode: auto / approve)')
        (& $e 'ANY'    '^/api/app-proposals(?:/(?:decide|execute))?$' 3 'security' '' 'a PERSON lists, approves and runs the proposals of applications; an application never does')
        (& $e 'POST'   '^/api/policy-templates/rename$'            3 'page' '' 'renaming a policy template is a page action')
        (& $e 'PUT'    '^/api/settings/[\w\.-]+$'                  3 'security' '' 'a settings section written by the page''s generic form (naming / filters / departments are mapped above)')
        (& $e 'POST'   '^/api/job-schedule/run-now$'               3 'security' '' 'a page action (the Run now of the scheduler); an application uses POST /api/jobs/run')
        (& $e 'POST'   '^/api/(?:approvals|approvals/decide|approvals/execute)$' 3 'security' '' 'approval decisions: a PERSON approves; an application can never approve or execute')
        (& $e 'POST'   '^/api/(?:emergency|emergency-restore|revoke|admin-sessions/revoke|backups/restore|config-backups(?:/[\w\.-]+)?)$' 3 'security' '' 'emergency, revoke, restore and backups')
        # MAKE-ELIGIBLE-1 (3.1.103, Invardia ruling 2026-12-19): a person-ordered one-time action like Revoke -- never an application
        (& $e 'POST'   '^/api/make-eligible(?:/undo)?$'            3 'security' '' 'make standing access eligible and its undo: a person-ordered action like revoke')
        (& $e 'ANY'    '^/api/guards(?:/.*)?$'                     3 'security' '' 'guards and their release')
        (& $e 'ANY'    '^/api/drift/(?:remediate|group-delete|ignore)$' 3 'security' '' 'drift remediation and ignores')
        (& $e 'ANY'    '^/api/(?:msp|downlink|downlink-intents)(?:/.*)?$' 3 'security' '' 'the managing-tenant link')
        (& $e 'ANY'    '^/api/(?:hybrid-ad|custom-workloads|access-packages|discovery-policy|discovery-decisions|discovery-baseline)(?:/.*)?$' 3 'security' '' 'the hybrid worker, custom workload connectors, access packages and discovery -- they create groups, accounts or access')
        (& $e 'ANY'    '^/api/(?:workload-crawl|workload-prereqs)(?:/.*)?$' 3 'page' '' 'workload checks a person starts in the page')
        (& $e 'ANY'    '^/api/(?:admin-accounts|authoring|owner|onboarding|groups|unmanaged-admins|access-map|access-reviews?|access-review-campaigns|access-review-rules|company-review|autoextend|rfa|engine|conformance|coverage|workload-exemptions|warning-overrides|policy-choices|activator|reconcile|scheduler|jobs|queue|pending-discard|pending-discard-all|support|template-file|wizard|get-started|instance|preflight|refresh-tenant-lists|reports-overview|export|chat|heartbeat)(?:/.*)?$' 3 'page' '' 'the page''s own actions for a signed-in person (an application proposes people / access changes through app-submit)')
    )
}

function Get-PimManagerAppEntityTierMap {
    <#
      PURE. THE LITERAL ENTITY TIERS (framework 12.31). 1 = an Admin application stages and commits; 2 = grants: an Admin
      application proposes, a person approves (the Support role commits on a ticket); 3 = person only.
    #>
    return [ordered]@{
        'PIM-Definitions-AU'               = 1   # a scope (name, description, tag, visibility) -- no grant
        'Account-Definitions-Admins'       = 2   # creates / changes / disables admin ACCOUNTS
        'PIM-Definitions-Roles'            = 2   # the groups that carry roles, and their owners
        'PIM-Definitions-Tasks'            = 2
        'PIM-Definitions-Services'         = 2
        'PIM-Definitions-Processes'        = 2
        'PIM-Definitions-Resources'        = 2
        'PIM-Definitions-Organization'     = 2
        'PIM-Definitions-Projects'         = 2
        'PIM-Definitions-CrossOrg'         = 2
        'PIM-Definitions-Departments'      = 2
        'PIM-Assignments-Admins'           = 2   # a role / group membership
        'PIM-Assignments-Groups'           = 2
        'PIM-Assignments-Roles-Groups'     = 2
        'PIM-Assignments-Roles-AUs'        = 2
        'PIM-Assignments-Azure-Resources'  = 2
        'PIM-Assignments-Workloads'        = 2
        'AccessPackage'                    = 2
        'Account-Definitions-Companies'    = 3   # company contacts sign in to the company review portal
    }
}

function Get-PimManagerAppEntityTier {
    # PURE. -> @{ entity; mapped; tier }. Unmapped (fail closed): 2 when the name is about people or access, else 3.
    param([string]$Entity = '')
    $m = Get-PimManagerAppEntityTierMap
    foreach ($k in $m.Keys) { if ("$k" -ceq "$Entity") { return [pscustomobject]@{ entity = $Entity; mapped = $true; tier = [int]$m[$k] } } }
    $t = if ("$Entity" -match '(?i)account|assign|access|role|group|admin|member|owner|definition') { 2 } else { 3 }
    return [pscustomobject]@{ entity = $Entity; mapped = $false; tier = $t }
}

function Get-PimManagerAppStageEntities {
    <#
      PURE. The entities an application may STAGE and COMMIT -- the tier-1 entities of the literal map (deny by default).
      Everything that creates an account, grants a role or changes who can sign in or act is tier 2 or 3 (see the map).
    #>
    $m = Get-PimManagerAppEntityTierMap
    return @($m.Keys | Where-Object { [int]$m[$_] -eq 1 })
}

function Get-PimManagerAppSubmitEntities {
    # PURE. PEOPLE-API-APPROVAL-1: the tier-2 entities an Admin application may PROPOSE (never commit). Companies stay out (tier 3).
    $m = Get-PimManagerAppEntityTierMap
    return @($m.Keys | Where-Object { [int]$m[$_] -eq 2 })
}

function Get-PimManagerAppRouteTier {
    <#
      PURE. One write route -> @{ mapped; tier; kind; appRole; reason; entity; pattern }. 'entity' entries take the tier of the
      entity named in the path. Unmapped (fail closed): tier 2 when the path touches people or access, else tier 3; never
      callable by an application.
    #>
    param([string]$Method = '', [string]$Path = '')
    $m = "$Method".Trim().ToUpperInvariant()
    foreach ($r in @(Get-PimManagerAppTierMap)) {
        if ($r.method -ne 'ANY' -and $r.method -ne $m) { continue }
        if ("$Path" -cnotmatch $r.pattern) { continue }
        $tier = $r.tier; $ent = ''
        if ("$tier" -eq 'entity') {
            $ent = ("$Path" -split '/')[-1]
            $tier = (Get-PimManagerAppEntityTier -Entity $ent).tier
        } elseif ("$Path" -match '^/api/(?:csv|data|pending|approvals/app-submit)/([\w\.-]+)$') { $ent = $Matches[1] }
        return [pscustomobject]@{ mapped = $true; tier = [int]$tier; kind = "$($r.kind)"; appRole = "$($r.appRole)"; reason = "$($r.reason)"; entity = $ent; pattern = "$($r.pattern)" }
    }
    $t = if ("$Path" -match '(?i)account|assign|access|role|group|admin|member|owner|approv|review|onboard|user') { 2 } else { 3 }
    return [pscustomobject]@{ mapped = $false; tier = $t; kind = 'unmapped'; appRole = ''; reason = 'not in the tier map: treated as the strictest applicable tier'; entity = ''; pattern = '' }
}

function Get-PimManagerAppPersonOnlyRoutes {
    <#
      PURE. THE PERSON-ONLY LIST (tier 3 of the literal map), each with its reason. No application route may match one of
      these (tested), and Test-PimManagerAppRouteAllowed refuses them before the allow-list is looked at.
    #>
    return @(Get-PimManagerAppTierMap | Where-Object { "$($_.tier)" -eq '3' } | ForEach-Object { [pscustomobject]@{ method = $_.method; pattern = $_.pattern; reason = $_.reason } })
}

function Get-PimManagerAppPersonOnlySettings {
    <#
      PURE. The stored settings (pim.Settings names) an application may never change -- the import refuses them (403 with
      the list) and the export marks them read-only. Same reasons as the person-only routes.
    #>
    return [ordered]@{
        ManagerAccess = 'who signs in to the Manager and with which role'; ManagerApiApps = 'API-application enrolment'; ManagerApiAppsChange = 'API-application enrolment'
        BreakGlassAccounts = 'break-glass accounts'; Edition = 'edition'; License = 'licence'; Approvers = 'who approves'
        SecondPersonApproval = 'second-person rule'; SecondPersonApprovalChange = 'second-person rule'
        ApprovalSelfApprove = 'second-person rule'; PendingSecondApprover = 'second-person rule'; GuardReleaseSecondPerson = 'second-person rule'
        GuardLeaverFirstTime = 'a guard: accounts seen for the first time are switched off without a yes'
        DepartmentOwnersGetReader = 'department owners sign in'; Departments = 'department owners approve and act'; OwnerIdentities = 'which account an owner is'; DemoMode = 'a guest group signs in'
        FeatureGates = 'holds the second-approver switch'; DiscoveryAutoCreate = 'creates group definitions without a person'
        Scenario ='which tenant governs this one'; RfaSettings = 'the applications that may request access'; HybridAd = 'the hybrid worker (Tier 0)'; InvardiaConnect = 'the support connection'; SupportFixMode = 'who may act without approval'
    }
}

function Get-PimManagerAppSettingDirectionMap {
    <#
      PURE. LITERAL. owner 2026-11-16 ("goal is to adjust and baseline customers"; "so i can script 10+ things"): the DIRECTION
      RULE of every tier-1 setting an application may change. One entry per route: the stored setting (for the current value;
      '' = each key is its own setting), a rule per value type, and rules per key name / key-name pattern. A rule says which
      direction is a WEAKENING (held for a SuperAdmin, 409); anything a rule does not cover is 'held' (unknown = held):
        free      any change applies                       on-ok     on applies, off / false = held (a protection off)
        off-ok    off applies, on = held                   raise-ok  a higher number applies, lower = held (retention)
        lower-ok  a lower number / shorter duration applies, higher = held
        grow-ok   a list may grow; an item removed = held  held      every change is held
        @{ rank = @('weakest', ..., 'strongest') }        moving toward the strongest applies, back = held
    #>
    $r = { param($route, $setting, $bool, $number, $string, $array, $keys = @{}, $patterns = @())
        [pscustomobject]@{ route = $route; setting = $setting; bool = $bool; number = $number; string = $string; array = $array; keys = $keys; patterns = @($patterns) } }
    $policyPatterns = @(@{ re = '(?i)allow|permanent|skip|bypass|exempt|disable'; rule = 'off-ok' }, @{ re = '(?i)duration|hours|days|maximum|^max'; rule = 'lower-ok' })
    return @(
        (& $r '^/api/settings/naming$'                  'NamingConventions'        'free'  'free'     'free' 'free')
        (& $r '^/api/settings/filters$'                 'Filters'                  'free'  'free'     'free' 'free')
        (& $r '^/api/settings/environment-name$'          'EnvironmentName'          'free'  'free'     'free' 'free')
        (& $r '^/api/settings/number-format$'             'NumberFormatDefault'      'free'  'free'     'free' 'free')
        (& $r '^/api/settings/hide-names$'                'HideNames'                'free'  'free'     'free' 'free')
        (& $r '^/api/settings/portal-branding$'           ''                         'free'  'free'     'free' 'free')
        (& $r '^/api/settings/pending-reminders$'         'PendingReminders'         'on-ok' 'free'     'free' 'free')
        (& $r '^/api/settings/activator-targets$'         'ActivatorTargets'         'free'  'free'     'free' 'free')
        (& $r '^/api/settings/mail/test$'                 ''                         'free'  'free'     'free' 'free')
        (& $r '^/api/settings/email-controls$'            'EmailControls'            'on-ok' 'free'     'free' 'grow-ok')
        (& $r '^/api/reports/management/settings$'        'ManagementReport'         'on-ok' 'free'     'free' 'grow-ok')
        (& $r '^/api/mail-notifications$'                 'MailNotifications'        'on-ok' 'free'     'free' 'grow-ok')
        (& $r '^/api/mail-template$'                      'MailTemplates'            'free'  'free'     'free' 'free')
        (& $r '^/api/job-schedule$'                       'JobSchedule'              'on-ok' 'free'     'free' 'free')
        (& $r '^/api/drift/settings$'                     'DriftAlertCadence'        'on-ok' 'free'     'free' 'grow-ok')
        (& $r '^/api/settings/feature-flags$'             'FeatureFlags'             'on-ok' 'held'     'held' 'grow-ok')
        (& $r '^/api/settings/(?:feature-settings|auto-offboarding|reconcile-removal)$' '' 'on-ok' 'held' 'held' 'grow-ok' `
            @{ ApprovalRequestTtlHours = 'lower-ok'; BreakGlassChangeTtlHours = 'lower-ok'; OwnerExtendMaxDays = 'lower-ok'; StaleGroupDays = 'lower-ok'; TapCreateLeadHours = 'free'
               DiscoveryNotifyRecipients = 'free'; mode = @{ rank = @('off', 'report', 'enforce') }; ReconcileRemovalMode = @{ rank = @('off', 'report', 'enforce') } })
        (& $r '^/api/settings/ai-chat$'                   ''                         'on-ok' 'held'     'held' 'held')
        (& $r '^/api/settings/autoextend$'                'AutoExtendPolicy'         'off-ok' 'lower-ok' 'held' 'held')
        (& $r '^/api/settings/group-retirement$'          ''                         'off-ok' 'held'    'held' 'held')
        (& $r '^/api/settings/operational-policy$'        'OperationalPolicy'        'on-ok' 'lower-ok' 'held' 'grow-ok' `
            @{ maxActivationDuration = 'lower-ok'; maxEligibilityDuration = 'lower-ok'; mfaOnActivation = 'on-ok' } $policyPatterns)
        (& $r '^/api/settings/policy-template-defaults$'  'PolicyTemplateDefaults'   'on-ok' 'lower-ok' 'held' 'grow-ok' @{} $policyPatterns)
        (& $r '^/api/policy-templates/rules$'             'PolicyTemplates'          'on-ok' 'lower-ok' 'held' 'grow-ok' @{} $policyPatterns)
        # the route's body is { id; disabled }: enabling a permission pack (disabled = false) applies, disabling one is held
        (& $r '^/api/template-state$'                     ''                         'held'  'held'     'held' 'held' @{ id = 'free'; disabled = 'off-ok' })
        # the import writes the stored TemplateState map { <pack id> = true (disabled) }: a pack newly disabled is held
        (& $r '^$never-a-route^'                          'TemplateState'            'off-ok' 'held'    'held' 'held')
        (& $r '^/api/settings/governance-preview$'        'GovernancePreview'        'on-ok' 'held'     'held' 'held')
        (& $r '^/api/alerting$'                           'Alerting'                 'on-ok' 'held'     'held' 'grow-ok' @{ webhookUrl = 'held' })
        (& $r '^/api/alerting/test$'                      ''                         'free'  'free'     'free' 'free')
        (& $r '^/api/settings/audit-retention$'           'AuditRetentionMonths'     'held'  'raise-ok' 'held' 'held')
        (& $r '^/api/settings/config-backup-retention$'   'ConfigBackupRetentionDays' 'held' 'raise-ok' 'held' 'held')
    )
}

function Get-PimManagerAppDirectionLeaves {
    # PURE. A value as @( @{ path; name; value } ) leaves (objects walked; a list is ONE leaf).
    param([AllowNull()][object]$Value, [string]$Path = '', [int]$Depth = 0)
    if ($Depth -gt 20) { return @() }
    $name = if ($Path) { ($Path -split '\.')[-1] } else { '' }
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [ValueType]) { return @([pscustomobject]@{ path = $Path; name = $name; value = $Value }) }
    if ($Value -is [System.Collections.IDictionary]) { return @(foreach ($k in @($Value.Keys)) { Get-PimManagerAppDirectionLeaves -Value $Value[$k] -Path $(if ($Path) { "$Path.$k" } else { "$k" }) -Depth ($Depth + 1) }) }
    if ($Value -is [System.Collections.IEnumerable]) { return @([pscustomobject]@{ path = $Path; name = $name; value = @($Value) }) }
    return @(foreach ($p in @($Value.PSObject.Properties)) { Get-PimManagerAppDirectionLeaves -Value $p.Value -Path $(if ($Path) { "$Path.$($p.Name)" } else { "$($p.Name)" }) -Depth ($Depth + 1) })
}

function Get-PimManagerAppDirectionAt {
    # PURE. The value at a dotted path of an object ($null when absent). A scalar current answers for every path.
    param([AllowNull()][object]$Value, [string]$Path)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [ValueType]) { return $Value }
    $cur = $Value
    foreach ($seg in @("$Path" -split '\.' | Where-Object { $_ })) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) { $hit = $null; foreach ($k in @($cur.Keys)) { if ("$k" -ieq $seg) { $hit = $cur[$k] } }; $cur = $hit }
        elseif ($cur.PSObject.Properties[$seg]) { $cur = $cur.PSObject.Properties[$seg].Value } else { return $null }
    }
    return $cur
}

function ConvertTo-PimManagerAppDirectionNumber {
    # PURE. A number, or an ISO 8601 duration (PT8H, P30D) as minutes; $null when neither.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $null }
    if ($Value -is [ValueType]) { return [double]$Value }
    $s = "$Value".Trim(); $d = 0.0
    if ([double]::TryParse($s, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
    if ($s -match '^-?P') { try { return [System.Xml.XmlConvert]::ToTimeSpan($s).TotalMinutes } catch { return $null } }
    return $null
}

function Test-PimManagerAppSettingDirection {
    <#
      PURE. Is an application's change to a tier-1 setting a WEAKENING? -Route (the page route), -Body (the request body, or the
      import's new value), -Current (the stored value; a scalar setting compares every number leaf), -Entry (optional: the map
      entry; else found by route). Only CHANGED leaves are judged. -> @{ known; held; reasons = @(path: why) }.
      No entry = held (unknown). A leaf no rule covers = held.
    #>
    param([string]$Route = '', [AllowNull()][object]$Body, [AllowNull()][object]$Current, [AllowNull()][object]$Entry)
    $e = $Entry
    if ($null -eq $e) { $e = @(Get-PimManagerAppSettingDirectionMap | Where-Object { "$Route" -cmatch $_.route })[0] }
    if ($null -eq $e) { return [pscustomobject]@{ known = $false; held = $true; reasons = @("no direction rule for $Route (unknown = held)") } }
    $b = $Body
    if ($b -and -not ($b -is [string]) -and -not ($b -is [ValueType])) {
        $vp = $null; if ($b -is [System.Collections.IDictionary]) { if ($b.Contains('value')) { $vp = $b['value'] } } elseif ($b.PSObject.Properties['value']) { $vp = $b.PSObject.Properties['value'].Value }
        if ($null -ne $vp) { $b = $vp }
    }
    $reasons = New-Object System.Collections.Generic.List[string]
    foreach ($lf in @(Get-PimManagerAppDirectionLeaves -Value $b)) {
        $nv = $lf.value
        $cv = Get-PimManagerAppDirectionAt -Value $Current -Path $lf.path
        $nj = ConvertTo-Json -InputObject $nv -Compress -Depth 10; $cj = ConvertTo-Json -InputObject $cv -Compress -Depth 10
        if ($nj -eq $cj) { continue }
        $rule = $null
        foreach ($k in @($e.keys.Keys)) { if ("$k" -ieq "$($lf.name)") { $rule = $e.keys[$k] } }
        if ($null -eq $rule) { foreach ($pt in @($e.patterns)) { if ("$($lf.name)" -match $pt.re) { $rule = $pt.rule; break } } }
        if ($null -eq $rule) {
            $rule = if ($nv -is [bool]) { $e.bool }
                     elseif ($nv -is [System.Collections.IEnumerable] -and -not ($nv -is [string])) { $e.array }
                     elseif (($nv -is [ValueType]) -or ("$nv" -match '^-?P\d|^-?PT\d')) { $e.number }
                     else { $e.string }
        }
        $why = ''
        if ($rule -is [System.Collections.IDictionary] -and $rule.Contains('rank')) {
            $rk = @($rule['rank']); $ni = [array]::IndexOf(@($rk | ForEach-Object { "$_".ToLowerInvariant() }), "$nv".ToLowerInvariant()); $ci = [array]::IndexOf(@($rk | ForEach-Object { "$_".ToLowerInvariant() }), "$cv".ToLowerInvariant())
            if ($ni -lt 0 -or $ci -lt 0 -or $ni -lt $ci) { $why = "'$cv' -> '$nv' is a weaker setting" }
        } else {
            switch ("$rule") {
                'free'     { }
                'on-ok'    { if (-not ($nv -is [bool] -and $nv)) { $why = 'switches a protection or feature off' } }
                'off-ok'   { if (-not ($nv -is [bool] -and -not $nv)) { $why = 'switches on something that removes or keeps access without a person' } }
                'raise-ok' { $n = ConvertTo-PimManagerAppDirectionNumber $nv; $c = ConvertTo-PimManagerAppDirectionNumber $cv; if ($null -eq $n -or $null -eq $c -or $n -lt $c) { $why = 'lowers a retention' } }
                'lower-ok' { $n = ConvertTo-PimManagerAppDirectionNumber $nv; $c = ConvertTo-PimManagerAppDirectionNumber $cv; if ($null -eq $n -or $null -eq $c -or $n -gt $c) { $why = 'makes a limit longer or larger' } }
                'grow-ok'  { $na = @(@($nv) | ForEach-Object { "$_".ToLowerInvariant() }); $gone = @(@($cv) | Where-Object { $null -ne $_ -and "$_".ToLowerInvariant() -notin $na }); if ($gone.Count) { $why = "removes $(@($gone) -join ', ')" } }
                default    { $why = 'a change of this value is held (no rule applies it)' }
            }
        }
        if ($why) { $reasons.Add("$($lf.path): $why") }
    }
    return [pscustomobject]@{ known = $true; held = [bool]$reasons.Count; reasons = @($reasons.ToArray()) }
}

function Get-PimManagerAppSettingDirectionEntryBySetting {
    # PURE. The direction entry of a STORED setting name (the import judges each setting it would write); $null = none (held).
    param([string]$Name)
    return @(Get-PimManagerAppSettingDirectionMap | Where-Object { "$($_.setting)" -and "$($_.setting)" -ieq "$Name" })[0]
}

function Get-PimManagerAppRouteAllowList {
    <#
      PURE. THE ALLOW-LIST. Reads (literal) + every application-callable entry of the tier map (tier 1 for Admin, the
      app-submit proposal, the Support routes). Each entry: method, pattern, minRole ('Reader' | 'Admin' | 'Support'), support
      (a read the Support role may use too), settings (an Admin app meets the handler's SuperAdmin gate on this route only),
      tier, kind. Everything else is refused. A route added to the product is NOT reachable until it is mapped here on purpose.
    #>
    $e = { param($m, $p, $r, $sup = $false) [pscustomobject]@{ method = $m; pattern = $p; minRole = $r; support = [bool]$sup; settings = $false; tier = 0; kind = 'read' } }
    $reads = @(
        (& $e 'GET' '^/api/config$' 'Reader' $true)
        (& $e 'GET' '^/api/(?:csv|data)/[A-Za-z0-9_.-]+$' 'Reader')
        (& $e 'GET' '^/api/pending$' 'Reader')
        (& $e 'GET' '^/api/drift$' 'Reader')
        (& $e 'GET' '^/api/coverage$' 'Reader')
        (& $e 'GET' '^/api/approvals$' 'Reader')
        (& $e 'GET' '^/api/access-reviews$' 'Reader')
        (& $e 'GET' '^/api/access-review-campaigns$' 'Reader')
        (& $e 'GET' '^/api/guards$' 'Reader')
        (& $e 'GET' '^/api/jobs$' 'Reader' $true)
        (& $e 'GET' '^/api/jobs/history$' 'Reader')
        (& $e 'GET' '^/api/jobs/log$' 'Reader')
        (& $e 'GET' '^/api/search$' 'Reader')
        (& $e 'GET' '^/api/autoextend/upcoming$' 'Reader')
        (& $e 'GET' '^/api/tier-impact$' 'Reader')
        (& $e 'GET' '^/api/role-lookup/reverse$' 'Reader')
        (& $e 'GET' '^/api/access-report/who-can$' 'Reader')
        (& $e 'GET' '^/api/access-report/who-has$' 'Reader')
        (& $e 'GET' '^/api/engine-failures$' 'Reader' $true)          # the failures a Support fix names
        (& $e 'GET' '^/api/settings/export$' 'Reader')                 # SETTINGS-API-1: the settings as ONE JSON (no secret values)
        (& $e 'GET' '^/api/job-schedule$' 'Reader')
        (& $e 'GET' '^/api/active-assignments$' 'Admin')
        (& $e 'GET' '^/api/unmanaged-admins$' 'Admin')
    )
    $writes = @(Get-PimManagerAppTierMap | Where-Object { "$($_.appRole)" -in @('Admin', 'Support') } | ForEach-Object {
        [pscustomobject]@{ method = $_.method; pattern = $_.pattern; minRole = "$($_.appRole)"; support = $false; settings = ("$($_.kind)" -eq 'setting'); tier = [int]$_.tier; kind = "$($_.kind)" }
    })
    # the READ of every tier-1 setting an Admin app may change (the one-time baseline client previews it); never a tier-3 one
    $settingReads = @(Get-PimManagerAppTierMap | Where-Object { "$($_.kind)" -eq 'setting' -and $_.method -eq 'PUT' } | ForEach-Object {
        [pscustomobject]@{ method = 'GET'; pattern = $_.pattern; minRole = 'Reader'; support = $false; settings = $false; tier = 0; kind = 'setting-read' }
    })
    return @($reads + $settingReads + $writes)
}

function Test-PimManagerAppRouteAllowed {
    <#
      PURE. -> @{ allowed; minRole; reason; settings; tier; kind }. -Role is the application's listed role (Reader | Admin |
      Support; anything else = no access). Order: a plain path -> a person-only (tier 3) route is refused whatever the role
      -> the allow-list. Reader < Admin; Support is its own lane (its Support-only routes + the reads marked for it).
    #>
    param([string]$Method = '', [string]$Path = '', [string]$Role = '')
    $m = "$Method".Trim().ToUpperInvariant(); $p = "$Path"
    $no = { param($why, $mr = '') [pscustomobject]@{ allowed = $false; minRole = $mr; reason = $why; settings = $false; tier = 0; kind = '' } }
    if ("$Role" -cnotin @('Reader', 'Admin', 'Support')) { return (& $no 'the application holds no role') }
    if ($p -match '[\\%]' -or $p -match '/\.\.?(/|$)' -or $p -match '//') { return (& $no 'not a plain route') }
    if ($m -ne 'GET') {
        $t = Get-PimManagerAppRouteTier -Method $m -Path $p
        if ($t.tier -eq 3) { return (& $no "person only: $($t.reason)") }
    }
    $rank = @{ Reader = 0; Admin = 1 }
    foreach ($r in @(Get-PimManagerAppRouteAllowList)) {
        if ($r.method -ne $m) { continue }
        if ($p -cnotmatch $r.pattern) { continue }
        $ok = $false
        if ("$Role" -eq 'Support') { $ok = ($r.minRole -eq 'Support' -or $r.support) }
        elseif ($r.minRole -eq 'Support') { $ok = $false }
        else { $ok = ($rank["$Role"] -ge $rank[$r.minRole]) }
        if ($ok) { return [pscustomobject]@{ allowed = $true; minRole = $r.minRole; reason = 'on the application allow-list'; settings = [bool]($r.settings -and "$Role" -eq 'Admin'); tier = [int]$r.tier; kind = "$($r.kind)" } }
        return (& $no "needs an application with the $($r.minRole) role" $r.minRole)
    }
    return (& $no 'not open to applications')
}

# ---- SETTINGS-API-1: export / import helpers (PURE) ---------------------------------------------------------------------
function Get-PimManagerAppSecretMarker { '[withheld]' }

function Test-PimManagerAppSecretKey {
    # PURE. A property name that holds a secret value (never exported to an application).
    param([string]$Name)
    return ("$Name" -match '(?i)secret|password|passwd|pwd|token|apikey|api_key|connectionstring|privatekey|private_key|webhook|thumbprint|credential|signature|(^|_)sas($|_)|^key$|clientkey')
}

function ConvertTo-PimManagerAppRedactedValue {
    # PURE. A setting value with every secret-named property replaced by the marker (any depth). Values only change shape
    # to plain objects; arrays stay arrays.
    param([AllowNull()][object]$Value, [int]$Depth = 0)
    if ($null -eq $Value -or $Depth -gt 30) { return $Value }
    if ($Value -is [string] -and (Get-Command Test-PimConfigBackupWriteAddress -ErrorAction SilentlyContinue) -and (Test-PimConfigBackupWriteAddress -Value $Value)) { return (Get-PimManagerAppSecretMarker) }   # ADDRESS-IS-A-KEY-1
    if ($Value -is [string] -or $Value -is [ValueType]) { return $Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $o = [ordered]@{}
        foreach ($k in @($Value.Keys)) { $o["$k"] = $(if (Test-PimManagerAppSecretKey -Name "$k") { Get-PimManagerAppSecretMarker } else { ConvertTo-PimManagerAppRedactedValue -Value $Value[$k] -Depth ($Depth + 1) }) }
        return [pscustomobject]$o
    }
    if ($Value -is [System.Collections.IEnumerable]) { return ,@(@($Value) | ForEach-Object { ConvertTo-PimManagerAppRedactedValue -Value $_ -Depth ($Depth + 1) }) }
    $o2 = [ordered]@{}
    foreach ($pp in $Value.PSObject.Properties) { $o2[$pp.Name] = $(if (Test-PimManagerAppSecretKey -Name $pp.Name) { Get-PimManagerAppSecretMarker } else { ConvertTo-PimManagerAppRedactedValue -Value $pp.Value -Depth ($Depth + 1) }) }
    return [pscustomobject]$o2
}

function Restore-PimManagerAppRedactedValue {
    # PURE. An imported value in which a secret-named property carries the marker gets the CURRENT value back (an export
    # imported again never overwrites a secret with the marker). A real new value is kept as sent.
    param([AllowNull()][object]$Incoming, [AllowNull()][object]$Current, [int]$Depth = 0)
    if ($null -eq $Incoming -or $Depth -gt 30) { return $Incoming }
    if ($Incoming -is [string] -or $Incoming -is [ValueType]) { return $Incoming }
    if ($Incoming -is [System.Collections.IEnumerable] -and -not ($Incoming -is [System.Collections.IDictionary])) { return ,@($Incoming) }
    $get = { param($o, $n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { return $o[$n] }; return $null }; $q = $o.PSObject.Properties[$n]; if ($q) { return $q.Value }; return $null }
    $names = if ($Incoming -is [System.Collections.IDictionary]) { @($Incoming.Keys) } else { @($Incoming.PSObject.Properties | ForEach-Object { $_.Name }) }
    $o = [ordered]@{}
    foreach ($n in $names) {
        $iv = & $get $Incoming $n; $cv = & $get $Current $n
        if ($iv -is [string] -and $iv -eq (Get-PimManagerAppSecretMarker)) { $o["$n"] = $cv }   # under any name: an address is withheld by its value
        else { $o["$n"] = Restore-PimManagerAppRedactedValue -Incoming $iv -Current $cv -Depth ($Depth + 1) }
    }
    return [pscustomobject]$o
}

function Get-PimManagerAppImportRefusal {
    <#
      PURE. Which items of an import plan (Get-PimSettingsImportPlan items: name; state) an APPLICATION may not apply: every
      person-only setting whose state is not 'same', plus every changed entry of the document's readOnly block.
      -> @{ refused = @(@{ name; reason }); any }.
    #>
    param([object[]]$Items = @(), [AllowNull()][object]$ReadOnlyIncoming, [scriptblock]$Reader)
    $po = Get-PimManagerAppPersonOnlySettings
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        if ($po.Contains("$($it.name)") -and "$($it.state)" -ne 'same') { $out.Add([pscustomobject]@{ name = "$($it.name)"; reason = "$($po["$($it.name)"])" }) }
    }
    if ($null -ne $ReadOnlyIncoming) {
        foreach ($p in $ReadOnlyIncoming.PSObject.Properties) {
            if (-not $po.Contains($p.Name)) { continue }   # a read-only tier-1 value is changed through its own route, never refused here
            $cur = $null; if ($Reader) { try { $cur = & $Reader $p.Name } catch { $cur = $null } }
            $inc = $p.Value; if ($inc -and $inc.PSObject.Properties['value']) { $inc = $inc.value }
            $j = { param($x) if ($null -eq $x) { '' } else { (ConvertTo-PimManagerAppRedactedValue -Value $x | ConvertTo-Json -Depth 30 -Compress) } }
            if ((& $j $cur) -ne (& $j $inc) -and -not (@($out | Where-Object { $_.name -eq $p.Name }).Count)) {
                $why = if ($po.Contains($p.Name)) { "$($po[$p.Name])" } else { 'read-only in the export' }
                $out.Add([pscustomobject]@{ name = "$($p.Name)"; reason = $why })
            }
        }
    }
    return [pscustomobject]@{ refused = @($out.ToArray()); any = [bool]($out.Count) }
}

function Get-PimManagerAppExportReadOnlyNames {
    # PURE. The settings an application export shows READ-ONLY beside the copyable sections (what a person sees in Settings).
    return @('EnvironmentName', 'NumberFormatDefault', 'CompanyName', 'SupportEmail', 'PendingReminders', 'ActivatorTargets', 'MailNotifications', 'ManagementReport', 'DriftAlertCadence',
             'AuditRetentionMonths', 'ConfigBackupRetentionDays', 'SecondPersonApproval', 'ApprovalSelfApprove', 'PendingSecondApprover', 'GuardReleaseSecondPerson', 'GuardLeaverFirstTime', 'DepartmentOwnersGetReader',
             'AutoExtendPolicy', 'Scenario', 'Edition', 'DemoMode')
}

# ---- PEOPLE-API-APPROVAL-1 / SUPPORT: row changes (PURE) ----------------------------------------------------------------
function ConvertTo-PimManagerAppRowText {
    # PURE. A row as stable text (properties sorted, values as strings) -- equality of two rows.
    param([AllowNull()][object]$Row)
    if ($null -eq $Row) { return '' }
    $names = if ($Row -is [System.Collections.IDictionary]) { @($Row.Keys | ForEach-Object { "$_" }) } else { @($Row.PSObject.Properties | ForEach-Object { $_.Name }) }
    $parts = foreach ($n in @($names | Sort-Object)) {
        $v = if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $Row.$n }
        if ($null -eq $v -or "$v" -eq '') { continue }   # an absent column and an empty one are the same row
        "$n=$v"
    }
    return ($parts -join "`n")
}

function Get-PimManagerAppRowChanges {
    <#
      PURE. Before / after row sets keyed by -KeyOf ({ param($row) <key> }) -> @( @{ op = add | modify | remove; key; before; row } ).
      A key twice in -After = ok $false (ambiguous). -> @{ ok; reason; changes }.
    #>
    param([object[]]$Before = @(), [object[]]$After = @(), [Parameter(Mandatory)][scriptblock]$KeyOf)
    $b = [ordered]@{}; foreach ($r in @($Before | Where-Object { $null -ne $_ })) { $k = "$(& $KeyOf $r)".ToLowerInvariant(); if (-not $b.Contains($k)) { $b[$k] = $r } }
    $a = [ordered]@{}
    foreach ($r in @($After | Where-Object { $null -ne $_ })) {
        $k = "$(& $KeyOf $r)".ToLowerInvariant()
        if (-not $k.Trim()) { return [pscustomobject]@{ ok = $false; reason = 'a row has no key'; changes = @() } }
        if ($a.Contains($k)) { return [pscustomobject]@{ ok = $false; reason = "the key '$k' is in the rows twice"; changes = @() } }
        $a[$k] = $r
    }
    $ch = New-Object System.Collections.Generic.List[object]
    foreach ($k in $a.Keys) {
        if (-not $b.Contains($k)) { $ch.Add([pscustomobject]@{ op = 'add'; key = $k; before = $null; row = $a[$k] }) }
        elseif ((ConvertTo-PimManagerAppRowText $b[$k]) -ne (ConvertTo-PimManagerAppRowText $a[$k])) { $ch.Add([pscustomobject]@{ op = 'modify'; key = $k; before = $b[$k]; row = $a[$k] }) }
    }
    foreach ($k in $b.Keys) { if (-not $a.Contains($k)) { $ch.Add([pscustomobject]@{ op = 'remove'; key = $k; before = $b[$k]; row = $null }) } }
    return [pscustomobject]@{ ok = $true; reason = ''; changes = @($ch.ToArray()) }
}

function Merge-PimManagerAppRowChanges {
    <#
      PURE. Apply stored changes to the CURRENT rows. A modify / remove whose row is no longer what it was when the change
      was proposed, or an add whose key exists by now, is STALE: nothing is applied (ok $false, stale = the keys).
    #>
    param([object[]]$Current = @(), [object[]]$Changes = @(), [Parameter(Mandatory)][scriptblock]$KeyOf)
    $cur = [ordered]@{}; foreach ($r in @($Current | Where-Object { $null -ne $_ })) { $cur["$(& $KeyOf $r)".ToLowerInvariant()] = $r }
    $stale = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($Changes)) {
        $k = "$($c.key)".ToLowerInvariant()
        if ("$($c.op)" -eq 'add') { if ($cur.Contains($k)) { $stale.Add($k) } }
        elseif (-not $cur.Contains($k) -or (ConvertTo-PimManagerAppRowText $cur[$k]) -ne (ConvertTo-PimManagerAppRowText $c.before)) { $stale.Add($k) }
    }
    if ($stale.Count) { return [pscustomobject]@{ ok = $false; stale = @($stale.ToArray()); rows = @() } }
    foreach ($c in @($Changes)) {
        $k = "$($c.key)".ToLowerInvariant()
        if ("$($c.op)" -eq 'remove') { $cur.Remove($k) } else { $cur[$k] = $c.row }
    }
    return [pscustomobject]@{ ok = $true; stale = @(); rows = @($cur.Values) }
}

function Get-PimManagerAppChangeLines {
    # PURE. One readable line per change for the approver / the mail: what is added, changed (from what to what) or removed.
    # NOTHING is left out or cut: who approves sees all of it. The changes that touch what only a person decides come first, and
    # in a line those columns come first (marked with *).
    param([object[]]$Changes = @(), [string]$Base = '')
    $flat = { param($v) ("$v" -replace '\s+', ' ').Trim() }
    $rule = $null; $map = Get-PimManagerAppSupportPersonOnlyFields; foreach ($k in $map.Keys) { if ("$k" -ieq "$Base") { $rule = $map[$k] } }
    $mark = @(@(if ($rule) { @($rule.set) + @($rule.owner) + @($rule.name) }) + @('PolicyTemplate') + @(if ($Base -eq 'Account-Definitions-Admins') { 'UserName', 'DisplayName' }) +
        @(if ($Base -like 'PIM-Assignments-*') { 'Username', 'GroupTag', 'TargetGroupTag', 'SourceGroupTag', 'AssignmentType', 'Permanent', 'NumOfDaysWhenExpire', 'AutoExtend' }) | Where-Object { $_ })
    $first = New-Object System.Collections.Generic.List[string]; $rest = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($Changes)) {
        $l = "{0} {1} {2}" -f "$($c.op)", $Base, "$($c.key)"
        $names = New-Object System.Collections.Generic.List[string]
        foreach ($o in @($c.before, $c.row)) {
            if ($null -eq $o) { continue }
            foreach ($n in @(if ($o -is [System.Collections.IDictionary]) { $o.Keys } else { $o.PSObject.Properties | ForEach-Object { $_.Name } })) { if (-not @($names | Where-Object { $_ -ieq "$n" }).Count) { $names.Add("$n") } }
        }
        $p1 = New-Object System.Collections.Generic.List[string]; $p2 = New-Object System.Collections.Generic.List[string]; $po = $false
        foreach ($n in $names) {
            $was = Get-PimManagerAppRowField $c.before $n; $now = Get-PimManagerAppRowField $c.row $n
            if ($was -ceq $now) { continue }
            $txt = if ("$($c.op)" -eq 'modify') { "$n from '$(& $flat $was)' to '$(& $flat $now)'" } else { "$n '$(& $flat $(if ("$($c.op)" -eq 'remove') { $was } else { $now }))'" }
            if ($mark -contains $n) { $p1.Add("* $txt"); if ($n -notin @('UserName', 'DisplayName', 'GroupTag', 'TargetGroupTag', 'SourceGroupTag')) { $po = $true } } else { $p2.Add($txt) }
        }
        $parts = @($p1.ToArray()) + @($p2.ToArray())
        if ($parts.Count) { $l = $l + ': ' + ($parts -join ', ') }
        if ($po) { $first.Add($l) } else { $rest.Add($l) }
    }
    return @(@($first.ToArray()) + @($rest.ToArray()))
}

function Test-PimManagerAppSupportTicket {
    # PURE. The reason carries a support ticket id SUP-YYYY-NNNNN. -> the id, or '' when none.
    param([string]$Reason = '')
    $m = [regex]::Match("$Reason", '\bSUP-(\d{4})-(\d{5})\b')
    if ($m.Success) { return $m.Value }
    return ''
}

function Get-PimManagerAppSupportPersonOnlyText { <# PURE. LITERAL. The one plain reason. #> return 'Only a person at your organization can change this.' }

function Get-PimManagerAppSupportPersonOnlyFields {
    <#
      PURE. LITERAL. The columns that decide who has a right inside PIM Manager, who may approve, who receives an admin's
      access pass or sign-in code, or who is told when a role is used. Support may PROPOSE such a change; a SuperAdmin of the
      install decides it, whatever SupportFixMode says.
      Per entity: set = the columns; owner = those of them whose ROW may not be removed either (the owner would lose the right,
      the notice would stop); name = the columns that name the owned thing (a rename hands it to something else).
        department   its owners (the older spellings too), their delegated Azure scope, who approves a request (RfaMode)
        group        its owners, and the department whose owners manage it; its NAME (the name is the group in the tenant) and its
                     tier (a support change is judged by it)
        admin        WHO it is (the sign-in name and every other name of the account: another one would send one person's pass to
                     the recipients of another), where the access pass and the access-request code go, the department whose owners manage the admin,
                     RfaMode, until when an access request keeps the account on, the level
        assignment   who approves an activation and who gets the notice that the role was used
        package      who approves a request, who reviews the members and what happens without an answer, what it gives, to whom and
                     for how long
    #>
    $group = @{ set = @('Owners', 'SponsorUpn', 'Department', 'DepartmentTag', 'ReviewCycle', 'GroupName', 'PreviousGroupName', 'TierLevel', 'Tier'); owner = @('Owners', 'SponsorUpn'); name = @() }
    $asg = { param([string[]]$Name) @{ set = @('ApproverUpns', 'Approvers', 'NotifyUpns'); owner = @('ApproverUpns', 'Approvers', 'NotifyUpns'); name = $Name } }
    $o = [ordered]@{
        'PIM-Definitions-Departments' = @{ set = @('Owners', 'DeptOwner', 'DepartmentOwner', 'ManagerEmail', 'SponsorUpn', 'AzureScopes', 'AzureScope', 'RfaMode', 'RfaDurations', 'GroupName', 'PreviousGroupName', 'TierLevel', 'Tier')
                                           owner = @('Owners', 'DeptOwner', 'DepartmentOwner', 'ManagerEmail', 'SponsorUpn', 'AzureScopes', 'AzureScope'); name = @('Department', 'DepartmentName', 'Name') }
        'Account-Definitions-Admins'  = @{ set = @('UserPrincipalName', 'UPN', 'ObjectId', 'EntraObjectId', 'Mail', 'MailNickname', 'Alias', 'MailForwardAddress', 'ForwardMailsToContact', 'ContactEmail', 'RfaWindowEndUtc', 'ManagerEmail', 'Department', 'RfaMode', 'Level', 'TierLevel', 'Tier'); owner = @(); name = @() }
    }
    foreach ($e in @('PIM-Definitions-Roles', 'PIM-Definitions-Tasks', 'PIM-Definitions-Services', 'PIM-Definitions-Processes', 'PIM-Definitions-Resources',
                     'PIM-Definitions-Organization', 'PIM-Definitions-Projects', 'PIM-Definitions-CrossOrg')) { $o[$e] = $group }
    $o['PIM-Assignments-Roles-Groups'] = & $asg @('RoleDefinitionName')
    $o['PIM-Assignments-Roles-AUs'] = & $asg @('RoleDefinitionName', 'AdministrativeUnitTag')
    $o['PIM-Assignments-Azure-Resources'] = & $asg @('AzScope', 'AzScopePermission')
    $o['AccessPackage'] = @{ set = @('Approval', 'ApprovalStage1', 'ApprovalStage2', 'Reviewers', 'ReviewCadence', 'ReviewNoResponse', 'RequestScope', 'RequestGroupTag', 'DirectGroupTags', 'RequireJustification', 'AllowExtension', 'MaxDays'); owner = @(); name = @() }
    return $o
}

function Get-PimManagerAppRowField {
    # PURE. One column of a row (hashtable or object), the name in any letter case; '' when it is not there.
    param([AllowNull()][object]$Row, [string]$Name)
    if ($null -eq $Row) { return '' }
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in @($Row.Keys)) { if ("$k" -ieq $Name) { return "$($Row[$k])".Trim() } }; return '' }
    foreach ($p in $Row.PSObject.Properties) { if ($p.Name -ieq $Name) { return "$($p.Value)".Trim() } }
    return ''
}

function Test-PimManagerAppPolicyTemplateLooser {
    <#
      PURE. Does -After ask less than -Before? Both are template references of one -Kind; blank = the kind's default (-Defaults).
      Less = the approval is gone or differs, a check at activation (MFA, justification, ticket) is gone, the Conditional Access
      context is gone or differs, a duration is longer, an end date is no longer required, or the notices go to other people or
      stop -- for members and for owners. A template that cannot be read counts as less (fails closed).
    #>
    param([AllowNull()][hashtable]$Map, [AllowNull()][object]$Defaults, [string]$Kind = 'group', [string]$Before = '', [string]$After = '')
    if (-not $Map -or -not $Map.Count -or -not (Get-Command Get-PimPolicyTemplateEffectiveRules -ErrorAction SilentlyContinue)) { return $true }
    $def = ''; if ($null -ne $Defaults) { $def = Get-PimManagerAppRowField -Row $Defaults -Name $Kind }
    $rb = $null; $ra = $null
    try { $bi = $(if ($Before) { $Before } else { $def }); $ai = $(if ($After) { $After } else { $def })
        if (-not $bi -or -not $ai) { return $true }
        $rb = Get-PimPolicyTemplateEffectiveRules -Map $Map -Id $bi; $ra = Get-PimPolicyTemplateEffectiveRules -Map $Map -Id $ai } catch { return $true }
    if ($null -eq $rb -or $null -eq $ra) { return $true }
    $get = { param($node, [string[]]$path) $n = $node; foreach ($p in $path) { $n = Get-PimPolicyTplProp $n $p; if ($null -eq $n) { return $null } }; return , $n }
    $json = { param($v) if ($null -eq $v) { '' } else { ConvertTo-Json -InputObject $v -Depth 8 -Compress } }
    $span = { param($v) try { [System.Xml.XmlConvert]::ToTimeSpan("$v") } catch { $null } }
    # a part of a template that is not judged below may ask less: any difference in it counts
    $judged = @('Approval', 'AuthenticationContext', 'AuthenticationContext_EndUser_Assignment', 'Notification', 'Enablement', 'Expiration', 'Owner', 'Member_Enablement_EndUser_Assignment_enabledRules')
    foreach ($two in @(@{ b = $rb; a = $ra }, @{ b = (Get-PimPolicyTplProp $rb 'Owner'); a = (Get-PimPolicyTplProp $ra 'Owner') })) {
        $parts = @(foreach ($side in 'b', 'a') { if ($null -ne $two[$side]) { Get-PimPolicyTplKeys $two[$side] } })
        foreach ($k in @($parts | Where-Object { "$_" -and -not "$_".StartsWith('_') -and $judged -notcontains "$_" } | Select-Object -Unique)) { if ((& $json (Get-PimPolicyTplProp $two.b $k)) -cne (& $json (Get-PimPolicyTplProp $two.a $k))) { return $true } }
    }
    foreach ($k in @('Approval', 'AuthenticationContext', 'AuthenticationContext_EndUser_Assignment')) {
        $was = & $json (& $get $rb @($k)); if ($was -and $was -cne (& $json (& $get $ra @($k)))) { return $true }
    }
    foreach ($sec in @('', 'Owner')) {
        $sb = $(if ($sec) { & $get $rb @($sec) } else { $rb }); $sa = $(if ($sec) { & $get $ra @($sec) } else { $ra })
        $nb = @(& $get $sb @('Notification') | ForEach-Object { $_ } | Where-Object { $_ }); $na = @(& $get $sa @('Notification') | ForEach-Object { $_ } | Where-Object { $_ })
        if ((@($nb | ForEach-Object { ConvertTo-PimManagerAppRowText $_ }) -join '|') -cne (@($na | ForEach-Object { ConvertTo-PimManagerAppRowText $_ }) -join '|')) { return $true }
        if ($null -eq $sb) { continue }
        if ($null -eq $sa) { return $true }
        foreach ($w in @('EndUser_Assignment', 'Admin_Assignment', 'Admin_Eligibility')) {
            $cb = @(& $get $sb @('Enablement', $w) | ForEach-Object { $_ } | Where-Object { "$_".Trim() }); $ca = @(& $get $sa @('Enablement', $w) | ForEach-Object { $_ } | ForEach-Object { "$_" })
            if (@($cb | Where-Object { $ca -notcontains "$_" }).Count) { return $true }
            $xb = & $get $sb @('Expiration', $w); $xa = & $get $sa @('Expiration', $w)
            if ($null -eq $xb) { continue }
            if ($null -eq $xa) { return $true }
            $db = & $span (Get-PimPolicyTplProp $xb 'maximumDuration'); $da = & $span (Get-PimPolicyTplProp $xa 'maximumDuration')
            if ($null -ne $db -and ($null -eq $da -or $da -gt $db)) { return $true }
            if ([bool](Get-PimPolicyTplProp $xb 'isExpirationRequired') -and -not [bool](Get-PimPolicyTplProp $xa 'isExpirationRequired')) { return $true }
        }
        $lg = 'Member_Enablement_EndUser_Assignment_enabledRules'
        $lb = @(& $get $sb @($lg) | ForEach-Object { $_ } | Where-Object { "$_".Trim() }); $la = @(& $get $sa @($lg) | ForEach-Object { $_ } | ForEach-Object { "$_" })
        if (@($lb | Where-Object { $la -notcontains "$_" }).Count) { return $true }
    }
    return $false
}

function Get-PimManagerAppBreakGlassScope {
    <#
      PURE. What of the stored rows belongs to the break-glass accounts (-Identifiers, Get-PimBreakGlassIdentifiers).
      -> @{ all; names; tags; unresolved; maybeTags; upnOf; idByUpn; groupNames; maybeNames }. A group is known by its tag AND by its
      name (-Definitions): another row with the name of a break-glass group is that same group in the tenant. names = the accounts as the rows name them (sign-in name,
      admin name); tags = every group they are in, and every group those groups get their permissions from (a nesting row:
      TargetGroupTag is the member, SourceGroupTag the group it is in). all = $true only when the list could not be read: every
      change counts.
      An account listed by object id is found through -Directory (@{ id; upn }, from pim.DirectoryPrincipal). unresolved = the ids
      that match no account of the rows (not stored, or stored under a name the rows do not have); then every account whose own id
      is unknown may be the one: it counts, and so do its groups (maybeTags). upnOf = admin name -> sign-in name.
    #>
    param([AllowNull()][string[]]$Identifiers, [object[]]$Admins = @(), [object[]]$AdminAssignments = @(), [object[]]$Nestings = @(), [object[]]$Directory = @(), [object[]]$Definitions = @())
    $ids = @(@($Identifiers) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $names = @{}; $all = $false; $upnOf = @{}; $upnById = @{}; $idByUpn = @{}; $wanted = @{}; $unres = @(); $matched = @{}
    foreach ($d in @($Directory | Where-Object { $_ })) { $di = "$($d.id)".Trim().ToLowerInvariant(); $du = "$($d.upn)".Trim().ToLowerInvariant(); if ($di -and $du) { $upnById[$di] = $du; $idByUpn[$du] = $di } }
    foreach ($a in @($Admins | Where-Object { $_ })) { $au = (Get-PimManagerAppRowField $a 'UserPrincipalName').ToLowerInvariant(); $an = (Get-PimManagerAppRowField $a 'UserName').ToLowerInvariant(); if ($au -and $an) { $upnOf[$an] = $au } }
    foreach ($i in $ids) {
        if ($i.StartsWith('<')) { $all = $true; continue }   # the unreadable marker
        if ($i -match '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') { $u = "$($upnById[$i])"; $wanted[$i] = $u; if (-not $u) { continue } } else { $u = $i }
        $names[$u] = $true; $names[($u -split '@')[0]] = $true
    }
    foreach ($a in @($Admins | Where-Object { $_ })) {
        $own = @('UserPrincipalName', 'UserName' | ForEach-Object { (Get-PimManagerAppRowField $a $_).ToLowerInvariant() } | Where-Object { $_ })
        if (@($own | Where-Object { $names.ContainsKey($_) }).Count) { foreach ($n in $own) { $names[$n] = $true; $matched[$n] = $true } }
    }
    foreach ($r in @($AdminAssignments | Where-Object { $_ })) { $n = (Get-PimManagerAppRowField $r 'Username').ToLowerInvariant(); if ($n -and $names.ContainsKey($n)) { $matched[$n] = $true } }
    foreach ($i in @($wanted.Keys)) { if (-not $wanted[$i] -or -not $matched.ContainsKey($wanted[$i])) { $unres += $i } }
    $defRows = @(foreach ($r in @($Definitions | Where-Object { $_ })) { $t = (Get-PimManagerAppRowField $r 'GroupTag').ToLowerInvariant(); $g = @(@((Get-PimManagerAppRowField $r 'GroupName')) + @((Get-PimManagerAppRowField $r 'PreviousGroupName') -split '\|') | ForEach-Object { Get-PimManagerAppNameKey $_ } | Where-Object { $_ }); if ($t -and $g.Count) { @{ tag = $t; names = $g } } })
    $closure = {
        param([hashtable]$Set, [hashtable]$GroupSet)
        do {
            $n0 = $Set.Count + $GroupSet.Count
            foreach ($r in $defRows) {
                if ($Set.ContainsKey($r.tag) -or @($r.names | Where-Object { $GroupSet.ContainsKey($_) }).Count) { $Set[$r.tag] = $true; foreach ($g in $r.names) { $GroupSet[$g] = $true } }
            }
            foreach ($r in @($Nestings | Where-Object { $_ })) {
                $m = (Get-PimManagerAppRowField $r 'TargetGroupTag').ToLowerInvariant(); $c = (Get-PimManagerAppRowField $r 'SourceGroupTag').ToLowerInvariant()
                if ($m -and $c -and $Set.ContainsKey($m)) { $Set[$c] = $true }
            }
        } while (($Set.Count + $GroupSet.Count) -gt $n0)
    }
    $tags = @{}; $maybe = @{}
    foreach ($r in @($AdminAssignments | Where-Object { $_ })) {
        $t = (Get-PimManagerAppRowField $r 'GroupTag').ToLowerInvariant(); if (-not $t) { continue }
        $acc = Get-PimManagerAppRowAccount -Row $r -UpnOf $upnOf
        if ($names.ContainsKey((Get-PimManagerAppRowField $r 'Username').ToLowerInvariant()) -or $names.ContainsKey($acc)) { $tags[$t] = $true }
        elseif ($unres.Count -and $acc -and -not $idByUpn.ContainsKey($acc)) { $maybe[$t] = $true }
    }
    $gn = @{}; $mn = @{}
    & $closure $tags $gn; & $closure $maybe $mn
    return @{ all = $all; names = $names; tags = $tags; unresolved = @($unres); maybeTags = $maybe; upnOf = $upnOf; idByUpn = $idByUpn; groupNames = $gn; maybeNames = $mn }
}

function Get-PimManagerAppRowAccount {
    # PURE. The account a row is about: its sign-in name (through -UpnOf when the row has the admin name only); '' = none.
    param([AllowNull()][object]$Row, [AllowNull()][hashtable]$UpnOf)
    $v = (Get-PimManagerAppRowField $Row 'UserPrincipalName').ToLowerInvariant(); if (-not $v) { $v = (Get-PimManagerAppRowField $Row 'Username').ToLowerInvariant() }
    if ($v -and $UpnOf -and $UpnOf.ContainsKey($v)) { return $UpnOf[$v] }
    return $v
}

function Test-PimManagerAppBreakGlassRow {
    # PURE. Does this row belong to a break-glass account, to one of its groups, or to what such a group may do? -> 'yes', 'maybe'
    # (an id nobody can match, and this row's account has no known id), 'unreadable' (no list: every row), or ''.
    param([AllowNull()][object]$Row, [AllowNull()][hashtable]$Scope)
    if ($null -eq $Row) { return '' }
    if ($null -eq $Scope -or $Scope.all) { return 'unreadable' }
    $acc = Get-PimManagerAppRowAccount -Row $Row -UpnOf $Scope.upnOf; $un = (Get-PimManagerAppRowField $Row 'Username').ToLowerInvariant()
    if (($acc -and $Scope.names.ContainsKey($acc)) -or ($un -and $Scope.names.ContainsKey($un))) { return 'yes' }
    $tags = @(foreach ($f in 'GroupTag', 'TargetGroupTag', 'SourceGroupTag', 'DirectGroupTags', 'RequestGroupTag') { foreach ($v in @((Get-PimManagerAppRowField $Row $f).ToLowerInvariant() -split '[|,;]')) { if ($v.Trim()) { $v.Trim() } } })
    $gnames = @(@((Get-PimManagerAppRowField $Row 'GroupName')) + @((Get-PimManagerAppRowField $Row 'PreviousGroupName') -split '\|') | ForEach-Object { Get-PimManagerAppNameKey $_ } | Where-Object { $_ })
    if (@($tags | Where-Object { $Scope.tags.ContainsKey($_) }).Count -or @($gnames | Where-Object { $Scope.groupNames.ContainsKey($_) }).Count) { return 'yes' }
    if (@($Scope.unresolved).Count -and (($acc -and -not $Scope.idByUpn.ContainsKey($acc)) -or @($tags | Where-Object { $Scope.maybeTags.ContainsKey($_) }).Count -or @($gnames | Where-Object { $Scope.maybeNames.ContainsKey($_) }).Count)) { return 'maybe' }
    return ''
}

function Test-PimManagerAppSupportFieldChange {
    <#
      PURE. -Changes (Get-PimManagerAppRowChanges) of -Entity: does one of them touch what only a person decides?
      -> @{ ok; field; key; reason }. A changed or a newly set person-only column, the removal or the rename of a row that has an
      owner, the level written in an admin's display name, and a policy template that asks less (-PolicyMap / -PolicyDefaults).
      An assignment that becomes or is added Active (no activation, so no approval and no MFA), lasts longer, has no end any more or
      extends itself. An admin entry with the sign-in name of another entry (-Rows, the rows as they are now).
      Any change that touches a break-glass account, its groups or what they may do (-BreakGlass, Get-PimManagerAppBreakGlassScope;
      not given = it could not be read = every change counts).
    #>
    param([string]$Entity = '', [object[]]$Changes = @(), [AllowNull()][hashtable]$PolicyMap, [AllowNull()][object]$PolicyDefaults, [AllowNull()][hashtable]$BreakGlass, [object[]]$Rows = @())
    $map = Get-PimManagerAppSupportPersonOnlyFields
    $rule = $null; foreach ($k in $map.Keys) { if ("$k" -ieq "$Entity") { $rule = $map[$k] } }
    $kind = ''
    if ("$Entity" -like 'PIM-Definitions-*' -and $rule) { $kind = 'group' } elseif ("$Entity" -ieq 'PIM-Assignments-Azure-Resources') { $kind = 'azureRole' } elseif ("$Entity" -like 'PIM-Assignments-Roles-*') { $kind = 'directoryRole' }
    foreach ($c in @($Changes)) {
        $hit = @(@((Test-PimManagerAppBreakGlassRow -Row $c.before -Scope $BreakGlass), (Test-PimManagerAppBreakGlassRow -Row $c.row -Scope $BreakGlass)) | Where-Object { $_ })
        if ($hit.Count) {
            $why = ''
            if ($hit -contains 'unreadable') { $why = ' PIM Manager could not read the list of break-glass accounts, so every change waits for a person.' }
            elseif ($hit -notcontains 'yes') { $why = ' A break-glass account is listed by an object id that PIM Manager cannot match, so it cannot rule out that this change is about it.' }
            return @{ ok = $false; field = 'break-glass'; key = "$($c.key)"; reason = (Get-PimManagerAppSupportPersonOnlyText) + $why }
        }
    }
    $levelOf = { param($v) (@([regex]::Matches("$v", '\b[LT]\d\b') | ForEach-Object { $_.Value }) -join ',') }
    if ("$Entity" -ieq 'Account-Definitions-Admins') {
        $idn = { param($r) $u = (Get-PimManagerAppRowField $r 'UserPrincipalName').ToLowerInvariant(); if (-not $u) { $u = (Get-PimManagerAppRowField $r 'UPN').ToLowerInvariant() }; $n = (Get-PimManagerAppRowField $r 'UserName').ToLowerInvariant(); if ($n -match '@' -and -not $u) { $u = $n }; @{ upn = $u; name = $n } }
        # who has which sign-in name: the rows as they are now and the new ones. An entry without one gets it from its admin name,
        # so there the part before the @ decides.
        $byUpn = @{}; $byLocal = @{}; $noUpn = @{}
        foreach ($r in @(@($Rows) + @($Changes | Where-Object { "$($_.op)" -ne 'remove' } | ForEach-Object { $_.row }) | Where-Object { $_ })) {
            $e = & $idn $r
            if ($e.upn) { foreach ($q in @(@($byUpn, $e.upn), @($byLocal, ($e.upn -split '@')[0]))) { if (-not $q[0].ContainsKey($q[1])) { $q[0][$q[1]] = @{} }; $q[0][$q[1]][$e.name] = $true } } elseif ($e.name) { $noUpn[$e.name] = @{ $e.name = $true } }
        }
        foreach ($c in @($Changes | Where-Object { "$($_.op)" -ne 'remove' })) {
            $me = & $idn $c.row; if ("$($c.op)" -eq 'modify') { $old = & $idn $c.before; if ($old.upn -eq $me.upn) { continue } }
            $found = @(if ($me.upn) { if ($byUpn[$me.upn]) { $byUpn[$me.upn].Keys }; $l = ($me.upn -split '@')[0]; if ($noUpn[$l]) { $noUpn[$l].Keys } } elseif ($byLocal[$me.name]) { $byLocal[$me.name].Keys })
            $dup = @($found | Where-Object { $_ -ne $me.name } | Sort-Object) | Select-Object -First 1
            if ($dup) { return @{ ok = $false; field = 'duplicate-sign-in-name'; key = "$($c.key)"; reason = (Get-PimManagerAppSupportPersonOnlyText) + " The admin entry '$dup' already has this sign-in name." } }
        }
    }
    if ("$Entity" -like 'PIM-Assignments-*') {
        $num = { param($r) $d = 0; [void][int]::TryParse((Get-PimManagerAppRowField $r 'NumOfDaysWhenExpire'), [ref]$d); $d }
        $on = { param($r, $f) (Get-PimManagerAppRowField $r $f) -match '^(?i)(true|1|yes|y)$' }
        foreach ($c in @($Changes | Where-Object { "$($_.op)" -ne 'remove' })) {
            $bad = ''; $tb = Get-PimManagerAppRowField $c.before 'AssignmentType'; $ta = Get-PimManagerAppRowField $c.row 'AssignmentType'
            if ($ta -ine $tb -and $ta -and $ta -ine 'Eligible') { $bad = 'AssignmentType' }   # blank = eligible, as the engine reads it
            elseif ("$($c.op)" -eq 'modify') {
                $db = & $num $c.before; $da = & $num $c.row; $pb = ((& $on $c.before 'Permanent') -or $db -le 0); $pa = ((& $on $c.row 'Permanent') -or $da -le 0)   # no day count = no end
                if ($pa -and -not $pb) { $bad = $(if (& $on $c.row 'Permanent') { 'Permanent' } else { 'NumOfDaysWhenExpire' }) } elseif (-not $pa -and -not $pb -and $da -gt $db) { $bad = 'NumOfDaysWhenExpire' }
                elseif ((& $on $c.row 'AutoExtend') -and -not (& $on $c.before 'AutoExtend')) { $bad = 'AutoExtend' }
            }
            if ($bad) { return @{ ok = $false; field = $bad; key = "$($c.key)"; reason = (Get-PimManagerAppSupportPersonOnlyText) } }
        }
    }
    if ($rule) {
        foreach ($c in @($Changes)) {
            $bad = ''; $removed = ("$($c.op)" -eq 'remove')
            foreach ($f in @($(if ($removed) { $rule.owner } else { $rule.set }))) {
                if ((Get-PimManagerAppRowField $c.before $f) -ine (Get-PimManagerAppRowField $c.row $f)) { $bad = $f; break }
            }
            if (-not $bad -and -not $removed -and @($rule.name).Count -and @($rule.owner | Where-Object { Get-PimManagerAppRowField $c.row $_ }).Count) {
                foreach ($f in @($rule.name)) { if ((Get-PimManagerAppRowField $c.before $f) -ine (Get-PimManagerAppRowField $c.row $f)) { $bad = $f; break } }
            }
            if (-not $bad -and -not $removed -and "$Entity" -ieq 'Account-Definitions-Admins' -and (& $levelOf (Get-PimManagerAppRowField $c.before 'DisplayName')) -ne (& $levelOf (Get-PimManagerAppRowField $c.row 'DisplayName'))) { $bad = 'DisplayName' }
            if (-not $bad -and $kind) {   # a removed row: its own template is gone, the standard one is left
                $tb = Get-PimManagerAppRowField $c.before 'PolicyTemplate'; $ta = Get-PimManagerAppRowField $c.row 'PolicyTemplate'
                if ($tb -ine $ta -and (Test-PimManagerAppPolicyTemplateLooser -Map $PolicyMap -Defaults $PolicyDefaults -Kind $kind -Before $tb -After $ta)) { $bad = 'PolicyTemplate' }
            }
            if ($bad) { return @{ ok = $false; field = $bad; key = "$($c.key)"; reason = (Get-PimManagerAppSupportPersonOnlyText) } }
        }
    }
    return @{ ok = $true; field = ''; key = ''; reason = '' }
}

function Get-PimManagerAppGroupDefinitionEntities { <# PURE. LITERAL. The entities that define a group. #> return @('PIM-Definitions-Roles', 'PIM-Definitions-Services', 'PIM-Definitions-Organization', 'PIM-Definitions-Tasks', 'PIM-Definitions-Departments', 'PIM-Definitions-Processes', 'PIM-Definitions-Projects', 'PIM-Definitions-CrossOrg', 'PIM-Definitions-Resources') }

function Get-PimManagerAppNameKey { <# PURE. A group name as the directory compares it: trimmed, one form, no letter case. #> param([string]$Name) $n = "$Name"; try { $n = $n.Normalize([Text.NormalizationForm]::FormKC) } catch { $n = "$Name" }; return $n.Trim().ToLowerInvariant() }

function Get-PimManagerAppRowRaw {
    # PURE. One column of a row exactly as it is written (not trimmed); '' when it is not there.
    param([AllowNull()][object]$Row, [string]$Name)
    if ($null -eq $Row) { return '' }
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in @($Row.Keys)) { if ("$k" -ieq $Name) { return "$($Row[$k])" } }; return '' }
    foreach ($p in $Row.PSObject.Properties) { if ($p.Name -ieq $Name) { return "$($p.Value)" } }
    return ''
}

function Get-PimManagerAppAssignmentMeasure {
    # PURE. How much an assignment row gives, as the engine reads it: active (else eligible), no end, days, extends itself.
    param([AllowNull()][object]$Row)
    $on = { param($v) "$v" -match '^\s*(?i)(true|1|yes|y)\s*$' }
    $d = 0; [void][int]::TryParse((Get-PimManagerAppRowField $Row 'NumOfDaysWhenExpire'), [ref]$d)
    $perm = ((& $on (Get-PimManagerAppRowField $Row 'Permanent')) -or $d -le 0)
    $t = Get-PimManagerAppRowField $Row 'AssignmentType'
    return @{ active = [bool]($t -and $t -ine 'Eligible'); perm = [bool]$perm; days = $(if ($perm) { 0 } else { $d }); ext = [bool](& $on (Get-PimManagerAppRowField $Row 'AutoExtend')) }
}

function Get-PimManagerAppDuplicateGroup {
    <#
      PURE. One group, one definition: does a new or changed definition row of -Entity name a group that ANOTHER row (any list,
      also the same one) already names? The name it has now (GroupName) and the names it takes over (PreviousGroupName: the engine
      renames that group in place). Two rows of one name drive ONE group in the tenant. -> the sentence, or ''.
    #>
    param([string]$Entity = '', [object[]]$Changes = @(), [hashtable]$After = @{})
    $defs = Get-PimManagerAppGroupDefinitionEntities
    if ($defs -notcontains $Entity) { return '' }
    $by = @{}
    foreach ($e in $defs) { foreach ($r in @($After[$e] | Where-Object { $_ })) { $n = Get-PimManagerAppNameKey (Get-PimManagerAppRowField $r 'GroupName'); $t = (Get-PimManagerAppRowField $r 'GroupTag').ToLowerInvariant(); if ($n) { if (-not $by.ContainsKey($n)) { $by[$n] = @{} }; $by[$n]["$e|$t".ToLowerInvariant()] = $true } } }
    foreach ($c in @($Changes | Where-Object { "$($_.op)" -ne 'remove' })) {
        $me = ("$Entity|" + (Get-PimManagerAppRowField $c.row 'GroupTag')).ToLowerInvariant()
        foreach ($f in 'GroupName', 'PreviousGroupName') {
            $v = Get-PimManagerAppRowField $c.row $f
            if ("$($c.op)" -eq 'modify' -and $v -ceq (Get-PimManagerAppRowField $c.before $f)) { continue }
            foreach ($one in @($v -split '\|' | Where-Object { "$_".Trim() })) {
                $k = Get-PimManagerAppNameKey $one
                if ($by.ContainsKey($k) -and @($by[$k].Keys | Where-Object { $_ -cne $me }).Count) { return "another definition already names the group '$($one.Trim())': two definitions of one name are one group in the tenant" }
            }
        }
    }
    return ''
}

function Get-PimManagerAppGroupTier {
    # PURE. The tier of one group definition row: what its tier column states; $null = it states none that can be read. A name or a
    # tag never makes a group harmless: T0 or T1 in it counts, T2 in it alone states nothing.
    param([AllowNull()][object]$Row)
    $n = @(); $said = @()
    foreach ($f in 'TierLevel', 'Tier') { $v = Get-PimManagerAppRowField $Row $f; if (-not $v) { continue }; if ($v -match '(?i)^(T|Tier\s*)?([0-9])$') { $n += [int]$Matches[2] } else { return $null } }
    foreach ($f in 'GroupName', 'GroupTag') { foreach ($m in [regex]::Matches((Get-PimManagerAppRowField $Row $f), '(?i)(?<=^|[-_.\s])T([01])(?=[-_.\s]|$)')) { $said += [int]$m.Groups[1].Value } }
    if (-not ($n.Count + $said.Count)) { return $null }
    return [int]((@($n) + @($said) | Measure-Object -Minimum).Minimum)
}

function Get-PimManagerAppReachLists {
    <#
      PURE. LITERAL. Every stored list from which the ENGINE gives a role or access, and how the comparison of support's changes reads
      it: member (an admin in a group), nesting (a group in a group), groupRole (a role of a group), personRole (a role of a person),
      package (who may request which groups). A test compares this with the engine's own scopes: a list the engine gives
      access from that is missing here fails there.
    #>
    return [ordered]@{
        'PIM-Assignments-Admins' = 'member'; 'PIM-Assignments-Groups' = 'nesting'
        'PIM-Assignments-Roles-Groups' = 'groupRole'; 'PIM-Assignments-Roles-AUs' = 'groupRole'; 'PIM-Assignments-Azure-Resources' = 'groupRole'; 'PIM-Assignments-Workloads' = 'groupRole'
        'PIM-Assignments-Intune' = 'groupRole'; 'PIM-Assignments-Defender' = 'groupRole'; 'PIM-Assignments-AppRole' = 'groupRole'
        'PIM-Assignments-Roles-Direct' = 'personRole'; 'AccessPackage' = 'package'
    }
}

function Get-PimManagerAppRoleName {
    # PURE. The role a row gives, under every column name the engine reads it from; '' = none.
    param([AllowNull()][object]$Row)
    foreach ($f in 'RoleDefinitionName', 'RoleName', 'AzScopePermission', 'AppRole', 'AppRoleValue', 'AppRoleName', 'AppRoleDisplayName', 'AppRoleId', 'RoleDefinitionId') { $v = Get-PimManagerAppRowField $Row $f; if ($v) { return $v } }
    return ''
}

function Get-PimManagerAppRoleTier {
    <#
      PURE. LITERAL. The tier of one role row, as the product's own tier data has it (the derivation of the create wizard,
      PIM-PermissionWizard.ps1, and the delivered role packs): an Entra role is tier 0, also in an administrative unit; an Azure role
      is tier 0 at the root, else tier 1; a workload role (Intune and Defender too) is tier 1. No role is tier 2. The NAME of a role never makes it
      harmless. $null = a role PIM does not know (no role name, a scope it cannot read, or a role of an application: nobody has
      ranked those).
    #>
    param([string]$Entity = '', [AllowNull()][object]$Row)
    if ($Entity -in 'PIM-Assignments-Intune', 'PIM-Assignments-Defender') { if (Get-PimManagerAppRoleName $Row) { return 1 }; return $null }
    if ($Entity -eq 'PIM-Assignments-Roles-Direct') { if (Get-PimManagerAppRoleName $Row) { return 0 }; return $null }
    if ($Entity -in 'PIM-Assignments-Roles-Groups', 'PIM-Assignments-Roles-AUs') { if (Get-PimManagerAppRowField $Row 'RoleDefinitionName') { return 0 }; return $null }
    if ($Entity -eq 'PIM-Assignments-Azure-Resources') {
        $s = Get-PimManagerAppRowField $Row 'AzScope'; if (-not (Get-PimManagerAppRowField $Row 'AzScopePermission') -or -not $s.StartsWith('/')) { return $null }
        if ($s -eq '/') { return 0 }; return 1
    }
    if ($Entity -eq 'PIM-Assignments-Workloads' -and (Get-PimManagerAppRowField $Row 'RoleName') -and (Get-PimManagerAppRowField $Row 'Workload')) { return 1 }
    return $null
}

function Test-PimManagerAppRowTakesAway { <# PURE. Does this row ask the engine to REMOVE the access it names? #> param([AllowNull()][object]$Row) return [bool]((Get-PimManagerAppRowField $Row 'Action') -ieq 'Remove') }   # exactly what the engine removes; any other word still GIVES the access

function Get-PimManagerAppReach {
    <#
      PURE. What the whole configuration (-Config: entity -> rows) gives, as the engine resolves it: a tag is the name of its
      group (two tags of one name are ONE group), an admin name is his account, a nesting row makes TargetGroupTag a member of
      SourceGroupTag. For every admin account that is not disabled:
        danger    "account|thing": a tier 0 or tier 1 group, or a role of tier 0 or 1 (Get-PimManagerAppRoleTier), whatever the group says
        unknown   "account|thing": a group with no stated tier or no definition, a role in one, and a role PIM does not know. What such a group leads to
                  cannot be said: the rows here show only what PIM gives it, and the stored picture of the tenant has its Entra
                  and Azure roles but not its Defender, Intune or other workload roles. So it never counts as ordinary.
        decides   "account|thing": he approves the requests of an access package, or reviews its members, through a group
        standing  "account|thing": reached without any activation (every step of the way is active)
      -WithDisabled counts the disabled admins too.
    #>
    param([hashtable]$Config = @{}, [switch]$WithDisabled)
    $defs = Get-PimManagerAppGroupDefinitionEntities
    $nameOf = @{}; $tier = @{}; $upnOf = @{}; $off = @{}
    foreach ($e in $defs) { foreach ($r in @($Config[$e] | Where-Object { $_ })) {
        $t = (Get-PimManagerAppRowField $r 'GroupTag').ToLowerInvariant(); $n = Get-PimManagerAppNameKey (Get-PimManagerAppRowField $r 'GroupName'); if (-not $t) { continue }; if (-not $n) { $n = "tag:$t" }
        if (-not $nameOf.ContainsKey($t)) { $nameOf[$t] = @{} }; $nameOf[$t][$n] = $true
        $g = Get-PimManagerAppGroupTier $r; if ($null -ne $g -and ($null -eq $tier[$n] -or $tier[$n] -gt $g)) { $tier[$n] = $g } elseif (-not $tier.ContainsKey($n)) { $tier[$n] = $null }
    } }
    foreach ($r in @($Config['Account-Definitions-Admins'] | Where-Object { $_ })) {
        $u = (Get-PimManagerAppRowField $r 'UserPrincipalName').ToLowerInvariant(); $a = (Get-PimManagerAppRowField $r 'UserName').ToLowerInvariant(); if ($u -and $a) { $upnOf[$a] = $u }
        $isOff = (Get-PimManagerAppRowField $r 'AccountStatus') -match '(?i)^(disabled|revoked|deleted|removed)$'
        if (-not $isOff -and (Get-Command Test-PimAdminDisablingValue -ErrorAction SilentlyContinue)) { foreach ($f in 'Lifecycle', 'AutoDisableDate', 'OffboardDate') { if (Test-PimAdminDisablingValue -Column $f -Value (Get-PimManagerAppRowField $r $f)) { $isOff = $true } } }
        if ($isOff -and -not $WithDisabled) { $off[$(if ($u) { $u } else { $a })] = $true }
    }
    $groups = { param($tag) $k = "$tag".ToLowerInvariant(); if ($nameOf.ContainsKey($k)) { @($nameOf[$k].Keys) } else { "tag:$k" } }
    $isActive = { param($r) $t = Get-PimManagerAppRowField $r 'AssignmentType'; [bool]($t -and $t -ine 'Eligible') }
    $up = @{}; $roles = @{}
    foreach ($r in @($Config['PIM-Assignments-Groups'] | Where-Object { $_ -and -not (Test-PimManagerAppRowTakesAway $_) })) {
        foreach ($m in @(& $groups (Get-PimManagerAppRowField $r 'TargetGroupTag'))) { foreach ($c in @(& $groups (Get-PimManagerAppRowField $r 'SourceGroupTag'))) { if (-not $up.ContainsKey($m)) { $up[$m] = [System.Collections.Generic.List[object]]::new() }; $up[$m].Add(@{ to = $c; active = (& $isActive $r) }) } }
    }
    # the tag of an administrative unit is the unit it names
    $auName = @{}; foreach ($r in @($Config['PIM-Definitions-AU'] | Where-Object { $_ })) { $t = (Get-PimManagerAppRowField $r 'AdministrativeUnitTag').ToLowerInvariant(); if ($t) { $auName[$t] = (@(@($auName[$t]) + @(Get-PimManagerAppNameKey (Get-PimManagerAppRowField $r 'AUDisplayName'))) | Where-Object { $_ } | Sort-Object -Unique) -join '+' } }
    $lists = Get-PimManagerAppReachLists
    # who may request a package gets its groups; who is named as approver or reviewer by a group decides for others
    $decide = @{}
    foreach ($e in @($lists.Keys | Where-Object { $lists[$_] -eq 'package' })) { foreach ($r in @($Config[$e] | Where-Object { $_ -and -not (Test-PimManagerAppRowTakesAway $_) })) {
        $split = { param($f) @((Get-PimManagerAppRowField $r $f) -split '[|,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        foreach ($from in @(& $split 'RequestGroupTag')) { foreach ($m in @(& $groups $from)) { foreach ($to in @(& $split 'DirectGroupTags')) { foreach ($c in @(& $groups $to)) { if (-not $up.ContainsKey($m)) { $up[$m] = [System.Collections.Generic.List[object]]::new() }; $up[$m].Add(@{ to = $c; active = $false }) } } } }
        foreach ($f in 'ApprovalStage1', 'ApprovalStage2', 'Reviewers') { foreach ($t in @(& $split $f | Where-Object { $_ -notmatch '@' })) { foreach ($g in @(& $groups $t)) { if (-not $decide.ContainsKey($g)) { $decide[$g] = @{} }; $decide[$g][("decides:" + (Get-PimManagerAppRowField $r 'AccessPackageName') + "|$f").ToLowerInvariant()] = $true } } }
    } }
    foreach ($e in @($lists.Keys | Where-Object { $lists[$_] -eq 'groupRole' })) {
        foreach ($r in @($Config[$e] | Where-Object { $_ -and -not (Test-PimManagerAppRowTakesAway $_) })) {
            $rn = Get-PimManagerAppRoleName $r
            $id = ("role:$e|$rn|" + (@('AdministrativeUnitTag', 'AzScope', 'Workload', 'Scope', 'PermissionScope', 'Resource', 'Permissions', 'DataSources', 'AllowedResourceActions', 'ScopeTags', 'UnitTag', 'ServicePrincipalId', 'ResourceSpId', 'AppId', 'ApplicationId', 'AppDisplayName', 'AppName', 'ResourceDisplayName' | ForEach-Object { Get-PimManagerAppRowField $r $_ }) -join '|') + '|' + $auName[(Get-PimManagerAppRowField $r 'AdministrativeUnitTag').ToLowerInvariant()]).ToLowerInvariant()
            $rt = Get-PimManagerAppRoleTier -Entity $e -Row $r
            foreach ($g in @(& $groups (Get-PimManagerAppRowField $r 'GroupTag'))) { if (-not $roles.ContainsKey($g)) { $roles[$g] = [System.Collections.Generic.List[object]]::new() }; $roles[$g].Add(@{ id = $id; active = [bool]($e -in 'PIM-Assignments-Workloads', 'PIM-Assignments-Intune', 'PIM-Assignments-Defender', 'PIM-Assignments-AppRole' -or (& $isActive $r)); bad = [bool](($null -ne $rt -and $rt -le 1) -or ($null -ne $tier[$g] -and $tier[$g] -le 1)); unk = [bool]($null -eq $rt -or $null -eq $tier[$g]) }) }
        }
    }
    # what one group gives (a group is walked once): thing -> @{ danger; unknown; standing }
    $cache = @{}
    $walk = {
        param([string]$Start)
        if ($cache.ContainsKey($Start)) { return $cache[$Start] }
        $seen = @{}; $things = @{}; $q = New-Object System.Collections.Generic.Queue[object]; $q.Enqueue(@{ g = $Start; active = $true })
        while ($q.Count) {
            $x = $q.Dequeue(); if ($seen.ContainsKey($x.g) -and ($seen[$x.g] -or -not $x.active)) { continue }; $seen[$x.g] = [bool]$x.active
            $k = "group:$($x.g)"; if (-not $things.ContainsKey($k)) { $things[$k] = @{ danger = $false; unknown = $false; standing = $false } }
            if ($decide.ContainsKey($x.g)) { foreach ($dk in @($decide[$x.g].Keys)) { $things[$dk] = @{ danger = $false; unknown = $false; standing = $false; decides = $true } } }
            if ($null -eq $tier[$x.g]) { $things[$k].unknown = $true } elseif ($tier[$x.g] -le 1) { $things[$k].danger = $true }
            if ($x.active) { $things[$k].standing = $true }
            foreach ($r in @($roles[$x.g] | Where-Object { $_ })) { if (-not $things.ContainsKey($r.id)) { $things[$r.id] = @{ danger = $false; unknown = $false; standing = $false } }; if ($r.bad) { $things[$r.id].danger = $true }; if ($r.unk) { $things[$r.id].unknown = $true }; if ($x.active -and $r.active) { $things[$r.id].standing = $true } }
            foreach ($n in @($up[$x.g] | Where-Object { $_ })) { $q.Enqueue(@{ g = $n.to; active = [bool]($x.active -and $n.active) }) }
        }
        $cache[$Start] = $things; return $things
    }
    $danger = @{}; $unknown = @{}; $standing = @{}; $decides = @{}
    foreach ($e in @($lists.Keys | Where-Object { $lists[$_] -eq 'personRole' })) { foreach ($r in @($Config[$e] | Where-Object { $_ -and -not (Test-PimManagerAppRowTakesAway $_) })) {
        $acc = Get-PimManagerAppRowAccount -Row $r -UpnOf $upnOf; if (-not $acc) { $acc = (Get-PimManagerAppRowField $r 'UPN').ToLowerInvariant() }; if (-not $acc -or $off.ContainsKey($acc)) { continue }
        $k = ("$acc|role:$e|" + (Get-PimManagerAppRoleName $r)).ToLowerInvariant(); if ($null -eq (Get-PimManagerAppRoleTier -Entity $e -Row $r)) { $unknown[$k] = $true } else { $danger[$k] = $true }; if (& $isActive $r) { $standing[$k] = $true }
    } }
    foreach ($r in @($Config['PIM-Assignments-Admins'] | Where-Object { $_ -and -not (Test-PimManagerAppRowTakesAway $_) })) {
        $acc = Get-PimManagerAppRowAccount -Row $r -UpnOf $upnOf; if (-not $acc -or $off.ContainsKey($acc)) { continue }; $act = & $isActive $r
        foreach ($g in @(& $groups (Get-PimManagerAppRowField $r 'GroupTag'))) { $th = & $walk $g; foreach ($k in @($th.Keys)) { if ($th[$k].danger) { $danger["$acc|$k"] = $true }; if ($th[$k].unknown) { $unknown["$acc|$k"] = $true }; if ($th[$k].decides) { $decides["$acc|$k"] = $true }; if ($act -and $th[$k].standing) { $standing["$acc|$k"] = $true } } }
    }
    return @{ danger = $danger; unknown = $unknown; standing = $standing; decides = $decides }
}

function Get-PimManagerAppReachGain {
    # PURE. The net under every rule: who has after the change what he did not have before -- tier 0 or 1,
    # access without activation, or a group PIM cannot say where it leads. Looked at twice: with the disabled admins (a disabled one who gets more) and without them (one who
    # is switched on again). -> @{ field; what; why }, field '' = nobody.
    param([hashtable]$Before = @{}, [hashtable]$After = @{})
    foreach ($all in $true, $false) {
        $b = Get-PimManagerAppReach -Config $Before -WithDisabled:$all; $a = Get-PimManagerAppReach -Config $After -WithDisabled:$all
        foreach ($k in @($a.danger.Keys | Sort-Object)) { if (-not $b.danger.ContainsKey($k)) { return @{ field = 'tier 0 or 1'; what = $k; why = ' Somebody would get tier 0 or 1.' } } }
        foreach ($k in @($a.standing.Keys | Sort-Object)) { if (-not $b.standing.ContainsKey($k)) { return @{ field = 'access without activation'; what = $k; why = ' Somebody would get access without activation.' } } }
        foreach ($k in @($a.decides.Keys | Sort-Object)) { if (-not $b.decides.ContainsKey($k)) { return @{ field = 'approver or reviewer'; what = $k; why = ' Somebody would decide about the access of others.' } } }
        foreach ($k in @($a.unknown.Keys | Sort-Object)) { if (-not $b.unknown.ContainsKey($k)) { return @{ field = 'unknown tier'; what = $k; why = ' PIM Manager cannot say what this group leads to: its entry states no tier, or it has a role that PIM Manager does not know.' } } }
    }
    return @{ field = ''; what = ''; why = '' }
}

function Get-PimManagerAppStandardDays {
    <#
      PURE. The longest eligible assignment that is standard: the customer's own limit (-CustomerMax, ISO duration of the
      operational policy) and, for a membership, the limit of the group's policy template when that is shorter. 0 = not known.
    #>
    param([string]$CustomerMax = '', [AllowNull()][object]$GroupRow, [AllowNull()][hashtable]$PolicyMap, [AllowNull()][object]$PolicyDefaults)
    $days = { param($v) try { [int][Math]::Floor([System.Xml.XmlConvert]::ToTimeSpan("$v").TotalDays) } catch { 0 } }
    $d = & $days $CustomerMax; if ($d -le 0) { return 0 }
    if ($null -eq $GroupRow) { return $d }
    $id = Get-PimManagerAppRowField $GroupRow 'PolicyTemplate'; if (-not $id -and $null -ne $PolicyDefaults) { $id = Get-PimManagerAppRowField $PolicyDefaults 'group' }
    if (-not $PolicyMap -or -not $id) { return 0 }
    try {
        $rules = Get-PimPolicyTemplateEffectiveRules -Map $PolicyMap -Id $id; if ($null -eq $rules) { return 0 }
        $x = Get-PimPolicyTplProp (Get-PimPolicyTplProp $rules 'Expiration') 'Admin_Eligibility'; if ($null -eq $x) { return $d }   # this template sets no limit: the customer's own one counts
        $g = & $days (Get-PimPolicyTplProp $x 'maximumDuration'); if ($g -gt 0) { return [Math]::Min($d, $g) }
    } catch { return 0 }
    return 0
}

function Get-PimManagerAppUpnMap {
    # PURE. Admin name -> sign-in name, of the admin rows.
    param([object[]]$Admins = @())
    $m = @{}; foreach ($a in @($Admins | Where-Object { $_ })) { $u = (Get-PimManagerAppRowField $a 'UserPrincipalName').ToLowerInvariant(); $n = (Get-PimManagerAppRowField $a 'UserName').ToLowerInvariant(); if ($u -and $n) { $m[$n] = $u } }
    return $m
}

function Get-PimManagerAppAssignmentId {
    # PURE. Who gets what, without how long or how: the same text = the same assignment, also after it was removed and added again.
    # -UpnOf: admin name -> sign-in name (Get-PimManagerAppUpnMap), so both names of one person are one.
    param([string]$Entity = '', [AllowNull()][object]$Row, [hashtable]$UpnOf = @{})
    return ("$Entity|$(Get-PimManagerAppRowAccount -Row $Row -UpnOf $UpnOf)|" + (@('GroupTag', 'TargetGroupTag', 'SourceGroupTag', 'RoleDefinitionName', 'AdministrativeUnitTag', 'AzScope', 'AzScopePermission', 'Workload', 'RoleName', 'Scope', 'Resource' | ForEach-Object { Get-PimManagerAppRowField $Row $_ }) -join '|')).ToLowerInvariant()
}

function Get-PimManagerAppSupportColumns {
    <#
      PURE. LITERAL. The columns that support may change in a row that is there; every other column, also one nobody thought of, is
      a proposal. The value of some is judged too (time, type, policy, Action, AccountStatus). $null = nothing in this list.
    #>
    param([string]$Entity = '')
    $time = @('AssignmentType', 'NumOfDaysWhenExpire', 'Permanent', 'AutoExtend', 'Action')
    switch ($Entity) {
        'PIM-Definitions-AU' { return @('AUDescription') }
        'AccessPackage' { return @('Notes') }
        'Account-Definitions-Admins' { return @('FirstName', 'LastName', 'JobTitle', 'UsageLocation', 'AccountStatus') }
        'PIM-Assignments-Admins' { return $time }
        'PIM-Assignments-Groups' { return $time }
        'PIM-Assignments-Roles-Groups' { return @($time + 'PolicyTemplate') }
        'PIM-Assignments-Roles-AUs' { return @($time + 'PolicyTemplate') }
        'PIM-Assignments-Azure-Resources' { return @($time + 'PolicyTemplate') }
        'PIM-Assignments-Workloads' { return @('Notes', 'Action') }
    }
    if ((Get-PimManagerAppGroupDefinitionEntities) -contains $Entity) { return @('GroupDescription', 'SponsorNotes', 'PolicyTemplate') }
    return $null
}

function Test-PimManagerAppSupportShape {
    <#
      PURE. What support may do by itself at all, before any value is judged. Closed: what is not named here is a proposal.
        a new row       only a membership of an admin (PIM-Assignments-Admins) with nothing but who, which group, how long. A role, for
                        a group or a person, is never given by support, whatever its name; a group in a group gives roles too
        a changed row   only the columns of Get-PimManagerAppSupportColumns; Action only to Remove, AccountStatus only to Disabled
        a removed row   not a unit or a package (their tag or name can come back as something else), not a group that is tier 0 or 1
                        or states no tier, not an admin whose entry keeps him off, not a row that takes access away
      -> @{ ok; field; key; reason }.
    #>
    param([string]$Entity = '', [object[]]$Changes = @())
    $no = { param($f, $k, $w = '') @{ ok = $false; field = "$f"; key = "$k"; reason = (Get-PimManagerAppSupportPersonOnlyText) + $w } }
    $cols = Get-PimManagerAppSupportColumns -Entity $Entity
    $names = { param($r) if ($null -eq $r) { return }; if ($r -is [System.Collections.IDictionary]) { $r.Keys | ForEach-Object { "$_" } } else { $r.PSObject.Properties | ForEach-Object { $_.Name } } }
    $roles = @('PIM-Assignments-Roles-Groups', 'PIM-Assignments-Roles-AUs', 'PIM-Assignments-Azure-Resources', 'PIM-Assignments-Workloads', 'PIM-Assignments-Groups') -contains $Entity
    foreach ($c in @($Changes)) {
        if ("$($c.op)" -eq 'remove') {
            if ($Entity -like 'PIM-Assignments-*') { if (Test-PimManagerAppRowTakesAway $c.before) { return (& $no 'Action' $c.key) }; continue }
            if ($Entity -eq 'Account-Definitions-Admins') {
                $st = Get-PimManagerAppRowField $c.before 'AccountStatus'; if ($st -and $st -ine 'Enabled') { return (& $no 'AccountStatus' $c.key) }
                foreach ($f in 'AutoDisableDate', 'OffboardDate', 'Lifecycle') { if (Get-PimManagerAppRowField $c.before $f) { return (& $no $f $c.key) } }
                continue
            }
            if ((Get-PimManagerAppGroupDefinitionEntities) -contains $Entity) {
                if ((Get-PimManagerAppRowField $c.before 'GroupName') -or (Get-PimManagerAppRowField $c.before 'GroupTag')) { $t = Get-PimManagerAppGroupTier $c.before; if ($null -eq $t -or $t -le 1) { return (& $no 'TierLevel' $c.key) } }
                continue
            }
            return (& $no 'removed entry' $c.key)
        }
        if ("$($c.op)" -eq 'add') {
            if ($Entity -ne 'PIM-Assignments-Admins') { return (& $no 'new entry' $c.key $(if ($roles) { ' Support never gives a role by itself.' } else { '' })) }
            foreach ($f in @(& $names $c.row)) {
                if ($f -ieq 'Key' -or -not (Get-PimManagerAppRowField $c.row $f)) { continue }
                if (@('Username', 'GroupTag', 'AssignmentType', 'NumOfDaysWhenExpire', 'Permanent', 'AutoExtend', 'Action', 'UpdateExisting') -notcontains $f) { return (& $no $f $c.key) }
            }
            if (@('', 'Assign') -notcontains (Get-PimManagerAppRowField $c.row 'Action')) { return (& $no 'Action' $c.key) }
            continue
        }
        foreach ($f in @(@(& $names $c.before) + @(& $names $c.row) | Select-Object -Unique)) {
            $b = Get-PimManagerAppRowField $c.before $f; $a = Get-PimManagerAppRowField $c.row $f
            if (@('GroupName', 'PreviousGroupName', 'AUDisplayName', 'PreviousAUDisplayName', 'AdministrativeUnitTag') -contains $f) { if ((Get-PimManagerAppRowRaw $c.before $f) -ceq (Get-PimManagerAppRowRaw $c.row $f)) { continue } }
            elseif ([string]::Equals($b, $a, [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($null -eq $cols -or $cols -notcontains $f) { return (& $no $f $c.key) }
            if ($f -ieq 'Action' -and $a -ine 'Remove') { return (& $no $f $c.key) }
            if ($f -ieq 'AccountStatus' -and $a -ine 'Disabled') { return (& $no $f $c.key) }
        }
    }
    return @{ ok = $true; field = ''; key = ''; reason = '' }
}

function Test-PimManagerAppSupportAddedRow {
    <#
      PURE. An ADDED membership is judged like a changed one: active, permanent, no end, extends itself, longer than the standard, or
      longer than the same membership that this request or support in the last 24 hours removed (-Removed, rows with 'id') = a person
      decides. It also needs an admin who exists and a group with one definition. (Every other new row: Test-PimManagerAppSupportShape.)
      The groups, admins and removed rows are looked up, not searched per row. -> @{ ok; field; key; reason }.
    #>
    param([string]$Entity = '', [object[]]$Changes = @(), [hashtable]$Before = @{}, [AllowNull()][object[]]$Removed, [string]$CustomerMax = '', [AllowNull()][hashtable]$PolicyMap, [AllowNull()][object]$PolicyDefaults)
    $yes = @{ ok = $true; field = ''; key = ''; reason = '' }
    $no = { param($f, $k, $w = '') @{ ok = $false; field = "$f"; key = "$k"; reason = (Get-PimManagerAppSupportPersonOnlyText) + $w } }
    $adds = @($Changes | Where-Object { "$($_.op)" -eq 'add' }); if (-not $adds.Count) { return $yes }
    if ($Entity -ne 'PIM-Assignments-Admins') { return (& $no 'new entry' $adds[0].key) }
    $defs = @{}; foreach ($e in Get-PimManagerAppGroupDefinitionEntities) { foreach ($r in @($Before[$e] | Where-Object { $_ })) { $t = (Get-PimManagerAppRowField $r 'GroupTag').ToLowerInvariant(); if ($t) { if ($defs.ContainsKey($t)) { $defs[$t].n++ } else { $defs[$t] = @{ n = 1; row = $r } } } } }
    $admins = @{}; foreach ($a in @($Before['Account-Definitions-Admins'] | Where-Object { $_ })) { foreach ($f in 'UserName', 'UserPrincipalName') { $v = (Get-PimManagerAppRowField $a $f).ToLowerInvariant(); if ($v) { $admins[$v] = $true } } }
    $upnOf = Get-PimManagerAppUpnMap -Admins @($Before['Account-Definitions-Admins'])
    $short = @{}   # id -> the shortest time it had when it was removed
    $note = { param($id, $r) $m = Get-PimManagerAppAssignmentMeasure $r; if (-not $m.perm -and (-not $short.ContainsKey($id) -or $short[$id] -gt $m.days)) { $short[$id] = $m.days } }
    foreach ($r in @($Removed | Where-Object { $_ })) { & $note "$($r.id)" $r }
    foreach ($c in @($Changes | Where-Object { $_.before })) { & $note (Get-PimManagerAppAssignmentId -Entity $Entity -Row $c.before -UpnOf $upnOf) $c.before }
    $maxOf = @{}
    foreach ($c in $adds) {
        $m = Get-PimManagerAppAssignmentMeasure $c.row
        if ($m.active) { return (& $no 'AssignmentType' $c.key) }
        if ($m.perm) { return (& $no 'NumOfDaysWhenExpire' $c.key ' A new assignment without an end waits for a person.') }
        if ($m.ext) { return (& $no 'AutoExtend' $c.key) }
        if (-not $admins.ContainsKey((Get-PimManagerAppRowField $c.row 'Username').ToLowerInvariant())) { return (& $no 'Username' $c.key ' PIM Manager has no entry for this admin.') }
        $tag = (Get-PimManagerAppRowField $c.row 'GroupTag').ToLowerInvariant()
        if (-not $defs.ContainsKey($tag) -or $defs[$tag].n -ne 1) { return (& $no 'GroupTag' $c.key ' PIM Manager has no single definition for this group.') }
        if (-not $maxOf.ContainsKey($tag)) { $maxOf[$tag] = Get-PimManagerAppStandardDays -CustomerMax $CustomerMax -GroupRow $defs[$tag].row -PolicyMap $PolicyMap -PolicyDefaults $PolicyDefaults }
        if ($m.days -gt $maxOf[$tag]) { return (& $no 'NumOfDaysWhenExpire' $c.key ' It is longer than the standard time.') }
        if ($null -eq $Removed) { return (& $no 'removed rows' $c.key ' PIM Manager could not read what support removed in the last 24 hours.') }
        $id = Get-PimManagerAppAssignmentId -Entity $Entity -Row $c.row -UpnOf $upnOf
        if ($short.ContainsKey($id) -and $m.days -gt $short[$id]) { return (& $no 'NumOfDaysWhenExpire' $c.key ' Support removed the same assignment less than 24 hours ago, and it was shorter.') }
    }
    return $yes
}

function Get-PimManagerAppSupportRateLimit { 25 }   # SUPPORT-DIRECT-GRANT-1 (c): tier-2 rows per hour per install from the Support role

function Test-PimManagerAppSupportRate {
    <#
      PURE. SUPPORT-DIRECT-GRANT-1 (c). -Ledger = @(@{ atUtc; rows }) of the Support role's committed tier-2 changes. A change
      of -Rows rows is allowed when the rows in the last hour + -Rows <= -Limit. -> @{ allowed; used; limit; rows }.
    #>
    param([object[]]$Ledger = @(), [int]$Rows = 0, [int]$Limit = 0, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($Limit -le 0) { $Limit = Get-PimManagerAppSupportRateLimit }
    $since = $NowUtc.ToUniversalTime().AddHours(-1)
    $used = 0
    foreach ($l in @($Ledger | Where-Object { $_ })) {
        $t = ConvertTo-PimManagerApiAppUtcText $l.atUtc
        if ($l.PSObject.Properties['tier'] -and "$($l.tier)" -eq '1') { continue }   # only grant (tier-2) rows count
        if (-not $t) { $used += [int]$l.rows; continue }   # an unreadable stamp counts (fail closed)
        if ([datetime]::Parse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() -ge $since) { $used += [int]$l.rows }
    }
    return [pscustomobject]@{ allowed = [bool](($used + $Rows) -le $Limit); used = $used; limit = $Limit; rows = $Rows }
}

function Get-PimManagerAppSupportFixCatalog {
    <#
      PURE. SUPPORT-FIX-API-1 (framework 12.30): every fixId POST /api/app/support/fix accepts. A fix applies only when the
      failure catalog ALSO offers it for that failure's code (PIM-FailureCatalog.ps1 rule 'fixes'). Each one only REMOVES a
      row or makes an assignment Eligible -- it never adds access and never touches a person-only setting.
    #>
    return @(
        [pscustomobject]@{ fixId = 'delete-row';    kind = 'delete-row'; set = $null; changes = 'removes exactly the one row the failure names (stops managing it)' }
        [pscustomobject]@{ fixId = 'make-eligible'; kind = 'set';        set = [ordered]@{ AssignmentType = 'Eligible' }; changes = 'sets AssignmentType = Eligible on exactly the one row the failure names' }
        # owner 2026-11-16 "Support creates them on a ticket": the ONE Support exception to "PIM never creates a Defender role" (the
        # engine's own runs never do). Offered by THIS catalog for DEFENDER-ROLE-MISSING only (codes); created by the ENGINE identity
        # through a queued action with EXACTLY the name + permissions PIM's definition lists and the managed-role marker.
        [pscustomobject]@{ fixId = 'create-defender-role'; kind = 'create-defender-role'; set = $null; codes = @('DEFENDER-ROLE-MISSING'); changes = 'creates the missing Defender XDR custom role with exactly the name and permissions PIM''s definition lists (nothing else), by the engine identity' }
    )
}

function Get-PimManagerAppFailureRowKeys {
    # PURE. The columns that identify the failing row per entity -- the SAME list the page's fix uses (ENG_FAIL_ROW_KEYS).
    return @{
        'PIM-Assignments-Roles-AUs' = @('GroupTag', 'RoleDefinitionName', 'AdministrativeUnitTag', 'AssignmentType')
        'PIM-Assignments-Groups'    = @('TargetGroupTag', 'SourceGroupTag')
        'PIM-Assignments-Admins'    = @('Username', 'GroupTag')
        'PIM-Assignments-Workloads' = @('Workload', 'GroupTag', 'Resource', 'Scope', 'RoleName')
    }
}

function Resolve-PimManagerAppSupportFix {
    <#
      PURE. One support fix -> @{ ok; status; reason; entity; afterRows; matched }:
        400 unknown fixId (not in Get-PimManagerAppSupportFixCatalog)    409 the catalog does not offer it for this failure
        409 the entity is person-only (tier 3)                            409 not exactly one row matches (never a guess)
      -CatalogFixes = the fixes the failure catalog offers for the item's code (never the stored item's own list alone).
    #>
    param([AllowNull()][object]$Item, [string]$FixId = '', [object[]]$CatalogFixes = @(), [object[]]$Rows = @())
    $no = { param($s, $why) [pscustomobject]@{ ok = $false; status = $s; reason = $why; entity = "$(if ($Item) { $Item.entity })"; afterRows = @(); matched = 0 } }
    $fx = @(Get-PimManagerAppSupportFixCatalog | Where-Object { $_.fixId -ceq "$FixId" })[0]
    if (-not $fx) { return (& $no 400 "'$FixId' is not a fix this route applies") }
    if ($null -eq $Item) { return (& $no 404 'no such failure') }
    $offered = @(@($CatalogFixes) | Where-Object { $_ -and ("$($_.id)" -ceq "$FixId") -and ("$($_.kind)" -ceq "$($fx.kind)") })
    if (-not $offered.Count) { return (& $no 409 "the failure catalog does not offer '$FixId' for $($Item.code)") }
    $ent = "$($Item.entity)"
    $et = Get-PimManagerAppEntityTier -Entity $ent
    if (-not $ent -or $et.tier -ge 3) { return (& $no 409 "the fix would change $ent, which is person only") }
    $row = $Item.row; if ($null -eq $row) { return (& $no 409 'the failure carries no row values to locate the row') }
    $keys = (Get-PimManagerAppFailureRowKeys)[$ent]
    if (-not $keys) { $keys = @($row.PSObject.Properties | ForEach-Object { $_.Name }) }
    $crit = [ordered]@{}; foreach ($k in $keys) { $v = $row.$k; if ($null -ne $v -and "$v" -ne '') { $crit[$k] = "$v" } }
    if (-not $crit.Count) { return (& $no 409 'the failure carries no row values to locate the row') }
    $hit = @(); $i = 0
    foreach ($r in @($Rows)) {
        $all = $true; foreach ($k in $crit.Keys) { if ("$($r.$k)" -cne $crit[$k]) { $all = $false; break } }
        if ($all) { $hit += $i }
        $i++
    }
    if ($hit.Count -ne 1) { return (& $no 409 $(if ($hit.Count) { "$($hit.Count) rows match -- not applied (fix it in the page)" } else { "the row is no longer in $ent" })) }
    $after = New-Object System.Collections.Generic.List[object]
    $i = 0
    foreach ($r in @($Rows)) {
        if ($i -eq $hit[0]) {
            if ($fx.kind -eq 'set') {
                $o = [ordered]@{}; foreach ($p in $r.PSObject.Properties) { $o[$p.Name] = $p.Value }
                foreach ($k in $fx.set.Keys) { $o[$k] = "$($fx.set[$k])" }
                $after.Add([pscustomobject]$o)
            }
        } else { $after.Add($r) }
        $i++
    }
    return [pscustomobject]@{ ok = $true; status = 200; reason = "$($fx.changes)"; entity = $ent; afterRows = @($after.ToArray()); matched = 1 }
}

function Resolve-PimManagerAppDefenderRoleFix {
    <#
      PURE. owner 2026-11-16 "Support creates them on a ticket". The role a DEFENDER-ROLE-MISSING failure names, with EXACTLY the
      permissions PIM's DEFINITION lists -- read from the CURRENT stored row of that binding (-Rows), never from the request.
      -> @{ ok; status; reason; name; actions }:
        400 not this fix         409 another failure class (only DEFENDER-ROLE-MISSING)    409 the definition lists no permissions
        409 the role name is not resolved ('{GroupName}' left)    409 an action that is not a Defender XDR action (microsoft.xdr/...)
    #>
    param([AllowNull()][object]$Item, [string]$FixId = '', [object[]]$Rows = @())
    $no = { param($s, $why) [pscustomobject]@{ ok = $false; status = $s; reason = $why; name = ''; actions = @() } }
    $fx = @(Get-PimManagerAppSupportFixCatalog | Where-Object { $_.fixId -ceq "$FixId" -and $_.kind -eq 'create-defender-role' })[0]
    if (-not $fx) { return (& $no 400 "'$FixId' is not the create-defender-role fix") }
    if ($null -eq $Item) { return (& $no 404 'no such failure') }
    if ("$($Item.code)" -notin @($fx.codes)) { return (& $no 409 "create-defender-role is offered only for $(@($fx.codes) -join ', '), not for $($Item.code)") }
    $name = ''
    $m = [regex]::Match("$($Item.message)", "Defender XDR role '([^']+)' does not exist")
    if ($m.Success) { $name = $m.Groups[1].Value.Trim() }
    $row = $Item.row
    if (-not $name -and $row) { foreach ($n in 'RoleDefinitionName', 'RoleName') { if (-not $name -and $row.PSObject.Properties[$n] -and "$($row.$n)".Trim()) { $name = "$($row.$n)".Trim() } } }
    if (-not $name -or $name -match '\{|\}') { return (& $no 409 'the role name is not resolved -- nothing to create') }
    $gt = if ($row -and $row.PSObject.Properties['GroupTag']) { "$($row.GroupTag)".Trim() } else { '' }
    $def = @(@($Rows) | Where-Object {
        $_ -and ("$($_.GroupTag)".Trim() -ieq $gt) -and ("$(@($_.Permissions, $_.AllowedResourceActions) | Where-Object { "$_".Trim() } | Select-Object -First 1)".Trim()) -and
        ("$($_.Workload)" -match '(?i)defender' -or -not $_.PSObject.Properties['Workload'])
    })
    if ($def.Count -ne 1) { return (& $no 409 $(if ($def.Count) { "$($def.Count) definitions match -- not created (fix it in the page)" } else { "PIM's definition lists no permissions for '$name' -- nothing to create" })) }
    $perm = "$(@($def[0].Permissions, $def[0].AllowedResourceActions) | Where-Object { "$_".Trim() } | Select-Object -First 1)"
    $acts = @($perm -split '[;,\r\n]+' | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $acts.Count) { return (& $no 409 "PIM's definition lists no permissions for '$name' -- nothing to create") }
    $bad = @($acts | Where-Object { $_ -notmatch '^microsoft\.xdr/[A-Za-z0-9_\-\*/\.]+$' })
    if ($bad.Count) { return (& $no 409 "not Defender XDR permissions: $($bad -join ', ') -- nothing created") }
    return [pscustomobject]@{ ok = $true; status = 200; reason = 'creates exactly the listed permissions'; name = $name; actions = @($acts); row = $def[0] }
}

# ---- SUPPORT-FIX-API-1 enrolment by the UPDATER (PURE) -------------------------------------------------------------------
function Get-PimManagerSupportAppTag { 'InvardiaSupport' }
function Get-PimManagerSupportAppEntryName { 'Invardia Support (enrolled by the updater)' }

function Resolve-PimManagerSupportAppEnrolment {
    <#
      PURE. The updater's step (framework 12.30): -Found = the service principals in THIS tenant tagged InvardiaSupport
      (@{ appId; displayName }). Exactly one -> listed with role Support (idempotent; an earlier updater entry for another app
      is replaced). None -> info, nothing changes. More than one -> refused, nothing changes. The updater NEVER writes Admin or
      Reader and never changes an entry a PERSON listed (that app stays as the person listed it).
      -> @{ action = enrolled | already | none | refused | person-listed; apps; changed; lines }.
    #>
    param([AllowNull()][AllowEmptyCollection()][object]$Current, [object[]]$Found = @(), [string]$TenantId = '')
    $cur = @((ConvertTo-PimManagerApiAppList -Value @($Current)).apps)
    $f = @(@($Found) | Where-Object { $_ -and "$($_.appId)".Trim() } | Sort-Object { "$($_.appId)" } -Unique)
    $mk = { param($a, $apps, $ch, $l) [pscustomobject]@{ action = $a; apps = @($apps); changed = [bool]$ch; lines = @($l) } }
    # single-tenant per customer: an application registered in ANOTHER tenant is never the support app of this one
    $foreign = @($f | Where-Object { "$TenantId".Trim() -and "$($_.appOwnerOrganizationId)".Trim() -and "$($_.appOwnerOrganizationId)".Trim().ToLowerInvariant() -ne "$TenantId".Trim().ToLowerInvariant() })
    if ($foreign.Count) { return (& $mk 'refused' $cur $false @("the tagged application $(@($foreign | ForEach-Object { $_.appId }) -join ', ') is registered in another tenant -- refused, none enrolled")) }
    if ($f.Count -eq 0) { return (& $mk 'none' $cur $false @("no service principal tagged '$(Get-PimManagerSupportAppTag)' in this tenant -- nothing enrolled (information)")) }
    if ($f.Count -gt 1) { return (& $mk 'refused' $cur $false @("$($f.Count) service principals are tagged '$(Get-PimManagerSupportAppTag)' ($(@($f | ForEach-Object { "$($_.appId) $($_.displayName)" }) -join '; ')) -- refused, none enrolled")) }
    $id = "$($f[0].appId)".Trim().ToLowerInvariant()
    if ($id -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return (& $mk 'refused' $cur $false @("the tagged service principal has no valid application id ('$id')")) }
    $name = Get-PimManagerSupportAppEntryName
    $mine = @($cur | Where-Object { $_.appId -eq $id })[0]
    if ($mine -and $mine.role -ne 'Support') { return (& $mk 'person-listed' $cur $false @("$id is listed by a person with role $($mine.role) -- left as it is")) }
    if ($mine -and $mine.role -eq 'Support' -and @($cur | Where-Object { $_.role -eq 'Support' -and $_.name -eq $name -and $_.appId -ne $id }).Count -eq 0) {
        return (& $mk 'already' $cur $false @("$id is enrolled with role Support"))
    }
    $new = @($cur | Where-Object { -not ($_.role -eq 'Support' -and $_.name -eq $name) -and $_.appId -ne $id })
    $new += [ordered]@{ appId = $id; role = 'Support'; name = $name }
    $out = @((ConvertTo-PimManagerApiAppList -Value @($new)).apps)
    return (& $mk 'enrolled' $out $true @("$id ($($f[0].displayName)) enrolled with role Support"))
}

function Invoke-PimManagerSupportAppEnrolment {
    <#
      The updater's write (framework 12.30): read the list, decide (Resolve-PimManagerSupportAppEnrolment), write with
      compare-and-set, READ BACK. The second-SuperAdmin approval a person-added application needs is skipped here on purpose:
      this is the product's own step, for the one tag-discovered app, with the narrow Support role only. Never throws.
      -Graph { param($path) <GET result> }. -> @{ action; ok; lines }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Graph, [string]$TenantId = '')
    $lines = New-Object System.Collections.Generic.List[string]
    try {
        $tag = Get-PimManagerSupportAppTag
        $r = & $Graph "/servicePrincipals?`$filter=tags/any(t:t eq '$tag')&`$select=id,appId,displayName,tags,appOwnerOrganizationId"
        $found = @(@($r.value) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ appId = "$($_.appId)"; displayName = "$($_.displayName)"; appOwnerOrganizationId = "$($_.appOwnerOrganizationId)" } })
        $st = Get-PimManagerApiAppState -ConnectionString $ConnectionString
        $d = Resolve-PimManagerSupportAppEnrolment -Current $st.apps -Found $found -TenantId $TenantId
        foreach ($l in $d.lines) { $lines.Add($l) }
        if (-not $d.changed) { return [pscustomobject]@{ action = $d.action; ok = ($d.action -ne 'refused'); lines = @($lines.ToArray()) } }
        foreach ($a in @($d.apps)) { if ("$($a.role)" -eq 'Admin' -and -not @($st.apps | Where-Object { $_.appId -eq $a.appId -and $_.role -eq 'Admin' }).Count) { throw 'refused: the updater never writes role Admin' } }
        $json = ConvertTo-Json -InputObject ([ordered]@{ apps = @($d.apps) }) -Depth 5 -Compress
        $n = Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimManagerApiAppSettingName) -NewValueJson $json -ExpectedValueJson $st.raw
        if ([int]$n -ne 1) { $lines.Add('the list changed while it was being written -- the next update tries again'); return [pscustomobject]@{ action = 'conflict'; ok = $false; lines = @($lines.ToArray()) } }
        $back = Get-PimManagerApiAppState -ConnectionString $ConnectionString
        $okBack = ($back.hash -eq (Get-PimManagerApiAppListHash -Apps @($d.apps)))
        $lines.Add($(if ($okBack) { 'read back: the list holds the Support entry' } else { 'read back FAILED: the list does not match what was written' }))
        return [pscustomobject]@{ action = $d.action; ok = $okBack; lines = @($lines.ToArray()) }
    } catch {
        $lines.Add("support app enrolment not done: $($_.Exception.Message)")
        return [pscustomobject]@{ action = 'failed'; ok = $false; lines = @($lines.ToArray()) }
    }
}

# ---- framework 12.31 rules 2 / 4 / 5: the API app's hardening, READ BACK by the updater (never granted by it) -----------
function Get-PimManagerApiHardeningSettingName { 'ManagerApiHardening' }

function Resolve-PimManagerApiHardeningState {
    <#
      PURE. From the API application (Graph: optionalClaims), its service principal (appRoleAssignmentRequired, appRoles, id)
      and the support app's role assignments -> @{ idtypConfigured; assignmentRequired; supportRoleAssigned; steps (setup
      steps to do); info (information lines); record }. The updater WRITES nothing in Entra ID.
    #>
    param([AllowNull()][object]$Application, [AllowNull()][object]$ServicePrincipal, [object[]]$SupportAssignments = @(), [bool]$SupportFound = $false,
          [string]$RoleValue = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$RoleValue".Trim()) { $RoleValue = Get-PimManagerApiAppRoleValue }
    $idtyp = $false
    if ($Application -and $Application.optionalClaims -and $Application.optionalClaims.accessToken) {
        $idtyp = [bool](@(@($Application.optionalClaims.accessToken) | Where-Object { $_ -and "$($_.name)" -eq 'idtyp' }).Count)
    }
    $req = [bool]($ServicePrincipal -and $ServicePrincipal.appRoleAssignmentRequired -eq $true)
    $roleId = ''
    if ($ServicePrincipal) { $roleId = "$((@(@($ServicePrincipal.appRoles) | Where-Object { $_ -and "$($_.value)" -eq $RoleValue }) | Select-Object -First 1).id)" }
    $sup = [bool]($SupportFound -and $roleId -and $ServicePrincipal -and @(@($SupportAssignments) | Where-Object { $_ -and "$($_.resourceId)" -eq "$($ServicePrincipal.id)" -and "$($_.appRoleId)" -eq $roleId }).Count)
    # owner 2026-11-16 "Strict everywhere at once": a missing idtyp claim is a SETUP STEP (scripts are refused until it is
    # done). Assignment required (rule 5) is DEFERRED ("Skip that rule for now": one app registration for sign-in and API) --
    # read and recorded, never a step. Support "On by default": the support app's role not assigned yet = a SETUP STEP.
    $steps = New-Object System.Collections.Generic.List[string]
    $info = New-Object System.Collections.Generic.List[string]
    if (-not $idtyp) { $steps.Add('API applications: run Set-PimManagerApiAuth.ps1 -Apply (the idtyp claim is missing on the API application -- application calls are refused until then)') }
    if ($SupportFound -and -not $sup) { $steps.Add('Invardia support fixes: run Set-PimManagerApiAuth.ps1 -SupportApp once') }
    elseif ($sup) { $info.Add('Invardia support fixes: enabled') }
    $rec = [ordered]@{ idtypConfigured = $idtyp; assignmentRequired = $req; supportRoleAssigned = $sup; supportFound = [bool]$SupportFound; checkedUtc = $NowUtc.ToUniversalTime().ToString('o') }
    return [pscustomobject]@{ idtypConfigured = $idtyp; assignmentRequired = $req; supportRoleAssigned = $sup; steps = @($steps.ToArray()); info = @($info.ToArray()); record = $rec }
}

function Invoke-PimManagerApiHardeningCheck {
    <#
      The updater's step (framework 12.30 + 12.31): enrol the tag-discovered support app in PIM's OWN list (role Support), then
      READ the API application + service principal + the support app's role assignments and store the result
      (pim.Settings ManagerApiHardening; the Manager requires idtyp once idtypConfigured is true). GET only in Entra ID --
      never an app-role assignment, never a manifest write. Never throws. -> @{ lines; record; enrolment }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Graph, [string]$TenantId = '', [string]$ApiAppId = '')
    $lines = New-Object System.Collections.Generic.List[string]
    $en = Invoke-PimManagerSupportAppEnrolment -ConnectionString $ConnectionString -Graph $Graph -TenantId $TenantId
    foreach ($l in @($en.lines)) { $lines.Add("support app: $l") }
    $rec = $null
    try {
        $id = "$ApiAppId".Trim().ToLowerInvariant()
        if ($id -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $lines.Add('API hardening not read: the API application id is not known (PIM_API_APP_AUDIENCE not set -- application sign-in is not set up)'); return [pscustomobject]@{ lines = @($lines.ToArray()); record = $null; enrolment = $en } }
        $app = @((& $Graph "/applications?`$filter=appId eq '$id'&`$select=id,appId,optionalClaims").value)[0]
        $sp = @((& $Graph "/servicePrincipals?`$filter=appId eq '$id'&`$select=id,appId,appRoleAssignmentRequired,appRoles").value)[0]
        $supFound = $false; $asg = @()
        $tag = Get-PimManagerSupportAppTag
        $sups = @((& $Graph "/servicePrincipals?`$filter=tags/any(t:t eq '$tag')&`$select=id,appId").value | Where-Object { $_ })
        if ($sups.Count -eq 1) { $supFound = $true; $asg = @((& $Graph "/servicePrincipals/$($sups[0].id)/appRoleAssignments").value) }
        $st = Resolve-PimManagerApiHardeningState -Application $app -ServicePrincipal $sp -SupportAssignments $asg -SupportFound $supFound
        foreach ($s in @($st.steps)) { $lines.Add("setup step: $s") }
        foreach ($s in @($st.info)) { $lines.Add($s) }
        if (-not @($st.steps).Count) { $lines.Add('API applications: the idtyp claim is in place') }
        $rec = $st.record
        if (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue) { Set-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimManagerApiHardeningSettingName) -ValueJson (ConvertTo-Json -InputObject $rec -Compress) }
    } catch { $lines.Add("API hardening not read: $($_.Exception.Message)") }
    return [pscustomobject]@{ lines = @($lines.ToArray()); record = $rec; enrolment = $en }
}

function Resolve-PimManagerAppRequest {
    <#
      PURE given its inputs. The whole decision for one request under /api/app/:
        1. the path is under the prefix (else ok=$false, handled=$false: not an application call at all);
        2. no application listed -> 403 (application sign-in is OFF; no token is looked at);
        3. the token (Resolve-PimManagerAppBearer) -> 401 / 403 / 503;
        4. the token's application is on the list -> else 403;
        5. the route is on the allow-list for the application's role -> else 403.
      -> @{ handled; ok; status; appId; name; role; path (the page route, /api/...); reason; audit (= a verified application
         was involved, so the outcome belongs in the audit trail); warning (accepted, but the token carries a nonce claim) }.
    #>
    param([string]$Method = '', [string]$Path = '', [string]$Authorization = '', [AllowNull()][object]$Apps, [AllowNull()][object]$Jwks,
          [string[]]$ExpectedIssuers = @(), [string[]]$ExpectedAudiences = @(), [datetime]$NowUtc = ([datetime]::UtcNow),
          [string]$ExpectedTenantId = '', [switch]$RequireIdtyp)
    $pre = Get-PimManagerApiAppPrefix
    $res = { param($h, $ok, $s, $why, $a = '', $n = '', $r = '', $p = '', $au = $false, $set = $false, $kind = '', $tier = 0, $warn = '') [pscustomobject]@{ handled = $h; ok = $ok; status = $s; appId = $a; name = $n; role = $r; path = $p; reason = $why; audit = [bool]$au; settings = [bool]$set; kind = "$kind"; tier = [int]$tier; warning = "$warn" } }
    $raw = "$Path"
    if (-not ($raw -eq $pre -or $raw.StartsWith("$pre/", [System.StringComparison]::Ordinal))) { return (& $res $false $false 0 'not an application route') }
    $rest = $raw.Substring($pre.Length)
    $page = '/api' + $rest
    $list = @((ConvertTo-PimManagerApiAppList -Value $Apps).apps)
    if ($list.Count -eq 0) { return (& $res $true $false 403 'no application is allowed to use the API (none listed)') }
    $b = Resolve-PimManagerAppBearer -Authorization $Authorization -Jwks $Jwks -ExpectedIssuers $ExpectedIssuers -ExpectedAudiences $ExpectedAudiences -NowUtc $NowUtc -ExpectedTenantId $ExpectedTenantId -RequireIdtyp:$RequireIdtyp
    if (-not $b.ok) { return (& $res $true $false ([int]$b.status) "$($b.reason)" "$($b.appId)" '' '' $page ([bool]"$($b.appId)")) }
    $hit = @($list | Where-Object { $_.appId -eq "$($b.appId)" })[0]
    if (-not $hit) { return (& $res $true $false 403 'the application is not on the list of allowed applications' "$($b.appId)" '' '' $page $true) }
    $rt = Test-PimManagerAppRouteAllowed -Method $Method -Path $page -Role "$($hit.role)"
    if (-not $rt.allowed) { return (& $res $true $false 403 "$($rt.reason)" "$($hit.appId)" "$($hit.name)" "$($hit.role)" $page $true) }
    return (& $res $true $true 200 'allowed' "$($hit.appId)" "$($hit.name)" "$($hit.role)" $page $true ([bool]$rt.settings) "$($rt.kind)" ([int]$rt.tier) "$($b.warning)")
}

# ---- store adapter (compare-and-set over pim.Settings) -----------------------------------------------------------------
function Assert-PimManagerApiAppStore {
    foreach ($c in @('Get-PimSqlSettingRaw', 'Set-PimSqlSettingIfUnchanged')) {
        if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { throw "the API application store is unavailable: $c is not loaded (kept in SQL only)" }
    }
}

function Get-PimManagerApiAppState {
    # The saved list + its hash + the raw row (the compare-and-set token). THROWS when unreadable -- an unreadable list
    # is never "empty, so nothing changed".
    param([Parameter(Mandatory)][string]$ConnectionString)
    Assert-PimManagerApiAppStore
    $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimManagerApiAppSettingName)
    $l = ConvertTo-PimManagerApiAppList -Value $raw
    if (-not $l.ok) { throw 'the saved API application list cannot be read' }
    return [pscustomobject]@{ raw = $raw; apps = @($l.apps); hash = (Get-PimManagerApiAppListHash -Apps @($l.apps)) }
}

function Get-PimManagerApiAppChangeRaw {
    param([Parameter(Mandatory)][string]$ConnectionString)
    Assert-PimManagerApiAppStore
    $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name (Get-PimManagerApiAppChangeSettingName)
    return [pscustomobject]@{ raw = $raw; request = (ConvertTo-PimManagerApiAppChangeRecord -Value $raw) }
}

function Save-PimManagerApiAppChange {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object]$Request, [AllowNull()][string]$ExpectedRaw)
    $n = Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimManagerApiAppChangeSettingName) -NewValueJson (ConvertTo-PimManagerApiAppChangeJson -Request $Request) -ExpectedValueJson $ExpectedRaw
    return ([int]$n -eq 1)
}

function Set-PimManagerApiAppChangeNotice {
    # The same note as Set-PimBreakGlassChangeNotice, for the list of API applications. $true = noted. THROWS on a store failure.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, [string]$NoticeId = '', [string]$NoticeNote = '')
    $rec = Get-PimManagerApiAppChangeRaw -ConnectionString $ConnectionString
    if ($null -eq $rec.request -or "$($rec.request.id)" -ne "$RequestId" -or "$($rec.request.status)" -ne 'applied') { return $false }
    $rec.request.noticeId = "$NoticeId".Trim(); $rec.request.noticeNote = "$NoticeNote".Trim()
    return [bool](Save-PimManagerApiAppChange -ConnectionString $ConnectionString -Request $rec.request -ExpectedRaw $rec.raw)
}

function New-PimManagerApiAppChangeRequest {
    # MAKER. Raise a pending request against the list saved NOW (-BaseHash = the list the maker's screen showed). THROWS on a
    # store failure. Nothing is written unless ok.
    param([Parameter(Mandatory)][string]$ConnectionString, [AllowNull()][AllowEmptyCollection()][object]$Proposed, [Parameter(Mandatory)][string]$Maker,
          [string]$Justification = '', [string]$BaseHash = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $st = Get-PimManagerApiAppState -ConnectionString $ConnectionString
    if ("$BaseHash".Trim() -and "$BaseHash".Trim().ToLowerInvariant() -ne $st.hash) {
        return [pscustomobject]@{ ok = $false; code = 'base-changed'; reason = 'the list changed since you loaded it -- reload and make your change again'; request = $null; expiredPrevious = $null }
    }
    $rec = Get-PimManagerApiAppChangeRaw -ConnectionString $ConnectionString
    $res = Resolve-PimManagerApiAppChangeCreate -Existing $rec.request -Current $st.apps -Proposed $Proposed -Maker $Maker -Justification $Justification -NowUtc $NowUtc
    if (-not $res.ok) { return $res }
    if (-not (Save-PimManagerApiAppChange -ConnectionString $ConnectionString -Request $res.request -ExpectedRaw $rec.raw)) {
        return [pscustomobject]@{ ok = $false; code = 'conflict'; reason = 'another change request was raised at the same moment -- reload'; request = $null; expiredPrevious = $null }
    }
    return $res
}

function Close-PimManagerApiAppChangeRequest {
    # REJECT (another SuperAdmin) or CANCEL (the maker). THROWS on a store failure.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][string]$Actor,
          [Parameter(Mandatory)][ValidateSet('reject', 'cancel')][string]$Decision, [string]$Note = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $rec = Get-PimManagerApiAppChangeRaw -ConnectionString $ConnectionString
    $res = Resolve-PimManagerApiAppChangeDecision -Request $rec.request -RequestId $RequestId -Actor $Actor -Decision $Decision -Note $Note -NowUtc $NowUtc
    if ($res.ok -or $res.code -eq 'expired') {
        if (-not (Save-PimManagerApiAppChange -ConnectionString $ConnectionString -Request $res.request -ExpectedRaw $rec.raw)) {
            return [pscustomobject]@{ ok = $false; code = 'conflict'; reason = 'the request changed while this was being recorded -- reload'; request = $rec.request }
        }
    }
    return $res
}

function Invoke-PimManagerApiAppChangeApproval {
    <#
      CHECKER. Decide (not the maker unless -AllowSelfApprove, not expired, not stale), CLAIM the request (compare-and-set),
      write the list (compare-and-set against the snapshot row), READ BACK, close as applied | stale | failed.
      -> @{ ok; code; reason; request; apps (read back) }. THROWS only when the store cannot be read at all.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][string]$Checker,
          [string]$Note = '', [datetime]$NowUtc = [datetime]::UtcNow, [switch]$AllowSelfApprove)
    $mk = { param($ok, $code, $reason, $req, $apps) [pscustomobject]@{ ok = [bool]$ok; code = $code; reason = $reason; request = $req; apps = @($apps) } }
    $st = Get-PimManagerApiAppState -ConnectionString $ConnectionString
    $rec = Get-PimManagerApiAppChangeRaw -ConnectionString $ConnectionString
    $dec = Resolve-PimManagerApiAppChangeDecision -Request $rec.request -RequestId $RequestId -Actor $Checker -Decision approve -CurrentHash $st.hash -Note $Note -NowUtc $NowUtc -AllowSelfApprove:$AllowSelfApprove
    if (-not $dec.ok) {
        if ($dec.code -in @('stale', 'expired')) { [void](Save-PimManagerApiAppChange -ConnectionString $ConnectionString -Request $dec.request -ExpectedRaw $rec.raw) }
        return (& $mk $false $dec.code $dec.reason $dec.request $st.apps)
    }
    $claim = ConvertTo-PimManagerApiAppChangeJson -Request $dec.request
    if (-not (Save-PimManagerApiAppChange -ConnectionString $ConnectionString -Request $dec.request -ExpectedRaw $rec.raw)) {
        return (& $mk $false 'conflict' 'the request changed while it was being approved -- reload' $rec.request $st.apps)
    }
    $final = ConvertTo-PimManagerApiAppChangeRecord -Value $dec.request
    $final.closedBy = "$Checker"; $final.closedUtc = $NowUtc.ToUniversalTime().ToString('o')
    $code = 'applied'; $reason = 'applied -- the Manager uses the new list within a minute'; $back = @($st.apps)
    try {
        $json = ConvertTo-Json -InputObject ([ordered]@{ apps = @($final.proposed) }) -Depth 5 -Compress
        $n = Set-PimSqlSettingIfUnchanged -ConnectionString $ConnectionString -Name (Get-PimManagerApiAppSettingName) -NewValueJson $json -ExpectedValueJson $st.raw
        if ([int]$n -ne 1) { $code = 'stale'; $reason = 'the list changed since the request was made -- raise a new request' }
        else {
            $st2 = Get-PimManagerApiAppState -ConnectionString $ConnectionString
            $back = @($st2.apps)
            if ($st2.hash -ne (Get-PimManagerApiAppListHash -Apps @($final.proposed))) { $code = 'failed'; $reason = 'the list was written but the read-back does not match the approved list' }
        }
    } catch { $code = 'failed'; $reason = "the list was NOT changed: $($_.Exception.Message)" }
    $final.status = $code
    if ($code -ne 'applied') { $final.closeNote = $reason }
    [void](Save-PimManagerApiAppChange -ConnectionString $ConnectionString -Request $final -ExpectedRaw $claim)
    return (& $mk ($code -eq 'applied') $code $reason $final $back)
}
