<#
.SYNOPSIS
  §95.2 -- the LICENCE REQUEST CLIENT (job 'licence-request'): PIM asks Invardia for its licence and installs the signed
  file itself. Contract: Invardia's LICENCE-REQUESTS.md (2026-10-04).

.DESCRIPTION
  KNOCK  when no Pro licence is valid for this tenant, or the installed one ends within 30 days:
           POST <base>/api/licence-requests  { product; version; tenantId; installId; edition?; contactEmail?;
                                               currentLicenceId?; currentValidTo? }
           -> 202 { requestId; pullToken; status = Pending|Approved; pollAfterSeconds }
  PULL   on each run, no faster than pollAfterSeconds:
           POST <base>/api/licence-requests/pull   header X-Invardia-Pull-Token
           -> { status = Pending|Rejected|Approved; licence? = { fileName; sha256; contentBase64 } }
  VERIFY offline -- the SHA-256, the signature against the trusted signers, sku Pro, the REAL tenant in tenantIds, the
         dates -- then store it exactly as Set-PimLicense does. Nothing Invardia sends is trusted before that.

  SUPERSEDED (§100.39, framework §12.6b): Invardia re-issues a licence (§12.6a) and says so in the heartbeat response
         (`supersededBy: <licenceId>`, PIM-Uplink.ps1 stores it in pim.Settings 'LicenceSupersededBy' -- a plain string id).
         When that id differs from the installed licence's id the job KNOCKS with currentLicenceId even though the
         installed licence is valid and far from its end; Invardia auto-approves the successor and the normal pull
         delivers it -- verified offline exactly like any other delivery. The hint is cleared once the installed licence
         IS the successor, and after any install (a still-superseded licence is reported again by the next heartbeat, so
         a mismatching id can never loop the knock).

  🔒 The feature gate 'licence.autoRequest' is ON by default (owner decision 2026-10-05, PIM-FeatureCatalog.ps1) and
  switchable in Settings > Features.
  🔒 The tenant sent is the REAL one (Resolve-PimLicenseTenantId: the managed identity's own token; an SPN's configured
     tenant), never a value a customer can edit to fetch another tenant's licence.
  The pull token (it only fetches this install's licence; 30 days) is kept in pim.Settings 'LicenceRequestToken', a
  setting no API or page returns. State for the admin: pim.Settings 'LicenceRequestState'. A SuperAdmin's press on "Request a
  licence" (Settings > Licence) is pim.Settings 'LicenceRequestAsked': the next run of the job sends that one request, also
  on an install that never asks by itself.
#>
#Requires -Version 5.1

$script:PimLicenceRequestDefaultBase = 'https://invardia.com'
$script:PimLicenceRenewDays = 30

function Get-PimLicenceRequestDecision {
    <#
      PURE. What the job does this run: @{ action = none|knock|pull; reason; clearHint }.
        * gate off                                    -> none
        * a request is pending (state Pending + token) -> pull, unless now < nextPollUtc (then none, "waiting")
        * a Rejected state                            -> none (never re-requested by itself; the admin requests again)
        * §100.39: Invardia says the installed licence is superseded (-SupersededBy = a licence id that is NOT the
          installed licence's id) -> knock, even when the installed licence is valid for years
        * the licence is Pro for this tenant and ends later than 30 days from now -> none
        * otherwise (no licence, not Pro here, expired, grace, or ending within 30 days) -> knock
      clearHint = $true when -SupersededBy names the licence that IS installed (the successor arrived): the job clears it.
    #>
    param([bool]$Enabled, $License, [bool]$ProHere, $State, [bool]$HasToken, [datetime]$NowUtc, [string]$SupersededBy = '',
          [bool]$ProIntended = $true,
          # COMMUNITY-CLAIM-ON-YES: the user said yes to 'Connect this install to Invardia' (pim.Settings 'InvardiaConnect').
          # Only then does a Community install ask -- once, with edition 'community' (action 'community').
          [bool]$CommunityConnected = $false,
          # LICENCE-PRODUCT-SIGNED (3.1.92): the UPDATER's current-licence pull. It acts ONLY for a Pro install with an install
          # key (-HasKey: the proof of possession) whose held licence VERIFIED but names no product in its signed part
          # (ProductCheck 'noProduct' -- set only after the signature check, so it holds before AND after the flip). Then it
          # knocks with the held licence's id + SHA-256 + the key: Invardia answers 'current' or delivers the re-issue (the
          # superseded path, auto-approved). It NEVER asks for a missing / expired / other licence -- that is this job's own
          # rule above, untouched -- and a Rejected request stays rejected.
          [bool]$CurrentPull = $false, [bool]$HasKey = $false,
          # PRO-WITHOUT-LICENCE-WAITS: a SuperAdmin pressed "Request a licence" (pim.Settings 'LicenceRequestAsked'). One press =
          # one ask, exactly as a Pro install asks: it passes the "a Community install never asks" stop and an earlier refusal,
          # nothing else (a request that is waiting is still only pulled; a licence that is valid for long asks nothing).
          [bool]$Asked = $false)
    $NowUtc = $NowUtc.ToUniversalTime()   # .NET compares DateTimes WITHOUT their kind -- everything here is UTC
    $hint = "$SupersededBy".Trim()
    $curId = if ($License) { "$($License.LicenseId)".Trim() } else { '' }
    $clear = [bool]($hint -and $curId -and $hint -ieq $curId)
    if ($CurrentPull) {
        $cst = "$($State.status)"
        # 3.1.92 release review (data loss): the updater pulls ONLY a request it opened itself (state.origin 'current-pull').
        # A Pending request the licence request job opened (a renewal / upgrade / trial, no origin or origin 'licence-job')
        # is that job's: left alone -- no pull, no knock (a knock would replace its token), never its token cleared.
        if ($cst -eq 'Pending' -and $HasToken -and "$($State.origin)" -cne 'current-pull') {
            return @{ action = 'none'; reason = 'current licence: a licence request opened by the licence request job is pending -- left to that job'; clearHint = $clear }
        }
        if ($cst -eq 'Pending' -and $HasToken) {
            $cnext = $null; try { if ("$($State.nextPollUtc)") { $cnext = ([datetime]"$($State.nextPollUtc)").ToUniversalTime() } } catch { }
            if ($cnext -and $NowUtc.AddSeconds(60) -lt $cnext) { return @{ action = 'none'; reason = "current licence: a request is pending at Invardia (next check $($cnext.ToString('u')))"; clearHint = $clear } }
            return @{ action = 'pull'; reason = 'current licence: a request is pending at Invardia'; clearHint = $clear }
        }
        if (-not $ProIntended) { return @{ action = 'none'; reason = 'current licence: not a Pro install -- nothing asked'; clearHint = $clear } }
        if (-not $HasKey) { return @{ action = 'none'; reason = 'current licence: no install key (the proof of possession) -- nothing asked'; clearHint = $clear } }
        if (-not $License -or "$($License.Status)" -eq 'Missing') { return @{ action = 'none'; reason = 'current licence: no licence is held -- nothing asked (the licence request job asks for one)'; clearHint = $clear } }
        if ("$($License.ProductCheck)" -ne 'noProduct') {
            $why = switch ("$($License.ProductCheck)") { 'ok' { 'the held licence names its product in the signed part' } 'wrongProduct' { 'the held licence is for another product' } default { "the held licence did not verify ($($License.Reason))" } }
            return @{ action = 'none'; reason = "current licence: $why -- nothing asked"; clearHint = $clear }
        }
        if ($cst -eq 'Rejected') { return @{ action = 'none'; reason = "current licence: Invardia rejected the last request$(if ("$($State.reason)") { ": $($State.reason)" }) -- contact Invardia"; clearHint = $clear } }
        return @{ action = 'knock'; reason = 'current licence: the held licence names no product in its signed part -- asking Invardia for its current licence'; clearHint = $clear }
    }
    if (-not $Enabled) { return @{ action = 'none'; reason = "the licence request client is off (feature 'licence.autoRequest')"; clearHint = $clear } }
    $st = "$($State.status)"
    if ($st -eq 'Pending' -and $HasToken) {
        $next = $null; try { if ("$($State.nextPollUtc)") { $next = ([datetime]"$($State.nextPollUtc)").ToUniversalTime() } } catch { }
        # lab 2026-11-29 (finding k): the job runs every 30 min = Invardia's pollAfter, and nextPollUtc is stamped a few seconds
        # AFTER a run starts -- so the next run came 4 s "early", did nothing, and an approved licence waited another 30 min.
        # A poll is due within 60 s of its time.
        if ($next -and $NowUtc.AddSeconds(60) -lt $next) { return @{ action = 'none'; reason = "waiting for Invardia (next check $($next.ToString('u')))"; clearHint = $clear } }
        return @{ action = 'pull'; reason = 'a request is pending at Invardia'; clearHint = $clear }
    }
    # 2026-10-16 (owner via Invardia: "i chose community edt to a test environment" / "but get license req mail"): a COMMUNITY install
    # never asks for a Pro licence. Only an install meant to be Pro knocks -- one that holds a licence file (any status), an
    # Invardia install key, or a superseded-licence hint (-ProIntended, from Invoke-PimLicenceRequestCycle). A request that
    # is already pending is still pulled above, so an enrollment / trial in flight completes.
    # COMMUNITY-CLAIM-ON-YES (owner 2026-11-11): a Community install asks the SAME way as Pro (edition 'community'; Invardia
    # answers 200 { status: 'Community' }, no row, no mail) -- but ONLY when its user said yes to 'Connect this install to
    # Invardia' (owner rule: no / no answer = nothing that identifies the install is sent). Asked once: state 'Community' =
    # never again by itself; an answer that is not Community is asked again after 24 h at the earliest (no retry storm).
    if (-not $ProIntended -and -not $Asked) {
        # what a PERSON asked for on such an install and did not get stays as it is until a person asks again
        if ("$($State.origin)" -ceq 'person' -and $st -in 'Rejected', 'Expired', 'Error') { return @{ action = 'none'; reason = "the licence a person asked for was not delivered ($st) -- it is asked again only when a person presses Request a licence"; clearHint = $clear } }
        if (-not $CommunityConnected) { return @{ action = 'none'; reason = 'community edition: no licence is requested and nothing is sent (not connected to Invardia; a Pro install holds a licence file or an Invardia install key)'; clearHint = $clear } }
        if ($st -eq 'Community') { return @{ action = 'none'; reason = 'community edition: Invardia confirmed Community -- nothing more to ask'; clearHint = $clear } }
        if ($st -eq 'CommunityError') {
            $next = $null; try { if ("$($State.nextPollUtc)") { $next = ([datetime]"$($State.nextPollUtc)").ToUniversalTime() } } catch { }
            if ($next -and $NowUtc -lt $next) { return @{ action = 'none'; reason = "community edition: asked again after $($next.ToString('u'))"; clearHint = $clear } }
        }
        return @{ action = 'community'; reason = 'community edition, connected to Invardia: the licence ask with edition community'; clearHint = $clear }
    }
    # Invardia's contract (2026-10-04): a rejection is shown to the admin and NEVER re-requested automatically -- the
    # admin clears it (Settings > Licence: "request again", which removes LicenceRequestState) after talking to Invardia.
    # Checked BEFORE the superseded hint: a refused successor (e.g. the old licence was revoked) must not knock every 30 min.
    $rejected = @{ action = 'none'; reason = "Invardia rejected the licence request$(if ("$($State.reason)") { ": $($State.reason)" }) -- contact Invardia, then request again"; clearHint = $clear }
    if ($st -eq 'Rejected' -and $hint -and -not $clear -and -not $Asked) { return $rejected }
    # §100.39 / framework §12.6b: a re-issued licence reaches the install by itself -- Invardia auto-approves the successor
    # of a superseded currentLicenceId; the delivery is still verified offline (Test-PimLicenceDelivery).
    if ($hint -and $curId -and -not $clear) {
        return @{ action = 'knock'; reason = "Invardia re-issued the licence (superseded by $hint)"; clearHint = $false }
    }
    $validTo = $null; try { if ($License -and $License.ValidTo) { $validTo = ([datetime]$License.ValidTo).ToUniversalTime() } } catch { }
    if ($ProHere -and "$($License.Status)" -eq 'Valid' -and $validTo -and $validTo -gt $NowUtc.AddDays($script:PimLicenceRenewDays)) {
        return @{ action = 'none'; reason = "the licence is valid until $($validTo.ToString('yyyy-MM-dd'))"; clearHint = $clear }
    }
    if ($st -eq 'Rejected' -and -not $Asked) { return $rejected }
    $why = if (-not $License -or "$($License.Status)" -eq 'Missing') { 'no licence is installed' }
           elseif (-not $ProHere) { 'the installed licence is not a Pro licence for this tenant' }
           else { "the licence ends $($validTo.ToString('yyyy-MM-dd')) (within $($script:PimLicenceRenewDays) days)" }
    return @{ action = 'knock'; reason = $why; clearHint = $clear }
}

function Get-PimLicenceFileSha256 {
    <#
      PURE. Framework §12.11f CR8 B2 (PIM 100.148): the SHA-256 (64 lower-case hex) of the licence FILE this install holds --
      the UTF-8 bytes of the stored text, a leading BOM left out (the text was stored without it, Test-PimLicenceDelivery).
      '' when no licence text is held.
    #>
    param([AllowNull()][string]$LicenceText)
    $t = "$LicenceText".TrimStart([char]0xFEFF)
    if (-not $t.Trim()) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t)) | ForEach-Object { $_.ToString('x2') })) } finally { $sha.Dispose() }
}

function New-PimLicenceKnockHeaders {
    <#
      PURE. Framework §12.11f CR8 B2 (PIM 100.148): the knock's proof of possession in a header -- X-Invardia-Install-Key
      when this install has a usable key (Resolve-PimInvardiaInstallKey: 'inv-...'); no header otherwise.
      INV-S16: X-Invardia-Install-Id = this install's lasting id (Resolve-PimInvardiaInstallId) when it has one; no header
      otherwise (never a fresh id per call).
    #>
    param([AllowNull()][string]$InstallKey, [AllowNull()][string]$InstallId = '')
    $h = @{}
    $k = "$InstallKey".Trim()
    if ($k -match '^inv-[A-Za-z0-9_-]{20,100}$') { $h['X-Invardia-Install-Key'] = $k }
    return (Add-PimInvardiaInstallIdHeader -Headers $h -InstallId $InstallId)
}

# ---- INV-S16 (Invardia 2026-11-01) -- THE INSTALL'S OWN LASTING ID ------------------------------------------------------
# ONE id per install: pim.Settings 'InstallId' (SQL, so an update or a restart never replaces it; an environment import
# carries it). It is the id the licence knock has always sent in its body. It is created ONCE, by a component that may
# write the store (the licence-request and uplink jobs), and an existing value is KEPT -- never regenerated, never
# rewritten. Every call to Invardia that carries the install key sends it as X-Invardia-Install-Id, and the identified
# uplink reports carry it as InstallId; Invardia binds the key to it (a different id with the same key is refused).
# A component that cannot read the store sends NO header -- never a made-up id (a wrong id would lock the key).
# 🔒 Not the anonymous telemetry id (TelemetryInstallId): the two must stay apart. Never logged next to the install key.
function ConvertTo-PimInvardiaInstallId {
    <# PURE. A GUID (any case, trimmed) -> its lower-case 8-4-4-4-12 text; anything else -> ''. #>
    param([AllowNull()][object]$Value)
    if ($Value -isnot [string]) { return '' }
    $t = $Value.Trim().ToLowerInvariant()
    if ($t -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return $t }
    return ''
}

function Add-PimInvardiaInstallIdHeader {
    <# PURE. -Headers with X-Invardia-Install-Id added when -InstallId is a GUID (lower-case); unchanged otherwise. #>
    param([AllowNull()][hashtable]$Headers, [AllowNull()][string]$InstallId = '')
    $h = if ($Headers) { $Headers } else { @{} }
    $iid = ConvertTo-PimInvardiaInstallId "$InstallId"
    if ($iid) { $h['X-Invardia-Install-Id'] = $iid }
    return $h
}

function Add-PimSqlSettingIfAbsent {
    <#
      INV-S16: write a pim.Settings value ONLY when it holds none yet (no row, or NULL / empty / "" / null), in ONE statement
      (MERGE ... WITH (HOLDLOCK)), so two jobs creating the install's lasting id at once keep ONE of them. A value that is
      there is never touched. Returns $true when this call wrote it. THROWS on a store error. Needs PIM-SqlStore.ps1
      (Invoke-PimSqlNonQuery). Lives here, next to the one value it is for.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][object]$Value)
    $json = $Value | ConvertTo-Json -Depth 12 -Compress
    $n = Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql @"
MERGE pim.Settings WITH (HOLDLOCK) AS t USING (SELECT @n AS Name, @v AS V) AS s ON t.Name = s.Name
WHEN MATCHED AND (t.ValueJson IS NULL OR LTRIM(RTRIM(t.ValueJson)) IN (N'', N'""', N'null'))
    THEN UPDATE SET ValueJson=s.V, UpdatedUtc=SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, ValueJson, UpdatedUtc) VALUES (@n, @v, SYSUTCDATETIME());
"@ -Parameters @{ n = $Name; v = $json }
    return ([int]$n -gt 0)
}

function Resolve-PimInvardiaInstallId {
    <#
      This install's lasting id, lower-case, or '' when there is none to send. Seams: -GetSetting { param($Name) }, and --
      only for a component that may create it -- -CreateSetting { param($Name, $Value) } (an insert that never replaces a
      value: Add-PimSqlSettingIfAbsent) or -SetSetting { param($Name, $Value) }.
        * a stored value is KEPT: a GUID is returned lower-cased; anything else returns '' and is left as it is
        * none stored + a create seam: a new GUID is written ONCE, then READ BACK -- the value the store holds is returned
          (two components creating at once both send the one that was kept); a failed write / read back -> ''
        * none stored and no create seam (the Manager, the updater, the hybrid worker), or the store unreadable -> ''
    #>
    param([scriptblock]$GetSetting, [scriptblock]$SetSetting, [scriptblock]$CreateSetting)
    if (-not $GetSetting) { return '' }
    $v = $null
    try { $v = & $GetSetting 'InstallId' } catch { return '' }
    if ($null -ne $v -and "$v".Trim()) { return (ConvertTo-PimInvardiaInstallId $v) }
    if (-not $CreateSetting -and -not $SetSetting) { return '' }
    $new = [guid]::NewGuid().ToString('D').ToLowerInvariant()
    try { if ($CreateSetting) { [void](& $CreateSetting 'InstallId' $new) } else { [void](& $SetSetting 'InstallId' $new) } } catch { return '' }
    $back = $null
    try { $back = & $GetSetting 'InstallId' } catch { return '' }
    return (ConvertTo-PimInvardiaInstallId $back)
}

function New-PimLicenceKnockBody {
    <#
      PURE. The knock request body (contract field names). Empty optional fields are left out.
      CR8 B2 (PIM 100.148): currentLicenceSha256 = the SHA-256 of the licence file held (Get-PimLicenceFileSha256), sent
      whenever a licence is held -- Invardia auto-approves a renewal / re-issue only with a proof of possession (this, a
      licence id it issued, or the install key header).
    #>
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$InstallId,
          [string]$Edition = '', [string]$ContactEmail = '', [string]$CurrentLicenceId = '', $CurrentValidTo, [string]$CurrentLicenceSha256 = '')
    $b = [ordered]@{ product = 'pim-manager'; version = $Version; tenantId = "$TenantId".ToLowerInvariant(); installId = $InstallId }
    if ("$Edition".Trim()) { $b['edition'] = "$Edition".Trim() }
    if ("$ContactEmail".Trim()) { $b['contactEmail'] = "$ContactEmail".Trim() }
    if ("$CurrentLicenceId".Trim()) { $b['currentLicenceId'] = "$CurrentLicenceId".Trim() }
    $hs = "$CurrentLicenceSha256".Trim().ToLowerInvariant()
    if ($hs -match '^[0-9a-f]{64}$') { $b['currentLicenceSha256'] = $hs }
    if ($CurrentValidTo) { try { $b['currentValidTo'] = ([datetime]$CurrentValidTo).ToString('yyyy-MM-dd') } catch { } }
    return $b
}

function Test-PimLicenceDelivery {
    <#
      PURE (given the verifier). Is a delivered licence installable HERE? Returns @{ ok; reason; text }.
      SHA-256 of the decoded bytes must match; the file must verify (Get-PimLicense, the trusted signers); Pro; bound to
      THIS tenant (Test-PimLicenseTenantBinding); not expired. Never trusts Invardia's word for any of it.
    #>
    param([Parameter(Mandatory)]$Delivery, [Parameter(Mandatory)][string]$TenantId, [string]$PublicCertB64 = '')
    try { $bytes = [Convert]::FromBase64String("$($Delivery.contentBase64)") } catch { return @{ ok = $false; reason = 'the delivered licence is not base64' } }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
    if ("$($Delivery.sha256)".Trim().ToLowerInvariant() -ne $h) { return @{ ok = $false; reason = 'the delivered licence does not match its SHA-256 -- refused' } }
    $text = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
    $lic = if ($PublicCertB64) { Get-PimLicense -LicenseText $text -PublicCertB64 $PublicCertB64 } else { Get-PimLicense -LicenseText $text }
    if ("$($lic.Status)" -notin 'Valid', 'Grace') { return @{ ok = $false; reason = "the delivered licence is $($lic.Status): $($lic.Reason)" } }
    if ("$($lic.Sku)" -notmatch '^(?i)pro(-.+)?$') { return @{ ok = $false; reason = "the delivered licence is a '$($lic.Sku)' licence, not Pro" } }
    $bind = Test-PimLicenseTenantBinding -License $lic -TenantId $TenantId
    if (-not $bind.ok) { return @{ ok = $false; reason = "the delivered licence: $($bind.reason)" } }
    return @{ ok = $true; reason = ''; text = $text; licence = $lic }
}

# LICENCE-PRODUCT-SIGNED (Invardia 2026-12-12, condition 3): the exact audit text of a stored format-only re-issue.
$script:PimLicenceReissueAuditText = 'format-only re-issue (product added)'

function Compare-PimLicenceReissueTerms {
    <#
      PURE. LICENCE-PRODUCT-SIGNED, Invardia's condition 2 (2026-12-12) for the updater's format-only re-issue: the delivered
      licence is accepted ONLY when every term of the SIGNED payload is unchanged against the held licence -- tenant(s),
      edition (sku), features, caps (limits), validFrom / validTo (expiry), graceDays, customer, and ANY other field the
      payload carries -- and the only difference is the added `product` (and the issuer's new `licenseId`). Both documents
      must already have been signature-verified by the caller (Get-PimLicense / Test-PimLicenceDelivery); this reads their
      payloadB64 only. A string array is compared as a set (order, and the case of a tenant id, are not terms); everything
      else exactly. Returns @{ ok; changed = @(<field>...); reason }.
    #>
    param([AllowNull()][string]$HeldText, [AllowNull()][string]$NewText)
    $read = { param($t)
        try { $d = "$t".TrimStart([char]0xFEFF) | ConvertFrom-Json; [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("$($d.payloadB64)")) | ConvertFrom-Json } catch { $null } }
    $h = & $read $HeldText; $n = & $read $NewText
    if (-not $h -or -not $n) { return @{ ok = $false; changed = @(); reason = 'the held or the delivered licence could not be read for the terms check' } }
    $norm = { param($name, $v)
        if ($null -eq $v) { return 'null' }
        if ($v -is [System.Array]) {
            $items = @($v | ForEach-Object { if ($_ -is [string]) { $(if ($name -eq 'tenantids') { $_.Trim().ToLowerInvariant() } else { $_.Trim() }) } else { ConvertTo-Json -InputObject $_ -Depth 8 -Compress } } | Sort-Object -CaseSensitive)
            return (ConvertTo-Json -InputObject @($items) -Depth 8 -Compress)
        }
        return (ConvertTo-Json -InputObject $v -Depth 8 -Compress) }
    $names = @(@($h.PSObject.Properties.Name) + @($n.PSObject.Properties.Name) | Where-Object { $_ -notin @('product', 'licenseId') } | Sort-Object -Unique)
    $changed = @()
    foreach ($k in $names) {
        $hv = if ($h.PSObject.Properties.Name -contains $k) { & $norm $k.ToLowerInvariant() $h.$k } else { '<absent>' }
        $nv = if ($n.PSObject.Properties.Name -contains $k) { & $norm $k.ToLowerInvariant() $n.$k } else { '<absent>' }
        if ($hv -cne $nv) { $changed += $k }
    }
    if ($changed.Count) { return @{ ok = $false; changed = $changed; reason = "the re-issue changes the licence terms ($($changed -join ', ')) -- only the product may be added" } }
    return @{ ok = $true; changed = @(); reason = '' }
}

function Invoke-PimLicenceRequestCycle {
    <#
      One run of the job. Seams: -Http { param($Method, $Url, $Body, $Headers) -> @{ status; body } }, -GetSetting / -SetSetting
      (pim.Settings), -StoreLicence { param($Text) } (Set-PimLicense's store path). Returns @{ action; ok; state; message }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting,
          [Parameter(Mandatory)][scriptblock]$StoreLicence, [Parameter(Mandatory)][string]$Version, [string]$TenantId = '',
          [bool]$Enabled = $false, [datetime]$NowUtc = [datetime]::UtcNow, [string]$BaseUrl = '', [string]$PublicCertB64 = '',
          # INV-S16: { param($Name, $Value) } an insert that never replaces a value (Add-PimSqlSettingIfAbsent); $null = -SetSetting
          [scriptblock]$CreateSetting = $null,
          # UPDATE-RETRY-AFTER-1 (framework scope 2026-12-04: the licence knock and its pull too): a 503 / 429 waits Retry-After
          # (30 s when missing), 3 attempts, > 120 s = given up for this run (Invoke-PimInvardiaRetry, PIM-InvardiaUpdate.ps1;
          # when that library is not loaded the call is made once, as before). -Sleep { param($Seconds) } is the test seam.
          [bool]$Retry = $true, [scriptblock]$Sleep,
          # LICENCE-PRODUCT-SIGNED (3.1.92): the updater's current-licence pull (Get-PimLicenceRequestDecision -CurrentPull).
          # The same knock / pull / offline verify as the job; in addition a delivery that names no product in its signed part
          # is never stored, and -StoreLicence is Set-PimLicense's verify -> store path (a refusal there stores nothing).
          [switch]$CurrentPull,
          # Invardia's condition 3: { param($Record) } writes ONE audit row for a stored format-only re-issue (After.reason =
          # exactly 'format-only re-issue (product added)'). Condition 4: this path sends NO mail -- there is no mail seam.
          [scriptblock]$Audit)
    $NowUtc = $NowUtc.ToUniversalTime()
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".TrimEnd('/') } else { $script:PimLicenceRequestDefaultBase }
    $__licCall = {
        param($m, $u, $b, $hd)
        $one = { try { & $Http $m $u $b $hd } catch { @{ status = 0; body = $null; error = $_.Exception.Message } } }
        # review of 3.1.82, lupd round 3: the answer carries 'busy' = this call met a 503 / 429 (Invoke-PimInvardiaRetry's
        # verdict) -- so a 503 followed by NO answer is still busy, and the caller sets no 24 h pause on it
        $a = $null; $bz = $false
        if (Get-Command Invoke-PimInvardiaRetry -ErrorAction SilentlyContinue) { $rr = Invoke-PimInvardiaRetry -Retry $Retry -Sleep $Sleep -What 'the licence request' -Call $one; $a = $rr.answer; $bz = [bool]$rr.busy }
        else { $a = & $one; $bz = ("$(if ($null -ne $a) { $a.status })" -in '503', '429') }
        if ($a -is [System.Collections.IDictionary]) { $a['busy'] = $bz } elseif ($null -ne $a) { try { $a | Add-Member -NotePropertyName busy -NotePropertyValue $bz -Force } catch { } }
        $a
    }
    $tid = Resolve-PimLicenseTenantId -TenantId $TenantId
    $state = & $GetSetting 'LicenceRequestState'
    $token = "$(& $GetSetting 'LicenceRequestToken')".Trim()
    $lic = if ($PublicCertB64 -or $CurrentPull) { $null } else { try { Get-PimLicense -Refresh } catch { $null } }
    # the updater has no Get-PimSetting: its current-licence pull verifies the held text read through -GetSetting (uncached)
    if ($CurrentPull -and -not $PublicCertB64) {
        $ct = $null; try { $ct = & $GetSetting 'License' } catch { $ct = $null }
        $ctx = if ($null -eq $ct) { '' } elseif ($ct -is [string]) { $ct } else { ConvertTo-Json -InputObject $ct -Depth 6 -Compress }
        if ("$ctx".Trim()) { try { $lic = Get-PimLicense -LicenseText "$ctx" } catch { $lic = $null } }
    }
    if ($PublicCertB64) { $t = & $GetSetting 'License'; if ($t) { $lic = Get-PimLicense -LicenseText "$t" -PublicCertB64 $PublicCertB64 } }
    $proHere = [bool]($lic -and (Test-PimLicenseIsProForTenant -License $lic -TenantId $tid).pro)
    # §100.39: the superseded hint the heartbeat stored (PIM-Uplink.ps1). A plain string id; anything else is ignored.
    $hint = ''; try { $hv = & $GetSetting 'LicenceSupersededBy'; if ($hv -is [string]) { $hint = $hv.Trim() } } catch { $hint = '' }
    # 2026-10-16: is this install meant to be Pro? A stored licence file (any status), an Invardia install key, or a superseded
    # hint. A Community install has none of them and never knocks (Get-PimLicenceRequestDecision -ProIntended).
    $hasLicFile = $false; try { $lt0 = & $GetSetting 'License'; $hasLicFile = [bool]("$lt0".Trim()) } catch { $hasLicFile = $false }
    $hasKey = $false; if (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue) { try { $hasKey = [bool](Resolve-PimInvardiaInstallKey -GetSetting $GetSetting) } catch { $hasKey = $false } }
    # INSTALL-1 GAP (2026-11-02): ...or the edition the install was deployed as (pim.Settings 'InstallEdition', written by
    # Install-PimManager for -Edition Trial / Pro). A fresh trial / Pro install holds none of the three above, yet must knock on
    # its first tick (Invardia auto-approves a tenant on the 60-day trial). Community writes none -> never knocks. The knock
    # body is unchanged: no edition field (Invardia accepts only its paid edition ids there; a trial is known by its licence).
    $instEd = ''; try { $ie = & $GetSetting 'InstallEdition'; if ($ie -is [string]) { $instEd = $ie.Trim().ToLowerInvariant() } } catch { $instEd = '' }
    # COMMUNITY-CLAIM-ON-YES: a key a COMMUNITY install claimed on its user's yes (a choice is recorded) is not a Pro sign --
    # that install asks with edition 'community'. A key with NO choice recorded is a Pro install's, exactly as before.
    $ccChoice = ''; if (Get-Command Get-PimCommunityConnectChoice -ErrorAction SilentlyContinue) { $ccChoice = Get-PimCommunityConnectChoice -GetSetting $GetSetting }
    $proIntended = [bool]($hasLicFile -or ($hasKey -and -not $ccChoice) -or $hint -or ($instEd -in @('trial', 'pro')))
    # PRO-WITHOUT-LICENCE-WAITS: a person's press, good for ONE ask. Taken away before anything is sent, so a run that dies never
    # sends it twice; one older than a day (the job was off or down) is dropped, not sent days later.
    $asked = $false; $askRec = $null; if (-not $CurrentPull) { try { $askRec = & $GetSetting 'LicenceRequestAsked' } catch { $askRec = $null } }
    if ($askRec) { $asked = Test-PimLicenceAskFresh -Ask $askRec -NowUtc $NowUtc; & $SetSetting 'LicenceRequestAsked' '' }
    $again = if (-not $proIntended -and ($asked -or ($state -and "$($state.origin)" -ceq 'person'))) { ' -- press Request a licence to ask again' } else { '' }
    $d = Get-PimLicenceRequestDecision -Asked $asked -Enabled $Enabled -License $lic -ProHere $proHere -State $state -HasToken ([bool]$token) -NowUtc $NowUtc -SupersededBy $hint -ProIntended $proIntended `
            -CommunityConnected ($ccChoice -eq 'yes') -CurrentPull ([bool]$CurrentPull) -HasKey $hasKey
    if ($d.clearHint) { & $SetSetting 'LicenceSupersededBy' ''; $hint = '' }   # the successor IS installed
    $save = { param($Status, $Msg, $Extra) $o = [ordered]@{ status = $Status; message = $Msg; updatedUtc = $NowUtc.ToString('o') }
              if ($state) { foreach ($k in 'requestId', 'requestedUtc', 'nextPollUtc', 'origin') { if ($state.PSObject.Properties[$k] -and -not ($Extra -and $Extra.Contains($k))) { $o[$k] = $state.$k } } }
              if ($Extra) { foreach ($k in $Extra.Keys) { $o[$k] = $Extra[$k] } }
              & $SetSetting 'LicenceRequestState' ([pscustomobject]$o); [pscustomobject]$o }
    if ($d.action -eq 'none') { return @{ action = 'none'; ok = $true; state = $state; message = $d.reason } }
    if (-not $tid -and $asked) { $state = & $save 'Error' "this environment's tenant is not known, so no request was sent$again" ([ordered]@{ origin = 'person' }) }
    if (-not $tid) { return @{ action = $d.action; ok = $false; state = $state; message = "this environment's tenant is not known -- no request is sent" } }

    if ($d.action -eq 'community') {
        # The SAME call as Pro (POST /api/licence-requests), edition 'community'. 200 { status: 'Community' } = Community: no
        # token, no pull, no error. Anything else = 'CommunityError', asked again after 24 h -- never every 30 minutes.
        $cId = Resolve-PimInvardiaInstallId -GetSetting $GetSetting -SetSetting $SetSetting -CreateSetting $CreateSetting
        $cBodyId = if ($cId) { $cId } else { [guid]::NewGuid().ToString() }
        $cBody = New-PimLicenceKnockBody -Version $Version -TenantId $tid -InstallId $cBodyId -Edition 'community'
        $cKey = if (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue) { Resolve-PimInvardiaInstallKey -GetSetting $GetSetting } else { '' }
        $cr = & $__licCall 'POST' "$base/api/licence-requests" $cBody (New-PimLicenceKnockHeaders -InstallKey $cKey -InstallId $cId)
        if ("$($cr.status)" -in '200', '201', '202' -and "$($cr.body.status)" -eq 'Community') {
            $st = & $save 'Community' 'Community edition -- Invardia confirmed it (no licence is needed)' ([ordered]@{ nextPollUtc = '' })
            return @{ action = 'community'; ok = $true; state = $st; message = $st.message }
        }
        # UPDATE-RETRY-AFTER-1: Invardia was BUSY (503 / 429, after its waits) -- not a refusal: no 24 h pause, the next scheduled
        # check (30 minutes) asks again
        if ($cr -and $cr.busy) {
            $st = & $save 'CommunityError' "Invardia was busy (503 / 429$(if ("$($cr.status)" -notin '503', '429') { ", then HTTP $($cr.status)" })) -- asked again at the next check" ([ordered]@{ nextPollUtc = '' })
            return @{ action = 'community'; ok = $false; state = $st; message = $st.message }
        }
        $st = & $save 'CommunityError' "Invardia did not confirm the Community edition ($($cr.status)$(if ("$($cr.error)") { " $((("$($cr.error)") -split "`n")[0])" })) -- asked again in 24 hours" ([ordered]@{ nextPollUtc = $NowUtc.AddHours(24).ToString('o') })
        return @{ action = 'community'; ok = $false; state = $st; message = $st.message }
    }

    if ($d.action -eq 'knock') {
        # INV-S16: the install's lasting id (created once, kept) -- the body's installId AND the X-Invardia-Install-Id header.
        # A stored value that is not a GUID is still sent in the body as before, never as the header; when the store could
        # not keep a new id the body carries a fresh one (as before) and NO header is sent.
        $lastingId = Resolve-PimInvardiaInstallId -GetSetting $GetSetting -SetSetting $SetSetting -CreateSetting $CreateSetting
        $installId = $lastingId
        if (-not $installId) { $installId = "$(& $GetSetting 'InstallId')".Trim() }
        if (-not $installId) { $installId = [guid]::NewGuid().ToString() }
        # CR8 B2 (PIM 100.148): the proof of possession -- the held licence file's SHA-256 in the body, the install key (when
        # this install has one) in the header. Without either, Invardia keeps a renewal Pending for the owner.
        $licText = ''; try { $lt = & $GetSetting 'License'; if ($lt -is [string]) { $licText = $lt } } catch { $licText = '' }
        $body = New-PimLicenceKnockBody -Version $Version -TenantId $tid -InstallId $installId -CurrentLicenceId "$(if ($lic) { $lic.LicenseId })" -CurrentValidTo $(if ($lic) { $lic.ValidTo }) `
                    -CurrentLicenceSha256 (Get-PimLicenceFileSha256 -LicenceText $licText)
        $ikey = if (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue) { Resolve-PimInvardiaInstallKey -GetSetting $GetSetting } else { '' }
        $r = & $__licCall 'POST' "$base/api/licence-requests" $body (New-PimLicenceKnockHeaders -InstallKey $ikey -InstallId $lastingId)
        # Invardia 1.0.1661 (2026-12-07): a proven knock whose held licence is already the newest valid one answers
        # 200 { status:'current', licenceId } with NO pull token = nothing to do. Never an Error; the hint that caused the
        # knock is cleared (Invardia says nothing newer exists; a still-set hint on the next heartbeat knocks at most daily).
        if ("$($r.status)" -eq '200' -and "$($r.body.status)" -eq 'current') {
            & $SetSetting 'LicenceRequestToken' ''
            if ($hint) { & $SetSetting 'LicenceSupersededBy' '' }
            $held = "$(if ($lic) { $lic.LicenseId })"; $said = "$($r.body.licenceId)"
            # LICENCE-PRODUCT-SIGNED: Invardia calls a held licence WITHOUT a signed product current -- said as such (the fleet
            # read-back needs it); the next updater run asks again
            if ($CurrentPull) {
                $st = & $save 'Installed' "current licence: Invardia says the held licence is the newest ($($NowUtc.ToString('yyyy-MM-dd'))$(if ($said) { "; Invardia named $said" })), but it names no product in its signed part -- Invardia must re-issue it" ([ordered]@{ nextPollUtc = '' })
                return @{ action = 'knock'; ok = $false; state = $st; message = $st.message }
            }
            $st = & $save 'Installed' "the installed licence is the newest (checked with Invardia $($NowUtc.ToString('yyyy-MM-dd'))$(if ($said -and $held -and $said -ne $held) { "; Invardia named $said" }))" ([ordered]@{ nextPollUtc = '' })
            return @{ action = 'knock'; ok = $true; state = $st; message = $st.message }
        }
        if ("$($r.status)" -notin '200', '201', '202' -or -not "$($r.body.pullToken)") {
            $st = & $save 'Error' "the licence request could not be sent ($($r.status) $($r.error))$again" $(if ($asked) { [ordered]@{ origin = 'person' } } else { $null })
            return @{ action = 'knock'; ok = $false; state = $st; message = $st.message }
        }
        & $SetSetting 'LicenceRequestToken' "$($r.body.pullToken)"
        $wait = [Math]::Max(60, [int]"0$($r.body.pollAfterSeconds)")
        $st = & $save 'Pending' "licence requested $($NowUtc.ToString('yyyy-MM-dd')), waiting for Invardia$(if ($d.reason -match '^Invardia re-issued') { " ($($d.reason))" })" ([ordered]@{ requestId = "$($r.body.requestId)"; requestedUtc = $NowUtc.ToString('o'); nextPollUtc = $NowUtc.AddSeconds($wait).ToString('o')
                    # 3.1.92 release review: WHO opened the request -- the updater's current-licence pull pulls only its own
                    origin = $(if ($CurrentPull) { 'current-pull' } elseif ($asked) { 'person' } else { 'licence-job' }) })
        if ("$($r.body.status)" -ne 'Approved') { return @{ action = 'knock'; ok = $true; state = $st; message = $st.message } }
        $token = "$($r.body.pullToken)"   # automatic renewal: Approved on the first knock -> pull at once
    }

    # pull
    # an EMPTY JSON object, not no body: with a JSON content type and no body the endpoint answers 400 (live, 2026-10-04)
    $p = & $__licCall 'POST' "$base/api/licence-requests/pull" ([ordered]@{}) @{ 'X-Invardia-Pull-Token' = $token }
    if ("$($p.status)" -eq '401' -or "$($p.status)" -eq '410') {
        & $SetSetting 'LicenceRequestToken' ''
        $st = & $save 'Expired' $(if ($again) { "the request expired at Invardia$again" } else { 'the request expired at Invardia -- a new one is sent on the next run' }) $null
        return @{ action = 'pull'; ok = $false; state = $st; message = $st.message }
    }
    if ("$($p.status)" -notin '200', '202') { $st = & $save 'Pending' "Invardia could not be reached ($($p.status) $($p.error)) -- asked again on the next run" $null; return @{ action = 'pull'; ok = $false; state = $st; message = $st.message } }
    switch ("$($p.body.status)") {
        'Rejected' { & $SetSetting 'LicenceRequestToken' ''; $st = & $save 'Rejected' "Invardia rejected the licence request$(if ("$($p.body.reason)") { ": $($p.body.reason)" }) -- contact Invardia" ([ordered]@{ reason = "$($p.body.reason)" }); return @{ action = 'pull'; ok = $true; state = $st; message = $st.message } }
        'Approved' {
            if (-not $p.body.licence) { $st = & $save 'Pending' 'approved -- the licence is being signed' $null; return @{ action = 'pull'; ok = $true; state = $st; message = $st.message } }
            $v = Test-PimLicenceDelivery -Delivery $p.body.licence -TenantId $tid -PublicCertB64 $PublicCertB64
            if (-not $v.ok) { $st = & $save 'Error' "NOT installed: $($v.reason)$again" $null; return @{ action = 'pull'; ok = $false; state = $st; message = $st.message } }
            # LICENCE-PRODUCT-SIGNED: the updater's pull replaces the held licence ONLY with one whose SIGNED part names PIM
            if ($CurrentPull -and "$($v.licence.ProductCheck)" -ne 'ok') {
                & $SetSetting 'LicenceRequestToken' ''
                $st = & $save 'Error' 'NOT installed: the delivered licence does not name its product in the signed part -- the held licence is kept' $null
                return @{ action = 'pull'; ok = $false; state = $st; message = $st.message }
            }
            # Invardia's condition 2 (2026-12-12): a FORMAT-ONLY re-issue -- every term of the held licence unchanged, only the
            # product added; anything else is refused, the held licence kept, and the reason (the changed fields) said
            $cpHeldText = ''
            if ($CurrentPull) {
                try { $hv0 = & $GetSetting 'License'; $cpHeldText = if ($null -eq $hv0) { '' } elseif ($hv0 -is [string]) { $hv0 } else { ConvertTo-Json -InputObject $hv0 -Depth 6 -Compress } } catch { $cpHeldText = '' }
                $tc = Compare-PimLicenceReissueTerms -HeldText $cpHeldText -NewText $v.text
                if (-not $tc.ok) {
                    & $SetSetting 'LicenceRequestToken' ''
                    $st = & $save 'Error' "NOT installed: $($tc.reason) -- the held licence is kept" $null
                    return @{ action = 'pull'; ok = $false; state = $st; message = $st.message }
                }
            }
            # a refusal by the store path (Set-PimLicense re-verifies) or a failed write stores nothing; the token is kept, so the
            # next run pulls the same delivery again -- never a throw out of the job
            try { & $StoreLicence $v.text }
            catch { $st = & $save 'Pending' "NOT installed yet: $((("$($_.Exception.Message)") -split "`n")[0]) -- pulled again on the next run" $null; return @{ action = 'pull'; ok = $false; state = $st; message = $st.message } }
            & $SetSetting 'LicenceRequestToken' ''
            # §100.39: the hint was about the licence that is now replaced -- cleared after ANY install. If the new one is
            # still superseded, the next heartbeat says so again (at most one knock a day, never a loop on a mismatched id).
            if ($hint) { & $SetSetting 'LicenceSupersededBy' '' }
            # Invardia's condition 3: ONE audit row for the stored format-only re-issue, with exactly that text. A failed audit
            # write is said, never undoes the (verified) licence. Condition 4: no mail is sent on this path.
            $auNote = ''
            if ($CurrentPull -and $Audit) {
                $fromId = "$(if ($lic) { $lic.LicenseId })"   # the held licence read at the start of this run
                $auRec = [pscustomobject][ordered]@{ action = 'licence.reissue'; target = "$($v.licence.LicenseId)"; result = 'ok'
                                                     reason = $script:PimLicenceReissueAuditText; fromLicenceId = $fromId; toLicenceId = "$($v.licence.LicenseId)" }
                try { & $Audit $auRec } catch { $auNote = " (the audit row could not be written: $((("$($_.Exception.Message)") -split "`n")[0]))" }
            }
            $st = & $save 'Installed' "$(if ($CurrentPull) { "$($script:PimLicenceReissueAuditText): " })installed, valid to $(([datetime]$v.licence.ValidTo).ToString('yyyy-MM-dd'))$auNote" ([ordered]@{ nextPollUtc = '' })
            return @{ action = 'pull'; ok = $true; state = $st; message = $st.message }
        }
        default {
            $wait = [Math]::Max(60, [int]"0$($p.body.pollAfterSeconds)")
            $st = & $save 'Pending' "licence requested, waiting for Invardia" ([ordered]@{ nextPollUtc = $NowUtc.AddSeconds($wait).ToString('o') })
            return @{ action = 'pull'; ok = $true; state = $st; message = $st.message }
        }
    }
}

function Invoke-PimLicenceHttp {
    <#
      The real HTTP seam: @{ status; body; error }. Works on PowerShell 7 AND Windows PowerShell 5.1 (a non-2xx answer is
      read from the exception, never thrown). JSON in, JSON out; 30 s timeout; a 429 is just a status (asked next run).
      LICENCE-REFUSAL-REASON-1: a refusal (4xx) carries why, as the known codes only (ConvertTo-PimInvardiaRefusalBody); every
      other failure has no body. Success is decided by the status, never by a body.
    #>
    param([string]$Method, [string]$Url, $Body, [hashtable]$Headers)
    $a = @{ Method = $Method; Uri = $Url; Headers = $(if ($Headers) { $Headers } else { @{} }); ContentType = 'application/json; charset=utf-8'; TimeoutSec = 30; UseBasicParsing = $true }
    if ($null -ne $Body) { $a['Body'] = ($Body | ConvertTo-Json -Depth 6 -Compress) }
    try {
        $r = Invoke-WebRequest @a -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { } }
        return @{ status = [int]$r.StatusCode; body = $b }
    } catch {
        $resp = $_.Exception.Response
        $code = 0; if ($resp) { try { $code = [int]$resp.StatusCode } catch { } }
        # UPDATE-RETRY-AFTER-1: the Retry-After of a 503 / 429, as text ('' = none) -- the Invardia update calls wait it
        $ra = ''
        if ($resp -and (Get-Command Get-PimInvardiaRetryAfterHeader -ErrorAction SilentlyContinue)) { try { $ra = Get-PimInvardiaRetryAfterHeader -Response $resp } catch { $ra = '' } }
        $why = $null
        if ($code -ge 400 -and $code -le 499 -and (Get-Command ConvertTo-PimInvardiaRefusalBody -ErrorAction SilentlyContinue)) {
            $said = ''; try { $said = "$($_.ErrorDetails.Message)" } catch { $said = '' }
            if (-not $said.Trim() -and $resp.PSObject.Methods['GetResponseStream']) {
                # Windows PowerShell 5.1 can leave the text in the answer itself: read at most one character more than is accepted
                try {
                    $rs = $resp.GetResponseStream(); if ($rs.CanSeek) { $rs.Position = 0 }
                    $rd = New-Object System.IO.StreamReader($rs, [Text.Encoding]::UTF8)
                    try { $buf = New-Object char[] 16385; $said = New-Object string($buf, 0, $rd.ReadBlock($buf, 0, $buf.Length)) } finally { $rd.Dispose() }
                } catch { $said = '' }
            }
            try { $why = ConvertTo-PimInvardiaRefusalBody -Status $code -Text $said } catch { $why = $null }
        }
        return @{ status = $code; body = $why; error = "$($_.Exception.Message)"; retryAfter = $ra }
    }
}

function Test-PimLicenceInstalledNow {
    <# PURE. $true when this run of the cycle installed a licence (a pull whose state is now Installed), never on -WhatIf. #>
    param($Result, [bool]$WhatIf = $false)
    if ($WhatIf -or -not $Result) { return $false }
    return [bool]("$($Result.action)" -eq 'pull' -and $Result.ok -and "$($Result.state.status)" -eq 'Installed')
}

function Invoke-PimLicenceRequestJob {
    <#
      Job 'licence-request' (every 30 min -- Invardia's poll interval). Inert unless the feature 'licence.autoRequest' is ON.
      Settings in pim.Settings: LicenceRequestState (shown to the admin), LicenceRequestToken (never returned by any API),
      InstallId, LicenceRequestBaseUrl (optional; default https://invardia.com). A delivered licence is stored only after
      Test-PimLicenceDelivery (SHA-256, signature, Pro, THIS tenant); the edition switches without a restart.
    #>
    param([object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf)
    $on = [bool]((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and (Test-PimFeatureAvailable -Key 'licence.autoRequest' -Quiet))
    if (-not $on) { return [pscustomobject]@{ ran = $false; whatIf = [bool]$WhatIf; detail = "licence-request: off (feature 'licence.autoRequest')" } }
    $cs = $null
    if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { try { $cs = Get-PimSqlSettingsConnectionString } catch { $cs = $null } }
    if (-not $cs) { throw '[licence-request] no SQL store -- the licence and the request state cannot be read' }
    # PLAIN scriptblocks, never .GetNewClosure(): a closure gets its own module scope and cannot see the dot-sourced store
    # functions (Get-PimSqlSetting) -- the rule Test-PimHybridWorker L19 enforces. Invoked by Invoke-PimLicenceRequestCycle,
    # called from here, they read $cs / $WhatIf through PowerShell's dynamic scope.
    $get = { param($n) Get-PimSqlSetting -ConnectionString $cs -Name $n }
    $set = { param($n, $v) if (-not $WhatIf) { Set-PimSqlSetting -ConnectionString $cs -Name $n -Value $v } }
    # Review round 1: the delivered licence is stored through Set-PimLicense (the same verify -> store path as the Manager and
    # the updater), so a Community install that receives its first Pro licence also gets the EditionUpgrade marker -- the
    # Licence page then says how to move the updater to the Pro channel. A raw settings write skipped that marker.
    $store = { param($t) if (-not $WhatIf) { [void](Set-PimLicense -LicenseText $t -SetSetting $set); $script:PimLicenseCache = $null } }
    # INV-S16: the lasting install id is created with an insert that never replaces a value (two jobs at once keep ONE id)
    # (Invoke-PimSqlNonQuery missing = a host without the SQL layer's raw statements: the plain write, then the read back)
    $create = { param($n, $v) if (-not $WhatIf) { if (Get-Command Invoke-PimSqlNonQuery -ErrorAction SilentlyContinue) { [void](Add-PimSqlSettingIfAbsent -ConnectionString $cs -Name $n -Value $v) } else { Set-PimSqlSetting -ConnectionString $cs -Name $n -Value $v } } }
    $sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $verFile = Join-Path $sol 'VERSION'
    $ver = if (Test-Path -LiteralPath $verFile) { "$(Get-Content -Raw -LiteralPath $verFile)".Trim() } elseif ($env:PIM_VERSION) { "$env:PIM_VERSION" } else { '0.0.0' }
    $base = "$(& $get 'LicenceRequestBaseUrl')".Trim()
    $r = Invoke-PimLicenceRequestCycle -Http { param($m, $u, $b, $h) Invoke-PimLicenceHttp -Method $m -Url $u -Body $b -Headers $h } -GetSetting $get -SetSetting $set -StoreLicence $store `
            -Version $ver -Enabled $true -NowUtc $NowUtc -BaseUrl $base -CreateSetting $create
    # lab 2026-11-29 (finding l): the install key is claimed WITH the licence (job install-key, every 6 h) -- after a licence
    # arrived the hybrid worker waited up to 6 h for it. A freshly installed licence queues an install-key run at once (the
    # same queue Run now uses); that job decides by itself whether a claim is needed.
    $kq = ''
    if ((Test-PimLicenceInstalledNow -Result $r -WhatIf ([bool]$WhatIf)) -and (Get-Command Add-PimJobTrigger -ErrorAction SilentlyContinue)) {
        try { [void](Add-PimJobTrigger -Type 'install-key' -Reason 'licence installed' -JobName 'install-key' -NowUtc $NowUtc); $kq = ' (install-key queued)' } catch { $kq = " (install-key not queued: $((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    [pscustomobject]@{ ran = ($r.action -ne 'none'); whatIf = [bool]$WhatIf; detail = "licence-request: $($r.action) -- $($r.message)$kq" }
}
