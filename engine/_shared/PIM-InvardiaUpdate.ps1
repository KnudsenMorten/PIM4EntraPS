<#
.SYNOPSIS
  §95.4 -- the Pro UPDATE CLIENT: a Pro install takes its updates from Invardia's update platform, and claims the
  install key that authorises it. Contract: Invardia's Pro update platform (FROZEN 2026-10-04).

.DESCRIPTION
  CLAIM  (job 'install-key', feature 'updates.invardia') when this install has no install key:
           POST <base>/api/install-keys/claim  { product; tenantId (the REAL one); licence (the file text) }
           -> 201 { key; environment; ... }   409 keyExists (Invardia must release it first; asked again on the job's next run, every 6 h)
         The key is kept in pim.Settings 'InvardiaInstallKey' -- a setting no API or page returns. A key delivered as the
         key of the Container Apps secret PIM_UPLINK_KEY is copied into the store once and counts first.
  PULL   (the update job ca-pim-update, PIM_UPDATE_SOURCE=invardia):
           POST <base>/api/updates/pim-manager/manifest  { kind: 'code'; licence }   header X-Invardia-Install-Key
           -> 200 { manifestB64; signature; keyId; downloadUrl }  204 nothing released for this ring
  VERIFY before anything moves -- nothing Invardia sends is trusted until it verifies HERE:
           * RS256 (PKCS#1 v1.5, SHA-256) over the bytes behind manifestB64, by a key in the EMBEDDED trusted list
             (never a key fetched at run time: a key list served next to the manifest proves nothing);
           * product pim-manager, kind code, a release version, a 64-hex SHA-256;
           * sequence >= the last APPLIED one (an old, validly signed manifest is not replayed);
           * manualStep set -> HOLD (the text is shown, nothing applied); minFromVersion above the running version -> HOLD;
           * the archive's SHA-256 (and size) against the manifest before it is unpacked.
  BUILD  the zip (top folder pim-manager-src-<v>/, repo-root shaped inside) is re-packed as the tar.gz build context the
         registry build has always taken; from there the updater's own steps run unchanged (build, schema, roll, verify,
         rollback).

  🔒 The trusted key list (CN=Invardia-Updates) lives in InvardiaUpdate.verify.ps1, the product-neutral verifier every product
     copies byte-identical (framework UPDATE-1). An empty list refuses every manifest -- fail closed.
  🔒 OFF by default twice over: the claim needs the feature 'updates.invardia'; the pull needs PIM_UPDATE_SOURCE=invardia
     on the update job (Deploy-PimUpdateJob -UpdateSource Invardia). Community installs keep their GitHub / pim-src source.
#>
#Requires -Version 5.1

$script:PimInvardiaProduct = 'pim-manager'
$script:PimInvardiaDefaultBase = 'https://invardia.com'
# The product-NEUTRAL verifier (UPDATE-1): a byte-identical copy in every product, pinned by Test-PimInvardiaUpdate. The
# functions below keep PIM's names and pass PIM's product id; the logic lives in InvardiaUpdate.verify.ps1 only.
. (Join-Path $PSScriptRoot 'InvardiaUpdate.verify.ps1')
$script:PimInvardiaDefaultBase = $script:InvardiaUpdateDefaultBase
$script:PimInvardiaUpdateTrustedKeys = $script:InvardiaUpdateTrustedKeys

function ConvertFrom-PimInvardiaBase64Url { param([AllowEmptyString()][string]$Text) ConvertFrom-InvardiaBase64Url -Text $Text }
function Compare-PimReleaseVersion { param([string]$A, [string]$B) Compare-InvardiaReleaseVersion -A $A -B $B }
function Test-PimInvardiaManifestSignature {
    param([string]$ManifestB64, [string]$Signature, [string]$KeyId, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    Test-InvardiaManifestSignature -ManifestB64 $ManifestB64 -Signature $Signature -KeyId $KeyId -TrustedKeys $TrustedKeys
}
function Test-PimInvardiaManifest {
    param([Parameter(Mandatory)][object]$Response, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys,
          [string]$Kind = 'code', [int]$AppliedSequence = 0, [string]$RunningVersion = '', [string]$Product = $script:PimInvardiaProduct, [int]$Ring = -1)
    Test-InvardiaManifest -Response $Response -TrustedKeys $TrustedKeys -Kind $Kind -AppliedSequence $AppliedSequence -RunningVersion $RunningVersion -Product $Product -Ring $Ring
}
# LICENCE-REFUSAL-REASON-1: the codes Invardia refuses a licence, a key claim or an update call with, and PIM's own words for each.
# What a refusal says is text from outside: only these codes are read, and only these sentences are shown.
$script:PimInvardiaRefusalWords = [hashtable]::new([StringComparer]::Ordinal)
foreach ($__pimRw in @(
        @('expired', 'the licence has expired'), @('revoked', 'the licence was withdrawn'), @('tenant', 'the licence is for another tenant'),
        @('notIssued', 'the licence file is not the one Invardia issued'), @('unknown', 'Invardia does not know this licence'), @('unreadable', 'the licence could not be read'),
        @('subscription', 'the subscription is not active'), @('otherCompany', 'the licence belongs to another company'), @('licence', 'the licence was not accepted'),
        @('tenantBelongsToAnotherCompany', 'the tenant is registered under another company'), @('tenantKnown', 'the tenant belongs to a company that holds a licence'),
        @('keyExists', 'there is already an install key'), @('installKeyBound', 'the install key belongs to another installation'), @('key', 'the install key was not accepted'),
        @('ring', 'the update ring was not accepted'), @('noRingOnRecord', 'no update ring is recorded for this installation'), @('invalid', 'the request was not accepted'))) {
    $script:PimInvardiaRefusalWords[$__pimRw[0]] = $__pimRw[1]
}
function Get-PimInvardiaRefusalText {
    <# PURE. PIM's own words for the first known code in -Code; '' when none is known. The code itself is never returned. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Code)
    foreach ($c in $Code) { if ($c -is [string] -and $script:PimInvardiaRefusalWords.ContainsKey($c)) { return "$($script:PimInvardiaRefusalWords[$c])" } }
    return ''
}
function ConvertTo-PimInvardiaRefusalBody {
    <#
      PURE. The body of a refusal (HTTP 400-499) as the callers may read it: error, code and reason when they are known codes, and
      fields = ring. Everything else is left out. $null = another status, no text, over 16 KB, not one JSON object, or nothing known in it.
    #>
    param([int]$Status, [AllowNull()][AllowEmptyString()][string]$Text)
    if ($Status -lt 400 -or $Status -gt 499 -or "$Text".Length -gt 16384) { return $null }
    $t = "$Text".Trim(); if (-not $t.StartsWith('{')) { return $null }
    $o = $null; try { $o = $t | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($o -isnot [System.Management.Automation.PSCustomObject]) { return $null }
    $k = [ordered]@{}
    foreach ($n in 'error', 'code', 'reason') { $p = $o.PSObject.Properties[$n]; if ($p -and $p.Value -is [string] -and $script:PimInvardiaRefusalWords.ContainsKey($p.Value)) { $k[$n] = $p.Value } }
    $p = $o.PSObject.Properties['fields']; if ($p -and @($p.Value | Where-Object { $_ -is [string] -and $_ -ceq 'ring' }).Count) { $k['fields'] = @('ring') }
    if (-not $k.Count) { return $null }
    return [pscustomobject]$k
}
function Get-PimInvardiaPullReason {
    param([int]$Status, [AllowNull()][object]$Body, [string]$ErrorText = '')
    $words = $null; $said = Get-PimInvardiaRefusalText -Code @((Get-PimInvardiaAnswerField $Body 'reason')); if ($said) { $words = [pscustomobject]@{ reason = $said } }
    $r = Get-InvardiaPullReason -Status $Status -Body $words -ErrorText $ErrorText
    # PIM's own hint for a refused key: where PIM keeps it.
    if ($Status -eq 401) { $r = "$r (PIM: the install key in the settings store -- registered under Settings > Licence, or claimed by the install-key job)" }
    $r
}
function Invoke-PimInvardiaManifestPull {
    # -InstallId (INV-S16): the install's lasting id (Resolve-PimInvardiaInstallId, PIM-LicenceRequest.ps1) -> header
    # X-Invardia-Install-Id; '' = no header.
    # -Retry / -Sleep: UPDATE-RETRY-AFTER-1 (Invoke-PimInvardiaRetry). Default ON: the nightly run's pull waits and asks again.
    param([Parameter(Mandatory)][scriptblock]$Http, [string]$BaseUrl = '', [Parameter(Mandatory)][string]$InstallKey, [Parameter(Mandatory)][string]$LicenceText, [string]$Kind = 'code',
          [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [AllowEmptyString()][AllowNull()][string]$InstallId = '',
          [bool]$Retry = $true, [scriptblock]$Sleep,
          # IMAGE-PATCH-FOR-RUNNING-CODE-1 (owner decision 5e2fac03, 2026-12-07): the code version this install RUNS (read from its
          # running image, never guessed). A valid x.y.z / x.y.z.N goes in the body as `runningVersion`; anything else = left out.
          [AllowEmptyString()][AllowNull()][string]$RunningVersion = '',
          # SEC-LANE-OFFER-1 (agreed with Invardia 2026-12-19): the customer has switched updates off -> `featureUpdatesOff: true` in the
          # body (never sent as false). Invardia then answers with the newest release on the ring that is signed as a security release and
          # newer than runningVersion, or the signed step back from one; nothing for it = 204 (UPDATE-1.6 (g)). Test-PimFeatureUpdatesOffTold.
          # Never sent without a readable runningVersion: Invardia refuses that (422), and the install would get nothing at all.
          [bool]$FeatureUpdatesOff = $false)
    # UPD-RETRY (2026-11-03) + UPDATE-RETRY-AFTER-1 (framework, Invardia 2026-12-04): a 503 / 429 waits Retry-After (30 s when
    # missing) and asks again, 3 attempts in all; a Retry-After above 120 s gives up THIS check at once. No answer (0) and a
    # 502 / 504 keep PIM's earlier retry (30 s, the same 3 attempts). The PIM wrapper only -- the verifier stays
    # byte-identical across products (UPDATE-1): the seam is wrapped here so the Retry-After header reaches the decision.
    # Variable names are unique on purpose: the verifier's own -Http parameter would shadow a plain $Http in the wrapper.
    # IMAGE-PATCH-FOR-RUNNING-CODE-1: the shared verifier builds the body, so the PIM seam adds `runningVersion` to it (a copy;
    # the verifier's own body is never changed). An older Invardia ignores the extra field.
    $__pimPullInner = $Http
    $__pimPullLast = @{ ans = $null }
    $__pimPullRun = ConvertTo-PimInvardiaRunningVersion -Version $RunningVersion
    $__pimPullOff = [bool]($FeatureUpdatesOff -and $__pimPullRun)
    $__pimPullSeam = { param($m, $u, $b, $h)
        if (($__pimPullRun -or $__pimPullOff) -and $b -is [System.Collections.IDictionary]) { $b2 = [ordered]@{}; foreach ($k in $b.Keys) { $b2[$k] = $b[$k] }; if ($__pimPullRun) { $b2['runningVersion'] = $__pimPullRun }; if ($__pimPullOff) { $b2['featureUpdatesOff'] = $true }; $b = $b2 }
        $a = & $__pimPullInner $m $u $b $h
        # NO-RELEASE-IN-THE-ANSWER-1: "all well" with nothing readable in it (a cut line, a page of a firewall) is no answer
        if ([int](Get-PimInvardiaAnswerField $a 'status') -eq 200 -and $null -eq (Get-PimInvardiaAnswerField $a 'body')) { $a = @{ status = 0; body = $null; error = 'the answer had nothing in it that could be read' } }
        $__pimPullLast.ans = $a; $a }
    $rr = Invoke-PimInvardiaRetry -Retry $Retry -RetryNoAnswer $true -Sleep $Sleep -What 'the manifest pull' -Call {
        $__pimPullLast.ans = $null
        $pp = Invoke-InvardiaManifestPull -Product $script:PimInvardiaProduct -Http $__pimPullSeam -BaseUrl $BaseUrl -InstallKey $InstallKey -LicenceText $LicenceText -Kind $Kind -Ring $Ring -InstallId $InstallId
        if ([int]$pp.status -notin 0, 200, 204, 401) { $pp.reason = Get-PimInvardiaPullReason -Status ([int]$pp.status) -Body $pp.body }
        $pp['retryAfter'] = $(if ($__pimPullLast.ans) { "$(Get-PimInvardiaAnswerField $__pimPullLast.ans 'retryAfter')" } else { '' })
        $pp
    }
    $p = $rr.answer
    $p['attempts'] = $rr.attempts; $p['busy'] = $rr.busy; $p['waits'] = @($rr.waits)
    if ($rr.attempts -gt 1 -and [int]$p.status -ne 200 -and [int]$p.status -ne 204 -and "$($p.reason)") { $p.reason = "$($p.reason) (asked $($rr.attempts) times)" }
    if ($rr.giveUp -eq 'slow-down') { $p.reason = "$($p.reason) -- $($rr.line)" }
    if ($p.status -eq 401) { $p.reason = Get-PimInvardiaPullReason -Status 401 -Body $p.body }
    $p
}

# ---- IMAGE-PATCH-FOR-RUNNING-CODE-1 (framework; owner decision 5e2fac03, 2026-12-07 "Yes - patch every install on the code -----
# version it runs") -- part (1), the install's side. Invardia's contract (apps/front/src/updates.ts + runningpatch.ts):
#   * the update calls carry the OPTIONAL `runningVersion` (x.y.z or x.y.z.N): Pro POST /manifest and POST /head in the BODY,
#     Community GET /community/<ring>?runningVersion=. Absent / malformed = exactly the old answer (never a refusal).
#   * when runningVersion is not what the ring serves, the answer adds `imagePatch` BESIDE the ring's answer: /manifest and the
#     Community channel { manifest; manifestB64; signature; keyId; downloadUrl; patchOf }, /head { version; sequence; patchOf }.
#     The patch manifest is signed with the update key like a ring release, carries "patchOf": "<runningVersion>" INSIDE the
#     signed bytes, and takes the sequence of the ring release of runningVersion on this ring.
#   * the updater takes the RING's version when it may, else the patch -- and the patch ONLY when its signature verifies, its
#     signed patchOf equals the version this install runs, its version is strictly higher (an image-only <running>.N of the same
#     x.y.z) and its sequence is not lower than the one applied. A patch then rolls on the image-only path
#     (Get-PimImageOnlyUpdateDecision: no schema step). No ring approval per patch (SECURITY-NO-ASK-1).
function ConvertTo-PimInvardiaRunningVersion {
    <# PURE. The running code version as the update calls name it: x.y.z or x.y.z.N, Invardia's own rule (packages/core
       parseRunningVersion: 1-4 . 1-4 . 1-6 [. 1-9] digits, at most 40 characters). Anything else -- '', 'latest', a digest,
       'v3.1.70', a 5-part version -- is '' and the field is LEFT OUT (never guessed). #>
    param([AllowEmptyString()][AllowNull()][string]$Version)
    $s = "$Version".Trim()
    if ($s.Length -le 40 -and $s -cmatch '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}(\.[0-9]{1,9})?$') { return $s }
    return ''
}

function Test-PimInvardiaPatchIsImageOnly {
    <# PURE. Is -Target a NEWER image-only build (<x.y.z>.N) of the x.y.z this install runs? The SAME rule as
       Get-PimImageOnlyUpdateDecision (PIM-UpdateLifecycle.ps1, not loaded here) -- Test-PimInvardiaUpdate proves they agree. #>
    param([AllowEmptyString()][string]$Running = '', [AllowEmptyString()][string]$Target = '')
    $tm = [regex]::Match("$Target".Trim(), '^(\d+\.\d+\.\d+)\.(\d+)$'); if (-not $tm.Success) { return $false }
    $rm = [regex]::Match("$Running".Trim(), '^(\d+\.\d+\.\d+)(?:\.(\d+))?$'); if (-not $rm.Success) { return $false }
    if ($tm.Groups[1].Value -ne $rm.Groups[1].Value) { return $false }
    $rN = $(if ($rm.Groups[2].Success) { [int]$rm.Groups[2].Value } else { 0 })
    return ([int]$tm.Groups[2].Value -gt $rN)
}

function Get-PimInvardiaImagePatchChoice {
    <#
      PURE (given the trusted keys). IMAGE-PATCH-FOR-RUNNING-CODE-1 point 4 -- the install's OWN check of the `imagePatch` Invardia
      offered (the server cannot see what an install runs, so this check is the install's; a copied or mirrored patch is refused
      here). Returns @{ offered; ok; reason; verified (Test-PimInvardiaManifest's answer); patchOf }. ok only when ALL hold:
        * the running version is known (ConvertTo-PimInvardiaRunningVersion) -- unknown = never a patch;
        * the patch manifest verifies exactly as a ring release (embedded key, product, kind, THIS ring, SHA-256, size, https link)
          and its sequence is not lower than the one applied (an equal one is accepted -- it is the running version's own);
        * it is not held (manual step / minimum version);
        * its SIGNED patchOf equals the running version exactly -- a patch of another version is refused;
        * its version is an image-only build of the running x.y.z and strictly higher (a 3-part code release, another base, or
          a version not newer is refused -- a code change never comes this way, it waits for the ring).
    #>
    param([AllowNull()][object]$ImagePatch, [AllowEmptyString()][AllowNull()][string]$RunningVersion = '', [int]$AppliedSequence = 0,
          [object[]]$TrustedKeys = $script:PimInvardiaUpdateTrustedKeys, [ValidateSet('code', 'community')][string]$Kind = 'code', [int]$Ring = -1)
    $res = @{ offered = $false; ok = $false; reason = ''; verified = $null; patchOf = '' }
    if ($null -eq $ImagePatch -or $ImagePatch -is [string] -or $ImagePatch -is [ValueType]) { $res.reason = 'no image patch offered'; return $res }
    $res.offered = $true
    $no = { param($why) $res.reason = "the offered image patch is not taken: $why"; $res }
    $run = ConvertTo-PimInvardiaRunningVersion -Version $RunningVersion
    if (-not $run) { return (& $no "the running version ('$RunningVersion') is not known") }
    $v = Test-PimInvardiaManifest -Response $ImagePatch -TrustedKeys $TrustedKeys -Kind $Kind -AppliedSequence $AppliedSequence -RunningVersion $run -Ring $Ring
    if (-not $v.ok) { return (& $no $v.reason) }
    if ($v.hold) { return (& $no $v.reason) }
    # only the SIGNED patchOf counts (the answer's own patchOf field is not read)
    $po = ''; if ($v.manifest -and $v.manifest.PSObject.Properties['patchOf']) { $po = "$($v.manifest.patchOf)".Trim() }
    if (-not $po) { return (& $no "$($v.version) names no patchOf in its signed manifest -- not a patch of the running code") }
    if ($po -cne $run) { return (& $no "$($v.version) patches $po, but this install runs $run -- a patch of another version is never taken") }
    if (-not (Test-PimInvardiaPatchIsImageOnly -Running $run -Target $v.version)) {
        return (& $no "$($v.version) is not a newer image-only build (<release>.N) of the running $run -- a code release waits for the ring's approval")
    }
    $res.ok = $true; $res.verified = $v; $res.patchOf = $po
    $res.reason = "image-only patch $($v.version) of the running $run (signed, sequence $($v.sequence))"
    return $res
}

function Test-PimInvardiaSignedRollback {
    <#
      PURE. ROLLBACK-MARKER-1 (framework RELEASE-CONTROL item 2, ROLLBACK-MARK-1, 2026-12-08; built in PIM's own update path,
      Invardia confirmed 2026-12-12). May a manifest take this install to a LOWER version? Only when ALL hold:
        * -Manifest is the object parsed from the VERIFIED signed bytes (Test-PimInvardiaManifest's .manifest; the verifier
          never reads the answer's own 'manifest' object) and it carries "rollback": true -- a JSON boolean true, nothing else
          ("true" as a string, 1, a missing field = not marked);
        * a replay watermark exists for this ring (-AppliedSequence > 0: a first pull has no proof of what ran here);
        * its -Sequence is HIGHER than the one applied (a marked manifest already applied never moves the install down again).
      A higher sequence ALONE is never a rollback: the ring releases and the waves share one sequence count, so the ring's next
      release after a wave has a higher sequence and a lower version (ROLLBACK-MARK-1) -- that install stays put and reports it.
    #>
    param([AllowNull()][object]$Manifest, [int]$Sequence = 0, [int]$AppliedSequence = 0)
    if ($AppliedSequence -le 0 -or $Sequence -le $AppliedSequence) { return $false }
    if ($null -eq $Manifest -or $Manifest -isnot [System.Management.Automation.PSCustomObject]) { return $false }
    $p = $Manifest.PSObject.Properties['rollback']
    if (-not $p) { return $false }
    return ($p.Value -is [bool] -and $p.Value -eq $true)
}

function Select-PimInvardiaRingOrPatch {
    <#
      PURE. IMAGE-PATCH-FOR-RUNNING-CODE-1 point 4: "the updater takes the ring's version when it may, else the patch". -Verified =
      the ring's verified manifest (Test-PimInvardiaManifest, ok). -Patch = Get-PimInvardiaImagePatchChoice's answer ($null = none).
      Returns @{ outcome = 'ring' | 'patch' | 'hold' | 'attention' | 'ahead'; v (the manifest to take); reason }.
      The ring's version is NOT taken when it is held (manual step / minimum version), a refused major jump, or older than this
      install already runs (ahead) -- only then an ok patch is taken; otherwise the old answer stands, unchanged.
      Point 4 also: at the sequence already applied, a ring manifest whose version is not newer than a running image patch
      (x.y.z.N) never takes the patch away -- 'ahead', even with -AllowDowngrade.
    #>
    param([Parameter(Mandatory)][hashtable]$Verified, [AllowNull()][hashtable]$Patch, [AllowEmptyString()][string]$RunningVersion = '',
          [AllowEmptyString()][string]$HighestKnownVersion = '', [int]$AppliedSequence = 0, [switch]$AllowDowngrade, [switch]$AllowMajor,
          [string]$RingLabel = 'the ring',
          # SEC-LANE-HOLD-1 (framework SEC-LANE-1 v2): this environment is HELD (PIM_UPDATE_HOLD=1) -- only an image-only patch of
          # the running version may be taken (the ring's version when it is one, else an ok patch); anything else is 'hold' and
          # NOTHING is fetched (feature releases stay held).
          [switch]$SecurityOnly)
    $v = $Verified
    $pOk = [bool]($Patch -and $Patch.ok)
    $run = "$RunningVersion".Trim()
    $toPatch = { param($why) @{ outcome = 'patch'; v = $Patch.verified
        reason = "$why -- takes the image-only patch $($Patch.verified.version) of the running $($Patch.patchOf) instead (signed, patchOf $($Patch.patchOf), the same code with new Microsoft base images; no schema step)" } }
    $withP = { param($r) if ($Patch -and $Patch.offered -and -not $Patch.ok) { "$r -- $($Patch.reason)" } else { $r } }
    if ($SecurityOnly) {
        $hpre = 'this environment is HELD (PIM_UPDATE_HOLD=1)'
        if (-not $v.hold -and (Test-PimInvardiaPatchIsImageOnly -Running $run -Target $v.version)) {
            return @{ outcome = 'ring'; v = $v; reason = "$($v.reason) -- $hpre -- the security patch $($v.version) is applied anyway; feature releases stay held" }
        }
        if ($pOk) { return (& $toPatch "$hpre -- $RingLabel's $($v.version) is a feature release and stays held") }
        return @{ outcome = 'hold'; v = $v; reason = (& $withP "$hpre -- $RingLabel's $($v.version) is not an image-only security patch of the running $(if ($run) { $run } else { '(unknown)' }); feature releases stay held, nothing moves") }
    }
    if ($v.hold) {
        if ($pOk) { return (& $toPatch $v.reason) }
        return @{ outcome = 'hold'; v = $v; reason = (& $withP $v.reason) }
    }
    $mj = Test-PimUpdateMajorJump -RunningVersion "$(if ($run) { $run } else { $HighestKnownVersion })" -Target $v.version -AllowMajor:$AllowMajor
    if (-not $mj.ok) {
        if ($pOk) { return (& $toPatch "$($v.reason) -- $($mj.reason)") }
        return @{ outcome = 'attention'; v = $v; reason = (& $withP "$($v.reason) -- $($mj.reason)") }
    }
    if ($AppliedSequence -gt 0 -and $v.sequence -eq $AppliedSequence -and $run -match '^\d+\.\d+\.\d+\.\d+$' -and (Compare-PimReleaseVersion $v.version $run) -le 0) {
        $why = "$($v.reason) -- at the sequence already applied ($AppliedSequence), $($v.version) is not newer than the running image patch ${run}: nothing moves"
        if ($pOk) { return (& $toPatch $why) }
        return @{ outcome = 'ahead'; v = $v; reason = (& $withP $why) }
    }
    # 2026-10-09 (BUG-162 kept): an environment rolled AHEAD of its ring is not moved back and nothing is fetched for it.
    # Only a SIGNED ROLLBACK may go down (UPDATER-DOWNGRADE-OVERRIDE-1: no job setting) -- the same rule the update job applies
    # after this. ROLLBACK-MARKER-1 (ROLLBACK-MARK-1): a signed rollback is "rollback": true INSIDE the verified signed bytes
    # (Test-PimInvardiaSignedRollback) -- a higher sequence alone is NOT one (ring releases and waves share one sequence count).
    $signedRollback = Test-PimInvardiaSignedRollback -Manifest $v.manifest -Sequence $v.sequence -AppliedSequence $AppliedSequence
    if ("$HighestKnownVersion".Trim() -and (Compare-PimReleaseVersion $v.version "$HighestKnownVersion".Trim()) -lt 0 -and -not $signedRollback -and -not $AllowDowngrade) {
        $why = "$($v.reason) -- this environment already runs $("$HighestKnownVersion".Trim()), newer than $RingLabel approves: nothing to fetch"
        if ($AppliedSequence -gt 0 -and $v.sequence -gt $AppliedSequence) { $why = "$why (a higher sequence without the signed rollback mark is not a rollback -- it stays put)" }
        if ($pOk) { return (& $toPatch $why) }
        return @{ outcome = 'ahead'; v = $v; reason = (& $withP $why) }
    }
    return @{ outcome = 'ring'; v = $v; reason = $v.reason }
}

# ---- UPDATE-RETRY-AFTER-1: the wait-and-ask-again rule lives in PIM-InvardiaRetry.ps1 (shared with the installer) ------------
. (Join-Path $PSScriptRoot 'PIM-InvardiaRetry.ps1')

# ---- framework 8.18 UPDATE-NOW -- the signal (PIM-UpdateNow.ps1 decides what it means) ------------------------------
# GET <base>/api/updates/pim-manager/signal?ring=N, the SAME install key header as the manifest pull, If-None-Match with
# the ETag of the last answer. 200 { updateNow; version; raisedAt; by; scope } + ETag, 304 unchanged. Never throws.
function Invoke-PimInvardiaSignalHttp {
    <# The real seam: one GET, 15 s, @{ status; body; etag; error }. A non-2xx (304 / 404 / 5xx) is a status, never a throw. #>
    param([Parameter(Mandatory)][string]$Url, [hashtable]$Headers = @{})
    try {
        $r = Invoke-WebRequest -Uri $Url -Method GET -Headers $Headers -TimeoutSec 15 -UseBasicParsing -ErrorAction Stop
        $et = ''; try { $et = "$(@($r.Headers['ETag'])[0])".Trim() } catch { $et = '' }
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; etag = $et; error = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $ra = ''; try { $ra = Get-PimInvardiaRetryAfterHeader -Response $_.Exception.Response } catch { $ra = '' }
        return @{ status = $code; body = $null; etag = ''; error = ((("$($_.Exception.Message)") -split "`n")[0]); retryAfter = $ra }
    }
}

function Invoke-PimInvardiaUpdateSignal {
    <#
      Ask Invardia whether an "update now" is raised for this environment's ring (or this environment). -Http { param($Url,
      $Headers) } -> @{ status; body; etag } (default Invoke-PimInvardiaSignalHttp). No install key = NO call (status 0,
      reason 'no install key'). Never throws.
      -Retry / -Sleep: UPDATE-RETRY-AFTER-1 (Invoke-PimInvardiaRetry). Default OFF: the signal is read by the 15-minute quick
      check (its answer is final; the next slot asks again).
    #>
    param([scriptblock]$Http, [string]$BaseUrl = '', [AllowEmptyString()][string]$InstallKey = '', [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [AllowEmptyString()][string]$ETag = '',
          [bool]$Retry = $false, [scriptblock]$Sleep)
    if (-not "$InstallKey".Trim()) { return @{ status = 0; body = $null; etag = ''; error = 'no install key' } }
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:PimInvardiaDefaultBase }
    if ($base -notmatch '^(?i)https://') { return @{ status = 0; body = $null; etag = ''; error = 'the update address is not https' } }
    $url = "$base/api/updates/$($script:PimInvardiaProduct)/signal?ring=$Ring"
    $h = @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
    if ("$ETag".Trim()) { $h['If-None-Match'] = "$ETag".Trim() }
    $rr = Invoke-PimInvardiaRetry -Retry $Retry -Sleep $Sleep -What 'the update-now signal' -Call {
        try {
            if ($Http) { & $Http $url $h } else { Invoke-PimInvardiaSignalHttp -Url $url -Headers $h }
        } catch { @{ status = 0; body = $null; etag = ''; error = ((("$($_.Exception.Message)") -split "`n")[0]) } }
    }
    $a = $rr.answer
    if ($a -is [System.Collections.IDictionary]) { $a['attempts'] = $rr.attempts; $a['busy'] = $rr.busy }
    return $a
}

# ---- UPDATE-NOW-HEAD (Invardia 2026-11-03, "Quicker updates") -- the quick check ------------------
# POST <base>/api/updates/pim-manager/head, the SAME install key header (+ X-Invardia-Install-Id) and the SAME licence text as
# the manifest pull, body { kind; licence; ring }. 200 { version; sequence; wave?; expedite? }; refusals as the manifest pull
# (401 / 403 / 422); 404 = an older Invardia without /head (PIM-UpdateNow.ps1 then asks GET /signal). Writes nothing at
# Invardia. The quick check's /head is ONE call (its answer final; the next 15-minute slot is the retry); the nightly run's
# ring check (Resolve-PimInvardiaRingAuthority -Retry $true) waits and asks again (UPDATE-RETRY-AFTER-1).
function Invoke-PimInvardiaHeadHttp {
    <#
      The real seam: one JSON POST, 15 s, @{ status; body; error }. Unlike the manifest pull's helper it also reads the BODY
      of a refusal (401 / 403 / 422 -- ErrorDetails on PowerShell 7 and Windows PowerShell 5.1), so a 403 licence is told
      from a 403 installKeyBound / ring. A non-2xx is a status, never a throw.
    #>
    param([string]$Method = 'POST', [Parameter(Mandatory)][string]$Url, $Body, [hashtable]$Headers = @{})
    $a = @{ Method = $Method; Uri = $Url; Headers = $Headers; ContentType = 'application/json; charset=utf-8'; TimeoutSec = 15; UseBasicParsing = $true }
    if ($null -ne $Body) { $a['Body'] = ($Body | ConvertTo-Json -Depth 6 -Compress) }
    try {
        $r = Invoke-WebRequest @a -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; error = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $b = $null
        try { $t = "$($_.ErrorDetails.Message)".Trim(); if ($t.StartsWith('{')) { $b = $t | ConvertFrom-Json } } catch { $b = $null }
        $ra = ''; try { $ra = Get-PimInvardiaRetryAfterHeader -Response $_.Exception.Response } catch { $ra = '' }
        return @{ status = $code; body = $b; error = ((("$($_.Exception.Message)") -split "`n")[0]); retryAfter = $ra }
    }
}

function Test-PimFeatureUpdatesOffTold {
    <# PURE. SEC-LANE-OFFER-2 (UPDATE-1.6 (g)): does THIS update call tell Invardia that updates are switched off here (featureUpdatesOff)?
       The field goes with every update call while the switch is off and is left out while it is on: Invardia knows a change from the first
       call after it. It only says what is so; what may be installed is decided here as before (Get-PimUpdateSwitchDecision).
       Yes only when the switch was READ and is stored off (-State, Get-PimUpdateSwitchState), and the version that runs is known. No when an
       update to another version has begun here (-BegunVersion; on the on-premises worker: the version the installation itself runs): that one
       is finished, and with the field Invardia would not offer it. No for the owner's forced update (-Forced). #>
    param([AllowNull()][object]$State, [AllowEmptyString()][AllowNull()][string]$RunningVersion = '', [AllowEmptyString()][AllowNull()][string]$BegunVersion = '', [bool]$Forced = $false)
    if ($Forced -or $null -eq $State -or -not $State.read -or -not @($State.off | Where-Object { "$_".Trim() }).Count) { return $false }
    if (-not (ConvertTo-PimInvardiaRunningVersion -Version $RunningVersion)) { return $false }
    $code = { param($v) if ("$v".Trim() -match '^[vV]?(\d+\.\d+\.\d+)(\.\d+)?$') { $Matches[1] } else { '' } }
    $bg = & $code $BegunVersion
    return [bool](-not $bg -or $bg -ceq (& $code $RunningVersion))
}
function Set-PimInvardiaNothingWhileOff {
    <# SEC-LANE-OFFER-2: Invardia's 204 to an install that said its updates are switched off = no security release waits. The target is then
       the version that RUNS, so the run goes on to its checks and its converge steps exactly as on a night with nothing new. -Result is the
       pull's own answer (changed and returned). #>
    param([Parameter(Mandatory)][hashtable]$Result, [Parameter(Mandatory)][string]$RunningVersion)
    $Result.ok = $true; $Result.served = $true; $Result.version = $RunningVersion.Trim(); $Result['nothingWhileOff'] = $true
    $Result.reason = 'updates are switched off at this installation, and Invardia has no security release waiting for it'
    return $Result
}
function Invoke-PimInvardiaUpdateHead {
    <#
      One POST, never throws: @{ status; body; error }. -Http { param($Method, $Url, $Body, $Headers) } (default
      Invoke-PimInvardiaHeadHttp). No install key / no licence = NO call (status 0, error 'no install key' / 'no licence').
      Neither the key nor the licence is ever put in 'error' or any other returned text.
      RING-AUTHORITY-1 (framework, owner 2026-11-30): -Ring -1 (the default) = the body carries NO ring -- Invardia answers for
      the install's RECORDED ring and names it (body.ring, ringSource 'record'). Only kind code (Pro) asks ring-less; a
      Community install (kind community) stays on its own Community channel ring and must pass it (point 1: out of scope).
      Resolve-PimInvardiaRingAuthority decides what a ring-less answer means (409 noRingOnRecord / 422 fields ring -> own ring).
      -Retry / -Sleep: UPDATE-RETRY-AFTER-1 (Invoke-PimInvardiaRetry); default OFF (the quick check's first call is final).
    #>
    param([scriptblock]$Http, [string]$BaseUrl = '', [AllowEmptyString()][string]$InstallKey = '', [AllowEmptyString()][AllowNull()][string]$LicenceText = '',
          [ValidateRange(-1, 3)][int]$Ring = -1, [AllowEmptyString()][AllowNull()][string]$InstallId = '', [string]$Kind = 'code',
          [bool]$Retry = $false, [scriptblock]$Sleep,
          # IMAGE-PATCH-FOR-RUNNING-CODE-1: the running code version -> body `runningVersion` (Pro AND Community; PIM reads only
          # /head, so its first ask starts Invardia's making of the patch manifest). Unknown / malformed = left out.
          [AllowEmptyString()][AllowNull()][string]$RunningVersion = '',
          # SEC-LANE-OFFER-2: updates switched off here -> body `featureUpdatesOff: true`, only beside a readable runningVersion
          [bool]$FeatureUpdatesOff = $false)
    # COMMUNITY-CLAIM-ON-YES (Invardia 2026-11-11): -Kind community = a Community install with its key -- NO licence is needed
    # or sent; Invardia answers the "Update now" mark the same way. Kind code (Pro) is unchanged: no licence = no call.
    $community = ("$Kind" -eq 'community')
    if (-not "$InstallKey".Trim()) { return @{ status = 0; body = $null; error = 'no install key' } }
    if (-not $community -and -not "$LicenceText".Trim()) { return @{ status = 0; body = $null; error = 'no licence' } }
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:PimInvardiaDefaultBase }
    if ($base -notmatch '^(?i)https://') { return @{ status = 0; body = $null; error = 'the update address is not https' } }
    $url = "$base/api/updates/$($script:PimInvardiaProduct)/head"
    $h = @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
    $iid = "$InstallId".Trim().ToLowerInvariant()
    if ($iid -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $h['X-Invardia-Install-Id'] = $iid }
    if ($community -and $Ring -lt 0) { return @{ status = 0; body = $null; error = 'no Community ring' } }
    $body = if ($community) { [ordered]@{ kind = 'community'; ring = $Ring } }
            elseif ($Ring -lt 0) { [ordered]@{ kind = $Kind; licence = "$LicenceText" } }
            else { [ordered]@{ kind = $Kind; licence = "$LicenceText"; ring = $Ring } }
    $hRun = ConvertTo-PimInvardiaRunningVersion -Version $RunningVersion
    if ($hRun) { $body['runningVersion'] = $hRun; if ($FeatureUpdatesOff) { $body['featureUpdatesOff'] = $true } }
    $rr = Invoke-PimInvardiaRetry -Retry $Retry -Sleep $Sleep -What 'the update head check' -Call {
        $r = $null
        try {
            if ($Http) { $r = & $Http 'POST' $url $body $h }
            else { $r = Invoke-PimInvardiaHeadHttp -Method 'POST' -Url $url -Body $body -Headers $h }
        } catch { $r = @{ status = 0; body = $null; error = 'the request failed' } }
        $r
    }
    $r = $rr.answer
    $code = 0; try { $code = [int](Get-PimInvardiaAnswerField $r 'status') } catch { $code = 0 }
    # the error text is a transport message; scrub anything that could carry the key or the licence before it goes anywhere
    $err = ((("$(Get-PimInvardiaAnswerField $r 'error')") -split "`n")[0])
    if ($err -and ($err.Contains("$InstallKey".Trim()) -or ("$LicenceText" -and $err.Contains("$LicenceText")))) { $err = 'the request failed' }
    return @{ status = $code; body = (Get-PimInvardiaAnswerField $r 'body'); error = $err; retryAfter = "$(Get-PimInvardiaAnswerField $r 'retryAfter')"
              attempts = $rr.attempts; busy = $rr.busy; giveUp = $rr.giveUp; ringless = (-not $community -and $Ring -lt 0) }
}

# ---- RING-AUTHORITY-1 (framework; owner decision 2026-11-30 "Invardia's record (Recommended)") ----------------------------
# The ring a PRO install runs is Invardia's RECORD of it. The updater asks POST /head WITHOUT a ring; Invardia answers for the
# recorded ring and names it ({ version; sequence; ring; ringSource: 'record' }). The install's own ring (PIM_UPDATE_RING) is
# used ONLY when: Invardia cannot be reached (no answer, 408, 5xx, timeout -- 503 included, after UPDATE-RETRY-AFTER-1; a 429
# is NOT unreachable: "slow down" = give up this check, no ring, never the own ring -- 4(c) made precise 2026-12-05),
# /head answers 409 { error: 'noRingOnRecord' }, or an OLD server answers 422 { fields: ['ring'] } -- then the call is made
# again WITH the own ring (the old contract) and that ring is kept for the run. 401 / 403 / 404 (and any other refusal) are a
# REFUSAL: never a reason to fall back -- nothing is pulled. A 200 without a usable ring is MALFORMED (4(c), Invardia
# 2026-12-04): nothing changes that run, no fallback, no second call, said. The anonymous Community channel is out of scope.
function Resolve-PimInvardiaRingAuthority {
    <#
      One decision, every seam injected (-Http as Invoke-PimInvardiaUpdateHead takes it). Never throws.
      Returns @{ ring ('0'..'3', or '' = none usable); ringSource ('record' | 'own' | ''); head (the /head answer the caller
      uses -- the ring-less one, or the repeat with the own ring); refused; malformed; busy; calls; line }.
      refused (401 / 403 / 404 / another 4xx) and malformed (a 200 without a usable ring) both mean: nothing is pulled this
      run, the own ring is NOT used (ring '' and ringSource '').
    #>
    param([scriptblock]$Http, [string]$BaseUrl = '', [AllowEmptyString()][string]$InstallKey = '', [AllowEmptyString()][AllowNull()][string]$LicenceText = '',
          [AllowEmptyString()][AllowNull()][string]$InstallId = '', [AllowEmptyString()][AllowNull()][string]$OwnRing = '',
          [bool]$Retry = $false, [scriptblock]$Sleep,
          # IMAGE-PATCH-FOR-RUNNING-CODE-1: the running code version, sent on both head calls (Invoke-PimInvardiaUpdateHead)
          [AllowEmptyString()][AllowNull()][string]$RunningVersion = '',
          # RING-AUTHORITY-1 4(c) (REVIEW-3182-MINORS A1, 3.1.88): the caller's licence READ failed (the store answered with an
          # error -- not "no licence stored"). Doubt = nothing changes: no Invardia call, NO own ring, nothing pulled this run.
          [AllowEmptyString()][AllowNull()][string]$LicenceReadError = '',
          [bool]$FeatureUpdatesOff = $false)   # SEC-LANE-OFFER-2 (Invoke-PimInvardiaUpdateHead)
    $own = -1; if (-not [int]::TryParse("$OwnRing".Trim(), [ref]$own) -or $own -lt 0 -or $own -gt 3) { $own = -1 }
    $res = @{ ring = ''; ringSource = ''; head = $null; refused = $false; malformed = $false; busy = $false; unread = $false; calls = 0; line = '' }
    if ("$LicenceReadError".Trim()) {
        $one = (("$LicenceReadError" -split "`n")[0]).Trim(); if ($one.Length -gt 160) { $one = $one.Substring(0, 160) }
        $res.refused = $true; $res.unread = $true
        $res.line = "update ring: the licence could not be read from the store ($one) -- nothing changes this run (no Invardia call, no fallback to the own ring, nothing pulled); asked again on the next run"
        return $res
    }
    $ownTxt = $(if ($own -ge 0) { "its own ring $own" } else { "its own ring (none set: PIM_UPDATE_RING '$OwnRing')" })
    $common = @{ Http = $Http; BaseUrl = $BaseUrl; InstallKey = $InstallKey; LicenceText = $LicenceText; InstallId = $InstallId; Kind = 'code'; Sleep = $Sleep; RunningVersion = $RunningVersion; FeatureUpdatesOff = $FeatureUpdatesOff }
    $h = Invoke-PimInvardiaUpdateHead @common -Ring -1 -Retry $Retry
    $res.head = $h; $res.busy = [bool]$h.busy
    $st = [int]$h.status
    $hErr = "$($h.error)"
    $why = ''
    if ($st -eq 0 -and $hErr -in @('no install key', 'no licence', 'the update address is not https')) {
        # nothing was sent (no key / no licence / not https): the install's own ring, as when Invardia cannot be reached
        $res.ringSource = 'own'; if ($own -ge 0) { $res.ring = "$own" }
        $res.line = "update ring: Invardia was not asked ($hErr) -- this run uses $ownTxt"
        return $res
    }
    $res.calls = [int]$h.attempts
    $b = $h.body
    $bErr = "$(Get-PimInvardiaAnswerField $b 'error')"
    $bFields = @(@(Get-PimInvardiaAnswerField $b 'fields') | Where-Object { $null -ne $_ } | ForEach-Object { "$_" })
    $repeat = $false
    if ($st -eq 200) {
        $rv = Get-PimInvardiaAnswerField $b 'ring'
        $rn = -1
        # RING-AUTHORITY-1 4(c): `ring` is always a JSON NUMBER 0-3; text counts as malformed (as
        # EPS). The JSON paths here (ConvertFrom-Json in Invoke-PimInvardiaHeadHttp / Invoke-PimLicenceHttp) give an integer as
        # [int] (Windows PowerShell 5.1) or [long] (PowerShell 7); a fraction (1.5, and 2.0 too) comes back as [decimal] (5.1)
        # or [double] (7) -- so ONLY [int] / [long] in 0..3 is a ring: '1', ' 2 ', 1.5 and 2.0 are all malformed.
        if (($rv -is [int] -or $rv -is [long]) -and $rv -ge 0 -and $rv -le 3) {
            $rn = [int]$rv
            $res.ring = "$rn"; $res.ringSource = 'record'
            $res.line = "update ring: $rn, Invardia's record of this install$(if ($own -ge 0 -and $own -ne $rn) { " (its own setting says $own -- the record wins)" })"
            return $res
        }
        # RING-AUTHORITY-1 4(c) (Invardia 2026-12-04): a 200 WITHOUT a usable ring (missing, not 0-3, unparsable) is a
        # MALFORMED answer -- doubt = nothing changes: no update, NO fallback to the own ring, NO second call; said, and asked
        # again on the next run.
        $res.malformed = $true
        # the server's raw value is never echoed: only what KIND of value it was
        $rvKind = $(if ($null -eq $rv) { 'no ring' } elseif ($rv -is [string]) { 'a text value' } elseif ($rv -is [int] -or $rv -is [long]) { 'a number outside 0-3' }
                    elseif ($rv -is [double] -or $rv -is [decimal] -or $rv -is [single]) { 'a fractional number' } else { 'a value of another type' })
        $res.line = "update ring: Invardia's head answer named no usable ring ($rvKind) -- a malformed answer: nothing changes this run (no update, no fallback to the own ring); asked again on the next run"
        return $res
    }
    elseif ($st -eq 409 -and $bErr -eq 'noRingOnRecord') { $why = 'Invardia has no ring on record for this install (409 noRingOnRecord)'; $repeat = $true }
    elseif ($st -eq 422 -and ($bFields -contains 'ring')) { $why = 'an older Invardia asks for the ring (422) -- the older contract'; $repeat = $true }
    elseif ($st -eq 429) {
        # RING-AUTHORITY-1 4(c) made precise (Invardia 2026-12-05): a 429 is NOT "unreachable" -- Invardia answered "slow down".
        # UPDATE-RETRY-AFTER-1 already waited (<= 120 s) and asked again where this check may; a 429 still standing = give up
        # THIS check: no ring, NEVER the own ring, nothing pulled (busy: no further Invardia call); asked at the next check.
        $res.busy = $true
        $res.line = "update ring: Invardia asked to slow down (HTTP 429$(if ($h.giveUp -eq 'slow-down') { ', a long or unreadable Retry-After' })) -- this check gives up; the own ring is never used on a 429; asked again at the next check"
        return $res
    }
    elseif ($st -eq 0 -or $st -ge 500 -or $st -eq 408) {
        $why = $(if ($st -eq 0) { 'Invardia could not be reached' } else { "Invardia answered HTTP $st" })
        if ($h.busy) { $why = "$why$(if ($h.giveUp -eq 'slow-down') { ' and asked to slow down' }) -- no further Invardia call in this check" }
    }
    else {
        # 401 / 403 / 404 / any other refusal (RING-AUTHORITY-1 4(c), as EPS Resolve-EpsUpdateRing): NEVER a reason to fall
        # back -- the install's own ring is not used, nothing is pulled
        $res.refused = $true
        $res.line = "update ring: Invardia refused the head check (HTTP $st$(if ($bErr) { " $bErr" })) -- the own ring is never used on a refusal; nothing is pulled"
        return $res
    }
    $res.ringSource = 'own'; if ($own -ge 0) { $res.ring = "$own" }
    $res.line = "update ring: $why -- this run uses $ownTxt"
    # a check already met a 503 / 429 makes no further Invardia call (UPDATE-RETRY-AFTER-1) -- never the repeat either
    if (-not $repeat -or $own -lt 0 -or $h.busy) { return $res }
    $h2 = Invoke-PimInvardiaUpdateHead @common -Ring $own -Retry $Retry
    $res.head = $h2; $res.calls += [int]$h2.attempts; $res.busy = [bool]$h2.busy
    # the repeat counts refusals exactly as the first call: anything that is not 2xx and not
    # "Invardia not reached" (0, 408, 429, 5xx) is a refusal -- 404 and a second 409 / 422 included; nothing is pulled
    $st2 = [int]$h2.status
    if ($st2 -eq 429) {
        # 4(c) precise: a 429 on the repeat is "slow down" too -- give up this check, never the own ring
        $res.ring = ''; $res.ringSource = ''; $res.busy = $true
        $res.line = "update ring: Invardia asked to slow down on the repeat with the own ring (HTTP 429) -- this check gives up; asked again at the next check"
        return $res
    }
    if (-not (($st2 -ge 200 -and $st2 -lt 300) -or $st2 -eq 0 -or $st2 -eq 408 -or $st2 -eq 429 -or $st2 -ge 500)) {
        $res.refused = $true; $res.ring = ''; $res.ringSource = ''
        $res.line = "update ring: Invardia refused the head check with the own ring (HTTP $st2) -- nothing is pulled"
    }
    return $res
}

function Get-PimUpdateNowHeadAnswer {
    <#
      PURE (RING-AUTHORITY-1 4(c), REVIEW-3182-MINORS B4, 3.1.88). Which /head answer the 15-minute quick check uses.
        a Pro ('code') install whose ring check already asked /head:
          the check was malformed (a 200 without a usable ring) or could not read the licence -> 'none': NO answer (status 0
                                     + the reason), never the doubtful body and never a second call
          otherwise -> 'ring-check': that same answer, asked ONCE (a refusal stays its 4xx: the quick check says it as one)
        anything else (Community, or no ring check this run)               -> 'ask': the caller asks with its channel ring
      Returns @{ use; answer }.
    #>
    param([AllowNull()][object]$RingAuth, [AllowEmptyString()][string]$HeadKind = '')
    if ("$HeadKind" -eq 'code' -and $null -ne $RingAuth) {
        $f = { param($n) if ($RingAuth -is [System.Collections.IDictionary]) { $RingAuth[$n] } elseif ($RingAuth.PSObject.Properties[$n]) { $RingAuth.$n } else { $null } }
        if ([bool](& $f 'malformed') -or [bool](& $f 'unread')) {
            $why = $(if ([bool](& $f 'unread')) { 'the licence could not be read' } else { 'Invardia''s head answer was malformed' })
            return @{ use = 'none'; answer = @{ status = 0; error = "ring check: $why -- not used this run" } }
        }
        if ($null -ne (& $f 'head')) { return @{ use = 'ring-check'; answer = (& $f 'head') } }
    }
    return @{ use = 'ask'; answer = $null }
}

function Save-PimInvardiaArchive {
    <#
      The archive download under UPDATE-RETRY-AFTER-1: one GET per attempt (-Get { param($Url, $OutFile, $TimeoutSeconds) } ->
      @{ status; error; retryAfter }, default Invoke-PimInvardiaArchiveGet), a 503 / 429 waits Retry-After and asks again (3
      attempts, > 120 s = give up this check), then the SAME proof as the shared verifier (Test-InvardiaArchiveFile: zip magic,
      signed size, SHA-256). The shared Save-InvardiaArchive stays byte-identical (UPDATE-1); it cannot see a status or header.
      @{ ok; bytes; reason; attempts; busy }. The download token (?t=...) never reaches a returned text.
    #>
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$OutFile, [Parameter(Mandatory)][string]$ExpectedSha256, [int64]$ExpectedSize = 0, [int]$TimeoutSeconds = 300,
          [bool]$Retry = $true, [scriptblock]$Sleep, [scriptblock]$Get)
    $rr = Invoke-PimInvardiaRetry -Retry $Retry -Sleep $Sleep -What 'the archive download' -Call {
        if ($Get) { & $Get $Url $OutFile $TimeoutSeconds } else { Invoke-PimInvardiaArchiveGet -Url $Url -OutFile $OutFile -TimeoutSeconds $TimeoutSeconds }
    }
    $a = $rr.answer
    $st = 0; try { $st = [int](Get-PimInvardiaAnswerField $a 'status') } catch { $st = 0 }
    if ($st -lt 200 -or $st -gt 299) {
        $why = "$(Get-PimInvardiaAnswerField $a 'error')" -replace '\?t=[^\s''"]+', '?t=***'
        if (-not $why) { $why = "HTTP $st" }
        if ($rr.attempts -gt 1) { $why = "$why (asked $($rr.attempts) times)" }
        if ($rr.giveUp -eq 'slow-down') { $why = "$why -- $($rr.line)" }
        return @{ ok = $false; bytes = 0; reason = "download failed: $why"; attempts = $rr.attempts; busy = $rr.busy }
    }
    $t = Test-InvardiaArchiveFile -Path $OutFile -ExpectedSha256 $ExpectedSha256 -ExpectedSize $ExpectedSize
    $t['attempts'] = $rr.attempts; $t['busy'] = $false
    return $t
}
function Invoke-PimInvardiaArchiveGet {
    <# The real seam: one download to -OutFile, @{ status; error; retryAfter }. A non-2xx is a status, never a throw. #>
    # -Headers: the install key of an earlier release's own address; it is never sent on to another address (no redirect is followed then)
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$OutFile, [int]$TimeoutSeconds = 300, [hashtable]$Headers = @{})
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.ServicePointManager]::SecurityProtocol } catch { }
    try {
        $agMore = @{}; if ($Headers.Count) { $agMore = @{ Headers = $Headers; MaximumRedirection = 0 } }
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec $TimeoutSeconds -ErrorAction Stop @agMore
        return @{ status = 200; error = ''; retryAfter = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $ra = ''; try { $ra = Get-PimInvardiaRetryAfterHeader -Response $_.Exception.Response } catch { $ra = '' }
        return @{ status = $code; error = ("$($_.Exception.Message)" -replace '\?t=[^\s''"]+', '?t=***'); retryAfter = $ra }
    }
}
function Test-PimInvardiaArchiveFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ExpectedSha256, [int64]$ExpectedSize = 0)
    Test-InvardiaArchiveFile -Path $Path -ExpectedSha256 $ExpectedSha256 -ExpectedSize $ExpectedSize
}


function ConvertTo-PimBuildContextFromZip {
    <#
      The release zip (top folder pim-manager-src-<v>/, repo-root shaped inside) -> the tar.gz build context the registry
      build takes (.dockerignore + SOLUTIONS/PIM4EntraPS at its root, the shape Publish-PimSourceArchive has always made).
      Refuses a zip whose SOLUTIONS/PIM4EntraPS/VERSION is not the manifest's version. @{ ok; path; reason }.
    #>
    param([Parameter(Mandatory)][string]$ZipPath, [Parameter(Mandatory)][string]$OutFile, [Parameter(Mandatory)][string]$Version)
    $work = Join-Path ([IO.Path]::GetTempPath()) ("pim-inv-{0}" -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
    try {
        Expand-Archive -LiteralPath $ZipPath -DestinationPath $work -Force
        $top = Join-Path $work "$($script:PimInvardiaProduct)-src-$Version"
        if (-not (Test-Path -LiteralPath $top)) { return @{ ok = $false; path = ''; reason = "the archive has no top folder $($script:PimInvardiaProduct)-src-$Version/" } }
        $vf = Join-Path $top 'SOLUTIONS/PIM4EntraPS/VERSION'
        if (-not (Test-Path -LiteralPath $vf)) { return @{ ok = $false; path = ''; reason = 'the archive holds no SOLUTIONS/PIM4EntraPS (not repo-root shaped)' } }
        $inside = "$(Get-Content -Raw -LiteralPath $vf)".Trim()
        if ($inside -ne $Version) { return @{ ok = $false; path = ''; reason = "the archive holds version $inside, the signed manifest says $Version" } }
        $items = @('SOLUTIONS'); if (Test-Path -LiteralPath (Join-Path $top '.dockerignore')) { $items = @('.dockerignore') + $items }
        # SECURE-WEB-1 ONE STANDARD (a) (2026-11-19): the retired sign-in front is never built -- the context is the solution
        # only, even when an older archive still carries FRAMEWORK/signin-front (the Manager build never read it).
        Push-Location -LiteralPath $top
        try {
            # A RELATIVE output name, then a move: GNU tar reads 'C:' in an absolute Windows path as a remote host.
            & tar -czf 'context.tar.gz' @items
            if ($LASTEXITCODE -ne 0) { return @{ ok = $false; path = ''; reason = "tar failed (exit $LASTEXITCODE)" } }
        } finally { Pop-Location }
        Move-Item -LiteralPath (Join-Path $top 'context.tar.gz') -Destination $OutFile -Force
        return @{ ok = $true; path = $OutFile; reason = '' }
    } catch { return @{ ok = $false; path = ''; reason = "the archive could not be unpacked: $($_.Exception.Message)" } }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

function ConvertTo-PimInvardiaLicenceText {
    <# PURE. pim.Settings 'License' as Get-PimSqlSetting returns it (a string, or the parsed document) -> the file text,
       exactly as Get-PimLicenseFromStore does. Invardia compares the payload + signature, never the formatting. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    return (ConvertTo-Json -InputObject $Value -Depth 6 -Compress)
}

function Resolve-PimInvardiaInstallKey {
    <# The install key, from pim.Settings 'InvardiaInstallKey' only (DATA-PIM-011; claimed, registered by a person, or copied
       once from the Container Apps secret PIM_UPLINK_KEY by Copy-PimInstallKeyFromEnvironment). '' = none.
       COMMUNITY-CLAIM-ON-YES: a Community install whose choice 'Connect this install to Invardia' is OFF (pim.Settings
       'InvardiaConnect' { connect = false }) keeps a key it claimed earlier but does not USE it: '' here, so the heartbeat,
       the update track, Update now and every other Invardia call stay anonymous / off. Only that explicit 'no' counts (a
       Pro install never has the record), and not for the key that was delivered as the install's own secret: that one always
       counted, whatever the choice says, and still does (pim.Settings 'InvardiaInstallKeySource' names it by its hash). #>
    param([scriptblock]$GetSetting)
    $k = ''
    if ($GetSetting) {
        try { $k = "$(& $GetSetting 'InvardiaInstallKey')".Trim() } catch { $k = '' }
        if ($k -and (Get-PimCommunityConnectChoice -GetSetting $GetSetting) -eq 'no' -and -not (Test-PimInstallKeyDelivered -Key $k -GetSetting $GetSetting)) { return '' }
    }
    if ($k -match '^inv-[A-Za-z0-9_-]{20,100}$') { return $k }
    return ''
}

# ---- DATA-PIM-011: the install key lives in SQL; a key that only the environment holds is copied ONCE ---------------------
function Get-PimInstallKeySourceSettingName { <# PURE. LITERAL. The pim.Settings row that says the key was copied: { source; keyHash; atUtc } -- never the key. #> return 'InvardiaInstallKeySource' }
function Get-PimInstallKeyHash { <# PURE. A short name for one key (the first 16 hex characters of its SHA-256): tells two keys apart, never gives one back. #> param([AllowEmptyString()][string]$Key)
    $sha = [Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$Key"))).Replace('-', '').ToLowerInvariant().Substring(0, 16)) } finally { $sha.Dispose() } }

function Get-PimInstallKeySource {
    <# The recorded copy -> @{ source; keyHash } or $null (none). THROWS when the store cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting)
    $v = & $GetSetting (Get-PimInstallKeySourceSettingName)
    if ($v -is [string]) { if (-not $v.Trim().StartsWith('{')) { return $null }; try { $v = $v | ConvertFrom-Json } catch { return $null } }
    if ($null -eq $v) { return $null }
    $src = $(if ($v -is [System.Collections.IDictionary]) { $v['source'] } else { $v.source }); $h = $(if ($v -is [System.Collections.IDictionary]) { $v['keyHash'] } else { $v.keyHash })
    if ("$src" -ne 'environment') { return $null }
    return @{ source = 'environment'; keyHash = "$h" }
}

function Test-PimInstallKeyDelivered {
    <# Is -Key the one that was delivered as this install's own secret (copied from the environment)? Never throws; unknown = no. #>
    param([AllowEmptyString()][string]$Key, [scriptblock]$GetSetting)
    try { $s = Get-PimInstallKeySource -GetSetting $GetSetting; return [bool]($s -and "$Key" -and "$($s.keyHash)" -ceq (Get-PimInstallKeyHash -Key $Key)) } catch { return $false }
}

function Test-PimInstallKeyCopyPending {
    <#
      $true while this process's environment still holds a key that is not recorded as copied (or that cannot be known). The
      claim cycles ask first: an install that HAS a key never claims a second one because its copy has not worked yet.
    #>
    param([scriptblock]$GetSetting)
    if (-not (Get-PimInstallKeyFromEnvironment)) { return $false }
    if (-not $GetSetting) { return $true }
    try { return ($null -eq (Get-PimInstallKeySource -GetSetting $GetSetting)) } catch { return $true }
}

function Get-PimInstallKeyFromEnvironment { <# THE ONE environment read of the install key, for the copy and nothing else. Its value is never written to a line, an audit row or a message. #> return "$env:PIM_UPLINK_KEY".Trim() }

function Copy-PimInstallKeyFromEnvironment {
    <#
      Copy the install key this process's environment holds into pim.Settings 'InvardiaInstallKey', ONCE per install, before
      anything reads the key (the engine and PIM Manager at start, the updater before its first Invardia call). The secret won
      over a stored key until now, so it replaces a different stored one. Written, read back, audited ('setting.env-import',
      never the value), then recorded in 'InvardiaInstallKeySource' -- from then on the stored key decides and the environment
      is not looked at again. Never throws. -> @{ state; line }:
        none      the environment holds no key          done     copied earlier
        copied    copied (or already equal) now         unusable not an Invardia key: not copied, nothing is claimed over it
        failed    the store did not take it; the next start or run tries again
      Seams: -GetSetting { param($n) }, -SetSetting { param($n, $v) }, -Audit { param($after) }.
    #>
    param([string]$ConnectionString = '', [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null, [scriptblock]$Audit = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $ikEnv = Get-PimInstallKeyFromEnvironment
    if (-not $ikEnv) { return @{ state = 'none'; line = '' } }
    $ikCs = $ConnectionString
    if (-not $GetSetting) { $GetSetting = { param($n) Get-PimSqlSetting -ConnectionString $ikCs -Name $n } }
    if (-not $SetSetting) { $SetSetting = { param($n, $v) Set-PimSqlSetting -ConnectionString $ikCs -Name $n -Value $v } }
    if (-not $Audit) { $Audit = { param($after) Write-PimSqlAuditEvent -ConnectionString $ikCs -Actor 'system:install-key' -ActorSource 'env-import' -Action 'setting.env-import' -Target 'InvardiaInstallKey' -Before $null -After $after } }
    try {
        if ($null -ne (Get-PimInstallKeySource -GetSetting $GetSetting)) { return @{ state = 'done'; line = '' } }
        if ($ikEnv -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return @{ state = 'unusable'; line = 'install key: the secret of this job or app is not an Invardia install key -- not copied; register the key from the customer portal (Settings > Licence)' } }
        $ikCur = "$(& $GetSetting 'InvardiaInstallKey')".Trim()
        $ikHad = [bool]$ikCur; $ikSame = ($ikCur -ceq $ikEnv)
        if (-not $ikSame) {
            [void](& $SetSetting 'InvardiaInstallKey' $ikEnv)
            if ("$(& $GetSetting 'InvardiaInstallKey')".Trim() -cne $ikEnv) { return @{ state = 'failed'; line = 'install key: copied to the store, but it did not read back equal -- tried again next time' } }
        }
        [void](& $Audit ([ordered]@{ env = 'PIM_UPLINK_KEY'; replacedStoredKey = ($ikHad -and -not $ikSame); alreadyEqual = $ikSame; rule = 'one-time copy: settings live in the database (the value is not recorded)' }))
        [void](& $SetSetting (Get-PimInstallKeySourceSettingName) ([pscustomobject][ordered]@{ source = 'environment'; keyHash = (Get-PimInstallKeyHash -Key $ikEnv); atUtc = $NowUtc.ToUniversalTime().ToString('o') }))
        if ($null -eq (Get-PimInstallKeySource -GetSetting $GetSetting)) { return @{ state = 'failed'; line = 'install key: the copy could not be recorded -- tried again next time' } }
        return @{ state = 'copied'; line = "install key: $(if ($ikSame) { 'the store already holds the key of this environment' } else { 'copied from the environment into the store' }), read back equal, audited -- the stored key decides from now on" }
    } catch {
        # the message of a store error, never the value
        $ikErr = ((("$($_.Exception.Message)") -split "`n")[0]).Replace($ikEnv, '***')
        return @{ state = 'failed'; line = "install key: not copied into the store ($ikErr) -- tried again next time" }
    }
}

# ---- COMMUNITY-CLAIM-ON-YES (owner decisions 2026-11-11, framework PRO-COMMUNITY-SAME) ------------------------------------
# Pro and Community install and run the same way. A Community install claims an Invardia install key ONLY on the user's
# yes to ONE question, the same words in every product (Get-PimCommunityConnectQuestion). Yes = the key is claimed through
# Invardia's Community claim route and stored exactly where Pro keeps its key (pim.Settings 'InvardiaInstallKey'); from
# then on the heartbeat, the update track and Update now run as for Pro (they look only at the key). No = anonymous: no
# key, no Update now; everything else the same. The choice is pim.Settings 'InvardiaConnect' { connect; source; atUtc }.
# 🔌 THE CLAIM (Invardia's contract, LIVE 2026-11-11): the SAME route as the Pro claim, POST <base>/api/install-keys/claim,
#    body { product; tenantId; edition = 'community' } and NO licence; the answer has the Pro claim's shape. Get-PimCommunityClaimRoute
#    names it (the one place to change it). An older Invardia without it (404 / 405 / 501) = anonymous + one plain line.
function Get-PimCommunityConnectQuestion { <# PURE. LITERAL. The question, exactly, in every product. #> return 'Connect this install to Invardia: health reports + updates on request' }
function Get-PimCommunityConnectSettingName { <# PURE. LITERAL. #> return 'InvardiaConnect' }
function Get-PimCommunityClaimRoute { <# PURE. LITERAL. THE claim route: POST <base><route> (the Pro claim's route; edition community, no licence). #> return '/api/install-keys/claim' }

function ConvertFrom-PimCommunityConnectValue {
    <# PURE. The stored choice -> 'yes' | 'no' | '' (none recorded / not readable). Only a real boolean counts: { connect =
       $true|$false } (object, dictionary or its JSON text) or a bare boolean. Any other value (a key text, a word) = ''. #>
    param([AllowNull()][object]$Value)
    $v = $Value
    if ($v -is [string]) { $t = $v.Trim(); if (-not $t.StartsWith('{')) { return '' }; try { $v = $t | ConvertFrom-Json -ErrorAction Stop } catch { return '' } }
    if ($v -is [bool]) { return $(if ($v) { 'yes' } else { 'no' }) }
    $c = $null
    if ($v -is [System.Collections.IDictionary]) { if ($v.Contains('connect')) { $c = $v['connect'] } }
    elseif ($null -ne $v -and $v.PSObject.Properties['connect']) { $c = $v.connect }
    if ($c -is [bool]) { return $(if ($c) { 'yes' } else { 'no' }) }
    return ''
}

function Get-PimCommunityConnectChoice {
    <# The recorded choice through -GetSetting { param($Name) }: 'yes' | 'no' | ''. Never throws. #>
    param([scriptblock]$GetSetting)
    if (-not $GetSetting) { return '' }
    $v = $null; try { $v = & $GetSetting (Get-PimCommunityConnectSettingName) } catch { return '' }
    return (ConvertFrom-PimCommunityConnectValue -Value $v)
}

function New-PimCommunityConnectRecord {
    <# PURE. The stored choice: { connect; source = installer|manager; atUtc }. #>
    param([Parameter(Mandatory)][bool]$Connect, [ValidateSet('installer', 'manager')][string]$Source = 'installer', [datetime]$NowUtc = [datetime]::UtcNow)
    return [pscustomobject][ordered]@{ connect = $Connect; source = $Source; atUtc = $NowUtc.ToUniversalTime().ToString('o') }
}

function Resolve-PimCommunityConnectAnswer {
    <#
      PURE (the prompt is a seam). The installer's answer for a COMMUNITY install. Returns @{ connect; source; asked; line }.
        -Mode yes  (-ConnectToInvardia)    -> connect, not asked
        -Mode no   (-NoConnectToInvardia)  -> anonymous, not asked
        -Mode ask  (the default)           -> the question, exactly, through -ReadAnswer { param($Question) } when the run is
                                              -Interactive; y / yes = connect; anything else, no answer, or a run nobody
                                              can answer (not interactive, no reader, the reader throws) = NO.
    #>
    param([ValidateSet('ask', 'yes', 'no')][string]$Mode = 'ask', [bool]$Interactive = $false, [scriptblock]$ReadAnswer)
    $q = Get-PimCommunityConnectQuestion
    $yes = "$q -- yes: the install key is claimed; health reports, the update track and Update now work as for Pro"
    $no = "$q -- no: this install stays anonymous (no install key, no Update now); everything else is the same. Change it later in PIM Manager > Settings > Licence"
    if ($Mode -eq 'yes') { return @{ connect = $true; source = 'parameter'; asked = $false; line = "$yes (-ConnectToInvardia)" } }
    if ($Mode -eq 'no') { return @{ connect = $false; source = 'parameter'; asked = $false; line = "$no (-NoConnectToInvardia)" } }
    if (-not $Interactive -or -not $ReadAnswer) { return @{ connect = $false; source = 'no-answer'; asked = $false; line = "$no (nobody could answer here; -ConnectToInvardia answers yes)" } }
    $a = ''; try { $a = "$(& $ReadAnswer $q)".Trim() } catch { $a = '' }
    if ($a -match '^(?i)(y|yes|j|ja)$') { return @{ connect = $true; source = 'answer'; asked = $true; line = $yes } }
    return @{ connect = $false; source = 'answer'; asked = $true; line = $no }
}

function Invoke-PimCommunityConnectHttp {
    <# The real seam: one JSON POST, 30 s, @{ status; body; error }. A non-2xx is a status (its JSON body read), never a throw. #>
    param([string]$Method = 'POST', [Parameter(Mandatory)][string]$Url, $Body, [hashtable]$Headers = @{})
    $a = @{ Method = $Method; Uri = $Url; Headers = $(if ($Headers) { $Headers } else { @{} }); ContentType = 'application/json; charset=utf-8'; TimeoutSec = 30; UseBasicParsing = $true }
    if ($null -ne $Body) { $a['Body'] = ($Body | ConvertTo-Json -Depth 6 -Compress) }
    try {
        $r = Invoke-WebRequest @a -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; error = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $b = $null; try { $t = "$($_.ErrorDetails.Message)".Trim(); if ($t.StartsWith('{')) { $b = $t | ConvertFrom-Json } } catch { $b = $null }
        # the Retry-After header rides along (as every other Invardia seam), so UPDATE-RETRY-AFTER-1 can
        # give up at once on a value over 120 s or an unreadable one -- without it every 503 / 429 read as "missing" (30 s)
        $ra = ''; try { $ra = Get-PimInvardiaRetryAfterHeader -Response $_.Exception.Response } catch { $ra = '' }
        return @{ status = $code; body = $b; error = ((("$($_.Exception.Message)") -split "`n")[0]); retryAfter = $ra }
    }
}

function New-PimInstallKeyWhoFields {
    <#
      PURE. INSTALL-KEY-WHO-1: the optional fields of an install-key claim that say which installation asks, for Invardia's own staff:
      installId (this install's lasting id), subscriptionId + resourceGroup (from -HostId, the Azure path of the engine job). A value
      that is missing or malformed is left out. A Community claim passes no -HostId: installId only. Returns an ordered map, empty = nothing to add.
    #>
    param([AllowNull()][AllowEmptyString()][string]$InstallId = '', [AllowNull()][AllowEmptyString()][string]$HostId = '')
    $guid = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    $o = [ordered]@{}
    $i = "$InstallId".Trim().ToLowerInvariant(); if ($i -match $guid) { $o['installId'] = $i }
    if ("$HostId".Trim().Trim('"') -match '(?i)^/subscriptions/([^/]+)/resourceGroups/([^/]+)(/|$)') {
        $s = $Matches[1].ToLowerInvariant(); $g = $Matches[2]
        if ($s -match $guid) { $o['subscriptionId'] = $s }
        if ($g -match '^[A-Za-z0-9._()-]{1,90}$' -and -not $g.EndsWith('.')) { $o['resourceGroup'] = $g }
    }
    return $o
}

function Invoke-PimCommunityInstallKeyClaim {
    <#
      One Community claim decision, every seam injected; NEVER throws, never fails an install. Returns @{ action; message }:
        a usable key already here                -> none
        the choice is not 'yes'                  -> none (anonymous by choice: NO call)
        the real tenant id is not known          -> none
        a refusal / keyExists recorded AFTER the latest yes -> none (asked again only when the user says yes again)
        POST <base>/api/install-keys/claim { product = 'pim-manager'; tenantId; edition = 'community' } -- NO licence
             header X-Invardia-Install-Id (when the install has its lasting id), and the same id as installId in the body;
             a 400 / 422 is asked once more without it (INSTALL-KEY-WHO-1). No subscription and no resource group.
          201 / 200 + { key = inv-... }          -> stored as 'InvardiaInstallKey' (where Pro keeps it), 'claimed'
          409 tenantKnown                        -> 'refused': the tenant belongs to a company with a licence -- "claim with
                                                    your licence" (Settings > Licence); NOT retried
          409 keyExists                          -> 'exists': a repeat -- already connected at Invardia; not a failure, NOT
                                                    retried (no key arrives with it)
          429                                    -> 'later': "try again later" (5 per IP per hour, or the daily cap); the
                                                    install continues without a key; the install-key job asks again (6 h)
          404 / 405 / 501                        -> 'anonymous': an Invardia without the Community claim -- one plain line;
                                                    asked again every 6 hours
          403 / another 409                      -> 'refused' (Invardia's reason); not asked again until a new yes
          anything else (no answer, 5xx)         -> 'failed', asked again on the next run
      The state for the admin: pim.Settings 'CommunityConnectState' { action; message; atUtc }. The key is never in it.
    #>
    param([Parameter(Mandatory)][scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting,
          [string]$TenantId = '', [AllowEmptyString()][AllowNull()][string]$InstallId = '', [string]$BaseUrl = '', [datetime]$NowUtc = [datetime]::UtcNow,
          # UPDATE-RETRY-AFTER-1 (framework scope 2026-12-04: the install-key claim too, Community as Pro): a 503 / 429 waits
          # Retry-After (missing = 30 s, over the cap or unreadable = given up for this run), at most 3 attempts; a 429 that
          # stays busy is still 'later' below
          [bool]$Retry = $true, [scriptblock]$Sleep)
    try {
        $now = $NowUtc.ToUniversalTime()
        $save = { param($a, $m) try { & $SetSetting 'CommunityConnectState' ([pscustomobject][ordered]@{ action = $a; message = $m; atUtc = $now.ToString('o') }) } catch { }; @{ action = $a; message = $m } }
        if (Resolve-PimInvardiaInstallKey -GetSetting $GetSetting) { return @{ action = 'none'; message = 'this install has its install key' } }
        if (Test-PimInstallKeyCopyPending -GetSetting $GetSetting) { return @{ action = 'none'; message = 'this install has its install key; it is not copied into the store yet -- no new one is claimed' } }
        if ((Get-PimCommunityConnectChoice -GetSetting $GetSetting) -ne 'yes') { return @{ action = 'none'; message = 'not connected to Invardia (the choice is no, or not made) -- anonymous, nothing is sent' } }
        if ("$TenantId" -notmatch '^[0-9a-fA-F-]{36}$') { return @{ action = 'none'; message = 'the real tenant id is not known -- nothing is sent' } }
        $prev = $null; try { $prev = & $GetSetting 'CommunityConnectState' } catch { $prev = $null }
        if ($prev -is [string] -and "$prev".Trim().StartsWith('{')) { try { $prev = "$prev" | ConvertFrom-Json } catch { $prev = $null } }
        if ($prev -and "$($prev.action)" -in @('refused', 'exists')) {
            $choiceAt = $null; $refusedAt = $null
            try { $cv = & $GetSetting (Get-PimCommunityConnectSettingName); if ($cv -is [string]) { $cv = $cv | ConvertFrom-Json }; $choiceAt = ([datetime]"$($cv.atUtc)").ToUniversalTime() } catch { $choiceAt = $null }
            try { $refusedAt = ([datetime]"$($prev.atUtc)").ToUniversalTime() } catch { $refusedAt = $null }
            if ($refusedAt -and (-not $choiceAt -or $choiceAt -le $refusedAt)) { return @{ action = 'none'; message = "not asked again: $($prev.message)" } }
        }
        $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:PimInvardiaDefaultBase }
        if ($base -notmatch '^(?i)https://') { return (& $save 'failed' 'the Invardia address is not https -- nothing is sent') }
        $h = @{}
        $iid = "$InstallId".Trim().ToLowerInvariant()
        if ($iid -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $h['X-Invardia-Install-Id'] = $iid }
        $ccRoute = "$base$(Get-PimCommunityClaimRoute)"
        $ccWho = New-PimInstallKeyWhoFields -InstallId $iid
        foreach ($ccWith in $true, $false) {
            $ccBody = [ordered]@{ product = $script:PimInvardiaProduct; tenantId = "$TenantId".ToLowerInvariant(); edition = 'community' }
            if ($ccWith) { foreach ($k in $ccWho.Keys) { $ccBody[$k] = $ccWho[$k] } }
            $r = (Invoke-PimInvardiaRetry -Retry $Retry -Sleep $Sleep -What 'the Community install-key claim' -Call { & $Http 'POST' $ccRoute $ccBody $h }).answer
            $st = 0; try { $st = [int]$r.status } catch { $st = 0 }
            if (-not $ccWho.Count -or $st -notin 400, 422) { break }   # the request itself was refused: once more without the optional field
        }
        if (($st -eq 201 -or $st -eq 200) -and "$($r.body.key)" -match '^inv-[A-Za-z0-9_-]{20,100}$') {
            & $SetSetting 'InvardiaInstallKey' "$($r.body.key)"
            try { $eid = "$($r.body.environmentId)".Trim().ToLowerInvariant(); if ($eid -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { & $SetSetting 'InvardiaEnvironmentId' $eid } } catch { }
            return (& $save 'claimed' 'connected to Invardia: the install key is claimed -- health reports, the update track and Update now work as for Pro')
        }
        $code = "$($r.body.error)$(if (-not "$($r.body.error)") { "$($r.body.code)" })".Trim()
        if ($st -eq 409 -and $code -eq 'tenantKnown') {
            return (& $save 'refused' 'this tenant belongs to a company that holds a licence at Invardia -- claim with your licence (PIM Manager > Settings > Licence); not asked again')
        }
        if ($st -eq 409 -and $code -eq 'keyExists') {
            return (& $save 'exists' 'already connected: Invardia already holds an install key for this install (a repeat) -- nothing more to claim; not asked again')
        }
        if ($st -eq 429) {
            return (& $save 'later' 'Invardia is busy (too many claims from this address, or the daily limit) -- try again later; the install continues without a key and the engine asks again within 6 hours')
        }
        if ($st -in @(404, 405, 501)) {
            return (& $save 'anonymous' "Invardia does not take Community connections yet -- this install stays anonymous for now and connects by itself once Invardia does (asked again every 6 hours)")
        }
        if ($st -eq 409 -or $st -eq 403) {
            $why = Get-PimInvardiaRefusalText -Code @($r.body.reason, $code)
            return (& $save 'refused' "Invardia refused the Community connection$(if ($why) { " ($why)" }) -- this install stays anonymous; switch 'Connect this install to Invardia' off and on in Settings > Licence to ask again")
        }
        $err = ((("$($r.error)") -split "`n")[0])
        return (& $save 'failed' "the Community connection did not complete ($(if ($st) { "HTTP $st" } else { "no answer$(if ($err) { ": $err" })" })) -- asked again on the next run; this install stays anonymous until then")
    } catch {
        return @{ action = 'failed'; message = "the Community connection was not tried ($((("$($_.Exception.Message)") -split "`n")[0])) -- asked again on the next run" }
    }
}

function Get-PimUpdateNowHeadKind {
    <# PURE. The kind the 15-minute quick check sends on POST /head (UPDATE-NOW for both editions, Invardia 2026-11-11): Pro
       (source 'invardia' / anything not Community) = 'code' with its licence, exactly as before; a Community install (source
       'invardia-community') = 'community' and NO licence -- with its install key Invardia answers the "Update now" mark.
       Without a key nothing is asked (the quick check's own gate, Invoke-PimUpdateNowQuickCheck). #>
    param([AllowEmptyString()][AllowNull()][string]$UpdateSource = '')
    if ("$UpdateSource".Trim() -ieq 'invardia-community') { return 'community' }
    return 'code'
}

function Get-PimInvardiaCommunityApproval {
    <#
      The version a Community ring approves right now, read the way the nightly Community run reads it (the anonymous channel,
      the SAME verifier, kind community, this ring) WITHOUT downloading anything: @{ version; reason; busy (Invardia asked to wait); unread (no answer, or an error) }. '' = nothing approved
      / not readable (an Update now signal then starts nothing). Seam -Http { param($Url) }. Never throws.
    #>
    param([scriptblock]$Http, [string]$BaseUrl = '', [AllowEmptyString()][string]$Ring = '', [int]$AppliedSequence = 0,
          [string]$RunningVersion = '', [object[]]$TrustedKeys = $script:PimInvardiaUpdateTrustedKeys)
    try {
        $ringN = -1
        if (-not [int]::TryParse("$Ring".Trim(), [ref]$ringN) -or $ringN -notin (Get-PimCommunityChannelRings)) { return @{ version = ''; reason = "no Community ring ('$Ring')" } }
        $p = Invoke-PimInvardiaCommunityPull -Http $Http -BaseUrl $BaseUrl -Ring $ringN
        if ($p.status -eq 204) { return @{ version = ''; reason = 'nothing is released to the Community channel for this ring' } }
        if ($p.status -ne 200) { return @{ version = ''; busy = [bool]$p.busy; unread = $true; reason = "the ring's Community manifest could not be read ($($p.reason))" } }
        $v = Test-PimInvardiaManifest -Response $p.body -TrustedKeys $TrustedKeys -Kind 'community' -AppliedSequence $AppliedSequence -RunningVersion $RunningVersion -Ring $ringN
        if (-not $v.ok) { return @{ version = ''; reason = "the ring's Community manifest was refused ($($v.reason))" } }
        if ($v.hold) { return @{ version = ''; reason = "the ring's Community manifest is held ($($v.reason))" } }
        return @{ version = "$($v.version)"; reason = "the signed Community manifest for ring $ringN" }
    } catch { return @{ version = ''; unread = $true; reason = "the ring's Community approval could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

function Get-PimCommunityContactGate {
    <#
      PURE. Owner rule (2026-11-11, relayed by Invardia): a COMMUNITY install sends NOTHING that identifies it to Invardia -- no
      licence ask, no heartbeat, no key claim, no update track -- UNLESS its user said yes to the question. The anonymous signed
      Community update channel is not behind this gate (it carries nothing of the install). Returns @{ community; allowed;
      reason }:
        community = no Pro licence for this tenant (-ProHere), no licence file held (-HasLicenceFile), not installed as trial /
                    pro (-InstallEdition), and no usable install key that predates the choice (-HasKey with no choice
                    recorded = an older Pro-intended install) -- i.e. the free edition
        allowed   = not community, or the choice is 'yes', or a usable key is here (a usable key is only ever there after a
                    yes, or on a Pro-intended install: a 'no' hides the key, Resolve-PimInvardiaInstallKey)
      Pro (any of the Pro signs) is never gated: allowed, exactly as before.
    #>
    param([bool]$HasKey = $false, [bool]$ProHere = $false, [bool]$HasLicenceFile = $false, [AllowEmptyString()][AllowNull()][string]$InstallEdition = '',
          [AllowEmptyString()][AllowNull()][string]$Choice = '')
    $ed = "$InstallEdition".Trim().ToLowerInvariant()
    $c = "$Choice".Trim().ToLowerInvariant()
    $proSign = ($ProHere -or $HasLicenceFile -or $ed -in @('trial', 'pro') -or ($HasKey -and -not $c))
    if ($proSign) { return @{ community = $false; allowed = $true; reason = 'a Pro install (licence, install edition or install key) -- unchanged' } }
    if ($c -eq 'yes') { return @{ community = $true; allowed = $true; reason = 'a Community install connected to Invardia (the user said yes)' } }
    return @{ community = $true; allowed = $false
              reason = "a Community install that is not connected to Invardia ($(if ($c -eq 'no') { 'the user said no' } else { 'no answer' })) -- nothing that identifies it is sent; Settings > Licence > 'Connect this install to Invardia' switches it on" }
}

function Get-PimCommunityConnectView {
    <#
      PURE. What the Manager's Settings > Licence shows about the Community switch. -Community = this install is Community (no
      Pro licence for this tenant, not installed as trial / Pro). Returns @{ shown; connect; hasKey; keyUsed; question; state;
      text }. A Pro install: shown = $false (it is licensed and always connected; the switch is not offered).
    #>
    param([bool]$Community, [AllowEmptyString()][string]$Choice = '', [bool]$HasStoredKey = $false, [AllowNull()][object]$State)
    $st = $State; if ($st -is [string] -and "$st".Trim().StartsWith('{')) { try { $st = "$st" | ConvertFrom-Json } catch { $st = $null } }
    $o = [ordered]@{ shown = [bool]$Community; connect = ($Choice -eq 'yes'); hasKey = $HasStoredKey; keyUsed = ($HasStoredKey -and $Choice -ne 'no')
                     question = (Get-PimCommunityConnectQuestion); state = "$(if ($st) { $st.action })"; text = '' }
    if (-not $Community) { $o.text = 'Pro installs are always connected to Invardia (licensed).'; return $o }
    if ($Choice -eq 'yes' -and $HasStoredKey) { $o.text = 'Connected: health reports, the update track and Update now work as for Pro.' }
    elseif ($Choice -eq 'yes') { $o.text = "Connecting: $(if ($st -and "$($st.message)") { "$($st.message)" } else { 'the install key is claimed by the engine within a few minutes.' })" }
    elseif ($Choice -eq 'no' -and $HasStoredKey) { $o.text = 'Not connected: nothing is sent to Invardia and Update now is off. The install key claimed earlier is kept but not used; switch on to use it again.' }
    else { $o.text = 'Not connected: nothing is sent to Invardia and Update now is off. New versions still arrive with the nightly update.' }
    return $o
}

function Invoke-PimInstallKeyClaimCycle {
    <#
      One claim decision with every seam injected. Returns @{ action = none|claimed|refused|failed; message }.
        a key already here (secret or claimed)  -> none
        no Pro licence for this tenant           -> none (Invardia would refuse; nothing is sent)
        201 -> the key is stored ('InvardiaInstallKey'); 409 / 403 -> 'refused' with Invardia's reason and its code
        (key-exists | other-company | licence); anything else -> 'failed'.
      KEY-REFUSED-VISIBLE-1: every run of the job (every 6 h) asks again, also after a refusal and with the same licence, so a
      key Invardia has released is fetched without anybody doing anything here. Invardia decides each time. A try that got no
      answer keeps the refusal on record: the Dashboard goes on saying why (Get-PimInstallKeyNotice).
      INSTALL-KEY-WHO-1: the claim also carries installId, subscriptionId and resourceGroup where they are known (-InstallId, -HostId;
      New-PimInstallKeyWhoFields). They never decide anything: a 400 / 422 is asked once more without them.
    #>
    param([Parameter(Mandatory)][scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting,
          [string]$LicenceText = '', [bool]$ProHere = $false, [string]$TenantId = '', [string]$BaseUrl = '', [datetime]$NowUtc = [datetime]::UtcNow,
          [AllowNull()][AllowEmptyString()][string]$InstallId = '', [AllowNull()][AllowEmptyString()][string]$HostId = '',
          # UPDATE-RETRY-AFTER-1 (framework scope 2026-12-04: the install-key claim too): 503 / 429 wait Retry-After, 3 attempts
          [bool]$Retry = $true, [scriptblock]$Sleep)
    $save = { param($a, $m, $licHash, $why = '') & $SetSetting 'InstallKeyClaimState' ([pscustomobject][ordered]@{ action = $a; message = $m; atUtc = $NowUtc.ToUniversalTime().ToString('o'); licenceHash = $licHash; code = $why }) ; @{ action = $a; message = $m } }
    if (Resolve-PimInvardiaInstallKey -GetSetting $GetSetting) { return @{ action = 'none'; message = 'this install has its install key' } }
    if (Test-PimInstallKeyCopyPending -GetSetting $GetSetting) { return @{ action = 'none'; message = 'this install has its install key; it is not copied into the store yet -- no new one is claimed' } }
    if (-not $ProHere -or -not "$LicenceText".Trim()) { return @{ action = 'none'; message = 'no Pro licence for this tenant -- an install key is claimed with one' } }
    if ("$TenantId" -notmatch '^[0-9a-fA-F-]{36}$') { return @{ action = 'none'; message = 'the real tenant id is not known' } }
    $lh = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes("$LicenceText"))).Replace('-', '').ToLowerInvariant()
    $prev = & $GetSetting 'InstallKeyClaimState'
    $stillRefused = [bool]($prev -and "$($prev.action)" -eq 'refused' -and "$($prev.licenceHash)" -eq $lh)
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:PimInvardiaDefaultBase }
    $claimWho = New-PimInstallKeyWhoFields -InstallId $InstallId -HostId $HostId
    foreach ($claimWith in $true, $false) {
        $claimBody = @{ product = $script:PimInvardiaProduct; tenantId = "$TenantId".ToLowerInvariant(); licence = "$LicenceText" }
        if ($claimWith) { foreach ($k in $claimWho.Keys) { $claimBody[$k] = $claimWho[$k] } }
        $r = (Invoke-PimInvardiaRetry -Retry $Retry -Sleep $Sleep -What 'the install-key claim' -Call { & $Http 'POST' "$base/api/install-keys/claim" $claimBody @{} }).answer
        $claimStatus = [int]$r.status
        if (-not $claimWho.Count -or $claimStatus -notin 400, 422) { break }   # the request itself was refused: once more without the optional fields
    }
    if ($claimStatus -eq 201 -and "$($r.body.key)" -match '^inv-[A-Za-z0-9_-]{20,100}$') {
        & $SetSetting 'InvardiaInstallKey' "$($r.body.key)"
        # PIM 100.167 (lane G): Invardia's id of this environment, when the claim answer carries one (today it names the
        # handle only) -> 'InvardiaEnvironmentId', the customer alert mail's portal link. Never fails the claim.
        try {
            $eid = "$($r.body.environmentId)".Trim().ToLowerInvariant()
            if ($eid -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { & $SetSetting 'InvardiaEnvironmentId' $eid }
        } catch { }
        return (& $save 'claimed' "install key claimed for environment $($r.body.environment)" $lh)
    }
    if ($claimStatus -eq 409) {
        if ("$($r.body.error)" -eq 'tenantBelongsToAnotherCompany') { return (& $save 'refused' 'Invardia has this tenant under another company -- contact Invardia support; PIM asks again every 6 hours' $lh 'other-company') }
        return (& $save 'refused' 'this environment already has an install key at Invardia (another install, or a lost key) -- ask Invardia support to release it; PIM asks again every 6 hours' $lh 'key-exists')
    }
    if ($claimStatus -eq 403) { $why403 = Get-PimInvardiaRefusalText -Code @($r.body.reason); return (& $save 'refused' "Invardia refused the licence$(if ($why403) { " ($why403)" }) -- the claim needs a valid Invardia-issued Pro licence for this tenant" $lh 'licence') }
    $failed = "the claim did not complete: $(Get-PimInvardiaPullReason -Status $claimStatus -Body $r.body -ErrorText "$($r.error)") -- retried next run"
    if ($stillRefused) { return @{ action = 'failed'; message = $failed } }
    return (& $save 'failed' $failed '')
}

function Get-PimInstallKeyNotice {
    <#
      PURE. KEY-REFUSED-VISIBLE-1: the Dashboard's line while a Pro installation has no install key: it gets no new versions, why,
      and what to do. $null = nothing to say here: not Pro, a key is there, the customer switched the updates off, or this
      installation takes its updates from a storage container. -ClaimState = pim.Settings 'InstallKeyClaimState', a record without
      a code (written by an older version) is read by its message. Returns @{ id; sev; tab; text }: red when Invardia refused (a
      person must act), amber while the key is only missing (PIM goes on asking).
    #>
    param([bool]$ProHere, [bool]$HasKey, [AllowNull()][object]$ClaimState = $null, [bool]$UpdatesOn = $true, [AllowEmptyString()][AllowNull()][string]$UpdateSource = '')
    if (-not $ProHere -or $HasKey -or -not $UpdatesOn -or "$UpdateSource".Trim().ToLowerInvariant() -in @('pim-src', 'blob')) { return $null }
    $st = $ClaimState; if ($st -is [string]) { try { $st = $st | ConvertFrom-Json } catch { $st = $null } }
    if (-not $st -or "$($st.action)" -ne 'refused') {
        return [ordered]@{ id = 'install-key-missing'; sev = 'amber'; tab = 'jobs'
            text = 'This installation gets no new versions of PIM: it has no install key yet. PIM asks Invardia for one every 6 hours. If this line is still here tomorrow, open the job install-key on the Jobs page to see why, or contact Invardia support.' }
    }
    $code = "$($st.code)".Trim(); $msg = "$($st.message)"
    if (-not $code) { $code = if ($msg -match 'under another company') { 'other-company' } elseif ($msg -match 'refused the licence') { 'licence' } else { 'key-exists' } }
    $why = switch ($code) {
        'other-company' { 'Invardia has this tenant registered under another company. Contact Invardia support.' }
        'licence'       { 'Invardia did not accept the licence when PIM asked for the install key. Check the licence under Settings > Licence, or contact Invardia support.' }
        default         { 'Invardia already has an install key for this tenant, from another or an earlier installation. Contact Invardia support and ask them to release it.' }
    }
    return [ordered]@{ id = 'install-key-refused'; sev = 'red'; tab = 'settings'; text = "This installation gets no new versions of PIM. $why PIM asks again every 6 hours, and updates continue when it has the key." }
}

function Invoke-PimInstallKeyJob {
    <#
      Job 'install-key' (every 6 h). Inert unless the feature 'updates.invardia' is ON. Settings: InvardiaInstallKey (never
      returned by any API), InstallKeyClaimState (shown in Settings > Licence), LicenceRequestBaseUrl (shared; default Invardia).
    #>
    param([object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf)
    $on = [bool]((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and (Test-PimFeatureAvailable -Key 'updates.invardia' -Quiet))
    if (-not $on) { return [pscustomobject]@{ ran = $false; whatIf = [bool]$WhatIf; detail = "install-key: off (feature 'updates.invardia')" } }
    $cs = $null
    if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { try { $cs = Get-PimSqlSettingsConnectionString } catch { $cs = $null } }
    if (-not $cs) { throw '[install-key] no SQL store -- the licence and the key cannot be read' }
    # PLAIN scriptblocks, never .GetNewClosure() (Test-PimHybridWorker L19): they read $cs / $WhatIf through dynamic scope.
    $get = { param($n) Get-PimSqlSetting -ConnectionString $cs -Name $n }
    $set = { param($n, $v) if (-not $WhatIf) { Set-PimSqlSetting -ConnectionString $cs -Name $n -Value $v } }
    $tid = ''; if (Get-Command Resolve-PimLicenseTenantId -ErrorAction SilentlyContinue) { try { $tid = "$(Resolve-PimLicenseTenantId)" } catch { } }
    $licText = ConvertTo-PimInvardiaLicenceText -Value $(try { & $get 'License' } catch { $null })
    $lic = $null; try { $lic = Get-PimLicense } catch { $lic = $null }
    # COMMUNITY-TEXT-1: a licence that could not be read is not "no Pro licence": nothing is asked, neither the Pro nor the Community claim
    if ($lic -and $lic.PSObject.Properties['Unread'] -and $lic.Unread) { return [pscustomobject]@{ ran = $false; whatIf = [bool]$WhatIf; detail = 'install-key: none -- the licence could not be read, so nothing was asked; tried again on the next run' } }
    $proHere = $false; if ($lic -and (Get-Command Test-PimLicenseIsProForTenant -ErrorAction SilentlyContinue)) { try { $proHere = [bool](Test-PimLicenseIsProForTenant -License $lic -TenantId $tid).pro } catch { } }
    $base = "$(& $get 'LicenceRequestBaseUrl')".Trim()
    $http = { param($m, $u, $b, $h) if ($WhatIf) { @{ status = 0; body = $null; error = 'what-if: not sent' } } else { Invoke-PimLicenceHttp -Method $m -Url $u -Body $b -Headers $h } }
    # INSTALL-KEY-WHO-1: read only, and never a reason not to ask
    $iid = ''; if (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue) { try { $iid = Resolve-PimInvardiaInstallId -GetSetting $get } catch { $iid = '' } }
    $hostId = "$($env:PIM_TickJobId)".Trim(); if (-not $hostId) { try { $hostId = "$(& $get 'SchedulerTickJobId')" } catch { $hostId = '' } }
    $r = Invoke-PimInstallKeyClaimCycle -Http $http -GetSetting $get -SetSetting $set -LicenceText $licText -ProHere $proHere -TenantId $tid -BaseUrl $base -NowUtc $NowUtc -InstallId $iid -HostId $hostId
    # COMMUNITY-CLAIM-ON-YES: no Pro licence here -> the Community claim, ONLY when the user said yes (inert otherwise). A
    # route that is not live yet (404) is 'anonymous', asked again on this job's next run -- the claim switches on by itself.
    if (-not $proHere -and $r.action -eq 'none') {
        $chttp = { param($m, $u, $b, $h) if ($WhatIf) { @{ status = 0; body = $null; error = 'what-if: not sent' } } else { Invoke-PimCommunityConnectHttp -Method $m -Url $u -Body $b -Headers $h } }
        $c = Invoke-PimCommunityInstallKeyClaim -Http $chttp -GetSetting $get -SetSetting $set -TenantId $tid -InstallId $iid -BaseUrl $base -NowUtc $NowUtc
        if ($c.action -ne 'none') { $r = $c }
    }
    [pscustomobject]@{ ran = ($r.action -ne 'none'); whatIf = [bool]$WhatIf; detail = "install-key: $($r.action) -- $($r.message)" }
}

# ---- 2026-10-09 -- THE REPLAY WATERMARK IS PER RING -------------------------------------------------------------------
# MEASURED (2026-10-09 03:00 UTC, two ring-2 environments rolled ahead through ring 1 by the operator's ops script, which
# sets PIM_UPDATE_RING=1 for one run and back to 2): "Invardia: REPLAY refused: sequence 7 is lower than the 24 already
# applied here". Invardia numbers its sequences PER RING (ring 1 was at 24, ring 2 at 7), while this environment kept ONE
# applied value (PIM_UPDATE_INVARDIA_SEQ). After any ring move the home ring's lower sequence was refused as a replay forever.
# So the watermark is kept per ring -- PIM_UPDATE_INVARDIA_SEQ_R<ring> -- and only the CURRENT ring's is read and written.
# Within a ring the replay rule is unchanged.
function Get-PimInvardiaSequenceVariableName {
    <# PURE. The job env variable holding the applied Invardia sequence for one ring ('' when the ring is not 0-3).
       -Kind community: Invardia numbers the Community channel on its OWN counter (per product / kind / ring), so its
       watermark is a separate variable (PIM_UPDATE_INVARDIA_CSEQ_R<n>) -- one shared value would refuse a valid release
       after an install moved between editions. #>
    param([AllowEmptyString()][AllowNull()][string]$Ring, [ValidateSet('code', 'community')][string]$Kind = 'code')
    $n = -1
    if (-not [int]::TryParse("$Ring".Trim(), [ref]$n) -or $n -lt 0 -or $n -gt 3) { return '' }
    if ($Kind -eq 'community') { return "PIM_UPDATE_INVARDIA_CSEQ_R$n" }
    return "PIM_UPDATE_INVARDIA_SEQ_R$n"
}

# ---- COMMUNITY-INCLOUD-UPDATER (owner 2026-10-28: "we must have one way to do this: same for si and pim") -------------
# The Community edition takes its updates the SAME way as Pro -- the in-cloud updater, a signed manifest, the same verifier
# -- from Invardia's Community channel. Contract (Invardia, apps/front/src/updates.ts, 2026-10-28):
#   GET <base>/api/updates/pim-manager/community/<2|3>, ANONYMOUS (no install key, no licence). Rings 2 and 3 only.
#   200 { manifest; manifestB64; signature; keyId; downloadUrl }   204 nothing released yet   404 other rings
#   manifest { product pim-manager; kind community; ring; sequence; version; archive; sha256; size; minFromVersion;
#              manualStep; releasedAt; url } -- the url is the public GitHub release zip (the mirror tree at its root).
# Only the SIGNED bytes (manifestB64) are read; downloadUrl repeats manifest.url.
function Get-PimCommunityChannelRings { <# PURE. LITERAL. The rings Invardia's Community channel serves. #> return @(2, 3) }

function Invoke-PimInvardiaCommunityHttp {
    <# The real seam: one anonymous GET, 30 s, @{ status; body; error }. A non-2xx is a status, never a throw. #>
    param([Parameter(Mandatory)][string]$Url)
    try {
        $r = Invoke-WebRequest -Uri $Url -Method GET -TimeoutSec 30 -UseBasicParsing -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; error = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $ra = ''; try { $ra = Get-PimInvardiaRetryAfterHeader -Response $_.Exception.Response } catch { $ra = '' }
        return @{ status = $code; body = $null; error = ((("$($_.Exception.Message)") -split "`n")[0]); retryAfter = $ra }
    }
}

function Invoke-PimInvardiaCommunityPull {
    <#
      The Community pull: an anonymous GET of the channel for -Ring (2 or 3). -Http { param($Url) } -> @{ status; body; error }
      (default Invoke-PimInvardiaCommunityHttp). Returns @{ status; body; reason }. Never throws.
    #>
    # -Retry / -Sleep (UPD-RETRY + UPDATE-RETRY-AFTER-1, Invoke-PimInvardiaRetry). Default OFF here (an admin's interactive
    # check answers at once); the update job's step (Get-PimInvardiaCommunityTarget) waits and asks again.
    # -RunningVersion (IMAGE-PATCH-FOR-RUNNING-CODE-1): the running code version -> ?runningVersion=<x.y.z[.N]>; unknown /
    # malformed = no query (the URL exactly as before). The anonymous read only SERVES a patch Invardia already made.
    param([scriptblock]$Http, [string]$BaseUrl = '', [Parameter(Mandatory)][int]$Ring, [bool]$Retry = $false, [scriptblock]$Sleep,
          [AllowEmptyString()][AllowNull()][string]$RunningVersion = '',
          # SEC-LANE-OFFER-1: updates switched off here -> &featureUpdatesOff=true beside runningVersion (the same answer rule as for Pro)
          [bool]$FeatureUpdatesOff = $false)
    if ($Ring -notin (Get-PimCommunityChannelRings)) {
        return @{ status = 0; body = $null; reason = "the Community channel serves rings 2 and 3 only (this environment is on ring $Ring)" }
    }
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:PimInvardiaDefaultBase }
    if ($base -notmatch '^(?i)https://') { return @{ status = 0; body = $null; reason = 'the update address is not https' } }
    $url = "$base/api/updates/$($script:PimInvardiaProduct)/community/$Ring"
    $cRun = ConvertTo-PimInvardiaRunningVersion -Version $RunningVersion
    if ($cRun) { $url = "$url`?runningVersion=$([uri]::EscapeDataString($cRun))" }
    if ($FeatureUpdatesOff -and $cRun) { $url = "$url&featureUpdatesOff=true" }   # never without runningVersion (422)
    $rr = Invoke-PimInvardiaRetry -Retry $Retry -RetryNoAnswer $true -Sleep $Sleep -What 'the Community pull' -Call {
        try { $ca = $(if ($Http) { & $Http $url } else { Invoke-PimInvardiaCommunityHttp -Url $url }) }
        catch { $ca = @{ status = 0; body = $null; error = ((("$($_.Exception.Message)") -split "`n")[0]) } }
        # NO-RELEASE-IN-THE-ANSWER-1, as for the Pro pull
        if ([int](Get-PimInvardiaAnswerField $ca 'status') -eq 200 -and $null -eq (Get-PimInvardiaAnswerField $ca 'body')) { $ca = @{ status = 0; body = $null; error = 'the answer had nothing in it that could be read' } }
        $ca
    }
    $r = $rr.answer; $attempt = $rr.attempts - 1
    $st = [int]$r.status
    $why = switch ($st) {
        200 { '' }
        204 { 'nothing is released to the Community channel for this ring yet' }
        404 { "Invardia's Community channel does not serve ring $Ring" }
        429 { 'Invardia asked to wait (rate limit) -- the next run asks again' }
        0   { "Invardia could not be reached: $($r.error)" }
        default { "Invardia answered HTTP $st" }
    }
    if ($attempt -gt 0 -and $st -ne 200 -and $st -ne 204) { $why = "$why (asked $($attempt + 1) times)" }
    if ($rr.giveUp -eq 'slow-down') { $why = "$why -- $($rr.line)" }
    return @{ status = $st; body = $r.body; reason = $why; attempts = $attempt + 1; busy = $rr.busy; waits = @($rr.waits) }
}

function Test-PimUpdateMajorJump {
    <#
      PURE. Framework PUB-8 ("update clients refuse a major jump"): may this environment move from -RunningVersion to -Target?
      Returns @{ ok; reason }. Refused: a target whose MAJOR is higher than the running one, when the running major is 3 or
      more. Allowed: 2.x -> 3.0 (the owner's renumbering of 2026-10-28 -- no breaking change, and every 2.x install must reach
      3.x), any move inside one major, an unknown running version (a first install has nothing to compare), and -AllowMajor
      (PIM_UPDATE_ALLOW_MAJOR=1: the owner's planned major, set on purpose for one environment).
    #>
    param([AllowEmptyString()][string]$RunningVersion = '', [Parameter(Mandatory)][string]$Target, [switch]$AllowMajor)
    $rm = 0; $tm = 0
    if ("$RunningVersion".Trim() -notmatch '^(\d+)\.') { return @{ ok = $true; reason = 'the running version is not known -- nothing to compare' } }
    $rm = [int]$Matches[1]
    if ("$Target".Trim() -notmatch '^(\d+)\.') { return @{ ok = $false; reason = "the target version '$Target' is not a release version" } }
    $tm = [int]$Matches[1]
    if ($tm -le $rm) { return @{ ok = $true; reason = '' } }
    if ($rm -lt 3) { return @{ ok = $true; reason = "$RunningVersion -> ${Target}: the move from 2.x to 3.x is allowed" } }
    if ($AllowMajor) { return @{ ok = $true; reason = "$RunningVersion -> ${Target}: a major jump, allowed by PIM_UPDATE_ALLOW_MAJOR=1" } }
    return @{ ok = $false; reason = ("$RunningVersion -> $Target is a MAJOR jump -- refused (a new major is a new generation that " +
                                    'can break; only the owner plans it). Nothing moved. To take it on purpose, set PIM_UPDATE_ALLOW_MAJOR=1 on the update job for one run.') }
}

function ConvertTo-PimBuildContextFromCommunityZip {
    <#
      The public GitHub release zip (the mirror tree AT ITS ROOT: VERSION, tools/, engine/ ... -- no top folder, no
      SOLUTIONS/PIM4EntraPS) -> the SAME tar.gz build context the Pro path makes (SOLUTIONS/PIM4EntraPS at its root, which is
      what the Dockerfile's COPY reads). Refuses a zip whose VERSION is not the signed manifest's. @{ ok; path; reason }.
    #>
    param([Parameter(Mandatory)][string]$ZipPath, [Parameter(Mandatory)][string]$OutFile, [Parameter(Mandatory)][string]$Version)
    $work = Join-Path ([IO.Path]::GetTempPath()) ("pim-cinv-{0}" -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
    try {
        $sol = Join-Path $work 'SOLUTIONS/PIM4EntraPS'
        New-Item -ItemType Directory -Force -Path $sol | Out-Null
        Expand-Archive -LiteralPath $ZipPath -DestinationPath $sol -Force
        # a zip with ONE top folder (a GitHub source zip) is taken from inside it
        $vf = Join-Path $sol 'VERSION'
        if (-not (Test-Path -LiteralPath $vf)) {
            $tops = @(Get-ChildItem -LiteralPath $sol -Directory)
            if ($tops.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $tops[0].FullName 'VERSION'))) {
                $inner = $tops[0].FullName
                Get-ChildItem -LiteralPath $inner -Force | ForEach-Object { Move-Item -LiteralPath $_.FullName -Destination $sol -Force }
                Remove-Item -LiteralPath $inner -Recurse -Force
            }
        }
        if (-not (Test-Path -LiteralPath $vf)) { return @{ ok = $false; path = ''; reason = 'the archive holds no VERSION at its root (not the PIM Manager release tree)' } }
        if (-not (Test-Path -LiteralPath (Join-Path $sol 'tools/pim-manager/Dockerfile'))) { return @{ ok = $false; path = ''; reason = 'the archive holds no tools/pim-manager/Dockerfile' } }
        $inside = "$(Get-Content -Raw -LiteralPath $vf)".Trim()
        if ($inside -ne $Version) { return @{ ok = $false; path = ''; reason = "the archive holds version $inside, the signed manifest says $Version" } }
        # SECURE-WEB-1 ONE STANDARD (a) (2026-11-19): the retired sign-in front is never built -- the Community context is the
        # solution only (an older mirror tree's vendor/signin-front is no longer placed as FRAMEWORK/ -- nothing builds it).
        $items = @('SOLUTIONS')
        Push-Location -LiteralPath $work
        try {
            # A RELATIVE output name, then a move: GNU tar reads 'C:' in an absolute Windows path as a remote host.
            & tar -czf 'context.tar.gz' @items
            if ($LASTEXITCODE -ne 0) { return @{ ok = $false; path = ''; reason = "tar failed (exit $LASTEXITCODE)" } }
        } finally { Pop-Location }
        Move-Item -LiteralPath (Join-Path $work 'context.tar.gz') -Destination $OutFile -Force
        return @{ ok = $true; path = $OutFile; reason = '' }
    } catch { return @{ ok = $false; path = ''; reason = "the archive could not be unpacked: $($_.Exception.Message)" } }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

function Get-PimInvardiaCommunityTarget {
    <#
      The update job's whole COMMUNITY step, seams injected: pull (anonymous), verify (the SAME verifier and keys as Pro, kind
      community, this ring), and -- when a build is needed -- download, size + SHA-256 check, re-pack. Returns the SAME shape
      as Get-PimInvardiaUpdateTarget (@{ ok; version; sequence; hold; reason; contextPath; ahead; attention; noKey; wave;
      manifestVersion; served }), so the job handles both editions with one path. No install key and no licence: never noKey.
    #>
    param([scriptblock]$Http, [string]$BaseUrl = '', [int]$AppliedSequence = 0, [string]$RunningVersion = '', [string]$LastBuiltVersion = '',
          [object[]]$TrustedKeys = $script:PimInvardiaUpdateTrustedKeys, [scriptblock]$Download, [string]$WorkDir = ([IO.Path]::GetTempPath()),
          [string]$Ring = '', [string]$HighestKnownVersion = '', [switch]$AllowDowngrade, [switch]$AllowMajor,
          # UPDATE-RETRY-AFTER-1: the update job's Community step waits and asks again by default (a "Run now" passes $false)
          [bool]$Retry = $true, [scriptblock]$Sleep,
          # IMAGE-PATCH-FOR-RUNNING-CODE-1: the code version the install RUNS (its running image; '' = unknown -> not sent, no
          # patch taken). Sent as ?runningVersion=; an offered `imagePatch` is taken only when the ring's version may not be.
          [AllowEmptyString()][AllowNull()][string]$PatchRunningVersion = '',
          # SEC-LANE-HOLD-1: the environment is HELD -- take only an image-only patch of the running version (Select-PimInvardiaRingOrPatch)
          [switch]$SecurityOnly,
          # UPDATES-SWITCH-WORKS-1: { param($Version) } $false = this version is not installed in this run -- named, its archive not fetched
          [AllowNull()][scriptblock]$FetchWhen = $null,
          [bool]$FeatureUpdatesOff = $false)   # SEC-LANE-OFFER-1: the customer has switched updates off (a stored OFF that was READ)
    $res = @{ ok = $false; version = ''; sequence = 0; hold = $false; reason = ''; contextPath = ''; ahead = $false; attention = $false; noKey = $false
              wave = ''; manifestVersion = ''; served = $false; busy = $false; imagePatch = $false; patchOf = ''; manifest = $null }
    $ringN = -1
    if (-not [int]::TryParse("$Ring".Trim(), [ref]$ringN) -or $ringN -notin (Get-PimCommunityChannelRings)) {
        $res.reason = "this Community environment has no Community ring (PIM_UPDATE_RING = '$Ring', expected 2 or 3) -- nothing is pulled"; return $res
    }
    $pRun = ConvertTo-PimInvardiaRunningVersion -Version $PatchRunningVersion
    $p = Invoke-PimInvardiaCommunityPull -Http $Http -BaseUrl $BaseUrl -Ring $ringN -Retry $Retry -Sleep $Sleep -RunningVersion $(if ($pRun) { $pRun } elseif ($FeatureUpdatesOff) { $RunningVersion } else { '' }) -FeatureUpdatesOff $FeatureUpdatesOff
    $res.busy = [bool]$p.busy
    if ($p.status -eq 204 -and $FeatureUpdatesOff -and (ConvertTo-PimInvardiaRunningVersion -Version $RunningVersion)) { return (Set-PimInvardiaNothingWhileOff -Result $res -RunningVersion $RunningVersion) }
    if ($p.status -eq 204) { $res.ok = $true; $res.served = $true; $res.reason = $p.reason; return $res }
    if ($p.status -ne 200) { $res.reason = $p.reason; return $res }
    $v = Test-PimInvardiaManifest -Response $p.body -TrustedKeys $TrustedKeys -Kind 'community' -AppliedSequence $AppliedSequence -RunningVersion $RunningVersion -Ring $ringN
    if (-not $v.ok) { $res.reason = $v.reason; return $res }
    $res.served = $true; $res.manifestVersion = "$($v.version)"; $res.sequence = $v.sequence; $res.reason = $v.reason
    $res['signed'] = @($p.body)   # UPDATE-WAY-BACK-1: the answer as it was signed (the update job keeps it)
    # IMAGE-PATCH-FOR-RUNNING-CODE-1 point 4: the ring's version when it may be taken, else a verified image-only patch
    $patch = $null
    if ($pRun) { $ipx = Get-PimInvardiaAnswerField $p.body 'imagePatch'; if ($null -ne $ipx) { $patch = Get-PimInvardiaImagePatchChoice -ImagePatch $ipx -RunningVersion $pRun -AppliedSequence $AppliedSequence -TrustedKeys $TrustedKeys -Kind 'community' -Ring $ringN } }
    $sel = Select-PimInvardiaRingOrPatch -Verified $v -Patch $patch -RunningVersion $RunningVersion -HighestKnownVersion $HighestKnownVersion -AppliedSequence $AppliedSequence `
               -AllowDowngrade:$AllowDowngrade -AllowMajor:$AllowMajor -RingLabel 'the Community ring' -SecurityOnly:$SecurityOnly
    $res.reason = $sel.reason
    switch ($sel.outcome) {
        'hold'      { $res.ok = $true; $res.hold = $true; return $res }
        'attention' { $res.attention = $true; return $res }
        'ahead'     { $res.ok = $true; $res.ahead = $true; $res.version = $v.version; return $res }
        'patch'     { $v = $sel.v; $res.sequence = $v.sequence; $res.imagePatch = $true; $res.patchOf = $pRun }
    }
    if ($res.imagePatch) { $res['signed'] += $ipx }
    $res.manifest = $v.manifest   # COMMUNITY-IMAGE-PATCH-1 (b): the verified manifest taken (the ring's or the image patch's) -> the update job's image-only decision (one rule with Pro)
    $res.version = $v.version
    if ("$LastBuiltVersion".Trim() -eq $v.version) { $res.ok = $true; $res.reason = "$($v.reason) -- already built here"; return $res }
    if ($FetchWhen -and -not (& $FetchWhen "$($v.version)" $v)) { $res.ok = $true; $res.reason = "$($v.reason) -- its archive is not fetched"; return $res }
    $zip = Join-Path $WorkDir ("$($script:PimInvardiaProduct)-community-$($v.version).zip")
    $ctx = Join-Path $WorkDir ("pim-src-$($v.version).tar.gz")
    try {
        $d = if ($Download) { & $Download $v.downloadUrl $zip $v.sha256 $v.size } else { Save-PimInvardiaArchive -Url $v.downloadUrl -OutFile $zip -ExpectedSha256 $v.sha256 -ExpectedSize $v.size -Retry $Retry -Sleep $Sleep }
        if (-not $d.ok) { $res.version = ''; $res.busy = [bool]$d.busy; $res.reason = "archive refused: $($d.reason)"; return $res }
        $c = ConvertTo-PimBuildContextFromCommunityZip -ZipPath $zip -OutFile $ctx -Version $v.version
        if (-not $c.ok) { $res.version = ''; $res.reason = "archive refused: $($c.reason)"; return $res }
        $res.ok = $true; $res.contextPath = $ctx
        return $res
    } finally { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
}

function Get-PimHybridWorkerUpdateTarget {
    <#
      SEC-95 (SECAUDIT-1, 2026-11-01): the hybrid worker's daily update through the SAME signed path as the cloud updater.
      The worker used to take channel.json + pim-src-<v>.tar.gz from a blob container with no signature at all -- one blob
      write reached a Tier 0 machine that writes AD. Now: the install's own licence + install key (pim.Settings, which the
      worker identity may read), the signed manifest for the worker's ring, verified by the keys EMBEDDED in the code already
      installed on the machine, then the archive's SHA-256 / size, then the re-pack with its VERSION check
      (Get-PimInvardiaUpdateTarget does all of it). Seams: -GetSetting { param($name) }, -Http, -Download.
      -State: the worker's own watermark @{ ring; sequence } (bin\update-state.json) -- a sequence recorded for another ring
      does not guard this one. Returns Get-PimInvardiaUpdateTarget's answer: version '' = nothing moves.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$Http, [Parameter(Mandatory)][string]$Ring,
          [AllowNull()][object]$State, [AllowEmptyString()][string]$RunningVersion = '', [scriptblock]$Download,
          [string]$WorkDir = ([IO.Path]::GetTempPath()), [object[]]$TrustedKeys = $script:PimInvardiaUpdateTrustedKeys, [switch]$AllowMajor)
    $read = { param($n) try { & $GetSetting $n } catch { $null } }
    $lic = ConvertTo-PimInvardiaLicenceText -Value (& $read 'License')
    $key = Resolve-PimInvardiaInstallKey -GetSetting $GetSetting
    # INV-S16: the SAME install's lasting id, READ from the store (the worker never creates one); unreadable / none = no header
    $iid = ''; if (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue) { $iid = Resolve-PimInvardiaInstallId -GetSetting $GetSetting }
    $base = "$(& $read 'LicenceRequestBaseUrl')".Trim()
    # HYBRID-WORKER-RING-1 (3.1.83, RING-AUTHORITY-1; Invardia ring-drift tasks 82f42da3 / c81cfbdf): the worker pulls as the
    # SAME install, so it asks for the install's EFFECTIVE ring -- the store's UpdateState, read the way the heartbeat reads it.
    # The replay watermark is per effective ring.
    # RING-AUTHORITY-1 4(c) (3.1.91): its own worker.json ring is NEVER used -- a store without a ring = no ring: nothing is
    # asked, nothing is pulled, one clear status; asked again on the next daily run (the install's updater writes the ring).
    $us = & $read 'UpdateState'; if ($us -is [string]) { try { $us = $us | ConvertFrom-Json } catch { $us = $null } }
    $eff = Resolve-PimHybridWorkerRing -WorkerRing "$Ring" -UpdateState $us
    if (-not "$($eff.ring)" -and "$key".Trim()) {
        return @{ ok = $false; version = ''; sequence = 0; hold = $false; contextPath = ''; ahead = $false; attention = $true; noKey = $false; noRing = $true
                  wave = ''; manifestVersion = ''; served = $false; busy = $false; imagePatch = $false; patchOf = ''; manifest = $null; ring = ''; ringSource = ''
                  reason = "no update ring from Invardia yet: the PIM store holds no ring for this install (UpdateState, written by the install's updater from Invardia's record) -- the worker's own ring$(if ("$($eff.workerRing)") { " ($($eff.workerRing), worker.json)" }) is never used; nothing is pulled, the running version stays; asked again on the next daily run" }
    }
    $applied = 0
    if ($State -and "$($State.ring)".Trim() -eq "$($eff.ring)") { [void][int]::TryParse("$($State.sequence)", [ref]$applied) }
    $run = "$RunningVersion".Trim()
    $a = @{ Http = $Http; InstallKey = $key; InstallId = $iid; LicenceText = $lic; BaseUrl = $base; AppliedSequence = $applied; RunningVersion = $run
            LastBuiltVersion = $run; HighestKnownVersion = $run; Ring = "$($eff.ring)"; TrustedKeys = $TrustedKeys; WorkDir = $WorkDir; AllowMajor = $AllowMajor }
    if ($Download) { $a['Download'] = $Download }
    # UPDATES-SWITCH-WORKS-1 (3.1.97): the customer's updates switch stops the worker's own code too. It still follows the version the
    # installation itself runs (UpdateState.runningVersion: an update that was finished there is finished here). Not read = no new version.
    if (-not (Get-Command Get-PimUpdateSwitchState -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-UpdateNow.ps1') }
    # every stored off counts (UPDATE-1); a security release (lane of the VERIFIED manifest) is never stopped
    $hwSw = Get-PimUpdateSwitchState -Read { & $GetSetting 'FeatureGates' } -ReadMarks { & $GetSetting (Get-PimUpdateSwitchMarkSetting) } -Sleep { param($s) }
    $hwInst = "$(Get-PimInvardiaAnswerField $us 'runningVersion')".Trim()
    $hwStop = { param($v, $vm) (Get-PimUpdateSwitchDecision -State $hwSw -TargetVersion "$v" -RunningVersion $run -BegunVersion $hwInst -Lane (Get-PimUpdateManifestLane -Verified $vm -Version "$v")).stop }
    $a['FetchWhen'] = { param($v, $vm) -not (& $hwStop $v $vm) }
    $a['FeatureUpdatesOff'] = [bool](Test-PimFeatureUpdatesOffTold -State $hwSw -RunningVersion $run -BegunVersion $hwInst)   # SEC-LANE-OFFER-2
    $t = Get-PimInvardiaUpdateTarget @a
    if ($t.ok -and "$($t.version)" -and -not $t.ahead) {
        $hwD = Get-PimUpdateSwitchDecision -State $hwSw -TargetVersion "$($t.version)" -RunningVersion $run -BegunVersion $hwInst -Lane (Get-PimUpdateManifestLane -Verified $t.manifest -Version "$($t.version)")
        if ($hwD.stop) { $t.version = ''; $t.contextPath = ''; $t.hold = $true; $t.reason = $hwD.text }
    }
    if ($t -is [hashtable]) { $t['ring'] = "$($eff.ring)"; $t['ringSource'] = "$($eff.source)" }
    else { $t | Add-Member -NotePropertyName ring -NotePropertyValue "$($eff.ring)" -Force; $t | Add-Member -NotePropertyName ringSource -NotePropertyValue "$($eff.source)" -Force }
    return $t
}

function Resolve-PimHybridWorkerRing {
    <#
      PURE. HYBRID-WORKER-RING-1: the ring the hybrid worker pulls with. The install's EFFECTIVE ring from its store's
      UpdateState, in the order the heartbeat reads it (Resolve-PimUplinkRing, without the update job's env): a run record that
      says where its ring came from (updateRingSource record | own) -> its ring; else configuredRing; else ring. 'ring2' /
      'Ring 2' / '2' are one ring. Returns @{ ring ('' = none); source 'store' | ''; workerRing (worker.json's, for the
      status line ONLY) }.
      RING-AUTHORITY-1 4(c) (3.1.91): the worker's own worker.json ring is NEVER a fallback. The worker does not reach Invardia
      for its ring -- the store carries the ring the install's updater took from Invardia's record (or its 4(c) own-ring
      fallback). When the store gives none (no UpdateState, unreadable, no ring 0-3) there is NO ring: nothing is pulled
      and the worker says so (Get-PimHybridWorkerUpdateTarget); it never invents one.
    #>
    param([AllowEmptyString()][AllowNull()][string]$WorkerRing, [AllowNull()][object]$UpdateState)
    $f = { param($n) if ($null -eq $UpdateState) { return '' }; if ($UpdateState -is [System.Collections.IDictionary]) { return "$($UpdateState[$n])" }; $p = $UpdateState.PSObject.Properties[$n]; if ($p) { "$($p.Value)" } else { '' } }
    $norm = { param($v) $n = ("$v".Trim() -replace '^(?i)ring[\s_-]*', ''); $r = 0; if ($n -and [int]::TryParse($n, [ref]$r) -and $r -ge 0 -and $r -le 3) { "$r" } else { '' } }
    $w = & $norm $WorkerRing
    $cands = @((& $f 'configuredRing'), (& $f 'ring'))
    if ("$(& $f 'updateRingSource')".Trim().ToLowerInvariant() -in @('record', 'own')) { $cands = @((& $f 'ring')) + $cands }
    foreach ($c in $cands) { $r = & $norm $c; if ($r) { return @{ ring = $r; source = 'store'; workerRing = $w } } }
    return @{ ring = ''; source = ''; workerRing = $w }
}

function Resolve-PimInvardiaAppliedSequence {
    <#
      PURE. Which applied sequence guards THIS ring's pull. -JobEnv is the update job's environment (any IDictionary, or
      $env-like object read by name). Returns @{ applied; unprovenLegacy; source; variable; reason }:
        source 'ring'               PIM_UPDATE_INVARDIA_SEQ_R<ring> -- the per-ring watermark (strict replay check)
               'legacy-same-ring'   the legacy single value, recorded with PIM_UPDATE_INVARDIA_SEQ_RING = this ring
               'legacy-other-ring'  the legacy value belongs to ANOTHER ring (evidence: _SEQ_RING) -> no watermark here yet
               'legacy-unproven'    a legacy value with NO ring recorded beside it -> applied 0, unprovenLegacy = that value:
                                    the caller refuses a lower manifest sequence as NEEDS ATTENTION (it cannot tell a ring
                                    move from a replay), and accepts an equal or higher one (that is the old rule anyway)
               'none'               nothing recorded
               'unread'             something is recorded that is not a number: applied = the highest number there is, so NO release
                                    passes the replay check anywhere, and the caller stops and says which value it could not read
      🔒 Never guesses a ring for a legacy value: without evidence, a lower sequence still does not pass.
    #>
    # Not named $Env: that is the environment-variable drive, and shadowing it is a trap for the next editor.
    param([AllowNull()][object]$JobEnv, [AllowEmptyString()][AllowNull()][string]$Ring, [ValidateSet('code', 'community')][string]$Kind = 'code')
    $get = { param($n)
        if ($null -eq $JobEnv) { return '' }
        if ($JobEnv -is [System.Collections.IDictionary]) { if ($JobEnv.Contains($n)) { return "$($JobEnv[$n])".Trim() }; return '' }
        $p = $JobEnv.PSObject.Properties[$n]; if ($p) { return "$($p.Value)".Trim() }; return '' }
    $res = @{ applied = 0; unprovenLegacy = 0; source = 'none'; variable = (Get-PimInvardiaSequenceVariableName -Ring $Ring -Kind $Kind); reason = '' }
    $unread = { param($n, $had)
        $res.applied = [int]::MaxValue; $res.source = 'unread'
        $res.reason = "the number of the last installed release could not be read ($n holds '$had', which is not a number), so nothing is installed. Put the right number in $n on the update job, or ask support"
        return $res }
    $ringN = -1; [void][int]::TryParse("$Ring".Trim(), [ref]$ringN)
    $x = 0
    if ($res.variable -and [int]::TryParse((& $get $res.variable), [ref]$x) -and $x -ge 0) {
        $res.applied = $x; $res.source = 'ring'; $res.reason = "applied sequence for ring $ringN`: $x ($($res.variable))"; return $res
    }
    if ($res.variable -and (& $get $res.variable)) { return (& $unread $res.variable (& $get $res.variable)) }
    # The Community channel has its own counter and no legacy single value (it started with the per-ring variables).
    if ($Kind -eq 'community') { $res.reason = "no applied Community sequence recorded for ring $ringN yet"; return $res }
    $legacy = 0; $had = & $get 'PIM_UPDATE_INVARDIA_SEQ'
    if ($had -and -not ([int]::TryParse($had, [ref]$legacy) -and $legacy -ge 0)) { return (& $unread 'PIM_UPDATE_INVARDIA_SEQ' $had) }
    if ($legacy -le 0) { $res.reason = "no applied sequence recorded for ring $ringN yet"; return $res }
    $lr = -1
    if ([int]::TryParse((& $get 'PIM_UPDATE_INVARDIA_SEQ_RING'), [ref]$lr)) {
        if ($lr -eq $ringN) { $res.applied = $legacy; $res.source = 'legacy-same-ring'; $res.reason = "applied sequence $legacy (PIM_UPDATE_INVARDIA_SEQ, recorded for ring $lr)"; return $res }
        $res.source = 'legacy-other-ring'
        $res.reason = "ring changed: the recorded sequence $legacy belongs to ring $lr, so ring $ringN has no applied sequence yet"
        return $res
    }
    $res.unprovenLegacy = $legacy; $res.source = 'legacy-unproven'
    $res.reason = "applied sequence $legacy (PIM_UPDATE_INVARDIA_SEQ, recorded before watermarks were kept per ring -- its ring is not recorded)"
    return $res
}

# ---- 100.69 -- AN UPDATE RUN BEFORE THE INSTALL KEY IS CLAIMED IS WAITING, NOT FAILED ----------------------------------
# MEASURED (a trial environment, 2026-10-11): an updater run started ~5 minutes after install, before the tick's install-key job
# claimed the key, exited 1 with "this install has no install key" -> execution Failed, UpdateState 'failed', failure
# telemetry. Nothing was wrong: the key is claimed by the engine within ~5 minutes of install, and the next run updated.
# So: no key YET = 'waiting' (exit 0, no failure telemetry). No key a day after install, or a claim Invardia REFUSED, is a
# real problem -- reported as 'attention' (a warning naming Settings > Licence), still never a failed run.
$script:PimInvardiaNoKeyGraceHours = 24

function Get-PimInvardiaNoKeyOutcome {
    <#
      PURE. What an Invardia update run with NO install key records. Returns @{ outcome = waiting|attention; reason;
      waitingSinceUtc; ageHours }.
        -InstalledUtc     when this environment was installed (the Manager app's systemData.createdAt); may be '' / unreadable
        -PreviousState    the UpdateState record this run replaces: its waitingSinceUtc (an earlier waiting run) and a
                          deployment record's recordedUtc count as "installed no later than"
        -ClaimState       pim.Settings 'InstallKeyClaimState' (Invoke-PimInstallKeyClaimCycle): a 'refused' claim is
                          never "not yet" -- it is a warning at once
      The EARLIEST readable time wins; none readable = now (a first run cannot prove it has waited a day).
    #>
    param([AllowNull()][object]$InstalledUtc, [AllowNull()][object]$PreviousState, [AllowNull()][object]$ClaimState,
          [datetime]$NowUtc = [datetime]::UtcNow, [double]$GraceHours = $script:PimInvardiaNoKeyGraceHours)
    $now = $NowUtc.ToUniversalTime()
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    $field = { param($o, $k)
        if ($null -eq $o) { return '' }
        if ($o -is [string]) { try { $o = $o | ConvertFrom-Json -ErrorAction Stop } catch { return '' } }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($k)) { return "$($o[$k])".Trim() }; return '' }
        $p = $o.PSObject.Properties[$k]; if ($p) { return "$($p.Value)".Trim() }; return '' }
    $cands = New-Object System.Collections.Generic.List[datetime]
    $add = { param($v)
        if ($null -eq $v) { return }
        if ($v -is [datetime]) { $cands.Add(([datetime]$v).ToUniversalTime()); return }
        $d = [datetime]::MinValue
        if ("$v".Trim() -and [datetime]::TryParse("$v".Trim(), [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { $cands.Add($d) } }
    & $add $InstalledUtc
    & $add (& $field $PreviousState 'waitingSinceUtc')
    if ((& $field $PreviousState 'kind') -ieq 'deploy') { & $add (& $field $PreviousState 'recordedUtc') }
    $since = $now
    foreach ($c in $cands) { if ($c -lt $since) { $since = $c } }
    $age = [math]::Round([math]::Max(0, ($now - $since).TotalHours), 1)
    $res = @{ outcome = 'waiting'; reason = ''; waitingSinceUtc = $since.ToString('o'); ageHours = $age }
    $claimAction = & $field $ClaimState 'action'
    $claimMsg    = & $field $ClaimState 'message'
    if ($claimAction -eq 'refused') {
        $res.outcome = 'attention'
        $res.reason  = "no install key: Invardia refused the claim ($claimMsg). Nothing moved, PIM keeps running its current version. " +
                       'What to do: contact Invardia support, or check the licence under Settings > Licence. PIM asks for the key again every 6 hours.'
        return $res
    }
    if ($age -ge $GraceHours) {
        $claimTxt = if ($claimAction) { " The last claim attempt: $claimAction -- $claimMsg." } else { ' No claim attempt is recorded yet (the install-key job needs the Pro licence for this tenant and the updates.invardia feature).' }
        $res.outcome = 'attention'
        $res.reason  = ("this install still has no install key $([int][math]::Floor($age)) h after it was installed (the engine normally claims it within about 5 minutes). " +
                        "Nothing moved, PIM keeps running its current version.$claimTxt What to do: check under Settings > Licence that the Pro licence for this tenant is installed, and open the job install-key on the Jobs page.")
        return $res
    }
    $res.reason = 'waiting for the install key (the engine claims it within about 5 minutes of install) -- the next scheduled update run proceeds once it is claimed'
    return $res
}

function Get-PimInvardiaUpdateTarget {
    <#
      The update job's whole Invardia step, seams injected: pull, verify, and (when a build is needed) download + re-pack.
      Returns @{ ok; version; sequence; hold; reason; contextPath }:
        ok=$true + version ''        nothing released / nothing new           -> the job reports 'none'
        ok=$true + hold              verified but held (manual step, minFrom)  -> the job reports 'none' with the reason
        ok=$true + version           the approved version; contextPath set when -NeedBuild (the tar.gz to build)
        ok=$false                    refused or failed                          -> the job reports 'failed', nothing moves
        ok=$false + attention        the replay watermark's ring is unknown     -> the job reports 'attention', nothing moves
        ok=$false + noKey            no install key (yet)                       -> Get-PimInvardiaNoKeyOutcome: 'waiting' / 'attention', exit 0
        ok=$true + ahead             the ring approves an OLDER version         -> the job reports 'ahead', exit 0, nothing fetched
    #>
    param([Parameter(Mandatory)][scriptblock]$Http, [AllowEmptyString()][string]$InstallKey = '', [AllowEmptyString()][string]$LicenceText = '',
          [string]$BaseUrl = '', [int]$AppliedSequence = 0, [string]$RunningVersion = '', [string]$LastBuiltVersion = '',
          [object[]]$TrustedKeys = $script:PimInvardiaUpdateTrustedKeys, [scriptblock]$Download, [string]$WorkDir = ([IO.Path]::GetTempPath()),
          # UPDATE-1.7: the environment's OWN ring (PIM_UPDATE_RING), sent with the pull; the manifest must be for it.
          [string]$Ring = '',
          # 2026-10-09: a legacy applied sequence whose ring is NOT recorded (Resolve-PimInvardiaAppliedSequence
          # 'legacy-unproven'). A manifest sequence below it is refused as NEEDS ATTENTION, never accepted on a guess.
          [int]$UnprovenLegacySequence = 0,
          # 2026-10-09: the highest version this environment is known to have reached (running / last built / last good).
          # A manifest naming an OLDER version that is not a signed rollback is AHEAD: nothing is downloaded.
          [string]$HighestKnownVersion = '',
          [switch]$AllowDowngrade,
          # PUB-8: PIM_UPDATE_ALLOW_MAJOR=1 -- the owner's planned major, for one run.
          [switch]$AllowMajor,
          # INV-S16: the install's lasting id -> X-Invardia-Install-Id on the pull; '' = no header.
          [AllowEmptyString()][AllowNull()][string]$InstallId = '',
          # UPDATE-RETRY-AFTER-1: the nightly run's pull + archive wait and ask again by default (a "Run now" passes $false)
          [bool]$Retry = $true, [scriptblock]$Sleep,
          # IMAGE-PATCH-FOR-RUNNING-CODE-1: the code version the install RUNS, read from its running image ('' = unknown -> the
          # field is left out and no patch is taken). The cloud updater passes it; the hybrid worker does not (it runs no image).
          [AllowEmptyString()][AllowNull()][string]$PatchRunningVersion = '',
          # SEC-LANE-HOLD-1: the environment is HELD -- take only an image-only patch of the running version (Select-PimInvardiaRingOrPatch)
          [switch]$SecurityOnly,
          # UPDATES-SWITCH-WORKS-1: { param($Version) } $false = this version is not installed in this run -- named, its archive not fetched
          [AllowNull()][scriptblock]$FetchWhen = $null,
          # SEC-LANE-OFFER-1: the customer has switched updates off (a stored OFF that was READ; not readable = not said)
          [bool]$FeatureUpdatesOff = $false)
    # PIM 100.158 / framework 12.11e CR3: wave = the wave name from the SIGNED manifest ('' = served outside any wave);
    # manifestVersion = the version that signed manifest names (also on a hold / ahead / already-built answer). served = a
    # manifest (or a 204 "nothing released") was VERIFIED this run -- only then is the wave recorded.
    # RING-AUTHORITY-1: -Ring is the EFFECTIVE ring of this run (the ring /head named, Resolve-PimInvardiaRingAuthority; the
    # own ring only on its fallbacks) -- the signed manifest's ring must equal it (the verifier's -Ring check, fail closed).
    $res = @{ ok = $false; version = ''; sequence = 0; hold = $false; reason = ''; contextPath = ''; ahead = $false; attention = $false; noKey = $false
              wave = ''; manifestVersion = ''; served = $false; busy = $false; imagePatch = $false; patchOf = ''; manifest = $null }
    # 100.69: noKey tells the job this is the "not claimed YET" case (Get-PimInvardiaNoKeyOutcome decides waiting / warning),
    # never a failed run. Nothing is sent to Invardia without a key.
    if (-not "$InstallKey".Trim()) { $res.noKey = $true; $res.reason = 'this install has no install key (registered under Settings > Licence, or claimed by the install-key job)'; return $res }
    if (-not "$LicenceText".Trim()) { $res.reason = 'no licence is installed -- Pro updates need the Invardia-issued Pro licence'; return $res }
    $ringN = -1
    if (-not [int]::TryParse("$Ring".Trim(), [ref]$ringN) -or $ringN -lt 0 -or $ringN -gt 3) {
        $res.reason = "this environment has no update ring (PIM_UPDATE_RING = '$Ring', expected 0-3) -- PIM decides the ring, so a Pro pull without one is not made"; return $res
    }
    $pRun = ConvertTo-PimInvardiaRunningVersion -Version $PatchRunningVersion
    # SEC-LANE-OFFER-1: the security release is chosen against the version that runs, so it goes with the switch (the hybrid worker asks for no image patch)
    $p = Invoke-PimInvardiaManifestPull -Http $Http -BaseUrl $BaseUrl -InstallKey $InstallKey -LicenceText $LicenceText -Ring $ringN -InstallId $InstallId -Retry $Retry -Sleep $Sleep -RunningVersion $(if ($pRun) { $pRun } elseif ($FeatureUpdatesOff) { $RunningVersion } else { '' }) -FeatureUpdatesOff $FeatureUpdatesOff
    if ($p.status -eq 204 -and $FeatureUpdatesOff -and (ConvertTo-PimInvardiaRunningVersion -Version $RunningVersion)) { return (Set-PimInvardiaNothingWhileOff -Result $res -RunningVersion $RunningVersion) }
    if ($p.status -eq 204) { $res.ok = $true; $res.served = $true; $res.reason = $p.reason; return $res }
    if ($p.status -ne 200) { $res.busy = [bool]$p.busy; $res.reason = $p.reason; return $res }
    $v = Test-PimInvardiaManifest -Response $p.body -TrustedKeys $TrustedKeys -AppliedSequence $AppliedSequence -RunningVersion $RunningVersion -Ring $ringN
    if (-not $v.ok) { $res.reason = $v.reason; return $res }
    $res.served = $true; $res.manifestVersion = "$($v.version)"
    $res['signed'] = @($p.body)   # UPDATE-WAY-BACK-1: the answer as it was signed (the update job keeps it)
    $res.manifest = $v.manifest   # COMMUNITY-IMAGE-PATCH-1 (b): the verified manifest -> the update job's image-only decision
    if ($v.manifest -and $v.manifest.PSObject.Properties['wave'] -and "$($v.manifest.wave)".Trim()) { $res.wave = "$($v.manifest.wave)".Trim() }
    if ($UnprovenLegacySequence -gt 0 -and $v.sequence -lt $UnprovenLegacySequence) {
        # 🔒 Not a guess either way: the legacy value may be another ring's (a ring move -- harmless) or this ring's (a
        # replay -- refused). Without the ring recorded beside it nothing moves, and the operator is told the one fix.
        $res.attention = $true; $res.sequence = $v.sequence
        $rn = "$Ring".Trim()
        $res.reason = ("replay check needs a decision: ring $rn is at sequence $($v.sequence), but this environment last applied sequence " +
                       "$UnprovenLegacySequence (PIM_UPDATE_INVARDIA_SEQ), recorded before watermarks were kept per ring, so a ring move " +
                       "cannot be told from a replay. Nothing moved. Fix: if this environment was moved between rings, set " +
                       "PIM_UPDATE_INVARDIA_SEQ_RING=<the ring that sequence came from> on the update job; to accept ring $rn's current " +
                       "release, set PIM_UPDATE_INVARDIA_SEQ_R$rn=$($v.sequence) on the update job.")
        return $res
    }
    $res.sequence = $v.sequence; $res.reason = $v.reason
    # IMAGE-PATCH-FOR-RUNNING-CODE-1 point 4: the ring's version when it may be taken, else a verified image-only patch of the
    # running code (Get-PimInvardiaImagePatchChoice). Held (manual step / minimum version), a refused major jump (PUB-8) and
    # ahead of the ring (BUG-162) keep their old answers when no patch is offered or the offered one is refused.
    $patch = $null
    if ($pRun) { $ipx = Get-PimInvardiaAnswerField $p.body 'imagePatch'; if ($null -ne $ipx) { $patch = Get-PimInvardiaImagePatchChoice -ImagePatch $ipx -RunningVersion $pRun -AppliedSequence $AppliedSequence -TrustedKeys $TrustedKeys -Kind 'code' -Ring $ringN } }
    $sel = Select-PimInvardiaRingOrPatch -Verified $v -Patch $patch -RunningVersion $RunningVersion -HighestKnownVersion $HighestKnownVersion -AppliedSequence $AppliedSequence `
               -AllowDowngrade:$AllowDowngrade -AllowMajor:$AllowMajor -RingLabel 'the ring' -SecurityOnly:$SecurityOnly
    $res.reason = $sel.reason
    switch ($sel.outcome) {
        'hold'      { $res.ok = $true; $res.hold = $true; return $res }
        'attention' { $res.attention = $true; return $res }   # Framework PUB-8: a major jump (from 3.x on) -- nothing moves
        'ahead'     { $res.ok = $true; $res.ahead = $true; $res.version = $v.version; return $res }
        'patch'     { $v = $sel.v; $res.sequence = $v.sequence; $res.imagePatch = $true; $res.patchOf = $pRun }
    }
    if ($res.imagePatch) { $res['signed'] += $ipx }
    $res.manifest = $v.manifest   # the verified manifest TAKEN (the ring's or the image patch's) -> the update job's image-only decision
    $res.version = $v.version
    if ("$LastBuiltVersion".Trim() -eq $v.version) { $res.ok = $true; $res.reason = "$($v.reason) -- already built here"; return $res }
    if ($FetchWhen -and -not (& $FetchWhen "$($v.version)" $v)) { $res.ok = $true; $res.reason = "$($v.reason) -- its archive is not fetched"; return $res }
    $zip = Join-Path $WorkDir ("$($script:PimInvardiaProduct)-src-$($v.version).zip")
    $ctx = Join-Path $WorkDir ("pim-src-$($v.version).tar.gz")
    try {
        $d = if ($Download) { & $Download $v.downloadUrl $zip $v.sha256 $v.size } else { Save-PimInvardiaArchive -Url $v.downloadUrl -OutFile $zip -ExpectedSha256 $v.sha256 -ExpectedSize $v.size -Retry $Retry -Sleep $Sleep }
        if (-not $d.ok) { $res.version = ''; $res.busy = [bool]$d.busy; $res.reason = "archive refused: $($d.reason)"; return $res }
        $c = ConvertTo-PimBuildContextFromZip -ZipPath $zip -OutFile $ctx -Version $v.version
        if (-not $c.ok) { $res.version = ''; $res.reason = "archive refused: $($c.reason)"; return $res }
        $res.ok = $true; $res.contextPath = $ctx
        return $res
    } finally { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
}

# ---- UPDATE-WAY-BACK-1 (decided by Invardia 2026-12-29): the way back to the version before, also when its image is gone --------------
# Invardia names only the newest release of a ring, so each answer is KEPT as it was signed. When a version stops working later, the
# version before it is fetched again from its own address and proven as always: signature, size, SHA-256, the version inside.
# A version Invardia took back (a signed manifest with "rollback": true names a lower one) is never the way back; what cannot be read
# is not a way back either.
function Get-PimSignedReleasesKeptSetting { <# PURE. LITERAL. { lost; releases: [ { kind; ring; manifestB64; signature; keyId } ] } #> return 'SignedReleasesKept' }

function Get-PimSignedReleaseKept {
    <# PURE (given the trusted keys). The kept answers, each one proven again -> @{ read; lost; why; entries = @{ kind; ring; rollback; verified; raw } }.
       missing = nothing is stored at all (a new installation, or somebody deleted it). read $false = the list, or one of its answers, cannot be trusted any more. lost = that has happened before. #>
    param([AllowNull()][object]$Stored, [object[]]$TrustedKeys = $script:PimInvardiaUpdateTrustedKeys)
    $r = @{ read = $true; lost = $false; missing = (-not $Stored -or ($Stored -is [string] -and -not $Stored.Trim())); why = ''; entries = @() }
    $o = $Stored
    foreach ($n in 1, 2) { if ($o -is [string]) { if (-not $o.Trim()) { return $r }; try { $o = $o | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } } }
    if ($null -eq $Stored) { return $r }
    if ($o -isnot [System.Management.Automation.PSCustomObject] -or -not $o.PSObject.Properties['releases']) {
        $r.read = $false; $r.why = 'the list of versions this installation got from Invardia could not be read'; return $r
    }
    $r.lost = [bool]($o.PSObject.Properties['lost'] -and $o.lost)
    foreach ($e in @($o.releases)) {
        if ($null -eq $e) { continue }
        $rn = -1; $v = $null
        if ("$($e.kind)" -cin 'code', 'community' -and [int]::TryParse("$($e.ring)", [ref]$rn) -and $rn -in 0..3) {
            try { $v = Test-PimInvardiaManifest -Response @{ manifestB64 = "$($e.manifestB64)"; signature = "$($e.signature)"; keyId = "$($e.keyId)"; downloadUrl = $script:PimInvardiaDefaultBase } -TrustedKeys $TrustedKeys -Kind "$($e.kind)" -Ring $rn } catch { $v = $null }
        }
        if (-not $v -or -not $v.ok) { $r.read = $false; $r.why = 'one of the versions this installation got from Invardia no longer carries a good signature'; continue }
        $rb = $v.manifest.PSObject.Properties['rollback']
        $r.entries += @{ kind = "$($e.kind)"; ring = $rn; rollback = [bool]($rb -and $rb.Value -is [bool] -and $rb.Value); verified = $v
            raw = [ordered]@{ kind = "$($e.kind)"; ring = $rn; manifestB64 = "$($e.manifestB64)"; signature = "$($e.signature)"; keyId = "$($e.keyId)" } }
    }
    return $r
}

function Add-PimSignedReleaseKept {
    <# PURE (given the trusted keys). The kept list with -Signed (answers of Invardia) in it -> the JSON to store, '' = nothing new. The newest
       eight stay, and the newest eight that took a version back. What can no longer be trusted goes, and that is remembered (lost). #>
    param([AllowNull()][object]$Stored, [AllowEmptyCollection()][object[]]$Signed = @(), [Parameter(Mandatory)][ValidateSet('code', 'community')][string]$Kind, [Parameter(Mandatory)][int]$Ring,
          [object[]]$TrustedKeys = $script:PimInvardiaUpdateTrustedKeys)
    $was = Get-PimSignedReleaseKept -Stored $Stored -TrustedKeys $TrustedKeys
    $all = @($was.entries); $new = $false
    foreach ($s in @($Signed)) {
        if ($null -eq $s) { continue }
        $one = [ordered]@{ kind = $Kind; ring = $Ring; manifestB64 = "$(Get-PimInvardiaAnswerField $s 'manifestB64')"; signature = "$(Get-PimInvardiaAnswerField $s 'signature')"; keyId = "$(Get-PimInvardiaAnswerField $s 'keyId')" }
        $n = Get-PimSignedReleaseKept -Stored (ConvertTo-Json -InputObject @{ releases = @($one) } -Depth 4 -Compress) -TrustedKeys $TrustedKeys
        if (-not $n.read -or -not $n.entries.Count) { continue }
        $x = $n.entries[0]
        if (@($all | Where-Object { $_.kind -ceq $x.kind -and $_.ring -eq $x.ring -and $_.verified.sequence -eq $x.verified.sequence -and $_.verified.version -ceq $x.verified.version }).Count) { continue }
        $all = @($x) + $all; $new = $true
    }
    if (-not $new -and $was.read) { return '' }
    $order = @($all | Sort-Object { $_.verified.sequence } -Descending)
    $keep = @(@($order | Where-Object { -not $_.rollback } | Select-Object -First 8) + @($order | Where-Object { $_.rollback } | Select-Object -First 8))
    return (ConvertTo-Json -InputObject ([ordered]@{ lost = [bool]($was.lost -or -not $was.read); releases = @($keep | ForEach-Object { $_.raw }) }) -Depth 4 -Compress)
}

function Get-PimUpdateWayBackDecision {
    <# PURE (given the trusted keys). May this installation go back to -Version, which it ran before? -> @{ ok; takenBack; verified; why }.
       verified = its own signed release, kept here ($null = not kept: it can only be put back while its image is still there).
       Nothing kept at all = no: a deleted list must not make a version good that Invardia took back.
       -Leaving: the version that WORKED here and does not any more. PIM Manager never goes back past a security release: not when that version, or one between
       the two, is one, and not when that is not known. Not given = the update itself failed, so that version was never in use.
       securityFloor (signed, in the release that is left) = the newest security release at or below it: never back below it. Not in it (a release of before that
       field) = every version between the two has to be kept here; one that is not is "not known". Over a change of series (3.1.x to 3.2.0) that can never be told: nothing
       here says which number was the last one of the earlier series. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Version, [AllowNull()][object]$Stored, [Parameter(Mandatory)][ValidateSet('code', 'community')][string]$Kind, [Parameter(Mandatory)][int]$Ring,
          [AllowEmptyString()][string]$Leaving = '', [object[]]$TrustedKeys = $script:PimInvardiaUpdateTrustedKeys)
    $r = @{ ok = $false; takenBack = $false; verified = $null; why = '' }
    $to = "$Version".Trim()
    if ($to -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { $r.why = 'which version ran before is not known'; return $r }
    $k = Get-PimSignedReleaseKept -Stored $Stored -TrustedKeys $TrustedKeys
    if (-not $k.read) { $r.why = "whether Invardia took version $to back is not known: $($k.why)"; return $r }
    if ($k.missing) { $r.why = "whether Invardia took version $to back is not known: nothing is kept here about the versions Invardia gave"; return $r }
    $own = @($k.entries | Where-Object { $_.kind -ceq $Kind -and $_.ring -eq $Ring -and -not $_.rollback -and $_.verified.version -ceq $to } | Sort-Object { $_.verified.sequence }) | Select-Object -Last 1
    if (-not $own) { $own = @($k.entries | Where-Object { $_.kind -ceq $Kind -and $_.ring -eq $Ring -and $_.verified.version -ceq $to } | Sort-Object { $_.verified.sequence }) | Select-Object -Last 1 }
    # taken back: a signed rollback to a lower version, unless Invardia released this version again after it (a higher sequence, same ring)
    $gone = @($k.entries | Where-Object { $_.rollback -and (Compare-PimReleaseVersion $_.verified.version $to) -lt 0 -and
            -not ($own -and $_.kind -ceq $Kind -and $_.ring -eq $Ring -and $own.verified.sequence -gt $_.verified.sequence) }) | Select-Object -First 1
    if ($gone) { $r.takenBack = $true; $r.why = "Invardia took version $to back"; return $r }
    if (-not $own -and $k.lost) { $r.why = "whether Invardia took version $to back is not known: what was kept about it could not be read"; return $r }
    if ("$Leaving".Trim()) {
        # x.y.z only: a fourth number is a newer Microsoft image under the same code, and going back keeps the newest of those
        $from = $(if ("$Leaving" -match '^\s*v?(\d+\.\d+\.\d+)') { $Matches[1] } else { '' })
        $code = @($k.entries | Where-Object { "$($_.verified.version)" -match '^\d+\.\d+\.\d+$' })
        $safe = @($code | Where-Object { $from -and (Compare-PimReleaseVersion $_.verified.version $to) -gt 0 -and (Compare-PimReleaseVersion $_.verified.version $from) -le 0 -and "$($_.verified.manifest.lane)".Trim() -ieq 'security' }) | Select-Object -First 1
        if ($safe) { $r.why = "version $($safe.verified.version) is a security release, and PIM Manager never goes back past one"; return $r }
        $left = @($code | Where-Object { $_.verified.version -ceq $from })
        if (-not $left.Count) { $r.why = "whether version $Leaving is a security release is not known, and PIM Manager never goes back past one"; return $r }
        $floors = @($left | ForEach-Object { $_.verified.manifest.PSObject.Properties['securityFloor'] } | Where-Object { $_ })
        foreach ($f in $floors) {
            if ($f.Value -isnot [string] -or $f.Value -cnotmatch '\A\d+\.\d+\.\d+\z' -or (Compare-PimReleaseVersion $f.Value $from) -gt 0) { $r.why = "which security release is the newest one up to version $from is not known, and PIM Manager never goes back past one"; return $r }
            if ((Compare-PimReleaseVersion $f.Value $to) -gt 0) { $r.why = "version $($f.Value) is a security release, and PIM Manager never goes back past one"; return $r }
        }
        if (-not $floors.Count) {
            # step by step from the one to the other, always the next number
            $at = [version](($to -split '\.')[0..2] -join '.'); $end = [version]$from; $have = @($code | ForEach-Object { "$($_.verified.version)" })
            while ($at -lt $end) {
                $next = @([version]::new($at.Major, $at.Minor, $at.Build + 1)) | Where-Object { $_ -le $end -and $have -ccontains "$_" } | Select-Object -First 1
                if (-not $next) { $r.why = "between version $to and version $from there is a release this installation never got, whether it is a security release is not known, and PIM Manager never goes back past one"; return $r }
                $at = $next
            }
        }
    }
    if ($own) { $r.verified = $own.verified }
    $r.ok = $true
    return $r
}

function Get-PimUpdateWayBackSource {
    <# Fetch an earlier release again from where it came the first time and prove it: -Verified = Get-PimUpdateWayBackDecision's. Community: the address in
       the signed manifest; Pro: Invardia's address of that version, with the install key. -> @{ ok; contextPath; reason }. Never throws. #>
    param([Parameter(Mandatory)][hashtable]$Verified, [Parameter(Mandatory)][ValidateSet('code', 'community')][string]$Kind, [AllowEmptyString()][string]$BaseUrl = '', [AllowEmptyString()][string]$InstallKey = '',
          [AllowEmptyString()][AllowNull()][string]$InstallId = '', [string]$WorkDir = ([IO.Path]::GetTempPath()), [bool]$Retry = $true, [scriptblock]$Sleep, [scriptblock]$Get)
    $r = @{ ok = $false; contextPath = ''; reason = '' }; $ver = "$($Verified.version)"
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:PimInvardiaDefaultBase }
    $url = "$base/api/updates/$($script:PimInvardiaProduct)/code/$ver/archive"; $hd = @{}
    if ($Kind -eq 'code') {
        if (-not "$InstallKey".Trim()) { $r.reason = 'this installation has no install key'; return $r }
        $hd['X-Invardia-Install-Key'] = "$InstallKey".Trim(); if ("$InstallId".Trim()) { $hd['X-Invardia-Install-Id'] = "$InstallId".Trim() }
    } elseif ($Verified.manifest.PSObject.Properties['url'] -and "$($Verified.manifest.url)".Trim()) { $url = "$($Verified.manifest.url)".Trim() }
    if ($url -notmatch '^(?i)https://') { $r.reason = 'its address is not https'; return $r }
    $zip = Join-Path $WorkDir "$($script:PimInvardiaProduct)-back-$ver.zip"; $ctx = Join-Path $WorkDir "pim-src-$ver.tar.gz"
    if (-not $Get) { $Get = { param($Url, $OutFile, $TimeoutSeconds) Invoke-PimInvardiaArchiveGet -Url $Url -OutFile $OutFile -TimeoutSeconds $TimeoutSeconds -Headers $hd } }
    try {
        $d = Save-PimInvardiaArchive -Url $url -OutFile $zip -ExpectedSha256 "$($Verified.sha256)" -ExpectedSize ([int64]$Verified.size) -Retry $Retry -Sleep $Sleep -Get $Get
        if (-not $d.ok) { $r.reason = "$($d.reason)"; return $r }
        $c = if ($Kind -eq 'code') { ConvertTo-PimBuildContextFromZip -ZipPath $zip -OutFile $ctx -Version $ver } else { ConvertTo-PimBuildContextFromCommunityZip -ZipPath $zip -OutFile $ctx -Version $ver }
        if (-not $c.ok) { $r.reason = "$($c.reason)"; return $r }
        $r.ok = $true; $r.contextPath = $ctx
    } catch { $r.reason = (("$($_.Exception.Message)") -split "`n")[0] }
    finally { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
    return $r
}
