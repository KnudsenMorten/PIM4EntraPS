<#
.SYNOPSIS
  Publish a PIM release to Invardia's Pro update platform as PIM's OWN publisher identity (Invardia DESIGN §10; framework
  UPDATE-1: Pro installs take their updates from Invardia, verified against the Invardia update-signing key).

.DESCRIPTION
  1. The release zip, from the TAGGED commit (never the working tree): `git archive --format=zip
     --prefix=pim-manager-src-<v>/ <tag> -- .dockerignore SOLUTIONS/PIM4EntraPS` -- the exact shape the updater re-packs
     (ConvertTo-PimBuildContextFromZip: top folder pim-manager-src-<v>/, repo-root shaped inside).
  2. Checks before anything leaves this machine: the tag exists, VERSION inside the zip IS the version, the top folder,
     the zip magic; its SHA-256 and size are printed.
  3. With -Apply only: sign in as the publisher app (client credentials, CERTIFICATE -- never a secret) for the Invardia
     Back Office audience, and POST https://invardia.com/api/releases/pim-manager?kind=code&version=<v> with the zip as
     the body. The app holds only the role Invardia.Publisher.pim-manager: it can publish pim-manager releases, nothing
     else. Framework UPDATE-1.7 (operator 2026-10-06: "Solution (si, pim) decides WHAT version and WHICH Ring to release
     in updates, Invardia relays only"): -Ring <0-3> publishes AND releases to that ring in one call (&ring=N); without
     -Ring the version is only registered. Ring 2 / 3 reach customers, so they need -OperatorApproval carrying the
     operator's own words ("release <version> to ring 2"), printed in the plan and the result.
     TWO-AGENT-CHECK-1 (3.1.70): the publish call's body is the zip, so a ring set there (&ring=N) carries NO testGate --
     Invardia refuses a ring-0 call without testGate.reviews + findings from 2026-12-01. The release tool therefore publishes
     WITHOUT -Ring and sets every ring, ring 0 included, by -Promote -Ring N -TestGateJson <proof + reviews + findings>.
  Without -Apply it is a plan: the zip is built and checked, nothing is sent.

  Identity: client id + certificate thumbprint from -KeyVault (invardia-publisher-clientid-pim-manager /
  invardia-publisher-thumbprint-pim-manager) unless passed; the certificate (key not exportable) is in
  Cert:\LocalMachine\My on the publishing machine. NO-AZ-SHIPPED-SETUP-1 (3.1.93): the vault is read over its REST API
  (no command-line tool, no module) as -KeyVaultClientId + -KeyVaultCertThumbprint (a vault reader, certificate; in
  -KeyVaultTenantId, default -TenantId) or else this host's managed identity -- the same read as
  Publish-PimInvardiaReleaseNotes.ps1. -KeyVaultSubscription is accepted and not needed (the vault is addressed by name).

.EXAMPLE
  .\tools\setup\Publish-PimInvardiaRelease.ps1 -Version 2.4.496 -TenantId <tenant of the publisher app>          # plan
  .\tools\setup\Publish-PimInvardiaRelease.ps1 -Version 2.4.496 -TenantId <tenant of the publisher app> -Apply   # publish
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [Parameter(Mandatory)][string]$TenantId,
    [string]$ClientId = '',
    [string]$CertThumbprint = '',
    [string]$KeyVault = '',
    # NO-AZ-SHIPPED-SETUP-1: the vault is read over REST by name -- accepted for the existing callers, no longer used
    [string]$KeyVaultSubscription = '',
    [string]$KeyVaultClientId = '',
    [string]$KeyVaultCertThumbprint = '',
    [string]$KeyVaultTenantId = '',
    [string]$Endpoint = 'https://invardia.com',
    [string]$Audience = 'api://a5a57537-c847-482b-8878-9a229cbca61b',
    [ValidateSet('code')][string]$Kind = 'code',
    [string]$OutDir = '',
    [ValidateRange(-1, 3)][int]$Ring = -1,
    [string]$OperatorApproval = '',
    # 2026-10-07: RELEASE an already-published version to -Ring (POST /api/releases/pim-manager/<kind>/rings/<ring> {version}).
    # Versions are immutable: publishing one twice answers 409 versionExists -- promoting it to another ring is this call.
    [switch]$Promote,
    [switch]$Apply,
    # PIM 100.158 CR3: where the "Invardia refused changedScopes" mark is kept for 24 h (default: the temp folder of this machine)
    [string]$StateDir = '',
    # REQUIREMENTS 33.0 RELEASE CONTEXT (owner 2026-10-16): the fix list for the owner's approval mail, the FALLBACK of
    # Publish-PimInvardiaReleaseNotes.ps1 -- one point per entry, sent as the header X-Release-Notes on the PUBLISH call
    # only (never the ring / promote call): [uri]::EscapeDataString of the points joined with a line feed (%0A between
    # points), at most 8000 characters raw, never refused by Invardia. Not given = no header (no behaviour change).
    # PIM_PUBLISH_RELEASENOTES = 0 / off / false / no turns the header off without a release (framework 12.22 3(b)).
    [string[]]$ReleaseNotes = @(),
    # PACKAGE-CLEAN-WORDLIST: Invardia's machine-local word list the content scan reads too (unreadable = REFUSED)
    [string]$WordListPath = 'C:\ProgramData\Invardia\package-clean\words.txt',
    # EXACT-COMMIT GATE (Invardia 2026-11-11, from 3.1.5): the ring call carries the test-gate proof
    # "testGate": { commit (the full 40-hex commit), run (runner run id or lane), result green|red, at (ISO UTC) }. Given as JSON text;
    # a malformed one is refused HERE (nothing sent) -- Invardia would answer 422. Not given = not sent (flagged by Invardia).
    [string]$TestGateJson = '',
    # CONFORMANCE-SELF-CHECK-1 point 3 (framework 2026-12-11): a JSON FILE with the release gate's self-check results, sent as
    # testGate.conformance [{ rule, version, check, pass }] (soft; at most 400). A file, not text: the list does not fit on a command
    # line. The release tool decides red / green before it calls; here it is only shaped (ConvertTo-PimConformanceBody) and sent.
    [string]$TestGateConformanceFile = '',
    # IMAGE-ONLY-SEND (owner 2026-11-11, framework IMAGE-PATCH-1 point 8 / IMAGE-ONLY-AUTO-1): the ring call claims
    # "imageOnly": true with "imageDiff" { fromVersion = the version that ring runs now; files[{ path, removed, added }] }.
    # Refused HERE (nothing sent) when a changed file is product code; Invardia answering 422 imageOnly/imageDiff = the call is
    # sent once more WITHOUT the claim (it then needs the owner's per-version yes, as before) -- 3.1.71 J1: ONLY when the testGate
    # carries two PASS reviews and -NoClaimFallback is not given (Test-PimClaimFallbackAllowed); an exempt release is refused.
    [switch]$ImageOnly,
    # DIGEST-PROOF-1 (framework, Invardia 2026-11-23; SEC-LANE-1 G8): an image patch of an OLDER build (e.g. 3.1.60.1 for the
    # rings that run 3.1.60) never runs on rings 0/1 itself; it is proven by a NEWER version rings 0/1 run with the same base
    # images. -ProvenBy <that version> (with -ImageOnly) adds "provenBy": { version; imageDiff { fromVersion; files } } -- the
    # proving version's Dockerfile FROM lines against the release before it (it may carry code; only its FROM lines count).
    # Refused HERE (nothing sent) when a FROM line the patch adds is not one the proving version added.
    [string]$ProvenBy = '',
    # RELEASE-DRYRUN-1: ask Invardia's check with the exact ring-call body and send NOTHING else (needs -Promote -Ring)
    [switch]$CheckOnly,
    # RELEASE-DRYRUN-1: the ring-2 APPROVAL REQUEST of a code release (ops ring2-request.ps1) WANTS the owner asked -- with
    # -AskOwner the check's 'owner-asked' outcome is allowed too (ring 2 / 3 only); every other call still stops on it
    [switch]$AskOwner,
    # RELEASE-FLOW-1 / RELEASE-DRYRUN-1 (Invardia 2026-11-24, /check takes plan:true): the ring call judged BEFORE the gate, the
    # tag and the publish. Implies -CheckOnly; needs no tag; the image-only diff is base tag -> the WORKING TREE (the fix is not
    # committed yet in step 1); body { version; plan: true; imageOnly?; imageDiff?; provenBy? }. A not-yet-published version is
    # a NOTE in Invardia's answer, never a refusal. Sends nothing else.
    [switch]$PlanCheck,
    # 3.1.71 J1 (re-review A1/B1, Invardia decision (3) 2026-11-26): an EXEMPT image-only release (the TWO-AGENT-CHECK-1 image-only
    # exemption: no reviews, the claim instead) is NEVER re-sent without its claim. The 422 retry below happens only when the
    # testGate carries two PASS reviews (Test-PimClaimFallbackAllowed); an exempt caller passes -NoClaimFallback as well.
    [switch]$NoClaimFallback,
    # 3.1.71 J3 (re-review B5): -Ring on the PUBLISH call (no -Promote) carries no testGate -- REFUSED unless this switch is given
    [switch]$LegacyRingPublish
)
#Requires -Version 5.1
if ($PlanCheck) { $CheckOnly = [switch]$true }
$ErrorActionPreference = 'Stop'
function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Get-PimKeyVaultSecretValue {
    # NO-AZ-SHIPPED-SETUP-1 (3.1.93): one Key Vault secret over REST (no command-line tool, no module); '' when it cannot be read.
    # The same read as Publish-PimInvardiaReleaseNotes.ps1.
    param([Parameter(Mandatory)][string]$Vault, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Token)
    try {
        $u = "https://$Vault.vault.azure.net/secrets/$Name" + '?api-version=7.4'
        $r = Invoke-RestMethod -Method GET -Uri $u -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec 60
        return "$($r.value)".Trim()
    } catch { return '' }
}
function Resolve-PimPublisherIdentity {
    # NO-AZ-SHIPPED-SETUP-1 (3.1.93): the publisher client id + certificate thumbprint -- passed, or read from -KeyVault over
    # its REST API with a vault-reader token from PIM-Rest (-KeyVaultClientId + -KeyVaultCertThumbprint, certificate, in
    # -KeyVaultTenantId (default -TenantId); else this host's managed identity). -KeyVaultSubscription is accepted and not
    # needed: the REST read addresses the vault by name. PIM-Rest.ps1 must be loaded. -> @{ ClientId; CertThumbprint }
    $cidOut = $ClientId; $thumbOut = $CertThumbprint
    # an older caller still passes -KeyVaultSubscription (the az path's subscription): said once, never used, never an error
    if ("$KeyVaultSubscription".Trim()) { Write-Host '  note: -KeyVaultSubscription is no longer needed (Key Vault is read over REST by its name) -- ignored' -ForegroundColor DarkGray }
    if (-not $cidOut -or -not $thumbOut) {
        # No vault is baked in (the source ships publicly): name it, or pass -ClientId and -CertThumbprint.
        if (-not $KeyVault) { throw 'pass -ClientId and -CertThumbprint, or -KeyVault (with -KeyVaultClientId + -KeyVaultCertThumbprint, or on a host with a managed identity) to read them' }
        $kvTenant = $TenantId
        if ($KeyVaultTenantId) { $kvTenant = $KeyVaultTenantId.Trim() }
        $kvToken = if ($KeyVaultClientId -and $KeyVaultCertThumbprint) { Get-PimRestToken -Resource 'https://vault.azure.net' -TenantId $kvTenant -ClientId $KeyVaultClientId -CertThumbprint $KeyVaultCertThumbprint -Force }
                   else { Get-PimRestToken -Resource 'https://vault.azure.net' -TenantId $kvTenant -UseManagedIdentity -Force }
        if (-not "$kvToken".Trim()) { throw "no token for Key Vault $KeyVault" }
        if (-not $cidOut) { $cidOut = Get-PimKeyVaultSecretValue -Vault $KeyVault -Name 'invardia-publisher-clientid-pim-manager' -Token $kvToken }
        if (-not $thumbOut) { $thumbOut = Get-PimKeyVaultSecretValue -Vault $KeyVault -Name 'invardia-publisher-thumbprint-pim-manager' -Token $kvToken }
    }
    if ($cidOut -notmatch '^[0-9a-fA-F-]{36}$' -or $thumbOut -notmatch '^[0-9a-fA-F]{40}$') { throw 'publisher client id / certificate thumbprint not found (Key Vault or parameters)' }
    return @{ ClientId = $cidOut; CertThumbprint = $thumbOut }
}
function Test-PimImageOnlyCheckAccepted {
    <# PURE. IMAGE-ONLY-CHECK-OK (framework dry-run point 2b, Invardia 2026-11-28, main e78678bb4). -Body = the ring-call body,
       -CheckBody = the /check answer. A body that claims imageOnly is accepted ONLY when the answer's imageOnly.ok is the boolean
       true -- false, missing, a string or no answer = NOT ok, whatever the outcome says. A body without the claim = ok.
       -> @{ ok; okText; reasons[]; files[] } #>
    param($Body, $CheckBody)
    $cv = if ($Body -is [System.Collections.IDictionary]) { $Body['imageOnly'] } elseif ($Body) { $Body.imageOnly } else { $null }
    if ($cv -ne $true) { return @{ ok = $true; okText = ''; reasons = @(); files = @() } }
    $io = if ($CheckBody -and $CheckBody -isnot [string]) { $CheckBody.imageOnly } else { $null }
    $isObj = ($null -ne $io -and $io -isnot [string] -and $io -isnot [bool] -and $io -isnot [ValueType])
    $ok = ($isObj -and $io.ok -is [bool] -and $io.ok -eq $true)
    $reasons = @(if ($isObj) { @($io.reasons) | Where-Object { $_ } | ForEach-Object { if ($_ -is [string]) { $_ } else { $_ | ConvertTo-Json -Compress -Depth 4 } } })
    $diff = if ($Body -is [System.Collections.IDictionary]) { $Body['imageDiff'] } else { $Body.imageDiff }
    $files = @(if ($diff) { @($diff.files) | Where-Object { $_ } | ForEach-Object { "$($_.path)" } | Where-Object { $_ } })
    $okText = if ($null -eq $io) { 'missing' } elseif (-not $isObj) { "'$io' (not an object)" } elseif ($null -eq $io.ok) { 'missing' } else { "$($io.ok)" }
    return @{ ok = $ok; okText = $okText; reasons = $reasons; files = $files }
}
function ConvertTo-PimTestGateBody {
    <# PURE (EXACT-COMMIT GATE, Invardia 2026-11-11). -TestGateJson -> the ring call's "testGate" { commit; run; result; at }.
       Throws (nothing is sent) on a malformed proof: commit = the full 40-hex commit (lower case), run non-empty, result green|red, at ISO UTC.
       ConvertFrom-Json turns an ISO "at" into a [datetime] ("$x" is then the LOCAL format -- 3.1.4's ring 2/3 calls were
       refused locally by exactly that): a [datetime] is re-made as ISO UTC, never refused for it. #>
    param([Parameter(Mandatory)][string]$Json)
    $tg = $null; try { $tg = $Json | ConvertFrom-Json } catch { throw "-TestGateJson is not JSON; nothing was sent" }
    $at = if ($tg.at -is [datetime]) { $tg.at.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } else { "$($tg.at)".Trim() }
    # TESTGATE-COMMIT-40 (framework, Invardia 2026-11-27): testGate.commit is the FULL 40-hex build commit, lower case -- a short
    # or upper-case commit is refused here (nothing sent). ⛔ SUPERSEDED (3.1.74): "commit 7-40 hex".
    if ("$($tg.commit)" -cnotmatch '^[0-9a-f]{40}$' -or -not "$($tg.run)".Trim() -or "$($tg.result)" -notin @('green', 'red') -or $at -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}') { throw "-TestGateJson malformed (commit = the full 40-hex build commit, lower case; run, result green|red, at ISO UTC): $Json; nothing was sent" }
    $out = [ordered]@{ commit = "$($tg.commit)"; run = "$($tg.run)"; result = "$($tg.result)"; at = $at }
    # RELEASE-FLOW-2 (Invardia contract 2026-11-30): testGate.changeLabel text | logic | data | image, passed through when present;
    # another value is left out and named (the contract: Invardia ignores it -- PIM never sends it)
    if ($tg.PSObject.Properties['changeLabel'] -and "$($tg.changeLabel)".Trim()) {
        if ("$($tg.changeLabel)" -cin @('text', 'logic', 'data', 'image')) { $out['changeLabel'] = "$($tg.changeLabel)" }
        else { Write-Warning "-TestGateJson changeLabel '$($tg.changeLabel)' is not text | logic | data | image -- left out of the ring call" }
    }
    # TWO-AGENT-CHECK-1 (owner via Invardia, framework bfbccf0f; wire 2026-11-26): reviews [{agent, verdict PASS|FAIL, at, commit}]
    # (two PASS from two different agents) + findings {raised, agreedRight, agreedWrong}. Passed through when present, checked
    # here (a malformed block = nothing sent). Invardia refuses a ring-0 call without them from 2026-12-01.
    if ($tg.PSObject.Properties['reviews'] -and $null -ne $tg.reviews) {
        $rv = New-Object System.Collections.ArrayList
        foreach ($r in @($tg.reviews)) {
            $rat = if ($r.at -is [datetime]) { $r.at.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } else { "$($r.at)".Trim() }
            if (-not "$($r.agent)".Trim() -or "$($r.verdict)" -cnotin @('PASS', 'FAIL') -or $rat -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}' -or "$($r.commit)" -notmatch '^[0-9a-f]{7,40}$') { throw "-TestGateJson reviews malformed (agent, verdict PASS|FAIL, at ISO UTC, commit 7-40 hex): $Json; nothing was sent" }
            # REVIEWS-DROPPED-1 (Invardia 2026-11-30, packages/core/src/testgate.ts:36 TEST_GATE_AGENT_MAX): an agent name over 60
            # characters (or with < > or a control character) makes Invardia drop the WHOLE review list quietly -- 3.1.75's rings
            # 0/1 lost their reviews that way. Refused here: nothing is sent.
            $an = "$($r.agent)".Trim()
            if ($an.Length -gt 60 -or $an -match '[<>\p{Cc}]') { throw "-TestGateJson: the review agent name '$an' ($($an.Length) characters) is over Invardia's 60-character limit or holds < > / a control character -- Invardia would drop every review; nothing was sent" }
            [void]$rv.Add([ordered]@{ agent = "$($r.agent)".Trim(); verdict = "$($r.verdict)"; at = $rat; commit = "$($r.commit)" })
        }
        $out['reviews'] = $rv
    }
    if ($tg.PSObject.Properties['findings'] -and $null -ne $tg.findings) {
        $f = $tg.findings; $fo = [ordered]@{}
        foreach ($k in 'raised', 'agreedRight', 'agreedWrong') { $n = 0; if (-not [int]::TryParse("$($f.$k)", [ref]$n) -or $n -lt 0) { throw "-TestGateJson findings.$k must be a whole number >= 0; nothing was sent" }; $fo[$k] = $n }
        if ($fo.agreedRight + $fo.agreedWrong -ne $fo.raised) { throw "-TestGateJson findings: agreedRight + agreedWrong must equal raised (every finding agreed by all); nothing was sent" }
        $out['findings'] = $fo
    }
    return $out
}
function ConvertTo-PimConformanceBody {
    <# PURE (CONFORMANCE-SELF-CHECK-1 point 3; Invardia contract 2026-12-12, live since invardia.com 1.0.1795). -Items (the
       release tool's conformance.json) -> testGate.conformance: at most 400 items [ordered]@{ rule; version ('vN'; a bare
       number N -> 'vN'; none -> 'v1'); check (1-200 characters); pass (true / false) }. Only these four keys go on the wire. An
       item with pass null (Invardia DROPS it -- the rule shows as missing), without a rule or without a check is left out. #>
    param([object[]]$Items = @())
    $out = New-Object System.Collections.ArrayList
    foreach ($it in @($Items | Where-Object { $null -ne $_ })) {
        if ($out.Count -ge 400) { break }
        $gv = { param($k) if ($it -is [System.Collections.IDictionary]) { $it[$k] } else { $it.$k } }
        $pv = & $gv 'pass'; if ($pv -isnot [bool]) { continue }
        $rule = "$(& $gv 'rule')".Trim(); if (-not $rule) { continue }
        $ver = "$(& $gv 'version')".Trim(); if ($ver -match '^\d+$') { $ver = "v$ver" } elseif ($ver -notmatch '^v\d+$') { $ver = 'v1' }
        $chk = "$(& $gv 'check')".Trim(); if (-not $chk) { continue }; if ($chk.Length -gt 200) { $chk = $chk.Substring(0, 200) }
        [void]$out.Add([ordered]@{ rule = $rule; version = $ver; check = $chk; pass = $pv })
    }
    return @($out)
}
function Get-PimDroppedListText {
    <#
      PURE. REVIEWS-DROPPED-1 (Invardia site 1.0.1479, 2026-11-30): a ring-call answer (201 / 409 / 422) or /check answer that
      carries reviewsDropped { reason, index?, field? } or findingsDropped { reason, field? } = Invardia threw that list away
      quietly. -> '' when neither field is there, else ONE line naming both (reason / index / field) -- the caller STOPS on it.
    #>
    param([AllowNull()][object]$Body)
    if ($null -eq $Body -or $Body -is [string] -or $Body -is [ValueType]) { return '' }
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($k in 'reviewsDropped', 'findingsDropped') {
        $v = $null; if ($Body.PSObject.Properties[$k]) { $v = $Body.$k } elseif ($Body -is [System.Collections.IDictionary] -and $Body.Contains($k)) { $v = $Body[$k] }
        if ($null -eq $v -or ($v -is [bool] -and -not $v)) { continue }
        $d = @(); foreach ($f in 'reason', 'index', 'field') { $x = $null; if ($v.PSObject -and $v.PSObject.Properties[$f]) { $x = $v.$f } elseif ($v -is [System.Collections.IDictionary] -and $v.Contains($f)) { $x = $v[$f] }; if ($null -ne $x -and "$x".Trim()) { $d += "${f}=$x" } }
        $parts.Add("$k ($(if ($d.Count) { $d -join ', ' } else { 'no reason given' }))")
    }
    return ($parts -join '; ')
}

function Test-PimClaimFallbackAllowed {
    <# PURE. 3.1.71 J1 (re-review A1/B1). May a ring / register call whose image-only claim Invardia refused (HTTP 422 naming
       imageOnly / imageDiff) be sent ONCE more WITHOUT the claim? Only when its testGate carries two PASS reviews from two
       different agents (the call then still has its reviews). An exempt image-only release (no reviews -- the claim is all it
       has) or -NoClaimFallback = NO: refused, nothing more is sent. -> @{ ok; why }
       ⛔ SUPERSEDED (3.1.71 J1, 2026-11-26): "Invardia answering 422 imageOnly/imageDiff = the call is sent once more WITHOUT the
       claim" for EVERY call -- that let an exempt release reach a ring with neither reviews nor the claim. #>
    param($TestGate = $null, [switch]$NoClaimFallback)
    if ($NoClaimFallback) { return @{ ok = $false; why = '-NoClaimFallback: an exempt image-only release is never sent without its claim' } }
    $rv = @(if ($TestGate) { @($TestGate.reviews) | Where-Object { $_ -and "$($_.verdict)" -ceq 'PASS' -and "$($_.agent)".Trim() } })
    $agents = @($rv | ForEach-Object { "$($_.agent)".Trim().ToLowerInvariant() } | Select-Object -Unique)
    if ($agents.Count -lt 2) { return @{ ok = $false; why = 'the testGate carries no two PASS reviews (the image-only exemption): without the claim the call would carry neither' } }
    return @{ ok = $true; why = '' }
}
function Test-PimLegacyRingPublishRefused {
    <# PURE. 3.1.71 J3: $true = refuse (a ring on the publish call, no -Promote, no -LegacyRingPublish). #>
    param([int]$Ring = -1, [switch]$Promote, [switch]$LegacyRingPublish)
    return [bool]($Ring -ge 0 -and -not $Promote -and -not $LegacyRingPublish)
}
function Test-PimImageOnlyPath {
    <# PURE (IMAGE-ONLY-SEND). Is a changed file one an image-only release may touch? 'image' = a Dockerfile / lock file /
       project file (Invardia judges its LINES); 'bookkeeping' = PIM's own release records (VERSION, RELEASENOTES, the
       release map, the install contract's version) -- sent too, Invardia decides; '' = product code. #>
    param([Parameter(Mandatory)][string]$Path)
    $p = "$Path".Replace('\', '/')
    $leaf = ($p -split '/')[-1]
    if ($leaf -match '(?i)^(Dockerfile|Containerfile)(\..+)?$|\.dockerfile$') { return 'image' }
    if ($leaf -match '(?i)^(packages\.lock\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Directory\.Packages\.props|Directory\.Build\.props)$|\.(csproj|fsproj|vbproj)$') { return 'image' }
    if ($p -match '(?i)(^|/)SOLUTIONS/PIM4EntraPS/(VERSION|RELEASENOTES\.md|tools/setup/install-parameters\.json)$' -or $p -match '(?i)(^|/)sync/release-map\.json$') { return 'bookkeeping' }
    # DOCS-FRESH (2026-11-23, 3.1.60.1): the release step moves the docs-version marker with VERSION -- engine/docs-version.txt
    # and the one 'Docs-Live-Version:' line of docs/REQUIREMENTS.md (an internal file the release zip refuses to carry). The
    # same two paths EPS's accepted image patch (2.1.60.1) leaves out. docs-version.txt is a version stamp (sent; Invardia judges
    # the line). docs/REQUIREMENTS.md is 'internal': never in the image or the package, so NOT listed in the imageDiff at all
    # (Invardia decision 6840227f refused it: "not a Dockerfile, package pin, lock file, version stamp or release notes").
    if ($p -match '(?i)(^|/)SOLUTIONS/PIM4EntraPS/engine/docs-version\.txt$') { return 'bookkeeping' }
    if ($p -match '(?i)(^|/)SOLUTIONS/PIM4EntraPS/docs/REQUIREMENTS\.md$') { return 'internal' }
    # Invardia 2026-11-11 (868a703f, kind "version-string"): the sign-in front's version constant and VERSION file may move
    # too -- Invardia accepts ONLY lines that differ in their version numbers (any other change refuses the claim there).
    if ($p -match '(?i)(^|/)signin-front/(src/SecurityHeaders\.cs|VERSION)$' -or $leaf -match '(?i)\.version$') { return 'bookkeeping' }
    # SEC-LANE-1 agreed rule (Invardia 2026-11-14, server check 9b72b2f3): tests, the What's new entries + their checksum list
    # + the rendered WHATSNEW.md, and README.md are notes / never in the image -- they never make a release non-image-only.
    if ($p -match '(?i)(^|/)SOLUTIONS/PIM4EntraPS/(tests/.+|whats-new/[^/]+\.json|whats-new/SHA256SUMS\.txt|WHATSNEW\.md|README\.md)$' -or
        $p -match '(?i)(^|/)FRAMEWORK/signin-front/(tests/.+|README\.md)$') { return 'bookkeeping' }
    return ''
}
function Get-PimImageOnlyDiff {
    <# IMAGE-ONLY-SEND. The imageDiff of -FromTag..-ToTag (repo-wide: the sign-in front and the release map live outside
       the solution) -> @{ ok; reason; files = @( [ordered]@{ path; removed = @(); added = @() } ) }. ok=$false when a changed
       file is product code (nothing is claimed then). Limits per framework: 300 files, 20,000 lines, 1,000 chars a line. #>
    # -ToTag '' = the WORKING TREE (a plan check in step 1, before the fix is committed and tagged)
    param([Parameter(Mandatory)][string]$RepoRoot, [Parameter(Mandatory)][string]$FromTag, [AllowEmptyString()][string]$ToTag = '')
    $refs = @($FromTag) + @(if ("$ToTag".Trim()) { "$ToTag".Trim() })
    $names = @(& git -C $RepoRoot diff --name-only @refs 2>$null | Where-Object { "$_".Trim() })
    if ($LASTEXITCODE -ne 0) { return @{ ok = $false; reason = "git diff $FromTag..$ToTag failed"; files = @() } }
    $code = @($names | Where-Object { -not (Test-PimImageOnlyPath -Path $_) })
    if ($code.Count) { return @{ ok = $false; reason = ("not image-only: product code changed ({0}{1})" -f (($code | Select-Object -First 5) -join ', '), $(if ($code.Count -gt 5) { ", +$($code.Count - 5) more" } else { '' })); files = @() } }
    if ($names.Count -gt 300) { return @{ ok = $false; reason = "more than 300 files changed ($($names.Count))"; files = @() } }
    $files = New-Object System.Collections.Generic.List[object]; $lines = 0
    foreach ($n in @($names | Where-Object { (Test-PimImageOnlyPath -Path $_) -ne 'internal' })) {   # 'internal' = not in the image: not listed
        $rem = New-Object System.Collections.Generic.List[string]; $add = New-Object System.Collections.Generic.List[string]
        if ("$n" -notmatch '(?i)(lock\.json|shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$') {   # a lock file may come with no lines
            foreach ($l in @(& git -C $RepoRoot diff -U0 @refs -- $n 2>$null)) {
                if ($l -match '^(\+\+\+|---) ') { continue }
                $t = "$l"; if ($t.Length -gt 1001) { $t = $t.Substring(0, 1001) }
                if ($t.StartsWith('-')) { $rem.Add($t.Substring(1)); $lines++ } elseif ($t.StartsWith('+')) { $add.Add($t.Substring(1)); $lines++ }
            }
        }
        $files.Add([ordered]@{ path = "$n"; removed = @($rem.ToArray()); added = @($add.ToArray()) })
    }
    if ($lines -gt 20000) { return @{ ok = $false; reason = "more than 20,000 changed lines ($lines)"; files = @() } }
    return @{ ok = $true; reason = ''; files = @($files.ToArray()) }
}
function Get-PimImageOnlyClaim {
    <# IMAGE-ONLY-SEND, 3.1.70 (every ring call of an image-only patch: Pro rings 0-3 AND the Community register / rings). The
       ONE builder of the claim: -BaseVersion = the version that ring runs now (read from Invardia's state by the caller), -ToTag =
       the release tag ('' = the working tree, a plan check). -> @{ ok; reason; imageDiff = [ordered]@{ fromVersion; files } }.
       ok=$false (nothing is claimed, the caller sends nothing) when the base is unknown, its tag is not in -RepoRoot, or a
       changed file is product code (Get-PimImageOnlyDiff). #>
    param([Parameter(Mandatory)][string]$RepoRoot, [AllowEmptyString()][string]$BaseVersion = '', [AllowEmptyString()][string]$ToTag = '')
    $b = "$BaseVersion".Trim()
    if (-not $b) { return @{ ok = $false; reason = 'the version that ring runs now could not be read from Invardia'; imageDiff = $null } }
    & git -C $RepoRoot rev-parse --verify --quiet "refs/tags/PIM4EntraPS-v$b" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { return @{ ok = $false; reason = "the tag PIM4EntraPS-v$b (the version that ring runs now) is not in this repository"; imageDiff = $null } }
    $d = Get-PimImageOnlyDiff -RepoRoot $RepoRoot -FromTag "PIM4EntraPS-v$b" -ToTag $ToTag
    if (-not $d.ok) { return @{ ok = $false; reason = "$($d.reason)"; imageDiff = $null } }
    return @{ ok = $true; reason = ''; imageDiff = [ordered]@{ fromVersion = $b; files = @($d.files) } }
}
function Get-PimProvenByBody {
    <# DIGEST-PROOF-1. The "provenBy" body for an image patch -PatchFiles (Get-PimImageOnlyDiff files) proven by -ProvenByVersion:
       its Dockerfile FROM lines vs the release tag before it -> @{ ok; reason; body = { version; imageDiff { fromVersion; files } } }.
       ok=$false (nothing is sent) when the proving version is not tagged, has no earlier release, or does not ADD every FROM
       line the patch adds. -Tags: the release versions (tests); default = this repository's PIM4EntraPS-v* tags. #>
    param([Parameter(Mandatory)][string]$RepoRoot, [Parameter(Mandatory)][string]$ProvenByVersion, [object[]]$PatchFiles = @(), [string[]]$Tags = @())
    $all = if ($Tags.Count) { @($Tags) } else { @(& git -C $RepoRoot tag -l 'PIM4EntraPS-v*' | ForEach-Object { "$_" -replace '^PIM4EntraPS-v', '' }) }
    $vs = @($all | ForEach-Object { try { [version]"$_" } catch { } } | Where-Object { $_ } | Sort-Object)
    $pv = $null; try { $pv = [version]$ProvenByVersion } catch { return @{ ok = $false; reason = "-ProvenBy '$ProvenByVersion' is not a version"; body = $null } }
    if (-not @($vs | Where-Object { $_ -eq $pv }).Count) { return @{ ok = $false; reason = "-ProvenBy: no tag PIM4EntraPS-v$ProvenByVersion"; body = $null } }
    $prev = @($vs | Where-Object { $_ -lt $pv }) | Select-Object -Last 1
    if (-not $prev) { return @{ ok = $false; reason = "-ProvenBy: no release before $ProvenByVersion"; body = $null } }
    $from = "PIM4EntraPS-v$prev"; $to = "PIM4EntraPS-v$ProvenByVersion"
    $names = @(& git -C $RepoRoot diff --name-only $from $to 2>$null | Where-Object { "$_".Trim() -and (Test-PimImageOnlyPath -Path "$_") -eq 'image' -and "$_" -match '(?i)(^|/)(Dockerfile|Containerfile)(\.[^/]+)?$|\.dockerfile$' })
    $files = New-Object System.Collections.Generic.List[object]; $provAdded = New-Object System.Collections.Generic.List[string]
    foreach ($n in $names) {
        $rem = New-Object System.Collections.Generic.List[string]; $add = New-Object System.Collections.Generic.List[string]
        foreach ($l in @(& git -C $RepoRoot diff -U0 $from $to -- $n 2>$null)) {
            if ($l -match '^(\+\+\+|---) ') { continue }
            if ($l -match '^-\s*FROM\s') { $rem.Add("$l".Substring(1)) } elseif ($l -match '^\+\s*FROM\s') { $add.Add("$l".Substring(1)); $provAdded.Add("$l".Substring(1).Trim()) }
        }
        if ($rem.Count -or $add.Count) { $files.Add([ordered]@{ path = "$n"; removed = @($rem.ToArray()); added = @($add.ToArray()) }) }
    }
    $need = @(@($PatchFiles) | Where-Object { $_ } | ForEach-Object { @($_.added) } | Where-Object { "$_" -match '^\s*FROM\s' } | ForEach-Object { "$_".Trim() } | Select-Object -Unique)
    $miss = @($need | Where-Object { $provAdded -notcontains $_ })
    if (-not $need.Count) { return @{ ok = $false; reason = 'the patch adds no FROM line -- nothing for -ProvenBy to prove'; body = $null } }
    if ($miss.Count) { return @{ ok = $false; reason = "-ProvenBy $ProvenByVersion did not add the patch's FROM line(s): $($miss -join ' | ')"; body = $null } }
    return @{ ok = $true; reason = ''; body = [ordered]@{ version = "$ProvenByVersion"; imageDiff = [ordered]@{ fromVersion = "$prev"; files = @($files.ToArray()) } } }
}
# PIM 100.158 / framework 12.11e CR3 -- changedScopes on the publish call (&changedScopes=a,b | *) and the ring call
# ("changedScopes": [..] | ["*"]), from the files this release changed since the previous release tag (PIM-ReleaseControl.ps1
# maps files to scopes). Switch PIM_PUBLISH_CHANGEDSCOPES: ON for every ring by default since Invardia confirmed the field
# (2026-10-16, 1.0.480); off / 0 / false / no = off (it was AUTO = ring 0 only until then). Invardia refusing the FIELD (400 / 422 naming it) -> the call goes ONCE more without it, and the
# field is held for 24 h (a mark file). A 409 notApproved is never that: it is shown plainly and never retried.
. (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'engine\_shared\PIM-ReleaseControl.ps1')
# SEC-PKG-INTERNAL (2026-11-03): what the release zip must never carry (the public publish's strip), packed out + refused below
. (Join-Path $PSScriptRoot '_PimReleasePackage.ps1')
if (-not "$StateDir".Trim()) { $StateDir = Join-Path ([IO.Path]::GetTempPath()) 'pim-invardia-release' }
$scopesMark = Join-Path $StateDir 'changedscopes-refused.json'
function Get-PimScopesMark { param([string]$Path) try { if (Test-Path -LiteralPath $Path) { return ((Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json).refusedUtc) } } catch { }; return $null }
function Set-PimScopesMark { param([string]$Path) try { New-Item -ItemType Directory -Force -Path (Split-Path $Path -Parent) | Out-Null; @{ refusedUtc = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json -Compress | Set-Content -LiteralPath $Path -Encoding ascii } catch { } }
function Get-PimPreviousReleaseTag {
    # The highest PIM4EntraPS-v<x> tag below -Version ('' when none).
    param([string]$RepoRoot, [string]$Version)
    # BUG-PREVTAG-V3 (3.0.5): every major, not only v2.* -- a 3.0.x release compared itself with 2.4.679
    $p = @(& git -C $RepoRoot tag -l 'PIM4EntraPS-v*' 2>$null | ForEach-Object { $v = "$_" -replace '^PIM4EntraPS-v', ''; try { [pscustomobject]@{ tag = "$_"; v = [version]$v } } catch { } } |
           Where-Object { $_.v -lt [version]$Version } | Sort-Object v -Descending | Select-Object -First 1)
    if ($p.Count) { return "$($p[0].tag)" }
    return ''
}
function Get-PimReleaseScopes {
    # changedScopes for <tag> against the previous release tag. No previous tag, or a diff that cannot be read = @('*').
    param([string]$RepoRoot, [string]$Tag, [string]$PrevTag)
    if (-not "$PrevTag".Trim()) { return @('*') }
    $files = @(& git -C $RepoRoot diff --name-only "$PrevTag" "$Tag" -- 'SOLUTIONS/PIM4EntraPS' 2>$null)
    if ($LASTEXITCODE -ne 0) { return @('*') }
    return @(Get-PimChangedScopes -Files $files)
}
function Invoke-PimInvardiaCall {
    # One HTTP call, PS 5.1 + 7: a non-2xx answer is read from the exception's response. @{ status; content }.
    # -ExtraHeaders: more request headers (the publish call's X-Release-Notes); Authorization is never replaced by them.
    param([string]$Method, [string]$Url, [string]$Token, $Body, [string]$ContentType, [int]$TimeoutSec = 120, [hashtable]$ExtraHeaders = @{})
    # RBG-RELEASE-TOOL-1: retryAfter = the Retry-After header in seconds ('' when none / not readable; never fails the call).
    # PS 7 (HttpResponseMessage: Headers.RetryAfter.Delta) and PS 5.1 (WebResponse / the result: Headers['Retry-After']).
    $retryAfterOf = {
        param($Response)
        try {
            if ($null -eq $Response -or $null -eq $Response.Headers) { return '' }
            $hd = $Response.Headers
            if ($hd.PSObject.Properties['RetryAfter'] -and $null -ne $hd.RetryAfter -and $null -ne $hd.RetryAfter.Delta) { return "$([int]$hd.RetryAfter.Delta.TotalSeconds)" }
            $v = $hd['Retry-After']
            if ($null -ne $v) { return "$(@($v)[0])".Trim() }
        } catch { }
        return ''
    }
    try {
        $h = @{ Authorization = "Bearer $Token" }
        if ($ExtraHeaders) { foreach ($k in @($ExtraHeaders.Keys)) { if ("$k" -ne 'Authorization') { $h["$k"] = "$($ExtraHeaders[$k])" } } }
        $r = Invoke-WebRequest -Method $Method -Uri $Url -Headers $h -Body $Body -ContentType $ContentType -TimeoutSec $TimeoutSec -UseBasicParsing
        return @{ status = [int]$r.StatusCode; content = "$($r.Content)"; retryAfter = (& $retryAfterOf $r) }
    } catch {
        $resp = $_.Exception.Response
        if (-not $resp) { throw "the request failed: $($_.Exception.Message)" }
        $c = "$($_.ErrorDetails.Message)"; if (-not $c) { $c = "$($_.Exception.Message)" }
        return @{ status = [int]$resp.StatusCode; content = $c; retryAfter = (& $retryAfterOf $resp) }
    }
}
# RBG-RELEASE-TOOL-1: the wait between base-gate retries (a seam: the retry helper takes it; tests pass their own)
$script:PimBaseGateSleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds }

# Framework §12.22 WRITE-CALLS 3(c) (owner approved 2026-10-14, PIM 100.154): a 5xx on a call that CHANGES something is
# "unknown", never "failed" and never "done" -- the state is READ BACK first:
#   GET <endpoint>/api/releases/pim-manager/state?kind=<kind>&version=<v>  (the publisher identity)
#   -> { version: { version, exists, sha256, engineChanged, publishedAt }, rings: { "<n>": { version, sequence, releasedAt } } }
function Get-PimInvardiaReadBackVerdict {
    <# PURE. What a read-back says about the call that answered 5xx: @{ verdict = done | not-done | unknown; reason }.
       -Call publish: done = the version exists with OUR sha256. -Call promote: done = ring <n> carries the version. #>
    param([AllowNull()]$State, [Parameter(Mandatory)][ValidateSet('publish', 'promote')][string]$Call, [string]$Version, [string]$Sha256 = '', [int]$Ring = -1)
    if ($null -eq $State) { return @{ verdict = 'unknown'; reason = 'the state could not be read back -- check by hand before any retry' } }
    if ($Call -eq 'publish') {
        $v = $State.version
        if ($null -eq $v -or $null -eq $v.exists) { return @{ verdict = 'unknown'; reason = 'the read-back did not say whether the version exists' } }
        if (-not [bool]$v.exists) { return @{ verdict = 'not-done'; reason = "version $Version is not stored at Invardia" } }
        if ("$Sha256".Trim() -and "$($v.sha256)".Trim() -and "$($v.sha256)".Trim().ToLowerInvariant() -ne "$Sha256".Trim().ToLowerInvariant()) { return @{ verdict = 'unknown'; reason = "version $Version is stored with a DIFFERENT archive (sha256 $($v.sha256)) -- check by hand" } }
        return @{ verdict = 'done'; reason = "version $Version is stored (sha256 matches) -- the 5xx came after the commit" }
    }
    $rg = $null; if ($State.rings) { $rp = $State.rings.PSObject.Properties["$Ring"]; if ($rp) { $rg = $rp.Value } }
    if ($null -eq $rg) { return @{ verdict = 'not-done'; reason = "ring $Ring carries no release of this kind" } }
    if ("$($rg.version)".Trim() -eq "$Version") { return @{ verdict = 'done'; reason = "ring $Ring carries $Version (sequence $($rg.sequence)) -- the 5xx came after the commit" } }
    return @{ verdict = 'not-done'; reason = "ring $Ring carries $($rg.version), not $Version" }
}
function Invoke-PimInvardiaReadBack {
    # The GET itself; $null when it cannot be read (a route not live yet, a network error) -- the caller then says "unknown".
    param([string]$Endpoint, [string]$Token, [string]$Kind, [string]$Version)
    try {
        $u = "$($Endpoint.TrimEnd('/'))/api/releases/pim-manager/state?kind=$Kind&version=$Version"
        return (Invoke-RestMethod -Method GET -Uri $u -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec 60)
    } catch { return $null }
}
function Get-PimReleaseNotesHeaderValue {
    <# PURE. The X-Release-Notes value for the publish call (Invardia 2026-10-16): the points trimmed (empty ones and line
       breaks inside a point dropped), joined with a line feed, cut at 8000 characters RAW, then [uri]::EscapeDataString (UTF-8;
       %0A between points). @{ value = '' when there is nothing to send; raw; points; cut }. #>
    param([string[]]$Points = @(), [int]$MaxRaw = 8000)
    $p = @(@($Points) | ForEach-Object { ("$_" -replace '[\x00-\x1F]', ' ').Trim() } | Where-Object { $_ })
    if (-not $p.Count) { return @{ value = ''; raw = ''; points = 0; cut = $false } }
    $raw = $p -join "`n"; $cut = $false
    if ($raw.Length -gt $MaxRaw) { $raw = $raw.Substring(0, $MaxRaw); $cut = $true }
    return @{ value = [uri]::EscapeDataString($raw); raw = $raw; points = $p.Count; cut = $cut }
}
$sol = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$repo = Split-Path (Split-Path $sol -Parent) -Parent
if (-not "$Version".Trim()) { $Version = (Get-Content -LiteralPath (Join-Path $sol 'VERSION') -Raw).Trim() }
# IMAGE-PATCH-FROM-TAG: 3.1.9.1 = an image patch of 3.1.9 (patch branch from the release tag); the updater accepts 4 parts since 3.1.8
if ($Version -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$') { throw "not a release version: '$Version'" }
$tag = "PIM4EntraPS-v$Version"

Step "release $Version (tag $tag)"
& git -C $repo rev-parse --verify --quiet "refs/tags/$tag" | Out-Null
if ($LASTEXITCODE -ne 0) {
    if ($PlanCheck -and $Promote) { Write-Host "    plan check: $tag is not cut yet -- the working tree is judged" -ForegroundColor DarkGray; $tag = '' }
    else { throw "the tag $tag does not exist -- publish only a tagged release" }
}

if ($Promote) {
    if ($Ring -lt 0) { throw '-Promote needs -Ring <0-3>' }
    if ($Ring -ge 2 -and -not "$OperatorApproval".Trim()) { throw "ring $Ring reaches customers -- pass -OperatorApproval with the operator's own words (e.g. 'release $Version to ring $Ring'); nothing was sent" }
    $purl = "$($Endpoint.TrimEnd('/'))/api/releases/pim-manager/$Kind/rings/$Ring"
    Write-Host ("    promote: {0} -> ring {1}{2}" -f $Version, $Ring, $(if ("$OperatorApproval".Trim()) { " -- operator: '$OperatorApproval'" } else { '' }))
    # PIM 100.158 CR3: changedScopes on the ring call (switch + 24 h hold, see the top of this file)
    $pScopes = @()
    $pScopesOn = (Test-PimChangedScopesOn -Value "$env:PIM_PUBLISH_CHANGEDSCOPES") -and -not (Test-PimChangedScopesHeld -RefusedUtc (Get-PimScopesMark $scopesMark)) -and -not $PlanCheck   # a plan check sends no changedScopes (no tag yet)
    if ($pScopesOn) { $pScopes = @(Get-PimReleaseScopes -RepoRoot $repo -Tag $tag -PrevTag (Get-PimPreviousReleaseTag -RepoRoot $repo -Version $Version)) }
    Write-Host ("    changedScopes: {0}" -f $(if ($pScopes.Count) { $pScopes -join ',' } elseif ($pScopesOn) { '(none -- docs / tests only; not sent)' } else { '(not sent: PIM_PUBLISH_CHANGEDSCOPES off, or held after a refusal)' }))
    $pBody = [ordered]@{ version = $Version }; if ($PlanCheck) { $pBody['plan'] = $true }; if ($pScopes.Count) { $pBody['changedScopes'] = @($pScopes) }
    if ("$TestGateJson".Trim()) {
        $pBody['testGate'] = ConvertTo-PimTestGateBody -Json $TestGateJson
        Write-Host ("    testGate: commit {0} run {1} result {2} at {3}" -f $pBody.testGate.commit, $pBody.testGate.run, $pBody.testGate.result, $pBody.testGate.at)
        # CONFORMANCE-SELF-CHECK-1 point 3: testGate.conformance from the release tool's file (unreadable = nothing sent)
        if ("$TestGateConformanceFile".Trim()) {
            $cfIn = $null
            try { $cfIn = Get-Content -LiteralPath $TestGateConformanceFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { throw "-TestGateConformanceFile $TestGateConformanceFile is not readable JSON ($($_.Exception.Message)); nothing was sent" }
            $pBody['testGate']['conformance'] = @(ConvertTo-PimConformanceBody -Items @($cfIn))
            Write-Host ("    testGate.conformance: {0} sent ({1} pass, {2} fail), {3} left out (not in this gate)" -f @($pBody.testGate.conformance).Count, @($pBody.testGate.conformance | Where-Object { $_.pass -eq $true }).Count, @($pBody.testGate.conformance | Where-Object { $_.pass -is [bool] -and -not $_.pass }).Count, (@($cfIn).Count - @($pBody.testGate.conformance).Count))
        }
    }
    # -CheckOnly passes the plan return to reach the dry-run check, and returns right after it (before any ring POST -- W5)
    if (-not $Apply) { if (-not $CheckOnly) { Write-Host "`nPLAN ONLY -- nothing was sent. With -Apply: POST $purl $($pBody | ConvertTo-Json -Compress). -CheckOnly asks Invardia's dry-run check with the exact body." -ForegroundColor Yellow; return [pscustomobject]@{ promoted = $false; version = $Version; ring = $Ring; url = $purl; changedScopes = @($pScopes) } } }
    . (Join-Path $sol 'engine\_shared\PIM-Rest.ps1')
    $pubId = Resolve-PimPublisherIdentity
    $ClientId = $pubId.ClientId; $CertThumbprint = $pubId.CertThumbprint
    $token = Get-PimRestToken -Resource $Audience -TenantId $TenantId -ClientId $ClientId -CertThumbprint $CertThumbprint -Force
    if (-not "$token".Trim()) { throw 'no token for the Invardia Back Office audience' }
    # Invardia 2026-10-16: a RING call carries the UNION from the ring's CURRENT version to the target (the publish call keeps
    # the release's own delta). The ring's version is read from Invardia's state; unreadable / empty = the previous-tag delta.
    if ($pScopesOn) {
        $ringBase = Get-PimRingBaseVersion -State (Invoke-PimInvardiaReadBack -Endpoint $Endpoint -Token $token -Kind $Kind -Version $Version) -Ring $Ring -Target $Version
        if ($ringBase) {
            & git -C $repo rev-parse --verify --quiet "refs/tags/PIM4EntraPS-v$ringBase" | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $pScopes = @(Get-PimReleaseScopes -RepoRoot $repo -Tag $tag -PrevTag "PIM4EntraPS-v$ringBase")
                Write-Host ("    changedScopes (ring {0} holds {1} -> union to {2}): {3}" -f $Ring, $ringBase, $Version, $(if ($pScopes.Count) { $pScopes -join ',' } else { '(none)' }))
                $pBody.Remove('changedScopes'); if ($pScopes.Count) { $pBody['changedScopes'] = @($pScopes) }
            }
        }
    }
    # IMAGE-ONLY-SEND: the claim + its diff from the version THIS ring runs now (read back from Invardia's state)
    if ($ImageOnly) {
        $ioBase = Get-PimRingBaseVersion -State (Invoke-PimInvardiaReadBack -Endpoint $Endpoint -Token $token -Kind $Kind -Version $Version) -Ring $Ring -Target $Version
        if (-not $ioBase) { throw "-ImageOnly: the version ring $Ring runs now could not be read from Invardia -- nothing was sent" }
        # 3.1.70: the ONE builder (Get-PimImageOnlyClaim) -- the Community register (ops community-register.ps1) uses the same
        $io = Get-PimImageOnlyClaim -RepoRoot $repo -BaseVersion $ioBase -ToTag $tag
        if (-not $io.ok) { throw "-ImageOnly refused: $($io.reason) -- release it with the owner's per-version yes instead; nothing was sent" }
        $io['files'] = @($io.imageDiff.files)
        $pBody['imageOnly'] = $true
        $pBody['imageDiff'] = $io.imageDiff
        Write-Host ("    imageOnly: {0} -> {1}, {2} file(s): {3}" -f $ioBase, $Version, @($io.files).Count, ((@($io.files) | ForEach-Object { $_.path }) -join ', '))
        if ("$ProvenBy".Trim()) {
            $pb = Get-PimProvenByBody -RepoRoot $repo -ProvenByVersion "$ProvenBy".Trim() -PatchFiles @($io.files)
            if (-not $pb.ok) { throw "-ProvenBy refused: $($pb.reason) -- nothing was sent" }
            $pBody['provenBy'] = $pb.body
            Write-Host ("    provenBy: {0} (FROM lines vs {1}, {2} file(s))" -f $pb.body.version, $pb.body.imageDiff.fromVersion, @($pb.body.imageDiff.files).Count)
        }
    } elseif ("$ProvenBy".Trim()) { throw '-ProvenBy goes with -ImageOnly only -- nothing was sent' }
    # RELEASE-DRYRUN-1 (Invardia 2026-11-23, owner yes in the PIM session): the EXACT body goes to .../rings/<ring>/check first;
    # it answers { outcome; problems[]; imageOnly; standing; proof } and changes nothing. Anything but releases / standing-* =
    # STOP, nothing sent (an owner-asked outcome would open his approval mail; a refused one is a wasted round).
    $ckUrl = "$purl/check"
    Step "CHECK $ckUrl"
    # RBG-RELEASE-TOOL-1: a check Invardia answers 'unavailable' (503 checkUnavailable) or refuses ONLY for 409 baseNotYetSeen is
    # asked again after the wait (bounded); a final base refusal stays a refusal (stops below, with Invardia's reason)
    $ck = Invoke-PimBaseGateRetry -Label "base gate, the check of ring $Ring for $Version" -CheckAnswer -Sleep $script:PimBaseGateSleep -Call { Invoke-PimInvardiaCall -Method POST -Url $ckUrl -Token $token -Body ($pBody | ConvertTo-Json -Compress -Depth 8) -ContentType 'application/json; charset=utf-8' }
    $ckBase = Get-PimBaseGateStopText -CheckAnswer -Status ([int]$ck.status) -Content "$($ck.content)" -RetryAfter $ck.retryAfter -Version $Version -Ring $Ring -Retries ([int]$ck.retries) -WaitedSeconds ([int]$ck.waitedSeconds)
    $ckBody = $null; try { $ckBody = "$($ck.content)" | ConvertFrom-Json } catch { $ckBody = $null }
    $ckOutcome = "$(if ($ckBody) { $ckBody.outcome })"
    $ckProblems = @(if ($ckBody) { @($ckBody.problems) | Where-Object { $_ } | ForEach-Object { if ($_ -is [string]) { $_ } else { $_ | ConvertTo-Json -Compress -Depth 4 } } })
    Write-Host ("    CHECK ring {0} {1}: outcome={2}{3}" -f $Ring, $Version, $(if ($ckOutcome) { $ckOutcome } else { "(none; HTTP $($ck.status))" }), $(if ($ckProblems.Count) { "; problems: $($ckProblems -join ' | ')" } else { '' }))
    $ckOk = ([int]$ck.status -ge 200 -and [int]$ck.status -lt 300 -and $ckOutcome -match '^(releases|standing-approves|standing-waits-for-proof)$')
    if (-not $ckOk -and $AskOwner -and -not $ImageOnly -and $Ring -ge 2 -and [int]$ck.status -ge 200 -and [int]$ck.status -lt 300 -and $ckOutcome -eq 'owner-asked') { $ckOk = $true; Write-Host '    (-AskOwner: the approval request -- owner-asked is the wanted outcome; his click releases)' -ForegroundColor DarkGray }
    # IMAGE-ONLY-CHECK-OK (framework dry-run point 2b, Invardia 2026-11-28, main e78678bb4): a call that claims imageOnly stops on
    # EVERY ring when the check's imageOnly.ok is not true -- even with outcome 'releases' (rings 0/1 need no approval)
    $ckIo = Test-PimImageOnlyCheckAccepted -Body $pBody -CheckBody $ckBody
    # TWO-AGENT-CHECK-1 3.1.74 round 1 (reviewer 1): the refusal is ALSO the LAST "CHECK ring <r> <v>: outcome=..." line, with
    # outcome=image-only-not-accepted -- release-pim-fix's plan check reads only that line (the last one), so it now stops
    # BEFORE the gate and the upload instead of seeing the 'releases' printed above.
    if (-not $ckIo.ok) {
        $ckOk = $false; $ckProblems = @($ckProblems) + @("imageOnly.ok $($ckIo.okText); imageOnly.reasons: $($ckIo.reasons -join ' | '); files: $($ckIo.files -join ', ')")
        Write-Host ("    CHECK ring {0} {1}: outcome=image-only-not-accepted; /check said '{2}' but imageOnly.ok {3} -- reasons: {4}; files: {5}" -f $Ring, $Version, $ckOutcome, $ckIo.okText, $(if ($ckIo.reasons.Count) { $ckIo.reasons -join ' | ' } else { '(none given)' }), ($ckIo.files -join ', ')) -ForegroundColor Red
    }
    # REVIEWS-DROPPED-1: /check says a list we send would be dropped -> STOP before anything is sent
    $ckDrop = Get-PimDroppedListText -Body $ckBody
    if ($ckDrop) {
        $ckOk = $false; $ckProblems = @($ckProblems) + @("Invardia would DROP: $ckDrop")
        Write-Host ("    CHECK ring {0} {1}: outcome=list-dropped; {2}" -f $Ring, $Version, $ckDrop) -ForegroundColor Red
    }
    if ($ckBase) { $ckOk = $false; $ckProblems = @($ckProblems) + @($ckBase); Write-Host "    $ckBase" -ForegroundColor Red }
    if ($CheckOnly) { return [pscustomobject]@{ promoted = $false; checked = $true; ok = $ckOk; outcome = $ckOutcome; problems = @($ckProblems); version = $Version; ring = $Ring; url = $ckUrl } }
    if (-not $ckOk) { throw "CHECK refused the ring $Ring call for ${Version}: outcome '$ckOutcome' (HTTP $($ck.status))$(if ($ckProblems.Count) { " -- $($ckProblems -join ' | ')" }) -- nothing was sent" }
    Step "POST $purl"
    # RBG-RELEASE-TOOL-1 (framework RELEASE-BASE-GATE-1): every ring POST goes through the bounded base-gate retry -- 409
    # baseNotYetSeen (retry true) / 503 checkUnavailable = one line, wait Retry-After, the same call again; any other answer is
    # returned at once and handled below exactly as before (a base STOP answer is never retried)
    $pr = Invoke-PimBaseGateRetry -Label "base gate, ring $Ring for $Version" -Sleep $script:PimBaseGateSleep -Call {
        Invoke-PimInvardiaCall -Method POST -Url $purl -Token $token -Body ($pBody | ConvertTo-Json -Compress -Depth 8) -ContentType 'application/json; charset=utf-8'
    }
    if ($ImageOnly -and [int]$pr.status -eq 422 -and "$($pr.content)" -match '(?i)imageOnly|imageDiff') {
        # 3.1.71 J1: only a call that still carries two PASS reviews may go again without the claim; an exempt one is REFUSED here
        $fb = Test-PimClaimFallbackAllowed -TestGate $pBody['testGate'] -NoClaimFallback:$NoClaimFallback
        if (-not $fb.ok) { throw ("Invardia did not accept the image-only claim of $Version on ring $Ring (HTTP 422: {0}) and it is NOT re-sent without it -- {1}; nothing more was sent" -f ("$($pr.content)" -replace '\s+', ' ').Substring(0, [Math]::Min(200, ("$($pr.content)").Length)), $fb.why) }
        # framework IMAGE-PATCH-1 point 8 / 12.22 3b: a claim Invardia does not accept -> once more WITHOUT it (a normal ring call)
        Write-Host ("    Invardia did not accept the image-only claim (HTTP 422: {0}) -- sent once more as a normal ring call" -f ("$($pr.content)" -replace '\s+', ' ').Substring(0, [Math]::Min(200, ("$($pr.content)").Length))) -ForegroundColor Yellow
        $pBody.Remove('imageOnly'); $pBody.Remove('imageDiff'); $pBody.Remove('provenBy')
        $pr = Invoke-PimBaseGateRetry -Label "base gate, ring $Ring for $Version" -Sleep $script:PimBaseGateSleep -Call {
            Invoke-PimInvardiaCall -Method POST -Url $purl -Token $token -Body ($pBody | ConvertTo-Json -Compress -Depth 8) -ContentType 'application/json; charset=utf-8'
        }
    }
    if ($pBody.Contains('changedScopes') -and (Test-PimChangedScopesRefusal -Status $pr.status -Content $pr.content)) {
        # Invardia refused the FIELD: once more without it, and the field is held for 24 h
        Write-Host ("    Invardia refused changedScopes (HTTP {0}) -- sent once more without it; held for 24 h" -f $pr.status) -ForegroundColor Yellow
        Set-PimScopesMark $scopesMark
        $pBody.Remove('changedScopes')
        # -Depth 8 like every other ring-call body (the default depth 2 turned testGate.reviews / .conformance items into strings)
        $pr = Invoke-PimBaseGateRetry -Label "base gate, ring $Ring for $Version" -Sleep $script:PimBaseGateSleep -Call {
            Invoke-PimInvardiaCall -Method POST -Url $purl -Token $token -Body ($pBody | ConvertTo-Json -Compress -Depth 8) -ContentType 'application/json; charset=utf-8'
        }
    }
    $status = [int]$pr.status; $content = "$($pr.content)"
    $ok = ($status -in 200, 201, 202)
    Write-Host ("    HTTP {0} {1}" -f $status, $content.Substring(0, [Math]::Min(400, $content.Length))) -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
    # RELEASE-NOTES-BEFORE-ASK-1 / RELEASE-FLOW-2 / RING0-PROOF-1: a 409 that HOLDS the call -- stop and show Invardia's message + task
    $held = Get-PimRingHeldText -Status $status -Content $content -Version $Version -Ring $Ring
    if ($held) { throw $held }
    $na = Get-PimNotApprovedText -Status $status -Content $content -Version $Version -Ring $Ring -ImageOnly:([bool]$ImageOnly)
    if ($na) { throw $na }
    # RBG-RELEASE-TOOL-1: a base-gate STOP answer (baseImageOutdated / basePinsNotJudgeable / 422 archive) or a retry answer still
    # there after the bounded retries -> STOP with Invardia's reason (never the 5xx read-back: nothing was written)
    $baseStop = Get-PimBaseGateStopText -Status $status -Content $content -RetryAfter $pr.retryAfter -Version $Version -Ring $Ring -Retries ([int]$pr.retries) -WaitedSeconds ([int]$pr.waitedSeconds)
    if ($baseStop) { throw $baseStop }
    # REVIEWS-DROPPED-1: the ring call's answer says a list was dropped -- even on 201 the release is NOT proven: STOP (the
    # release tool goes red, no ring-2/3 ask is sent); the ring itself may already be released (the line says so)
    $prBody = $null; try { $prBody = $content | ConvertFrom-Json } catch { $prBody = $null }
    $prDrop = Get-PimDroppedListText -Body $prBody
    if ($prDrop) { throw "Invardia DROPPED part of the ring $Ring call for $Version (HTTP $status$(if ($ok) { ': the ring IS released' })): $prDrop -- fix the list and send the next ring call with it; no ring 2/3 ask until then" }
    if (-not $ok -and $status -ge 500) {
        # §12.22 3(c): a 5xx is "unknown" -- read the ring back before any retry or failure report
        $rb = Get-PimInvardiaReadBackVerdict -State (Invoke-PimInvardiaReadBack -Endpoint $Endpoint -Token $token -Kind $Kind -Version $Version) -Call promote -Version $Version -Ring $Ring
        Write-Host ("    read-back after HTTP {0}: {1} -- {2}" -f $status, $rb.verdict, $rb.reason) -ForegroundColor $(if ($rb.verdict -eq 'done') { 'Green' } else { 'Yellow' })
        if ($rb.verdict -eq 'done') { return [pscustomobject]@{ promoted = $true; version = $Version; ring = $Ring; status = $status; url = $purl; readBack = $rb.reason } }
        if ($rb.verdict -eq 'unknown') { throw "UNKNOWN -- the promotion answered HTTP $status and the ring could not be confirmed ($($rb.reason)); do not retry before checking" }
    }
    if (-not $ok) { throw "Invardia refused the promotion (HTTP $status)" }
    return [pscustomobject]@{ promoted = $true; version = $Version; ring = $Ring; status = $status; url = $purl; changedScopes = @($(if ($pBody.Contains('changedScopes')) { $pScopes })) }
}
# 3.1.71 J3 (re-review B5): a ring on the PUBLISH call carries no testGate (its body is the zip) -- REFUSED before anything is
# built or sent, unless -LegacyRingPublish says so explicitly. ⛔ SUPERSEDED (3.1.71 J3, 2026-11-26): "keeps -Ring on the publish
# call for older callers but warns that it carries no testGate".
if (Test-PimLegacyRingPublishRefused -Ring $Ring -Promote:$Promote -LegacyRingPublish:$LegacyRingPublish) { throw "REFUSED: -Ring $Ring without -Promote publishes AND releases in one call that carries no testGate (TWO-AGENT-CHECK-1) -- publish without -Ring, then -Promote -Ring $Ring -TestGateJson <proof + reviews + findings> (the ops release tool release-pim-fix.ps1 does this); -LegacyRingPublish only when you mean the old path. Nothing was sent" }
Step 'build the release zip from the tag'
if (-not $OutDir) { $OutDir = Join-Path ([IO.Path]::GetTempPath()) 'pim-invardia-release' }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$zip = Join-Path $OutDir "pim-manager-src-$Version.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
# SECURE-WEB-1 ONE STANDARD (a) (2026-11-19): the zip is repo-root shaped (.dockerignore + SOLUTIONS/PIM4EntraPS) and carries
# no sign-in front -- the retired FRAMEWORK/signin-front is not packed, built or rolled by any install.
$zipPaths = @('.dockerignore', 'SOLUTIONS/PIM4EntraPS')
# SEC-PKG-INTERNAL: the zip reaches every install's updater (and, with PRO-PACKAGE-FROM-INVARDIA, a customer admin's PC) --
# internal/, CLAUDE.md, docs/REQUIREMENTS.md, docs/TESTS.md, tests/ ... are packed OUT here (_PimReleasePackage.ps1) and the
# check below refuses a zip that still carries any of them. The images never had them (the Dockerfile deletes them).
$zipExcludes = @(Get-PimReleaseExcludePathspecs)
& git -C $repo archive --format=zip "--prefix=pim-manager-src-$Version/" -o $zip $tag -- @zipPaths @zipExcludes
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $zip)) { throw "git archive failed (exit $LASTEXITCODE)" }
# SHARED-IMAGE-JOB-ADOPT-1 (a pure addition): the image map from the TAG, also at the zip ROOT, where Invardia's shared
# image-update job reads it (Add-PimReleaseImageMap, _PimReleasePackage.ps1). A tag without it packs as before; a map that
# fails its check = REFUSED, the zip removed, nothing sent. The check step below scans it like every other entry.
$iuMapText = ''
# ls-tree, not cat-file -e: a missing path is an empty answer (exit 0, nothing on stderr -- stderr under Stop throws in 5.1)
$iuMapListed = "$(& git -C $repo ls-tree --name-only $tag -- 'SOLUTIONS/PIM4EntraPS/invardia-image-map.json')".Trim()
if ($LASTEXITCODE -eq 0 -and $iuMapListed -eq 'SOLUTIONS/PIM4EntraPS/invardia-image-map.json') { $iuMapText = (@(& git -C $repo show "${tag}:SOLUTIONS/PIM4EntraPS/invardia-image-map.json") -join "`n") + "`n" }
try { $iuMapAdd = Add-PimReleaseImageMap -ZipPath $zip -Version $Version -MapText $iuMapText; Write-Host "    image map: $($iuMapAdd.reason)" -ForegroundColor DarkGray }
catch { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue; throw "$($_.Exception.Message) -- nothing was sent" }

Step 'check the zip'
# The shape (one top folder, VERSION inside = -Version) AND SEC-PKG-INTERNAL: REFUSED when any internal-only path is in it --
# nothing is sent and the zip is removed (Test-PimReleaseZip, _PimReleasePackage.ps1; tests/Test-PimInvardiaPublish.ps1 SP*).
# Framework 0 item 7: the CONTENT too -- every text file against PIM's private identifier list (internal\REAL-IDENTIFIERS.md,
# in this repository, never in the package) + Invardia's word list (PACKAGE-CLEAN-WORDLIST, machine-local, never in the
# repository) + the secret shapes. A hit names the file and line, never the identifier. Either list unreadable = REFUSED.
$pkgDeny = @(); try { $pkgDeny = @(Get-PimReleaseDeny -SolutionRoot $sol -WordListPath $WordListPath) } catch { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue; throw "REFUSED: $($_.Exception.Message) -- nothing was sent" }
$zc = Test-PimReleaseZip -ZipPath $zip -Version $Version -Deny $pkgDeny
if (-not $zc.ok) { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue; throw "$($zc.reason) -- nothing was sent" }
$count = $zc.count
$bytes = [IO.File]::ReadAllBytes($zip)
if ($bytes.Length -lt 4 -or $bytes[0] -ne 0x50 -or $bytes[1] -ne 0x4B) { throw 'not a zip' }
$sha = [System.Security.Cryptography.SHA256]::Create(); try { $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
Write-Host ("    {0}`n    {1} entries, {2:N0} bytes, SHA-256 {3}" -f $zip, $count, $bytes.Length, $hash)

# Framework §12.11b GUARD-STRICT (CR4) item 1: engineChanged on the publish call -- true when the ENGINE code differs from
# the previous release. engineHash = SHA-256 over "<path> <blob id>" of every file under the engine folders in the TAGGED
# tree (git ls-tree: content-addressed, so no checkout and no working-tree drift); the previous release = the highest
# PIM4EntraPS-v<x> tag below this version. No previous release, or a hash that cannot be computed = true (Strict is the
# safe side). A GUI / template / text-only release keeps Normal.
function Get-PimEngineHashAtTag([string]$RepoRoot, [string]$Ref) {
    $paths = @('SOLUTIONS/PIM4EntraPS/engine', 'SOLUTIONS/PIM4EntraPS/tools/pim-engine', 'SOLUTIONS/PIM4EntraPS/tools/pim-scheduler', 'SOLUTIONS/PIM4EntraPS/sql')
    $lines = @(& git -C $RepoRoot ls-tree -r $Ref -- @paths 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $lines.Count) { return '' }
    $norm = @($lines | ForEach-Object { $p = "$_" -split "`t", 2; if ($p.Count -eq 2) { $p[1] + ' ' + (($p[0] -split ' ')[2]) } } | Sort-Object -CaseSensitive)
    $s = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($s.ComputeHash([Text.Encoding]::UTF8.GetBytes(($norm -join "`n"))))).Replace('-', '').ToLowerInvariant() } finally { $s.Dispose() }
}
$engineHash = Get-PimEngineHashAtTag $repo $tag
# BUG-PREVTAG-V3b (2026-10-31): was 'PIM4EntraPS-v2.*' -- every 3.x release compared its engine with the last 2.4.x tag, so
# engineChanged was always true (the safe side, but wrong). Every major, compared as [version] (as Get-PimPreviousReleaseTag).
$prevTag = @(& git -C $repo tag -l 'PIM4EntraPS-v*' 2>$null | ForEach-Object { $v = "$_" -replace '^PIM4EntraPS-v', ''; try { [pscustomobject]@{ tag = "$_"; v = [version]$v } } catch { } } |
             Where-Object { $_.v -lt [version]$Version } | Sort-Object v -Descending | Select-Object -First 1)
$prevHash = if ($prevTag) { Get-PimEngineHashAtTag $repo $prevTag[0].tag } else { '' }
$engineChanged = (-not $engineHash -or -not $prevHash -or $engineHash -ne $prevHash)
# Joint rule (owner approved 2026-10-14, PIM 100.154 (b)): a new field on a changing call can be turned OFF without a release.
# PIM_PUBLISH_ENGINECHANGED = 0 / off / false / no -> the publish call carries no engineChanged (Invardia then treats the
# release as it did before the field existed).
$sendEngineChanged = -not ("$env:PIM_PUBLISH_ENGINECHANGED".Trim() -match '^(?i)(0|off|false|no)$')
if (-not $sendEngineChanged) { Write-Host '    engineChanged NOT sent (PIM_PUBLISH_ENGINECHANGED is off)' -ForegroundColor Yellow }
Write-Host ("    engine: {0} vs {1} -> engineChanged={2}" -f $(if ($engineHash) { $engineHash.Substring(0, 12) } else { '(none)' }), $(if ($prevTag) { "$($prevTag[0].tag) $(if ($prevHash) { $prevHash.Substring(0, 12) })" } else { '(no previous release)' }), $engineChanged.ToString().ToLowerInvariant())

# UPDATE-1.7: PIM decides the ring. Ring 2 / 3 reach customers: only on the operator's own words (memory/ring-2 rule).
if ($Ring -ge 2 -and -not "$OperatorApproval".Trim()) { throw "ring $Ring reaches customers -- pass -OperatorApproval with the operator's own words (e.g. 'release $Version to ring $Ring'); nothing was sent" }
$url = "$($Endpoint.TrimEnd('/'))/api/releases/pim-manager?kind=$Kind&version=$Version" + $(if ($Ring -ge 0) { "&ring=$Ring" } else { '' }) + $(if ($sendEngineChanged) { "&engineChanged=$($engineChanged.ToString().ToLowerInvariant())" } else { '' })
# PIM 100.158 CR3: changedScopes on the publish call (switch + 24 h hold, see the top of this file)
$scopes = @()
$scopesOn = (Test-PimChangedScopesOn -Value "$env:PIM_PUBLISH_CHANGEDSCOPES") -and -not (Test-PimChangedScopesHeld -RefusedUtc (Get-PimScopesMark $scopesMark))
if ($scopesOn) { $scopes = @(Get-PimReleaseScopes -RepoRoot $repo -Tag $tag -PrevTag $(if ($prevTag) { "$($prevTag[0].tag)" } else { '' })) }
$scopesQuery = ConvertTo-PimChangedScopesQuery -Scopes $scopes
$urlNoScopes = $url
if ($scopesQuery) { $url = "$url&changedScopes=$scopesQuery" }
Write-Host ("    changedScopes: {0}" -f $(if ($scopes.Count) { $scopes -join ',' } elseif ($scopesOn) { '(none -- docs / tests only; not sent)' } else { '(not sent: PIM_PUBLISH_CHANGEDSCOPES off, or held after a refusal)' }))
if ($Ring -ge 0) { Write-Host "    WARNING (TWO-AGENT-CHECK-1, -LegacyRingPublish): a ring on the PUBLISH call carries no testGate -- publish without -Ring, then -Promote -Ring $Ring -TestGateJson <proof + reviews + findings>" -ForegroundColor Yellow }
Write-Host ("    ring: {0}{1}" -f $(if ($Ring -ge 0) { "$Ring (published AND released to it)" } else { 'none (registered only, released to no ring)' }), $(if ("$OperatorApproval".Trim()) { " -- operator: '$OperatorApproval'" } else { '' }))
# REQUIREMENTS 33.0 RELEASE CONTEXT: the fix list as X-Release-Notes on the PUBLISH call only (switch PIM_PUBLISH_RELEASENOTES)
$notesHeaders = @{}
$notesHdr = Get-PimReleaseNotesHeaderValue -Points @($ReleaseNotes)
if ($notesHdr.value -and ("$env:PIM_PUBLISH_RELEASENOTES".Trim() -match '^(?i)(0|off|false|no)$')) {
    Write-Host '    release notes NOT sent (PIM_PUBLISH_RELEASENOTES is off)' -ForegroundColor Yellow
} elseif ($notesHdr.value) {
    $notesHeaders['X-Release-Notes'] = $notesHdr.value
    Write-Host ("    release notes: {0} point(s), {1} characters raw{2} (X-Release-Notes on the publish call)" -f $notesHdr.points, $notesHdr.raw.Length, $(if ($notesHdr.cut) { ' -- CUT at 8000' } else { '' }))
}
if (-not $Apply) {
    Write-Host "`nPLAN ONLY -- nothing was sent. With -Apply the zip is POSTed to $url as Invardia.Publisher.pim-manager (tenant $TenantId)." -ForegroundColor Yellow
    return [pscustomobject]@{ published = $false; version = $Version; ring = $Ring; zip = $zip; sha256 = $hash; size = $bytes.Length; url = $url; engineHash = $engineHash; engineChanged = $engineChanged; changedScopes = @($scopes); releaseNotesHeader = "$($notesHeaders['X-Release-Notes'])" }
}

Step 'publisher identity (certificate, from Key Vault unless passed)'
. (Join-Path $sol 'engine\_shared\PIM-Rest.ps1')
$pubId = Resolve-PimPublisherIdentity
$ClientId = $pubId.ClientId; $CertThumbprint = $pubId.CertThumbprint
$token = Get-PimRestToken -Resource $Audience -TenantId $TenantId -ClientId $ClientId -CertThumbprint $CertThumbprint -Force
if (-not "$token".Trim()) { throw 'no token for the Invardia Back Office audience' }

Step "POST $url"
# Windows PowerShell 5.1 as well as 7 (HOST-1: scripts in tools\setup must run on both): a non-2xx answer is read from the
# exception's response instead of -SkipHttpErrorCheck (PS 7 only).
# RBG-RELEASE-TOOL-1: the publish call through the same bounded base-gate retry (publish + ring answers the base gate; a plain
# publish can still answer 422 archive -- a STOP with Invardia's reason, never retried)
$pub = Invoke-PimBaseGateRetry -Label "base gate, publish of $Version" -Sleep $script:PimBaseGateSleep -Call {
    Invoke-PimInvardiaCall -Method POST -Url $url -Token $token -Body $bytes -ContentType 'application/zip' -TimeoutSec 600 -ExtraHeaders $notesHeaders
}
if ($scopesQuery -and (Test-PimChangedScopesRefusal -Status $pub.status -Content $pub.content)) {
    # PIM 100.158: Invardia refused the FIELD -- once more without it, and it is held for 24 h
    Write-Host ("    Invardia refused changedScopes (HTTP {0}) -- sent once more without it; held for 24 h" -f $pub.status) -ForegroundColor Yellow
    Set-PimScopesMark $scopesMark
    $url = $urlNoScopes; $scopes = @()
    $pub = Invoke-PimBaseGateRetry -Label "base gate, publish of $Version" -Sleep $script:PimBaseGateSleep -Call {
        Invoke-PimInvardiaCall -Method POST -Url $url -Token $token -Body $bytes -ContentType 'application/zip' -TimeoutSec 600 -ExtraHeaders $notesHeaders
    }
}
$status = [int]$pub.status; $content = "$($pub.content)"
$ok = ($status -in 200, 201, 202)
Write-Host ("    HTTP {0} {1}" -f $status, $content.Substring(0, [Math]::Min(400, $content.Length))) -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
$naP = Get-PimNotApprovedText -Status $status -Content $content -Version $Version -Ring $Ring
if ($naP) { throw $naP }
$baseStopP = Get-PimBaseGateStopText -Status $status -Content $content -RetryAfter $pub.retryAfter -Version $Version -Ring $Ring -Retries ([int]$pub.retries) -WaitedSeconds ([int]$pub.waitedSeconds)
if ($baseStopP) { throw $baseStopP }
if (-not $ok -and $status -ge 500) {
    # §12.22 3(c): a 5xx is "unknown" -- read the version back before any retry or failure report
    $rb = Get-PimInvardiaReadBackVerdict -State (Invoke-PimInvardiaReadBack -Endpoint $Endpoint -Token $token -Kind $Kind -Version $Version) -Call publish -Version $Version -Sha256 $hash
    Write-Host ("    read-back after HTTP {0}: {1} -- {2}" -f $status, $rb.verdict, $rb.reason) -ForegroundColor $(if ($rb.verdict -eq 'done') { 'Green' } else { 'Yellow' })
    if ($rb.verdict -eq 'done') { return [pscustomobject]@{ published = $true; version = $Version; sha256 = $hash; size = $bytes.Length; status = $status; url = $url; engineHash = $engineHash; engineChanged = $engineChanged; readBack = $rb.reason } }
    if ($rb.verdict -eq 'unknown') { throw "UNKNOWN -- the publish answered HTTP $status and the version could not be confirmed ($($rb.reason)); do not retry before checking" }
}
if (-not $ok) { throw "Invardia refused the release (HTTP $status)" }
[pscustomobject]@{ published = $true; version = $Version; sha256 = $hash; size = $bytes.Length; status = $status; url = $url; engineHash = $engineHash; engineChanged = $engineChanged; changedScopes = @($scopes) }
