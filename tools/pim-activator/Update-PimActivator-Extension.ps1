<#
.SYNOPSIS
    Trigger a PIM Activator extension update on the local browser.

    Core purpose: make Edge / Chrome pick up the latest CRX from GitHub
    Pages NOW, instead of waiting hours for Chromium's default update
    poll. The forcelist policy (ExtensionInstallForcelist) is what
    actually installs / refreshes the extension; this script just
    convinces the browser to run that update check immediately.

    Two modes:

    1. Default (no flags)  -> evict the cached extension binary
                              (<UserData>\Extensions\<EXT_ID>), then
                              relaunch the browser with the Chromium
                              update flags --extensions-update-frequency=30
                              so the forcelist update kicks within ~30s.
                              No Preferences / Secure Preferences /
                              Service Worker touching -- profile data
                              is left fully intact.

    2. -Repack             -> also bumps the patch version, repacks the
                              CRX, pushes pim-activator.crx + updates.xml
                              to the gh-pages branch, THEN runs the
                              flush + restart. End-to-end "make my
                              browser show the latest code" in one
                              command.

    Built for iterations 0.4.2 -> 0.4.3 -> 0.4.4 -> ... where you don't
    want to manually kill processes, evict the cached CRX, wait hours
    for the update poll, etc.

WARNING (2026-06-09 incident)
    Earlier versions of this script ran TWO destructive actions on every
    "flush" invocation: (1) rewrote <profile>\Preferences + Secure
    Preferences via a PS 5.1 ConvertFrom-Json / ConvertTo-Json round-trip,
    and (2) deleted <profile>\Service Worker. At least one device lost
    its entire Edge profile (bookmarks, history, saved tabs, sign-ins)
    because the JSON round-trip corrupted Preferences and Chromium reset
    the profile on next launch.

    Neither is necessary to trigger an extension update -- the cached
    binary evict + fast-poll relaunch (default path above) does that on
    its own. Both destructive paths are now OPT-IN behind explicit
    switches and should normally never be used:
      -DangerouslyPatchPreferences   (the JSON rewrite)
      -DangerouslyWipeServiceWorker  (the SW dir delete)

    A casual re-run can no longer destroy profile data.

WARNING (2026-06-10 incident)
    A second profile-loss event: Chrome's Local State (the JSON registry
    at <User Data>\Local State -- one level above \Default) ended up
    reset to a near-empty form during a flush run, and Chrome forgot
    every profile even though every Profile NN\ folder was still intact
    on disk. The script doesn't write to Local State, but surrounding
    Chromium machinery does (auto-recovery on unparseable Preferences,
    etc.). Root cause wasn't reproducible.

    Defense-in-depth now lives in the script itself: EVERY run makes a
    timestamped Local State.bak.<ts> copy of both browsers' registry
    BEFORE touching any extension folder. If the picker ever comes back
    empty after a relaunch, just copy that .bak file over the broken
    Local State and reopen Chrome -- 30-second recovery.

    The backup step refuses to proceed if it can't write the .bak; that
    is intentional. A flush that can't be undone is not worth running.

.PARAMETER Repack
    If set, repacks the extension and pushes it to gh-pages before flushing
    the local browser. Bumps the patch version in manifest.json
    (0.4.2 -> 0.4.3) and updates.xml automatically.

.PARAMETER PackOnly
    Repack + push to gh-pages but DO NOT flush the local browser. Useful when
    you want to push a release without disrupting your current browser session.

.PARAMETER Browser
    Which browser(s) to flush + restart. Edge, Chrome, or Both. Default Both.

.PARAMETER NoRestart
    Skip the final browser launch. Just flush; you start the browser yourself.

.PARAMETER GhPagesDir
    Local clone of the gh-pages branch. Auto-cloned to a temp dir on first use.

.EXAMPLE
    # I edited popup.js, gh-pages is already up to date, just want local browser
    # to redownload the existing CRX. Quick flush + restart.
    .\Update-PimActivator-Extension.ps1

.EXAMPLE
    # I edited popup.js, bump version + push CRX + flush my browser. Full loop.
    .\Update-PimActivator-Extension.ps1 -Repack

.EXAMPLE
    # CI-style: pack + push but don't touch my running browser.
    .\Update-PimActivator-Extension.ps1 -PackOnly

.NOTES
    Maintainer-only -- iterates the published CRX during development.
    Customer-facing scripts:
      Deploy-PimActivatorBackend.ps1 -- creates the per-tenant Entra app
        registration + grants admin consent (one-time per tenant).
      Deploy-PimActivatorClient.ps1  -- pushes the ExtensionInstallForcelist
        policy to user machines (one-time per machine / fleet).
    Tenant config (tenantId + clientId) is no longer pushed via this
    script -- the in-popup onboarding wizard captures it per browser
    profile on first run.
#>

[CmdletBinding()]
param(
    [switch]$Repack,
    [switch]$PackOnly,
    # Update channel. 'Released' (default) = the fleet build: master-signed id
    # eheocihmlppcophaeakmdenhgcookkab, published to pim-activator.crx + updates.xml.
    # 'Test' = an operator-only side-by-side build signed with a SEPARATE test key
    # (a DISTINCT extension id), name "PIM Activator (TEST)", published to
    # pim-activator-test.crx + updates-test.xml on the SAME gh-pages site. The test
    # build never touches the released artifacts or the committed manifest.json,
    # so the two channels are fully independent: point your internal-env Intune/GPO
    # ExtensionInstallForcelist at <test-id>;.../updates-test.xml, leave the fleet on
    # the released id;.../updates.xml, and you can run BOTH at once. The test signing
    # key is generated on first use at ~\.pim-activator\signing-key-test.pem (the build host).
    [ValidateSet('Released','Test')]
    [string]$Channel = 'Released',
    [string]$Version,                # set exact manifest version (e.g. 1.0.0) instead of patch bump
    [ValidateSet('Edge','Chrome','Both')]
    [string]$Browser = 'Both',
    [switch]$NoRestart,
    [string]$GhPagesDir = (Join-Path $env:LOCALAPPDATA 'PimActivatorPages'),
    # ----- DESTRUCTIVE opt-in flags (DEFAULT: OFF) -----
    # 2026-06-09 -- earlier versions of this script ran both of these by
    # default during a "flush" run, and at least one device lost the entire
    # Edge profile (bookmarks / history / saved tabs reset) because the
    # PS 5.1 JSON round-trip in DangerouslyPatchPreferences corrupted the
    # Preferences file. Both are now opt-in and gated behind explicit
    # switches so a casual re-run can never destroy profile data again.
    [switch]$DangerouslyPatchPreferences,   # JSON-rewrite Preferences + Secure Preferences -- CAN BRICK A PROFILE
    [switch]$DangerouslyWipeServiceWorker,  # delete <profile>\Service Worker -- evicts SW registrations for ALL extensions/sites
    # Force-remove the extension's (Secure )Preferences registration on EVERY
    # profile even if it looks healthy. DEFAULT OFF: a healthy registration is
    # left intact so the reinstall keeps the extension's chrome.storage.local
    # (cached refresh token + signed-in account) -- otherwise every routine
    # update logs the user out and forces a full password re-auth. The scrub now
    # runs automatically only for CORRUPTED/disabled registrations (the case it
    # was actually meant to heal). Use this switch to force it for a stuck profile.
    [switch]$ScrubRegistration,
    # BUG-221: <profile>\Local Extension Settings\<id> IS the extension's
    # chrome.storage.local (tenant catalog, active tenant, preferences, favourites).
    # The flush used to delete it on EVERY run, wiping the user's setup. DEFAULT OFF
    # now; opt in only to reset a profile whose extension storage is itself broken.
    [switch]$DangerouslyWipeExtensionStorage,
    # BUG-221: the flush refuses to evict cached binaries unless the live CRX's
    # signing key is VERIFIED to match (Test-CrxSigningKey). Pass this only when you
    # know the published CRX is right and the check cannot run (e.g. offline).
    [switch]$SkipCrxKeyCheck,
    # DATA-PIM-008 (b): the channel's signing key in Key Vault (https://<vault>.vault.azure.net/keys/<name>, non-exportable).
    # Default: the build host's own record next to where the .pem lived, %USERPROFILE%\.pim-activator\signing-key-id.txt
    # (Released) / signing-key-id-test.txt (Test) -- never an environment value (DATA-IN-SQL-1). Set = PIM's own CRX3
    # packer signs through Key Vault; unset = the older msedge + .pem path (until internal\ops\scripts\activator-key-import.ps1).
    [string]$SigningKeyId
)
#Requires -Version 5.1

$ErrorActionPreference = 'Stop'
$EXT_ID    = 'eheocihmlppcophaeakmdenhgcookkab'
$UPDATE_URL = 'https://knudsenmorten.github.io/PIM4EntraPS/updates.xml'
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path

function Write-Step { param([string]$Msg) Write-Host "`n>> $Msg" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Msg) Write-Host "   $Msg" -ForegroundColor Green }
function Write-Warn { param([string]$Msg) Write-Host "   $Msg" -ForegroundColor Yellow }
function Write-Err  { param([string]$Msg) Write-Host "   $Msg" -ForegroundColor Red }

# ---- Local State safety helpers (BUG-221: used by the -Repack kill; the flush
# section below keeps its own equivalent inline code) -----------------------------
# Count the profiles a Local State file lists (-1 = missing / unparseable).
function Get-PimaLocalStateProfileCount {
    param([Parameter(Mandatory)][string]$Path)
    try { return @(((Get-Content -LiteralPath $Path -Raw -ErrorAction Stop) | ConvertFrom-Json).profile.info_cache.PSObject.Properties).Count }
    catch { return -1 }
}
# Timestamped copy of <UserDataRoot>\Local State. THROWS when a copy cannot be made:
# a browser kill that cannot be undone is not worth running.
function Save-PimaLocalStateBackup {
    param([Parameter(Mandatory)][string]$UserDataRoot, [string]$Label = 'browser')
    $ls = Join-Path $UserDataRoot 'Local State'
    if (-not (Test-Path -LiteralPath $ls)) { Write-Warn "${Label}: no Local State at $ls (fresh install?) -- nothing to back up"; return $null }
    $backup = "$ls.bak.$((Get-Date).ToString('yyyyMMddHHmmss'))"
    try { Copy-Item -LiteralPath $ls -Destination $backup -Force -ErrorAction Stop }
    catch { throw "${Label}: could NOT back up Local State ($($_.Exception.Message)) -- refusing to close the browser without one." }
    $n = Get-PimaLocalStateProfileCount -Path $backup
    Write-Ok "${Label}: Local State backed up to $(Split-Path -Leaf $backup) ($n profile(s))"
    return @{ Path = $backup; Count = $n }
}
# WM_CLOSE the main windows, wait up to 10s for the ORIGINAL processes, then
# force-kill only the stragglers (renderers / GPU / utility -- they do not write
# Local State). Same shape as the flush section's close.
function Close-PimaBrowserGracefully {
    param([Parameter(Mandatory)][string]$ExeName, [string]$Label = 'browser')
    $procs = @(Get-Process $ExeName -ErrorAction SilentlyContinue)
    if (-not $procs) { return }
    $initialPids = @($procs | ForEach-Object { $_.Id })
    foreach ($p in $procs) { try { if ($p.MainWindowHandle -ne 0) { [void]$p.CloseMainWindow() } } catch {} }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (@(Get-Process -Id $initialPids -ErrorAction SilentlyContinue).Count -eq 0) { break }
        Start-Sleep -Milliseconds 300
    }
    $left = @(Get-Process $ExeName -ErrorAction SilentlyContinue)
    if ($left) { $left | Stop-Process -Force -ErrorAction SilentlyContinue }
    Write-Ok ("${Label}: closed ($($initialPids.Count) process(es); force-killed $($left.Count) straggler(s))")
}
# Put the backup back if Local State is now missing/unparseable or lists fewer
# profiles -- only while the browser is NOT running.
function Restore-PimaLocalStateIfRegressed {
    param([Parameter(Mandatory)][string]$UserDataRoot, $Backup, [string]$ExeName = 'msedge', [string]$Label = 'browser')
    if (-not $Backup -or $Backup.Count -le 0) { return }
    $ls = Join-Path $UserDataRoot 'Local State'
    $cur = Get-PimaLocalStateProfileCount -Path $ls
    if ($cur -ge $Backup.Count) { return }
    if (Get-Process $ExeName -ErrorAction SilentlyContinue) {
        Write-Err "${Label}: Local State regressed ($cur of $($Backup.Count) profile(s)) but the browser is running -- close it and copy '$($Backup.Path)' over '$ls'."
        return
    }
    try {
        Copy-Item -LiteralPath $Backup.Path -Destination $ls -Force -ErrorAction Stop
        Write-Warn "${Label}: Local State regressed ($cur of $($Backup.Count) profile(s)) -- restored from $(Split-Path -Leaf $Backup.Path)."
    } catch {
        Write-Err "${Label}: Local State regressed AND restore failed: $($_.Exception.Message). Copy '$($Backup.Path)' over '$ls' with the browser closed."
    }
}

# Derive a Chromium extension id (+ the manifest "key" base64 SPKI) from a signing
# key, generating the key on first use. Pure .NET (needs .NET Core 3+/PS7 for
# ImportFromPem + ExportSubjectPublicKeyInfo); throws a clear message on PS 5.1 so
# the operator re-runs the test-channel build under pwsh 7 (same requirement as the
# master-key recovery). The PKCS#8 ("BEGIN PRIVATE KEY") PEM it writes is what the
# Edge/Chrome extension packer expects.
function Get-TestPackId {
    param([Parameter(Mandatory)][string]$KeyPath)
    $haveCore = $false
    try { $haveCore = [System.Security.Cryptography.RSA].GetMethod('ImportFromPem') -ne $null } catch { $haveCore = $false }
    if (-not $haveCore) {
        throw "The TEST channel needs .NET Core (PowerShell 7). Re-run with pwsh: ``pwsh -File Update-PimActivator-Extension.ps1 -Channel Test -PackOnly``."
    }
    if (-not (Test-Path $KeyPath)) {
        Write-Step "Generating TEST signing key (one-time, build-host-only): $KeyPath"
        $dir = Split-Path -Parent $KeyPath
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $rsaNew = [System.Security.Cryptography.RSA]::Create(2048)
        $der = $rsaNew.ExportPkcs8PrivateKey()
        $b64 = [Convert]::ToBase64String($der, [System.Base64FormattingOptions]::InsertLineBreaks)
        $pem = "-----BEGIN PRIVATE KEY-----`n$b64`n-----END PRIVATE KEY-----`n"
        Set-Content -LiteralPath $KeyPath -Value $pem -Encoding ascii -NoNewline
        if (-not (Test-Path $KeyPath)) { throw "Failed to create TEST signing key at $KeyPath." }
        Write-Ok "TEST signing key created. This is the ONLY key that produces the test extension id; keep it on the build host."
    }
    $rsa = [System.Security.Cryptography.RSA]::Create()
    $rsa.ImportFromPem([System.IO.File]::ReadAllText($KeyPath))
    $pub  = $rsa.ExportSubjectPublicKeyInfo()
    $hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($pub)
    $sb = [System.Text.StringBuilder]::new()
    foreach ($byte in $hash[0..15]) {
        $hi = ($byte -shr 4) -band 0xF; $lo = $byte -band 0xF
        [void]$sb.Append([char](97 + $hi)); [void]$sb.Append([char](97 + $lo))
    }
    return [pscustomobject]@{ Id = $sb.ToString(); KeyB64 = [Convert]::ToBase64String($pub) }
}

# ---- Channel resolution (Released = the fleet; Test = operator side-by-side) ----
# Released keeps the exact constants above so its path is byte-identical. Test
# overrides the id / update URL / artifact names / key and packs a temp copy.
$PAGES_BASE = 'https://knudsenmorten.github.io/PIM4EntraPS'
$TEST_KEY_B64 = $null
$TEST_EXT_ID = 'glldnbmjpdkjemcnficagdhgienfdpoo'
# DATA-PIM-008 (b): a Key Vault signing key for this channel switches the pack to PIM's own CRX3 packer (no .pem).
# -SigningKeyId, else the build host's record (the release host only: this script never runs inside an install; no env value).
$ChannelKvKeyFile = Join-Path "$env:USERPROFILE" $(if ($Channel -eq 'Test') { '.pim-activator\signing-key-id-test.txt' } else { '.pim-activator\signing-key-id.txt' })
$ChannelKvKeyId = "$(if ("$SigningKeyId".Trim()) { $SigningKeyId } elseif (Test-Path -LiteralPath $ChannelKvKeyFile) { [System.IO.File]::ReadAllText($ChannelKvKeyFile) })".Trim().TrimEnd('/')
if ($ChannelKvKeyId -and ($Repack -or $PackOnly)) {
    $__solRoot = Split-Path -Parent (Split-Path -Parent $SCRIPT_DIR)
    . (Join-Path $__solRoot 'engine\_shared\PIM-Rest.ps1')
    . (Join-Path $__solRoot 'tools\setup\_PimCrx3.ps1')
    Write-Step "Signing key: Key Vault $ChannelKvKeyId (non-exportable; no .pem)"
}
if ($Channel -eq 'Test') {
    $ChannelKeyPath = "$env:USERPROFILE\.pim-activator\signing-key-test.pem"
    if (($Repack -or $PackOnly) -and $ChannelKvKeyId) {
        # the TEST id and manifest key come from the Key Vault key's public half (refused unless non-exportable)
        $kvTest = Get-PimCrx3KeyVaultPublicKey -KeyId $ChannelKvKeyId
        $EXT_ID       = $kvTest.extensionId
        $TEST_KEY_B64 = [Convert]::ToBase64String([byte[]]$kvTest.spki)
    } elseif ($Repack -or $PackOnly) {
        $test = Get-TestPackId -KeyPath $ChannelKeyPath
        $EXT_ID      = $test.Id
        $TEST_KEY_B64 = $test.KeyB64
    } else {
        # A flush-only Test run must target the TEST id. It used to keep the released
        # id here, so "-Channel Test" evicted (and verified) the RELEASED extension.
        $EXT_ID = $TEST_EXT_ID
    }
    $UPDATE_URL     = "$PAGES_BASE/updates-test.xml"
    $ChannelCrxName = 'pim-activator-test.crx'
    $ChannelXmlName = 'updates-test.xml'
    $ChannelExtName = 'PIM Activator (TEST)'
    Write-Step ("Channel = TEST  (id {0}; updates-test.xml; name '{1}')" -f $EXT_ID, $ChannelExtName)
} else {
    $ChannelKeyPath = "$env:USERPROFILE\.pim-activator\signing-key.pem"
    $ChannelCrxName = 'pim-activator.crx'
    $ChannelXmlName = 'updates.xml'
    $ChannelExtName = 'PIM Activator'
}

# Extension ids the local-browser FLUSH refreshes. Default (no -Channel / Released)
# pulls BOTH the released AND the test build, so a no-param run updates both pinned
# icons in one go; -Channel Test flushes only the test id. (The fast-poll relaunch is
# browser-wide; evicting both ids' cached binaries forces the re-download for both.)
if ($Channel -eq 'Test') {
    $FlushIds = @($EXT_ID)
} else {
    $FlushIds = @($EXT_ID)
    if ($TEST_EXT_ID -and ($TEST_EXT_ID -ne $EXT_ID)) { $FlushIds += $TEST_EXT_ID }
}

# ============================================================================
# Compliance pre-flight: minimum machine config required for the
# ExtensionInstallForcelist install/update path to actually work.
# ============================================================================
# We check exactly the keys Chromium consults on launch. If any are
# missing, we print the gap with a remediation hint and continue --
# the operator may be running this on an unmanaged dev box and that's
# fine; the goal is to surface WHY a flush isn't taking effect, not
# to block the run.
function Test-PimActivatorCompliance {
    Write-Step "Compliance check: machine config for ExtensionInstallForcelist"
    $expectedValue = "$EXT_ID;$UPDATE_URL"
    Write-Host ("   Expected forcelist value: {0}" -f $expectedValue) -ForegroundColor Cyan
    Write-Host ("   Expected ext id        : {0}" -f $EXT_ID) -ForegroundColor Cyan
    Write-Host ("   Expected update URL    : {0}" -f $UPDATE_URL) -ForegroundColor Cyan
    $rows = @()
    $browsers = @(
        @{ Name='Edge';   ForcelistKeys=@('HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist','HKCU:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist') ; BlocklistKeys=@('HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist','HKCU:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist'); AllowlistKeys=@('HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallAllowlist','HKCU:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallAllowlist') },
        @{ Name='Chrome'; ForcelistKeys=@('HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist','HKCU:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist')   ; BlocklistKeys=@('HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist','HKCU:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist'); AllowlistKeys=@('HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist','HKCU:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist') }
    )
    $anyMissing = $false
    foreach ($b in $browsers) {
        # 1) Forcelist entry present anywhere (HKLM or HKCU) with our ext id + update url?
        $forcelistEntry = $null
        foreach ($k in $b.ForcelistKeys) {
            if (-not (Test-Path $k)) { continue }
            foreach ($p in (Get-Item $k).Property) {
                $v = (Get-ItemProperty $k -Name $p).$p
                if ($v -like "*$EXT_ID*") { $forcelistEntry = @{ Path=$k; Value=$v }; break }
            }
            if ($forcelistEntry) { break }
        }
        if ($forcelistEntry) {
            $urlOk = $forcelistEntry.Value -like "*$UPDATE_URL*"
            $rows += [pscustomobject]@{ Browser=$b.Name; Check='Forcelist entry'; State='OK'; Detail="$($forcelistEntry.Path -replace '^HKLM:\\SOFTWARE\\Policies\\','HKLM\') (URL match: $urlOk)" }
            if (-not $urlOk) {
                $rows += [pscustomobject]@{ Browser=$b.Name; Check='Forcelist URL'; State='WARN'; Detail="Update URL differs from expected: $UPDATE_URL  (got: $($forcelistEntry.Value))" }
                $anyMissing = $true
            }
        } else {
            $rows += [pscustomobject]@{ Browser=$b.Name; Check='Forcelist entry'; State='MISSING'; Detail="Add REG_SZ value to $($b.ForcelistKeys[0]) with name='1' and data='$expectedValue'" }
            $anyMissing = $true
        }
        # 2) Blocklist sanity: is the extension explicitly blocked, OR is there a '*' block-everything entry?
        $blockedExplicit = $false; $blockAll = $false
        foreach ($k in $b.BlocklistKeys) {
            if (-not (Test-Path $k)) { continue }
            foreach ($p in (Get-Item $k).Property) {
                $v = (Get-ItemProperty $k -Name $p).$p
                if ($v -eq '*')       { $blockAll = $true }
                if ($v -eq $EXT_ID)   { $blockedExplicit = $true }
            }
        }
        if ($blockedExplicit) {
            $rows += [pscustomobject]@{ Browser=$b.Name; Check='Blocklist'; State='FAIL'; Detail="Extension explicitly blocked (remove $EXT_ID from ExtensionInstallBlocklist)" }
            $anyMissing = $true
        } elseif ($blockAll) {
            # If a '*' block is in place the extension must be in the allowlist OR forcelist (forcelist overrides).
            $rows += [pscustomobject]@{ Browser=$b.Name; Check='Blocklist'; State='INFO'; Detail="ExtensionInstallBlocklist = '*' (every extension blocked); forcelist still bypasses this for $EXT_ID" }
        } else {
            $rows += [pscustomobject]@{ Browser=$b.Name; Check='Blocklist'; State='OK'; Detail='Extension not blocked' }
        }
    }
    # 3) gh-pages updates.xml reachable + advertises our extension id
    try {
        $r = Invoke-WebRequest -Uri $UPDATE_URL -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
        if ($r.StatusCode -eq 200 -and $r.Content -like "*$EXT_ID*") {
            # Use a tight regex on <updatecheck ... version='X.Y.Z' /> so we
            # don't accidentally pick up the XML declaration's version='1.0'.
            if ($r.Content -match "<updatecheck\b[^>]*\bversion\s*=\s*['""]([^'""]+)['""]") {
                $rows += [pscustomobject]@{ Browser='*'; Check='gh-pages updates.xml'; State='OK'; Detail="reachable, advertises v$($Matches[1])" }
            } else {
                $rows += [pscustomobject]@{ Browser='*'; Check='gh-pages updates.xml'; State='OK'; Detail='reachable, references extension id (version not parseable)' }
            }
        } else {
            $rows += [pscustomobject]@{ Browser='*'; Check='gh-pages updates.xml'; State='WARN'; Detail="HTTP $($r.StatusCode), body does not reference $EXT_ID" }
            $anyMissing = $true
        }
    } catch {
        $rows += [pscustomobject]@{ Browser='*'; Check='gh-pages updates.xml'; State='FAIL'; Detail="Unreachable: $($_.Exception.Message)" }
        $anyMissing = $true
    }
    # 3b) ALWAYS report the latest version on the CDN for BOTH channels (released +
    #     test), regardless of which channel this run targets -- so you can confirm a
    #     TEST build actually landed on the CDN without running -Channel Test.
    $cdnTargets = @(
        [pscustomobject]@{ Label='CDN released (updates.xml)';  Url="$PAGES_BASE/updates.xml" }
        [pscustomobject]@{ Label='CDN test (updates-test.xml)'; Url="$PAGES_BASE/updates-test.xml" }
    )
    foreach ($t in $cdnTargets) {
        try {
            $cr = Invoke-WebRequest -Uri $t.Url -UseBasicParsing -TimeoutSec 10 -Headers @{ 'Cache-Control' = 'no-cache' } -ErrorAction Stop
            if ($cr.Content -match "<updatecheck\b[^>]*\bversion\s*=\s*['""]([^'""]+)['""]") {
                $rows += [pscustomobject]@{ Browser='*'; Check=$t.Label; State='INFO'; Detail="latest on CDN: v$($Matches[1])" }
            } else {
                $rows += [pscustomobject]@{ Browser='*'; Check=$t.Label; State='WARN'; Detail='reachable, version not parseable' }
            }
        } catch {
            $rows += [pscustomobject]@{ Browser='*'; Check=$t.Label; State='WARN'; Detail="unreachable: $($_.Exception.Message)" }
        }
    }
    # Render
    $rows | ForEach-Object {
        $line = ('   [{0,-7}] {1,-7} {2,-22} {3}' -f $_.State, $_.Browser, $_.Check, $_.Detail)
        switch ($_.State) {
            'OK'      { Write-Host $line -ForegroundColor Green }
            'INFO'    { Write-Host $line -ForegroundColor Cyan  }
            'WARN'    { Write-Host $line -ForegroundColor Yellow }
            'FAIL'    { Write-Host $line -ForegroundColor Red }
            'MISSING' { Write-Host $line -ForegroundColor Red }
        }
    }
    if ($anyMissing) {
        Write-Warn "One or more compliance gaps above -- the cache-flush + relaunch may not produce an install/update until they're fixed."
        Write-Host  ""
        Write-Host  "   Quick-fix PowerShell (run elevated; sets HKLM forcelist for Edge + Chrome):" -ForegroundColor Cyan
        Write-Host  "     foreach (`$p in 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist','HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist') {" -ForegroundColor White
        Write-Host  "         if (-not (Test-Path `$p)) { New-Item -Path `$p -Force | Out-Null }" -ForegroundColor White
        Write-Host  ("         New-ItemProperty -Path `$p -Name '1' -PropertyType String -Value '{0}' -Force | Out-Null" -f $expectedValue) -ForegroundColor White
        Write-Host  "     }" -ForegroundColor White
        Write-Host  ""
        Write-Warn "Or run Deploy-PimActivatorClient.ps1 (handles Edge + Chrome + Tenant Catalog), or assign the Intune profile '[PimActivator] All-in-one ...' to this device's group."
    } else {
        Write-Ok "All compliance checks passed -- forcelist install/update path is wired correctly."
    }
}

# Run the check up front so the operator sees the machine state BEFORE any
# destructive op. This is read-only and very fast (<1s on a healthy box).
Test-PimActivatorCompliance

# ============================================================================
# Live CRX signing-key sanity check.
# ============================================================================
# 2026-06-10 incident: gh-pages was serving a CRX signed with a different
# key than what the ExtensionInstallForcelist policy expects. Chromium
# silently rejected every update, so the whole fleet froze at the last
# version installed with the correct key. We didn't know until we deleted
# the cached binary on a box, which produced ERR_FILE_NOT_FOUND because
# the registered extension's files were gone and no replacement could
# install.
#
# Catching this BEFORE we flush turns a "fleet bricked" outcome into a
# "rerun aborted, no harm done". We download the live CRX, derive its
# embedded extension id (SHA256 of the v3 header, first 16 bytes,
# remapped from 0-15 -> 'a'-'p' per Chromium's id encoding), and refuse
# to proceed if it doesn't match the policy id.
#
# BUG-221 (2026-09-18): this check existed but was NEVER CALLED, although the note
# below it said it gated the flush. It now runs at the top of the flush section,
# once per extension id being flushed, BEFORE any browser is closed or any cached
# binary deleted. Tri-state result:
#   $true  -- the live CRX derives the expected id: safe to evict the cache.
#   $false -- MISMATCH: evicting would brick the installed instance. Abort.
#   $null  -- could not verify (offline, feed unparseable, not a v3 CRX). Abort too
#             -- a flush that cannot be verified is the incident this exists for --
#             unless the operator explicitly passes -SkipCrxKeyCheck.

# Pure: the canonical Chromium extension id of a CRX (v3+) from its bytes, or $null
# when the bytes are not a v3 CRX / carry no public key. Split out of
# Test-CrxSigningKey so the derivation can be tested offline.
function Get-CrxIdFromBytes {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $bytes = $Bytes
    if ($bytes.Length -lt 12) { return $null }
    # CORRECT CRX id derivation (replaced an earlier buggy version on 2026-06-10
    # that hashed the whole CrxFileHeader -- which produced a number unrelated
    # to the canonical Chromium id and caused a false-alarm cascade during the
    # wrong-key recovery). The canonical Chromium id is:
    #
    #   SHA256( first AsymmetricKeyProof.public_key field ).Substring(0, 16)
    #   mapped from nibbles 0..15 to characters 'a'..'p'.
    #
    # We parse the protobuf header manually: scan for field 2 (sha256_with_rsa)
    # with wire_type 2 (length-delimited), descend into the AsymmetricKeyProof
    # submessage, find field 1 (public_key, wire_type 2), and hash THOSE bytes.
    $magic = -join ($bytes[0..3] | ForEach-Object { [char]$_ })
    $ver   = [System.BitConverter]::ToUInt32($bytes, 4)
    if ($magic -ne 'Cr24' -or $ver -lt 3) {
        return $null
    }
    $hdrLen  = [System.BitConverter]::ToUInt32($bytes, 8)
    $endIx   = 12 + $hdrLen
    $i       = 12
    $publicKey = $null
    while ($i -lt $endIx -and -not $publicKey) {
        # Read outer field tag (varint)
        $tag = 0; $shift = 0
        while ($i -lt $endIx) {
            $x = $bytes[$i]; $tag = $tag -bor (($x -band 0x7F) -shl $shift); $i++
            if (($x -band 0x80) -eq 0) { break }
            $shift += 7
        }
        $fieldNum = $tag -shr 3
        $wireType = $tag -band 7
        if ($fieldNum -eq 2 -and $wireType -eq 2) {
            # sha256_with_rsa AsymmetricKeyProof message; read length-delimited body
            $msgLen = 0; $shift = 0
            while ($i -lt $endIx) {
                $x = $bytes[$i]; $msgLen = $msgLen -bor (($x -band 0x7F) -shl $shift); $i++
                if (($x -band 0x80) -eq 0) { break }
                $shift += 7
            }
            $msgEnd = $i + $msgLen
            while ($i -lt $msgEnd -and -not $publicKey) {
                # Inner field tag
                $itag = 0; $shift = 0
                while ($i -lt $msgEnd) {
                    $x = $bytes[$i]; $itag = $itag -bor (($x -band 0x7F) -shl $shift); $i++
                    if (($x -band 0x80) -eq 0) { break }
                    $shift += 7
                }
                $iField = $itag -shr 3
                $iWire  = $itag -band 7
                if ($iField -eq 1 -and $iWire -eq 2) {
                    # public_key bytes
                    $keyLen = 0; $shift = 0
                    while ($i -lt $msgEnd) {
                        $x = $bytes[$i]; $keyLen = $keyLen -bor (($x -band 0x7F) -shl $shift); $i++
                        if (($x -band 0x80) -eq 0) { break }
                        $shift += 7
                    }
                    $publicKey = $bytes[$i..($i + $keyLen - 1)]
                    $i += $keyLen
                } else {
                    # Skip unknown inner field
                    if ($iWire -eq 2) {
                        $skipLen = 0; $shift = 0
                        while ($i -lt $msgEnd) {
                            $x = $bytes[$i]; $skipLen = $skipLen -bor (($x -band 0x7F) -shl $shift); $i++
                            if (($x -band 0x80) -eq 0) { break }
                            $shift += 7
                        }
                        $i += $skipLen
                    } elseif ($iWire -eq 0) {
                        while ($i -lt $msgEnd) { $x = $bytes[$i]; $i++; if (($x -band 0x80) -eq 0) { break } }
                    } else { break }
                }
            }
        } else {
            # Skip unknown outer field
            if ($wireType -eq 2) {
                $skipLen = 0; $shift = 0
                while ($i -lt $endIx) {
                    $x = $bytes[$i]; $skipLen = $skipLen -bor (($x -band 0x7F) -shl $shift); $i++
                    if (($x -band 0x80) -eq 0) { break }
                    $shift += 7
                }
                $i += $skipLen
            } elseif ($wireType -eq 0) {
                while ($i -lt $endIx) { $x = $bytes[$i]; $i++; if (($x -band 0x80) -eq 0) { break } }
            } else { break }
        }
    }
    if (-not $publicKey) {
        return $null
    }
    $hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($publicKey)
    $sb   = [System.Text.StringBuilder]::new()
    foreach ($byte in $hash[0..15]) {
        $hi = ($byte -shr 4) -band 0xF
        $lo = $byte -band 0xF
        [void]$sb.Append([char](97 + $hi))
        [void]$sb.Append([char](97 + $lo))
    }
    $derived = $sb.ToString()
    return $derived
}

function Test-CrxSigningKey {
    param(
        [string]$UpdateUrl  = $UPDATE_URL,
        [string]$ExpectedId = $EXT_ID
    )
    # Pull the codebase URL out of updates.xml so we always probe the
    # actual CRX the forcelist is pointing at (not a hardcoded URL).
    try {
        $u = Invoke-WebRequest -Uri $UpdateUrl -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
    } catch {
        Write-Warn "Could not fetch updates.xml ($UpdateUrl): $($_.Exception.Message). CRX signing key NOT verified."
        return $null
    }
    if ("$($u.Content)" -notmatch "<updatecheck\b[^>]*\bcodebase\s*=\s*['""]([^'""]+)['""]") {
        Write-Warn "Could not parse a codebase URL out of $UpdateUrl. CRX signing key NOT verified."
        return $null
    }
    $crxUrl = $Matches[1]
    $crxTmp = Join-Path $env:TEMP ("pim-activator-probe-{0}.crx" -f $ExpectedId)
    try {
        Invoke-WebRequest -Uri $crxUrl -OutFile $crxTmp -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    } catch {
        Write-Warn "Could not download the CRX from $crxUrl. CRX signing key NOT verified."
        return $null
    }
    $derived = $null
    try { $derived = Get-CrxIdFromBytes -Bytes ([System.IO.File]::ReadAllBytes($crxTmp)) } catch { $derived = $null }
    if (-not $derived) {
        Write-Warn "The file at $crxUrl is not a v3 CRX with a public key -- cannot derive its id. CRX signing key NOT verified."
        return $null
    }
    Write-Step "Verifying gh-pages CRX signing key matches the policy-registered extension id"
    Write-Host ("   CRX URL                : {0}" -f $crxUrl) -ForegroundColor Cyan
    Write-Host ("   Derived extension id   : {0}" -f $derived) -ForegroundColor Cyan
    Write-Host ("   Policy-registered id   : {0}" -f $ExpectedId) -ForegroundColor Cyan
    if ($derived -eq $ExpectedId) {
        Write-Ok "CRX signing key matches the registered extension id. Updates will install correctly."
        return $true
    } else {
        Write-Err "CRX SIGNING KEY MISMATCH -- the CRX on gh-pages is signed with a key that derives id '$derived', NOT '$ExpectedId'."
        Write-Err "Chromium will silently reject every update from this CRX. Flushing the cached binary on a box will BRICK the installed instance"
        Write-Err "(registered extension files deleted, replacement install blocked -> ERR_FILE_NOT_FOUND on icon click)."
        return $false
    }
}
# We DON'T call Test-CrxSigningKey at top level -- pack/repack mode is the
# recovery path for a wrong-key gh-pages CRX, and a top-level throw would block
# the very command that fixes the situation. It runs at the START of the flush
# section instead ("Pre-flush gate"), so it gates the destructive cache delete.

# ============================================================================
# Repack mode (optional)
# ============================================================================
if ($Repack -or $PackOnly) {

    # ---- Pre-flight: syntax-check popup.js via Node ----------------------
    # SyntaxError in popup.js silently hangs the popup ("Loading ..." forever);
    # Edge doesn't surface JS parse errors to the user. Catch them before pack
    # so we never ship a CRX that bricks the popup. Skipped if Node isn't on
    # PATH (some lock-down dev boxes); -Repack proceeds without it.
    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    if ($nodeCmd) {
        Write-Step "Pre-flight: syntax-check popup.js"
        $popupJs = Join-Path $SCRIPT_DIR 'popup.js'
        # PowerShell 5.1 doesn't support `<` input redirection (reserved).
        # Pipe via Get-Content -Raw instead.
        $output = Get-Content -LiteralPath $popupJs -Raw | & node --input-type=module --check 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Err "popup.js has a SyntaxError -- refusing to pack:"
            $output | ForEach-Object { Write-Err "  $_" }
            throw "popup.js syntax check failed. Fix the error above and re-run."
        }
        Write-Ok "popup.js parses cleanly"

        # ---- Pre-flight: undefined-constant regression gate ------------------
        # node --check is SYNTAX-only; it can't catch a CONST_CASE identifier that
        # is USED but never declared/imported -- exactly the v1.6.31-34
        # `BULK_ACTIVATE_CONFIRM_THRESHOLD_DEFAULT is not defined` ReferenceError
        # that crashed the popup boot on every machine. This static check fails
        # the pack if any such reference exists.
        $undefTest = Join-Path $SCRIPT_DIR 'tests\test-undefined-consts.js'
        if (Test-Path -LiteralPath $undefTest) {
            Write-Step "Pre-flight: undefined-constant regression gate"
            $uOut = & node $undefTest 2>&1
            if ($LASTEXITCODE -ne 0) {
                $uOut | ForEach-Object { Write-Err "  $_" }
                throw "popup.js references an undeclared/unimported constant (ReferenceError class). Fix before packing."
            }
            Write-Ok ("" + ($uOut | Select-Object -Last 1))
        }
    } else {
        Write-Warn "Node not on PATH -- skipping popup.js syntax + undefined-const checks (consider installing Node so future SyntaxErrors/ReferenceErrors get caught before pack)"
    }

    # ---- Pre-flight: source package linter (HARD gate) -------------------
    # Run the offline package validator before signing. It pins the extension
    # id (IDLOCK -- a drifted manifest "key" would brick every installed
    # instance), forbids any device-code auth path, asserts the PKCE loopback
    # sign-in is still wired, and refuses to ship a CRX with a real tenant /
    # subscription GUID baked into a shipped file (NOSECRET). This is the
    # repack/deploy gate called for in PIM S16: a drifted id or a
    # leaked GUID blocks the build BEFORE the master-key sign step runs.
    Write-Step "Pre-flight: source package linter (Test-PimActivatorPackage)"
    $validatorPath = Join-Path $SCRIPT_DIR 'Test-PimActivatorPackage.ps1'
    if (-not (Test-Path -LiteralPath $validatorPath)) {
        throw "Package validator not found at '$validatorPath' -- cannot gate the repack. Restore Test-PimActivatorPackage.ps1 before repacking."
    }
    # Dot-source for the function (the script self-detects dot-source and does
    # NOT auto-run / exit in that mode), then validate the source folder.
    . $validatorPath
    $pkg = Test-PimActivatorPackage -Path $SCRIPT_DIR -Quiet
    foreach ($f in $pkg.Findings) {
        if ($f.Ok) { Write-Ok ("[{0}] {1}" -f $f.Check, $f.Message) }
        elseif ($f.Severity -eq 'Warn') { Write-Warn ("[{0}] {1}" -f $f.Check, $f.Message) }
        else { Write-Err ("[{0}] {1}" -f $f.Check, $f.Message) }
    }
    if (-not $pkg.Ok) {
        throw "Package validator FAILED (one or more Error-severity findings above). Refusing to repack/sign. Fix the source and re-run."
    }
    Write-Ok "Package validator passed -- safe to sign"

    # ---- Version + pack source (channel-aware) -------------------------------
    # Default: increment the last (patch) component. Override with -Version.
    $manifestPath = Join-Path $SCRIPT_DIR 'manifest.json'
    if ($Channel -eq 'Test') {
        # Test NEVER mutates the committed manifest.json or released artifacts. Pack
        # a TEMP copy with a test name/key and an INDEPENDENT version line (bumped off
        # whatever updates-test.xml currently advertises; seeded from the released
        # base on the first test publish). Different id => version may equal released.
        $baseVer = (Get-Content $manifestPath -Raw | ConvertFrom-Json).version
        $testVer = $null
        try {
            $r = Invoke-WebRequest -Uri $UPDATE_URL -UseBasicParsing -TimeoutSec 10
            # Anchor on <updatecheck ... version='...'> -- NOT the XML declaration's
            # version='1.0' (that mis-match once downgraded the test channel to 1.1).
            if ($r.Content -match "updatecheck[^>]*version='([0-9.]+)'") { $testVer = $Matches[1] }
        } catch { }
        if ($Version)     { $newVer = $Version }
        elseif ($testVer)  { $p = $testVer.Split('.'); $p[-1] = ([int]$p[-1] + 1).ToString(); $newVer = $p -join '.' }
        else              { $newVer = $baseVer }
        # Never regress below the released base: Chromium refuses to downgrade, so a
        # stale/mis-parsed test version would brick the test update path. Floor it at
        # released-base+1 (this also self-heals the accidental 1.1 publish).
        try { if ([version]$newVer -lt [version]$baseVer) { $q = $baseVer.Split('.'); $q[-1] = ([int]$q[-1] + 1).ToString(); $newVer = $q -join '.' } } catch { }
        Write-Step "Test channel version: $newVer (committed manifest.json left untouched)"

        $packDir = Join-Path $env:TEMP 'pima-test-pack'
        $testCrxSrc = Join-Path $env:TEMP 'pima-test-pack.crx'
        if (Test-Path $packDir)   { Remove-Item $packDir -Recurse -Force }
        if (Test-Path $testCrxSrc) { Remove-Item $testCrxSrc -Force }
        New-Item -ItemType Directory -Path $packDir -Force | Out-Null
        Copy-Item -Path (Join-Path $SCRIPT_DIR '*') -Destination $packDir -Recurse -Force
        Get-ChildItem $packDir -Filter *.crx -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        $tm = Get-Content (Join-Path $packDir 'manifest.json') -Raw | ConvertFrom-Json
        $tm.version = $newVer
        $tm.name    = $ChannelExtName
        # Toolbar-icon hover tooltip = action.default_title (falls back to name only
        # if unset). Patch it too so the two PINNED icons are distinguishable on
        # mouseover, not just in the extensions menu.
        if ($tm.PSObject.Properties.Name -contains 'action' -and $tm.action) {
            if ($tm.action.PSObject.Properties.Name -contains 'default_title') { $tm.action.default_title = $ChannelExtName }
            else { $tm.action | Add-Member -NotePropertyName default_title -NotePropertyValue $ChannelExtName -Force }
        }
        if ($tm.PSObject.Properties.Name -contains 'key') { $tm.key = $TEST_KEY_B64 }
        else { $tm | Add-Member -NotePropertyName key -NotePropertyValue $TEST_KEY_B64 -Force }
        # 🔴 REWRITE update_url FOR THE TEST CHANNEL TOO -- added with the manifest's update_url
        # (v1.6.126). Without this the test build ships the RELEASED url, so the TEST extension
        # would poll updates.xml, whose <app appid> is the RELEASED id. An update manifest that
        # does not carry your own appid returns no update at all, so the test channel would
        # silently stop updating -- the exact failure this whole update_url change exists to fix,
        # reintroduced on the other channel.
        # $UPDATE_URL is already channel-aware (set to updates-test.xml above), so this stays
        # correct if either URL ever moves.
        if ($tm.PSObject.Properties.Name -contains 'update_url') { $tm.update_url = $UPDATE_URL }
        else { $tm | Add-Member -NotePropertyName update_url -NotePropertyValue $UPDATE_URL -Force }
        ($tm | ConvertTo-Json -Depth 20) | Set-Content (Join-Path $packDir 'manifest.json') -Encoding UTF8
    } else {
        $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
        $oldVer = $manifest.version
        if ($Version) {
            Write-Step "Pinning manifest.json version to $Version (overriding auto-bump)"
            $newVer = $Version
        } else {
            Write-Step "Bumping manifest.json patch version"
            $parts = $oldVer.Split('.')
            $parts[-1] = ([int]$parts[-1] + 1).ToString()
            $newVer = $parts -join '.'
        }
        $manifest.version = $newVer
        ($manifest | ConvertTo-Json -Depth 20) | Set-Content $manifestPath -Encoding UTF8
        Write-Ok "Bumped: $oldVer -> $newVer"
        $packDir = $SCRIPT_DIR
    }

    # ---- Repack CRX ---------------------------------------------------------
    Write-Step "Repacking CRX"
    if ($ChannelKvKeyId) {
    # DATA-PIM-008 (b): the channel's signing key is a NON-EXPORTABLE Key Vault key -- PIM's own CRX3 packer
    # (tools\setup\_PimCrx3.ps1) signs through Key Vault; no .pem is read, msedge is not started. The pre-pack guard is the
    # Key Vault key's own extension id (refused BEFORE signing when it is not $EXT_ID); the post-pack guard below runs as ever.
        $crxOutput = "$packDir.crx"
        if (Test-Path $crxOutput) { Remove-Item $crxOutput -Force }
        Write-Step "Pre-pack guard + pack through Key Vault ($ChannelKvKeyId)"
        $kvPack = New-PimCrx3FromDirectory -SourceDir $packDir -OutFile $crxOutput -KeyId $ChannelKvKeyId -ExpectedExtensionId $EXT_ID
        Write-Ok ("CRX packed through Key Vault: {0} bytes, extension id {1} ({2})" -f $kvPack.size, $kvPack.extensionId, $crxOutput)
    } else {
    # No Key Vault key id for this channel yet: the older path (msedge with the .pem) until activator-key-import.ps1 has run.
    $edgeExe = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    if (-not (Test-Path $edgeExe)) {
        $edgeExe = 'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
    }
    if (-not (Test-Path $edgeExe)) { throw "msedge.exe not found" }

    $keyPath = $ChannelKeyPath
    if (-not (Test-Path $keyPath)) { throw "signing key missing: $keyPath" }

    # PRE-PACK GUARD (added 2026-06-10 after the wrong-key CRX bricked
    # the update path for the whole fleet). Best-effort: tries ImportFromPem
    # (.NET Core 3.0+ / PS 7+ only). On PS 5.1 ImportFromPem is missing and
    # we fall back to a POST-pack guard on the produced CRX bytes (which
    # uses only basic byte operations and works on every PS version).
    # Either way the script REFUSES to publish a CRX whose canonical id
    # doesn't match the policy-registered EXT_ID.
    Write-Step "Pre-pack guard: verifying local signing key derives the correct extension id"
    $derivedFromLocalKey = $null
    $preCheckRan = $false
    try {
        $pem = [System.IO.File]::ReadAllText($keyPath)
        $rsa = [System.Security.Cryptography.RSA]::Create()
        # ImportFromPem is .NET Core 3.0+ / PS 7+ only; will throw on PS 5.1.
        $rsa.ImportFromPem($pem) | Out-Null
        $pubDer = $rsa.ExportSubjectPublicKeyInfo()
        $hash   = [System.Security.Cryptography.SHA256]::Create().ComputeHash($pubDer)
        $sb     = [System.Text.StringBuilder]::new()
        foreach ($byte in $hash[0..15]) {
            $hi = ($byte -shr 4) -band 0xF
            $lo = $byte -band 0xF
            [void]$sb.Append([char](97 + $hi))
            [void]$sb.Append([char](97 + $lo))
        }
        $derivedFromLocalKey = $sb.ToString()
        $preCheckRan = $true
    } catch {
        # Most common cause on PS 5.1: ImportFromPem missing. The post-pack
        # guard below catches the same wrong-key case from the produced CRX
        # bytes, so we don't refuse to pack here -- we just warn.
        Write-Warn "Skipping PEM-based pre-pack check ($($_.Exception.Message.Split([Environment]::NewLine)[0])). Will validate produced CRX bytes after pack instead."
    }
    if ($preCheckRan) {
        Write-Host ("   Key path                : {0}" -f $keyPath) -ForegroundColor Cyan
        Write-Host ("   Derived extension id    : {0}" -f $derivedFromLocalKey) -ForegroundColor Cyan
        Write-Host ("   Policy-registered id    : {0}" -f $EXT_ID) -ForegroundColor Cyan
        if ($derivedFromLocalKey -ne $EXT_ID) {
            Write-Err "WRONG SIGNING KEY -- this key produces id '$derivedFromLocalKey', NOT the $Channel id '$EXT_ID'."
            Write-Err "Packing with this key and pushing to gh-pages would brick this channel's update path"
            Write-Err "(every installed instance is registered against '$EXT_ID' and would silently reject a CRX with any other id)."
            throw "Pack aborted. The signing key at '$keyPath' is not the $Channel signing key. Recover the correct '$EXT_ID' key before re-running -Repack or -PackOnly."
        }
        Write-Ok "Local signing key matches the policy-registered extension id. Safe to pack."
    }

    # v1.2.0+: no config.js / config.template.js swap. The extension no
    # longer has a baked-in config -- the in-popup onboarding wizard is the
    # only source of tenant id / client id (per browser profile).

    # msedge cannot pack while a running instance holds the source dir.
    # BUG-221: this used to be a bare `Stop-Process -Force` on every msedge with NO
    # Local State backup -- the exact kill-mid-write that reset the profile picker in
    # the 2026-06-10 / 2026-06-22 incidents (the flush path below has had a backup +
    # graceful close since then; the repack path never got it). Now: back up Local
    # State FIRST (refuse to continue without one), close gracefully, force-kill only
    # stragglers, and restore the backup if Local State regressed.
    $edgeUserDataRoot = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
    $edgeLsBackup = $null
    if (Get-Process msedge -ErrorAction SilentlyContinue) {
        $edgeLsBackup = Save-PimaLocalStateBackup -UserDataRoot $edgeUserDataRoot -Label 'Edge (pre-pack)'
        Close-PimaBrowserGracefully -ExeName 'msedge' -Label 'Edge (pre-pack)'
    }
    Start-Sleep -Seconds 2

    $crxOutput = "$packDir.crx"
    if (Test-Path $crxOutput) { Remove-Item $crxOutput -Force }

    $packArgs = @("--pack-extension=$packDir", "--pack-extension-key=$keyPath")
    Start-Process -FilePath $edgeExe -ArgumentList $packArgs -NoNewWindow -Wait | Out-Null
    Start-Sleep -Seconds 2

    if (-not (Test-Path $crxOutput)) {
        throw "msedge.exe --pack-extension did not produce $crxOutput"
    }
    $crxSize = (Get-Item $crxOutput).Length
    Write-Ok "CRX packed: $crxSize bytes ($crxOutput)"
    # The packer ran headless against the user's Edge install; if Local State came
    # back with fewer profiles than the pre-pack backup, put the backup back now,
    # while Edge is still closed (BUG-221).
    if ($edgeLsBackup) { Restore-PimaLocalStateIfRegressed -UserDataRoot $edgeUserDataRoot -Backup $edgeLsBackup -ExeName 'msedge' -Label 'Edge (post-pack)' }
    }   # end: the older msedge + .pem path

    # Sanity-check CRX magic
    $magic = -join ([System.IO.File]::ReadAllBytes($crxOutput) | Select-Object -First 4 | ForEach-Object { [char]$_ })
    if ($magic -ne 'Cr24') { throw "CRX magic header invalid - got '$magic'" }

    # POST-PACK GUARD (PS-version-agnostic): derive the canonical Chromium
    # extension id directly from the freshly-packed CRX file's protobuf header
    # and compare to EXT_ID. Catches the wrong-signing-key case even when the
    # PEM-based pre-pack guard above was skipped (e.g. on PS 5.1 where
    # ImportFromPem is unavailable). Uses only basic byte ops -- works on
    # every PowerShell version. If derived id doesn't match, the local CRX
    # is deleted before any push step can run.
    Write-Step "Post-pack guard: deriving canonical extension id from produced CRX"
    $crxBytes = [System.IO.File]::ReadAllBytes($crxOutput)
    if ([System.BitConverter]::ToUInt32($crxBytes, 4) -lt 3) {
        throw "Post-pack guard: produced CRX is not v3 (or higher) -- cannot derive id. Aborting."
    }
    $hdrLen = [System.BitConverter]::ToUInt32($crxBytes, 8)
    $endIx  = 12 + $hdrLen
    $i      = 12
    $publicKey = $null
    while ($i -lt $endIx -and -not $publicKey) {
        $tag = 0; $shift = 0
        while ($i -lt $endIx) {
            $x = $crxBytes[$i]; $tag = $tag -bor (($x -band 0x7F) -shl $shift); $i++
            if (($x -band 0x80) -eq 0) { break }
            $shift += 7
        }
        $fieldNum = $tag -shr 3; $wireType = $tag -band 7
        if ($fieldNum -eq 2 -and $wireType -eq 2) {
            $msgLen = 0; $shift = 0
            while ($i -lt $endIx) {
                $x = $crxBytes[$i]; $msgLen = $msgLen -bor (($x -band 0x7F) -shl $shift); $i++
                if (($x -band 0x80) -eq 0) { break }
                $shift += 7
            }
            $msgEnd = $i + $msgLen
            while ($i -lt $msgEnd -and -not $publicKey) {
                $itag = 0; $shift = 0
                while ($i -lt $msgEnd) {
                    $x = $crxBytes[$i]; $itag = $itag -bor (($x -band 0x7F) -shl $shift); $i++
                    if (($x -band 0x80) -eq 0) { break }
                    $shift += 7
                }
                $iField = $itag -shr 3; $iWire = $itag -band 7
                if ($iField -eq 1 -and $iWire -eq 2) {
                    $keyLen = 0; $shift = 0
                    while ($i -lt $msgEnd) {
                        $x = $crxBytes[$i]; $keyLen = $keyLen -bor (($x -band 0x7F) -shl $shift); $i++
                        if (($x -band 0x80) -eq 0) { break }
                        $shift += 7
                    }
                    $publicKey = $crxBytes[$i..($i + $keyLen - 1)]
                    $i += $keyLen
                } else {
                    if ($iWire -eq 2) {
                        $skipLen = 0; $shift = 0
                        while ($i -lt $msgEnd) {
                            $x = $crxBytes[$i]; $skipLen = $skipLen -bor (($x -band 0x7F) -shl $shift); $i++
                            if (($x -band 0x80) -eq 0) { break }
                            $shift += 7
                        }
                        $i += $skipLen
                    } elseif ($iWire -eq 0) {
                        while ($i -lt $msgEnd) { $x = $crxBytes[$i]; $i++; if (($x -band 0x80) -eq 0) { break } }
                    } else { break }
                }
            }
        } else {
            if ($wireType -eq 2) {
                $skipLen = 0; $shift = 0
                while ($i -lt $endIx) {
                    $x = $crxBytes[$i]; $skipLen = $skipLen -bor (($x -band 0x7F) -shl $shift); $i++
                    if (($x -band 0x80) -eq 0) { break }
                    $shift += 7
                }
                $i += $skipLen
            } elseif ($wireType -eq 0) {
                while ($i -lt $endIx) { $x = $crxBytes[$i]; $i++; if (($x -band 0x80) -eq 0) { break } }
            } else { break }
        }
    }
    if (-not $publicKey) {
        Remove-Item $crxOutput -Force -ErrorAction SilentlyContinue
        throw "Post-pack guard: could not extract public_key from produced CRX header. Deleted CRX and aborting."
    }
    $hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($publicKey)
    $sb   = [System.Text.StringBuilder]::new()
    foreach ($byte in $hash[0..15]) {
        $hi = ($byte -shr 4) -band 0xF
        $lo = $byte -band 0xF
        [void]$sb.Append([char](97 + $hi))
        [void]$sb.Append([char](97 + $lo))
    }
    $derivedFromCrx = $sb.ToString()
    Write-Host ("   CRX path                : {0}" -f $crxOutput) -ForegroundColor Cyan
    Write-Host ("   Derived extension id    : {0}" -f $derivedFromCrx) -ForegroundColor Cyan
    Write-Host ("   Policy-registered id    : {0}" -f $EXT_ID) -ForegroundColor Cyan
    if ($derivedFromCrx -ne $EXT_ID) {
        Remove-Item $crxOutput -Force -ErrorAction SilentlyContinue
        throw "Post-pack guard: produced CRX has id '$derivedFromCrx', NOT '$EXT_ID'. Pushing this CRX to gh-pages would brick every installed instance. Local CRX deleted; nothing was pushed."
    }
    Write-Ok "Produced CRX validates against policy-registered extension id. Safe to publish."

    # ---- Publish to gh-pages -------------------------------------------------
    Write-Step "Publishing CRX + updates.xml to gh-pages"
    $repoUrl = 'https://github.com/KnudsenMorten/PIM4EntraPS.git'

    # 2026-06-10 (v2.4.105): git writes informational output ('Cloning into...',
    # 'From <repo>', 'Updating...') to stderr even on success. The previous
    # '2>&1 | Out-Null' pipeline captured those as PowerShell error records,
    # which the script-wide $ErrorActionPreference = 'Stop' then treated as
    # terminating errors -- silently aborting the publish step on a clean
    # 'reference already exists' (which is actually a status message, not a
    # failure). Switched to '2>$null' so git's stderr is discarded by the
    # OS, never enters PowerShell's error stream, and only a non-zero
    # $LASTEXITCODE counts as a real failure.
    # Native git wrapper. Under $ErrorActionPreference='Stop' (script-wide),
    # PS 5.1 turns ANY stderr line from a native command WITH a 2> redirect
    # into a terminating NativeCommandError -- a harmless 'LF will be replaced
    # by CRLF' warning from `git add` killed the publish mid-way on 2026-06-11
    # (CRX staged but never committed/pushed). Run git with EAP=Continue and
    # judge success by exit code only.
    function Invoke-GitQuiet {
        param([Parameter(Mandatory)][string[]]$GitArgs)
        $eap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { & git @GitArgs 2>&1 | Out-Null } finally { $ErrorActionPreference = $eap }
        return $LASTEXITCODE
    }

    if (-not (Test-Path (Join-Path $GhPagesDir '.git'))) {
        Write-Ok "Cloning gh-pages into $GhPagesDir (one-time)"
        if (Test-Path $GhPagesDir) { Remove-Item $GhPagesDir -Recurse -Force }
        New-Item -ItemType Directory -Path $GhPagesDir -Force | Out-Null
        $rc = Invoke-GitQuiet @('clone','--branch','gh-pages','--depth','1',$repoUrl,$GhPagesDir)
        if ($rc -ne 0) { throw "git clone of gh-pages failed (exit $rc). Run manually to see the error." }
    } else {
        Write-Ok "Refreshing existing gh-pages clone"
        Push-Location $GhPagesDir
        try {
            # 'reference already exists' on pull is a transient quirk of shallow
            # clones; ignore non-zero exit on pull and let the subsequent add /
            # commit / push surface any real problem.
            [void](Invoke-GitQuiet @('fetch','--quiet','origin','gh-pages'))
            [void](Invoke-GitQuiet @('reset','--hard','origin/gh-pages'))
        } finally { Pop-Location }
    }

    Copy-Item $crxOutput (Join-Path $GhPagesDir $ChannelCrxName) -Force

    $updatesXml = @"
<?xml version='1.0' encoding='UTF-8'?>
<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>
  <app appid='$EXT_ID'>
    <updatecheck codebase='$PAGES_BASE/$ChannelCrxName' version='$newVer' />
  </app>
</gupdate>
"@
    Set-Content (Join-Path $GhPagesDir $ChannelXmlName) -Value $updatesXml -Encoding UTF8 -NoNewline

    Push-Location $GhPagesDir
    try {
        $rc = Invoke-GitQuiet @('add',$ChannelCrxName,$ChannelXmlName)
        if ($rc -ne 0) { throw "git add in gh-pages clone failed (exit $rc)." }
        $rc = Invoke-GitQuiet @('-c','user.email=noreply@invardia.com','-c','user.name=PIM Activator release','commit','-m',"PIM Activator ($Channel) v$newVer")
        if ($rc -ne 0) { Write-Warn "git commit reported non-zero exit. Continuing to push (may be no-op if nothing changed)." }
        $rc = Invoke-GitQuiet @('push','origin','gh-pages')
        if ($rc -ne 0) { throw "git push to gh-pages failed (exit $rc). Run 'git push origin gh-pages' inside $GhPagesDir to see the error." }
    } finally { Pop-Location }
    Write-Ok "v$newVer published to $PAGES_BASE/$ChannelXmlName  (channel: $Channel, id: $EXT_ID)"

    # Test: tidy the temp pack dir + crx so nothing test-flavoured lingers next to
    # the released source. (Released packs in place; nothing to clean here.)
    if ($Channel -eq 'Test') {
        if (Test-Path $packDir)  { Remove-Item $packDir -Recurse -Force -ErrorAction SilentlyContinue }
        if (Test-Path $crxOutput){ Remove-Item $crxOutput -Force -ErrorAction SilentlyContinue }
        Write-Step "TEST install: add to your internal-env Intune/GPO ExtensionInstallForcelist (NOT the fleet):"
        Write-Host ("     {0};{1}/{2}" -f $EXT_ID, $PAGES_BASE, $ChannelXmlName) -ForegroundColor White
        Write-Host  "   The fleet keeps the released id;updates.xml entry -- the two channels coexist." -ForegroundColor Cyan
    }

    if ($PackOnly) {
        Write-Step "PackOnly mode - skipping local browser flush"
        Write-Ok  "Done. To pull on this machine later: run this script without -PackOnly."
        return
    }
}

# ============================================================================
# Local browser flush
# ============================================================================

# 2026-06-10: $browsers entries now carry BOTH UserDataRoot (one level up;
# holds Local State + all profile folders) AND UserData (= Default profile,
# for backward compat with the destructive opt-in paths that still target a
# single profile). All non-opt-in flush operations are now applied across
# EVERY profile folder under UserDataRoot, not just Default -- the 25+ Chrome
# profile case revealed the previous Default-only behaviour was misleading.
$browsers = switch ($Browser) {
    'Edge'   { @(@{Name='Edge';   ExeName='msedge'; UserDataRoot="$env:LOCALAPPDATA\Microsoft\Edge\User Data"; UserData="$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default"}) }
    'Chrome' { @(@{Name='Chrome'; ExeName='chrome'; UserDataRoot="$env:LOCALAPPDATA\Google\Chrome\User Data"; UserData="$env:LOCALAPPDATA\Google\Chrome\User Data\Default"}) }
    'Both'   { @(
        @{Name='Edge';   ExeName='msedge'; UserDataRoot="$env:LOCALAPPDATA\Microsoft\Edge\User Data"; UserData="$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default"},
        @{Name='Chrome'; ExeName='chrome'; UserDataRoot="$env:LOCALAPPDATA\Google\Chrome\User Data"; UserData="$env:LOCALAPPDATA\Google\Chrome\User Data\Default"}
    ) }
}

# Helper: enumerate every profile folder for a browser (Default + Profile N).
function Get-BrowserProfiles($userDataRoot) {
    if (-not (Test-Path -LiteralPath $userDataRoot)) { return @() }
    Get-ChildItem -LiteralPath $userDataRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(Default|Profile \d+)$' }
}

# ============================================================================
# Pre-flush gate: the live CRX must carry the RIGHT signing key (BUG-221)
# ============================================================================
# Runs BEFORE any browser is closed or any cached binary evicted. Evicting the
# cached binary while gh-pages serves a CRX signed with another key leaves the
# installed extension with no files and no installable replacement (the
# 2026-06-10 fleet brick). Each flushed id is checked against ITS OWN feed.
Write-Step "Pre-flush gate: verifying the published CRX signing key for each flushed extension id"
$crxGateFailures = New-Object System.Collections.Generic.List[string]
foreach ($extId in $FlushIds) {
    $feed = if ($Channel -eq 'Test' -or $extId -ne $TEST_EXT_ID) { $UPDATE_URL } else { "$PAGES_BASE/updates-test.xml" }
    $verdict = Test-CrxSigningKey -UpdateUrl $feed -ExpectedId $extId
    if ($verdict -eq $true) { continue }
    if ($verdict -eq $false) { $crxGateFailures.Add("$extId -- the CRX behind $feed is signed with a DIFFERENT key"); continue }
    if ($SkipCrxKeyCheck) { Write-Warn "$extId -- signing key NOT verified; continuing because -SkipCrxKeyCheck was passed." ; continue }
    $crxGateFailures.Add("$extId -- the signing key behind $feed could NOT be verified (pass -SkipCrxKeyCheck only if you know the published CRX is right)")
}
if ($crxGateFailures.Count -gt 0) {
    foreach ($f in $crxGateFailures) { Write-Err $f }
    throw "Flush aborted BEFORE touching any browser: evicting the cached extension without a verified, matching CRX can brick the installed instance. Fix the published CRX (re-run with -Repack using the correct key) and re-run."
}

Write-Step "Closing browser processes (graceful first, force-kill only stragglers)"
# 2026-06-10 root-cause analysis of the Local State reset:
# Chrome rewrites Local State (the profile registry) constantly --
# every profile switch, every new tab in another profile, every
# extension state update, plus a periodic flush. A bare
# `Stop-Process -Force` can land mid-write, leaving Local State
# truncated. On next launch Chromium falls back to its documented
# "Local State unparseable -> regenerate with single Default entry"
# recovery path -- exactly the symptom we saw (59 Profile NN\ folders
# on disk, picker shows only Default).
#
# Fix: ask main windows to close politely first (CloseMainWindow ->
# WM_CLOSE), wait up to 10s for the whole browser tree to exit so
# Local State + all per-profile Preferences flush, THEN force-kill
# any straggler renderers / GPU / utility processes that ignored
# the close request. End result: same "no Chrome running" outcome
# as before, without the in-flight-write corruption window.
foreach ($b in $browsers) {
    $procs = @(Get-Process $b.ExeName -ErrorAction SilentlyContinue)
    if (-not $procs) { Write-Warn "$($b.Name): not running"; continue }
    $initialPids = @($procs | ForEach-Object { $_.Id })
    $initialCount = $initialPids.Count
    # Step 1: WM_CLOSE every main window we can find (only the browser
    # process has a main window; renderers / GPU / utility procs don't).
    foreach ($p in $procs) {
        try { if ($p.MainWindowHandle -ne 0) { [void]$p.CloseMainWindow() } } catch {}
    }
    # Step 2: poll-wait up to 10s for the ORIGINAL processes to exit.
    # New child processes can spawn during the wait (renderers for
    # background pages, etc.), so we explicitly track the initial PID set
    # -- not the total proc count -- to know whether the graceful close
    # finished its job.
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $stillFromInitial = @(Get-Process -Id $initialPids -ErrorAction SilentlyContinue)
        if ($stillFromInitial.Count -eq 0) { break }
        Start-Sleep -Milliseconds 300
    }
    $stillFromInitial = @(Get-Process -Id $initialPids -ErrorAction SilentlyContinue)
    $gracefullyClosed = $initialCount - $stillFromInitial.Count

    # Step 3: kill anything still running (both original stragglers and
    # any newly-spawned procs). These are renderers / GPU / utility --
    # they don't touch Local State, so force-kill is safe.
    $allStillRunning = @(Get-Process $b.ExeName -ErrorAction SilentlyContinue)
    if ($allStillRunning) {
        $allStillRunning | Stop-Process -Force -ErrorAction SilentlyContinue
        Write-Ok ("$($b.Name): graceful-closed $gracefullyClosed of $initialCount original (renderers exit when parent dies); force-killed $($allStillRunning.Count) remaining proc(s)")
    } else {
        Write-Ok "$($b.Name): graceful-closed all $initialCount process(es), nothing left to kill"
    }
}
# Extra settle time so the OS finishes the per-process file-handle release
# before we start deleting extension folders.
Start-Sleep -Seconds 3

# ============================================================================
# DEFENSE-IN-DEPTH: ALWAYS back up Local State (the profile registry) before
# touching anything else.
# ============================================================================
# 2026-06-10 incident: Local State (the JSON file at
# <UserData>\..\Local State -- one level ABOVE \Default) got reset to a
# near-empty form during a flush run, causing Chrome to forget all 59
# profiles even though every Profile NN\ folder was still on disk. The
# script itself doesn't write to Local State, but the surrounding
# Chromium machinery does (auto-recovery if Preferences is unparseable,
# extension state changes triggering rewrites, etc.). The exact trigger
# wasn't reproducible, so we add an unconditional safety net here:
# timestamped copy of Local State for both browsers BEFORE we touch
# anything destructive. Restore in seconds if the picker comes back
# empty after relaunch.
Write-Step "Backing up Local State (profile registry) -- defense-in-depth"
# Track the backup path + profile count per browser so the pre-relaunch guard
# below can detect a regressed Local State and restore it BEFORE Chromium gets
# the chance to persist a single-Default regeneration.
$lsBackups = @{}
foreach ($b in $browsers) {
    $localState   = Join-Path $b.UserDataRoot 'Local State'
    if (Test-Path -LiteralPath $localState) {
        $stamp  = (Get-Date).ToString('yyyyMMddHHmmss')
        $backup = "$localState.bak.$stamp"
        try {
            Copy-Item -LiteralPath $localState -Destination $backup -Force -ErrorAction Stop
            # Count profiles in the backup so we have a known-good baseline.
            $profCount = 0
            try { $profCount = @(((Get-Content -LiteralPath $backup -Raw -ErrorAction Stop) | ConvertFrom-Json).profile.info_cache.PSObject.Properties).Count } catch { $profCount = 0 }
            $lsBackups[$b.Name] = @{ Path = $backup; Count = $profCount }
            Write-Ok "$($b.Name): Local State backed up to Local State.bak.$stamp ($((Get-Item $localState).Length) bytes, $profCount profile(s))"
        } catch {
            Write-Err "$($b.Name): could NOT back up Local State: $($_.Exception.Message)"
            throw "Aborting -- refusing to proceed without a Local State backup. Fix the error above and rerun."
        }
    } else {
        Write-Warn "$($b.Name): no Local State file at $localState (fresh install?)"
    }
}

# Pure brace-counting JSON property removal. Same shape as
# intune-remediation\Remediate-PimActivator.ps1 (the RepairStuck repair) -- no PS 5.1
# ConvertTo-Json round-trip, so the 2026-06-09 profile-corruption footgun
# cannot fire. Removes every JSON occurrence of "<EXT_ID>": ... (object,
# array, string, or scalar value) plus swallows one comma so the result
# stays valid JSON. Returns the count of entries removed.
function Remove-JsonExtensionEntry {
    param([Parameter(Mandatory)][string]$Path, [string]$ExtId = $EXT_ID)
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $text = [System.IO.File]::ReadAllText($Path, $utf8)
    $orig = $text
    $removed = 0
    $key = '"' + $ExtId + '":'
    while ($true) {
        $s = $text.IndexOf($key)
        if ($s -lt 0) { break }
        $vs = $s + $key.Length
        while ($vs -lt $text.Length -and [char]::IsWhiteSpace($text[$vs])) { $vs++ }
        if ($vs -ge $text.Length) { break }
        $ch = $text[$vs]
        $endIdx = -1
        if ($ch -eq '{' -or $ch -eq '[') {
            $open  = $ch; $close = if ($open -eq '{') { '}' } else { ']' }
            $depth = 1; $i = $vs + 1
            while ($depth -gt 0 -and $i -lt $text.Length) {
                $c = $text[$i]
                if ($c -eq '"') { $i++; while ($i -lt $text.Length -and $text[$i] -ne '"') { if ($text[$i] -eq '\') { $i++ }; $i++ } }
                elseif ($c -eq $open) { $depth++ } elseif ($c -eq $close) { $depth-- }
                $i++
            }
            $endIdx = $i
        } elseif ($ch -eq '"') {
            $i = $vs + 1
            while ($i -lt $text.Length -and $text[$i] -ne '"') { if ($text[$i] -eq '\') { $i++ }; $i++ }
            $endIdx = $i + 1
        } else {
            $i = $vs; while ($i -lt $text.Length -and $text[$i] -notin @(',','}',']')) { $i++ }
            $endIdx = $i
        }
        if ($endIdx -lt 0) { break }
        $cs = $s; $ce = $endIdx
        $j = $cs - 1; while ($j -ge 0 -and [char]::IsWhiteSpace($text[$j])) { $j-- }
        if ($j -ge 0 -and $text[$j] -eq ',') { $cs = $j }
        else {
            $k = $ce; while ($k -lt $text.Length -and [char]::IsWhiteSpace($text[$k])) { $k++ }
            if ($k -lt $text.Length -and $text[$k] -eq ',') { $ce = $k + 1 }
        }
        $text = $text.Substring(0, $cs) + $text.Substring($ce)
        $removed++
    }
    if ($removed -gt 0 -and $text -ne $orig) {
        $stamp = (Get-Date).ToString('yyyyMMddHHmmss')
        Copy-Item -LiteralPath $Path -Destination "$Path.bak.$stamp" -Force
        [System.IO.File]::WriteAllText($Path, $text, $utf8)
    }
    return $removed
}

# Is THIS extension's registration in the given (Secure )Preferences file in a
# corrupted/disabled state? Only those need scrubbing (a corrupted registration
# with disable_reasons=1024 DISABLE_CORRUPTED, or state!=1, makes Chromium refuse
# the forcelist reinstall). A HEALTHY registration is left alone so the reinstall
# preserves chrome.storage.local (cached refresh token + account) -- scrubbing it
# logs the user out. Returns $false when the extension isn't registered at all
# (nothing to heal; forcelist will install it cleanly).
function Test-JsonExtensionCorrupted {
    param([Parameter(Mandatory)][string]$Path, [string]$ExtId = $EXT_ID)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $text = [System.IO.File]::ReadAllText($Path, $utf8)
    $key  = '"' + $ExtId + '":'
    $s = $text.IndexOf($key)
    if ($s -lt 0) { return $false }
    $vs = $s + $key.Length
    while ($vs -lt $text.Length -and [char]::IsWhiteSpace($text[$vs])) { $vs++ }
    if ($vs -ge $text.Length -or $text[$vs] -ne '{') { return $false }
    $depth = 1; $i = $vs + 1
    while ($depth -gt 0 -and $i -lt $text.Length) {
        $c = $text[$i]
        if ($c -eq '"') { $i++; while ($i -lt $text.Length -and $text[$i] -ne '"') { if ($text[$i] -eq '\') { $i++ }; $i++ } }
        elseif ($c -eq '{') { $depth++ } elseif ($c -eq '}') { $depth-- }
        $i++
    }
    $obj = $text.Substring($vs, [Math]::Min($i, $text.Length) - $vs)
    # Corrupted/disabled markers that block forcelist reinstall.
    if ($obj -match '"disable_reasons"') { return $true }
    if ($obj -match '"state"\s*:\s*0')   { return $true }
    return $false
}

Write-Step "Deleting cached extension binaries + stale Secure Preferences registration (across ALL profiles)"
foreach ($b in $browsers) {
    $profiles = @(Get-BrowserProfiles $b.UserDataRoot)
    if (-not $profiles) { Write-Warn "$($b.Name): no profile folders found under $($b.UserDataRoot)"; continue }
    $hit = 0; $miss = 0; $prefsCleared = 0
    foreach ($profile in $profiles) {
        foreach ($extId in $FlushIds) {
            $path = Join-Path $profile.FullName "Extensions\$extId"
            if (Test-Path -LiteralPath $path) {
                try {
                    Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
                    Write-Ok "$($b.Name) [$($profile.Name)]: removed cached extension ($extId)"
                    $hit++
                } catch {
                    Write-Err "$($b.Name) [$($profile.Name)]: failed ($extId) - $($_.Exception.Message)"
                }
            } else {
                $miss++
            }
        }
        # 2026-06-10 (v2.4.103): scrub stale Preferences + Secure Preferences
        # registrations for profiles stuck with disable_reasons=1024
        # DISABLE_CORRUPTED (Chrome self-removed the binary but kept the
        # corrupted registration, refusing the forcelist reinstall).
        #
        # 2026-06-17: made CONDITIONAL. The unconditional scrub removed the
        # registration on EVERY run -- including HEALTHY ones -- which made
        # Chromium treat the extension as uninstalled->fresh-installed and WIPE
        # its chrome.storage.local (cached refresh token + signed-in account),
        # logging the user out and forcing a full password re-auth after every
        # routine update. Now we scrub a file's entry only when it is actually
        # corrupted/disabled (Test-JsonExtensionCorrupted) -- the case it was
        # meant to heal -- so a healthy reinstall keeps the user signed in.
        # -ScrubRegistration forces the old unconditional behaviour for a stuck
        # profile. Pure string surgery, no JSON round-trip, .bak before rewrite.
        $n = 0
        foreach ($pf in @('Preferences','Secure Preferences')) {
            $pfPath = Join-Path $profile.FullName $pf
            foreach ($extId in $FlushIds) {
                if ($ScrubRegistration -or (Test-JsonExtensionCorrupted -Path $pfPath -ExtId $extId)) {
                    $n += (Remove-JsonExtensionEntry -Path $pfPath -ExtId $extId)
                }
            }
        }
        if ($n -gt 0) {
            Write-Ok "$($b.Name) [$($profile.Name)]: cleared $n corrupted/forced registration entries from (Secure )Preferences (healthy registrations left intact -- sign-in preserved)"
            $prefsCleared += $n
        }
    }
    Write-Ok "$($b.Name): scanned $($profiles.Count) profile(s) -- removed cache from $hit, none present in $miss, registration entries scrubbed: $prefsCleared"
}

# ============================================================================
# Preferences / Secure Preferences JSON rewrite
# ============================================================================
# DESTRUCTIVE -- opt-in only (-DangerouslyPatchPreferences).
#
# 2026-06-09 incident: this block ran by default in every "flush" run.
# PowerShell 5.1's `ConvertTo-Json -Depth 100 -Compress` round-trip is
# unreliable for the Edge/Chrome Preferences shape (Unicode, deeply
# nested objects, integer/number type drift). The corruption produced a
# file Edge/Chrome could not parse on next launch -- Chromium then
# silently RESETS the entire profile to defaults, losing bookmarks,
# history, saved tabs, signed-in accounts, etc.
#
# The original purpose was solving a v0.4.x dev-loop quirk where Secure
# Preferences cached a path to a deleted extension version folder. The
# extension-binary cleanup at line ~234 already covers that path.
# Preferences rewrite is no longer needed for the normal flush.
#
# Pass -DangerouslyPatchPreferences ONLY when you specifically need to
# scrub the extensions.settings.<id> + protection.macs.extensions.* keys
# (the dev-iteration use case) AND you have backups of the profile.
if ($DangerouslyPatchPreferences) {
    Write-Warn "DangerouslyPatchPreferences set -- writing Preferences JSON. Profile data can be lost if the JSON round-trip drops content."
    Write-Step "Patching Preferences JSON (settings + HMACs + pin/toolbar)"
    foreach ($b in $browsers) {
        foreach ($name in 'Preferences','Secure Preferences') {
            $prefPath = Join-Path $b.UserData $name
            if (-not (Test-Path $prefPath)) { continue }
            # Belt-and-braces: timestamped backup of the raw bytes BEFORE we
            # touch the file. If our rewrite corrupts it, the operator can
            # restore from the .bak.<ts> sidecar.
            try {
                $stamp = (Get-Date).ToString('yyyyMMddHHmmss')
                Copy-Item -LiteralPath $prefPath -Destination "$prefPath.bak.$stamp" -Force -ErrorAction Stop
                Write-Ok "$($b.Name) $name : backup saved as $name.bak.$stamp"
            } catch {
                Write-Err "$($b.Name) $name : could NOT create backup -- aborting rewrite to be safe. $($_.Exception.Message)"
                continue
            }
            try {
                $json = Get-Content -LiteralPath $prefPath -Raw -Encoding UTF8 | ConvertFrom-Json
                $touched = $false
                if ($json.extensions -and $json.extensions.settings -and $json.extensions.settings.$EXT_ID) {
                    $json.extensions.settings.PSObject.Properties.Remove($EXT_ID)
                    $touched = $true
                }
                if ($json.protection -and $json.protection.macs -and $json.protection.macs.extensions -and $json.protection.macs.extensions.settings -and $json.protection.macs.extensions.settings.$EXT_ID) {
                    $json.protection.macs.extensions.settings.PSObject.Properties.Remove($EXT_ID)
                    $touched = $true
                }
                if ($json.extensions -and $json.extensions.pinned_extensions -and ($json.extensions.pinned_extensions -contains $EXT_ID)) {
                    $json.extensions.pinned_extensions = @($json.extensions.pinned_extensions | Where-Object { $_ -ne $EXT_ID })
                    $touched = $true
                }
                if ($json.extensions -and $json.extensions.toolbar -and ($json.extensions.toolbar -contains $EXT_ID)) {
                    $json.extensions.toolbar = @($json.extensions.toolbar | Where-Object { $_ -ne $EXT_ID })
                    $touched = $true
                }
                if ($touched) {
                    ($json | ConvertTo-Json -Depth 100 -Compress) | Set-Content -LiteralPath $prefPath -Encoding UTF8 -NoNewline
                    Write-Ok "$($b.Name) $name : scrubbed"
                }
            } catch {
                Write-Err "$($b.Name) $name : $($_.Exception.Message)"
            }
        }
    }
} else {
    Write-Warn "Skipping Preferences JSON rewrite (default since 2026-06-09 -- pass -DangerouslyPatchPreferences to opt in)"
}

# Also clear secondary extension caches (Sync, State, Scripts, Rules) across ALL
# profiles -- multi-profile fix 2026-06-10.
# BUG-221: 'Local Extension Settings\<id>' is NOT a cache -- it is the extension's
# chrome.storage.local (tenant catalog, active tenant, preferences). Deleting it on
# every flush wiped the user's setup (and, before SEC-40 moved the tokens to
# chrome.storage.session, signed them out -- contradicting the 2026-06-17 change
# that stopped the registration scrub for exactly that reason). Opt-in only now.
$secondary = @('Sync Extension Settings','Extension State','Extension Scripts','Extension Rules')
if ($DangerouslyWipeExtensionStorage) {
    Write-Warn "DangerouslyWipeExtensionStorage set -- ALSO deleting 'Local Extension Settings' (the extension's saved catalog + preferences)."
    $secondary = @('Local Extension Settings') + $secondary
}
Write-Step "Deleting secondary extension caches (across ALL profiles; extension storage kept unless -DangerouslyWipeExtensionStorage)"
foreach ($b in $browsers) {
    $profiles = @(Get-BrowserProfiles $b.UserDataRoot)
    foreach ($profile in $profiles) {
        foreach ($extId in $FlushIds) {
            foreach ($sub in $secondary) {
                $f = Join-Path $profile.FullName "$sub\$extId"
                if (Test-Path -LiteralPath $f) {
                    try { Remove-Item -LiteralPath $f -Recurse -Force -ErrorAction Stop; Write-Ok "$($b.Name) [$($profile.Name)]: removed $sub ($extId)" }
                    catch { Write-Err "$($b.Name) [$($profile.Name)]: $sub ($extId) - $($_.Exception.Message)" }
                }
            }
        }
    }
}

# ============================================================================
# MV3 Service Worker registration cache wipe
# ============================================================================
# DESTRUCTIVE -- opt-in only (-DangerouslyWipeServiceWorker).
#
# Chromium stores service-worker registration metadata + the cached SW
# script bytes under `<profile>\Service Worker\`. This dir is SHARED
# across every extension AND every website in the profile -- removing
# it forces every other extension/site to re-register its SW on next
# launch. In addition, in some profile configurations this dir contains
# transient state that other Chromium subsystems depend on; wiping it
# has been correlated with profile-data oddities post-launch.
#
# 2026-06-09: made opt-in alongside the Preferences rewrite, since both
# were running together by default during the same flush run that
# caused the profile loss. The extension-binary delete at line ~234 is
# usually enough to make Chrome pull the latest CRX on next launch.
if ($DangerouslyWipeServiceWorker) {
    Write-Warn "DangerouslyWipeServiceWorker set -- wiping <profile>\Service Worker. ALL extensions + sites re-register their SWs."
    Write-Step "Nuking MV3 Service Worker registration cache"
    foreach ($b in $browsers) {
        $swDir = Join-Path $b.UserData 'Service Worker'
        if (Test-Path $swDir) {
            try {
                Remove-Item $swDir -Recurse -Force -ErrorAction Stop
                Write-Ok "$($b.Name): removed $swDir (all SW registrations evicted; will re-register on next launch)"
            } catch {
                Write-Err "$($b.Name): Service Worker dir - $($_.Exception.Message)"
            }
        } else {
            Write-Warn "$($b.Name): no Service Worker dir to evict"
        }
    }
} else {
    Write-Warn "Skipping Service Worker dir wipe (default since 2026-06-09 -- pass -DangerouslyWipeServiceWorker to opt in)"
}

if ($NoRestart) {
    Write-Step "Done - browser not restarted (-NoRestart)"
    Write-Ok "Launch Edge/Chrome yourself; forcelist will pull the latest CRX."
    return
}

Write-Step "Relaunching browser(s) with fast-update-poll flag"
# --extensions-update-frequency=30 tells Chromium to poll every extension's
# update_url every 30 seconds (default is 5 hours). Without this flag, the
# forcelist update kicks "eventually" -- often not at all during a 1-min
# dev iteration. With it, the new CRX from gh-pages lands within ~30s of
# launch. The flag only affects extension update cadence -- no profile
# data is touched.
foreach ($b in $browsers) {
    $exe = if ($b.Name -eq 'Edge') {
        'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    } else {
        @(
            "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe",
            'C:\Program Files\Google\Chrome\Application\chrome.exe',
            'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe'
        ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if (-not $exe -or -not (Test-Path $exe)) {
        Write-Warn "$($b.Name): exe not found, skipping launch"
        continue
    }

    # ----------------------------------------------------------------------
    # RELAUNCH RACE GUARD (2026-06-22 profile-loss incident).
    # Root cause: relaunching while a previous instance was still shutting
    # down let two processes race on <UserData>\Local State; the new instance
    # read a half-written file and Chromium ran its documented "Local State
    # unparseable -> regenerate with a single Default entry" recovery, wiping
    # the profile picker (folders intact on disk, just de-listed). Two guards:
    #   (1) Do NOT launch until ZERO processes of this browser remain, then a
    #       settle so the OS flushes + releases the Local State write handle.
    #   (2) If Local State is now missing/unparseable or lists FEWER profiles
    #       than the pre-flush backup, restore the backup BEFORE launch so the
    #       fresh instance opens a known-good registry (Chromium then keeps it).
    # ----------------------------------------------------------------------
    $exited = $false
    for ($i = 0; $i -lt 30; $i++) {                     # up to ~15s for full exit
        if (-not (Get-Process $b.ExeName -ErrorAction SilentlyContinue)) { $exited = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $exited) {
        Get-Process $b.ExeName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
    Start-Sleep -Seconds 2                              # settle: flush + handle release

    $ls = Join-Path $b.UserDataRoot 'Local State'
    $bk = $lsBackups[$b.Name]
    if ($bk -and $bk.Count -gt 0) {
        $curCount = -1
        try { $curCount = @(((Get-Content -LiteralPath $ls -Raw -ErrorAction Stop) | ConvertFrom-Json).profile.info_cache.PSObject.Properties).Count } catch { $curCount = -1 }
        if ($curCount -lt $bk.Count) {
            try {
                Copy-Item -LiteralPath $bk.Path -Destination $ls -Force -ErrorAction Stop
                Write-Warn "$($b.Name): Local State regressed before relaunch ($curCount of $($bk.Count) profile(s)) -- restored from backup so the picker stays intact."
            } catch {
                Write-Err "$($b.Name): Local State regressed AND restore failed: $($_.Exception.Message). Manually copy '$($bk.Path)' over '$ls' with the browser closed."
            }
        }
    }

    Start-Process -FilePath $exe -ArgumentList '--extensions-update-frequency=30' | Out-Null
    Write-Ok "$($b.Name): launched (--extensions-update-frequency=30)"
}

Write-Step "Verifying extension install across ALL profiles (polling up to 120s per browser)"
# Chromium's first extension-update poll after launch is gated by an
# initial startup delay (kExtensionUpdaterStartupDelaySeconds, default
# ~60s) BEFORE --extensions-update-frequency kicks in. So we wait + poll
# instead of declaring victory the instant the browser process spawns.
# Per-profile verification: report what version is installed in EACH
# profile folder, so the multi-profile case (where some profiles update
# fast and others lag) is visible.
# Verify EACH flushed channel (released + test by default) against ITS own
# updates.xml, so a no-param run confirms both pinned icons reached their version.
$verifyTargets = @()
foreach ($vid in $FlushIds) {
    if ($vid -eq $TEST_EXT_ID) { $verifyTargets += @{ Id=$vid; Url="$PAGES_BASE/updates-test.xml"; Crx='pim-activator-test.crx'; Label='TEST' } }
    else                      { $verifyTargets += @{ Id=$vid; Url="$PAGES_BASE/updates.xml";     Crx='pim-activator.crx';     Label='released' } }
}

foreach ($vt in $verifyTargets) {
    Write-Step "Verifying $($vt.Label) channel ($($vt.Id)) across ALL profiles (polling up to 120s per browser)"
    $expectedVersion = $null
    try {
        $r = Invoke-WebRequest -Uri $vt.Url -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
        if ($r.Content -match "<updatecheck\b[^>]*\bversion\s*=\s*['""]([^'""]+)['""]") {
            $expectedVersion = $Matches[1]
            Write-Ok "Expected $($vt.Label) version (per $($vt.Url)): $expectedVersion"
        }
    } catch {}

    foreach ($b in $browsers) {
        $profiles = @(Get-BrowserProfiles $b.UserDataRoot)
        if (-not $profiles) { Write-Warn "$($b.Name): no profile folders to verify"; continue }
        Write-Ok "$($b.Name): verifying $($profiles.Count) profile(s) ..."
        $deadline = (Get-Date).AddSeconds(120)
        $profileStatus = @{}   # profileName -> installed version (string) or $null
        foreach ($profile in $profiles) { $profileStatus[$profile.Name] = $null }

        while ((Get-Date) -lt $deadline) {
            $allDone = $true
            foreach ($profile in $profiles) {
                if ($profileStatus[$profile.Name] -and ($profileStatus[$profile.Name] -eq $expectedVersion -or -not $expectedVersion)) { continue }
                $extDir = Join-Path $profile.FullName "Extensions\$($vt.Id)"
                if (Test-Path -LiteralPath $extDir) {
                    $vf = Get-ChildItem -LiteralPath $extDir -Directory -ErrorAction SilentlyContinue |
                        Sort-Object { try { [version]($_.Name -replace '_\d+$','') } catch { [version]'0.0.0' } } -Descending |
                        Select-Object -First 1
                    if ($vf) {
                        $profileStatus[$profile.Name] = ($vf.Name -replace '_\d+$','')
                    }
                }
                if (-not $profileStatus[$profile.Name] -or ($expectedVersion -and $profileStatus[$profile.Name] -ne $expectedVersion)) { $allDone = $false }
            }
            if ($allDone) { break }
            Start-Sleep -Seconds 3
        }

        # Render per-profile results
        $upgraded = 0; $stale = 0; $missing = 0
        foreach ($profile in $profiles) {
            $installed = $profileStatus[$profile.Name]
            if (-not $installed) {
                Write-Warn ("  [{0,-12}] {1,-18} MISSING (no Extensions\<id> folder yet)" -f $b.Name, $profile.Name)
                $missing++
            } elseif ($expectedVersion -and $installed -eq $expectedVersion) {
                Write-Ok   ("  [{0,-12}] {1,-18} v{2}  OK" -f $b.Name, $profile.Name, $installed)
                $upgraded++
            } else {
                Write-Warn ("  [{0,-12}] {1,-18} v{2}  STALE (expected v{3})" -f $b.Name, $profile.Name, $installed, $expectedVersion)
                $stale++
            }
        }
        Write-Ok ("$($b.Name) [$($vt.Label)]: {0} up-to-date, {1} stale, {2} missing (of {3} profile(s))" -f $upgraded, $stale, $missing, $profiles.Count)

        if ($stale -gt 0 -or $missing -gt 0) {
            $schemeName = if ($b.Name -eq 'Edge') { 'edge' } else { 'chrome' }
            Write-Warn "$($b.Name): some profiles still not on $($vt.Label) $expectedVersion. Diagnostics:"
            Write-Warn "  -> Open $schemeName`://policy and verify ExtensionInstallForcelist shows '$($vt.Id);$($vt.Url)' (status should be 'OK' not 'Error')."
            Write-Warn "  -> Open $schemeName`://extensions inside a stale profile, Developer mode ON, click 'Update' to force a poll right now."
            Write-Warn "  -> Open $schemeName`://net-export to capture the gh-pages CRX download attempt (look for '$($vt.Crx)' in the trace)."
        }
    }
}

Write-Step "Done"
Write-Ok "If verification passed above, the extension is installed and at the version reported."
Write-Ok "Open edge://extensions / chrome://extensions (Developer mode on) to see the live version chip."
