<#
.SYNOPSIS
    Build the STANDALONE support scripts Invardia publishes for download (https://invardia.com/support/pim/...), so a
    customer admin can run a PIM setup step without the repository (operator 2026-10-07: "like this Invoke-WebRequest
    https://invardia.com/support/New-InvardiaSupportApp.ps1 -OutFile New-InvardiaSupportApp.ps1").

.DESCRIPTION
    Each published script is ONE file: the script with every helper it dot-sources via
    `. (Join-Path $PSScriptRoot '<helper>.ps1')` inlined at the place it was loaded (resolved against the folder of the
    file that loads it, recursively, once each), plus a header naming the PIM version it was built from, and that version
    stamped into the inlined _PimScriptDoc.ps1 (its BUILD-VERSION line) so the script's first output line names it
    ("<Script> version <x.y.z> - documentation: <page>", PIM 100.52). Nothing else
    changes -- the script runs exactly as it does from the repository. The built file must parse; a script from
    outside tools\setup must also not dot-source anything. The output folder gets a SHA256SUMS.txt and a README.txt for Invardia.

    -Scripts entries: a bare file name is a script in tools\setup; a path with a folder ('pim-activator/X.ps1') is
    relative to tools\. The output always keeps the bare file name.

    Scripts built today:
      Initialize-PimSqlAdminGroup.ps1  -- make grp-pim-sql-admins the SQL server's admin, with PIM's identities and the
                                          Invardia Support app as members (gives Invardia support access to the store).
      Deploy-PimActivatorBackend.ps1   -- create / update the PIM Activator app registration in a tenant (browser
                                          sign-in, no PowerShell modules).
      Publish-PimActivatorRemediation.ps1 -- BUILD the Detect / Remediate pair for the tenant from its parameters (both
                                          shipped scripts embedded) and upload it to Intune as a Remediation (+ assign
                                          to a group when -AssignToGroupId is given; nobody otherwise).
      Deploy-PimActivatorClient.ps1    -- install the extension + its settings on a machine without Intune (servers).
      Grant-PimEnginePermissions.ps1   -- give the engine identity its missing application permissions + Azure roles
                                          (the command PIM Manager shows on Overview and in Get Started; no modules).
      Initialize-PimWorkloadPrereqs.ps1 -- fix a workload prerequisite PIM cannot fix itself (Power BI admin-API group,
                                          Fabric tenant setting, Sentinel on a dedicated workspace); browser sign-in, no
                                          modules (97.1: the command the prerequisite chips show; PIM records the result itself).
      Initialize-PimMailSender.ps1     -- MAIL-1 shared mailbox: create the sender mailbox + its send right scoped to that
                                          one mailbox (browser sign-in or the Support app's secret; Get Started > Mail sender).
      Set-PimSqlTier.ps1               -- 100.37 / 100.114: the SQL database to the product tier S3 (never Basic, never lowered) with a 250 GB max size, optional
                                          tier pin (pim-sql-tier-pin); the same plan as the installer and the updater.
      Set-PimSmtpRelayPassword.ps1     -- MAIL-1 SMTP relay: the relay password into the environment's Key Vault + read
                                          access on that one secret for the sending identities.
      New-PimHubPrepareScript.ps1      -- private install: write the script the HUB network owner runs (the hub side of the
                                          peering with the name setup looks for, optional rights for the deploy identity).
                                          Writes a file only; nothing in Azure is touched.
      Set-PimLicense.ps1               -- 100.81: register an issued licence file in the environment's store (verified
                                          first, read back); browser sign-in, no modules. The command Settings > Licence
                                          shows. Built with NO dot-source left: the script carries the line
                                          "# BUILD-NO-OPTIONAL-LOADS", so the optional loads the inlined engine libraries
                                          end with (a variable assigned from Join-Path, then dot-sourced when the file
                                          exists) are replaced by a comment, and any dot-source left fails the build.
      Grant-PimSupportSqlAccess.ps1    -- 100.116 (framework 4.1b): an EXISTING install gives the Invardia Support app its
                                          read-only database user (pim_support_read; never a member of the SQL admin group,
                                          never the database owner role); the server's administrator and firewall are put back
                                          exactly as read. Also built with NO dot-source left.
      Invoke-PimSupportSqlAccessJob.ps1 -- 100.116, decision (31): the same database user on an install whose database is
                                          PRIVATE, given by a one-time job inside the install's own environment (created,
                                          run once, removed); nothing is opened. The customer runs it.
      Start-PimManagerInstall.ps1      -- INSTALL-SAMPLES (owner 2026-10-29): install PIM Manager with one command --
                                          check itself and the release zip against the public release, download it, run
                                          its Install-PimManager with the same parameters. ONE-LINE-INSTALL (2026-11-02):
                                          the built file is ALSO a release asset of the public GitHub release, under this
                                          stable name (line 1 downloads it from .../releases/latest/download/).
                                          Built with NO dot-source left (BUILD-NO-OPTIONAL-LOADS).
                                          INSTALL-1 ALIGN (2026-11-02): this hand-over copy is Invardia's PRO copy -- its
                                          one INSTALL-CHANNEL line says 'pro' (Set-PimInstallChannelStamp), its manifest's
                                          download link is invardia.com/support/pim/. The same build also writes
                                          community\Start-PimManagerInstall.ps1 (+ community\SHA256SUMS.txt): the
                                          self-contained COMMUNITY copy for the GitHub release. Only that line differs.
      Import-PimV1Data.ps1             -- V1-IMPORT-PUBLISHED (2026-11-03): import a PIM version 1 data folder into an
                                          installation -- check + preview by default, -Apply adds by key, never deletes.
                                          The importer (Migrate-PimToSql.ps1) and the libraries it loads travel inside the
                                          file (BUILD-EMBED), PIM Manager's entity schema as one statement
                                          (BUILD-EMBED-ASSIGNMENT); the script writes them to a private temp folder per run.
      Deploy-PimHybridWorker.ps1       -- HYBRID-DEPLOY-STANDALONE (2026-11-05): deploy the hybrid worker end to end. Its child
                                          scripts and the libraries they load travel inside the file (BUILD-CARRY: a table
                                          <file> -> <sha256>:<base64>, each vetted like a published script); the script checks
                                          every hash before it starts and, with -Apply, runs them from a private temp folder.
                                          A child it calls but does not carry FAILS the build. It carries the SHARED hybrid
                                          worker host scripts (tools\hybrid-worker-host) as its infra / peering / egress steps.
      hybrid-worker\ (HYBRID-WORKER-1, Invardia decision B, 2026-11-29) -- the SHARED hybrid worker host setup, product
                                          "hybrid-worker": New-HybridWorkerHost.ps1, Set-HybridWorkerHostPeering.ps1,
                                          Set-HybridWorkerHostEgress.ps1, Join-HybridWorkerHost.ps1, each ONE self-contained file (built exactly like the
                                          scripts above), their manifests, README.txt and SHA256SUMS.txt, stamped with the
                                          host's OWN version (tools\hybrid-worker-host\VERSION). Published at
                                          https://invardia.com/support/hybrid-worker/. -HostScripts selects them.
      Set-PimEmergencyPassphrase.ps1   -- SETTINGS-CLARITY (owner 2026-11-10: "what to do where?"): set up the emergency override
                                          passphrase once (a salted PBKDF2 check of it into the installation's PIM database --
                                          SECURE-WEB-1 3.1.26: no Key Vault, no role grant). The two lines Settings >
                                          Emergency access shows while no passphrase is set up. Built with NO dot-source left
                                          (BUILD-NO-OPTIONAL-LOADS); published for PowerShell 7 (BUILD-PUBLISH-REQUIRES-7).
      Set-PimCustomerTrustCa.ps1       -- CUSTOMER-TRUST-LAYER-1 (owner 2026-12-09): the customer's CA certificate for a firewall
                                          that inspects TLS, set up (or -Remove) only by Invardia support with the customer:
                                          checked, written to the install's own Key Vault secret customer-trust-ca and added to
                                          every app / job that can read it, each step read back. Inlines Invardia's shared
                                          helper (engine\_shared\vendor\customer-trust). Built with NO dot-source left.

    SCRIPT-DOC-1 (framework 12.7) + framework 12.10 item 11 ("scripts are big concern"), 2026-10-09:
      * every script in $script:PimScriptDocScripts (tools\setup\_PimScriptDoc.ps1) must have its manifest
        tools\setup\script-docs\<Script>.doc.json; the build stamps version, docUrl and sha256 into a
        copy next to the built script (<Script>.doc.json -- Invardia's renderer reads it from this folder) and lists it in
        SHA256SUMS.txt. A default-list build also hands over the manifests of the in-scope scripts that are part of the
        package rather than standalone (installers, operator routes), so every script has its page.
      * the built script's comment-based help gets .LINK <doc page> (from the ONE constant) and a .NOTES block with the
        permissions it needs and the changes it makes (from the manifest), so Get-Help -Full / -Online show them.
      * NOT-SIGNED-WARNING-STALE (2026-11-03; owner: "we will newer sign a script"): scripts are never
        signed -- integrity is SHA256SUMS.txt. The build has no signing path, prints no signing warning, and the manifests
        and README.txt carry no signing text.
      * our own notes (who decided something and when, quoted words, names of rules, decisions and tickets) are taken out of the
        comments and the help of every output (_PimPublicNotes.ps1); the code stays token for token the same. The build stops when
        one is left, when an output has CR in its line ends, or when the community start script of a whole hand-over is not byte for
        byte the one in the release (-ReleaseInstaller; default: Start-PimManagerInstall.ps1 in the solution folder). So: first the
        release (-Scripts Start-PimManagerInstall.ps1, its community copy goes into the release commit), then the hand-over.
      * README.txt: one line per script -- name, documentation page, SHA256 -- and the two-line download + run form (verification described apart).

.EXAMPLE
    .\tools\setup\Build-PimSupportScripts.ps1 -OutDir C:\ProgramData\Invardia\handover\support-scripts\pim-manager\2.4.522
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutDir,
    [string[]]$Scripts = @('Initialize-PimSqlAdminGroup.ps1', 'pim-activator/Deploy-PimActivatorBackend.ps1', 'pim-activator/Publish-PimActivatorRemediation.ps1', 'pim-activator/Deploy-PimActivatorClient.ps1', 'Grant-PimEnginePermissions.ps1', 'Initialize-PimWorkloadPrereqs.ps1', 'Initialize-PimMailSender.ps1', 'Set-PimSmtpRelayPassword.ps1', 'Set-PimSqlTier.ps1', 'New-PimHubPrepareScript.ps1', 'pim-hybrid-worker/Initialize-PimHybridWorkerAd.ps1', 'pim-hybrid-worker/Install-PimHybridWorker.ps1', 'pim-hybrid-worker/Deploy-PimHybridWorker.ps1', 'Set-PimLicense.ps1', 'Grant-PimSupportSqlAccess.ps1', 'Grant-PimSupportAccess.ps1', 'Invoke-PimSupportSqlAccessJob.ps1', 'Start-PimManagerInstall.ps1', 'Import-PimV1Data.ps1', 'Set-PimEmergencyPassphrase.ps1', 'Set-PimCustomerTrustCa.ps1'),
    # Also hand over the manifests of the in-scope package scripts (default: only when -Scripts is the default list).
    [switch]$IncludePackageManifests,
    # HYBRID-WORKER-1 (Invardia decision B, 2026-11-29): the SHARED hybrid worker host scripts, built the same way into the
    # hand-over's sub-folder 'hybrid-worker' (product "hybrid-worker", published at invardia.com/support/hybrid-worker/ with
    # its own SHA256SUMS.txt and README.txt, stamped with the host's OWN version: tools\hybrid-worker-host\VERSION). Default:
    # the three host scripts when -Scripts is the default list, none when -Scripts is given. A -Scripts entry under
    # 'hybrid-worker-host/' is built there too.
    [string[]]$HostScripts = @('hybrid-worker-host/New-HybridWorkerHost.ps1', 'hybrid-worker-host/Set-HybridWorkerHostPeering.ps1', 'hybrid-worker-host/Set-HybridWorkerHostEgress.ps1', 'hybrid-worker-host/Join-HybridWorkerHost.ps1'),
    # PACKAGE-CLEAN-WORDLIST (Invardia 2026-11-03): Invardia's machine-local word list (never in the repository). Every word
    # in it is a forbidden name in a published script, like the internal denylist's. Not on this machine = a warning.
    [string]$WordListPath = 'C:\ProgramData\Invardia\package-clean\words.txt',
    # PUB-10 (3.1.99): the earlier hand-over the README compares with. Default: the newest lower x.y.z folder beside -OutDir.
    [string]$PreviousDir = '',
    # The Community start script that is in the release (the one the public GitHub release hands out). A build of the whole hand-over stops when
    # its own community copy is not byte for byte this file: the script compares itself with the release and stops for the customer when they differ.
    [string]$ReleaseInstaller = '',
    # A build to look at only: nothing is compared with the release.
    [switch]$TryBuild
)
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$script:PimPublicScriptWordFile = $WordListPath
$setup = $PSScriptRoot
$tools = Split-Path $setup -Parent
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '_PimHandoverCompare.ps1')
. (Join-Path $PSScriptRoot '_PimPublicNotes.ps1')
$wholeHandover = -not $PSBoundParameters.ContainsKey('Scripts')
$version = "$(Get-Content -Raw -LiteralPath (Join-Path (Split-Path $tools -Parent) 'VERSION'))".Trim()
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$docDir = Join-Path $setup 'script-docs'
if (-not $PSBoundParameters.ContainsKey('Scripts')) { $IncludePackageManifests = $true }
# HYBRID-WORKER-1: the host scripts go to <OutDir>\hybrid-worker (never into PIM's own folder)
if ($PSBoundParameters.ContainsKey('Scripts') -and -not $PSBoundParameters.ContainsKey('HostScripts')) { $HostScripts = @() }
$isHostEntry = { param($s) ("$s" -replace '\\', '/') -like 'hybrid-worker-host/*' }
$HostScripts = @(@(@($HostScripts) + @($Scripts | Where-Object { & $isHostEntry $_ })) | Where-Object { "$_".Trim() } | ForEach-Object { "$_" -replace '\\', '/' } | Select-Object -Unique)
$Scripts = @($Scripts | Where-Object { -not (& $isHostEntry $_) })
$hostVersionFile = Join-Path $tools 'hybrid-worker-host\VERSION'
$hostVersion = if (Test-Path -LiteralPath $hostVersionFile) { "$([IO.File]::ReadAllText($hostVersionFile))".Trim() } else { '' }
$inScope = @{}
foreach ($e in @($script:PimScriptDocScripts) + @($script:HybridWorkerHostDocScripts)) { $inScope[(Get-PimScriptDocName -Script $e.Path).ToLowerInvariant()] = $e }

function Write-PimHandoverText {
    # One text file of the hand-over: only LF as line ends, so the bytes are the same on every machine and in git. Refused with a note of our own in it.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Text, [switch]$Bom, [switch]$Strict)
    $x = $Text.Replace("`r`n", "`n")
    $bad = @(Get-PimPublicNoteProblems -Text $x -Name (Split-Path $Path -Leaf) -Strict:$Strict)
    foreach ($n in @(Get-PimPublicNoteInCode -Text $x -Name (Split-Path $Path -Leaf))) { Write-Warning "a note of our own in a message of the code, take it out in the source: $n" }
    if ($bad.Count) { throw "not handed over, $($bad.Count) problem(s): $(@($bad | Select-Object -First 25) -join '; ')" }
    [IO.File]::WriteAllText($Path, $x, (New-Object System.Text.UTF8Encoding([bool]$Bom)))
}

function Read-PimScriptDocManifest {
    # The source manifest for one in-scope script, or $null when the script is not in scope. In scope + missing = throw.
    param([string]$Name)
    $p = Join-Path $docDir "$Name.doc.json"
    if (-not $inScope.ContainsKey($Name.ToLowerInvariant())) { return $null }
    if (-not (Test-Path -LiteralPath $p)) { throw "12.7: $Name is in scope but has no manifest ($p)" }
    return ([IO.File]::ReadAllText($p) | ConvertFrom-Json)
}

function ConvertTo-PimScriptDocNotes {
    # The .NOTES text (help-safe: no comment terminators) listing what the person needs and what the script changes.
    param([object]$Manifest, [string]$DocUrl, [string]$Label = "PIM Manager $version")
    $safe = { param($s) ("$s" -replace '#>', '# >' -replace '<#', '< #' -replace '\s+', ' ').Trim() }
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add("    PERMISSIONS AND CHANGES (from $(& $safe $Manifest.script) manifest, $Label; full page: $DocUrl)")
    $l.Add('    The person running it needs:')
    $ra = @($Manifest.runAs)
    if (-not $ra.Count) { $l.Add('      (no directory or Azure role)') }
    foreach ($r in $ra) { $l.Add("      - $(& $safe $r.name) [$(& $safe $r.kind)$(if ("$($r.scope)") { ', ' + (& $safe $r.scope) })] -- $(& $safe $r.why)") }
    $l.Add('    What it creates, changes or grants:')
    $ch = @($Manifest.changes)
    if (-not $ch.Count) { $l.Add('      nothing (read-only)') }
    foreach ($c in $ch) {
        $perm = if ("$($c.permission)") { ': ' + (& $safe $c.permission) } else { '' }
        $sc = if ("$($c.scope)") { ' @ ' + (& $safe $c.scope) } else { '' }
        $l.Add("      - $(& $safe $c.action) $(& $safe $c.object) ($(& $safe $c.target))$perm$sc -- $(& $safe $c.why)$(if ("$($c.undo)") { ' Undo: ' + (& $safe $c.undo) })")
    }
    if ("$($Manifest.whatIf)") { $l.Add("    -WhatIf: $(& $safe $Manifest.whatIf)") }
    if ("$($Manifest.undo)") { $l.Add("    Undo: $(& $safe $Manifest.undo)") }
    return ($l -join "`r`n")
}

function Set-PimScriptDocHelp {
    # In the FIRST comment-help block (the one with .SYNOPSIS): drop any .LINK to the docs site, add the .NOTES
    # permissions (after an existing .NOTES line, else as a new .NOTES) and .LINK <doc page> at the end.
    param([string]$Text, [string]$Notes, [string]$DocUrl)
    $m = [regex]::Match($Text, '(?s)<#(?<body>.*?)#>')
    while ($m.Success -and $m.Groups['body'].Value -notmatch '(?m)^\s*\.SYNOPSIS') { $m = $m.NextMatch() }
    if (-not $m.Success) { throw 'no comment-based help block with .SYNOPSIS' }
    $body = $m.Groups['body'].Value
    $body = [regex]::Replace($body, '(?m)^[ \t]*\.LINK[ \t]*(\r?\n[ \t]*)?https://invardia\.com/docs/[^\s]*[ \t]*\r?\n?', '')
    $nl = [regex]::Match($body, '(?m)^[ \t]*\.NOTES[ \t]*\r?$')
    if ($nl.Success) {
        $at = $nl.Index + $nl.Length
        # PS7-REQ (owner 2026-11-01, framework HOST-2): a .NOTES that starts with the script's "Requirements:" paragraph
        # keeps it FIRST (Invardia's import reads it there); the permissions go after that paragraph.
        $rq = [regex]::Match($body.Substring($at), '^\r?\n[ \t]*Requirements:')
        if ($rq.Success) {
            $end = [regex]::Match($body.Substring($at + $rq.Length), '\r?\n[ \t]*(\r?\n|\.[A-Z]+\b)')
            $at = if ($end.Success) { $at + $rq.Length + $end.Index } else { $body.Length }
            $body = $body.Substring(0, $at) + "`r`n`r`n" + $Notes + $body.Substring($at)
        } else {
            $body = $body.Substring(0, $at) + "`r`n" + $Notes + $body.Substring($at)
        }
    } else {
        $body = $body.TrimEnd() + "`r`n`r`n.NOTES`r`n" + $Notes + "`r`n"
    }
    $body = $body.TrimEnd() + "`r`n`r`n.LINK`r`n    $DocUrl`r`n"
    return $Text.Substring(0, $m.Index) + '<#' + $body + '#>' + $Text.Substring($m.Index + $m.Length)
}

function Set-PimScriptBuildVersion {
    # PURE. 100.52: "$script:PimScriptDocVersion = ''   # BUILD-VERSION" (in _PimScriptDoc.ps1) -> the version, so the
    # standalone's banner names the version it was built from.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Version)
    if ($Version -notmatch '^[0-9A-Za-z.+-]+$') { throw "VERSION '$Version' is not a version string" }
    $rx = [regex]("(?m)^(?<indent>[ \t]*)\`$script:PimScriptDocVersion = ''[ \t]*# BUILD-VERSION[ \t]*(?=\r?$)")
    return $rx.Replace($Text, { param($m) "$($m.Groups['indent'].Value)`$script:PimScriptDocVersion = '$Version'   # BUILD-VERSION stamped by Build-PimSupportScripts" })
}

function Set-PimInstallChannelStamp {
    <#
      PURE. INSTALL-1 ALIGN (owner 2026-11-02: "trial and pro are th same functionality. license is different in time
      (backend)"): Start-PimManagerInstall.ps1 carries ONE line
          $script:PimInstallChannel = 'community'   # INSTALL-CHANNEL: ...
      The copy handed to Invardia (invardia.com/support/pim/) says 'pro'; the GitHub release copy (the committed file) says
      'community'. Only the quoted value changes -- the rest of the text, the line's comment included, stays byte for byte.
      Exactly one such line, or it throws (never a hand-over copy that silently installs the wrong edition).
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][ValidateSet('community', 'pro')][string]$Channel)
    $rx = [regex]("(?m)^(?<pre>\`$script:PimInstallChannel = ')(?:community|pro)(?<post>'[ \t]*# INSTALL-CHANNEL\b)")
    $n = $rx.Matches($Text).Count
    if ($n -ne 1) { throw "Start-PimManagerInstall.ps1 must have exactly one INSTALL-CHANNEL line (found $n) -- nothing handed over" }
    return $rx.Replace($Text, { param($m) "$($m.Groups['pre'].Value)$Channel$($m.Groups['post'].Value)" })
}

function Set-PimInstallProExamples {
    <#
      PURE. INSTALL-LINES-EVERYWHERE (owner 2026-11-03: "make sure that cmdlets and docs are updated so trial, github,
      community knows what to write to install"). The Pro copy of Start-PimManagerInstall.ps1 must SHOW the Pro line 1:
      inside the comment help only (up to the end of the first comment block), the Community download URL of the launcher becomes
      https://invardia.com/support/pim/Start-PimManagerInstall.ps1 and the first example's "PIM Manager Community" becomes
      "PIM Manager Pro (or trial)". Code after the help is never touched. The Community copy is left as committed.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $end = $Text.IndexOf('#>')
    if ($end -lt 0) { throw 'Start-PimManagerInstall.ps1 has no comment help -- nothing handed over' }
    $help = $Text.Substring(0, $end)
    $gh = 'https://invardia.com/support/pim/community/Start-PimManagerInstall.ps1'
    if (-not $help.Contains($gh)) { throw 'Start-PimManagerInstall.ps1 help shows no Community line 1 to turn into the Pro line 1 -- nothing handed over' }
    $help = $help.Replace($gh, 'https://invardia.com/support/pim/Start-PimManagerInstall.ps1')
    $help = $help.Replace('The most common: PIM Manager Community in your own subscription', 'The most common: PIM Manager Pro (or trial) in your own subscription')
    return $help + $Text.Substring($end)
}

function Set-HybridWorkerHostBuildVersion {
    # PURE. HYBRID-WORKER-1: "$script:HybridWorkerHostScriptVersion = ''   # BUILD-HOST-VERSION" (in _PimScriptDoc.ps1) -> the
    # hybrid worker host's OWN version, so a host script's banner names the host version it was built from.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Version)
    if ($Version -notmatch '^[0-9A-Za-z.+-]+$') { throw "host VERSION '$Version' is not a version string" }
    $rx = [regex]("(?m)^(?<indent>[ \t]*)\`$script:HybridWorkerHostScriptVersion = ''[ \t]*# BUILD-HOST-VERSION[ \t]*(?=\r?$)")
    return $rx.Replace($Text, { param($m) "$($m.Groups['indent'].Value)`$script:HybridWorkerHostScriptVersion = '$Version'   # BUILD-HOST-VERSION stamped by Build-PimSupportScripts" })
}

function Test-PimScriptBuildVersionStamped {
    # PURE. True when the text carries the stamped version line for -Version.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Version)
    return ($Text -match ("(?m)^[ \t]*\`$script:PimScriptDocVersion = '" + [regex]::Escape($Version) + "'[ \t]*# BUILD-VERSION stamped"))
}

# PS7-REQ (owner 2026-11-01, framework HOST-2: "we are now in ps7 everywhere" + "make sure they state req in scripts").
# The ONLY published scripts that keep Windows PowerShell 5.1, agreed with Invardia, each saying why in its Requirements:
# Install-PimHybridWorker.ps1 (Azure run-command runs it as SYSTEM in Windows PowerShell on a fresh server; it installs
# PowerShell 7 for the worker's tasks), Initialize-PimHybridWorkerAd.ps1 (Windows GroupPolicy module, Add-KdsRootKey) and
# (agreed with Invardia 2026-11-02) Deploy-PimActivatorClient.ps1 (customers push it through Group Policy startup scripts /
# Configuration Manager, which run Windows PowerShell 5.1 on machines without PowerShell 7) and (HW-NAME-OU-1, 2026-11-30)
# the shared hybrid worker host's Join-HybridWorkerHost.ps1 (-Apply runs on the fresh server before PowerShell 7 is there;
# -Provision on a domain controller).
$script:PimSupportScriptPs51Exceptions = @('Install-PimHybridWorker.ps1', 'Initialize-PimHybridWorkerAd.ps1', 'Deploy-PimActivatorClient.ps1', 'Join-HybridWorkerHost.ps1')

function Get-PimSupportScriptRequirementProblems {
    <#
      PURE. PS7-REQ: what is wrong with a PUBLISHED script's requirements -- the same rule Invardia's import enforces from
      the 3.0.16 hand-over: (1) it carries the line "#Requires -Version 7.0" (5.1 for the named exceptions) and
      (HOST-2-REQUIRES-AFTER-HELP-1, framework HOST-2 as corrected 2026-12-12) that line comes AFTER the comment-based help
      (+ param block), never above it -- on line 1 it hides the help from Get-Help; and (2) its comment-based help has a
      .NOTES section that STARTS with "Requirements:" and has a "PowerShell:", a "Role:" and a "Hosts:" line (an
      exception's PowerShell line says "Why:"). Empty result = handed over; anything else = refused.
      -Text is the file as published (a UTF-8 BOM is allowed), -Name its file name.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Name)
    $out = New-Object System.Collections.Generic.List[string]
    $is51 = @($script:PimSupportScriptPs51Exceptions) -contains $Name
    $want = if ($is51) { '5.1' } else { '7.0' }
    $clean = "$Text" -replace '^﻿', ''   # a UTF-8 BOM read as text: not for the parser
    $perr = $null; $tok = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($clean, [ref]$tok, [ref]$perr)
    # HOST-2-REQUIRES-AFTER-HELP-1: the script's own help is the first <# ... .SYNOPSIS ... #> comment; every #Requires
    # comment must come after it, and one of them must be exactly '#Requires -Version <want>' on its own line
    $reqToks = @(@($tok) | Where-Object { $_.Kind -eq [System.Management.Automation.Language.TokenKind]::Comment -and $_.Text -match '^#requires\b' })
    $helpTok = @(@($tok) | Where-Object { $_.Kind -eq [System.Management.Automation.Language.TokenKind]::Comment -and $_.Text.StartsWith('<#') -and $_.Text -match '(?m)^\s*\.SYNOPSIS\b' } | Select-Object -First 1)
    $reqWant = @($reqToks | Where-Object { $_.Extent.StartColumnNumber -eq 1 -and $_.Text -match ('^#Requires -Version ' + [regex]::Escape($want) + '[ \t]*$') })
    if (-not $reqWant.Count) { $out.Add("no '#Requires -Version $want' line") }
    if ($helpTok.Count -and @($reqToks | Where-Object { $_.Extent.StartOffset -lt $helpTok[0].Extent.StartOffset }).Count) { $out.Add("a #Requires line comes before the comment-based help (it hides the help from Get-Help) -- it goes after the help + param block") }
    $help = if (-not @($perr).Count) { $ast.GetHelpContent() } else { $null }
    $notes = if ($help) { "$($help.Notes)" } else { '' }
    if (-not $help) { $out.Add('no comment-based help that Get-Help reads') }
    elseif ($notes -notmatch '^\s*Requirements:') { $out.Add('the help has no .NOTES section that starts with "Requirements:"') }
    else {
        $req = ([regex]::Split($notes.Trim(), '\r?\n[ \t]*\r?\n'))[0]   # the Requirements paragraph (up to the first blank line)
        foreach ($k in 'PowerShell', 'Role', 'Hosts') { if ($req -notmatch ('(?m)^[ \t]*' + $k + ':[ \t]*\S')) { $out.Add("the Requirements section has no '$($k):' line") } }
        $ps = [regex]::Match($req, '(?ms)^[ \t]*PowerShell:(?<v>.*?)(?=^[ \t]*(?:Role|Hosts):|\z)')   # the PowerShell line + its continuation lines
        if ($is51 -and ($ps.Groups['v'].Value -notmatch '5\.1' -or $ps.Groups['v'].Value -notmatch 'Why:')) { $out.Add("the Requirements section of a Windows PowerShell 5.1 exception must say '5.1' and 'Why:'") }
        if (-not $is51 -and $ps.Groups['v'].Value -notmatch '\b7\.0\b') { $out.Add("the Requirements section's PowerShell line does not say 7.0") }
    }
    return @($out.ToArray())
}

function Expand-PimSupportScript {
    # Inline every `. (Join-Path $PSScriptRoot '<helper>.ps1')` line with that helper's content (recursively, once
    # each). -BaseDir is the folder of the file whose text this is: a helper resolves against it, and the helper's
    # own dot-sources against the helper's folder.
    param([string]$Text, [string]$BaseDir, [System.Collections.Generic.HashSet[string]]$Seen, [System.Collections.Generic.HashSet[string]]$SeenPaths)
    # 97.2 (owner 2026-10-08: "are all 3 files published at invardia"): a helper can carry DATA files too. A line
    #   $script:<Var> = @{}   # BUILD-EMBED: <file>, <file>
    # becomes a table <file name> -> base64 of that file's bytes (resolved against -BaseDir), so the standalone needs no
    # file next to it. In the repository the table stays empty and the helper reads the files themselves.
    $erx = [regex]('(?m)^(?<lhs>[ \t]*\$script:[A-Za-z0-9_]+) = @\{\}[ \t]*# BUILD-EMBED: (?<list>[^\r\n]+?)[ \t]*(?=\r?$)')
    $Text = $erx.Replace($Text, {
        param($m)
        $pairs = foreach ($f in @($m.Groups['list'].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            $p = [IO.Path]::GetFullPath((Join-Path $BaseDir ($f -replace '/', '\')))
            if (-not (Test-Path -LiteralPath $p)) { throw "embedded file not found: $f (looked in $BaseDir)" }
            $b = [IO.File]::ReadAllBytes($p)
            if ($p -match '(?i)\.ps1$') {
                $pre = if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { [byte[]](0xEF, 0xBB, 0xBF) } else { [byte[]]@() }
                $b = [byte[]]($pre + [Text.Encoding]::UTF8.GetBytes((Remove-PimPublicNotes -Text ([IO.File]::ReadAllText($p)) -Name $f)))
            }
            "'$(Split-Path $p -Leaf)' = '$([Convert]::ToBase64String($b))'"
        }
        "$($m.Groups['lhs'].Value) = @{ $($pairs -join '; ') }   # embedded by Build-PimSupportScripts: $($m.Groups['list'].Value)"
    })
    # V1-IMPORT-PUBLISHED: ONE statement of a large file, not the whole file. A line
    #   $script:<Var> = ''   # BUILD-EMBED-ASSIGNMENT: <file> $script:<Name>
    # becomes the base64 of that file's assignment to $script:<Name> (found by the parser, never run). Import-PimV1Data.ps1
    # carries PIM Manager's entity schema ($script:PimCsvBases) this way instead of the whole Manager.
    $arx = [regex]('(?m)^(?<lhs>[ \t]*\$script:[A-Za-z0-9_]+) = ''''[ \t]*# BUILD-EMBED-ASSIGNMENT: (?<file>\S+)[ \t]+\$(?<var>[A-Za-z0-9_:]+)[ \t]*(?=\r?$)')
    $Text = $arx.Replace($Text, {
        param($m)
        $p = [IO.Path]::GetFullPath((Join-Path $BaseDir ($m.Groups['file'].Value -replace '/', '\')))
        if (-not (Test-Path -LiteralPath $p)) { throw "embedded file not found: $($m.Groups['file'].Value) (looked in $BaseDir)" }
        $want = $m.Groups['var'].Value
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$null)
        $a = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and "$($n.Left.VariablePath.UserPath)" -ieq $want }, $true)
        if (-not $a) { throw "BUILD-EMBED-ASSIGNMENT: no assignment to `$$want in $($m.Groups['file'].Value)" }
        "$($m.Groups['lhs'].Value) = '$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((Remove-PimPublicNotes -Text $a.Extent.Text -Name $want))))'   # embedded by Build-PimSupportScripts: assignment `$$want from $(Split-Path $p -Leaf)"
    })
    $rx =[regex]('(?m)^(?<indent>[ \t]*)\.\s*\(Join-Path\s+\$PSScriptRoot\s+''(?<file>[^'']+\.ps1)''\)[^\r\n]*(?=\r?$)')
    return $rx.Replace($Text, {
        param($m)
        $f = $m.Groups['file'].Value
        $p = [IO.Path]::GetFullPath((Join-Path $BaseDir $f))
        if (-not (Test-Path -LiteralPath $p)) { throw "helper not found: $f (looked in $BaseDir)" }
        if (-not $SeenPaths.Add($p.ToLowerInvariant())) { return "# (helper $f already inlined above)" }
        [void]$Seen.Add($f.ToLowerInvariant())
        $inner = Expand-PimSupportScript -Text ([IO.File]::ReadAllText($p)) -BaseDir (Split-Path $p -Parent) -Seen $Seen -SeenPaths $SeenPaths
        $inner = [regex]::Replace($inner, '(?m)^#Requires[^\r\n]*\r?\n', '')
        "# ===== BEGIN inlined helper: $f =====`r`n$inner`r`n# ===== END inlined helper: $f ====="
    })
}

function Resolve-PimCarriedPath {
    # PURE. '<dir>' + '<relative path>' -> a solution-relative path with forward slashes ('..' and '.' folded). A path that
    # climbs above the solution root keeps its leading '../' (it can then never be in a carry list -- the build fails on it).
    param([AllowEmptyString()][string]$Dir, [Parameter(Mandatory)][string]$Path)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($seg in @(("$Dir/$Path") -split '[\\/]+')) {
        if (-not $seg -or $seg -eq '.') { continue }
        if ($seg -eq '..') { if ($parts.Count -and $parts[$parts.Count - 1] -ne '..') { $parts.RemoveAt($parts.Count - 1) } else { $parts.Add('..') }; continue }
        $parts.Add($seg)
    }
    return ($parts -join '/')
}

function Get-PimCarriedFileReferences {
    <#
      PURE. HYBRID-DEPLOY-STANDALONE: the files a script text RUNS or LOADS from the tree around it, as solution-relative
      paths ('tools/pim-hybrid-worker/X.ps1'). -RelDir is the text's own folder, relative to the solution root. The forms:
        Child '<f>.ps1'                                   an orchestrator's child script (its own folder)
        Join-Path $PSScriptRoot '<f>.ps1'                 its own folder -- except an OPTIONAL load (assigned to a variable
                                                          the text guards with Test-Path -LiteralPath: skipped when absent)
        Join-Path $solRoot / $sol / $script:PimHwSqlRoot '<f>.ps1'   the solution root
        '..\<f>.ps1' as a string literal                  its own folder (helper lists such as the run-command's)
      A text that names a file only in a message is not a reference.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][AllowEmptyString()][string]$RelDir)
    $out = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($m in [regex]::Matches($Text, "\bChild\s+'(?<f>[^']+\.ps1)'")) { [void]$out.Add((Resolve-PimCarriedPath -Dir $RelDir -Path $m.Groups['f'].Value)) }
    foreach ($m in [regex]::Matches($Text, "(?:\`$(?<v>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*)?Join-Path\s+\`$PSScriptRoot\s+'(?<f>[^']+\.ps1)'")) {
        $v = $m.Groups['v'].Value
        if ($v -and [regex]::IsMatch($Text, ('Test-Path\s+-LiteralPath\s+\$' + [regex]::Escape($v) + '\b'))) { continue }
        [void]$out.Add((Resolve-PimCarriedPath -Dir $RelDir -Path $m.Groups['f'].Value))
    }
    foreach ($m in [regex]::Matches($Text, "Join-Path\s+\`$(?:solRoot|sol|script:PimHwSqlRoot)\s+'(?<f>[^']+\.ps1)'")) { [void]$out.Add((Resolve-PimCarriedPath -Dir '' -Path $m.Groups['f'].Value)) }
    foreach ($m in [regex]::Matches($Text, "'(?<f>\.\.[\\/][^'\r\n]+\.ps1)'")) { [void]$out.Add((Resolve-PimCarriedPath -Dir $RelDir -Path $m.Groups['f'].Value)) }
    return @($out | Sort-Object)
}

function Add-PimSupportScriptCarriedFiles {
    <#
      HYBRID-DEPLOY-STANDALONE (owner rule: every script a person runs is ONE published file). A script whose children run
      from the tree around it in the repository opts in with ONE line
          $script:<Var> = @{}   # BUILD-CARRY: <solution-relative file>, <file>, ...
      The build replaces it with @{ '<file>' = '<sha256>:<base64>'; ... } -- each file VETTED as a published script is
      (.ps1: the version stamped into _PimScriptDoc.ps1, comments made public and every forbidden name refused
      (ConvertTo-PimPublicScriptText), it parses, it runs no az) -- so the script can verify and unpack them at run time.
      FAILS THE BUILD, naming the file: a listed file that does not exist, and a file the script or any carried file runs or
      loads (Get-PimCarriedFileReferences) that is NOT in the list. -SourceText is the script's own text before inlining.
      No BUILD-CARRY line = the text comes back unchanged.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][AllowEmptyString()][string]$SourceText,
          [Parameter(Mandatory)][AllowEmptyString()][string]$SourceRelDir, [Parameter(Mandatory)][string]$SolutionRoot,
          [Parameter(Mandatory)][string]$Version, [string]$Name = 'script')
    $rx = [regex]('(?m)^(?<lhs>[ \t]*\$script:[A-Za-z0-9_]+) = @\{\}[ \t]*# BUILD-CARRY: (?<list>[^\r\n]+?)[ \t]*(?=\r?$)')
    $ms = $rx.Matches($Text)
    if ($ms.Count -eq 0) { return $Text }
    if ($ms.Count -gt 1) { throw "$Name has $($ms.Count) BUILD-CARRY lines -- exactly one" }
    $list = @($ms[0].Groups['list'].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { Resolve-PimCarriedPath -Dir '' -Path $_ })
    if (-not $list.Count) { throw "$Name`: the BUILD-CARRY list is empty" }
    $bad = @($list | Where-Object { $_ -like '../*' -or $_ -eq '..' })
    if ($bad.Count) { throw "$Name`: BUILD-CARRY names a file outside the solution: $($bad -join ', ')" }
    $carried = @{}
    foreach ($rel in $list) {
        $p = Join-Path $SolutionRoot ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "$Name`: carried file not found: $rel ($p)" }
        $carried[$rel] = $p
    }
    # the closure: what the script and every carried script run or load must itself be carried
    $need = @{}
    foreach ($r in @(Get-PimCarriedFileReferences -Text $SourceText -RelDir $SourceRelDir)) { $need[$r] = "$Name" }
    foreach ($rel in $list) {
        if ($rel -notmatch '(?i)\.ps1$') { continue }
        $dir = if ($rel.Contains('/')) { $rel.Substring(0, $rel.LastIndexOf('/')) } else { '' }
        foreach ($r in @(Get-PimCarriedFileReferences -Text ([IO.File]::ReadAllText($carried[$rel])) -RelDir $dir)) { if (-not $need.ContainsKey($r)) { $need[$r] = $rel } }
    }
    $missing = @($need.Keys | Where-Object { -not $carried.ContainsKey($_) } | Sort-Object)
    if ($missing.Count) { throw "$Name is not self-contained: it runs or loads a file that is not carried -- add it to its BUILD-CARRY list: $(@($missing | ForEach-Object { "$_ (used by $($need[$_]))" }) -join '; ')" }
    $pairs = foreach ($rel in $list) {
        $bytes = [IO.File]::ReadAllBytes($carried[$rel])
        if ($rel -match '(?i)\.ps1$') {
            $bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $t = [IO.File]::ReadAllText($carried[$rel])
            $t = Set-PimScriptBuildVersion -Text $t -Version $Version
            if ("$($script:PimHostBuildVersion)".Trim()) { $t = Set-HybridWorkerHostBuildVersion -Text $t -Version "$($script:PimHostBuildVersion)".Trim() }
            $t = ConvertTo-PimPublicScriptText -Text $t -Name "$Name (carried $rel)"
            $perr = $null
            $cast = [System.Management.Automation.Language.Parser]::ParseInput($t, [ref]$null, [ref]$perr)
            if (@($perr).Count) { throw "$Name`: carried $rel does not parse: $($perr[0].Message)" }
            $az = @($cast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and "$($n.GetCommandName())" -match '^az(\.cmd|\.exe)?$' }, $true))
            if ($az.Count) { throw "$Name`: carried $rel runs az (line $($az[0].Extent.StartLineNumber)) -- a published script never does" }
            $bytes = (New-Object System.Text.UTF8Encoding($bom)).GetPreamble() + [Text.Encoding]::UTF8.GetBytes($t)
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $h = (@($sha.ComputeHash([byte[]]$bytes) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
        "'$rel' = '$($h):$([Convert]::ToBase64String([byte[]]$bytes))'"
    }
    $line = "$($ms[0].Groups['lhs'].Value) = @{ $($pairs -join '; ') }   # embedded by Build-PimSupportScripts: carried files ($($list.Count)): $($list -join ', ')"
    return $Text.Substring(0, $ms[0].Index) + $line + $Text.Substring($ms[0].Index + $ms[0].Length)
}

function Get-PimSupportScriptCarriedPaths {
    # PURE. The solution-relative paths of a BUILT script's carried-file table ('' when it carries none).
    param([AllowEmptyString()][string]$Text)
    $m = [regex]::Match("$Text", '(?m)^[ \t]*\$script:[A-Za-z0-9_]+ = @\{ (?<t>[^\r\n]*?) \}[ \t]*# embedded by Build-PimSupportScripts: carried files')
    if (-not $m.Success) { return @() }
    return @([regex]::Matches($m.Groups['t'].Value, "'(?<k>[^']+)' = '[0-9a-f]{64}:") | ForEach-Object { $_.Groups['k'].Value })
}

function Set-PimSupportScriptPublishRequires {
    <#
      PURE. HYBRID-DEPLOY-STANDALONE + PS7-REQ: a script whose SOURCE keeps '#Requires -Version 5.1' for the package (it runs
      there in Windows PowerShell 5.1 too) but is PUBLISHED for PowerShell 7 opts in with its own line
      "# BUILD-PUBLISH-REQUIRES-7": its '#Requires -Version 5.1' line becomes '#Requires -Version 7.0' in the published
      copy, where it stands (HOST-2-REQUIRES-AFTER-HELP-1: after the help + param block, no longer line 1). Nothing else
      changes. Opted in without exactly ONE '#Requires -Version 5.1' line (an inlined helper's #Requires is already gone) =
      throws (never a copy that silently keeps 5.1). Not opted in = unchanged.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    if (-not [regex]::IsMatch($Text, '(?m)^[ \t]*#[ \t]*BUILD-PUBLISH-REQUIRES-7[ \t]*\r?$')) { return $Text }
    $ms = [regex]::Matches($Text, '(?m)^(?:﻿)?#Requires -Version 5\.1[ \t]*(?=\r?$)')
    if ($ms.Count -ne 1) { throw "BUILD-PUBLISH-REQUIRES-7: the script has $($ms.Count) '#Requires -Version 5.1' lines, not exactly one -- nothing handed over" }
    $m = $ms[0]
    # ordinal: a culture-aware StartsWith treats U+FEFF as ignorable and answers TRUE for every line -- that put a BOM in front of a MID-FILE 7.0 line (HOST-2-REQUIRES-AFTER-HELP-1 moved it off line 1), so the parser no longer saw it
    $lead = if ($m.Value.StartsWith([string][char]0xFEFF, [System.StringComparison]::Ordinal)) { [string][char]0xFEFF } else { '' }
    return $Text.Substring(0, $m.Index) + $lead + '#Requires -Version 7.0' + $Text.Substring($m.Index + $m.Length)
}

function Test-PimSupportScriptNoOptionalLoads {
    # PURE. PIM 100.81: a script opts in with a line "# BUILD-NO-OPTIONAL-LOADS" (its OWN text, not a helper's).
    param([AllowNull()][AllowEmptyString()][string]$Text)
    return [regex]::IsMatch("$Text", '(?m)^[ \t]*#[ \t]*BUILD-NO-OPTIONAL-LOADS\b')
}

function Remove-PimSupportScriptOptionalLoads {
    <#
      PURE. PIM 100.81 (Set-PimLicense.ps1 as one file). The engine libraries a script inlines end with OPTIONAL
      loads of files that sit next to them in the repository:
          $__x = Join-Path $PSScriptRoot 'PIM-Other.ps1'
          if (Test-Path -LiteralPath $__x) { . $__x }
      In a downloaded file those can only ever load a same-named file somebody put next to the download. For a script that
      opted in (Test-PimSupportScriptNoOptionalLoads) every dot-source of a VARIABLE that the text assigns from Join-Path
      is replaced by a comment, so the published file loads nothing at all. Anything else that dot-sources (a literal path,
      a variable that is not such a path, a script block) is left alone -- the build then FAILS on it by name, never guesses.
      Found by the parser (CommandAst with the dot operator), never by text search.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $perr = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$perr)
    if (@($perr).Count) { throw "the text does not parse: $($perr[0].Message)" }
    $dots = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot }, $true))
    $sb = New-Object System.Text.StringBuilder $Text
    foreach ($d in @($dots | Sort-Object { $_.Extent.StartOffset } -Descending)) {
        $els = @($d.CommandElements)
        if ($els.Count -ne 1 -or $els[0] -isnot [System.Management.Automation.Language.VariableExpressionAst]) { continue }
        $var = "$($els[0].VariablePath.UserPath)"
        if ($var -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { continue }
        if (-not [regex]::IsMatch($Text, '(?m)\$' + [regex]::Escape($var) + '[ \t]*=[ \t]*Join-Path\b')) { continue }
        [void]$sb.Remove($d.Extent.StartOffset, $d.Extent.EndOffset - $d.Extent.StartOffset)
        [void]$sb.Insert($d.Extent.StartOffset, "<# optional load of `$$var left out: this file is self-contained #>")
    }
    return $sb.ToString()
}

function Get-PimPublicScriptForbiddenNames {
    # MAIL-NAMING 100.14 item 3 (owner 2026-10-09): a published script never names a customer, a test environment or an
    # internal tool. Regexes (case as written; (?i) where any case counts). tests/Test-PimMailNaming.ps1 keeps its OWN copy
    # of this list on purpose -- a test must not trust the build's list. DOC-18 (2026-10-30): no real name is written here
    # (this file ships) -- every customer, person, tenant and internal environment comes from the internal denylist
    # (Get-PimPublicScriptDenyEntries); only the generic platform / tool words stay.
    # PACKAGE-CLEAN-WORDLIST: the vendor's company name is on Invardia's word list (Get-PimPublicScriptDenyEntries), not here
    @('(?i)automatit', '(?i)automateit', 'Setup-PimContainers', 'Initialize-PlatformEnvironment') +
    @(Get-PimPublicScriptDenyEntries | ForEach-Object { $_.rx })
}

function Get-PimPublicScriptDenyEntries {
    <#
      DOC-18: the private names, from the internal denylist (internal/REAL-IDENTIFIERS.md, the block Test-PimSourceSanitization
      scans shipped source for): a GUID, `value:` (a substring), `word:` (a whole word, any case), `case:` (a whole word, exact
      case). A label ending in "=> <text>" names the generic words a published comment gets instead. FAILS CLOSED: without the
      list the support scripts are not built at all -- an unscrubbed build is never the fallback. A test that lifts this
      function sets $script:PimPublicScriptDenyFile (no $PSScriptRoot there).
    #>
    $p = "$script:PimPublicScriptDenyFile"
    if (-not $p -and "$PSScriptRoot") { $p = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'internal\REAL-IDENTIFIERS.md' }
    if (-not $p -or -not (Test-Path -LiteralPath $p)) { throw "cannot build the support scripts without the private name list (internal\REAL-IDENTIFIERS.md not found$(if ($p) { ": $p" }))" }
    $out = New-Object System.Collections.Generic.List[object]
    $in = $false
    foreach ($line in [IO.File]::ReadAllLines($p)) {
        if ($line -match '^##\s*DENYLIST-BEGIN') { $in = $true; continue }
        if ($line -match '^##\s*DENYLIST-END') { $in = $false; continue }
        if (-not $in -or $line -match '^\s*<!--') { continue }
        $pub = [regex]::Match($line, '=>\s*(?<p>.+?)\s*$')
        $m = [regex]::Match($line, '^\s*(?<k>word|case|value):\s*(?<v>[^#]+?)\s*(?:#.*)?$')
        if ($m.Success) {
            $k = $m.Groups['k'].Value; $v = $m.Groups['v'].Value.Trim().Trim('"', "'")
            if ($k -ne 'value' -and $v -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') { continue }   # the format note's own <name>
            $rx = switch ($k) {
                'word'  { '(?i)(?<![A-Za-z0-9])' + [regex]::Escape($v) + '(?![A-Za-z0-9])' }
                'case'  { '(?<![A-Za-z0-9])' + [regex]::Escape($v) + '(?![A-Za-z0-9])' }
                default { '(?i)' + [regex]::Escape($v) }
            }
            $def = if ($k -eq 'value') { 'an internal name' } else { 'a customer' }
            $out.Add([pscustomobject]@{ rx = $rx; public = $(if ($pub.Success) { $pub.Groups['p'].Value } else { $def }) })
            continue
        }
        $g = [regex]::Match($line, '\b(?<g>[0-9a-fA-F]{8})-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')
        if ($g.Success) { $out.Add([pscustomobject]@{ rx = '(?i)\b' + $g.Groups['g'].Value + '[0-9a-f-]*'; public = '<tenant>' }) }
    }
    if (-not $out.Count) { throw "cannot build the support scripts: the private name list ($p) has no entries" }
    # PACKAGE-CLEAN-WORDLIST: plus Invardia's word list (one word per line, '#' comments; whole word, any case). Set by the build
    # (-WordListPath); a test that lifts this function without setting it reads the internal denylist only. Not on this machine
    # (a test VM) = said once, the internal denylist still applies; the STOPPING scan is the release package's
    # (_PimReleasePackage.ps1 Get-PimReleaseDeny, fails closed), which every hand-over build machine runs.
    $wl = "$script:PimPublicScriptWordFile"
    if ($wl -and -not (Test-Path -LiteralPath $wl)) {
        if (-not $script:PimPublicScriptWordWarned) { Write-Warning "Invardia's package word list is not on this machine ($wl) -- the published scripts are checked against the internal name list only"; $script:PimPublicScriptWordWarned = $true }
        $wl = ''
    }
    if ($wl) {
        $nw = 0
        foreach ($line in [IO.File]::ReadAllLines($wl)) {
            $v = ($line -replace '#.*$', '').Trim()
            if ($v.Length -lt 3) { continue }
            $nw++
            $out.Add([pscustomobject]@{ rx = '(?i)(?<![A-Za-z0-9])' + [regex]::Escape($v) + '(?![A-Za-z0-9])'; public = 'an internal name' })
        }
        if (-not $nw) { throw "cannot build the support scripts: Invardia's package word list ($wl) has no words" }
    }
    return @($out.ToArray())
}

function ConvertTo-PimPublicScriptText {
    <#
      MAIL-NAMING 100.14 item 3: the comments of a published script are public too. The repository's comments keep their
      evidence ("measured on <test tenant>"); the PUBLISHED copy says it generically. Only COMMENT tokens are rewritten
      (the code runs unchanged); a forbidden name left anywhere after that -- in a string, in code -- FAILS the build,
      naming the line, so it is fixed in the source rather than shipped.
    #>
    param([Parameter(Mandatory)][string]$Text, [string]$Name = 'script')
    # DOC-18: the names come from the internal denylist (each with its own generic words); a name inside a hyphenated
    # account name becomes <tenant>; two names joined ("X and Y") read as "two test tenants".
    $rules = New-Object System.Collections.Generic.List[object]
    $deny = @(Get-PimPublicScriptDenyEntries)
    foreach ($d in $deny) { $rules.Add(@(('(?<=-)' + $d.rx + '(?=-)'), '<tenant>')) }
    foreach ($d in $deny) { $rules.Add(@($d.rx, $d.public)) }
    $rules.Add(@('\ba test tenant\s*(?:/|\+|and|&)\s*a test tenant\b', 'two test tenants'))
    foreach ($r in @(@('(?i)rg-automateit-', 'rg-pim-'), @('(?i)\bautomateit\b', 'the platform'),
        @('\bSetup-PimContainers(?:\.ps1)?', 'the deploy'), @('\bInitialize-PlatformEnvironment(?:\.ps1)?', 'the deploy'))) { $rules.Add($r) }
    $tokens = $null; $perr = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$perr)
    $sb = New-Object System.Text.StringBuilder $Text
    $anyName = [regex]((@($rules | ForEach-Object { "(?:$($_[0]))" })) -join '|')
    foreach ($t in @(@($tokens) | Where-Object { $_.Kind -eq [System.Management.Automation.Language.TokenKind]::Comment } | Sort-Object { $_.Extent.StartOffset } -Descending)) {
        $c = $t.Text
        if (-not $anyName.IsMatch($c)) { continue }
        foreach ($r in $rules) { $c = [regex]::Replace($c, $r[0], $r[1]) }
        if ($c -ne $t.Text) { [void]$sb.Remove($t.Extent.StartOffset, $t.Extent.EndOffset - $t.Extent.StartOffset); [void]$sb.Insert($t.Extent.StartOffset, $c) }
    }
    $out = Remove-PimPublicNotes -Text $sb.ToString() -Name $Name   # our own notes go too, and the line ends become LF
    $lines = $out -split "`n"
    foreach ($rx in Get-PimPublicScriptForbiddenNames) {
        if (-not [regex]::IsMatch($out, $rx)) { continue }
        for ($i = 0; $i -lt $lines.Count; $i++) {
            # an embedded data table (BUILD-EMBED) is base64: letters in it are not names, a match there would be chance
            if ($lines[$i] -match '# embedded by Build-PimSupportScripts:') { continue }
            if ([regex]::IsMatch($lines[$i], $rx)) { throw "$Name line $($i + 1) names a customer / test environment / internal tool ($rx) outside a comment -- fix it in the source: $($lines[$i].Trim())" }
        }
    }
    return $out
}

$sums = New-Object System.Collections.Generic.List[string]
$built = New-Object System.Collections.Generic.List[string]
$lines = New-Object System.Collections.Generic.List[string]
$docs = New-Object System.Collections.Generic.List[object]
$script:PimHostBuildVersion = $hostVersion
function Invoke-PimSupportScriptBuild {
    <#
      ONE published script: inlined, vetted, stamped, written to -Dest and checked there. Returns @{ Name; Sha; DocUrl;
      DocName; Manifest }. -Product hybrid-worker (HYBRID-WORKER-1) = a shared hybrid worker host script: its header and
      .NOTES name the host's own version, and its inlined helper must carry the stamped host version.
    #>
    param([Parameter(Mandatory)][string]$Entry, [Parameter(Mandatory)][string]$Dest, [ValidateSet('pim', 'hybrid-worker')][string]$Product = 'pim')
    $s = $Entry
    $OutDir = $Dest
    $rel = $s -replace '/', '\'
    $src = if ($rel -match '\\') { Join-Path $tools $rel } else { Join-Path $setup $rel }
    if (-not (Test-Path -LiteralPath $src)) { throw "script not found: $s" }
    $name = Split-Path $src -Leaf
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]'
    $srcText = [IO.File]::ReadAllText($src)
    $body = Expand-PimSupportScript -Text $srcText -BaseDir (Split-Path $src -Parent) -Seen $seen -SeenPaths $seenPaths
    if ($body -match '\.\s*\(Join-Path\s+\$PSScriptRoot') { throw "$name still loads a file next to it after inlining" }
    # 100.81: a script that says "# BUILD-NO-OPTIONAL-LOADS" is published with NO dot-source at all (checked below).
    $noLoads = Test-PimSupportScriptNoOptionalLoads -Text $srcText
    if ($noLoads) { $body = Remove-PimSupportScriptOptionalLoads -Text $body }
    # HYBRID-DEPLOY-STANDALONE: the files a BUILD-CARRY script runs from the tree travel inside it (vetted, hashed); the
    # published copy of a "# BUILD-PUBLISH-REQUIRES-7" script gets '#Requires -Version 7.0' in place of its 5.1 line (PS7-REQ)
    $solDir = Split-Path $tools -Parent
    $srcRelDir = ([IO.Path]::GetFullPath((Split-Path $src -Parent))).Substring(([IO.Path]::GetFullPath($solDir)).TrimEnd('\').Length).Trim('\').Replace('\', '/')
    # HOST-PACKAGE-VERSION-1 (3.1.91, Invardia ruling: Release Publishing compares RAW bytes, DLV-03): a hybrid worker host
    # script carries ONLY the host's own version (tools\hybrid-worker-host\VERSION), never PIM's release version -- so an
    # unchanged host package builds byte-identical in every PIM release. $stampVersion is the one version stamped into it.
    $stampVersion = if ($Product -eq 'hybrid-worker') { $hostVersion } else { $version }
    $body = Add-PimSupportScriptCarriedFiles -Text $body -SourceText $srcText -SourceRelDir $srcRelDir -SolutionRoot $solDir -Version $stampVersion -Name $name
    $carriedPaths = @(Get-PimSupportScriptCarriedPaths -Text $body)
    $body = Set-PimSupportScriptPublishRequires -Text $body
    # the blank line after the header matters: a line comment directly above the help block makes PowerShell treat them
    # as one comment group, and the help is lost (Get-Help shows only the syntax).
    $hdrWho = if ($Product -eq 'hybrid-worker') { "Hybrid worker host $hostVersion" } else { "PIM Manager $version" }
    $hdr = "# $hdrWho -- $name, standalone (built by tools/setup/Build-PimSupportScripts.ps1; helpers inlined: $(@($seen) -join ', ')$(if ($carriedPaths.Count) { "; files carried, each checked by SHA-256 and unpacked to a private temp folder at run time: $($carriedPaths.Count)" }))`r`n`r`n"
    # 12.7: .LINK + the permissions .NOTES from the manifest (in-scope scripts only)
    $docName = Get-PimScriptDocName -Script $name
    $manifest = Read-PimScriptDocManifest -Name $docName
    $docUrl = Get-PimScriptDocUrl -Script $docName
    $notesLabel = if ($Product -eq 'hybrid-worker') { "hybrid worker host $hostVersion" } else { "PIM Manager $version" }
    if ($manifest) { $body = Set-PimScriptDocHelp -Text $body -Notes (ConvertTo-PimScriptDocNotes -Manifest $manifest -DocUrl $docUrl -Label $notesLabel) -DocUrl $docUrl }
    # 100.52: the header names the version for a reader; the banner ("<Script> version <x.y.z> - documentation: <page>")
    # reads it from the inlined _PimScriptDoc.ps1, whose BUILD-VERSION line is stamped here (no repository, no VERSION
    # file next to a downloaded script). An in-scope script whose standalone carries no stamp fails the build.
    # HOST-PACKAGE-VERSION-1: a host script's BUILD-VERSION line takes the HOST version too (no PIM version in a host file)
    $body = Set-PimScriptBuildVersion -Text $body -Version $stampVersion
    if ($manifest -and -not (Test-PimScriptBuildVersionStamped -Text $body -Version $stampVersion)) { throw "$name`: the inlined _PimScriptDoc.ps1 has no stamped version (BUILD-VERSION line) -- its banner would not name the version" }
    # HYBRID-WORKER-1: the host's OWN version (tools\hybrid-worker-host\VERSION) -- a host script's banner names it
    if ($Product -eq 'hybrid-worker' -and $hostVersion) { $body = Set-HybridWorkerHostBuildVersion -Text $body -Version $hostVersion }
    if ($Product -eq 'hybrid-worker' -and $body -notmatch ("(?m)^[ \t]*\`$script:HybridWorkerHostScriptVersion = '" + [regex]::Escape($hostVersion) + "'[ \t]*# BUILD-HOST-VERSION stamped")) { throw "$name`: the inlined _PimScriptDoc.ps1 has no stamped host version (BUILD-HOST-VERSION line) -- its banner would not name the host version" }
    $body = ConvertTo-PimPublicScriptText -Text $body -Name $name   # public: no customer / internal names (100.14)
    # keep '#Requires' first if the script starts with it (HOST-2-REQUIRES-AFTER-HELP-1: no published script does any more --
    # its #Requires stands after the help + param block, so the header goes on top, a blank line before the help)
    if ($body -match '^(#Requires[^\r\n]*\r?\n)') { $body = $Matches[1] + $hdr + $body.Substring($Matches[1].Length) } else { $body = $hdr + $body }
    # INSTALL-1 ALIGN: the launcher is built TWICE from the same text. <OutDir>\community\ gets the COMMUNITY copy (the file
    # attached to the public GitHub release: self-contained, its own SHA256SUMS.txt -- the raw repository file loads a helper
    # from its folder and does not run on its own); <OutDir> itself gets Invardia's PRO copy. The two differ in the one
    # INSTALL-CHANNEL line only. Each is stamped before it is written, signed and hashed, so its checksum is of its own bytes.
    if ($name -eq 'Start-PimManagerInstall.ps1') {
        $comDir = Join-Path $OutDir 'community'
        New-Item -ItemType Directory -Force -Path $comDir | Out-Null
        $comOut = Join-Path $comDir $name
        Write-PimHandoverText -Path $comOut -Text (Set-PimInstallChannelStamp -Text $body -Channel 'community') -Bom -Strict
        $comErr = $null; $comAst = [System.Management.Automation.Language.Parser]::ParseFile($comOut, [ref]$null, [ref]$comErr)
        if (@($comErr).Count) { throw "community\$name does not parse after inlining: $($comErr[0].Message)" }
        $comDots = @($comAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot }, $true))
        # allowed, by their exact text: the last step loads the REST helpers of the release this file has just downloaded and checked
        $fromRelease = @(". (Join-Path `$Tree 'engine/_shared/PIM-Rest.ps1')", ". (Join-Path `$Tree 'engine/_shared/PIM-ArmSetup.ps1')", ". (Join-Path `$Tree 'tools/setup/_PimSignedIn.ps1')")
        $comDots = @($comDots | Where-Object { $_.Extent.Text -cnotin $fromRelease })
        if ($comDots.Count) { throw "community\$name still dot-sources after inlining (line $($comDots[0].Extent.StartLineNumber): $($comDots[0].Extent.Text))" }
        if ($wholeHandover -and -not $TryBuild) {
            $relFile = if ("$ReleaseInstaller".Trim()) { $ReleaseInstaller } else { Join-Path $solDir $name }
            if (-not (Test-Path -LiteralPath $relFile)) { throw "the start script of the release was not found ($relFile) -- nothing handed over: the release is made first" }
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $relFile).Hash -ne (Get-FileHash -Algorithm SHA256 -LiteralPath $comOut).Hash) { throw "community\$name is not byte for byte the one in the release ($relFile) -- nothing handed over: make it again with -Scripts '$name', put it in the release, then build the hand-over (-TryBuild only looks)" }
        }
        $comHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $comOut).Hash.ToLowerInvariant()
        Write-PimHandoverText -Path (Join-Path $comDir 'SHA256SUMS.txt') -Text "$comHash  $name`n"
        Write-Host "built community\$name (the GitHub release copy, sha256 $comHash)"
        $body = Set-PimInstallProExamples -Text (Set-PimInstallChannelStamp -Text $body -Channel 'pro')
    }
    $out = Join-Path $OutDir $name
    Write-PimHandoverText -Path $out -Text $body -Bom
    # must still parse
    $errs = $null; $ast = [System.Management.Automation.Language.Parser]::ParseFile($out, [ref]$null, [ref]$errs)
    if (@($errs).Count) { throw "$name does not parse after inlining: $($errs[0].Message)" }
    # PS7-REQ: the same rule Invardia's import enforces -- '#Requires -Version 7.0' in the published file, after its help
    # + param block (HOST-2-REQUIRES-AFTER-HELP-1; 5.1 for the named exceptions) and a "Requirements:" section first in the help's .NOTES. Refused here, so a
    # script without them is never handed over.
    $reqBad = @(Get-PimSupportScriptRequirementProblems -Text ([IO.File]::ReadAllText($out)) -Name $name)
    if ($reqBad.Count) { Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue; throw "$name is not handed over (PS7-REQ): $($reqBad -join '; ') -- fix the source script's #Requires line (after the help + param block) / help .NOTES" }
    if ($manifest) {
        $help = $ast.GetHelpContent()
        if (-not $help -or -not @($help.Links | Where-Object { "$_".Trim() -eq $docUrl }).Count) { throw "$name`: the built help has no .LINK $docUrl (Get-Help would not find it)" }
    }
    # Scripts from outside tools\setup (e.g. pim-activator/Deploy-PimActivatorBackend.ps1) must not dot-source ANYTHING
    # (a standalone file has nothing next to it). tools\setup scripts keep the previous rule only: their helpers may
    # carry a guarded, optional dot-source (_PimSqlAdminGroup.ps1's PIM-Rest fallback) that must not fail the build.
    # 100.81: a tools\setup script that opted in with "# BUILD-NO-OPTIONAL-LOADS" is held to the strict rule too.
    if ($rel -match '\\' -or $noLoads) {
        $dots = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot }, $true))
        # HYBRID-DEPLOY-STANDALONE: a carrying script may dot-source a file IT CARRIES (from the folder it unpacks them to,
        # "(Join-Path $solRoot '<carried file>')") -- nothing else
        if ($carriedPaths.Count) {
            $dots = @($dots | Where-Object {
                $dm = [regex]::Match($_.Extent.Text, "^\.\s*\(Join-Path\s+\`$solRoot\s+'(?<f>[^']+)'\)$")
                -not ($dm.Success -and $carriedPaths -contains (Resolve-PimCarriedPath -Dir '' -Path $dm.Groups['f'].Value))
            })
        }
        if ($name -eq 'Start-PimManagerInstall.ps1') { $dots = @($dots | Where-Object { $_.Extent.Text -cnotin $fromRelease }) }
        if ($dots.Count) { throw "$name still dot-sources after inlining (line $($dots[0].Extent.StartLineNumber): $($dots[0].Extent.Text))" }
    }
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $out).Hash.ToLowerInvariant()
    Write-Host "built $(if ($Product -ne 'pim') { "$Product/" })$name ($((Get-Item $out).Length) bytes, sha256 $h)"
    return [pscustomobject]@{ Name = $name; Sha = $h; DocUrl = $docUrl; DocName = $docName; Manifest = $manifest }
}
foreach ($s in $Scripts) {
    $b = @(Invoke-PimSupportScriptBuild -Entry $s -Dest $OutDir -Product 'pim')[-1]
    $sums.Add("$($b.Sha)  $($b.Name)")
    $built.Add($b.Name)
    $lines.Add(('{0}  {1}  sha256 {2}' -f $b.Name, $b.DocUrl, $b.Sha))
    if ($b.Manifest) { $docs.Add(@{ Manifest = $b.Manifest; Name = $b.DocName; Sha = $b.Sha; Standalone = $true }) }
}
# 12.7: the package scripts' manifests (installers, operator routes) -- they have a page too, no download
if ($IncludePackageManifests) {
    foreach ($e in $script:PimScriptDocScripts) {
        $n = Get-PimScriptDocName -Script $e.Path
        if (@($docs | Where-Object { $_.Name -eq $n }).Count) { continue }
        $docs.Add(@{ Manifest = (Read-PimScriptDocManifest -Name $n); Name = $n; Sha = ''; Standalone = $false })
        $lines.Add(('{0}.ps1  {1}  (part of the PIM Manager package: tools/{2})' -f $n, (Get-PimScriptDocUrl -Script $n), $e.Path))
    }
}
foreach ($d in $docs) {
    $m = $d.Manifest
    $o = [ordered]@{}
    foreach ($p in $m.PSObject.Properties) { $o[$p.Name] = $p.Value }
    $o['version'] = $version
    $o['docUrl'] = Get-PimScriptDocUrl -Script $d.Name
    $o['standalone'] = [bool]$d.Standalone
    if ($d.Standalone) {
        # INSTALL-1 ALIGN: the hand-over's launcher is the PRO copy, hosted by Invardia -- never the GitHub release link
        $o['download'] = if ($d.Name -eq 'Start-PimManagerInstall') { "$($script:PimSupportScriptBaseUrl)Start-PimManagerInstall.ps1" } else { Get-PimSupportScriptUrl -Script $d.Name }
        $o['sha256'] = $d.Sha
        # scripts are never signed: no signing field (a source manifest that still carries one loses it here)
        foreach ($k in 'signed', 'signer') { if ($o.Contains($k)) { $o.Remove($k) } }
    }
    $mf = Join-Path $OutDir "$($d.Name).doc.json"
    Write-PimHandoverText -Path $mf -Text ($o | ConvertTo-Json -Depth 8)
    $sums.Add("$((Get-FileHash -Algorithm SHA256 -LiteralPath $mf).Hash.ToLowerInvariant())  $($d.Name).doc.json")
}
# ---- HYBRID-WORKER-1 (Invardia decision B, 2026-11-29): the SHARED hybrid worker host scripts -> <OutDir>\hybrid-worker,
# published at https://invardia.com/support/hybrid-worker/<Script>.ps1 with their own SHA256SUMS.txt and README.txt and the
# host's OWN version. Each one is built exactly like a PIM support script (one self-contained file, vetted, help .LINK +
# .NOTES from its manifest). The top-level SHA256SUMS.txt lists these files too (DLV-04: every file of the hand-over).
$hostBuilt = New-Object System.Collections.Generic.List[object]
$prevDir = if ("$PreviousDir".Trim()) { $PreviousDir } else { Get-PimHandoverPreviousDir -OutDir $OutDir -Version $version }
if ("$PreviousDir".Trim() -and -not (Test-Path -LiteralPath $PreviousDir)) { throw "-PreviousDir $PreviousDir not found" }
if (@($HostScripts).Count) {
    if (-not $hostVersion) { throw "the hybrid worker host has no version (tools\hybrid-worker-host\VERSION not found or empty) -- nothing handed over" }
    if ($hostVersion -notmatch '^\d+\.\d+\.\d+$') { throw "the hybrid worker host version '$hostVersion' is not x.y.z -- nothing handed over" }
    $hostDir = Join-Path $OutDir 'hybrid-worker'
    New-Item -ItemType Directory -Force -Path $hostDir | Out-Null
    $hSums = New-Object System.Collections.Generic.List[string]
    $hLines = New-Object System.Collections.Generic.List[string]
    foreach ($s in $HostScripts) {
        if (-not (Test-HybridWorkerHostScript -Script $s)) { throw "$s is not one of the hybrid worker host scripts (tools\setup\_PimScriptDoc.ps1 HybridWorkerHostDocScripts)" }
        $b = @(Invoke-PimSupportScriptBuild -Entry $s -Dest $hostDir -Product 'hybrid-worker')[-1]
        if (-not $b.Manifest) { throw "$($b.Name): a hybrid worker host script has no manifest (tools\setup\script-docs\$($b.DocName).doc.json)" }
        $hostBuilt.Add($b)
        $hSums.Add("$($b.Sha)  $($b.Name)")
        $hLines.Add(('{0}  {1}  sha256 {2}' -f $b.Name, $b.DocUrl, $b.Sha))
        $o = [ordered]@{}
        foreach ($p in $b.Manifest.PSObject.Properties) { $o[$p.Name] = $p.Value }
        $o['product'] = 'hybrid-worker'
        $o['version'] = $hostVersion
        $o['docUrl'] = Get-PimScriptDocUrl -Script $b.DocName
        $o['standalone'] = $true
        $o['download'] = Get-PimSupportScriptUrl -Script $b.DocName
        $o['sha256'] = $b.Sha
        foreach ($k in 'signed', 'signer') { if ($o.Contains($k)) { $o.Remove($k) } }
        $mf = Join-Path $hostDir "$($b.DocName).doc.json"
        Write-PimHandoverText -Path $mf -Text ($o | ConvertTo-Json -Depth 8)
        $hSums.Add("$((Get-FileHash -Algorithm SHA256 -LiteralPath $mf).Hash.ToLowerInvariant())  $($b.DocName).doc.json")
    }
    $hFirst = $hostBuilt[0].Name
    # PUB-10: the host package has its own version; the earlier one's is the first line of its own README. Said in the TOP README
    # only: an unchanged host package must stay byte-identical in every PIM release (HOST-PACKAGE-VERSION-1)
    $hPrev = if ($prevDir -and (Test-Path -LiteralPath (Join-Path $prevDir 'hybrid-worker'))) { Join-Path $prevDir 'hybrid-worker' } else { '' }
    $hPrevV = if ($hPrev) { [regex]::Match([IO.File]::ReadAllText((Join-Path $hPrev 'README.txt')), '^\W*Hybrid worker host (\d+\.\d+\.\d+)').Groups[1].Value } else { '' }
    $hItems = @(foreach ($x in $hostBuilt) { @{ Name = $x.Name; File = $x.Name; Page = $false }; @{ Name = $x.DocName; File = "$($x.DocName).doc.json"; Page = $true } })
    $hChange = @(Get-PimHandoverChangeLines -OutDir $hostDir -PreviousDir $hPrev -PreviousVersion $hPrevV -Version $hostVersion -Items $hItems)
    Write-PimHandoverText -Path (Join-Path $hostDir 'README.txt') -Text @"
Hybrid worker host $hostVersion -- the shared host setup scripts for https://invardia.com/support/hybrid-worker/<file>
The same scripts and parameters for every product's hybrid worker. Each file is self-contained (no other files needed).
Documentation index: $($script:HybridWorkerHostDocBaseUrl)

Run a script -- two lines, download then run (never pipe to Invoke-Expression):
  Invoke-WebRequest $($script:HybridWorkerHostSupportBaseUrl)$hFirst -OutFile $hFirst
  .\$hFirst -WhatIf

Optional, for whoever verifies a download (never part of the shown command): its SHA256 is its line in SHA256SUMS.txt
(Get-FileHash .\<file> -Algorithm SHA256).

Scripts (name, documentation page, SHA256):
$($hLines -join "`r`n")

Manifests: <Script>.doc.json next to each script -- the source of each documentation page.
Checksums: SHA256SUMS.txt (every file of this folder).

"@
    $hSums.Add("$((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $hostDir 'README.txt')).Hash.ToLowerInvariant())  README.txt")
    Write-PimHandoverText -Path (Join-Path $hostDir 'SHA256SUMS.txt') -Text (($hSums -join "`n") + "`n")
    # the top-level SHA256SUMS.txt covers these files too (its own SHA256SUMS.txt excepted, like community\)
    # review B (H): ONLY the files THIS build wrote (the folder's own SHA256SUMS lines) -- never a leftover of an earlier build
    # in a reused output folder
    foreach ($hl in @($hSums)) {
        if ("$hl" -match '^([0-9a-f]{64})  (.+)$') { $sums.Add("$($Matches[1])  hybrid-worker/$($Matches[2])") }
    }
    Write-Host "built hybrid-worker/ (hybrid worker host $hostVersion, $($hostBuilt.Count) scripts)"
}

# PUB-10: which scripts and pages are new in behaviour, which only got the version stamp
$chItems = @(foreach ($x in $built) { @{ Name = $x; File = $x; Page = $false } }) + @(foreach ($x in $docs) { @{ Name = $x.Name; File = "$($x.Name).doc.json"; Page = $true } })
$prevV = if ($prevDir) { [regex]::Match([IO.File]::ReadAllText((Join-Path $prevDir 'README.txt')), '^\W*PIM Manager (\d+\.\d+\.\d+)').Groups[1].Value } else { '' }
$change = @(Get-PimHandoverChangeLines -OutDir $OutDir -PreviousDir $prevDir -PreviousVersion $prevV -Version $version -Items $chItems)
$first = if ($built.Count) { $built[0] } else { 'Initialize-PimSqlAdminGroup.ps1' }
# This README is PUBLISHED (invardia.com/support/pim/README.txt). Owner 2026-10-28: public text says what the product does and
# never what it does not check; scripts are never signed (owner 2026-11-03), so it says nothing about signing.
Write-PimHandoverText -Path (Join-Path $OutDir 'README.txt') -Text @"
PIM Manager $version -- standalone support scripts for https://invardia.com/support/pim/<file>
Each file is self-contained (no other files needed). Documentation index: $($script:PimScriptDocBaseUrl)

Run a script -- two lines, download then run (never pipe to Invoke-Expression):
  Invoke-WebRequest https://invardia.com/support/pim/$first -OutFile $first
  .\$first -WhatIf

Optional, for whoever verifies a download (never part of the shown command): its SHA256 is its line in SHA256SUMS.txt
(Get-FileHash .\<file> -Algorithm SHA256).

Scripts (name, documentation page, SHA256):
$($lines -join "`r`n")

$($change -join "`r`n")

Launchers (one file each that downloads a larger package, checks its SHA-256 and then runs it):
$(if ($built -contains 'Start-PimManagerInstall.ps1') { '  Start-PimManagerInstall.ps1 -- installs PIM Manager from the full release package, which is too large to inline. It downloads the package of your update ring from invardia.com, checks its SHA-256 against Invardia''s release manifest for that version, prints what it downloaded and from where, and stops with nothing installed on a mismatch.' } else { '  (none in this build)' })

Manifests: <Script>.doc.json next to each script -- the source of each documentation page.
Checksums: SHA256SUMS.txt (every file of this folder). Rebuilt with every PIM release that changes them (tools/setup/Build-PimSupportScripts.ps1).
$(if ($hostBuilt.Count) { "The hybrid worker HOST setup (shared by every product, its own version $hostVersion) is published apart: $($script:HybridWorkerHostSupportBaseUrl) (folder hybrid-worker/ of this hand-over).`r`nHybrid worker host -- $($hChange -join "`r`n")" })

"@
# DLV-04 (framework 0.1 B (3), Invardia's alignment checklist 2026-11-03): SHA256SUMS.txt covers EVERY file of the hand-over --
# the scripts, the manifests, README.txt and the community launcher copy (community/<name>; community\SHA256SUMS.txt keeps its
# own one line for the GitHub release). Written last, so README.txt is hashed as handed over.
$comCopy = Join-Path $OutDir 'community\Start-PimManagerInstall.ps1'
if (Test-Path -LiteralPath $comCopy) { $sums.Add("$((Get-FileHash -Algorithm SHA256 -LiteralPath $comCopy).Hash.ToLowerInvariant())  community/Start-PimManagerInstall.ps1") }
$sums.Add("$((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $OutDir 'README.txt')).Hash.ToLowerInvariant())  README.txt")
Write-PimHandoverText -Path (Join-Path $OutDir 'SHA256SUMS.txt') -Text (($sums -join "`n") + "`n")
