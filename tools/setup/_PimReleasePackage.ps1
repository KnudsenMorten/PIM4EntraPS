<#
.SYNOPSIS
    SEC-PKG-INTERNAL (2026-11-03) -- what a PIM Manager release PACKAGE must never carry, in ONE place.

.DESCRIPTION
    Two packers build the archives an install's updater (and, with PRO-PACKAGE-FROM-INVARDIA, a customer admin's PC) receives:
      * Publish-PimInvardiaRelease.ps1  pim-manager-src-<v>.zip, git archive of the release TAG (Invardia's update platform);
      * Publish-PimSourceArchive.ps1    pim-src-<v>.tar.gz, git archive of HEAD (or a tar of a synced tree) -- DELETED 3.1.93
                                        (NO-AZ-SHIPPED-SETUP-1; the pim-src source is retired, UPDATE-SIGNED-ONLY-1).
    Both packed `.dockerignore SOLUTIONS/PIM4EntraPS` whole, so internal/ (real identifiers, install values, identities),
    CLAUDE.md, docs/REQUIREMENTS.md, docs/TESTS.md and tests/ (live harness values) rode along. The images were always clean
    (the Manager Dockerfile deletes tests/ internal/ docs/ before its final stage); the PACKAGE was not.

    THE RULE covers the public publish's strip (.github/scripts/publish-stage.ps1 + solution.publish.json), copied here per the
    solution-isolation rule (never widen the shared stage script for one solution), and DESIGN-NOT-SHIPPED-1 (3.1.97): an
    internal document never ships, wherever it sits and however its name is written:
      * a FILE named DESIGN.md, REQUIREMENTS.md, TESTS.md, SUPPORT-FIX-CATALOG.md, CLAUDE.md or conformance*.txt (any case), at any depth;
      * a FOLDER named internal, tests, logs, staging, demo or output (any case), at any depth;
      * an internal-only launcher (*.internal-vm.* / *.internal-azure.*);
      * solution.publish.json at the solution root;
      * a test file (*.Tests.ps1), at any depth;
      * in docs/ only what is on the allow list ships: FEATURES.md, img/ and security-pack/. A new document is internal until
        it is added here on purpose;
      * the vendor's own release tools that nothing in the product calls (the list below).
    An archive inside the package is refused too: nobody can see what is in it.
    The packer leaves them out (the pathspecs); the check step REFUSES a zip that still carries one and names the file.
    Nothing an install or the updater needs is among them: the Manager image deletes tests/ internal/ output/ itself, the
    installer and the updater run only engine/, tools/, sql/, config/, templates/, workloads/, vendor/ and VERSION, and every
    read of tests\live\* in shipped code is behind a Test-Path (the public Community release has never carried tests/).

      Get-PimReleaseExcludePathspecs  the git `:(exclude)` pathspecs for `git archive ... -- <paths> <these>`
      Test-PimReleaseInternalPath     PURE: is one archive entry (repo-relative) internal-only?
      Get-PimReleaseInternalEntries   PURE: the internal-only entries of a listing (the check step's refusal)
      Get-PimReleaseZipInternalEntries the same, read from a zip file (its entry names, optional top folder stripped)
      Test-PimReleaseZip              Publish-PimInvardiaRelease's whole "check the zip" step (shape + version + internal)
#>
#Requires -Version 5.1

$script:PimReleaseStripFileNames = @('CLAUDE.md', 'REQUIREMENTS.md', 'TESTS.md', 'DESIGN.md', 'SUPPORT-FIX-CATALOG.md', 'conformance*.txt', '*.Tests.ps1')   # wildcards allowed
$script:PimReleaseStripDirNames = @('internal', 'tests', 'logs', 'staging', 'demo', 'output')
$script:PimReleaseSolutionPrefix = 'SOLUTIONS/PIM4EntraPS'
# a file at the solution root only (the stage's top-level strip)
$script:PimReleaseSolutionRootStrip = @('solution.publish.json')
# the vendor's own release tools (solution-relative): nothing that ships calls them
$script:PimReleaseVendorOnly = @('tools/setup/Release-PimFix.ps1', 'tools/setup/Invoke-PimNightlySuite.ps1', 'tools/setup/Register-PimFastReleaseTasks.ps1', 'tools/setup/Push-PimBacklog.ps1', 'tools/setup/Pim-Backlog.ps1', 'tools/setup/Publish-PimInvardiaRelease.ps1', 'tools/setup/Publish-PimInvardiaReleaseNotes.ps1', 'tools/setup/Send-PimInvardiaReleaseReview.ps1')
# what docs/ may carry: a file name, or a folder with its '/'
$script:PimReleaseDocsAllowed = @('FEATURES.md', 'img/', 'security-pack/')
# an archive by its name; the check step also looks at the first bytes of every file
$script:PimReleaseArchiveExt = @('.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.cab', '.nupkg', '.crx', '.bacpac', '.jar')

function Get-PimReleaseExcludePathspecs {
    <#
      PURE. The `:(exclude)` pathspecs that keep every internal-only path out of `git archive <ref> -- <paths>`. glob + icase
      magic, so a name matches at any depth and in any case (the stage lowercases folder names before comparing). An exclude
      that matches nothing is not an error (only a POSITIVE pathspec must match), so an older tag packs the same way.
    #>
    param([string]$SolutionPrefix = $script:PimReleaseSolutionPrefix)
    $p = "$SolutionPrefix".Trim().TrimEnd('/')
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($d in $script:PimReleaseStripDirNames) { $out.Add(":(exclude,glob,icase)**/$d/**") }
    foreach ($f in $script:PimReleaseStripFileNames) { $out.Add(":(exclude,glob,icase)**/$f") }
    $out.Add(':(exclude,glob)**/*.internal-vm.*')
    $out.Add(':(exclude,glob)**/*.internal-azure.*')
    foreach ($f in $script:PimReleaseSolutionRootStrip + $script:PimReleaseVendorOnly) { $out.Add(":(exclude,icase)$p/$f") }
    return $out.ToArray()
}

function Get-PimReleaseDocsExcludes {
    <#
      PURE. A pathspec cannot say "only these", so the packer lists the tag's files under docs/ (-Names, repo-relative) and gets
      one exclude for each that is not on the allow list.
    #>
    param([AllowEmptyCollection()][AllowEmptyString()][string[]]$Names = @(), [string]$SolutionPrefix = $script:PimReleaseSolutionPrefix)
    return @(@($Names) | Where-Object { "$_".Trim() -and -not (Test-PimReleaseDocsAllowed -Path $_ -SolutionPrefix $SolutionPrefix) } | ForEach-Object { ":(exclude,literal)$_" })
}

function Test-PimReleaseDocsAllowed {
    <# PURE. $true for a path outside the solution's docs/ folder, and for one inside it that is on the allow list. #>
    param([AllowEmptyString()][string]$Path, [string]$SolutionPrefix = $script:PimReleaseSolutionPrefix)
    $p = "$Path".Replace('\', '/').TrimStart('/'); $s = "$SolutionPrefix".Trim().TrimEnd('/')
    $docs = $(if ($s) { "$s/docs/" } else { 'docs/' })
    if (-not $p.StartsWith($docs, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $rel = $p.Substring($docs.Length)
    if (-not $rel) { return $true }   # the docs folder entry itself
    foreach ($a in $script:PimReleaseDocsAllowed) { if ($a.EndsWith('/')) { if ($rel.StartsWith($a, [StringComparison]::OrdinalIgnoreCase)) { return $true } } elseif ($rel -ieq $a) { return $true } }
    return $false
}

function Test-PimReleaseArchive {
    <# PURE. Is this entry an archive: by its name, or by its first bytes (-Head: zip, gzip, 7z, rar, crx)? #>
    param([AllowEmptyString()][string]$Name, [AllowNull()][byte[]]$Head)
    if ($script:PimReleaseArchiveExt -contains [IO.Path]::GetExtension("$Name").ToLowerInvariant()) { return $true }
    if ($null -eq $Head -or $Head.Length -lt 4) { return $false }
    $hex = ([BitConverter]::ToString($Head, 0, 4)).Replace('-', '')
    return ($hex -in @('504B0304', '377ABCAF', '52617221', '43723234') -or $hex.StartsWith('1F8B'))
}

function Test-PimReleaseInternalPath {
    <#
      PURE. -Path is one archive entry, repo-relative ('SOLUTIONS/PIM4EntraPS/internal/X.md', '.dockerignore'); '\' or '/'.
      $true when it must never ship (the rule at the top). A folder entry ('.../internal/') counts too.
    #>
    param([AllowEmptyString()][string]$Path, [string]$SolutionPrefix = $script:PimReleaseSolutionPrefix)
    $p = "$Path".Replace('\', '/').TrimStart('/')
    if (-not $p) { return $false }
    $isDir = $p.EndsWith('/')
    $segs = @($p.TrimEnd('/') -split '/' | Where-Object { $_ })
    if (-not $segs.Count) { return $false }
    $dirSegs = if ($isDir) { $segs } elseif ($segs.Count -gt 1) { $segs[0..($segs.Count - 2)] } else { @() }
    foreach ($s in $dirSegs) { if ($script:PimReleaseStripDirNames -contains $s.ToLowerInvariant()) { return $true } }
    $leaf = $segs[-1]
    if (-not $isDir) { foreach ($f in $script:PimReleaseStripFileNames) { if ($leaf -like $f) { return $true } } }   # -like: any case, wildcards
    if (-not $isDir -and $leaf -match '\.internal-(vm|azure)\.') { return $true }
    $pre = "$SolutionPrefix".Trim().TrimEnd('/'); if ($pre) { $pre += '/' }   # '' = the public tree, where the solution IS the root
    if ($p.StartsWith($pre, [StringComparison]::OrdinalIgnoreCase) -and (($script:PimReleaseSolutionRootStrip + $script:PimReleaseVendorOnly) -contains $p.Substring($pre.Length))) { return $true }
    return (-not (Test-PimReleaseDocsAllowed -Path $p -SolutionPrefix $SolutionPrefix))
}

function Get-PimReleaseInternalEntries {
    <# PURE. The entries of -Names (repo-relative after -StripTop is removed) that must not be in a release package. #>
    param([AllowEmptyCollection()][string[]]$Names = @(), [string]$StripTop = '', [string]$SolutionPrefix = $script:PimReleaseSolutionPrefix)
    $top = "$StripTop".Replace('\', '/').Trim().TrimEnd('/')
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($n in @($Names)) {
        $e = "$n".Replace('\', '/')
        $rel = $e
        if ($top -and $e.StartsWith("$top/", [StringComparison]::Ordinal)) { $rel = $e.Substring($top.Length + 1) }
        if (Test-PimReleaseInternalPath -Path $rel -SolutionPrefix $SolutionPrefix) { $out.Add($e) }
    }
    return $out.ToArray()
}

function Test-PimReleaseZip {
    <#
      Publish-PimInvardiaRelease's "check the zip" step (reads only): every entry under the ONE top folder
      pim-manager-src-<Version>/, its SOLUTIONS/PIM4EntraPS/VERSION says -Version, and NO internal-only path is in it
      (SEC-PKG-INTERNAL), and NO real identifier in the CONTENT of any text file (-Deny: Read-PimReleaseDenylist; none given =
      refused, fail closed). Returns @{ ok; reason; count; leaked; contentHits }. The caller refuses (removes the zip, sends
      nothing) on ok=$false. The reason names files and lines, never an identifier.
    #>
    param([Parameter(Mandatory)][string]$ZipPath, [Parameter(Mandatory)][string]$Version, [object[]]$Deny = @())
    $top = "pim-manager-src-$Version"
    $res = @{ ok = $false; reason = ''; count = 0; leaked = @(); contentHits = @() }
    if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
    $z = $null
    try { $z = [System.IO.Compression.ZipFile]::OpenRead($ZipPath) } catch { $res.reason = "the release zip cannot be read: $($_.Exception.Message)"; return $res }
    try {
        $names = @($z.Entries | ForEach-Object { $_.FullName })
        $res.count = $names.Count
        $bad = @($names | Where-Object { -not "$_".StartsWith("$top/") })
        if ($bad.Count) { $res.reason = "the zip has entries outside $top/ (e.g. $($bad[0]))"; return $res }
        $ve = $z.Entries | Where-Object { $_.FullName -eq "$top/SOLUTIONS/PIM4EntraPS/VERSION" } | Select-Object -First 1
        if (-not $ve) { $res.reason = 'the zip carries no SOLUTIONS/PIM4EntraPS/VERSION'; return $res }
        $sr = New-Object System.IO.StreamReader($ve.Open()); try { $inner = $sr.ReadToEnd().Trim() } finally { $sr.Dispose() }
        if ($inner -ne $Version) { $res.reason = "VERSION inside the zip is '$inner', not $Version"; return $res }
        $leak = @(Get-PimReleaseInternalEntries -Names $names -StripTop $top)
        if ($leak.Count) {
            $res.leaked = $leak
            $res.reason = ("REFUSED: the release zip carries {0} internal-only path(s): {1}{2} -- the internal documents, the internal notes and the test suite never leave the repository" -f $leak.Count, (@($leak | Select-Object -First 10) -join ', '), $(if ($leak.Count -gt 10) { " and $($leak.Count - 10) more" } else { '' }))
            return $res
        }
        $arc = @(foreach ($e in $z.Entries) {
            if ($e.FullName.EndsWith('/')) { continue }
            $head = New-Object byte[] 4; $got = 0; $st = $e.Open()
            try { while ($got -lt 4) { $k = $st.Read($head, $got, 4 - $got); if ($k -le 0) { break }; $got += $k } } finally { $st.Dispose() }
            if (Test-PimReleaseArchive -Name $e.FullName -Head $(if ($got -eq 4) { $head } else { $null })) { $e.FullName }
        })
        if ($arc.Count) {
            $res.leaked = $arc
            $res.reason = ("REFUSED: the release zip carries {0} archive(s) inside: {1} -- what is in them cannot be checked" -f $arc.Count, (@($arc | Select-Object -First 10) -join ', '))
            return $res
        }
    } finally { $z.Dispose() }
    if (-not @($Deny).Count) { $res.reason = 'REFUSED: no private identifier list to scan the content against -- the package cannot be checked'; return $res }
    $ch = @(Get-PimReleaseZipContentHits -ZipPath $ZipPath -Deny $Deny -StripTop $top)
    if ($ch.Count) {
        $res.contentHits = $ch
        $res.reason = ("REFUSED: {0} file line(s) in the release zip carry a real identifier or a secret -- {1}{2}. Remove it from the source, commit, tag again." -f $ch.Count, (@($ch | Select-Object -First 5) -join '; '), $(if ($ch.Count -gt 5) { "; and $($ch.Count - 5) more" } else { '' }))
        return $res
    }
    $res.ok = $true
    return $res
}

# ---- CONTENT SCAN (framework 0 "Installer rules", item 7; 2026-11-03) -------------------------------------------------------
# A path rule cannot see a customer name in a comment, a release note or an ops script. So the check step ALSO reads every
# text file IN the package and refuses on a real identifier: PIM's own denylist (internal/REAL-IDENTIFIERS.md, the block
# Test-PimSourceSanitization.ps1 parses -- GUIDs, also by their unique first 8 hex; value: literals; word: / case: whole
# words) plus the secret shapes the public sanitization blocks (a private key block, a GitHub token). A finding names the
# FILE and LINE and the kind of entry -- NEVER the identifier itself (the refusal lands in logs and transcripts).
# FAILS CLOSED: no readable denylist = the package is refused (a scan that checks nothing is not a pass).
$script:PimReleaseTextExt = @('.ps1', '.psm1', '.psd1', '.json', '.sql', '.md', '.yml', '.yaml', '.xml', '.csv', '.txt', '.js', '.mjs', '.css', '.html',
                              '.htm', '.cs', '.csproj', '.bicep', '.sh', '.cmd', '.bat', '.config', '.props', '.targets', '.ini', '.toml', '.svg', '')
$script:PimReleaseSecretShapes = @(
    # a header WITH key material after it (64+ base64 characters): code that BUILDS a PEM ("-----BEGIN ...-----`n$b64") or a
    # redacted sample is not a key
    @{ kind = 'a private key block'; rx = '-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=\r\n]{64,}' }
    @{ kind = 'a GitHub token'; rx = '(?i)\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})' }
)

function Read-PimReleaseDenylist {
    <#
      The DENYLIST block of internal/REAL-IDENTIFIERS.md -> @( @{ n; kind = guid|guidhead|literal|word|case; value } ), parsed
      exactly as tests/Test-PimSourceSanitization.ps1 does (guid, value:, word:, case:). A GUID also yields its first 8 hex as a
      whole word (a truncated id -- "1234abcd-..." -- is caught too, as the public sanitization does). Throws when the file is
      missing or the block carries nothing (fail closed). -Text: the file's text (test seam).
    #>
    param([string]$Path = '', [string]$Text = '')
    if (-not "$Text") {
        if (-not "$Path".Trim() -or -not (Test-Path -LiteralPath $Path)) { throw "the private identifier list (internal\REAL-IDENTIFIERS.md) is not there ($Path) -- the package cannot be checked, so it is refused" }
        $Text = [IO.File]::ReadAllText($Path)
    }
    $out = New-Object System.Collections.Generic.List[object]
    $in = $false; $n = 0; $inCmt = $false
    foreach ($line in ("$Text" -split "`r?`n")) {
        if ($line -match '^##\s*DENYLIST-BEGIN') { $in = $true; continue }
        if ($line -match '^##\s*DENYLIST-END') { $in = $false; continue }
        if (-not $in) { continue }
        # an HTML comment is skipped WHOLE, also over several lines: the block's format help ("value: <literal>  # what it is")
        # sits inside one and was read as a real entry, so the pre-check refused any file holding the text <literal> (3.1.88 gate)
        if ($inCmt) { if ($line -match '-->') { $inCmt = $false }; continue }
        if ($line -match '^\s*<!--') { if ($line -notmatch '-->') { $inCmt = $true }; continue }
        $w = [regex]::Match($line, '^\s*(?<k>word|case):\s*(?<v>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:#.*)?$')
        if ($w.Success) {
            $v = $w.Groups['v'].Value.Trim().Trim('"', "'")
            if ($v.Length -ge 3) { $n++; $out.Add(@{ n = $n; kind = $w.Groups['k'].Value; value = $(if ($w.Groups['k'].Value -eq 'word') { $v.ToLowerInvariant() } else { $v }) }) }
            continue
        }
        $l = [regex]::Match($line, '^\s*value:\s*(?<v>.+?)\s*(?:#.*)?$')
        if ($l.Success) {
            $v = $l.Groups['v'].Value.Trim().Trim('"', "'")
            if ($v.Length -ge 5) { $n++; $out.Add(@{ n = $n; kind = 'literal'; value = $v.ToLowerInvariant() }) }
            continue
        }
        $g = [regex]::Match($line, '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')
        if ($g.Success) {
            $n++
            $out.Add(@{ n = $n; kind = 'guid'; value = $g.Value.ToLowerInvariant() })
            $out.Add(@{ n = $n; kind = 'guidhead'; value = $g.Value.Substring(0, 8).ToLowerInvariant() })
        }
    }
    if (-not $out.Count) { throw 'the private identifier list carries no entry -- the package cannot be checked, so it is refused' }
    return $out.ToArray()
}

# PACKAGE-CLEAN-WORDLIST (framework installer rule 7, Invardia 2026-11-03): the scan ALSO reads Invardia's machine-local word
# list -- one word per line, '#' comments (environment handles and their parts, former handles, customer names, tenant ids, our
# hosts). Whole word, any case. It never enters the repository or a package; a finding names the list's entry NUMBER, never
# the word. FAILS CLOSED: an unreadable or empty list stops the release. A word right after "brand of" / "operated by" /
# "issued by" is the licensor / legal line and is allowed there only.
$script:PimReleaseWordListPath = 'C:\ProgramData\Invardia\package-clean\words.txt'
$script:PimReleaseLegalLead = '(?i)\b(?:brand of|operated by|issued by)\s+'

function Read-PimReleaseWordList {
    <#
      Invardia's word list -> @( @{ n = 'W<k>'; kind = 'word'; value; legal = $true } ). Throws when the file is missing or carries
      no word (fail closed). -Text: the file's text (test seam).
    #>
    param([string]$Path = $script:PimReleaseWordListPath, [string]$Text = '')
    if (-not "$Text") {
        if (-not "$Path".Trim() -or -not (Test-Path -LiteralPath $Path)) { throw "Invardia's package word list is not there ($Path) -- the package cannot be checked, so it is refused" }
        $Text = [IO.File]::ReadAllText($Path)
    }
    $out = New-Object System.Collections.Generic.List[object]
    $k = 0
    foreach ($line in ("$Text" -split "`r?`n")) {
        $v = ($line -replace '#.*$', '').Trim()
        if ($v.Length -lt 3) { continue }
        $k++
        $out.Add(@{ n = "W$k"; kind = 'word'; value = $v.ToLowerInvariant(); legal = $true })
    }
    if (-not $out.Count) { throw "Invardia's package word list carries no word -- the package cannot be checked, so it is refused" }
    return $out.ToArray()
}

function Get-PimReleaseDeny {
    <#
      The whole content-scan list for a release package: PIM's own denylist (internal\REAL-IDENTIFIERS.md under -SolutionRoot)
      PLUS Invardia's word list. Either one missing = throws (the release stops).
    #>
    param([Parameter(Mandatory)][string]$SolutionRoot, [string]$WordListPath = $script:PimReleaseWordListPath)
    $own = @(Read-PimReleaseDenylist -Path (Join-Path $SolutionRoot 'internal\REAL-IDENTIFIERS.md'))
    $words = @(Read-PimReleaseWordList -Path $WordListPath)
    return @($own + $words)
}

function Find-PimReleaseContentHits {
    <#
      PURE. -Text of one package file (-Name, for the finding) against -Deny (Read-PimReleaseDenylist) and the secret shapes.
      Returns "<name>:<line> -- <what kind of entry>" per hit (first hit per entry). The identifier is NEVER in the result.
    #>
    param([Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Text, [Parameter(Mandatory)][object[]]$Deny)
    $hits = New-Object System.Collections.Generic.List[string]
    if (-not $Text) { return $hits.ToArray() }
    $lineOf = { param([int]$i) ([regex]::Matches($Text.Substring(0, $i), "`n")).Count + 1 }
    $lower = $Text.ToLowerInvariant()
    $seen = @{}
    foreach ($d in $Deny) {
        if ($d.kind -eq 'guidhead' -and $seen.ContainsKey("$($d.n)")) { continue }   # the full id already named this file
        $idx = -1
        switch ($d.kind) {
            'guid'    { $idx = $lower.IndexOf($d.value) }
            'literal' { $idx = $lower.IndexOf($d.value) }
            default {
                # word (any case) / case (exact) / guidhead (the first 8 hex of a real id, as a word): whole word only
                $rx = $(if ($d.kind -eq 'case') { '' } else { '(?i)' }) + '(?<![A-Za-z0-9])' + [regex]::Escape($d.value) + '(?![A-Za-z0-9])'
                foreach ($m in [regex]::Matches($Text, $rx)) {
                    if ($d.legal) {
                        # the licensor / legal line ("a brand of X", "issued by X") may name it; nowhere else
                        $ls = $Text.LastIndexOf("`n", [Math]::Max(0, $m.Index - 1)) + 1
                        if ($m.Index -eq 0) { $ls = 0 }
                        if ([regex]::IsMatch($Text.Substring($ls, $m.Index - $ls), $script:PimReleaseLegalLead + '$')) { continue }
                    }
                    $idx = $m.Index; break
                }
            }
        }
        if ($idx -ge 0) {
            $seen["$($d.n)"] = $true
            $what = switch ($d.kind) { 'guid' { 'a real tenant / subscription id' } 'guidhead' { 'the start of a real tenant / subscription id' } 'literal' { 'a real identifier' } default { 'a real customer / environment name' } }
            $src = if ("$($d.n)".StartsWith('W')) { "Invardia's word list entry $($d.n.Substring(1))" } else { "denylist entry $($d.n)" }
            $hits.Add(("{0}:{1} -- {2} ({3})" -f $Name, (& $lineOf $idx), $what, $src))
        }
    }
    foreach ($s in $script:PimReleaseSecretShapes) {
        $m = [regex]::Match($Text, $s.rx)
        if ($m.Success) { $hits.Add(("{0}:{1} -- {2}" -f $Name, (& $lineOf $m.Index), $s.kind)) }
    }
    return $hits.ToArray()
}

function Test-PimReleaseTextName {
    # PURE. Is this package entry a TEXT file the content scan reads? (by extension; no extension = Dockerfile, VERSION, LICENSE)
    param([string]$Name)
    $leaf = "$Name".Replace('\', '/').TrimEnd('/'); $leaf = $leaf.Substring($leaf.LastIndexOf('/') + 1)
    if (-not $leaf) { return $false }
    $ext = [IO.Path]::GetExtension($leaf).ToLowerInvariant()
    return ($script:PimReleaseTextExt -contains $ext)
}

function Get-PimReleaseZipContentHits {
    <# Every content hit in a zip's TEXT entries (Find-PimReleaseContentHits). -StripTop: the top folder, left out of the names. #>
    param([Parameter(Mandatory)][string]$ZipPath, [Parameter(Mandatory)][object[]]$Deny, [string]$StripTop = '', [int64]$MaxBytes = 8MB)
    if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
    $hits = New-Object System.Collections.Generic.List[string]
    $z = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($e in $z.Entries) {
            if ($e.FullName.EndsWith('/') -or $e.Length -gt $MaxBytes -or -not (Test-PimReleaseTextName -Name $e.FullName)) { continue }
            $name = $e.FullName; if ($StripTop -and $name.StartsWith("$StripTop/")) { $name = $name.Substring($StripTop.Length + 1) }
            $sr = New-Object System.IO.StreamReader($e.Open(), [Text.Encoding]::UTF8, $true)
            try { $t = $sr.ReadToEnd() } finally { $sr.Dispose() }
            foreach ($h in @(Find-PimReleaseContentHits -Name $name -Text $t -Deny $Deny)) { $hits.Add($h) }
        }
    } finally { $z.Dispose() }
    return $hits.ToArray()
}

function Get-PimReleaseTarGzContentHits {
    <#
      Every content hit in a .tar.gz's TEXT entries, read with .NET only (no tar binary): the full name (ustar prefix, pax
      path=, GNU long name), the content of a text entry up to -MaxBytes.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][object[]]$Deny, [int64]$MaxBytes = 8MB)
    $hits = New-Object System.Collections.Generic.List[string]
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        try {
            $hdr = New-Object byte[] 512; $longName = $null
            $readN = { param([int64]$Count) $b = New-Object byte[] $Count; $r = 0; while ($r -lt $Count) { $k = $gz.Read($b, $r, [int][Math]::Min([int64]1048576, $Count - $r)); if ($k -le 0) { break }; $r += $k }; ,$b }
            while ($true) {
                $r = 0; while ($r -lt 512) { $k = $gz.Read($hdr, $r, 512 - $r); if ($k -le 0) { break }; $r += $k }
                if ($r -lt 512 -or $hdr[0] -eq 0) { break }
                $name = [Text.Encoding]::ASCII.GetString($hdr, 0, 100).TrimEnd([char]0, ' ')
                if ([Text.Encoding]::ASCII.GetString($hdr, 257, 6) -eq "ustar$([char]0)") { $pre = [Text.Encoding]::ASCII.GetString($hdr, 345, 155).TrimEnd([char]0, ' '); if ($pre) { $name = "$pre/$name" } }
                $type = [char]$hdr[156]
                $oct = [Text.Encoding]::ASCII.GetString($hdr, 124, 12).Trim([char]0, ' ')
                $size = [int64]0; if ($oct -match '^[0-7]+$') { $size = [Convert]::ToInt64($oct, 8) }
                $padded = [int64]([Math]::Ceiling($size / 512.0) * 512)
                $read = ($type -cin @([char]'x', [char]'L')) -or (($type -ceq [char]'0' -or $type -ceq [char]0) -and $size -le $MaxBytes)
                $data = if ($read -and $padded -gt 0) { & $readN $padded } else { $null }
                if (-not $read -and $padded -gt 0) { [void](& $readN $padded) }
                if ($type -ceq [char]'x') { $pm = [regex]::Match([Text.Encoding]::UTF8.GetString($data, 0, [int]$size), '(?m)^\d+ path=(?<p>[^\n]*)$'); if ($pm.Success) { $longName = $pm.Groups['p'].Value }; continue }
                if ($type -ceq [char]'L') { $longName = [Text.Encoding]::UTF8.GetString($data, 0, [int]$size).TrimEnd([char]0); continue }
                if ($longName) { $name = $longName; $longName = $null }
                if ($data -and (Test-PimReleaseTextName -Name $name)) {
                    $t = [Text.Encoding]::UTF8.GetString($data, 0, [int]$size)
                    foreach ($h in @(Find-PimReleaseContentHits -Name $name -Text $t -Deny $Deny)) { $hits.Add($h) }
                }
            }
        } finally { $gz.Dispose() }
    } finally { $fs.Dispose() }
    return $hits.ToArray()
}

function Get-PimReleaseZipInternalEntries {
    <# The internal-only entries of a zip file (-StripTop: its one top folder, e.g. 'pim-manager-src-3.0.24'). Reads only. #>
    param([Parameter(Mandatory)][string]$ZipPath, [string]$StripTop = '')
    if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
    $z = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try { $names = @($z.Entries | ForEach-Object { $_.FullName }) } finally { $z.Dispose() }
    return @(Get-PimReleaseInternalEntries -Names $names -StripTop $StripTop)
}

# ---- SHARED-IMAGE-JOB-ADOPT-1 -- THE IMAGE MAP IN THE RELEASE ZIP (a pure addition) -------------------------------------------
# Invardia's shared image-update job reads invardia-image-map.json at the ROOT of the code archive (after it strips the map's
# archive.root, pim-manager-src-{version}); that version's map then wins over the deployed one for its Dockerfile paths. The
# map lives in the solution (SOLUTIONS/PIM4EntraPS/invardia-image-map.json) and is read from the TAG; a copy goes to the zip
# root. A tag without the file packs exactly as before. Nothing reads it today but the shared job.
$script:PimReleaseImageMapName = 'invardia-image-map.json'

function Test-PimReleaseImageMapText {
    <#
      PURE. PIM's image map -> @{ ok; reason }. The checks of the shared tool's ConvertFrom-IuImageMap that PIM's map must meet
      (closed top level, schema invardia.image-map/1) plus PIM's own shape: product pim-manager, ONE image entry pim-manager,
      context '.', the Manager Dockerfile, resources named once each (app / job), the per-install job caj-pim-image-patch
      (Invardia's name) under the updater's identity id-pim-updater.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $no = { param($why) return @{ ok = $false; reason = "image map: $why" } }
    if (-not "$Text".Trim()) { return (& $no 'empty') }
    $m = $null; try { $m = "$Text" | ConvertFrom-Json } catch { return (& $no 'not JSON') }
    $top = @('schema', 'product', 'job', 'tool', 'archive', 'components', 'proofJob', 'proofJobMayStart', 'proofMaxMinutes', 'updaterComponent', 'runLimits', 'pruneUntagged', 'pruneLocked', 'legacyTags', 'healthyRedirectHosts', 'pruneKeepEnv')
    $extra = @($m.PSObject.Properties.Name | Where-Object { $_ -cnotin $top })
    if ($extra.Count) { return (& $no "unknown field(s) $($extra -join ', ')") }
    if ("$($m.schema)" -cne 'invardia.image-map/1') { return (& $no "schema '$($m.schema)' is not invardia.image-map/1") }
    if ("$($m.product)" -cne 'pim-manager') { return (& $no "product '$($m.product)' is not pim-manager") }
    if ("$($m.job.name)" -cne 'caj-pim-image-patch') { return (& $no "job.name '$($m.job.name)' is not caj-pim-image-patch") }
    if ("$($m.job.identity)" -cne 'id-pim-updater') { return (& $no "job.identity '$($m.job.identity)' is not id-pim-updater") }
    if ("$($m.tool.version)" -notmatch '^\d+\.\d+\.\d+$') { return (& $no 'tool.version missing') }
    if ("$($m.archive.mount.community)" -cne 'SOLUTIONS/PIM4EntraPS') { return (& $no 'archive.mount.community is not SOLUTIONS/PIM4EntraPS (the Community archive holds that folder''s content at its root)') }
    if (@($m.pruneKeepEnv) -cnotcontains 'PIM_UPDATE_LAST_GOOD') { return (& $no 'pruneKeepEnv does not name PIM_UPDATE_LAST_GOOD (the updater''s fallback image)') }
    $comps = @($m.components | Where-Object { $_ })
    if ($comps.Count -ne 1) { return (& $no "$($comps.Count) image entries (PIM has ONE image)") }
    $c = $comps[0]
    if ("$($c.component)" -cne 'pim-manager') { return (& $no "the entry is '$($c.component)', not pim-manager") }
    if ("$($c.dockerfile)" -cne 'SOLUTIONS/PIM4EntraPS/tools/pim-manager/Dockerfile' -or "$($c.context)" -cne '.') { return (& $no 'dockerfile / context is not the Manager build (context ., SOLUTIONS/PIM4EntraPS/tools/pim-manager/Dockerfile)') }
    if ("$($c.kind)" -notin @('job', 'app', 'mixed')) { return (& $no "kind '$($c.kind)'") }
    $seen = @{}
    $rs = @($c.resources | Where-Object { $_ })
    if (-not $rs.Count) { return (& $no 'no resources') }
    foreach ($r in $rs) {
        if ("$($r.name)" -notmatch '^[a-z0-9][a-z0-9-]{0,62}$' -or "$($r.kind)" -notin @('app', 'job')) { return (& $no "resource '$($r.name)' malformed") }
        if ($seen.ContainsKey("$($r.name)")) { return (& $no "resource '$($r.name)' twice") }
        $seen["$($r.name)"] = 1
    }
    if ("$($m.updaterComponent)" -and "$($m.updaterComponent)" -cne 'pim-manager') { return (& $no "updaterComponent '$($m.updaterComponent)'") }
    return @{ ok = $true; reason = '' }
}

function Add-PimReleaseImageMap {
    <#
      Adds -MapText as <top>/invardia-image-map.json to the release zip (top = pim-manager-src-<Version>). '' = nothing added
      (a tag without the map). A map Test-PimReleaseImageMapText refuses, or a zip that already holds that entry = THROWS
      (the caller removes the zip and sends nothing). UTF-8 without a BOM. -> @{ added; entry; reason }
    #>
    param([Parameter(Mandatory)][string]$ZipPath, [Parameter(Mandatory)][string]$Version, [AllowNull()][AllowEmptyString()][string]$MapText)
    $entry = "pim-manager-src-$Version/$($script:PimReleaseImageMapName)"
    if (-not "$MapText".Trim()) { return @{ added = $false; entry = $entry; reason = 'the tag carries no image map -- nothing added' } }
    $chk = Test-PimReleaseImageMapText -Text $MapText
    if (-not $chk.ok) { throw "REFUSED: $($chk.reason)" }
    if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
    $z = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Update)
    try {
        if ($z.GetEntry($entry)) { throw "REFUSED: the zip already holds $entry" }
        $e = $z.CreateEntry($entry)
        $w = New-Object System.IO.StreamWriter($e.Open(), (New-Object System.Text.UTF8Encoding($false)))
        try { $w.Write("$MapText") } finally { $w.Dispose() }
    } finally { $z.Dispose() }
    return @{ added = $true; entry = $entry; reason = "added $entry" }
}
