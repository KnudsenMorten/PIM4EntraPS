<#
.SYNOPSIS
    FOLDER-CHECKED-1: is this folder, file by file, a release that Invardia signed?

.DESCRIPTION
    Who downloads a release (Start-PimManagerInstall.ps1, Update-PimCommunity.ps1) keeps two files beside the unpacked folder, in a
    folder named checked-<name of that folder>: release.zip as it was downloaded, and signed-answer.json, Invardia's signed answer that
    names it. Install-PimManager.ps1 and Invoke-PimDeployAll.ps1 look there and check everything again before they install:
      1. the signature of the answer, with the key built into the product (InvardiaUpdate.verify.ps1);
      2. the size and the SHA-256 of release.zip against the signed ones;
      3. every file of the folder against release.zip: changed, missing or added = not the release.
    The kept answer says that Invardia signed this release, not that it is still offered. So who installs asks Invardia again after
    this, in the same run (Test-PimReleaseNow, tools/setup/_PimReleaseNow.ps1).
    No switch and no variable takes the place of this. Reads only, except Save-PimCheckedRelease.
    Needs InvardiaUpdate.verify.ps1 (loaded by the caller). Windows PowerShell 5.1 and PowerShell 7, no modules.
#>
#Requires -Version 5.1

function Get-PimCheckedReleaseFolder {
    <# PURE. Where the two files of a release folder are kept: <parent>/checked-<name>. #>
    param([Parameter(Mandatory)][string]$Folder)
    $f = [IO.Path]::GetFullPath($Folder).TrimEnd('\', '/')
    return (Join-Path ([IO.Path]::GetDirectoryName($f)) ('checked-' + [IO.Path]::GetFileName($f)))
}

function Find-PimCheckedReleaseFolder {
    <# The folder with the two files for -Root (the folder that holds VERSION). A release can lie up to three folders deep in what was unpacked. '' = none. #>
    param([Parameter(Mandatory)][string]$Root)
    $at = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    for ($i = 0; $i -lt 4 -and $at; $i++) {
        $up = [IO.Path]::GetDirectoryName($at); if (-not $up) { break }
        $c = Get-PimCheckedReleaseFolder -Folder $at
        if (Test-Path -LiteralPath $c -PathType Container) { return $c }
        $at = $up
    }
    return ''
}

function Save-PimCheckedRelease {
    <#
      Keeps the two files for -Folder (what was unpacked). -KeptIn instead of -Folder: that place itself, for a release that is used
      again; without -Zip only the answer is written again. The download link of the answer is left out: it can be a personal link.
    #>
    param([string]$Folder = '', [string]$KeptIn = '', [string]$Zip = '', [Parameter(Mandatory)][object]$Answer)
    $dir = if ("$KeptIn".Trim()) { $KeptIn } else { Get-PimCheckedReleaseFolder -Folder $Folder }
    [void][IO.Directory]::CreateDirectory($dir)
    if ("$Zip".Trim()) {
        $to = Join-Path $dir 'release.zip'
        if ([IO.File]::Exists($to)) { [IO.File]::Delete($to) }
        [IO.File]::Move([IO.Path]::GetFullPath($Zip), $to)
    }
    $keep = [ordered]@{ manifestB64 = "$($Answer.manifestB64)"; signature = "$($Answer.signature)"; keyId = "$($Answer.keyId)"; downloadUrl = 'https://invardia.com/' }
    [IO.File]::WriteAllText((Join-Path $dir 'signed-answer.json'), ($keep | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
}

function Get-PimCheckedZipSha {
    <# The SHA-256 of the kept release.zip itself, read now. '' = it is gone. #>
    param([Parameter(Mandatory)][string]$Root)
    $dir = Find-PimCheckedReleaseFolder -Root $Root; if (-not $dir) { return '' }
    $zip = Join-Path $dir 'release.zip'; if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create(); $fs = [IO.File]::OpenRead($zip)
    try { return ([BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '').ToLowerInvariant()) } finally { $fs.Dispose(); $sha.Dispose() }
}

function Get-PimCheckedFolderDifference {
    <# Every file of -Root against the kept release.zip. '' = the same; else one plain sentence with the first difference. Never throws. #>
    param([Parameter(Mandatory)][string]$Root)
    try {
        $dir = Find-PimCheckedReleaseFolder -Root $Root
        $zip = if ($dir) { Join-Path $dir 'release.zip' } else { '' }
        if (-not $zip -or -not (Test-Path -LiteralPath $zip -PathType Leaf)) { return 'the downloaded release is not kept beside it' }
        if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression; Add-Type -AssemblyName System.IO.Compression.FileSystem }
        $top = (Get-Item -LiteralPath $Root -Force -ErrorAction Stop).FullName.TrimEnd('\', '/')
        $left = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($f in @(Get-ChildItem -LiteralPath $top -Recurse -File -Force -ErrorAction Stop)) { [void]$left.Add($f.FullName.Substring($top.Length + 1).Replace('\', '/')) }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $z = [System.IO.Compression.ZipFile]::OpenRead($zip)
        try {
            # where the release begins inside the zip: the folder that holds tools/setup/Invoke-PimDeployAll.ps1 or Install-PimManager.ps1
            $names = @($z.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
            $mark = @($names | Where-Object { $_ -match '(^|/)tools/setup/(Install-PimManager|Invoke-PimDeployAll)\.ps1$' } | Sort-Object Length)[0]
            if (-not $mark) { return 'the kept file is not a PIM Manager release' }
            $pre = $mark -replace 'tools/setup/[^/]+$', ''
            foreach ($e in $z.Entries) {
                $n = $e.FullName.Replace('\', '/')
                if ($n.EndsWith('/') -or -not $n.StartsWith($pre, [StringComparison]::Ordinal)) { continue }
                $rel = $n.Substring($pre.Length)
                if (-not $left.Remove($rel)) { return "$rel is missing" }
                $a = $e.Open(); try { $want = [BitConverter]::ToString($sha.ComputeHash($a)) } finally { $a.Dispose() }
                $b = [IO.File]::OpenRead((Join-Path $top $rel)); try { $got = [BitConverter]::ToString($sha.ComputeHash($b)) } finally { $b.Dispose() }
                if ($want -ne $got) { return "$rel was changed" }
            }
        } finally { $z.Dispose(); $sha.Dispose() }
        foreach ($x in $left) { return "$x is not part of the release" }
        return ''
    } catch { return "the folder could not be compared with the release ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}

function Test-PimCheckedRelease {
    <# The whole check for -Root. Returns @{ ok; reason (one plain sentence part); version; kind; ring; sha256 }, the last four as signed. Never throws. #>
    param([Parameter(Mandatory)][string]$Root, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $no = { param($why) @{ ok = $false; reason = $why; version = ''; kind = ''; ring = -1; sha256 = '' } }
    try {
        $dir = Find-PimCheckedReleaseFolder -Root $Root
        $note = if ($dir) { Join-Path $dir 'signed-answer.json' } else { '' }
        if (-not $note -or -not (Test-Path -LiteralPath $note -PathType Leaf)) { return (& $no 'there is no signed answer from Invardia beside it') }
        $answer = [IO.File]::ReadAllText($note) | ConvertFrom-Json
        # both editions: Community is signed as 'community', Pro as 'code'
        $v = $null
        foreach ($kind in 'community', 'code') { $v = Test-InvardiaManifest -Response $answer -TrustedKeys $TrustedKeys -Kind $kind -Product 'pim-manager'; if ($v.ok) { break } }
        if (-not $v.ok) { return (& $no "the answer beside it is not signed by Invardia ($($v.reason))") }
        $file = Test-InvardiaArchiveFile -Path (Join-Path $dir 'release.zip') -ExpectedSha256 $v.sha256 -ExpectedSize $v.size
        if (-not $file.ok) { return (& $no "the release beside it is not the one Invardia signed ($($file.reason))") }
        $diff = Get-PimCheckedFolderDifference -Root $Root
        if ($diff) { return (& $no $diff) }
        $ring = -1; if (-not [int]::TryParse("$($v.manifest.ring)", [ref]$ring)) { $ring = -1 }
        return @{ ok = $true; reason = ''; version = "$($v.version)"; kind = "$($v.manifest.kind)"; ring = $ring; sha256 = "$($v.sha256)" }
    } catch { return (& $no "it could not be checked ($((("$($_.Exception.Message)") -split "`n")[0]))") }
}

function Write-PimNotCheckedLines {
    <# What the person reads when a folder is refused: that nothing was installed, why, and the two lines that do install. #>
    # -Asked: the folder itself is right; Invardia was asked again just now
    param([Parameter(Mandatory)][string]$Root, [string]$Reason = '', [string]$Edition = 'Community', [switch]$Asked)
    $what = if ($Asked) { "Invardia was asked now whether the release in '$Root' may be installed" } else { "The folder '$Root' is not a release that was checked against what Invardia signed" }
    Write-Host "Nothing was installed. $what$(if ("$Reason".Trim()) { ": $Reason" }). These two lines download the released version, check it and install it:" -ForegroundColor Red
    foreach ($l in @(Get-PimInstallCommandLines -Edition $Edition)) { Write-Host "  $l" }
}
