<#
.SYNOPSIS
    PUB-10 (framework; 3.1.99): the support-script hand-over says itself which scripts and pages are NEW in behaviour and which only
    got the new version stamp, so nobody has to compare two folders. Vendor tool: used by Build-PimSupportScripts.ps1 only.
.DESCRIPTION
    A file that is byte-identical apart from its version stamp changes nothing and may go live early; every other one waits for the
    customer rings. Whatever cannot be shown to be identical counts as changed -- never the other way round.
#>

#Requires -Version 5.1

function Get-PimHandoverPreviousDir {
    <# The newest earlier hand-over beside -OutDir (a folder named x.y.z, lower than -Version, that holds a README.txt), or ''. #>
    param([Parameter(Mandatory)][string]$OutDir, [Parameter(Mandatory)][string]$Version)
    if ($Version -notmatch '^\d+\.\d+\.\d+$') { return '' }
    $parent = Split-Path -Parent ([IO.Path]::GetFullPath($OutDir)).TrimEnd('\', '/')
    if (-not $parent -or -not (Test-Path -LiteralPath $parent)) { return '' }
    $hit = @(Get-ChildItem -LiteralPath $parent -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+$' -and [version]$_.Name -lt [version]$Version -and (Test-Path -LiteralPath (Join-Path $_.FullName 'README.txt')) } |
        Sort-Object { [version]$_.Name } | Select-Object -Last 1)
    if ($hit.Count) { return $hit[0].FullName }
    return ''
}

function ConvertTo-PimHandoverComparable {
    <# PURE. A handed-over file's text without what every build stamps: the byte order mark, line ends, its own version; a page's
       manifest also without its version / download / sha256 fields. #>
    param([AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Version, [switch]$Page)
    $t = "$Text".TrimStart([char]0xFEFF).Replace("`r`n", "`n").TrimEnd()
    if ($Page) { $t = [regex]::Replace($t, '(?m)^[ \t]*"(version|download|sha256)"[ \t]*:[ \t]*"[^"\n]*",?[ \t]*\n?', '') ; $t = [regex]::Replace($t, ',(\s*\})$', '$1') }
    return [regex]::Replace($t, '(?<![\d.])' + [regex]::Escape($Version) + '(?!\.?\d)', '<version>')
}

function Get-PimHandoverChange {
    <# 'new' (not in the earlier hand-over) | 'changed' (more than its version stamp) | 'stamp' (identical apart from the stamp). #>
    param([AllowEmptyString()][string]$Before, [Parameter(Mandatory)][string]$After, [string]$BeforeVersion = '', [Parameter(Mandatory)][string]$AfterVersion, [switch]$Page)
    if (-not $Before -or -not (Test-Path -LiteralPath $Before)) { return 'new' }
    $a = [IO.File]::ReadAllText($Before); $b = [IO.File]::ReadAllText($After)
    if ([string]::Equals($a, $b, [StringComparison]::Ordinal)) { return 'stamp' }
    if ($BeforeVersion -notmatch '^\d+\.\d+\.\d+$') { return 'changed' }
    $x = ConvertTo-PimHandoverComparable -Text $a -Version $BeforeVersion -Page:$Page; $y = ConvertTo-PimHandoverComparable -Text $b -Version $AfterVersion -Page:$Page
    if ([string]::Equals($x, $y, [StringComparison]::Ordinal)) { return 'stamp' }
    return 'changed'
}

function Get-PimHandoverChangeLines {
    <# PURE of policy. The README's block: what is new in behaviour, what only got the version stamp. -Items @( @{ Name; File; Page } )
       (File relative to both folders). No earlier hand-over = it says so and lists everything as new. #>
    param([Parameter(Mandatory)][string]$OutDir, [AllowEmptyString()][string]$PreviousDir = '', [Parameter(Mandatory)][string]$Version, [string]$PreviousVersion = '', [object[]]$Items = @())
    if ($PreviousDir -and -not $PreviousVersion) { $PreviousVersion = Split-Path -Leaf ($PreviousDir.TrimEnd('\', '/')) }
    $r = [ordered]@{ 'scripts:new' = @(); 'scripts:changed' = @(); 'scripts:stamp' = @(); 'pages:new' = @(); 'pages:changed' = @(); 'pages:stamp' = @() }
    foreach ($i in @($Items | Where-Object { $_ })) {
        $was = if ($PreviousDir) { Join-Path $PreviousDir $i.File } else { '' }
        $c = Get-PimHandoverChange -Before $was -After (Join-Path $OutDir $i.File) -BeforeVersion $PreviousVersion -AfterVersion $Version -Page:([bool]$i.Page)
        $r["$(if ($i.Page) { 'pages' } else { 'scripts' }):$c"] += "$($i.Name)"
    }
    $list = { param($k) if (@($r[$k]).Count) { (@($r[$k] | Sort-Object) -join ', ') } else { 'none' } }
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add($(if ($PreviousDir) { "What changed since ${PreviousVersion}:" } else { 'What changed: there is no earlier hand-over to compare with, so everything counts as new.' }))
    foreach ($k in 'scripts', 'pages') {
        $l.Add("  New $($k):  $(& $list "$($k):new")")
        $l.Add("  New behaviour in these $($k):  $(& $list "$($k):changed")")
        $l.Add("  Only a new version number on these $($k):  $(& $list "$($k):stamp")")
    }
    return @($l.ToArray())
}
