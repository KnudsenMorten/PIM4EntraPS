<#
.SYNOPSIS
  MAIL-2 point 3 (3.1.99, MAIL-2-GAPS-1): the report file of a mail set to 'PDF attached' is a real PDF.

.DESCRIPTION
  SUPERSEDED (until 3.1.97): the mail carried the print-ready HTML page, to be printed to PDF by the reader.
  The report is put into the ONE PDF renderer PIM Manager already has (PIM-TableExport.ps1 ConvertTo-PimTableExportPdf: PDFsharp +
  MigraDoc, shipped in the image), summary first, every row (no mail row cap), with the logo, the link to PIM Manager, and the
  environment + company, the date and "page x of y" in the footer of every page.
    Get-PimDailyChangesPdfPayload / Get-PimTierReportPdfPayload   PURE. the report -> the export payload
    New-PimReportPdfAttachment                                     the payload -> @{ attachments; note }
  A process without the PDF library sends the mail WITHOUT a file and says why (note) -- never another file type under that name.
#>

#Requires -Version 5.1

function Get-PimDailyChangesPdfPayload {
    <# PURE. Get-PimDailyChangesReport's answer -> the PDF's sections: summary, what needs a look, privileged grants, then each kind. #>
    param([Parameter(Mandatory)][object]$Report)
    $sec = [System.Collections.Generic.List[object]]::new()
    $risky = @($Report.risky | Where-Object { $_ })
    $notable = @(if ($Report.PSObject.Properties['notable'] -or ($Report -is [System.Collections.IDictionary] -and $Report.Contains('notable'))) { $Report.notable }) | Where-Object { $_ }
    $sum = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @(@('Changes', [int]$Report.total), @('Need a look', $risky.Count), @('People', [int]$Report.actorCount), @('Removed', [int]$Report.removals))) { $sum.Add($r) }
    foreach ($k in @($Report.byKind.Keys)) { $sum.Add(@("$k", [int]$Report.byKind[$k])) }
    $sec.Add([ordered]@{ heading = 'Summary'; columns = @('What', 'Count'); rows = $sum.ToArray() })
    $add = { param($heading, $rows, $extra, $label)
        $o = [System.Collections.Generic.List[object]]::new()
        foreach ($r in @($rows)) { $o.Add(@("$($r.when)", "$($r.actor)", "$($r.what)", "$($r.$extra)")) }
        $sec.Add([ordered]@{ heading = $heading; columns = @('When', 'Who', 'What', $label); rows = $o.ToArray() }) }
    if ($risky.Count) { & $add "Needs a look ($($risky.Count))" $risky 'riskReason' 'Why it needs a look' }
    if (@($notable).Count) { & $add "Privileged access granted by a person ($(@($notable).Count))" $notable 'notableReason' 'Access' }
    $people = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($Report.byActor | Where-Object { $_ })) { $people.Add(@("$($p.actor)", [int]$p.changes, [int]$p.risky)) }
    if ($people.Count) { $sec.Add([ordered]@{ heading = 'By person'; columns = @('Person', 'Changes', 'Need a look'); rows = $people.ToArray() }) }
    foreach ($k in @($Report.byKind.Keys)) {
        $o = [System.Collections.Generic.List[object]]::new()
        foreach ($r in @($Report.rows | Where-Object { $_ -and $_.kind -eq $k })) { $o.Add(@("$($r.when)", "$($r.actor)", "$($r.area)", "$($r.what)", "$($r.before)", "$($r.after)")) }
        if ($o.Count) { $sec.Add([ordered]@{ heading = "$k ($($o.Count))"; columns = @('When', 'Who', 'Area', 'What', 'Before', 'After'); rows = $o.ToArray() }) }
    }
    return [ordered]@{ view = 'reports'; title = 'Daily changes'; format = 'pdf'; sections = @($sec.ToArray() | Select-Object -First 20) }
}

function Get-PimTierReportPdfPayload {
    <#
      PURE. The tier report's rows -> the PDF's sections: summary, what is missing (only when something is), the Tier 0 holders, the
      Tier 1 holders (all of them). TIER-REPORT-TRUE-1: 0 is a figure, and "nobody" is said, only with -Complete.
    #>
    param([AllowEmptyCollection()][object[]]$Report = @(), [switch]$Complete, [AllowEmptyCollection()][AllowNull()][string[]]$NotKnown = @())
    $rep = @($Report | Where-Object { $_ })
    $cols = @('Person', 'Level(s)', 'Targets', 'How')
    $rowsOf = { param($tier)
        $o = [System.Collections.Generic.List[object]]::new()
        foreach ($r in @($rep | Where-Object { [int]$_.highestTier -eq $tier })) {
            $o.Add(@("$($r.user)", ((@($r.levels) | ForEach-Object { "L$_" }) -join ', '), [int]$r.grantCount, ((@($r.grants | ForEach-Object { "$($_.tag)" } | Where-Object { $_ } | Select-Object -Unique)) -join ', ')))
        }
        , $o.ToArray() }
    $t0 = & $rowsOf 0; $t1 = & $rowsOf 1
    $fig = { param($n) if ([int]$n -eq 0 -and -not $Complete) { 'not known' } else { [int]$n } }
    $n0 = & $fig $t0.Count; $n1 = & $fig $t1.Count
    $words = { param($t) if ($Complete) { "Nobody holds Tier $t access." } else { "Not known whether anybody holds Tier $t access." } }
    if (-not $t0.Count) { $t0 = @(, @((& $words 0), '', '', '')) }
    if (-not $t1.Count) { $t1 = @(, @((& $words 1), '', '', '')) }
    $sum = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @(@('Tier 0 holders', $n0), @('Tier 1 holders', $n1), @('People', (& $fig $rep.Count)))) { $sum.Add($r) }
    $sec = [System.Collections.Generic.List[object]]::new()
    $sec.Add([ordered]@{ heading = 'Summary'; columns = @('What', 'Count'); rows = $sum.ToArray() })
    if (-not $Complete) {
        $why = [System.Collections.Generic.List[object]]::new()
        foreach ($x in @($NotKnown | Where-Object { "$_".Trim() })) { $why.Add(@("$x".Trim())) }
        if (-not $why.Count) { $why.Add(@('It was not said what was read.')) }
        $sec.Add([ordered]@{ heading = 'Not known: the list may not be complete'; columns = @('What is missing'); rows = $why.ToArray() })
    }
    $sec.Add([ordered]@{ heading = "Tier 0 ($n0)"; columns = $cols; rows = $t0 })
    $sec.Add([ordered]@{ heading = "Tier 1 ($n1)"; columns = $cols; rows = $t1 })
    return [ordered]@{ view = 'reports'; title = 'Tier 0 and Tier 1 access'; format = 'pdf'; sections = @($sec.ToArray()) }
}

function New-PimReportPdfAttachment {
    <#
      The payload -> @{ attachments = @( @{ name; contentType = 'application/pdf'; bytes } ) | @(); note }. note = '' or why no file
      went along. Never throws: a report mail is sent also when its file cannot be made.
      -Environment @{ name; tenantName; version }; -Render = the renderer ({ param($Model) } -> bytes; a test seam).
    #>
    param([Parameter(Mandatory)][object]$Payload, [Parameter(Mandatory)][string]$BaseName, [hashtable]$Environment = @{}, [string]$HomeUrl = '',
          [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Render)
    try {
        $dir = $PSScriptRoot
        foreach ($f in @(@('PIM-AsBuilt.ps1', 'Import-PimAsBuiltPdfLibrary'), @('PIM-TableExport.ps1', 'ConvertTo-PimTableExportModel'))) {
            if (-not (Get-Command $f[1] -ErrorAction SilentlyContinue)) { . (Join-Path $dir $f[0]) }
        }
        $label = Get-PimTableExportEnvironmentLabel -EnvironmentName "$($Environment['name'])" -TenantName "$($Environment['tenantName'])"
        $ver = [regex]::Match("$($Environment['version'])", '^\d+\.\d+\.\d+').Value
        $model = ConvertTo-PimTableExportModel -Payload $Payload -EnvironmentLabel $label -Version $ver -GeneratedUtc $NowUtc
        $logo = ''; if (Get-Command Get-PimMailLogoFile -ErrorAction SilentlyContinue) { try { $bd = Get-PimMailBrandDir; if ($bd) { $logo = Join-Path $bd (Get-PimMailLogoFile -Edition (Get-PimMailLogoEdition) -Kind 'png' -Dir $bd) } } catch { $logo = '' } }
        $model | Add-Member -NotePropertyName logoFile -NotePropertyValue $logo -Force
        $model | Add-Member -NotePropertyName homeUrl -NotePropertyValue "$HomeUrl" -Force
        if (-not $Render) {
            $av = Test-PimTableExportPdfAvailable
            if (-not $av.available) { return @{ attachments = @(); note = 'no PDF attached: the PDF library is not in this installation''s image' } }
            $Render = { param($Model) ConvertTo-PimTableExportPdf -Model $Model }
        }
        $bytes = $null
        try { [byte[]]$bytes = & $Render $model } catch { if (-not $logo) { throw }; $model.logoFile = ''; [byte[]]$bytes = & $Render $model }   # a logo that cannot be drawn never costs the report
        if (-not $bytes -or $bytes.Length -lt 5 -or [Text.Encoding]::ASCII.GetString($bytes, 0, 4) -ne '%PDF') { return @{ attachments = @(); note = 'no PDF attached: the report did not come out as a PDF' } }
        return @{ attachments = @(@{ name = ('{0}-{1}.pdf' -f $BaseName, $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd')); contentType = 'application/pdf'; bytes = $bytes }); note = '' }
    } catch { return @{ attachments = @(); note = "no PDF attached: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}
