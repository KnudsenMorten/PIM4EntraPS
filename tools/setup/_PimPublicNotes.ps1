<#
.SYNOPSIS
    The notes we write for ourselves in a comment do not go to a customer. Vendor tool: used by Build-PimSupportScripts.ps1 only.
.DESCRIPTION
    A note is: who decided something and when, the words somebody used, the name or number of a rule, a decision or a ticket, and a folder
    on one of our own machines. Remove-PimPublicNotes takes them out of the comments and the help of a script; the rest of the comment stays,
    and the code is never changed (it is compared token by token). Get-PimPublicNoteProblems is the check on what is handed over.
#>

#Requires -Version 5.1

# Never in a file a customer downloads, also not in a text the script shows.
$script:PimNoteHard = '\b(?:owner|operator)(?:''s)?\b[^\r\n.]{0,60}?\b20\d\d-\d\d(?:-\d\d)?\b|\b20\d\d-\d\d-\d\d,? (?:by )?(?:the )?(?:owner|operator)\b(?! of\b)' +
    '|\b(?:owner|operator)(?:''s)? (?:decision|ruling|rule|words?|quote|order|said|asked|wants?)\b|\((?:owner|operator)[,:) ]*"' +
    '|\b[A-Z]:[\\/]{1,2}(?:claude-sessions|SCRIPTS[\\/]{1,2}AutomateIT|Users[\\/]{1,2}mok)\b|(?<![\w.])\.claude[\\/]'
# Never in a comment or in the help either: the day of a decision, a rule, a decision, a ticket.
$script:PimNoteId = '(?<![\w./\\$-])(?!(?:SHA|AES|RSA|RSA-OAEP|OAEP|HMAC|HMAC-SHA|PKCS|ISO|UTF|TLS|SSL|CVE|RFC|MD|KB|EC|ES|RS|PS|WIN|AZ|DS|TCP|UDP|UTC|SQL|NET|MS|SC|AMD|ARM)-?\d)[A-Z][A-Z0-9]+(?:-[A-Z0-9]+)*-\d+(?:\.\d+)*[a-z]?\b(?!-\d)'
$script:PimNoteSoft = $script:PimNoteId + '|\bREQ-[A-Z]+(?:-[A-Z0-9]+)*\b|\u00A7 ?\d+(?:\.\d+)*[a-z]?|\b[Ff]ramework (?:installer )?(?:\u00A7|rule|item|section)? ?\d+(?:\.\d+)*[a-z]?|(?i:\bframework installer rule \d+)|\bowner''s (?:CR\d|''PIM\b)|\bPIM (?:9\d|100)\.\d+\b|(?<![\w.])(?:9\d|100)\.\d{1,3}\b(?!\.\d|\s?%)' +
    '|(?<![\w&/''"#=:])(?<!PKCS )(?:(?:SI|PIM|EPS|PR|ticket|issue) ?)?#\d{2,5}\b|\bSUP-20\d\d-\d{3,}\b|(?i:\b(?:code )?review \d*[A-Z]?\d*\b(?= (?:\(|fix))|\bInvardia (?:decision|ruling)\b)'
$script:PimNoteDay = '(?<!\b(?:before|after|until) )\b202[5-9]-\d\d-\d\d\b'
$script:PimNoteAny = [regex]"(?i:$($script:PimNoteHard))|(?i:\b(?:owner|operator)\s?[,:]\s*`")|$($script:PimNoteSoft)|$($script:PimNoteDay)"
$script:PimNoteHardRx = [regex]"(?i:$($script:PimNoteHard))"
$script:PimNoteCommentRx = [regex]"$($script:PimNoteId)|$($script:PimNoteDay)|(?i:\b(?:owner|operator)\s?[,:]\s*`")"
# Lines a program reads: they stay as they are.
$script:PimNoteKeep = [regex]'^#\s*(?:(?i:requires\s)|BUILD-[A-Z]|INSTALL-CHANNEL\b|embedded by |=====|\(helper |(?:Script version|Version|Latest|Documentation)\s*:|(?:PIM Manager|Hybrid worker host) \d)'

function Remove-PimNoteFromParagraph {
    # PURE. One paragraph on one line: a bracket with a note goes, then the name in front, then every sentence that still holds one.
    param([AllowEmptyString()][string]$Text)
    $rx = $script:PimNoteAny
    if (-not $rx.IsMatch($Text)) { return $Text }
    $t = $Text
    for ($i = 0; $i -lt 4; $i++) {
        $was = $t
        $t = [regex]::Replace($t, '[ \t]*[(\[](?:[^()\[\]"]|"[^"]*")*[)\]]', { param($m) if ($rx.IsMatch($m.Value)) { '' } else { $m.Value } })
        if ($t -ceq $was) { break }
    }
    # "RULE-NAME: a text", "PIM 100.52 -- a text", "RULE-NAME + 12.10 item 3, a text": the name goes, the text stays
    $id = '(?:[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+|[A-Z]{1,4}\d+|(?:PIM|[Ff]ramework|(?i:framework installer rule) \d+)|\u00A7? ?\d+(?:\.\d+)+[a-z]?)'
    $label = { param($x)
        $pure = $(if ($x -cmatch '^PURE\. ') { 'PURE. ' } else { '' }); $y = $x.Substring($pure.Length)
        $l = [regex]::Match($y, "^[-\W]{0,6}$id(?:[ ,/+&]+(?:$id|[a-z]+|\d+[a-z]?|[A-Z]{2,})){0,6}(?::|\s--?|\.)\s+(?=\S)")
        if (-not $l.Success) { $l = [regex]::Match($y, "^$id\s+(?=[a-z]+ [a-z]+)") }
        if ($l.Success) { $y = $y.Substring($l.Length) }
        $pure + $y
    }
    $t = & $label $t
    # a day or a name in passing: only that goes
    if ($rx.IsMatch($t) -and -not $script:PimNoteHardRx.IsMatch($t)) {
        $t = [regex]::Replace($t, "(?:,| on| of| since| from| in)? $($script:PimNoteDay)(?=[.,;:)]|$)", '')
        $t = [regex]::Replace($t, "(?: \(|,? (?:see|per|as in|like|with|under|by|for|since|from) )(?:the )?(?:$($script:PimNoteSoft))\)?(?=[.,;:)]|$)", '')
        $t = & $label $t
    }
    if ($rx.IsMatch($t)) {
        $parts = New-Object System.Collections.Generic.List[string]; $start = 0; $quoted = $false
        for ($i = 0; $i -lt $t.Length; $i++) {
            if ($t[$i] -eq '"') { $quoted = -not $quoted; continue }
            if (-not $quoted -and '.!?'.IndexOf($t[$i]) -ge 0 -and $i -gt 0 -and ' .'.IndexOf($t[$i - 1]) -lt 0 -and ($i + 1 -ge $t.Length -or [char]::IsWhiteSpace($t[$i + 1]))) { $parts.Add($t.Substring($start, $i + 1 - $start)); $start = $i + 1 }
        }
        if ($start -lt $t.Length) { $parts.Add($t.Substring($start)) }
        $keep = New-Object System.Text.StringBuilder; $cut = $false
        foreach ($p in $parts) {
            if ($rx.IsMatch($p) -or ($cut -and $p -match '^\s*(?:["/;,)]|and "|or ")')) { $cut = $true; continue }
            $cut = $false; [void]$keep.Append($p)
        }
        $t = $keep.ToString()
    }
    $t = $t.Trim() -replace ' +([.,;:])(?=\s|$)', '$1' -replace '^[-:;,.)\]]+\s+', '' -replace '\s+-{3,}$', ''
    if ($t -match '^\W*$') { return '' }
    if ($t -cmatch '^PURE\. [a-z]' ) { $t = 'PURE. ' + $t.Substring(6, 1).ToUpperInvariant() + $t.Substring(7) }
    return $t
}

function Remove-PimNoteFromLines {
    # PURE. The lines of one comment (without their #), paragraph by paragraph. A paragraph without a note keeps its lines as they are.
    param([AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines, [int]$Width = 125)
    $out = New-Object System.Collections.Generic.List[string]; $para = New-Object System.Collections.Generic.List[string]
    $flush = {
        if ($para.Count) {
            $f = [regex]::Match($para[0], '^(?<i>\s*)(?<b>(?:[-*]|\d+[a-z]?[.)])\s+|-\w+ {2,}|\w[\w.\\-]* {2,}(?:-- )?)?')
            if ($script:PimNoteAny.IsMatch($f.Groups['b'].Value)) { $f = [regex]::Match($para[0], '^(?<i>\s*)(?<b>)') }
            $lead = $f.Groups['i'].Value + $f.Groups['b'].Value
            $one = ((@($para[0].Substring($lead.Length)) + @($para | Select-Object -Skip 1)) | ForEach-Object { $_.Trim() }) -join ' '
            $new = Remove-PimNoteFromParagraph -Text $one
            if ($new -ceq $one) { $out.AddRange($para) }
            elseif ($new) {
                if ($new -cmatch '^[a-z][a-z]* ' -and $one -cnotmatch ('^' + [regex]::Escape($new.Substring(0, 1)))) { $new = $new.Substring(0, 1).ToUpperInvariant() + $new.Substring(1) }
                $next = if ($para.Count -gt 1) { [regex]::Match($para[1], '^\s*').Value } else { ' ' * $lead.Length }
                $cur = $lead; $empty = $true
                foreach ($w in ($new -split '\s+')) {
                    if (-not $empty -and $cur.Length + 1 + $w.Length -gt $Width) { $out.Add($cur); $cur = $next; $empty = $true }
                    $cur += $(if ($empty) { $w } else { " $w" }); $empty = $false
                }
                $out.Add($cur)
            }
            $para.Clear()
        }
    }
    foreach ($l in $Lines) {
        if (-not $l.Trim() -or $l -match '^\s*\.[A-Z]{3,}\b' -or $l -match '^\s*[<#>]+\s*$') { . $flush; $out.Add($l); continue }
        if ($para.Count -and ($l -match '^\s*(?:[-*]|\d+[a-z]?[.)])\s' -or ($l -match '^\s*-[A-Za-z]\w*\s' -and $para[$para.Count - 1] -match '(?:[.!?)''"]|\S {2,}\S.*)\s*$') -or $l -match '^\s*\w[\w.\\-]* {2,}\S' -or ($l -cmatch '^\s*[A-Z][\w /()-]{2,30}: ' -and $para[$para.Count - 1] -match '[.!?]\s*$') -or $para[$para.Count - 1] -match '-{3,}\s*$' -or $para[$para.Count - 1] -match '(?<!owner|operator):\s*$' -or
            [regex]::Match($l, '^\s*').Length -lt [regex]::Match($para[$para.Count - 1], '^\s*').Length)) { . $flush }
        $para.Add($l)
    }
    . $flush
    return $out.ToArray()
}

function Get-PimNoteCode {
    # PURE. The code of a script as one text: every token but the comments, line ends after each other as one.
    param([Parameter(Mandatory)][object[]]$Tokens)
    $sb = New-Object System.Text.StringBuilder; $nl = $true
    foreach ($t in $Tokens) {
        $k = "$($t.Kind)"
        if ($k -eq 'EndOfInput' -or ($k -eq 'Comment' -and $t.Text -notmatch '(?i)^#requires\s')) { continue }
        if ($k -eq 'NewLine') { if (-not $nl) { [void]$sb.Append("`n") }; $nl = $true; continue }
        $nl = $false; [void]$sb.Append($k).Append(' ').Append($t.Text.Replace("`r`n", "`n")).Append([char]1)
    }
    return $sb.ToString().TrimEnd("`n")
}

function Remove-PimPublicNotes {
    <# PURE. The script with only LF as its line ends and without our own notes in its comments and help. Throws when the result does not
       parse, or when its code is not exactly the code it had. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [string]$Name = 'script')
    $src = $Text.Replace("`r`n", "`n").Replace("`r", "`n")
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$tok, [ref]$err)
    if (@($err).Count) { throw "$Name does not parse: $($err[0].Message)" }
    # comments under each other, each alone on its line and at the same place, are one note
    $runs = New-Object System.Collections.Generic.List[object]; $run = $null
    foreach ($c in @($tok | Where-Object { $_.Kind -eq 'Comment' })) {
        $s = $c.Extent.StartOffset; $ls = if ($s -eq 0) { 0 } else { $src.LastIndexOf("`n", $s - 1) + 1 }
        $alone = -not $src.Substring($ls, $s - $ls).Trim([char]0xFEFF, ' ', "`t")
        $keep = $script:PimNoteKeep.IsMatch($c.Text)
        if ($run -and $alone -and -not $keep -and $run.Line -and $c.Text[0] -eq '#' -and $c.Extent.StartLineNumber -eq $run.Last + 1 -and $c.Extent.StartColumnNumber -eq $run.Col) {
            $run.Text.Add($c.Text); $run.End = $c.Extent.EndOffset; $run.Last = $c.Extent.EndLineNumber; continue
        }
        $run = [pscustomobject]@{ Start = $s; End = $c.Extent.EndOffset; LineStart = $ls; Alone = $alone; Keep = $keep; Line = ($alone -and -not $keep -and $c.Text[0] -eq '#'); Col = $c.Extent.StartColumnNumber
                                  Last = $c.Extent.EndLineNumber; Text = (New-Object System.Collections.Generic.List[string]) }
        $run.Text.Add($c.Text); $runs.Add($run)
    }
    $sb = New-Object System.Text.StringBuilder; $at = 0
    foreach ($r in $runs) {
        if ($r.Keep) { continue }
        $block = $r.Text[0].StartsWith('<#')
        [string[]]$lines = if ($block) { @($r.Text[0].Substring(2, $r.Text[0].Length - 4) -split "`n") } else { @($r.Text | ForEach-Object { $_ -replace '^#', '' }) }
        if (-not $script:PimNoteAny.IsMatch((@($lines | ForEach-Object { $_.Trim() }) -join ' '))) { continue }
        [string[]]$new = @(Remove-PimNoteFromLines -Lines $lines)
        while ($new.Count -and -not $new[0].Trim() -and -not $block) { $new = @($new | Select-Object -Skip 1) }
        while ($new.Count -and -not $new[-1].Trim() -and -not $block) { $new = @($new | Select-Object -SkipLast 1) }
        $has = [bool](($new -join '').Trim())
        if ($block -and $has) { $now = '<#' + ($new -join "`n"); if ($lines[-1].Trim() -eq '' -and $lines.Count -gt 1 -and $now -notmatch "`n[ \t]*$") { $now += "`n" + $lines[-1] } elseif ($now -notmatch '\s$') { $now += ' ' }; $now += '#>' }
        elseif ($has) { $now = @($new | ForEach-Object { "#$_".TrimEnd() }) -join ("`n" + ' ' * ($r.Col - 1)) }
        else {
            $e = $r.End; while ($e -lt $src.Length -and " `t".IndexOf($src[$e]) -ge 0) { $e++ }
            $ends = $e -ge $src.Length -or $src[$e] -eq "`n"
            if ($r.Alone -and $ends -and $r.LineStart -ge $at) { [void]$sb.Append($src, $at, $r.LineStart - $at); $at = [Math]::Min($src.Length, $e + 1) }   # the whole line goes
            else { $b = $r.Start; if ($ends) { while ($b -gt $at -and " `t".IndexOf($src[$b - 1]) -ge 0) { $b-- }; if ($b -gt 0 -and $src[$b - 1] -eq '`') { $b = $r.Start } }; [void]$sb.Append($src, $at, $b - $at); if (-not $ends) { [void]$sb.Append(' ') }; $at = $r.End }
            continue
        }
        [void]$sb.Append($src, $at, $r.Start - $at).Append($now); $at = $r.End
    }
    $out = $sb.Append($src, $at, $src.Length - $at).ToString()
    $tok2 = $null; $err2 = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($out, [ref]$tok2, [ref]$err2)
    if (@($err2).Count) { throw "$Name does not parse without our notes (line $($err2[0].Extent.StartLineNumber)): $($err2[0].Message)" }
    if (-not [string]::Equals((Get-PimNoteCode -Tokens $tok), (Get-PimNoteCode -Tokens $tok2), [StringComparison]::Ordinal)) { throw "$Name has other code after our notes were taken out -- nothing handed over" }
    return $out
}

function Get-PimPublicNoteProblems {
    <# PURE. What is wrong with a text that is handed over: a line end with CR, a note about who decided something, and in the comments of a script
       also a day or the name of a rule. Files a script carries packed are looked at too. Empty = it may go. A note in the CODE of a script (a
       message) is a problem only with -Strict; else Get-PimPublicNoteInCode names it. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Name, [switch]$Strict)
    $out = New-Object System.Collections.Generic.List[string]
    if ($Text.IndexOf("`r") -ge 0) { $out.Add("$Name has CR in its line ends (only LF)") }
    $line = { param($at) ($Text.Substring(0, $at) -split "`n").Count }
    $script = $Name -match '\.ps1$'
    if ($Strict -or -not $script) { foreach ($m in $script:PimNoteHardRx.Matches($Text)) { $out.Add("$Name line $(& $line $m.Index): a note of our own ($($m.Value))") } }
    if (-not $script) { return @($out.ToArray()) }
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tok, [ref]$err)
    foreach ($c in @($tok | Where-Object { $_.Kind -eq 'Comment' })) {
        if ($script:PimNoteKeep.IsMatch($c.Text)) { continue }
        foreach ($m in @($script:PimNoteHardRx.Matches($c.Text)) + @($script:PimNoteCommentRx.Matches($c.Text))) { $out.Add("$Name line $(& $line ($c.Extent.StartOffset + $m.Index)): a note of our own in a comment ($($m.Value))") }
    }
    foreach ($m in [regex]::Matches($Text, "(?:'(?<f>[^'\r\n]{2,160})'|\`$script:(?<f>\w+)) = '(?:[0-9a-f]{64}:)?(?<b>[A-Za-z0-9+/]{200,}={0,2})'")) {
        if ($m.Groups['b'].Length % 4) { continue }
        $t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($m.Groups['b'].Value)).TrimStart([char]0xFEFF)
        if ($m.Groups['f'].Value -notmatch '\.ps1$' -and -not $t.StartsWith('$')) { continue }   # a certificate or a data file, not a script
        foreach ($p in @(Get-PimPublicNoteProblems -Text $t -Name ($m.Groups['f'].Value -replace '(?<!\.ps1)$', '.ps1'))) { $out.Add("$Name carries $p") }
    }
    return @($out.ToArray())
}

function Get-PimPublicNoteInCode {
    # PURE. The notes in a message or another text of the code itself: the build never changes code, so they are named to be taken out in the source.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Name)
    if ($Name -notmatch '\.ps1$' -or -not $script:PimNoteHardRx.IsMatch($Text)) { return }
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tok, [ref]$err)
    $com = @($tok | Where-Object { $_.Kind -eq 'Comment' })
    foreach ($m in $script:PimNoteHardRx.Matches($Text)) {
        if (-not @($com | Where-Object { $_.Extent.StartOffset -le $m.Index -and $_.Extent.EndOffset -gt $m.Index }).Count) { "$Name line $(($Text.Substring(0, $m.Index) -split "`n").Count): $($m.Value)" }
    }
}
