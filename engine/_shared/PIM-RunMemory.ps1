# PIM-RunMemory.ps1 -- RUN-MEMORY-1: what a run of the update job uses, read at fixed points and written as one line each time.
# The memory of the processes (anon) and the files Linux keeps in memory because there is room (file) are told apart: the second part
# is given back when something else needs it, the first is not. A reading never stops, delays or fails a run; what this container does
# not show is said as "not readable". Every function here only reads, except the full clean-up of .NET's own memory.

function Get-PimRunMemoryCleanAbove { <# PURE. LITERAL. The part of the limit that the processes may use (anon, never the total) before .NET gives back what it does not need. #> return 0.75 }

function Get-PimRunMemory {
    <#
      The memory of this container now, in MB -> @{ anon; file; limit; noLimit; oomKill; heap; heapCommitted }; $null = not readable.
      -ReadText gives the text of a file ('' or an error = not there); -Heap gives @{ used; committed } in bytes. cgroup v2 first, the names
      of v1 only when v2 is not there. Never throws.
    #>
    param([AllowNull()][scriptblock]$ReadText = $null, [AllowNull()][scriptblock]$Heap = $null)
    if (-not $ReadText) { $ReadText = { param($p) [IO.File]::ReadAllText($p) } }
    if (-not $Heap) { $Heap = { @{ used = [GC]::GetTotalMemory($false); committed = [GC]::GetGCMemoryInfo().TotalCommittedBytes } } }
    $text = { param($p) try { "$(& $ReadText $p)" } catch { '' } }
    $of = { param($t, [string[]]$Names) foreach ($n in $Names) { if ("$t" -match "(?m)^$n[ \t]+(\d+)[ \t]*\r?$") { return [long]$Matches[1] } }; return $null }
    $mb = { param($b) if ($null -eq $b) { return $null }; return [int][math]::Round([double]$b / 1MB) }
    $o = @{ anon = $null; file = $null; limit = $null; noLimit = $false; oomKill = $null; heap = $null; heapCommitted = $null }
    try {
        $root = '/sys/fs/cgroup'
        $st = & $text "$root/memory.stat"
        if ($st.Trim()) {
            $o.anon = & $mb (& $of $st @('anon')); $o.file = & $mb (& $of $st @('file'))
            $max = (& $text "$root/memory.max").Trim(); $o.oomKill = & $of (& $text "$root/memory.events") @('oom_kill')
        } else {
            $st = & $text "$root/memory/memory.stat"
            $o.anon = & $mb (& $of $st @('total_rss', 'rss')); $o.file = & $mb (& $of $st @('total_cache', 'cache'))
            $max = (& $text "$root/memory/memory.limit_in_bytes").Trim(); $o.oomKill = & $of (& $text "$root/memory/memory.oom_control") @('oom_kill')
        }
        # v2 says 'max' and v1 a number beyond every machine when there is no limit
        if ($max -eq 'max' -or ($max -match '^\d{1,19}$' -and [double]$max -ge 1PB)) { $o.noLimit = $true } elseif ($max -match '^\d{1,19}$') { $o.limit = & $mb $max }
    } catch { }
    try { $h = & $Heap; if ($h) { $o.heap = & $mb $h.used; $o.heapCommitted = & $mb $h.committed } } catch { }
    return $o
}

function Format-PimRunMemory {
    <# PURE. One reading as one line; every part is named, also the one that is not readable. #>
    param([Parameter(Mandatory)][hashtable]$Memory, [Parameter(Mandatory)][string]$At)
    $say = { param($v) if ($null -eq $v) { 'not readable' } else { "$v MB" } }
    $limit = $(if ($Memory.noLimit) { 'none' } else { & $say $Memory.limit })
    $oom = $(if ($null -eq $Memory.oomKill) { 'not readable' } else { "$($Memory.oomKill)" })
    return "memory at '$At': anon $(& $say $Memory.anon), file $(& $say $Memory.file), limit $limit, oom_kill $oom, .NET heap $(& $say $Memory.heap) (committed $(& $say $Memory.heapCommitted))"
}

function Test-PimRunMemoryClean {
    <# PURE. Do the processes use so much of the limit that .NET must give back what it does not need? By anon only; not readable = no. #>
    param([Parameter(Mandatory)][hashtable]$Memory)
    if ($null -eq $Memory.anon -or $null -eq $Memory.limit -or $Memory.limit -le 0) { return $false }
    return ([double]$Memory.anon / [double]$Memory.limit -gt (Get-PimRunMemoryCleanAbove))
}

function Get-PimRunMemoryHighest {
    <# PURE. The reading with the most anon of the run so far -> @{ anonMb; fileMb; limitMb; at; utc }; $null = none was readable. #>
    param([AllowNull()][object]$Highest, [Parameter(Mandatory)][hashtable]$Memory, [Parameter(Mandatory)][string]$At, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Memory.anon -or ($Highest -and [int]$Highest.anonMb -ge [int]$Memory.anon)) { return $Highest }
    return [ordered]@{ anonMb = [int]$Memory.anon; fileMb = $Memory.file; limitMb = $Memory.limit; at = $At; utc = $NowUtc.ToUniversalTime().ToString('o') }
}

function Invoke-PimRunMemoryPoint {
    <#
      One fixed point of a run: read, say, and when the processes use more than the part above, one full clean-up with the line before and
      after. -> @{ lines; highest }. It decides nothing about the run. -Read and -Clean are for a test. Never throws.
    #>
    param([Parameter(Mandatory)][string]$At, [AllowNull()][object]$Highest = $null, [AllowNull()][scriptblock]$Read = $null, [AllowNull()][scriptblock]$Clean = $null)
    $r = @{ lines = @(); highest = $Highest }
    try {
        if (-not $Read) { $Read = { Get-PimRunMemory } }
        if (-not $Clean) { $Clean = { [GC]::Collect(2, [GCCollectionMode]::Aggressive, $true, $true); [GC]::WaitForPendingFinalizers() } }
        $m = & $Read
        $r.lines += Format-PimRunMemory -Memory $m -At $At
        $r.highest = Get-PimRunMemoryHighest -Highest $Highest -Memory $m -At $At
        if (Test-PimRunMemoryClean -Memory $m) {
            & $Clean
            $a = & $Read
            $r.lines += "memory at '$At': anon was above $([int](100 * (Get-PimRunMemoryCleanAbove)))% of the limit -- one full clean-up: before $($m.anon) MB, after $(if ($null -eq $a.anon) { 'not readable' } else { "$($a.anon) MB" })"
        }
    } catch { $r.lines += "memory at '$At': not readable ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return $r
}
