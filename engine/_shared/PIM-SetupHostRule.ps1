#Requires -Version 5.1
# PIM-SetupHostRule.ps1 -- SETUP-GAVE-IT-1: setup's temporary database firewall rule 'AllowSetupHost'. The note that says setup itself
# wrote it (a rule without the note stays), and the two rows for PIM's own audit log. No network, no sign-in, no secret. Loaded by
# PIM-ArmSetup.ps1, and by itself in the published Grant-PimSupportSqlAccess.ps1. ASCII only; PS 5.1 + 7; no modules.

function Get-PimSetupHostRuleNotePath {
    <# SETUP-GAVE-IT-1: where setup notes, per user, that IT wrote 'AllowSetupHost' on this server. $env:PIM_SETUP_STATE_DIR = another folder. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$Server)
    $base = "$env:PIM_SETUP_STATE_DIR".Trim()
    if (-not $base) { $base = [Environment]::GetFolderPath('LocalApplicationData'); if (-not "$base".Trim()) { $base = [IO.Path]::GetTempPath() }; $base = Join-Path $base 'PIM4EntraPS' }
    return (Join-Path $base (("setup-hostrule-given-" + (("$SubscriptionId".Trim() + '-' + ("$Server".Trim() -split '\.')[0]) -replace '[^A-Za-z0-9-]', '-') + '.txt').ToLowerInvariant()))
}

function Set-PimSetupHostRuleNote {
    <#
      SETUP-GAVE-IT-1: note the address setup is about to write (BEFORE the write); '' = take the note away. $true = done. Never throws.
      -OldIp: the address setup's own rule has now, when setup moves it: both count until the new one is read back.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$Server, [AllowEmptyString()][string]$Ip = '', [AllowEmptyString()][string]$OldIp = '')
    try {
        $p = Get-PimSetupHostRuleNotePath -SubscriptionId $SubscriptionId -Server $Server
        if (-not "$Ip".Trim()) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction Stop }; return $true }
        $dir = Split-Path -Parent $p
        if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop) }
        [IO.File]::WriteAllText($p, (@("$Ip".Trim(), "$OldIp".Trim() | Where-Object { $_ }) -join "`n")); return $true
    } catch { return $false }
}

function Test-PimSetupHostRuleOurs {
    <# SETUP-GAVE-IT-1: is the rule that is there now (-Ip = its address) the one setup wrote? No note, or another address = $false: it stays. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$Server, [AllowEmptyString()][string]$Ip = '')
    try {
        $p = Get-PimSetupHostRuleNotePath -SubscriptionId $SubscriptionId -Server $Server
        return [bool]("$Ip".Trim() -and (Test-Path -LiteralPath $p) -and @([IO.File]::ReadAllText($p) -split '\s+') -ccontains "$Ip".Trim())
    } catch { return $false }
}

function Get-PimSetupHostRuleAuditRows {
    <# SETUP-GAVE-IT-1. PURE. The two rows for the rule, in order: opened (ok), being closed (started). Each @{ Action; Target; After; Result }. #>
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Ip, [string]$Reason = 'setup reaches the database from this computer only for the length of an installation or update')
    $srv = ("$Server".Trim() -split '\.')[0]
    $what = [ordered]@{ rule = 'AllowSetupHost'; server = $srv; address = "$Ip".Trim(); reason = $Reason }
    $to = "server:$srv rule:AllowSetupHost"
    return @(@{ Action = 'setup.sqlfirewall.rule-opened'; Target = $to; After = $what; Result = 'ok' }, @{ Action = 'setup.sqlfirewall.rule-closed'; Target = $to; After = $what; Result = 'started' })
}
