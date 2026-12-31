<#
.SYNOPSIS
    FOLDER-CHECKED-1, the second half: is the release in this folder still the one Invardia offers?

.DESCRIPTION
    Loaded by the scripts that install (Install-PimManager, Invoke-PimDeployAll, Convert-PimToPrivate, Invoke-PimMspBuild), and only after
    Test-PimCheckedRelease has said that every file of the folder is as Invardia signed it. A file of its own, because the published
    start script asks Invardia by itself and does not carry this one. Reads only; no token is printed, logged or written.
#>
#Requires -Version 5.1

. (Join-Path $PSScriptRoot '_PimInstallProPackage.ps1')   # how Invardia is asked, for both editions

function Get-PimReleaseNowToken {
    <#
      The Azure sign-in Invardia wants before it answers for PIM Manager Pro, for -TenantId only. A sign-in this run has already is
      used first, so nobody signs in twice: the one the first installation handed over, the Support session, the sign-in of the
      setup that called. Else -Credential (what Connect-PimSetupRest takes: ClientId with one credential), else the person's browser,
      whose sign-in the setup uses again afterwards. Returns the token; throws when there is none.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [hashtable]$Credential)
    $tid = "$TenantId".Trim().ToLowerInvariant(); $aud = $script:PimInstallArmAudience
    $mine = { param($t) $c = Get-PimInstallJwtClaims -Token "$t"; [bool]($c -and "$($c.tid)".Trim().ToLowerInvariant() -eq $tid -and [long]"$($c.exp)" -gt [DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeSeconds()) }
    if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../engine/_shared/PIM-Rest.ps1') }
    # handed over inside this process, or to this step by the setup that started it
    if ($global:PimHandoffTokens -is [hashtable] -and $global:PimHandoffTokens.tokens) { $t = "$($global:PimHandoffTokens.tokens[$aud].token)"; if (& $mine $t) { return $t } }
    $given = "$env:PIM_HANDOFF_TOKENS"
    if ($given.Trim()) {
        try {
            foreach ($p in ($given | ConvertFrom-Json).PSObject.Properties) {
                if ("$($p.Name)".Trim().TrimEnd('/') -ne $aud) { continue }
                $t = if ($p.Value -is [string]) { $p.Value } else { "$($p.Value.access_token)" }
                if (& $mine $t) { return $t }
            }
        } catch { Write-Verbose 'the sign-in that was handed over could not be read' }
    }
    $s = $global:InvardiaSupportState
    if ($s -is [hashtable] -and "$($s.TenantId)".Trim() -ieq $tid -and (Get-Command Get-InvardiaSupportToken -ErrorAction SilentlyContinue)) { $t = "$(Get-InvardiaSupportToken -Resource $aud)"; if (& $mine $t) { return $t } }
    if ($Credential -and $Credential.Count) {
        . (Join-Path $PSScriptRoot '../../engine/_shared/PIM-ArmSetup.ps1')
        [void](Connect-PimSetupRest -TenantId $tid @Credential)
        return (Get-PimRestToken -Resource $aud -TenantId $tid)
    }
    if ("$($global:PIM_TenantId)".Trim() -ieq $tid -and "$($global:PIM_ClientId)".Trim()) { return (Get-PimRestToken -Resource $aud -TenantId $tid) }
    if ($global:PIM_TokenProvider -is [scriptblock]) { $a = & $global:PIM_TokenProvider $aud $tid; $t = if ($a -is [string]) { $a } else { "$($a.token)" }; if (& $mine $t) { return $t } }
    if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) { throw 'nobody can sign in here' }
    return (Get-PimInteractiveToken -Audience $aud -TenantId $tid).token
}

function Test-PimReleaseNow {
    <#
      The second half of the check before an installation, straight after Test-PimCheckedRelease said yes (-Checked = its answer): is this
      release STILL the one Invardia offers? A release that was taken back keeps its signed answer. Invardia is asked in this run, over
      the same two roads the first installation uses, for the ring the release was signed for; the version and the SHA-256 it signs now
      must be the kept ones. Every start asks for itself, also when the script that called just asked: it is one short question, and
      the answer of another script is never taken instead.
      Returns -Checked's fields with ok, reason, asked ($true) and unknownTenant ($true = Invardia does not know this tenant yet: with an
      enrollment key it does right after the claim, and is asked again then). No answer = ok $false. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$Checked, [string]$TenantId = '', [hashtable]$Credential)
    $r = @{ asked = $true; unknownTenant = $false }; foreach ($k in $Checked.Keys) { $r[$k] = $Checked[$k] }
    $r.ok = $false
    try {
        if ($r.kind -eq 'community') {
            if ($r.ring -notin 2, 3) { $r.reason = 'it is not a release for installations'; return $r }
            $now = Get-PimInstallCommunityChoice -Ring $r.ring
            if (-not $now.ok) { $r.reason = $now.reason; return $r }
        } else {
            $tid = "$TenantId".Trim().ToLowerInvariant()
            if ($tid -notmatch $script:PimInstallGuidRx) { $r.reason = 'Invardia answers for PIM Manager Pro per tenant, so give -TenantId (the tenant id)'; return $r }
            # own names: the block runs below the shared wait, which has names of its own
            $rnUrl = Get-PimInstallProPackageUrl -Ring $r.ring -TenantId $tid; $rnToken = ''
            try { $rnToken = "$(Get-PimReleaseNowToken -TenantId $tid -Credential $Credential)" } catch { $r.reason = "the sign-in Invardia asks for did not complete ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $r }
            $a = Invoke-PimInstallProAsk -Call { Invoke-PimInstallProHttp -Url $rnUrl -Token $rnToken }
            $r.unknownTenant = ([int]$a.status -eq 404 -and "$($a.body.error)" -eq 'noEnvironment')
            $p = ConvertFrom-PimInstallProPackageAnswer -Status ([int]$a.status) -Body $a.body -ErrorText "$($a.error)" -Ring $r.ring
            if (-not $p.ok) { $r.reason = $p.reason; return $r }
            $now = Test-InvardiaManifest -Response $p.response -Kind 'code' -Product $script:PimInstallProProduct -Ring $r.ring
            if (-not $now.ok -or $now.hold) { $r.reason = "what Invardia answered cannot be used ($($now.reason))"; return $r }
        }
        if ("$($now.version)" -ne $r.version) { $r.reason = "version $($r.version) cannot be installed any more; the version that can be installed now is $($now.version)"; return $r }
        if ("$($now.sha256)" -ne $r.sha256) { $r.reason = "Invardia now has another release with the version number $($r.version)"; return $r }
        $r.ok = $true; $r.reason = ''
    } catch { $r.reason = "Invardia could not be asked ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return $r
}
