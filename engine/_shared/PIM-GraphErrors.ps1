<#
.SYNOPSIS
  What a Microsoft Graph error means, where more than one library has to agree on it. Loaded by PIM-ActiveAssignments.ps1, PIM-FailureCatalog.ps1 and
  PIM-LastPrivileged.ps1. PURE, ASCII only.
#>

#Requires -Version 5.1

function Test-PimGroupNotPimOnboardedError {
    # BUG-217. PURE. A per-group assignmentSchedules error that only means "this group is not a PIM group" -- not a
    # failed read. Anything else (401/403/5xx, throttling) is still counted as a failure.
    param([string]$Message)
    return ("$Message" -match '(?i)ResourceNotOnboarded|NotOnboarded|not onboarded|ResourceTypeNotSupported|RoleAssignmentDoesNotExist|GroupNotFound|Request_ResourceNotFound')
}

function Test-PimP2LicenceMissing {
    # PURE. Did Microsoft refuse this because the company has no Entra ID P2 (or ID Governance) licence? Only its own code or sentence counts.
    param([AllowNull()][AllowEmptyString()][string]$Message)
    return ("$Message" -match '(?i)\bAadPremiumLicenseRequired\b|tenant needs (to have|an?) (Microsoft Entra ID P2|AAD Premium 2)')
}

function Get-PimP2LicenceText {
    # PURE. What a person reads when that licence is missing.
    return 'The Microsoft Entra ID P2 licence of the company is missing (it ran out or was taken away). Without it Microsoft does not let PIM Manager see, give or take away access that is eligible or has an end date, and nobody can activate it. People who leave are still switched off. Renew the licence in the Microsoft 365 admin center (Billing > Licenses); the next run then goes on by itself.'
}

function Get-PimMissingRightNames {
    # PURE. The right(s) PIM Manager's own identity needs for the first call in this text that Microsoft refused with 403. '' = no such call, or not known.
    param([AllowNull()][AllowEmptyString()][string]$Message)
    if (-not (Get-Command Get-PimMissingRoleHint -ErrorAction SilentlyContinue)) { return '' }
    $m = [regex]::Match("$Message", '(?i)\b(?:GET|POST|PUT|PATCH|DELETE)\s+(\S+)(?:(?!->)[\s\S])*->\s*HTTP\s*403\b')
    if (-not $m.Success) { return '' }
    $h = Get-PimMissingRoleHint -Path $m.Groups[1].Value -StatusCode 403
    return "$(if ($h) { @($h.AppRolesToGrant) -join ', ' })"
}

function Get-PimRefusalText {
    # PURE. A refusal of Microsoft in plain words, for the page and the mail: the missing licence, or the missing right by its name. '' = neither.
    param([AllowNull()][AllowEmptyString()][string]$Message)
    if (Test-PimP2LicenceMissing -Message $Message) { return (Get-PimP2LicenceText) }
    $r = Get-PimMissingRightNames -Message $Message
    if ($r) { return "PIM Manager's own identity may not do this at Microsoft. The right it needs: $r. Open Get Started > Engine permissions and run the shown command as a Global Administrator." }
    return ''
}

function Add-PimRefusalText {
    # PURE. The plain words first, Microsoft's own answer after them. Neither the licence nor a right: the text as it is.
    param([AllowNull()][AllowEmptyString()][string]$Message)
    $p = Get-PimRefusalText -Message $Message
    if (-not $p -or "$Message".Contains($p)) { return "$Message" }
    return "$p Microsoft's answer: $Message"
}
