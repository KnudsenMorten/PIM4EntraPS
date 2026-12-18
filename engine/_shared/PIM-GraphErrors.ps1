<#
.SYNOPSIS
  What a Microsoft Graph error means, where more than one library has to agree on it. Loaded by PIM-ActiveAssignments.ps1 and
  PIM-LastPrivileged.ps1. PURE, ASCII only.
#>

#Requires -Version 5.1

function Test-PimGroupNotPimOnboardedError {
    # BUG-217. PURE. A per-group assignmentSchedules error that only means "this group is not a PIM group" -- not a
    # failed read. Anything else (401/403/5xx, throttling) is still counted as a failure.
    param([string]$Message)
    return ("$Message" -match '(?i)ResourceNotOnboarded|NotOnboarded|not onboarded|ResourceTypeNotSupported|RoleAssignmentDoesNotExist|GroupNotFound|Request_ResourceNotFound')
}
