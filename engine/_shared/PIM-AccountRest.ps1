<#
  PIM4EntraPS -- pure-REST admin-account write path (NO Microsoft.Graph / Az.* modules).

  This is the REST counterpart of the legacy engine function
  CreateUpdate-Accounts-From-file-CSV (PIM-Functions.psm1) for the Entra-ID
  ("TargetPlatform = ID") branch -- the only branch the MSP fan-out
  (tools/setup/Invoke-PimMspFanout.ps1, its one remaining caller; it calls the engine
  with -OnlyID) drives. (The local-apply lab script that also used it was retired
  on 2026-09-18, IMP-45.) It creates / updates the
  cloud admin user object, links the manager, and (best-effort) sets mail
  forwarding, entirely through Invoke-PimGraph -- so the fan-out
  launcher no longer needs Connect-MgGraph, Get-MgDomain, New-MgBetaUser,
  Update-MgBetaUser, Set-MgUserManagerByRef or the Graph SDK at all.

  Constraints honoured:
    * REST + certificate app-only auth via PIM-Rest.ps1 (Invoke-PimGraph).
    * PS 5.1-safe: no ?./??, no RSA.ImportFromPem, no ternary; null-guarded.
    * No new module dependencies; no device-code; never writes back to any CSV.
    * On-prem AD ("TargetPlatform = AD") is deliberately OUT of scope here --
      it is a hybrid path that uses the ActiveDirectory module + an explicit
      credential, not a Microsoft REST API. The legacy engine still owns it
      and the $global:PIM_UseGraphSdk opt-in falls back to it.

  Depends on: PIM-Rest.ps1 (must be dot-sourced first by the caller).
#>

Set-StrictMode -Off

# --- helpers ---------------------------------------------------------------

function Get-PimRestDefaultDomain {
  <#
  .SYNOPSIS
    Resolve a tenant's default (or initial) verified domain over Graph REST.
    Replacement for (Get-MgDomain -All | ? IsDefault).Id.
  #>
  [CmdletBinding()]
  param()
  # /domains carries isDefault + isInitial; prefer the default, fall back to the
  # initial .onmicrosoft.com domain (matches the SDK's resolution intent).
  $domains = @(Invoke-PimGraph -All -Path '/domains?$select=id,isDefault,isInitial')
  if (-not $domains.Count) { return $null }
  $def = $domains | Where-Object { $_.isDefault } | Select-Object -First 1
  if ($def) { return $def.id }
  $init = $domains | Where-Object { $_.isInitial } | Select-Object -First 1
  if ($init) { return $init.id }
  return $domains[0].id
}

function New-PimRestPassword {
  <#
  .SYNOPSIS
    Strong random password for a freshly-created cloud admin account.
    Self-contained (no engine-module dependency) so the REST writer works
    even when PIM-Functions.psm1 isn't imported. Mirrors New-PimRandomPassword.
  #>
  [CmdletBinding()] param([ValidateRange(16,128)][int]$Length = 24)
  $upper   = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZ'
  $lower   = [char[]]'abcdefghijkmnpqrstuvwxyz'
  $digits  = [char[]]'23456789'
  $symbols = [char[]]'!@#$%^&*-_=+?'
  $all = $upper + $lower + $digits + $symbols
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $pick = {
      param($set)
      $buf = New-Object byte[] 4
      $rng.GetBytes($buf)
      $set[ ([BitConverter]::ToUInt32($buf,0) % $set.Length) ]
    }
    # guarantee one of each class, then fill, then shuffle
    $chars = New-Object System.Collections.Generic.List[char]
    $chars.Add((& $pick $upper)); $chars.Add((& $pick $lower))
    $chars.Add((& $pick $digits)); $chars.Add((& $pick $symbols))
    while ($chars.Count -lt $Length) { $chars.Add((& $pick $all)) }
    # Fisher-Yates shuffle (crypto rng)
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
      $b = New-Object byte[] 4; $rng.GetBytes($b)
      $j = [int]([BitConverter]::ToUInt32($b,0) % ($i + 1))
      $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
    }
    return (-join $chars)
  } finally { $rng.Dispose() }
}

function Get-PimRowValue {
  # PS 5.1-safe accessor that works for both hashtables and PSCustomObjects.
  param($Row,[string]$Name)
  if ($null -eq $Row) { return '' }
  if ($Row -is [hashtable]) { if ($Row.ContainsKey($Name)) { return "$($Row[$Name])" } else { return '' } }
  $p = $Row.PSObject.Properties[$Name]
  if ($p) { return "$($p.Value)" } else { return '' }
}

# --- the ID create/update path over REST ------------------------------------

function New-PimRestAdminAccount {
  <#
  .SYNOPSIS
    Create or update ONE Entra-ID admin user over Graph REST (idempotent),
    optionally link a manager and set mail forwarding. Pure REST -- the
    Invoke-PimMspFanout replacement for the ID branch
    of CreateUpdate-Accounts-From-file-CSV.

  .PARAMETER Row
    A PSCustomObject / hashtable carrying the same column set the engine CSV
    uses: FirstName, LastName, Initials, UserName, DisplayName,
    UserPrincipalName, UsageLocation, Company, Notes, ManagerEmail, StartDate,
    AccountStatus, TargetPlatform.

  .NOTES
    MAIL FORWARDING IS NOT DONE IN THIS FUNCTION. Retired from this path 2026-08-12 (an
    admin account usually has no mailbox, i.e. no Exchange licence), and UN-RETIRED
    2026-09-12 (operator, "Both") with a new meaning and a new home:
      * `ForwardMailsToContact` + `MailForwardAddress` name the admin OWNER's office user.
        PIM's own mail about the admin (new-admin, tap-delivery) goes there, from the shared
        mailbox; `ManagerEmail` is the fallback. One rule: Get-PimAdminMailRecipient (PIM-Rest.ps1).
      * Where the admin account DOES have a mailbox, the REST engine's Admins provider sets
        Exchange forwarding to that address -- Invoke-PimAdminMailboxForwarding, best-effort,
        gated OFF by default ($global:PIM_AdminMailboxForwarding).
    🔒 `Set-PimMailboxForwarding` / `Test-PimMailForwardAddressIsReal` in PIM-Rest.ps1 are
    still used by the v1 legacy edition (PIM-Functions.psm1) too.

  .OUTPUTS
    PSCustomObject { Upn; Action = created|updated|whatif|failed; Password }
    (Password is non-empty only when a new account was created.)
  #>
  [CmdletBinding(SupportsShouldProcess)]
  param(
    [Parameter(Mandatory)][object]$Row
  )

  $upn          = Get-PimRowValue $Row 'UserPrincipalName'
  $userName     = Get-PimRowValue $Row 'UserName'
  $first        = Get-PimRowValue $Row 'FirstName'
  $last         = Get-PimRowValue $Row 'LastName'
  $display      = Get-PimRowValue $Row 'DisplayName'
  $usageLoc     = Get-PimRowValue $Row 'UsageLocation'
  $company      = Get-PimRowValue $Row 'Company'
  $managerEmail = Get-PimRowValue $Row 'ManagerEmail'
  $jobTitle     = $display      # legacy engine sets JobTitle = DisplayName for ID rows

  if (-not $upn) { throw "New-PimRestAdminAccount: row has no UserPrincipalName." }
  # ADMIN-EXISTING-ACCOUNT: never create or patch an existing office account (defence in depth for direct callers).
  if ("$(Get-PimRowValue $Row 'AdminType')".Trim() -match '^(?i)existing|^office-user$') {
    return [pscustomobject]@{ Upn = $upn; Action = 'skipped: existing account'; Password = '' }
  }

  # Does the user already exist? (404 -> create). Use GET by UPN.
  $existing = $null
  try {
    $existing = Invoke-PimGraph -Path ("/users/{0}?`$select=id,displayName,userPrincipalName" -f [uri]::EscapeDataString($upn))
  } catch {
    # a real 404 means "create"; anything else (403/5xx) is a genuine failure
    if ("$($_.Exception.Message)" -notmatch 'HTTP 404|Request_ResourceNotFound|does not exist') { throw }
  }

  if ($existing -and $existing.id) {
    # NO-OVERWRITE (owner 2026-11-12: "we must not impact overwrite existing"): an account that already exists and is not
    # PIM's (no admin name of this install, not a central admin) is NEVER patched -- one plain line, nothing written.
    if ((Get-Command Test-PimAdminRowAccountIsForeign -ErrorAction SilentlyContinue) -and (Test-PimAdminRowAccountIsForeign -Row $Row -Upn "$(if ($existing.userPrincipalName) { $existing.userPrincipalName } else { $upn })")) {
      $why = Get-PimAdminForeignAccountText -Upn $upn
      Write-Host "  [skip] $why" -ForegroundColor DarkYellow
      return [pscustomobject]@{ Upn = $upn; Action = "refused: $why"; Password = '' }
    }
    if (-not $PSCmdlet.ShouldProcess($upn, 'Update Entra user (REST)')) {
      return [pscustomobject]@{ Upn = $upn; Action = 'whatif'; Password = '' }
    }
    $patch = @{
      givenName         = $first
      surname           = $last
      displayName       = $display
      mailNickname      = $userName
      jobTitle          = $jobTitle
      usageLocation     = $usageLoc
      passwordPolicies  = 'DisablePasswordExpiration'
    }
    Invoke-PimGraph -Method PATCH -Path "/users/$($existing.id)" -Body $patch | Out-Null
    if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) {
      Write-PimAuditEvent -Action 'account.update' -Target $upn -After @{ displayName = $display; platform = 'ID'; transport = 'rest' }
    }
    return [pscustomobject]@{ Upn = $upn; Action = 'updated'; Password = '' }
  }

  # --- create ---
  if (-not $PSCmdlet.ShouldProcess($upn, 'Create Entra user (REST)')) {
    return [pscustomobject]@{ Upn = $upn; Action = 'whatif'; Password = '' }
  }
  $pw = New-PimRestPassword
  $body = @{
    accountEnabled    = $true
    givenName         = $first
    surname           = $last
    displayName       = $display
    mailNickname      = $userName
    userPrincipalName = $upn
    jobTitle          = $jobTitle
    usageLocation     = $usageLoc
    passwordProfile   = @{ password = $pw; forceChangePasswordNextSignIn = $false }
  }
  if ($company) { $body['companyName'] = $company }
  $created = Invoke-PimGraph -Method POST -Path '/users' -Body $body
  $newId = if ($created) { $created.id } else { $null }

  # Read replicas can lag the create -- retry the password-policy PATCH so the
  # account isn't left without DisablePasswordExpiration (same guard the SDK path has).
  for ($try = 1; $try -le 5; $try++) {
    try {
      Invoke-PimGraph -Method PATCH -Path "/users/$([uri]::EscapeDataString($upn))" -Body @{ passwordPolicies = 'DisablePasswordExpiration' } | Out-Null
      break
    } catch {
      if ("$($_.Exception.Message)" -match 'Request_ResourceNotFound|HTTP 404|does not exist' -and $try -lt 5) {
        Start-Sleep -Seconds ($try * 3); continue
      }
      if ($try -ge 5) { Write-Warning "  could not set DisablePasswordExpiration on $upn after retries." }
      else { throw }
    }
  }

  # 🔒 BUG-141 -- WE DO **NOT** PUT A MANAGER ON THE PERSON. This block used to
  # `PUT /users/{upn}/manager/$ref`, writing a named individual onto every admin account it
  # created, and that is the opposite of the design.
  #
  # 🔑 THE RULE, and the reason for it (operator, 2026-09-12): "we dont add a manager on the
  # person ... as we add a sponsor (dept) ... and whoever is the actual manager of the dept gets
  # the emails, apprvals etc ... otherwise you are vulnerable for org changes."
  # Accountability is carried by the DEPARTMENT, not by a person stamped onto the account:
  #     Owners  ->  SponsorUpn (Roles)  ->  the group's Department contact
  # (DESIGN.md §1268/§1502, resolved by Get-PimDepartmentOwnerIndex + New-PimRoleGroupOwnerUpns).
  # A directory `manager` link is a POINT-IN-TIME COPY of an org chart. The next reorg, transfer
  # or leaver leaves it pointing at someone who no longer has the authority -- and because it is
  # the link approvals and TAP mail would follow, it fails SILENTLY and it fails on a PRIVILEGED
  # account. Resolving "who owns this department right now" at send time cannot go stale that way.
  #
  # 🪤 Removing the write does NOT strip an existing `manager` from anyone -- it only stops this
  # path from stamping a new one, so it is safe on environments already carrying links.
  # `ManagerEmail` is still read from the row and still used as a NOTIFICATION ADDRESS (the TAP
  # delivery target); what it must never do is become a directory relationship on the account.
  if ($managerEmail) {
    Write-Verbose "  manager/`$ref deliberately NOT written for $upn (sponsor is the department, not a person -- BUG-141)"
  }

  # 🔴 §70.15 LOG-16 (SEC): this used to hand the plaintext initial password to Write-PimAdminPassword -- which
  # appends it to output/admin-passwords-<date>.txt AND prints it -- or print it itself, and returned it in the
  # result the fan-out logged. A privileged account's password in a console log and a text file is a credential
  # leak. v2 onboards admins with a Temporary Access Pass (AdminTap / the Manager's TAP reset); the random
  # password nobody knows is never shown, stored or returned -- the same rule New-PimAdminInitialPassword
  # follows for the engine.
  $pw = $null
  if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) {
    Write-PimAuditEvent -Action 'account.create' -Target $upn -After @{ displayName = $display; platform = 'ID'; transport = 'rest'; initialCredential = 'random password, not retained -- issue a Temporary Access Pass' }
  }
  return [pscustomobject]@{ Upn = $upn; Action = 'created'; Password = ''; PasswordSet = $true }
}

# RETIRED 2026-08-12: Set-PimRestMailForward lived here. It set EXO mailbox forwarding on
# the newly-created ADMIN account, which required that admin to hold an Exchange licence.
# The design now sends notification mail FROM a shared mailbox the engine SPN is scoped to,
# so an admin account never needs a mailbox -- the forwarding call, and the two columns that
# drove it, have no purpose. The canonical Set-PimMailboxForwarding stays in PIM-Rest.ps1
# for the v1 legacy edition, which still uses it.

function Invoke-PimRestAccountApply {
  <#
  .SYNOPSIS
    Apply a set of admin-account rows (the ID branch only) over pure Graph REST.
    Drop-in replacement for CreateUpdate-Accounts-From-file-CSV -OnlyID in the
    fan-out / local-apply launchers.

  .PARAMETER Rows
    Array of account rows (PSCustomObject) -- same shape the engine CSV uses.

  .PARAMETER WhatIfMode
    Plan only.

  .OUTPUTS
    Array of per-row result objects { Upn; Action; Password }.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][object[]]$Rows,
    [switch]$WhatIfMode
  )
  $results = New-Object System.Collections.Generic.List[object]
  foreach ($r in $Rows) {
    $platform = Get-PimRowValue $r 'TargetPlatform'
    $rowUpn   = Get-PimRowValue $r 'UserPrincipalName'
    if (-not $rowUpn) { $rowUpn = '<row>' }
    # ADMIN-EXISTING-ACCOUNT (owner 2026-11-11): an existing office account is never created or updated by PIM.
    if ("$(Get-PimRowValue $r 'AdminType')".Trim() -match '^(?i)existing|^office-user$' -or ((Get-Command Test-PimAdminIsExistingAccount -ErrorAction SilentlyContinue) -and (Test-PimAdminIsExistingAccount -Row $r))) {
      Write-Host "  [skip] $rowUpn AdminType=existing-account -- PIM never creates or updates an existing account (delegations only)." -ForegroundColor DarkGray
      $results.Add([pscustomobject]@{ Upn = $rowUpn; Action = 'skipped: existing account'; Password = '' })
      continue
    }
    if ($platform -and $platform -ne 'ID') {
      # AD / other platforms are out of REST scope (hybrid path) -- skip here.
      Write-Host "  [skip] $rowUpn TargetPlatform='$platform' -- not an ID row (AD/hybrid uses the SDK engine path)." -ForegroundColor DarkGray
      continue
    }
    try {
      if ($WhatIfMode) {
        $results.Add((New-PimRestAdminAccount -Row $r -WhatIf))
      } else {
        $results.Add((New-PimRestAdminAccount -Row $r))
      }
    } catch {
      Write-Host "  [fail] ${rowUpn}: $($_.Exception.Message)" -ForegroundColor Red
      $results.Add([pscustomobject]@{ Upn = $rowUpn; Action = "failed: $($_.Exception.Message)"; Password = '' })
    }
  }
  return $results.ToArray()
}

# --- pure-REST blob upload (drops Az.Storage from the baseline courier) ------

function Send-PimRestBlob {
  <#
  .SYNOPSIS
    Upload a file to Azure Blob storage over the REST Put Blob API using an
    OAuth bearer token (storage audience) from PIM-Rest -- no Az.Storage module,
    no account key. Replacement for New-AzStorageContext + Set-AzStorageBlobContent.

  .PARAMETER StorageAccount
    Storage account name (without the .blob.core.windows.net suffix).

  .PARAMETER Container
    Blob container name (must already exist).

  .PARAMETER Blob
    Target blob name.

  .PARAMETER FilePath
    Local file to upload (read as raw bytes).
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$StorageAccount,
    [Parameter(Mandatory)][string]$Container,
    [Parameter(Mandatory)][string]$Blob,
    [Parameter(Mandatory)][string]$FilePath
  )
  $token = Get-PimRestToken -Resource 'https://storage.azure.com'
  $bytes = [System.IO.File]::ReadAllBytes($FilePath)
  $url   = "https://$StorageAccount.blob.core.windows.net/$Container/$([uri]::EscapeUriString($Blob))"
  $headers = @{
    Authorization    = "Bearer $token"
    'x-ms-blob-type' = 'BlockBlob'
    'x-ms-version'   = '2021-08-06'
    'x-ms-date'      = ([DateTime]::UtcNow.ToString('R'))
  }
  Invoke-RestMethod -Method PUT -Uri $url -Headers $headers -Body $bytes -ContentType 'application/json; charset=utf-8' | Out-Null
}
