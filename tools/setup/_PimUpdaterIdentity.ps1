#Requires -Version 5.1
<#
  _PimUpdaterIdentity.ps1 -- NEW-INSTALL-UPDATER-ID-1 (3.1.97, agreed by Invardia 2026-12-15; framework SECURITY-BASELINE-1, one
  identity per role): the update job of a NEW install signs in as its own user-assigned identity id-pim-updater from the first run,
  with no system-assigned identity on the job. Used by Deploy-PimUpdateJob.ps1, which every install path runs (guided install,
  Community, the managing-tenant build, Invoke-PimDeployAll).

  Decided by Get-PimUpdaterIdentityMode from what is there:
    new       no updater job in the resource group: the identity is made, every right is given and READ BACK, and only then is the
              job created. A right that cannot be given stops the step, named; nothing falls back to a system identity. No job was
              created, so -Resume (the same command again) starts here again and gives what is still missing.
    own       the job is there and signs in as id-pim-updater (a new install run again, or an install after the identity move):
              identity and rights stay as they are; its database user is added only when it is missing.
    existing  the job is there and signs in as anything else: everything stays as it was.

  The rights are the updater's rows of the approved list (engine\_shared\PIM-RightsList.ps1; tests hold the two together):
  Contributor on the resource group (and on the registry when it is in another group), its Microsoft Graph set, AcrPull only when it
  pulls its own image, Key Vault Secrets Officer on PIM's own vault, and in the database pim_updater + db_ddladmin (not db_owner).
  REST only, no module, no az. PS 5.1 + 7. ASCII.
#>
Set-StrictMode -Off

function Get-PimUpdaterIdentityName { <# PURE. LITERAL. The updater's own identity (naming standard, role updater). #> return 'id-pim-updater' }

function Get-PimUpdaterIdentityMode {
    <#
      PURE. -Job: the ARM object of THIS updater job ($null = not there); -OtherUpdaterJobs: names of other updater jobs in the
      resource group (an install whose job has another name). -SignIn: Get-PimSignInIdentity of -Job. Returns { mode; reason }.
    #>
    param([AllowNull()][object]$Job, [AllowNull()][object]$SignIn, [string[]]$OtherUpdaterJobs = @())
    $o = @($OtherUpdaterJobs | Where-Object { "$_".Trim() })
    if ($null -eq $Job) {
        if ($o.Count) { return [pscustomobject]@{ mode = 'existing'; reason = "this install already has the updater job $($o -join ', ') -- an existing install keeps its identity model" } }
        return [pscustomobject]@{ mode = 'new'; reason = "no updater job yet: it signs in as $(Get-PimUpdaterIdentityName) from the first run" }
    }
    if ($SignIn -and "$($SignIn.kind)" -eq 'user' -and "$($SignIn.name)" -ieq (Get-PimUpdaterIdentityName)) {
        return [pscustomobject]@{ mode = 'own'; reason = "the job signs in as $(Get-PimUpdaterIdentityName) -- identity and rights are kept" }
    }
    return [pscustomobject]@{ mode = 'existing'; reason = "the job signs in as $(if ($SignIn -and "$($SignIn.name)") { "$($SignIn.name)" } else { 'its existing identity' }) -- an existing install keeps it" }
}

function Get-PimUpdaterAzureRightsPlan {
    <#
      PURE. The Azure roles a new updater identity gets, one row each: { role; scope; what }. -RegistryId '' = the registry was not
      found. -OwnPull: no separate image-pull identity, so it pulls its own image.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$RegistryId = '', [bool]$OwnPull = $false)
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $rows = [System.Collections.Generic.List[object]]::new()
    $rows.Add([pscustomobject]@{ role = 'Contributor'; scope = $rg; what = "the resource group $ResourceGroup" })
    $reg = "$RegistryId".Trim().TrimEnd('/')
    if ($reg -and -not $reg.StartsWith("$rg/", [StringComparison]::OrdinalIgnoreCase)) { $rows.Add([pscustomobject]@{ role = 'Contributor'; scope = $reg; what = "the registry $(($reg -split '/')[-1]) (in another resource group)" }) }
    if ($OwnPull -and $reg) { $rows.Add([pscustomobject]@{ role = 'AcrPull'; scope = $reg; what = "the registry $(($reg -split '/')[-1])" }) }
    return @($rows.ToArray())
}

function New-PimUpdaterJobIdentity {
    <#
      PURE. The identity block + the registry entry of a new updater job: its own identity, and the image-pull identity when there is
      one. Type UserAssigned ONLY -- never a system-assigned identity.
    #>
    param([Parameter(Mandatory)][string]$OwnIdentityId, [AllowEmptyString()][string]$PullIdentityId = '', [Parameter(Mandatory)][string]$RegistryServer)
    $ids = @{}; $ids[$OwnIdentityId] = @{}
    $pull = "$PullIdentityId".Trim()
    if ($pull -and $pull -ine $OwnIdentityId) { $ids[$pull] = @{} } else { $pull = $OwnIdentityId }
    return @{ identity = @{ type = 'UserAssigned'; userAssignedIdentities = $ids }; registry = @{ server = $RegistryServer; identity = $pull } }
}

function Invoke-PimNewUpdaterIdentity {
    <#
      Make id-pim-updater (kept when it is there) and give it its rights, EACH ONE READ BACK. Needs PIM-ArmSetup.ps1 and
      _PimSetupShared.ps1 (Grant-PimMiGraph). Every right is tried, so one answer names everything that is missing.
      -SkipRights: the identity only (Deploy-PimUpdateJob -SkipRoleAssignment). Never throws.
      Returns { ok; resourceId; principalId; clientId; given[]; missing[] }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Location, [string]$TenantId = '',
          [AllowEmptyString()][string]$RegistryId = '', [bool]$OwnPull = $false, [switch]$SkipRights, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Tries = 12)
    $given = New-Object System.Collections.Generic.List[string]; $missing = New-Object System.Collections.Generic.List[string]
    $o = [ordered]@{ ok = $false; resourceId = ''; principalId = ''; clientId = ''; given = @(); missing = @() }
    $name = Get-PimUpdaterIdentityName
    $why = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    try {
        $id = New-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $name -Location $Location -Tags @{ 'pim-component' = 'updater' }
        for ($i = 0; $i -lt $Tries -and -not ($id -and "$($id.properties.principalId)".Trim() -and "$($id.properties.clientId)".Trim()); $i++) {
            & $Sleep 5; $id = Get-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $name
        }
        if (-not $id -or -not "$($id.properties.principalId)".Trim() -or -not "$($id.properties.clientId)".Trim()) { throw 'it does not read back with a principal id and a client id' }
        $o.resourceId = Get-PimArmResourceId $SubscriptionId $ResourceGroup 'Microsoft.ManagedIdentity/userAssignedIdentities' $name
        $o.principalId = "$($id.properties.principalId)".Trim(); $o.clientId = "$($id.properties.clientId)".Trim()
    } catch { $o.missing = @("the identity $name itself ($(& $why $_))"); return [pscustomobject]$o }
    if (-not $SkipRights) {
        if (-not "$RegistryId".Trim()) { $missing.Add('its right on the registry (the registry was not found in this subscription)') }
        foreach ($r in @(Get-PimUpdaterAzureRightsPlan -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -RegistryId $RegistryId -OwnPull $OwnPull)) {
            $held = { @(Get-PimArmRoleAssignments -SubscriptionId $SubscriptionId -PrincipalId $o.principalId -Scope $r.scope -Role $r.role).Count -gt 0 }
            $err = ''
            try {
                $has = [bool](& $held)
                if (-not $has) {
                    [void](New-PimArmRoleAssignment -SubscriptionId $SubscriptionId -PrincipalId $o.principalId -PrincipalType ServicePrincipal -Role $r.role -Scope $r.scope)
                    for ($i = 0; $i -lt $Tries -and -not $has; $i++) { if ($i) { & $Sleep 5 }; $has = [bool](& $held) }
                    if (-not $has) { $err = 'not there when read back' }
                }
            } catch { $err = & $why $_ }
            if ($err) { $missing.Add("$($r.role) on $($r.what) ($err)") } else { $given.Add("$($r.role) on $($r.what)") }
        }
        $graphNames = @((Get-PimUpdaterGraphAppRoles).Keys) -join ', '
        try { Grant-PimMiGraph -MiObjectId $o.principalId -SubscriptionId $SubscriptionId -ExpectedTenantId $TenantId -RoleSet Updater | Out-Null; $given.Add("Microsoft Graph: $graphNames") }
        catch { $missing.Add("Microsoft Graph: $graphNames ($(& $why $_))") }
    }
    $o.given = @($given.ToArray()); $o.missing = @($missing.ToArray()); $o.ok = ($missing.Count -eq 0)
    return [pscustomobject]$o
}

function Test-PimUpdaterJobOwnIdentity {
    <# PURE. The created job read back: it signs in as id-pim-updater and carries NO system-assigned identity. { ok; reason }. #>
    param([AllowNull()][object]$Job, [AllowNull()][object]$SignIn)
    if ($null -eq $Job) { return [pscustomobject]@{ ok = $false; reason = 'the job does not read back' } }
    if (-not $SignIn -or "$($SignIn.kind)" -ne 'user' -or "$($SignIn.name)" -ine (Get-PimUpdaterIdentityName)) { return [pscustomobject]@{ ok = $false; reason = "the job does not sign in as $(Get-PimUpdaterIdentityName)" } }
    if ("$($Job.identity.type)" -match '(?i)SystemAssigned') { return [pscustomobject]@{ ok = $false; reason = 'the job carries a system-assigned identity' } }
    return [pscustomobject]@{ ok = $true; reason = "the job signs in as $(Get-PimUpdaterIdentityName), with no system-assigned identity" }
}

function Get-PimUpdaterLeastUserProofSql {
    <# PURE. READ ONLY, one row: the updater's database user by name AND SID, and its roles pim_updater, db_ddladmin, db_owner (0/1). #>
    param([Parameter(Mandatory)][string]$DbUserName, [Parameter(Mandatory)][string]$Sid)
    if ("$DbUserName" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "Get-PimUpdaterLeastUserProofSql: '$DbUserName' is not a safe database user name." }
    if ("$Sid" -notmatch '^0x[0-9A-Fa-f]{32}$') { throw "Get-PimUpdaterLeastUserProofSql: '$Sid' is not a 16-byte SID literal." }
    return ("SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$DbUserName' AND sid = $Sid) THEN 1 ELSE 0 END AS userOk, " +
            "ISNULL(IS_ROLEMEMBER(N'pim_updater', N'$DbUserName'), 0) AS pimUpdater, ISNULL(IS_ROLEMEMBER(N'db_ddladmin', N'$DbUserName'), 0) AS ddlAdmin, ISNULL(IS_ROLEMEMBER(N'db_owner', N'$DbUserName'), 0) AS dbOwner;")
}

function Test-PimUpdaterLeastUserProof {
    <# PURE. Judge that row: { ok; reason }. db_owner is never needed for ok; where it is held (an existing install) it is only said. #>
    param([AllowNull()][object]$Row)
    $n = Get-PimUpdaterIdentityName
    if ($null -eq $Row) { return [pscustomobject]@{ ok = $false; reason = "the database user $n could not be read back" } }
    $miss = @(foreach ($p in @(@('userOk', "the database user $n"), @('pimUpdater', 'the database role pim_updater'), @('ddlAdmin', 'the database role db_ddladmin'))) { if ("$($Row.($p[0]))" -ne '1') { $p[1] } })
    if ($miss.Count) { return [pscustomobject]@{ ok = $false; reason = "missing: $($miss -join ', ')" } }
    return [pscustomobject]@{ ok = $true; reason = "database user $n in pim_updater + db_ddladmin (read back)$(if ("$($Row.dbOwner)" -eq '1') { '; it also holds db_owner, left as it is' })" }
}

function Set-PimUpdaterOwnDatabaseUser {
    <#
      The database user of an updater that signs in as id-pim-updater: pim_updater + db_ddladmin, READ BACK; never db_owner, and one
      that is held is left. THROWS when it cannot be confirmed (the caller names it and fails the step).
        -Route direct  this host reaches SQL: -Read { } the proof row, -Grant { } create + roles, -Model { } the admin run. A user that
                       already reads back is left alone (nothing is granted).
        -Route dbinit  private SQL: -GetJobEnv { } the database job's settings, -RunJob { param($Writes) } writes them, runs the job and
                       waits ('Succeeded' = the job read the user and its roles back itself). A user already in its list is left alone.
      Returns { changed; reason }.
    #>
    param([Parameter(Mandatory)][ValidateSet('direct', 'dbinit')][string]$Route, [Parameter(Mandatory)][string]$ClientId,
          [scriptblock]$Read, [scriptblock]$Grant, [scriptblock]$Model, [scriptblock]$GetJobEnv, [scriptblock]$RunJob, [string]$DbInitJobName = 'the database job')
    $n = Get-PimUpdaterIdentityName
    $roles = @(Get-PimSqlUpdaterLeastRoles)
    if ($Route -eq 'direct') {
        $before = Test-PimUpdaterLeastUserProof -Row (& $Read)
        if ($before.ok) { return [pscustomobject]@{ changed = $false; reason = "$($before.reason) -- kept as it is" } }
        # the access model FIRST (as every other setup path): pim_updater has its grants before the user is in it
        [void](& $Model $n)
        [void](& $Grant $n $roles)
        $after = Test-PimUpdaterLeastUserProof -Row (& $Read)
        if (-not $after.ok) { throw "$($after.reason)" }
        return [pscustomobject]@{ changed = $true; reason = $after.reason }
    }
    $jobEnv = & $GetJobEnv
    $json = if ($jobEnv -and $jobEnv.Contains('PIM_DBINIT_PRINCIPALS')) { "$($jobEnv['PIM_DBINIT_PRINCIPALS'])" } else { '' }
    $listed = $null
    if ($json.Trim()) { $listed = @(($json | ConvertFrom-Json) | ForEach-Object { $_ } | Where-Object { $_ -and "$($_.name)" -ieq $n -and "$($_.appId)" -ieq $ClientId }) | Select-Object -First 1 }
    # an entry that is there keeps ITS roles (an existing install's may name db_owner): only a missing one is added. The job runs
    # either way -- an earlier run may have stopped before it made the user -- and it only ever adds
    $wantRoles = if ($listed -and @($listed.roles).Count) { @($listed.roles) } else { $roles }
    $m = Merge-PimDbInitPrincipals -Json $json -Name $n -AppId $ClientId -Roles $wantRoles
    $access = ConvertTo-Json -Compress -InputObject ([ordered]@{ mode = 'setup'; updaterUserName = $n; updaterAppId = $ClientId; updaterDbOwner = $false })
    $st = "$(& $RunJob ([ordered]@{ PIM_DBINIT_PRINCIPALS = $m.json; PIM_DBINIT_SQL_ACCESS = $access }))"
    if ($st -ne 'Succeeded') { throw "missing: the database user $n with $($roles -join ' + ') -- $DbInitJobName ended '$st'" }
    return [pscustomobject]@{ changed = [bool]$m.changed; reason = "database user $n in $($wantRoles -join ' + ') (read back by $DbInitJobName)" }
}

function Get-PimUpdaterRightsAnnounceLines {
    <#
      PURE. What a run says BEFORE it gives anything (and what -WhatIf says): every right the update identity gets, one line each.
      -New: a new updater job (all rights); without it only the Key Vault right is checked and repaired. -KeyVaultName '' = PIM's own
      vault is not known by name, so no vault right is given.
    #>
    param([switch]$New, [object[]]$AzureRows = @(), [string[]]$GraphNames = @(), [AllowEmptyString()][string]$KeyVaultName = '')
    $l = New-Object System.Collections.Generic.List[string]
    if ($New) {
        foreach ($r in @($AzureRows)) { $l.Add("Azure: $($r.role) on $($r.what)") }
        if (@($GraphNames).Count) { $l.Add("Microsoft Graph: $(@($GraphNames) -join ', ')") }
    }
    $l.Add($(if ("$KeyVaultName".Trim()) { "Azure: Key Vault Secrets Officer on PIM Manager's own Key Vault $KeyVaultName only, when it is there" } else { 'Azure: no Key Vault right -- the name of PIM Manager''s own Key Vault is not known (-KeyVaultName)' }))
    if ($New) { $l.Add("Database: $(@(Get-PimSqlUpdaterLeastRoles) -join ' + ') in the PIM database, not database owner") }
    return @($l.ToArray())
}

function Invoke-PimNewUpdaterVaultRight {
    <#
      Key Vault Secrets Officer on PIM's own vault for the updater's own identity: a new updater (the managing-tenant build, where the
      vault is already there) and a re-run that repairs it, started by the person running setup -- the updater itself never gives a
      right. The guided install makes its vault after this step and gives the right there (_PimInstallKeyVault.ps1).
      ONLY on the vault with EXACTLY -KeyVaultName (Get-PimSkvOwnVaultName), never "the one vault of the resource group", which can be
      the customer's own. The grant and its read-back are Invoke-PimInstallUpdaterVaultRight's. Returns { state = given | later |
      undecided | missing; text }: later = that vault is not there; undecided = its name is not known, it uses access policies, or it
      does not carry PIM's own mark (then nothing is written on it).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Location, [Parameter(Mandatory)][string]$SolutionRoot,
          [AllowEmptyString()][string]$KeyVaultName = '', [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    if (-not "$KeyVaultName".Trim()) { return [pscustomobject]@{ state = 'undecided'; text = 'Key Vault Secrets Officer was not given: the name of PIM''s own Key Vault is not known -- run it again with -KeyVaultName' } }
    try {
        if (-not (Get-Command Get-PimSkvVaultChoice -ErrorAction SilentlyContinue)) { . (Join-Path $SolutionRoot 'engine\_shared\PIM-SecretsToKeyVault.ps1') }
        if (-not (Get-Command Invoke-PimInstallUpdaterVaultRight -ErrorAction SilentlyContinue)) { . (Join-Path $SolutionRoot 'tools\setup\_PimInstallKeyVault.ps1') }
        $vaults = @(Invoke-PimSetupArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults" -ApiVersion '2023-07-01' -All | Where-Object { $_ })
        if (-not @($vaults | Where-Object { "$($_.name)" -ieq "$KeyVaultName".Trim() }).Count) { return [pscustomobject]@{ state = 'later'; text = "PIM's own Key Vault $("$KeyVaultName".Trim()) is not here yet -- the step that makes it gives the right on it; no other vault is used" } }
        $pick = Get-PimSkvVaultChoice -Vaults $vaults -VaultName "$KeyVaultName".Trim()
        if (-not $pick.ok) { return [pscustomobject]@{ state = 'undecided'; text = "Key Vault Secrets Officer was not given: $($pick.reason)" } }
        $io = @{ Arm = { param($Method, $Path, $Body, $ApiVersion) if ($Method -eq 'GET') { Invoke-PimSetupArm -Path $Path -ApiVersion $ApiVersion -NotFoundOk } else { Invoke-PimSetupArm -Method $Method -Path $Path -Body $Body -ApiVersion $ApiVersion } } }
        $r = Invoke-PimInstallUpdaterVaultRight -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Location $Location -KeyVaultName $pick.name -SolutionRoot $SolutionRoot -Io $io -Sleep $Sleep
        if ($r.notOwn) { return [pscustomobject]@{ state = 'undecided'; text = "Key Vault Secrets Officer was not given: $($r.reason)" } }
        if ($r.ok) { return [pscustomobject]@{ state = 'given'; text = "Key Vault Secrets Officer on the Key Vault $($pick.name) only"; identity = "$($r.identity)" } }
        return [pscustomobject]@{ state = 'missing'; text = "Key Vault Secrets Officer on the Key Vault $($pick.name) ($($r.reason))" }
    } catch { return [pscustomobject]@{ state = 'missing'; text = "Key Vault Secrets Officer on PIM's own Key Vault ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}
