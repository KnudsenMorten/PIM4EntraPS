<#
  PIM 100.121 (owner 2026-10-13, decision 10) -- THE SETTINGS THE CODE READ AND THE SETTINGS MENU DID NOT SHOW.
  Dot-sourced by Open-PimManager.ps1 (one line) and served by one route block. Functions only: nothing runs at load.

  THREE THINGS LIVE HERE.

  1. THE FEATURE SETTINGS (GET / PUT /api/settings/feature-settings). The names of engine/_shared/PIM-FeatureSettings.ps1
     that are marked inMenu: each with its default and its allowed range. A SuperAdmin changes one value at a time; the
     value is checked on the SERVER against the range, written to the store setting the code reads (JSON), mirrored into
     the running Manager (Update-PimManagerSettingMirror), read back and audited. "Back to the default" writes JSON null,
     which every reader takes as "not set". With nothing stored every name behaves as it did before this file existed.

  2. AUTOMATIC OFFBOARDING (GET / PUT /api/settings/auto-offboarding) -- pim.Settings 'EnableAutomaticOffboarding', the
     setting the engine's own Test-PimAutoOffboardingEnabled reads. Not set = on in a test tenant, off in a production
     tenant (unchanged).

  3. THE REMOVAL MODE OF THE DAILY RECONCILE (GET / PUT /api/settings/reconcile-removal) -- pim.Settings
     'ReconcileRemovalMode', read by the engine's own Get-PimReconcileRemovalMode. Not set = enforce (unchanged).

  4. THE WEB APP 24x7 OR ON DEMAND (GET / PUT /api/settings/webapp-alwayson; WEBAPP-ONDEMAND-1 point 2) -- pim.Settings
     'WebAppAlwaysOn'. Stored only: the UPDATER applies it (WEBAPP-ALWAYSON-APPLY-1); not set = on demand.

  2 and 3 are PROTECTION SWITCHES: a SuperAdmin only (an Admin is refused with the reason, on the server), every change
  needs the confirmation that says what switching does, and every change is audited. Nothing here changes what the engine
  removes while nobody changes the setting: this file never writes on a read, never writes a blank value to the removal
  mode, and writes the word enforce only on a SuperAdmin's confirmed request. DATA-PIM-002: no switch or setting here is
  read from an environment -- neither PIM Manager's nor the engine job's.

  5. THE PROTECTION SETTINGS (GET / PUT /api/settings/protection; DATA-IN-SQL-1, DATA-PIM-003 / 004) -- the governed settings
     of engine/_shared/PIM-GovernedSettings.ps1 (pim.Setting, written only by pim.usp_SettingSet, audited there). SuperAdmin
     only; a change that weakens a control needs the confirmation and raises a safety alert. Never read from the environment.

  NOT HERE: guard limits (the Guards page), hybrid Active Directory naming, and every platform /
  hosting value (owner 2026-10-13: Settings carries features and configuration only).

  What PIM Manager cannot know is SAID, not guessed. Literals come from functions (a $script: variable is $null in a child scope behind a load
  guard). ASCII only. Windows PowerShell 5.1 and pwsh 7.
#>

# ONE load statement (nothing else runs at load): the feature-settings reader, for 5. the governed settings, and for 4. (WEBAPP-ONDEMAND-1 point 2) the
# 24x7 / on-demand libraries -- each only when it is not loaded yet. The Manager stores the choice; the UPDATER applies it.
foreach ($__pimSetLib in @(@('Get-PimFeatureSetting', 'PIM-FeatureSettings.ps1'), @('Get-PimGovernedSettingState', 'PIM-GovernedSettings.ps1'), @('Get-PimWebAppSizingSettingName', 'PIM-WebAppSizing.ps1'), @('Get-PimWebAppAlwaysOnState', 'PIM-WebAppAlwaysOn.ps1'))) {
    if (-not (Get-Command $__pimSetLib[0] -ErrorAction SilentlyContinue)) {
        $__pimSetPath = Join-Path (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine') (Join-Path '_shared' $__pimSetLib[1])
        if (Test-Path -LiteralPath $__pimSetPath) { . $__pimSetPath }
    }
}

# ---- shared small helpers ---------------------------------------------------------------------------------------------
function Get-PimManagerSettingsBodyValue {
    <# PURE. One property of a request body (a dictionary or the object Read-RequestJson hands over); $null when absent. #>
    param([AllowNull()][object]$Body, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Body) { return $null }
    if ($Body -is [System.Collections.IDictionary]) { if ($Body.Contains($Name)) { return $Body[$Name] }; return $null }
    $p = $Body.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}
function Test-PimManagerSettingsBodyHas {
    <# PURE. Does the request body carry the property at all (also when its value is null)? #>
    param([AllowNull()][object]$Body, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Body) { return $false }
    if ($Body -is [System.Collections.IDictionary]) { return [bool]$Body.Contains($Name) }
    return [bool]$Body.PSObject.Properties[$Name]
}
function ConvertFrom-PimManagerSettingsRaw {
    <# PURE. The stored text of a pim.Settings row -> @{ exists; blank; value }. exists = a row is there; blank = the row holds null / "" / nothing. #>
    param([AllowNull()][object]$Raw)
    if ($null -eq $Raw) { return [pscustomobject]@{ exists = $false; blank = $true; value = $null } }
    $t = "$Raw"
    if (-not $t.Trim()) { return [pscustomobject]@{ exists = $true; blank = $true; value = $null } }
    $v = $null
    try { $v = $t | ConvertFrom-Json } catch { $v = $t }
    $isBlank = ($null -eq $v) -or (($v -is [string]) -and -not $v.Trim())
    return [pscustomobject]@{ exists = $true; blank = [bool]$isBlank; value = $v }
}
function Read-PimManagerSettingsRaw {
    <# The stored text of one setting, or $null when there is no row. THROWS when the store cannot be read. -ReadSetting { param($name) } is the test seam. #>
    param([Parameter(Mandatory)][string]$Name, [scriptblock]$ReadSetting)
    if ($ReadSetting) { return (& $ReadSetting $Name) }
    return (Get-PimSqlSettingRaw -ConnectionString (Get-PimManagerSettingCs) -Name $Name)
}
function Write-PimManagerSettingsJson {
    <# Writes the exact JSON text to the store setting and refreshes the running Manager's copy. THROWS on a store error. -WriteSetting { param($name, $json) } is the test seam. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Json, [AllowNull()][object]$MirrorValue, [scriptblock]$WriteSetting)
    if ($WriteSetting) { & $WriteSetting $Name $Json; return }
    Set-PimSqlSetting -ConnectionString (Get-PimManagerSettingCs) -Name $Name -ValueJson $Json
    if (Get-Command Update-PimManagerSettingMirror -ErrorAction SilentlyContinue) { Update-PimManagerSettingMirror -Name $Name -Value $MirrorValue }
}
function Test-PimManagerSettingsHosted {
    <# Is the engine another process whose environment this one cannot read? -Hosted overrides (tests). #>
    param([Nullable[bool]]$Hosted = $null)
    if ($null -ne $Hosted) { return [bool]$Hosted }
    return [bool]$script:PimHosted
}
function Get-PimManagerSettingsTenantClass {
    <# 'test' | 'production' | 'unknown', read by the function the engine uses (Resolve-PimEnvironmentClass). -TenantClass overrides (tests). #>
    param([string]$TenantClass)
    $cls = "$TenantClass".Trim().ToLowerInvariant()
    if (-not $cls) {
        $cls = 'unknown'
        Sync-PimManagerGovernedSettings   # DATA-PIM-003: the test-tenant list is read from the store (15 s cache)
        if (Get-Command Resolve-PimEnvironmentClass -ErrorAction SilentlyContinue) {
            try { $cls = if ((Resolve-PimEnvironmentClass) -eq 'test') { 'test' } else { 'production' } } catch { $cls = 'unknown' }
        }
    }
    if ($cls -eq 'protected') { $cls = 'production' }
    return $cls
}

# =======================================================================================================================
# 1. THE FEATURE SETTINGS
# =======================================================================================================================
function Get-PimManagerFeatureSettingTexts {
    <#
      PURE. What the Settings cards say per feature setting: the card it sits on, its label, one line of help, and WHERE it
      is read ('manager' = this process; 'engine' = the engine / scheduler at its next run). The long explanation is the
      More info panel (settings-catalog.json).
    #>
    [ordered]@{
        ApprovalRequestTtlHours   = @{ label = 'An approval request expires after'; help = 'A request nobody decided in this time is closed as expired and can no longer be approved.'; readIn = 'manager' }
        BreakGlassChangeTtlHours  = @{ label = 'A change to the emergency access list waits for approval for at most'; help = 'Used only when a second person must approve. After this time the request expires and must be raised again.'; readIn = 'manager' }
        OwnerExtendMaxDays        = @{ label = 'Longest extension a department owner may give'; help = 'A department owner cannot move an end date further into the future than this many days from today.'; readIn = 'manager' }
        RequireGroupOwners        = @{ label = 'Refuse to create a group that has no owner'; help = 'Off: the group is created and the missing owner is reported as a warning on every run.'; readIn = 'engine' }
        AccessPackagesEnabled     = @{ label = 'Access packages'; help = 'On: the access packages you create under Access > Access packages are built in Entra ID Governance. Off: nothing is built, and the members of every package group are handed back to the engine.'; readIn = 'engine' }
        StaleGroupDays            = @{ label = 'Report a group as unused when nobody activated it for'; help = 'Shown as a note by the validation; nothing is removed.'; readIn = 'manager' }
        RequiredAuthMethods       = @{ label = 'Sign-in methods an admin account must have (at least one of them)'; help = 'An admin with none of these is reported as a warning by the validation.'; readIn = 'manager' }
        TapCreateLeadHours        = @{ label = 'Issue a Temporary Access Pass this long before its start time'; help = 'A pass that starts later than this is issued by a later run.'; readIn = 'engine' }
        TapReissueUntilOnboarded  = @{ label = 'Issue a new Temporary Access Pass every time the last one ran out'; help = 'Off: a pass is issued once; a new one is sent with Reset TAP.'; readIn = 'engine' }
        AdminMailboxForwarding    = @{ label = 'Manage mail forwarding on the mailboxes of admin accounts'; help = 'On: an admin row that asks for forwarding gets it, and forwarding found on a row that does not ask for it is cleared. Needs the Exchange Online permission for the engine.'; readIn = 'engine' }
        DiscoveryNotifyRecipients = @{ label = 'Send a mail about newly discovered resources to'; help = 'One or more addresses, separated by a semicolon. Empty: no mail.'; readIn = 'engine' }
        IntakeEnabled             = @{ label = 'Read access requests from the ServiceNow drop store'; help = 'Requests become proposals in Pending changes; nothing is applied without a commit.'; readIn = 'engine' }
    }
}
function Get-PimManagerOwnerExtendMaxDays {
    <#
      REVIEW FIXES 2026-10-13. The stored OwnerExtendMaxDays as the Manager may use it (-Stored = what
      Get-PimManagerSettingObject handed over). A whole number inside the range Settings offers (the catalog's readMin to
      readMax, 1 to 3650) = that number. Nothing stored, not a number, or OUTSIDE the range = 0, which every caller reads
      as "the default" (365 days) -- a stored 100000 used to be honoured (an owner could extend 273 years ahead). One
      warning per process for a value that is set but not usable. Never throws; the catalog not loaded = 0.
    #>
    param([AllowNull()][object]$Stored)
    try {
        if ("$Stored" -notmatch '^\d+$') { return 0 }   # the reading the three call sites always had: digits only
        $d = Get-PimFeatureSettingDefinition -Name 'OwnerExtendMaxDays'
        if ($null -eq $d) { return 0 }
        $c = ConvertTo-PimFeatureSettingStoredValue -Definition $d -Value "$Stored"
        if ($c.set -and $c.valid) { return [int]$c.value }
        if (-not ($global:PIM_FeatureSettingWarned -is [hashtable])) { $global:PIM_FeatureSettingWarned = @{} }
        if (-not $global:PIM_FeatureSettingWarned.ContainsKey('OwnerExtendMaxDays')) {
            $global:PIM_FeatureSettingWarned['OwnerExtendMaxDays'] = $true
            Write-Warning ("[settings] 'OwnerExtendMaxDays' is set but not usable ({0}) -- the default applies." -f $c.error)
        }
        return 0
    } catch { return 0 }
}
function Get-PimManagerFeatureSettingGroups {
    <# PURE. The cards, in page order: key, title, the Settings category, the place the page shows. #>
    @(
        [ordered]@{ key = 'approvals'; title = 'Approval and request limits'; category = 'approvals';  place = 'Settings > Approvals & policy > Approval and request limits' }
        [ordered]@{ key = 'groups';    title = 'Groups';                      category = 'approvals';  place = 'Settings > Approvals & policy > Groups' }
        [ordered]@{ key = 'accounts';  title = 'Admin accounts';              category = 'automation'; place = 'Settings > Automation > Admin accounts' }
        [ordered]@{ key = 'discovery'; title = 'Discovery and intake';        category = 'automation'; place = 'Settings > Automation > Discovery and intake' }
    )
}
function ConvertTo-PimManagerFeatureSettingJson {
    <# PURE. A checked value -> the exact JSON text stored (a list is always a JSON array, also with one entry). #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Value)
    switch ("$($Definition.type)") {
        'bool' { if ([bool]$Value) { return 'true' } else { return 'false' } }
        'int'  { return ([int]$Value).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'list' { return ('[' + (@(@($Value) | ForEach-Object { ConvertTo-Json -InputObject "$_" -Compress }) -join ',') + ']') }
        default { return (ConvertTo-Json -InputObject "$Value" -Compress) }
    }
}
function Get-PimManagerFeatureSettingItem {
    <#
      One feature setting as the page shows it:
        stored     'set' | 'unset' | 'invalid' (a row is there but its value is not usable: the default applies) |
                   'unknown' (the store could not be read)
        value      the stored value when usable, else the default -- what the store gives a reader
        inEffect   what THIS process reads right now (value + source), for a setting the Manager itself reads
        note       what the page must say besides the value (another source wins; the engine reads it at its next run)
    #>
    param([Parameter(Mandatory)][object]$Definition, [scriptblock]$ReadSetting, [Nullable[bool]]$Hosted = $null)
    $d = $Definition
    $name = "$($d.name)"
    $texts = (Get-PimManagerFeatureSettingTexts)[$name]
    $readIn = if ($texts) { "$($texts.readIn)" } else { 'engine' }
    $stored = 'unknown'; $err = ''; $val = $d.default
    try {
        $raw = ConvertFrom-PimManagerSettingsRaw -Raw (Read-PimManagerSettingsRaw -Name $name -ReadSetting $ReadSetting)
        if (-not $raw.exists -or $raw.blank) { $stored = 'unset' }
        else {
            $c = ConvertTo-PimFeatureSettingStoredValue -Definition $d -Value $raw.value   # the engine's own reading of a STORED value (review fixes 2026-10-13)
            if (-not $c.set) { $stored = 'unset' }
            elseif ($c.valid) { $stored = 'set'; $val = $c.value }
            else { $stored = 'invalid'; $err = "$($c.error)" }
        }
    } catch { $stored = 'unknown'; $err = "$($_.Exception.Message)" }
    $note = ''
    $eff = $null
    if ($readIn -eq 'manager' -and "$($d.readBy)" -eq 'reader') {
        try {
            $s = Get-PimFeatureSettingState -Name $name
            $eff = [ordered]@{ value = $s.value; source = "$($s.source)" }
            # DATA-PIM-002: no environment is read; only a value set inside this process (a test, a launcher) can win
            if ("$($s.source)" -eq 'process') { $note = 'A value set inside this PIM Manager process is in effect and wins over this setting.' }
        } catch { $eff = $null }
    } elseif ($readIn -eq 'engine') {
        # DATA-PIM-002: the engine reads this setting from the store only -- no value on the engine job can win over it
        $note = 'The engine reads this at its next run.'
    }
    if ($stored -eq 'invalid') { $note = ("The stored value is not usable ($err), so the default applies. " + $note).Trim() }
    if ($stored -eq 'unknown') { $note = "The setting could not be read: $err" }
    $isList = ("$($d.type)" -eq 'list')
    return [ordered]@{
        name = $name; type = "$($d.type)"; group = "$($d.group)"; unit = "$($d.unit)"; format = "$($d.format)"
        label = $(if ($texts) { "$($texts.label)" } else { $name }); help = $(if ($texts) { "$($texts.help)" } else { '' }); readIn = $readIn
        default = $(if ($isList) { , @($d.default) } else { $d.default }); min = $d.min; max = $d.max; maxItems = $d.maxItems
        stored = $stored; storedError = $err
        value = $(if ($isList) { , @($val) } else { $val })
        isDefault = [bool]($stored -ne 'set')
        inEffect = $eff; note = $note
    }
}
function Get-PimManagerFeatureSettingsState {
    <# GET /api/settings/feature-settings: the cards and every feature setting shown in Settings. Reads only. #>
    param([scriptblock]$ReadSetting, [Nullable[bool]]$Hosted = $null)
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($d in @(Get-PimFeatureSettingCatalog)) {
        if (-not $d.inMenu) { continue }
        $items.Add((Get-PimManagerFeatureSettingItem -Definition $d -ReadSetting $ReadSetting -Hosted $Hosted))
    }
    return [ordered]@{ groups = @(Get-PimManagerFeatureSettingGroups); settings = @($items.ToArray()) }
}
function Invoke-PimManagerFeatureSettingChange {
    <#
      PUT /api/settings/feature-settings { name, value }  or  { name, reset: true }. Returns @{ status; body }.
      SuperAdmin only (403, said before anything is read). The name must be a feature setting shown in Settings (400: a
      platform value, a guard limit or any other name is refused -- this route can write nothing else). The value must be
      of the setting's type and inside its range (400 with the reason; nothing is saved). reset writes "not set": the
      default applies again. Written as JSON, read back, audited ('settings.feature-setting', before / after).
    #>
    param([AllowNull()][object]$Body, [scriptblock]$ReadSetting, [scriptblock]$WriteSetting, [Nullable[bool]]$Hosted = $null)
    if (-not (Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin')) {
        return @{ status = 403; body = [ordered]@{ ok = $false; error = 'SuperAdmin role required to change a setting. Nothing was saved.' } }
    }
    $name = "$(Get-PimManagerSettingsBodyValue -Body $Body -Name 'name')".Trim()
    $d = if ($name) { Get-PimFeatureSettingDefinition -Name $name } else { $null }
    if ($null -eq $d -or -not $d.inMenu) {
        return @{ status = 400; body = [ordered]@{ ok = $false; error = "'$name' is not a setting that can be changed here. Nothing was saved." } }
    }
    $name = "$($d.name)"
    $reset = ((Get-PimManagerSettingsBodyValue -Body $Body -Name 'reset') -is [bool]) -and [bool](Get-PimManagerSettingsBodyValue -Body $Body -Name 'reset')
    $json = 'null'; $typed = $null
    if (-not $reset) {
        if (-not (Test-PimManagerSettingsBodyHas -Body $Body -Name 'value')) {
            return @{ status = 400; body = [ordered]@{ ok = $false; error = 'value is required (or reset: true to go back to the default). Nothing was saved.' } }
        }
        $v = Get-PimManagerSettingsBodyValue -Body $Body -Name 'value'
        $c = ConvertTo-PimFeatureSettingValue -Definition $d -Value $v -ForWrite
        # SETTINGS-PAGE-1 (2): the refusal names its field (errors.<name>), so the page puts the reason under that setting
        if (-not $c.valid) { return @{ status = 400; body = [ordered]@{ ok = $false; error = "$name`: $($c.error). Nothing was saved."; errors = [ordered]@{ $name = "$($c.error). Nothing was saved." } } } }
        if (-not $c.set) { $reset = $true }   # an empty list / empty text IS "not set": the default applies
        else { $typed = $c.value; $json = ConvertTo-PimManagerFeatureSettingJson -Definition $d -Value $c.value }
    }
    $before = Get-PimManagerFeatureSettingItem -Definition $d -ReadSetting $ReadSetting -Hosted $Hosted
    if ("$($before.stored)" -eq 'unknown') {
        return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting could not be read, so it was NOT changed: $($before.storedError)" } }
    }
    try { Write-PimManagerSettingsJson -Name $name -Json $json -MirrorValue $typed -WriteSetting $WriteSetting }
    catch { return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was NOT saved: $($_.Exception.Message)" } } }
    $after = Get-PimManagerFeatureSettingItem -Definition $d -ReadSetting $ReadSetting -Hosted $Hosted
    $want = if ($reset) { 'unset' } else { 'set' }
    $same = ("$($after.stored)" -eq $want)
    if ($same -and -not $reset) { $same = ((ConvertTo-PimManagerFeatureSettingJson -Definition $d -Value $after.value) -ceq $json) }
    if (-not $same) {
        return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was written but does not read back as saved. Treat it as NOT saved." } }
    }
    Write-PimManagerAuditEvent -Action 'settings.feature-setting' -Target $name `
        -Before ([ordered]@{ stored = "$($before.stored)"; value = $before.value }) `
        -After ([ordered]@{ stored = "$($after.stored)"; value = $after.value }) -Result 'ok'
    $note = if ($reset) { 'Back to the default.' } else { 'Saved.' }
    if ("$($after.note)") { $note += " $($after.note)" }
    return @{ status = 200; body = [ordered]@{ ok = $true; name = $name; note = $note; setting = $after } }
}

# =======================================================================================================================
# 2. AUTOMATIC OFFBOARDING (a protection switch)
# =======================================================================================================================
function Get-PimManagerAutoOffboardingSettingName { 'EnableAutomaticOffboarding' }
function Get-PimManagerAutoOffboardingEnvName     { 'PIM_EnableAutomaticOffboarding' }
function Get-PimManagerAutoOffboardingJobId       { 'admin-offboarding' }
function Get-PimManagerAutoOffboardingPlace       { 'Settings > Approvals & policy > Automatic offboarding' }
# DATA-PIM-002 (framework DATA-IN-SQL-1, 2026-12-22): Get-PimManagerEngineJobOverrideNote is GONE with what it described -- a
# value set directly on the engine job no longer overrides anything (the engine reads these switches from the store only).
function ConvertTo-PimManagerSwitchFlag {
    <# PURE. One value -> $true / $false / $null (not set), in the engine's own vocabulary when it is loaded (Test-PimExplicitFlagValue). #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    if ("$Value".Trim() -eq '') { return $null }
    if (Get-Command Test-PimExplicitFlagValue -ErrorAction SilentlyContinue) { return (Test-PimExplicitFlagValue -Value $Value) }
    return ("$Value".Trim().ToLowerInvariant() -in @('1', 'true', 'yes', 'y', 'on', 'enable', 'enabled'))
}
function Get-PimManagerAutoOffboardingConfirmText {
    <# PURE. What a SuperAdmin agrees to, per direction. #>
    param([Parameter(Mandatory)][bool]$Enable)
    $job = Get-PimManagerAutoOffboardingJobId
    if ($Enable) {
        return ("Switch automatic offboarding ON? From its next run (the job '$job') the engine acts, without asking again, on every admin account whose offboard date has passed, " +
                "that is marked Retire, or whose status is Revoked: it disables the account, signs it out everywhere, REMOVES its group memberships and eligibilities, and sends the offboarding notice. " +
                "The account itself is never deleted. The account-disable guard still applies and cannot be switched off here. Switching this off again later does not put removed access back.")
    }
    return ("Switch automatic offboarding OFF? The job '$job' will then do nothing for an admin account whose offboard date has passed, that is marked Retire, or whose status is Revoked: " +
            "the group memberships and eligibilities such an account holds STAY until this is switched on again or somebody removes them by hand.")
}
function Get-PimManagerAutoOffboardingState {
    <#
      Everything the card shows:
        stored      'on' | 'off' | 'unset' | 'unknown' (the store could not be read)
        tenantClass 'test' | 'production' | 'unknown'
        env         @{ known; set; value }   kept for callers: never set (DATA-PIM-002: no environment is read)
        effective   'on' | 'off' | 'unknown', source 'setting' | 'default' | 'unknown', text (one line)
      The engine's order is this setting, then the default of the kind of tenant (Test-PimAutoOffboardingEnabled); its
      environment is NOT read (DATA-PIM-002). Seams: -ReadSetting { param($name) }, -TenantClass. -Hosted, -EnvValue and
      -NoEnvRead are accepted for old callers and change nothing.
    #>
    param([scriptblock]$ReadSetting, [string]$TenantClass, [Nullable[bool]]$Hosted = $null, [AllowNull()][object]$EnvValue = $null, [switch]$NoEnvRead)
    $name = Get-PimManagerAutoOffboardingSettingName; $envName = Get-PimManagerAutoOffboardingEnvName
    $stored = 'unknown'; $storedErr = ''
    try {
        $raw = ConvertFrom-PimManagerSettingsRaw -Raw (Read-PimManagerSettingsRaw -Name $name -ReadSetting $ReadSetting)
        $f = if ($raw.exists -and -not $raw.blank) { ConvertTo-PimManagerSwitchFlag -Value $raw.value } else { $null }
        $stored = if ($null -eq $f) { 'unset' } elseif ($f) { 'on' } else { 'off' }
    } catch { $stored = 'unknown'; $storedErr = "$($_.Exception.Message)" }
    $cls = Get-PimManagerSettingsTenantClass -TenantClass $TenantClass
    $eff = 'unknown'; $src = 'unknown'; $text = ''
    if ($stored -eq 'unknown') {
        $text = "not known -- the setting could not be read: $storedErr"
    } elseif ($stored -in @('on', 'off')) {
        $eff = $stored; $src = 'setting'; $text = "$stored (set here)"
    } elseif ($cls -eq 'test') {
        $eff = 'on'; $src = 'default'; $text = 'on -- not set; this is a test tenant'
    } elseif ($cls -eq 'production') {
        $eff = 'off'; $src = 'default'; $text = 'off -- not set; this is a production tenant'
    } else {
        $text = 'not known -- not set, and whether this is a test or a production tenant could not be read'
    }
    return [ordered]@{
        setting = $name; envName = $envName; place = (Get-PimManagerAutoOffboardingPlace); job = (Get-PimManagerAutoOffboardingJobId)
        stored = $stored; storedError = $storedErr; tenantClass = $cls
        env = [ordered]@{ known = $true; set = $false; value = '' }   # DATA-PIM-002: no environment is read
        effective = $eff; source = $src; text = $text; envNote = ''
        confirmOn = (Get-PimManagerAutoOffboardingConfirmText -Enable $true); confirmOff = (Get-PimManagerAutoOffboardingConfirmText -Enable $false)
    }
}
function Invoke-PimManagerAutoOffboardingChange {
    <#
      PUT /api/settings/auto-offboarding { enabled: true|false, confirm: true }. Returns @{ status; body }.
      SuperAdmin only (403, before anything is read). enabled must be a real JSON boolean (400: the text "false" would read
      as true). EVERY change needs confirm = true (409 with the sentence that says what switching does, per direction).
      Written as JSON true / false to the setting the engine reads, read back, audited ('settings.auto-offboarding').
    #>
    param([AllowNull()][object]$Body, [scriptblock]$ReadSetting, [scriptblock]$WriteSetting, [string]$TenantClass, [Nullable[bool]]$Hosted = $null, [switch]$NoEnvRead)
    $name = Get-PimManagerAutoOffboardingSettingName
    if (-not (Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin')) {
        return @{ status = 403; body = [ordered]@{ ok = $false; error = 'SuperAdmin role required to switch automatic offboarding on or off. Nothing was saved.' } }
    }
    $en = Get-PimManagerSettingsBodyValue -Body $Body -Name 'enabled'
    if (-not ($en -is [bool])) { return @{ status = 400; body = [ordered]@{ ok = $false; error = 'enabled (true / false, a JSON boolean) is required. Nothing was saved.' } } }
    $sp = @{ ReadSetting = $ReadSetting; TenantClass = $TenantClass; Hosted = $Hosted; NoEnvRead = [bool]$NoEnvRead }
    $before = Get-PimManagerAutoOffboardingState @sp
    if ("$($before.stored)" -eq 'unknown') {
        return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting could not be read, so it was NOT changed: $($before.storedError)" } }
    }
    $cf = Get-PimManagerSettingsBodyValue -Body $Body -Name 'confirm'
    if (-not (($cf -is [bool]) -and [bool]$cf)) {
        return @{ status = 409; body = [ordered]@{ ok = $false; needsConfirm = $true; enabled = [bool]$en
            confirmText = (Get-PimManagerAutoOffboardingConfirmText -Enable ([bool]$en))
            error = 'Switching automatic offboarding needs your confirmation. Nothing was saved.' } }
    }
    $json = if ($en) { 'true' } else { 'false' }
    try { Write-PimManagerSettingsJson -Name $name -Json $json -MirrorValue ([bool]$en) -WriteSetting $WriteSetting }
    catch { return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was NOT saved: $($_.Exception.Message)" } } }
    $after = Get-PimManagerAutoOffboardingState @sp
    $want = if ($en) { 'on' } else { 'off' }
    if ("$($after.stored)" -ne $want) {
        return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was written but reads back as '$($after.stored)', not '$want'. Treat it as NOT saved." } }
    }
    Write-PimManagerAuditEvent -Action 'settings.auto-offboarding' -Target $name `
        -Before ([ordered]@{ stored = "$($before.stored)"; effective = "$($before.effective)" }) `
        -After ([ordered]@{ stored = "$($after.stored)"; effective = "$($after.effective)" }) -Result 'ok'
    $note = if ($en) { "Automatic offboarding is ON: the job '$(Get-PimManagerAutoOffboardingJobId)' acts on offboarded admin accounts from its next run." }
            else { 'Automatic offboarding is OFF: an offboarded admin account keeps its memberships and eligibilities until this is switched on.' }
    return @{ status = 200; body = [ordered]@{ ok = $true; enabled = [bool]$en; note = $note; state = $after } }
}

# =======================================================================================================================
# 3. THE REMOVAL MODE OF THE DAILY RECONCILE (a protection switch)
# =======================================================================================================================
function Get-PimManagerReconcileRemovalSettingName { 'ReconcileRemovalMode' }
function Get-PimManagerReconcileRemovalEnvName     { 'PIM_ReconcileRemovalMode' }
function Get-PimManagerReconcileRemovalJobId       { 'full-reconcile' }
function Get-PimManagerReconcileRemovalPlace       { 'Settings > Approvals & policy > Remove access when its definition is deleted' }
function ConvertTo-PimManagerReconcileMode {
    <# PURE. A stored / environment word -> the mode the ENGINE takes from it (its own ConvertTo-PimReconcileRemovalMode when loaded): blank or the word that enforces = 'enforce'; ANY other word = 'report'. #>
    param([AllowNull()][object]$Value)
    if (Get-Command ConvertTo-PimReconcileRemovalMode -ErrorAction SilentlyContinue) { return "$(ConvertTo-PimReconcileRemovalMode -Value $Value)" }
    $s = "$Value".Trim().ToLowerInvariant()
    if (-not $s -or $s -eq 'enforce') { return 'enforce' }
    return 'report'
}
function Get-PimManagerReconcileRemovalLastReport {
    <# The last daily run's own count: @{ known; wouldRemove; mode; atUtc; error }. known = $false when no report could be read -- never a count of 0. -ReadReport { } is the test seam. #>
    param([scriptblock]$ReadReport)
    try {
        $rep = if ($ReadReport) { & $ReadReport } else { Get-PimReconcileRemovalReport -ConnectionString (Get-PimManagerSettingCs) }
        if ($rep -is [string]) { $rep = $rep | ConvertFrom-Json }
        if ($null -eq $rep) { return [ordered]@{ known = $false; wouldRemove = 0; mode = ''; atUtc = ''; error = 'no daily run has reported yet' } }
        $get = { param($n) if ($rep -is [System.Collections.IDictionary]) { $rep[$n] } elseif ($rep.PSObject.Properties[$n]) { $rep.PSObject.Properties[$n].Value } else { $null } }
        $n = 0
        if (-not [int]::TryParse("$(& $get 'wouldRemove')".Trim(), [ref]$n)) { return [ordered]@{ known = $false; wouldRemove = 0; mode = ''; atUtc = ''; error = 'the last report carries no count' } }
        $when = & $get 'generatedUtc'
        if ($when -is [datetime]) { $when = $when.ToUniversalTime().ToString('o') }
        return [ordered]@{ known = $true; wouldRemove = [int]$n; mode = "$(& $get 'mode')"; atUtc = "$when"; error = '' }
    } catch {
        return [ordered]@{ known = $false; wouldRemove = 0; mode = ''; atUtc = ''; error = "$($_.Exception.Message)" }
    }
}
function Get-PimManagerReconcileRemovalConfirmText {
    <# PURE. What a SuperAdmin agrees to, per mode -- with the last daily run's own count when it is known. #>
    param([Parameter(Mandatory)][string]$Mode, [AllowNull()][object]$LastReport)
    # SETTINGS-CLARITY (owner 2026-11-10): the same plain words as the card ("Remove it" / "Only report it")
    if ("$Mode" -eq 'enforce') {
        $cnt = if ($LastReport -and $LastReport.known) {
            if ([int]$LastReport.wouldRemove -eq 1) { 'The last daily check counted 1 item it would remove.' } else { "The last daily check counted $([int]$LastReport.wouldRemove) items it would remove." }
        } else { "How many items the next check would remove is not known ($(if ($LastReport) { "$($LastReport.error)" } else { 'no report' }))." }
        return ("Remove access when its definition is deleted? From the next daily check, PIM Manager removes from your tenant the access it set up for a definition " +
                "that was later deleted in PIM Manager, when nothing similar is still configured. It never disables or deletes an admin account, never removes a shared Defender XDR or Intune assignment, " +
                "and never removes anything that was there before PIM Manager. The removal limit still applies and cannot be switched off here. A removal cannot be undone from this page. $cnt")
    }
    return ("Only report access whose definition is deleted? The daily check then removes none of it: access that PIM Manager set up for a deleted definition " +
            "stays in your tenant until this is set back or somebody removes it by hand. Jobs keeps listing what the check would remove.")
}
function Get-PimManagerReconcileRemovalState {
    <#
      Everything the card shows:
        stored      'enforce' | 'report' | 'unset' (no row) | 'blank' (a row with no value) | 'unknown' (not readable);
                    storedWord = the word in the row when it is neither of the two (the engine reads any other word as report)
        effective   'enforce' | 'report' | 'unknown', source 'setting' | 'default' | 'unknown', text
      The engine's order (Get-PimReconcileRemovalMode): a row in the store decides, whatever it holds -- a row with no
      value reads as enforce; with NO row, enforce. Its environment is NOT read (DATA-PIM-002).
      Seams: -ReadSetting { param($name) }, -ReadReport { }. -Hosted, -EnvValue and -NoEnvRead change nothing.
    #>
    param([scriptblock]$ReadSetting, [scriptblock]$ReadReport, [Nullable[bool]]$Hosted = $null, [AllowNull()][object]$EnvValue = $null, [switch]$NoEnvRead)
    $name = Get-PimManagerReconcileRemovalSettingName; $envName = Get-PimManagerReconcileRemovalEnvName
    $stored = 'unknown'; $storedErr = ''; $word = ''
    try {
        $raw = ConvertFrom-PimManagerSettingsRaw -Raw (Read-PimManagerSettingsRaw -Name $name -ReadSetting $ReadSetting)
        if (-not $raw.exists) { $stored = 'unset' }
        elseif ($raw.blank) { $stored = 'blank' }
        else {
            $stored = ConvertTo-PimManagerReconcileMode -Value $raw.value
            $w = "$($raw.value)".Trim()
            if ($w.ToLowerInvariant() -notin @('enforce', 'report')) { $word = $w }
        }
    } catch { $stored = 'unknown'; $storedErr = "$($_.Exception.Message)" }
    $eff = 'unknown'; $src = 'unknown'; $text = ''; $envNote = ''
    if ($stored -eq 'unknown') {
        $text = "not known -- the setting could not be read: $storedErr"
    } elseif ($stored -in @('enforce', 'report')) {
        $eff = $stored; $src = 'setting'
        # SETTINGS-CLARITY (owner 2026-11-10): the card's two choices are "Remove it" / "Only report it"; the text says which
        # applies in those words, and never names an environment variable (env.value / envName carry it for a caller)
        $text = if ($word) { "only reported -- the stored value '$word' is not one of the two choices, so it counts as Only report it" }
                elseif ($stored -eq 'enforce') { 'removed (set here)' } else { 'only reported (set here)' }
    } elseif ($stored -eq 'blank') {
        $eff = 'enforce'; $src = 'setting'; $text = 'removed -- the default (the stored value is empty)'
    } else {
        $eff = 'enforce'; $src = 'default'; $text = 'removed -- the default'
    }
    $rep = Get-PimManagerReconcileRemovalLastReport -ReadReport $ReadReport
    return [ordered]@{
        setting = $name; envName = $envName; place = (Get-PimManagerReconcileRemovalPlace); job = (Get-PimManagerReconcileRemovalJobId)
        stored = $stored; storedWord = $word; storedError = $storedErr
        env = [ordered]@{ known = $true; set = $false; value = '' }   # DATA-PIM-002: no environment is read
        effective = $eff; source = $src; text = $text; envNote = $envNote
        lastReport = $rep
        confirmEnforce = (Get-PimManagerReconcileRemovalConfirmText -Mode 'enforce' -LastReport $rep)
        confirmReport = (Get-PimManagerReconcileRemovalConfirmText -Mode 'report' -LastReport $rep)
    }
}
function Invoke-PimManagerReconcileRemovalChange {
    <#
      PUT /api/settings/reconcile-removal { mode: 'report' | 'enforce', confirm: true, wouldRemove?: <the count the confirmation showed> }.
      Returns @{ status; body }. SuperAdmin only (403, before anything is read). mode must be exactly one of the two words
      (400 -- no other word, no blank and no "back to not set" can be written here). EVERY change needs confirm = true (409
      with the sentence). Removing ALSO needs the
      count the person saw to still be the count of the last daily run (409 with the current sentence otherwise) -- nobody
      agrees to "0 items" while the run would remove 40. Written as the JSON word, read back, audited
      ('settings.reconcile-removal-mode').
    #>
    param([AllowNull()][object]$Body, [scriptblock]$ReadSetting, [scriptblock]$WriteSetting, [scriptblock]$ReadReport, [Nullable[bool]]$Hosted = $null, [switch]$NoEnvRead)
    $name = Get-PimManagerReconcileRemovalSettingName
    if (-not (Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin')) {
        return @{ status = 403; body = [ordered]@{ ok = $false; error = 'SuperAdmin role required to change what the daily reconcile removes. Nothing was saved.' } }
    }
    $mv = Get-PimManagerSettingsBodyValue -Body $Body -Name 'mode'
    $mode = if ($mv -is [string]) { $mv.Trim().ToLowerInvariant() } else { '' }
    if ($mode -notin @('report', 'enforce')) {
        return @{ status = 400; body = [ordered]@{ ok = $false; error = "mode must be 'report' or 'enforce'. Nothing was saved." } }
    }
    $sp = @{ ReadSetting = $ReadSetting; ReadReport = $ReadReport; Hosted = $Hosted; NoEnvRead = [bool]$NoEnvRead }
    $before = Get-PimManagerReconcileRemovalState @sp
    if ("$($before.stored)" -eq 'unknown') {
        return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting could not be read, so it was NOT changed: $($before.storedError)" } }
    }
    $cf = Get-PimManagerSettingsBodyValue -Body $Body -Name 'confirm'
    $confirmed = ($cf -is [bool]) -and [bool]$cf
    $now = if ($before.lastReport.known) { [int]$before.lastReport.wouldRemove } else { -1 }
    $text = if ($mode -eq 'enforce') { "$($before.confirmEnforce)" } else { "$($before.confirmReport)" }
    if (-not $confirmed) {
        return @{ status = 409; body = [ordered]@{ ok = $false; needsConfirm = $true; mode = $mode; wouldRemove = $now; confirmText = $text
            error = 'Changing what the daily reconcile removes needs your confirmation. Nothing was saved.' } }
    }
    if ($mode -eq 'enforce') {
        # a count that was not sent (or is no number) matches nothing -- not even "0 items" or "not known" (-1)
        $seen = 0; if (-not [int]::TryParse("$(Get-PimManagerSettingsBodyValue -Body $Body -Name 'wouldRemove')".Trim(), [ref]$seen)) { $seen = -2 }
        if ($seen -ne $now) {
            return @{ status = 409; body = [ordered]@{ ok = $false; needsConfirm = $true; mode = $mode; wouldRemove = $now; confirmText = $text
                error = 'The number of items the daily run would remove changed since you were asked. Read the confirmation again. Nothing was saved.' } }
        }
    }
    $json = ConvertTo-Json -InputObject $mode -Compress
    try { Write-PimManagerSettingsJson -Name $name -Json $json -MirrorValue $mode -WriteSetting $WriteSetting }
    catch { return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was NOT saved: $($_.Exception.Message)" } } }
    $after = Get-PimManagerReconcileRemovalState @sp
    if ("$($after.stored)" -ne $mode -or "$($after.storedWord)") {
        return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was written but reads back as '$($after.stored)', not '$mode'. Treat it as NOT saved." } }
    }
    Write-PimManagerAuditEvent -Action 'settings.reconcile-removal-mode' -Target $name `
        -Before ([ordered]@{ stored = "$($before.stored)"; effective = "$($before.effective)" }) `
        -After ([ordered]@{ stored = "$($after.stored)"; effective = "$($after.effective)"; lastRunWouldRemove = $(if ($after.lastReport.known) { [int]$after.lastReport.wouldRemove } else { $null }) }) -Result 'ok'
    $note = if ($mode -eq 'enforce') { 'Saved: from the next daily check, access whose definition was deleted is removed (within the removal limit).' }
            else { 'Saved: the daily check only lists access whose definition was deleted (under Jobs); it removes none of it until this is changed.' }
    return @{ status = 200; body = [ordered]@{ ok = $true; mode = $mode; note = $note; state = $after } }
}

# =======================================================================================================================
# 4. THE WEB APP: 24x7 OR ON DEMAND (WEBAPP-ONDEMAND-1 point 2; WEBAPP-ALWAYSON-APPLY-1)
# =======================================================================================================================
# The Manager STORES the choice (pim.Settings 'WebAppAlwaysOn', JSON true / false; reset = null = not set). It never patches
# its own app -- the internet-facing web identity holds no right on it: the UPDATER applies min replicas 0 / 1 and the tag
# invardia-webapp-alwayson on its next run (at most 15 minutes) and reads it back. The card shows what the updater last read
# (pim.Settings 'WebAppSizingFact') -- never an ARM call from here.
function Get-PimManagerWebAppAlwaysOnPlace { 'Settings > Features & edition > PIM Manager website' }
function Get-PimManagerWebAppAlwaysOnState {
    <# GET /api/settings/webapp-alwayson. Reads only. stored 'unknown' when the store could not be read. Seam: -ReadSetting { param($name) }. #>
    param([scriptblock]$ReadSetting)
    $name = Get-PimWebAppAlwaysOnSettingName
    try {
        $raw = Read-PimManagerSettingsRaw -Name $name -ReadSetting $ReadSetting
        $fact = $null; try { $fact = Read-PimManagerSettingsRaw -Name 'WebAppSizingFact' -ReadSetting $ReadSetting } catch { $fact = $null }
        $s = Get-PimWebAppAlwaysOnState -SettingRaw $raw -Fact $fact
    } catch {
        $s = [ordered]@{ setting = $name; tag = (Get-PimWebAppAlwaysOnTag); stored = 'unknown'; storedError = "$($_.Exception.Message)"; chosen = $null; source = 'unknown'
                         default = [bool](Get-PimWebAppAlwaysOnDefault); applied = 'unknown'; appliedMinReplicas = $null; appliedUtc = ''; pending = $false; note = '' }
    }
    $s['place'] = Get-PimManagerWebAppAlwaysOnPlace
    $s['appliedBy'] = 'the updater, on its next run (within 15 minutes)'
    return $s
}
function Invoke-PimManagerWebAppAlwaysOnChange {
    <#
      PUT /api/settings/webapp-alwayson { alwaysOn: true|false }  or  { reset: true } (back to the product default, on demand).
      Returns @{ status; body }. SuperAdmin only (403, before anything is read). alwaysOn must be a real JSON boolean (400: the
      text "false" would read as true). Written as JSON, read back, audited ('settings.webapp-alwayson'). NO ARM call: the
      updater applies it (the response says so).
    #>
    param([AllowNull()][object]$Body, [scriptblock]$ReadSetting, [scriptblock]$WriteSetting)
    $name = Get-PimWebAppAlwaysOnSettingName
    if (-not (Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin')) {
        return @{ status = 403; body = [ordered]@{ ok = $false; error = 'SuperAdmin role required to choose whether the PIM Manager website runs 24x7. Nothing was saved.' } }
    }
    $reset = ((Get-PimManagerSettingsBodyValue -Body $Body -Name 'reset') -is [bool]) -and [bool](Get-PimManagerSettingsBodyValue -Body $Body -Name 'reset')
    $want = Get-PimManagerSettingsBodyValue -Body $Body -Name 'alwaysOn'
    if (-not $reset -and -not ($want -is [bool])) { return @{ status = 400; body = [ordered]@{ ok = $false; error = 'alwaysOn (true / false, a JSON boolean) is required, or reset: true. Nothing was saved.' } } }
    $before = Get-PimManagerWebAppAlwaysOnState -ReadSetting $ReadSetting
    if ("$($before.stored)" -eq 'unknown') { return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting could not be read, so it was NOT changed: $($before.storedError)" } } }
    $json = $(if ($reset) { 'null' } elseif ($want) { 'true' } else { 'false' })
    try { Write-PimManagerSettingsJson -Name $name -Json $json -MirrorValue $(if ($reset) { $null } else { [bool]$want }) -WriteSetting $WriteSetting }
    catch { return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was NOT saved: $($_.Exception.Message)" } } }
    $after = Get-PimManagerWebAppAlwaysOnState -ReadSetting $ReadSetting
    $okBack = $(if ($reset) { "$($after.stored)" -eq 'unset' } else { "$($after.stored)" -eq $(if ($want) { 'on' } else { 'off' }) })
    if (-not $okBack) { return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was written but reads back as '$($after.stored)'. Treat it as NOT saved." } } }
    Write-PimManagerAuditEvent -Action 'settings.webapp-alwayson' -Target $name `
        -Before ([ordered]@{ stored = "$($before.stored)"; chosen = $before.chosen; applied = "$($before.applied)" }) `
        -After ([ordered]@{ stored = "$($after.stored)"; chosen = $after.chosen; applied = "$($after.applied)" }) -Result 'ok'
    $what = $(if ($after.chosen) { '24x7 (one replica always)' } else { 'on demand (the first page after a quiet period takes a few seconds)' })
    $note = "Saved: the PIM Manager website runs $what. The updater applies it on its next run (within 15 minutes)."
    if ($reset) { $note = "Back to the default: $note" }
    return @{ status = 200; body = [ordered]@{ ok = $true; note = $note; state = $after } }
}

# =======================================================================================================================
# 5. PROTECTION SETTINGS -- THE GOVERNED SETTINGS (DATA-IN-SQL-1 2b; DATA-PIM-003 knobs, DATA-PIM-004 doors)
# =======================================================================================================================
# The settings that can silence a control. They live in pim.Setting (engine/_shared/PIM-GovernedSettings.ps1), written only
# by pim.usp_SettingSet (the audit row is written in the same transaction: who, when, before / after, reason). A SuperAdmin
# changes them here; a change that weakens a control needs the confirmation that says so, and raises a safety alert. NO
# second approval (owner 2026-12-22, "all are preapproved"). An environment value is NEVER read for any of them.
function Get-PimManagerGovernedSettingsPlace { 'Settings > Approvals & policy > Protection settings' }
function Get-PimManagerSettingsActor {
    <# Who is changing it, as the audit trail records it: @{ who; source }. -Actor overrides (tests). Never throws. #>
    param([string]$Actor = '')
    if ("$Actor".Trim()) { return [pscustomobject]@{ who = "$Actor".Trim(); source = 'test' } }
    $who = ''; $src = ''
    try { $r = Get-PimManagerRole; if ($r -and "$($r.identity)".Trim()) { $who = "$($r.identity)".Trim(); $src = "$($r.source)" } } catch { }
    if (-not $who) { $who = 'unknown (no signed-in principal resolved)'; $src = 'process' }
    if (Get-Command Get-PimManagerRecordedActor -ErrorAction SilentlyContinue) { try { $who = Get-PimManagerRecordedActor -Who $who } catch { } }
    return [pscustomobject]@{ who = $who; source = $src }
}
function Sync-PimManagerGovernedSettings {
    <# Refresh the governed settings of THIS process when the cache is older than 15 s (PIM-GovernedSettings.ps1). Never throws. #>
    try {
        $cs = ''; try { $cs = "$(Get-PimManagerSettingCs)" } catch { $cs = '' }
        if ($cs.Trim() -and (Get-Command Get-PimGovernedSettingState -ErrorAction SilentlyContinue)) {
            [void](Get-PimGovernedSettingState -Key 'TestTenantIds' -ConnectionString $cs -MaxAgeSeconds (Get-PimGovernedSettingCacheSeconds))
        }
    } catch { }
}
function Get-PimManagerGovernedSettingsState {
    <#
      GET /api/settings/protection. Reads only. Every governed key with its label, help, the stored value ('set' | 'unset' |
      'unknown' when the store cannot be read), the shipped default, what a failed read gives, and the finding id.
      -ReadRows { } -> hashtable Key -> json is the test seam.
    #>
    param([scriptblock]$ReadRows)
    $rows = $null; $err = ''
    try { $rows = if ($ReadRows) { & $ReadRows } else { Read-PimGovernedSettingRows -ConnectionString (Get-PimManagerSettingCs) } } catch { $rows = $null; $err = Get-PimGovernedSettingErrorText -Message "$($_.Exception.Message)" }
    $fmt = { param($v) if ($null -eq $v) { $null } elseif ($v -is [bool] -or $v -is [int]) { $v } else { , @($v) } }
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($d in @(Get-PimGovernedSettingCatalog)) {
        $stored = 'unknown'; $val = $null; $serr = $err
        if ($null -ne $rows) {
            $stored = 'unset'
            if ($rows.Contains("$($d.key)")) {
                $sv = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $rows["$($d.key)"]
                if (-not $sv.ok) { $stored = 'invalid'; $serr = "$($sv.error)" } elseif ($sv.set) { $stored = 'set'; $val = $sv.value }
            }
        }
        $items.Add([ordered]@{
            key = "$($d.key)"; kind = "$($d.kind)"; type = "$($d.type)"; label = "$($d.label)"; help = "$($d.help)"
            stored = $stored; storedError = $serr; value = (& $fmt $val); default = (& $fmt $d.default); failSafe = (& $fmt $d.failSafe)
            alertOn = "$($d.alertOn)"
        })
    }
    return [ordered]@{ place = (Get-PimManagerGovernedSettingsPlace); settings = @($items.ToArray()); auditAction = (Get-PimGovernedSettingAuditAction) }
}
function Invoke-PimManagerGovernedSettingChange {
    <#
      PUT /api/settings/protection { key, value } or { key, reset: true }, + reason (text, optional) + confirm. Returns @{ status; body }.
      SuperAdmin only (403, before anything is read). The key must be a governed setting (400). The value must be of its
      type (400 with the reason; nothing saved). A change that WEAKENS the control (or any change of a door) needs
      confirm = true (409 with the sentence). Written through pim.usp_SettingSet (audited there), read back, and the safety
      alert is raised for a weakening change / a door. Seams: -ReadRows, -Exec { param($sql, $params) }, -Send, -Actor.
    #>
    param([AllowNull()][object]$Body, [scriptblock]$ReadRows, [scriptblock]$Exec, [scriptblock]$Send, [string]$Actor = '')
    if (-not (Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin')) {
        return @{ status = 403; body = [ordered]@{ ok = $false; error = 'SuperAdmin role required to change a protection setting. Nothing was saved.' } }
    }
    $key = "$(Get-PimManagerSettingsBodyValue -Body $Body -Name 'key')".Trim()
    $d = if ($key) { Get-PimGovernedSettingDefinition -Key $key } else { $null }
    if ($null -eq $d -or "$($d.key)" -ne $key) { return @{ status = 400; body = [ordered]@{ ok = $false; error = "'$key' is not a protection setting. Nothing was saved." } } }
    $reset = ((Get-PimManagerSettingsBodyValue -Body $Body -Name 'reset') -is [bool]) -and [bool](Get-PimManagerSettingsBodyValue -Body $Body -Name 'reset')
    $typed = $null
    if (-not $reset) {
        if (-not (Test-PimManagerSettingsBodyHas -Body $Body -Name 'value')) { return @{ status = 400; body = [ordered]@{ ok = $false; error = 'value is required (or reset: true). Nothing was saved.' } } }
        $c = ConvertTo-PimGovernedSettingValue -Definition $d -Value (Get-PimManagerSettingsBodyValue -Body $Body -Name 'value') -ForWrite
        if (-not $c.ok) { return @{ status = 400; body = [ordered]@{ ok = $false; error = "$($d.key): $($c.error). Nothing was saved."; errors = [ordered]@{ "$($d.key)" = "$($c.error). Nothing was saved." } } } }
        if ($c.set) { $typed = $c.value } else { $reset = $true }
    }
    $before = Get-PimManagerGovernedSettingsState -ReadRows $ReadRows
    $bi = @($before.settings | Where-Object { "$($_.key)" -eq "$($d.key)" })[0]
    if ("$($bi.stored)" -eq 'unknown') { return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting could not be read, so it was NOT changed: $($bi.storedError)" } } }
    $bv = $(if ("$($bi.stored)" -eq 'set') { $bi.value } else { $null })
    $w = Test-PimGovernedSettingWeakens -Definition $d -Before $bv -After $typed
    $needsConfirm = ($w.weakens -or "$($d.alertOn)" -eq 'change')
    $cf = Get-PimManagerSettingsBodyValue -Body $Body -Name 'confirm'
    if ($needsConfirm -and -not (($cf -is [bool]) -and [bool]$cf)) {
        $text = if ($w.weakens) { "This WEAKENS a protection of PIM Manager ($($w.why)). It is recorded in the audit trail and a safety alert is sent to the alert recipients. Continue?" }
                else { "Changing '$($d.label)' is recorded in the audit trail and a safety alert is sent to the alert recipients. Continue?" }
        return @{ status = 409; body = [ordered]@{ ok = $false; needsConfirm = $true; key = "$($d.key)"; weakens = [bool]$w.weakens; confirmText = $text; error = 'This change needs your confirmation. Nothing was saved.' } }
    }
    $reason = "$(Get-PimManagerSettingsBodyValue -Body $Body -Name 'reason')".Trim()
    if (-not $reason) { $reason = "Changed on $(Get-PimManagerGovernedSettingsPlace)" }
    if ($reason.Length -gt 400) { $reason = $reason.Substring(0, 400) }
    $who = Get-PimManagerSettingsActor -Actor $Actor
    $cs = ''; if (-not $Exec) { try { $cs = "$(Get-PimManagerSettingCs)" } catch { $cs = '' } }
    $r = Set-PimGovernedSetting -Key "$($d.key)" -Value $typed -Reset:$reset -ChangedBy $who.who -Reason $reason -ActorSource "manager:$($who.source)" -ConnectionString $cs -Exec $Exec -Send $Send
    if (-not $r.ok) { return @{ status = 500; body = [ordered]@{ ok = $false; error = "the setting was NOT saved: $($r.error)" } } }
    $after = Get-PimManagerGovernedSettingsState -ReadRows $ReadRows
    $ai = @($after.settings | Where-Object { "$($_.key)" -eq "$($d.key)" })[0]
    $want = ConvertTo-PimGovernedSettingJson -Definition $d -Value $typed
    $got = if ("$($ai.stored)" -eq 'set') { ConvertTo-PimGovernedSettingJson -Definition $d -Value $ai.value } else { $null }
    if ("$want" -cne "$got") { return @{ status = 500; body = [ordered]@{ ok = $false; error = 'the setting was written but does not read back as saved. Treat it as NOT saved.' } } }
    $note = if ($reset) { 'Back to the default. Recorded in the audit trail.' } else { 'Saved. Recorded in the audit trail.' }
    if ($r.alert) { $note += " A safety alert was raised ($($r.alert.status))." }
    return @{ status = 200; body = [ordered]@{ ok = $true; key = "$($d.key)"; changed = [bool]$r.changed; weakens = [bool]$r.weakens; note = $note; setting = $ai } }
}

# =======================================================================================================================
# THE ROUTES (called from the one route block in Open-PimManager.ps1)
# =======================================================================================================================
function Get-PimManagerSettingsRoutePaths {
    <# PURE. The five paths this file serves (GET and PUT each). #>
    @('/api/settings/feature-settings', '/api/settings/auto-offboarding', '/api/settings/reconcile-removal', '/api/settings/webapp-alwayson', '/api/settings/protection')
}
function Invoke-PimManagerSettingsRoute {
    <#
      One request to one of the three paths -> @{ status; body }. GET (any signed-in role) answers the state with
      canWrite; PUT goes through the change function of that path, which checks the role itself. Anything else = 405.
      -Body is the parsed request body of a PUT.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Method, [AllowNull()][object]$Body)
    $canWrite = [bool](Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin')
    $m = "$Method".ToUpperInvariant()
    try {
        switch ("$Path") {
            '/api/settings/feature-settings' {
                if ($m -eq 'GET') { $s = Get-PimManagerFeatureSettingsState; $s['canWrite'] = $canWrite; return @{ status = 200; body = $s } }
                if ($m -eq 'PUT') { return (Invoke-PimManagerFeatureSettingChange -Body $Body) }
            }
            '/api/settings/auto-offboarding' {
                if ($m -eq 'GET') { $s = Get-PimManagerAutoOffboardingState; $s['canWrite'] = $canWrite; return @{ status = 200; body = $s } }
                if ($m -eq 'PUT') { return (Invoke-PimManagerAutoOffboardingChange -Body $Body) }
            }
            '/api/settings/reconcile-removal' {
                if ($m -eq 'GET') { $s = Get-PimManagerReconcileRemovalState; $s['canWrite'] = $canWrite; return @{ status = 200; body = $s } }
                if ($m -eq 'PUT') { return (Invoke-PimManagerReconcileRemovalChange -Body $Body) }
            }
            '/api/settings/webapp-alwayson' {
                if ($m -eq 'GET') { $s = Get-PimManagerWebAppAlwaysOnState; $s['canWrite'] = $canWrite; return @{ status = 200; body = $s } }
                if ($m -eq 'PUT') { return (Invoke-PimManagerWebAppAlwaysOnChange -Body $Body) }
            }
            '/api/settings/protection' {
                if ($m -eq 'GET') { $s = Get-PimManagerGovernedSettingsState; $s['canWrite'] = $canWrite; return @{ status = 200; body = $s } }
                if ($m -eq 'PUT') { $r = Invoke-PimManagerGovernedSettingChange -Body $Body; Sync-PimManagerGovernedSettings; return $r }
            }
        }
    } catch {
        return @{ status = 500; body = [ordered]@{ ok = $false; error = "the request failed. Reload the page to see what is stored before trying again: $($_.Exception.Message)" } }
    }
    return @{ status = 405; body = [ordered]@{ ok = $false; error = 'method not allowed' } }
}

function Get-PimManagerSupportEndReason {
    <#
      PURE. What a job wrote down about its last try to end support access (UpdaterSupportSweepProblem, UplinkSupportSweepProblem), in plain
      words; '' = it did what it had to do. The stored text itself never leaves the server. A missing audit row alone did not stop the end.
    #>
    param([AllowNull()][object]$Problem)
    $left = @("$Problem" -split '; ' | Where-Object { "$_".Trim() -and "$_" -notmatch '^\s*the audit record of ' }) -join '; '
    if (-not $left) { return '' }
    if ($left -match '(?i)permission was denied|do(es)? not have permission') { return 'it has no right to do that in the database' }
    if ($left -match '(?i)could not be taken back') { return 'the database refused it' }
    if ($left -match '(?i)database session') { return 'a connection of support that was still open could not be closed' }
    return 'its last try did not succeed'
}
function Get-PimManagerSupportEnd {
    <#
      SUPPORT-ENDS-FIRST-1: will full support access end by itself here? Two jobs take it back when its time is over: the planned job
      'uplink' (every hour) and the update job (every 15 minutes). Read only, never throws, refuses nothing. Returns
        byItself  $true  one of the two ran in the last 'hours' hours and could do it
                  $false neither did, and both were read (no run recorded at all = did not run)
                  $null  not known: something could not be read and no such run was seen
        lastUtc   the newest run that could do it, '' = none
        why       a job ran in that time and could not do it: which one and why, in plain words, '' = no such job
    #>
    param([string]$ConnectionString = '', [datetime]$NowUtc = ([datetime]::UtcNow))
    $o = [ordered]@{ byItself = $null; lastUtc = ''; hours = 3; why = '' }
    $seen = New-Object System.Collections.Generic.List[datetime]; $read = $true; $from = $NowUtc.ToUniversalTime().AddHours(-$o.hours)
    $why = New-Object System.Collections.Generic.List[string]
    try {
        $could = Get-PimManagerSupportEndReason (Get-PimSqlSetting -ConnectionString $ConnectionString -Name 'UplinkSupportSweepProblem')
        $raw = Get-PimSqlSettingRaw -ConnectionString $ConnectionString -Name 'JobRunHistory'
        $runs = if ("$raw".Trim()) { ConvertFrom-PimStoredJsonValue -Raw $raw } else { @() }
        foreach ($run in @($runs)) {
            # a run that was stopped, or only a trial, took nothing back
            if (-not $run -or "$($run.name)" -ne 'uplink' -or "$($run.status)" -in @('interrupted', 'cancelled', 'skipped', 'unimplemented')) { continue }
            if ($could) { $at = Get-PimUtcStamp $run.startedUtc; if ($at -and $at -ge $from -and -not $why.Count) { $why.Add("The planned job ran, but $could.") }; continue }
            $at = Get-PimUtcStamp $run.startedUtc; if ($at) { $seen.Add($at) }
        }
    } catch { $read = $false }
    try {
        $rec = Get-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimUpdateStateSettingName)
        if ($rec -is [string]) { throw 'the record of the update job is not complete' }
        $could = Get-PimManagerSupportEndReason (Get-PimSqlSetting -ConnectionString $ConnectionString -Name 'UpdaterSupportSweepProblem')
        if ($rec) {   # empty until the first run
            $at = Get-PimUtcStamp (Get-PimUpdateStateField -Object $rec -Key 'tsUtc')
            if ($at -and -not $could) { $seen.Add($at) } elseif ($at -and $at -ge $from) { $why.Add("The update job ran, but $could.") }
        }
    } catch { $read = $false }
    $o.why = $why.ToArray() -join ' '
    $last = @($seen | Sort-Object -Descending)[0]
    if ($last) { $o.lastUtc = $last.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture) }
    if ($last -and $last -ge $NowUtc.ToUniversalTime().AddHours(-$o.hours)) { $o.byItself = $true } elseif ($read) { $o.byItself = $false }
    return $o
}

function Get-PimManagerSupportLast {
    <#
      SUPPORT-CLOSE-READ-1, for the Support access card: { text; endUtc } = the newest support session when it ended by its time and no closing
      was recorded, else the database part of its close: proven or not; { groupText; groupState (clean | found | unread); groupReadUtc; groupToInvardia } = what the engine last read in the group
      that administers the SQL server; groupToInvardia = that reading went to Invardia. -NoGroup: the caller is an application (also Invardia's own can
      ask), not a person at the page: nothing about the group. Nothing to say = ''. Read only, never throws; no id and nothing of the records leaves the server.
    #>
    param([string]$ConnectionString = '', [datetime]$NowUtc = ([datetime]::UtcNow), [switch]$NoGroup)
    $o = [ordered]@{ text = ''; endUtc = ''; groupText = ''; groupState = ''; groupReadUtc = ''; groupToInvardia = $true }
    $rec = $null; $recRead = $false
    try {
        $rec = Get-PimSupportGroupRecord -ConnectionString $ConnectionString; $recRead = $true
        $newest = @($(if ($rec -and $rec -isnot [string]) { $rec.sessions })) | Where-Object { $null -ne $_ } | Select-Object -First 1
        $t = Get-PimSupportSessionByTime -Record ([pscustomobject]@{ sessions = @($newest) }) -NowUtc $NowUtc
        if ($t.count) { $o.text = $t.text; $o.endUtc = $t.endUtc }
        elseif ("$(Get-PimSupportGroupField $rec 'closeProof')" -and ($cu = ConvertTo-PimSupportGroupUtc (Get-PimSupportGroupField $rec 'closeCheckedUtc'))) {
            $o.endUtc = Format-PimSupportGroupUtc $cu
            $o.text = $(switch ("$(Get-PimSupportGroupField $rec 'closeProofDb')") { 'proven' { 'the access to the database is closed, read back from the database' } { $_ -in @('open', 'held') } { 'the access to the database is NOT closed' } default { 'not proven that the access to the database is closed: the database could not be read' } })
        }
    } catch { }
    if ($NoGroup) { return $o }
    try {
        $ended = (Get-PimSupportGroupEnd -Record $rec -NowUtc $NowUtc).atUtc
        $k = Get-PimSqlTenantCache -ConnectionString $ConnectionString -Kind (Get-PimSupportGroupKind)
        $s = Get-PimSupportGroupState $k; $at = ConvertTo-PimSupportGroupUtc (Get-PimSupportGroupField $k 'readUtc')
        if ($s.state -and $at -le $NowUtc.ToUniversalTime().AddMinutes(5)) {
            $o.groupState = $s.state; $o.groupText = $s.text; $o.groupReadUtc = Format-PimSupportGroupUtc $at; $o.groupToInvardia = [bool](Get-PimSupportGroupField $k 'toInvardia')
            # a reading that is older than the end of the last session says nothing about now
            if ($ended -and $at -le $ended) { $o.groupState = 'unread'; $o.groupText = "not read since the last support session ended (the reading before that: $($s.text))" }
            elseif (-not $recRead -and $s.state -eq 'clean') { $o.groupState = 'unread'; $o.groupText = "when the last support session ended could not be read, so this reading may be from before that: $($s.text)" }
        }
        elseif ($ended) { $o.groupState = 'unread'; $o.groupText = 'not read yet since the last support session ended' }
        $cw = ConvertTo-PimSupportGroupUtc (Get-PimSupportGroupField $rec 'closeWaitsUtc')
        if ($o.groupState -eq 'unread' -and $cw -and $cw -le $NowUtc.ToUniversalTime().AddHours(-24)) { $o.groupText += '. This has been so for more than 24 hours, so somebody has to look at it' }
        elseif ($o.groupState -eq 'found') { $o.groupText += ". $(Get-PimSupportGroupWhoRemoves -Block $k -Ended ("$(Get-PimSupportGroupField $rec 'closeProofAction')" -eq 'remove-user'))" }
    } catch { $o.groupState = 'unread'; $o.groupText = 'what was read last could not be fetched from the database' }
    return $o
}

function Get-PimManagerSupportDbAccess {
    <#
      R8-07: what Invardia support can do in the database NOW, for the Support access card. Read only, through the signed state
      procedure the web identity may already run (Get-PimSupportJitState). Never throws. Returns
        state       open    a time-limited grant is recorded as open, the support user holds db_owner without one, or a connection from
                            before the end is still open and keeps the right (connectionLeft)
                    closed  none of these -- only from a complete answer of the database
                    unknown anything else (no answer, an error, a half answer, support access not set up here): never "closed"
        untilUtc    the recorded end of an open grant ('' = none recorded); ended = that end has passed and it is still open
        consent     none | read | troubleshoot | setup, '' = not known
        readAccess  $true / $false = the support user can read the database, $null = not known
        setUp       $false = the time-limited support access is not set up here, $null = not known
        connectionLeft  yes | maybe (the connections cannot be seen from here; state is then unknown), '' = no
      No error text, app id or user name leaves this function. -Scalar { param($Sql) } is the test seam.
    #>
    param([string]$ConnectionString = '', [scriptblock]$Scalar = $null, [datetime]$NowUtc = ([datetime]::UtcNow))
    $o = [ordered]@{ state = 'unknown'; untilUtc = ''; ended = $false; consent = ''; readAccess = $null; setUp = $null; connectionLeft = '' }
    try {
        if (-not (Get-Command Get-PimSupportJitState -ErrorAction SilentlyContinue)) { return $o }
        $sdaCs = $ConnectionString; $sdaScalar = $Scalar
        if (-not $sdaScalar -and -not "$sdaCs".Trim()) { return $o }
        $st = Get-PimSupportJitState -Sql {
            param($q)
            $raw = if ($sdaScalar) { & $sdaScalar $q } else { Invoke-PimSqlScalar -ConnectionString $sdaCs -Sql $q }
            # a missing count would read as 0 = "not open": an answer without both facts is no answer
            if ("$raw" -notmatch '"openMarkers"\s*:\s*\d' -or "$raw" -notmatch '"inOwner"\s*:\s*[01]') { throw 'the support access state is not complete' }
            return $raw
        }
        if ($st.installed -eq $false) { $o.setUp = $false; return $o }
        if (-not $st.read -or $st.jitOpen -isnot [bool]) { return $o }
        $o.setUp = $true
        $o.consent = ConvertTo-PimSupportJitLevel "$($st.consented)"
        $o.readAccess = [bool]($st.readOnly -or $st.legacyReader -or $st.inOwner)
        if ($st.jitOpen -or $st.inOwner) {
            $o.state = 'open'
            $end = ConvertFrom-PimSupportJitUtc $st.jitUntil
            if ($end) { $o.untilUtc = Format-PimSupportJitUtc -Utc $end; $o.ended = [bool]($end -le $NowUtc.ToUniversalTime()) }
        } elseif ($st.connectionsLeft -gt 0) {
            $o.state = 'open'; $o.connectionLeft = 'yes'
        } elseif ($null -eq $st.connectionsLeft) {
            $o.connectionLeft = 'maybe'
        } else { $o.state = 'closed' }
        return $o
    } catch { return [ordered]@{ state = 'unknown'; untilUtc = ''; ended = $false; consent = ''; readAccess = $null; setUp = $null; connectionLeft = '' } }
}
