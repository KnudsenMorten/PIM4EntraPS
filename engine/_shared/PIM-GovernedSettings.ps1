<#
  DATA-IN-SQL-1 points 2b + 3 (framework, owner 2026-12-22; Invardia rulings 2026-12-22) -- THE GOVERNED SETTINGS.
  Findings DATA-PIM-003 (the safety knobs) and DATA-PIM-004 (the doors).

  WHAT THIS IS
    The settings that can SILENCE a control (a guard, a door, who is paged) used to be read from the process environment
    of a container (PIM_AccountDisableEnabled, PIM_DisableMaxCount, PIM_RemoveMaxCount, PIM_TestTenantIds,
    PIM_AlertRecipient, PIM_API_APPS_OPEN, PIM_MCP_OPEN, PIM_HOSTED_ID_TOKEN_FALLBACK). Anybody who could edit the
    container could change them, nothing recorded who did, and nothing paged anybody. They now live in ONE table:

      pim.Setting (Scope, ScopeId, Key, ValueJson, ChangedBy, Reason, ChangedUtc), SYSTEM-VERSIONED into
      pim.SettingHistory -- every earlier value is kept by the database itself.

    * written ONLY by the stored procedure pim.usp_SettingSet, which writes the audit row (pim.AuditEvents,
      Action 'setting.change', who / when / before / after / reason) in the SAME transaction. A trigger refuses every
      other INSERT / UPDATE / DELETE (the procedure marks its session; nothing else in PIM does).
    * the code ships the list of keys (Get-PimGovernedSettingCatalog), each with a safe default AND the value a FAILED
      read gives (failSafe) -- a read that fails never opens a door or raises a cap.
    * a change that WEAKENS a control (account disable on, a higher cap, a tenant added to the test list, an alert
      recipient removed, a door opened -- a door alerts on every change) raises a safety alert (Send-PimGovernedSettingAlert).
    * NO second approval (owner 2026-12-22: "all are preapproved"; Invardia ruling): audit + alert instead.

  WHY A NEW TABLE AND NOT SYSTEM_VERSIONING ON pim.Settings (decided 2026-12-22; the reasons follow here)
    pim.Settings is a key/value store with ~40 writers, among them the scheduler lease (a compare-and-set every tick), the
    job-run history (about 2 MB) and holds of up to 145 KB rewritten by the engine. Versioning it would copy each of those
    writes into a history table forever, and "written only by one procedure" cannot be true of it without rewriting
    every writer. The governed keys are few, change rarely and need the one-writer rule -- so they get their own table.
    Every existing pim.Settings reader keeps working unchanged.

  READ ORDER of Get-PimGovernedSettingState -Key:
      1. $global:PIM_<Key> (or the definition's own global name) -- an IN-PROCESS value. Nothing in the product sets it
         from outside (no file, no environment); a test or an in-process caller may. It is never read from the
         environment.
      2. the store cache $global:PIM_GovernedSettings, filled by Update-PimGovernedSettingCache (the engine through
         Import-PimSettingsFromStore; the Manager with a 15 s cache):
           read OK + a row with a value   -> that value            (source 'store')
           read OK + no row / null value  -> the shipped default   (source 'default')
           read FAILED                    -> the failSafe value    (source 'failsafe')
           the table is PROVEN not made yet -> the failSafe value, or this job's own variable when that is STRICTER
                                             (source 'failsafe'; Get-PimGovernedSettingOwnStricter)
      3. no store read in this process at all -> the shipped default (source 'default').
    The ENVIRONMENT IS NEVER READ for a value once the table exists: an env value set in production is ignored (DATA-IN-SQL-1
    point 1). ONE exception (ACCESS-UPGRADE-GAP-1): in the minutes of an update from 3.1.106 the table does not exist yet, and a
    lower limit an install had set on its jobs must not become the higher shipped one -- so while the table is PROVEN missing a
    job's own variable counts where it is stricter, never where it is weaker, and never after any other failed read.
    Apart from that and the report switches, the values of the environment come in through the COPY (Import-PimGovernedSettingsFromEnvironment, point 3), run by the updater,
    which copies the environment values into the store, audited, and keeps its own rows in step on every run -- tighter
    only: a change that would weaken a protection is never copied (a SuperAdmin weakens one on the Settings page).

  Windows PowerShell 5.1 and pwsh 7. ASCII only. Functions only: nothing runs at load. Literals come from functions.
#>

Set-StrictMode -Off

function Get-PimGovernedSettingScope   { 'install' }
function Get-PimGovernedSettingScopeId { 'self' }
function Get-PimGovernedSettingAuditAction { 'setting.change' }
function Get-PimGovernedSettingCacheSeconds { 15 }

function Get-PimGovernedSettingCatalog {
    <#
      PURE. LITERALS. Every governed key. Fields:
        key         the row key in pim.Setting
        (the finding of each group is named in the comment above it, never in a field: no rule id in a shipped text)
        kind        'knob' (a safety knob of the engine) | 'door' (a surface of PIM Manager)
        type        'flag'   true / false / not set (not set = the default of the kind of tenant)
                    'bool'   true / false
                    'count'  a whole number >= 0, or not set (max: the highest usable number; outside 0..max is not usable at all)
                    'ids'    a list of tenant ids (GUIDs, lower case)
                    'emails' a list of mail addresses
                    'blocks' a list of <name>=on|off over Get-PimUplinkBlockCatalog
                    'keyids' a list of signing key ids (43 characters of base64url; upper and lower case are different ids)
        default     the value when nothing is stored (what the code did with nothing set)
        failSafe    the value a FAILED store read gives
        global      the in-process variable a test / an in-process caller may set ($global:<name>)
        legacyEnv   the environment names the ONE-TIME import copies from (read for a value ONLY by
                    Get-PimGovernedSettingOwnStricter, while the table is proven not to exist yet)
        weakens     what makes a change WEAKER: 'on' | 'higher' | 'added' | 'removed' | 'sends-more'; the next three count 'not set' as the
                    shipped default: 'turned-on' | 'turned-off' | 'raised'; 'lowered' (a lower number, or a number that is cleared)
        importRole  (optional) the copy from an environment takes the value ONLY from this container ('engine', 'updater' = the update
                    job, or 'downlink' = the managed-tenant pull job of this store), the one that read the variable before -- a value set anywhere
                    else never applied, so it is not copied
        importRoleWithout (optional) the container the copy takes it from when this store certainly has no importRole container
        keepWhenUnset (optional) the copy never clears its row when the variable is gone: the deploy of that job writes the
                    store itself, so a missing variable says nothing about the setting
        importMatch (optional) only a value that matches is copied: the one spelling the old reader acted on (any other
                    spelling had no effect, and must not start to have one)
        alertOn     'weaken' (alert when the change weakens) | 'change' (alert on every change)
        label/help  what the Settings page says
    #>
    $disableCap = 3; $removeCap = 5
    if (Get-Command Get-PimGuardLimitCatalog -ErrorAction SilentlyContinue) {
        try {
            foreach ($g in @(Get-PimGuardLimitCatalog)) {
                if ("$($g.guardId)" -eq 'engine.disable-guard') { $disableCap = [int]$g.default }
                if ("$($g.guardId)" -eq 'engine.remove-budget') { $removeCap = [int]$g.default }
            }
        } catch { }
    }
    @(
        # DATA-PIM-003: the safety KNOBS of the engine. A weakening change alerts.
        [ordered]@{ key = 'AccountDisableEnabled'; kind = 'knob'; type = 'flag'; default = $null; failSafe = $false
                    global = 'PIM_AccountDisableEnabled'; legacyEnv = @('PIM_AccountDisableEnabled'); weakens = 'on'; alertOn = 'weaken'
                    label = 'Account disable'; help = 'On: the engine may disable admin accounts (inside the account-disable limit). Off: it disables none. Not set: on in a test tenant, off in a production tenant. A failed read counts as OFF.' }
        [ordered]@{ key = 'DisableMaxCount'; kind = 'knob'; type = 'count'; default = $null; failSafe = $disableCap
                    global = 'PIM_DisableMaxCount'; legacyEnv = @('PIM_DisableMaxCount'); weakens = 'higher'; alertOn = 'weaken'
                    label = 'Lower the account-disable limit to'; help = "Can only LOWER the limit set on Operations > Guards (0 stops every disable). Not set: the Guards limit applies. A failed read stops every disable until it can be read (never above the shipped limit, $disableCap)." }
        [ordered]@{ key = 'RemoveMaxCount'; kind = 'knob'; type = 'count'; default = $null; failSafe = $removeCap
                    global = 'PIM_RemoveMaxCount'; legacyEnv = @('PIM_RemoveMaxCount'); weakens = 'higher'; alertOn = 'weaken'
                    label = 'Lower the removal budget to'; help = "Can only LOWER the removal budget set on Operations > Guards (0 stops every removal). Not set: the Guards budget applies. A failed read stops every removal until it can be read (never above the shipped budget, $removeCap)." }
        [ordered]@{ key = 'TestTenantIds'; kind = 'knob'; type = 'ids'; default = @(); failSafe = @()
                    global = 'PIM_TestTenantIds'; legacyEnv = @('PIM_TestTenantIds'); weakens = 'added'; alertOn = 'weaken'
                    label = 'Test tenants'; help = 'Tenant ids that count as TEST: destructive features default ON there. Empty: every tenant is production. A failed read counts no tenant as test.' }
        [ordered]@{ key = 'AlertRecipient'; kind = 'knob'; type = 'emails'; default = @(); failSafe = @()
                    global = 'PIM_AlertRecipient'; legacyEnv = @('PIM_AlertRecipient'); weakens = 'removed'; alertOn = 'weaken'
                    label = 'Also page these addresses when a guard trips'; help = 'Added to the Alerting recipients. A failed read pages the Alerting recipients only.' }
        # DATA-PIM-011: three more switches of the engine job that can silence or weaken a control.
        [ordered]@{ key = 'AdminAccountDeleteEnabled'; kind = 'knob'; type = 'bool'; default = $true; failSafe = $false
                    global = 'PIM_AdminAccountDeleteEnabled'; legacyEnv = @('PIM_ADMIN_ACCOUNT_DELETE'); importRole = 'engine'; weakens = 'turned-on'; alertOn = 'weaken'
                    label = 'Account delete'; help = 'On (the default): an admin account whose delete a person approved is deleted once, inside the delete limit. Off: no account is ever deleted. A failed read counts as OFF. In this version an off switch that is still set on the engine job keeps it off too.' }
        [ordered]@{ key = 'UpdateWatchdog'; kind = 'knob'; type = 'bool'; default = $true; failSafe = $true
                    global = 'PIM_UpdateWatchdogEnabled'; legacyEnv = @('PIM_UPDATE_WATCHDOG'); importRole = 'engine'; importMatch = '^0$'; weakens = 'turned-off'; alertOn = 'weaken'
                    label = 'Watch the update job'; help = 'On (the default): the engine checks that the update job still runs, and puts it back on its last working version when it cannot start. A failed read counts as ON.' }
        [ordered]@{ key = 'UpdateStaleHours'; kind = 'knob'; type = 'count'; default = 48; failSafe = 48
                    global = 'PIM_UpdateStaleHours'; legacyEnv = @('PIM_UPDATE_STALE_HOURS'); importRole = 'engine'; weakens = 'raised'; alertOn = 'weaken'
                    label = 'Hours without an update run before it is reported'; help = 'Not set (or 0): 48 hours. A failed read applies 48 hours.' }
        # DATA-PIM-011: every on/off switch of the reports to Invardia, as ONE map (Get-PimUplinkBlockCatalog).
        [ordered]@{ key = 'UplinkBlocks'; kind = 'knob'; type = 'blocks'; default = @(); failSafe = @('*=off')
                    global = 'PIM_UplinkBlocks'; legacyEnv = @(Get-PimUplinkBlockCatalog | ForEach-Object { "$($_.env)" }); importRole = 'engine'; weakens = 'sends-more'; alertOn = 'weaken'
                    label = 'Parts of the reports to Invardia'; help = 'One entry per part: name=off leaves that part out, name=on sends it (for example signin=off; progress=off). Not named: the shipped default. A failed read sends none of the parts that can be switched. In this version an off switch that is still set on the job or the app itself keeps the part off too.' }
        # DATA-PIM-011: what a MANAGED tenant trusts and lets its pull remove. The default and a failed read both refuse. The
        # readers go through Get-PimGovernedSettingOrLegacy: for this release the pull job's old variable still counts while no
        # row is stored, so nothing changes before the copy has run.
        [ordered]@{ key = 'BaselineTrustedKeys'; kind = 'knob'; type = 'keyids'; default = @(); failSafe = @()
                    global = 'PIM_BaselineTrustedKeys'; legacyEnv = @('PIM_BaselineTrustedKeys'); importRole = 'downlink'; importRoleWithout = 'manager'; keepWhenUnset = $true; weakens = 'added'; alertOn = 'weaken'
                    label = 'Trusted signing keys of the managing tenant'; help = 'For a managed tenant: only a bundle signed with one of these keys is accepted. Adding a key widens what is trusted. Empty, or a failed read: every bundle is refused.' }
        [ordered]@{ key = 'BaselineAcceptLegacyCert'; kind = 'knob'; type = 'bool'; default = $false; failSafe = $false
                    global = 'PIM_BaselineAcceptLegacyCert'; legacyEnv = @('PIM_BaselineAcceptLegacyCert'); importRole = 'downlink'; importMatch = '^(?i)(1|true|yes|on)$'; keepWhenUnset = $true; weakens = 'turned-on'; alertOn = 'weaken'
                    label = 'Accept bundles signed the old way'; help = 'Off (the default): a bundle must be signed with a trusted signing key. On: a bundle signed with the retired certificate is accepted too. A failed read counts as OFF.' }
        [ordered]@{ key = 'DownlinkAllowRetraction'; kind = 'knob'; type = 'bool'; default = $false; failSafe = $false
                    global = 'PIM_DownlinkAllowRetraction'; legacyEnv = @('PIM_DOWNLINK_ALLOW_RETRACTION'); importRole = 'downlink'; importMatch = '^(?i)(1|true|yes|on)$'; keepWhenUnset = $true; weakens = 'turned-on'; alertOn = 'weaken'
                    label = 'Let the managed-tenant pull remove rows'; help = 'Off (the default): a row that no longer reaches this tenant is only reported. On: the pull removes it, inside the removal budget. A failed read counts as OFF.' }
        # The managed tenant's OWN ring. Not a plain copy of a variable: the pull job's argument has two ring orders, so it is copied
        # by Copy-PimDownlinkRingToStore only (never by the general import: no legacyEnv), and only when the argument is
        # unambiguous. Not stored = the job's own argument, as before. A failed read is no ring at all: the pull stops.
        [ordered]@{ key = 'DownlinkRing'; kind = 'knob'; type = 'count'; max = 9; default = $null; failSafe = $null
                    global = 'PIM_DownlinkRing'; legacyEnv = @(); importRole = 'downlink'; keepWhenUnset = $true; weakens = 'lowered'; alertOn = 'weaken'
                    label = 'Ring of this managed tenant'; help = 'For a managed tenant: 0 (dev) receives every change first, 1 (test), 2 (broad) only what is released to everybody. A lower number receives more, and earlier. Not set: the ring the pull job was deployed with. A failed read stops the pull.' }
        # DATA-PIM-004: the DOORS of PIM Manager (framework 12.35 API-DOOR-1 / MCP-DOOR-1, AUTH-MODERN-1). Every change alerts.
        [ordered]@{ key = 'ApiAppsOpen'; kind = 'door'; type = 'bool'; default = $false; failSafe = $false
                    global = 'PIM_ApiAppsOpen'; legacyEnv = @('PIM_API_APPS_OPEN'); weakens = 'on'; alertOn = 'change'
                    label = 'REST application API (/api/app)'; help = 'Closed (the default): every /api/app call answers 404. A failed read counts as CLOSED.' }
        [ordered]@{ key = 'McpOpen'; kind = 'door'; type = 'bool'; default = $false; failSafe = $false
                    global = 'PIM_McpOpen'; legacyEnv = @('PIM_MCP_OPEN'); weakens = 'on'; alertOn = 'change'
                    label = 'MCP server (/mcp)'; help = 'Closed (the default): /mcp answers 404. A failed read counts as CLOSED.' }
        [ordered]@{ key = 'HostedIdTokenFallback'; kind = 'door'; type = 'bool'; default = $true; failSafe = $true
                    global = 'PIM_HostedIdTokenFallback'; legacyEnv = @('PIM_HOSTED_ID_TOKEN_FALLBACK'); weakens = 'on'; alertOn = 'change'
                    label = 'Sign-in: accept the ID token when no access token is present'; help = 'On (the shipped default) for an install whose sign-in does not request the API scope yet. A failed read keeps the shipped default (on).' }
    )
}

function Get-PimUplinkBlockCatalog {
    <#
      PURE. LITERALS. DATA-PIM-011: every part of the reports to Invardia that has its own switch -> { name; env; mode }.
        name  the entry name in the governed setting 'UplinkBlocks' (<name>=on|off), lower case
        env   the environment name that switched it until now (the copy reads it; Get-PimUplinkSwitchOwnText in this release)
        mode  'out'  sent unless it is switched off
              'in'   sent only when it is switched on (Invardia has not said the field is live)
              'auto' not named = the part's own rule decides (Pipeline: by update ring); on / off win over it
      A new switch gets a line here; a name that is not here cannot be switched (tests/Test-PimDataInSqlUplink.ps1 finds it).
    #>
    $out = 'ADDITIVE ALERTS BUILDPOOL BUNDLEKIND BUNDLEKINDATUTC COLLECTIONS CONVERGENCE DATABASE ENGINE ENVNAME FEATURESCHANGED FIRSTADMINSEED FIXKIND FRAMEWORKRELEASE GROUPSRECORD HEALTH ' +
           'IMAGEPRUNE IMAGEUPDATE JOBS LASTRUN LASTRUNBYVERSION LICENCEUSAGE MAIL PERMSNAPSHOT PROGRESS PUBLISHED RELEASEEVIDENCE REVISIONS RINGSOURCE RUNNINGIMAGES ' +
           'SECURITY SETUP_EXTENDED SETUPSTEPS SHAREDCOMPONENTS SIGNIN SIZING SQLACCESS SUPPORTQUERY TRUSTFIELDS TRUSTLAYER UPDATE UPDATENOWFIELDS UPDATEPENDING ' +
           'UPDATEVERSIONS UPLINKBACKLOG V5FIELDS WEBAPPIDLE WORKERMETADATABLOCK'
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($n in @($out -split ' ')) { $list.Add([pscustomobject]@{ name = $n.ToLowerInvariant(); env = "PIM_UPLINK_$n"; mode = 'out' }) }
    foreach ($n in 'ReleaseControl', 'ScopeStability', 'SupportSqlAccess') { $list.Add([pscustomobject]@{ name = $n.ToLowerInvariant(); env = "PIM_Telemetry_$n"; mode = 'out' }) }
    foreach ($n in 'CLOSEDESTIMATE', 'HEALTHNAMES', 'HUNGSTOPS', 'RESOURCEGROUP', 'SOURCES', 'WARNINGS') { $list.Add([pscustomobject]@{ name = $n.ToLowerInvariant(); env = "PIM_UPLINK_$n"; mode = 'in' }) }
    $list.Add([pscustomobject]@{ name = 'pipeline'; env = 'PIM_UPLINK_PIPELINE'; mode = 'auto' })
    return @($list.ToArray())
}

function ConvertTo-PimUplinkBlockMap {
    <# PURE. A checked 'blocks' list (<name>=on|off ...) -> hashtable name -> 'on' | 'off'. A name listed twice: off wins. #>
    param([AllowNull()][object]$Value)
    $m = @{}
    foreach ($x in @($Value)) {
        if ("$x" -notmatch '^\s*([a-z0-9_*]+)\s*=\s*(on|off)\s*$') { continue }
        $n = $Matches[1].ToLowerInvariant(); $s = $Matches[2].ToLowerInvariant()
        if (-not $m.ContainsKey($n) -or $s -eq 'off') { $m[$n] = $s }
    }
    return $m
}

function Get-PimUplinkBlockRank {
    <# PURE. How much one part sends under -Map: 0 = nothing (off), 1 = its own rule (auto, not named), 2 = sent. #>
    param([Parameter(Mandatory)][object]$Block, [AllowNull()][hashtable]$Map)
    $s = ''; if ($null -ne $Map) { if ($Map.ContainsKey('*')) { $s = "$($Map['*'])" } elseif ($Map.ContainsKey("$($Block.name)")) { $s = "$($Map["$($Block.name)"])" } }
    if ($s -eq 'off') { return 0 }
    if ($s -eq 'on') { return 2 }
    switch ("$($Block.mode)") { 'in' { return 0 } 'auto' { return 1 } default { return 2 } }
}

function Join-PimUplinkBlockTightest {
    <# PURE. Two lists -> the list that sends the LESS of the two, part by part. An entry equal to the shipped default is not kept, except an explicit off of either. #>
    param([AllowNull()][object]$A, [AllowNull()][object]$B)
    $ma = ConvertTo-PimUplinkBlockMap $A; $mb = ConvertTo-PimUplinkBlockMap $B
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($b0 in @(Get-PimUplinkBlockCatalog | Sort-Object -Property name)) {
        $n = "$($b0.name)"
        $r = [Math]::Min((Get-PimUplinkBlockRank -Block $b0 -Map $ma), (Get-PimUplinkBlockRank -Block $b0 -Map $mb))
        if ($r -eq 0) { if ("$($ma[$n])" -eq 'off' -or "$($mb[$n])" -eq 'off') { $out.Add("$n=off") } }
        elseif ($r -eq 2 -and "$($b0.mode)" -ne 'out') { $out.Add("$n=on") }
    }
    return @($out.ToArray())
}

function ConvertTo-PimUplinkSwitchWord {
    <# PURE. The text a switch held in an environment -> 'off' (0 / false / off / no), 'on' (1 / true / on / yes) or '' (empty, any other text): the words every reader has always used. #>
    param([AllowNull()][object]$Text)
    $t = "$Text".Trim()
    if ($t -match '^(?i)(0|false|off|no)$') { return 'off' }
    if ($t -match '^(?i)(1|true|on|yes)$') { return 'on' }
    return ''
}

function Get-PimUplinkBlocksFromEnvironment {
    <# PURE. The switches one container holds (-Values: its name/value pairs) -> the 'blocks' list that says the same. An 'on' of a part that is on by default says nothing and is left out. #>
    param([AllowNull()][object]$Values)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($b0 in @(Get-PimUplinkBlockCatalog | Sort-Object -Property name)) {
        $v = $null; $en = "$($b0.env)"
        if ($Values -is [System.Collections.IDictionary]) { if ($Values.Contains($en)) { $v = $Values[$en] } } elseif ($Values -and $Values.PSObject.Properties[$en]) { $v = $Values.PSObject.Properties[$en].Value }
        $w = ConvertTo-PimUplinkSwitchWord $v
        if ($w -eq 'off' -or ($w -eq 'on' -and "$($b0.mode)" -ne 'out')) { $out.Add("$($b0.name)=$w") }
    }
    return @($out.ToArray())
}

function Get-PimUpdateJobCopyCatalog {
    <#
      PURE. LITERALS. DATA-PIM-011, the EXPAND step of the update settings: the values the UPDATE JOB carries, copied into
      pim.Setting by the updater on every run (audited, read back, history kept). NOTHING READS THESE ROWS IN THIS RELEASE: the
      job's own value decides, exactly as before. That is on purpose --
        * setup, the roll-back after a red smoke and Invardia's support tools set and clear a hold ON THE JOB, also when the
          database cannot be reached; a stored "held" cannot be told apart from a hold that was just lifted there;
        * an older updater (one more run before it rolls itself, or a roll-back) reads the job only;
        * so a failed read can neither lift a hold, start an update nor stop a security update.
      They are therefore NOT in Get-PimGovernedSettingCatalog: no reader takes them, the Settings page does not list them, and
      Set-PimGovernedSetting refuses them from anybody but the copy (a value stored by a person would do nothing).
        type 'text' = the job's text exactly as it is; an unreadable day pattern stays unreadable (it closes code updates).
        importMatch  UpdateHold: only '1' holds; any other text never did.
    #>
    @(
        [ordered]@{ key = 'UpdateHold'; type = 'bool'; default = $false; legacyEnv = @('PIM_UPDATE_HOLD'); importMatch = '^1$' }
        [ordered]@{ key = 'UpdateWindow'; type = 'text'; default = $null; legacyEnv = @('PIM_UPDATE_WINDOW') }
        [ordered]@{ key = 'UpdateNightlyUtc'; type = 'text'; default = $null; legacyEnv = @('PIM_UPDATE_NIGHTLY_UTC') }
        [ordered]@{ key = 'UpdateNightlyDays'; type = 'text'; default = $null; legacyEnv = @('PIM_UPDATE_NIGHTLY_DAYS') }
        [ordered]@{ key = 'UpdateNow'; type = 'text'; default = $null; legacyEnv = @('PIM_UPDATE_NOW') }
        # three switches of an updater step that protects the install (off = the step does not run)
        [ordered]@{ key = 'UpdateSecretsToKeyVault'; type = 'text'; default = $null; legacyEnv = @('PIM_UPDATE_SECRETS_TO_KV') }
        [ordered]@{ key = 'UpdateWebTrim'; type = 'text'; default = $null; legacyEnv = @('PIM_WEB_TRIM') }
        [ordered]@{ key = 'UpdateSupportLegacyOwner'; type = 'text'; default = $null; legacyEnv = @('PIM_SUPPORT_LEGACY_OWNER') }
    ) | ForEach-Object { $_['kind'] = 'job'; $_['importRole'] = 'updater'; $_['weakens'] = 'none'; $_['alertOn'] = 'none'; $_['label'] = "$($_.key) (copy of the update job's value)"; $_ }
}

function Get-PimGovernedSettingDefinition {
    <# PURE. The definition of -Key, also by its global name (PIM_AccountDisableEnabled) or a legacy env name. $null when unknown. #>
    param([Parameter(Mandatory)][string]$Key)
    $k = "$Key".Trim()
    foreach ($d in @(Get-PimGovernedSettingCatalog)) {
        if ("$($d.key)" -ieq $k -or "$($d.global)" -ieq $k -or (@($d.legacyEnv) | Where-Object { "$_" -ieq $k })) { return $d }
    }
    return $null
}

function ConvertTo-PimGovernedSettingValue {
    <#
      PURE. One raw value -> @{ ok; set; value; error } for -Definition. set = $false: "not set" (null / blank / empty list).
      -ForWrite is strict (a flag / bool must be a real boolean, a count a whole number, every list entry well formed);
      without it the reading is lenient the way the old readers were (the words true / 1 / yes / on).
    #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Value, [switch]$ForWrite)
    $d = $Definition
    $bad = { param($why) [pscustomobject]@{ ok = $false; set = $false; value = $null; error = "$why" } }
    $unset = [pscustomobject]@{ ok = $true; set = $false; value = $null; error = '' }
    if ($null -eq $Value) { return $unset }
    if ($Value -is [string] -and -not $Value.Trim()) { return $unset }
    switch ("$($d.type)") {
        { $_ -in @('flag', 'bool') } {
            if ($Value -is [bool]) { return [pscustomobject]@{ ok = $true; set = $true; value = [bool]$Value; error = '' } }
            if ($ForWrite) { return (& $bad 'true or false (a JSON boolean) is required') }
            $s = "$Value".Trim().ToLowerInvariant()
            if ($s -in @('1', 'true', 'yes', 'y', 'on', 'enable', 'enabled')) { return [pscustomobject]@{ ok = $true; set = $true; value = $true; error = '' } }
            if ($s -in @('0', 'false', 'no', 'n', 'off', 'disable', 'disabled')) { return [pscustomobject]@{ ok = $true; set = $true; value = $false; error = '' } }
            return (& $bad "'$s' is neither true nor false")
        }
        'count' {
            $n = 0
            if ($Value -is [int] -or $Value -is [long]) { $n = [long]$Value }
            elseif ($Value -is [double] -or $Value -is [decimal]) { if ([math]::Floor([double]$Value) -ne [double]$Value) { return (& $bad 'a whole number is required') }; $n = [long]$Value }
            elseif ($ForWrite) { return (& $bad 'a whole number (a JSON number) is required') }
            elseif (-not [long]::TryParse("$Value".Trim(), [ref]$n)) { return (& $bad "'$Value' is not a whole number") }
            if ($null -ne $d.max -and ($n -lt 0 -or $n -gt [int]$d.max)) { return (& $bad "a number from 0 to $($d.max) is required") }
            if ($n -lt 0) { if ($ForWrite) { return (& $bad 'must be 0 or more') }; $n = 0 }   # a negative read counts as 0, the stricter reading
            if ($n -gt 100000) { return (& $bad 'the number is too large') }
            return [pscustomobject]@{ ok = $true; set = $true; value = [int]$n; error = '' }
        }
        'blocks' {
            # <name>=on|off, only names of the catalogue. A WRITE refuses anything else and a name that is both on and off; a
            # read of a damaged list is NOT usable, so the fail-safe value applies (nothing switchable is sent).
            $known = @(Get-PimUplinkBlockCatalog | ForEach-Object { "$($_.name)" })
            $bm = [ordered]@{}
            $bsrc = if ($Value -is [string]) { @("$Value" -split '[,;|\s]+') } else { @($Value) }
            foreach ($x in $bsrc) {
                $t = "$x".Trim().ToLowerInvariant()
                if (-not $t) { continue }
                if ($t -notmatch '^([a-z0-9_]+)=(on|off)$') { return (& $bad "'$t' is not <name>=on or <name>=off") }
                $bn = $Matches[1]; $bs = $Matches[2]
                if ($known -notcontains $bn) { return (& $bad "'$bn' is not a part that can be switched (known: $($known -join ', '))") }
                if ($bm.Contains($bn) -and "$($bm[$bn])" -ne $bs) { return (& $bad "'$bn' is both on and off") }
                $bm[$bn] = $bs
            }
            if ($bm.Count -eq 0) { return $unset }
            return [pscustomobject]@{ ok = $true; set = $true; value = @($bm.Keys | Sort-Object | ForEach-Object { "$_=$($bm[$_])" }); error = '' }
        }
        'text' {
            # stored as a JSON array with ONE entry: the procedure takes no bare JSON string (ISJSON of a scalar is 0)
            $tv = @($Value)
            if ($tv.Count -ne 1 -or ($ForWrite -and -not ($tv[0] -is [string]))) { return (& $bad 'one text value is required') }
            $s = "$($tv[0])".Trim()
            if (-not $s) { return $unset }
            if ($s.Length -gt 100 -or $s -match '[\x00-\x1f]') { return (& $bad 'the text is too long or holds control characters') }
            return [pscustomobject]@{ ok = $true; set = $true; value = $s; error = '' }
        }
        { $_ -in @('ids', 'emails') } {
            $items = New-Object System.Collections.Generic.List[string]
            $src = if ($Value -is [string]) { @("$Value" -split '[,;|\s]+') } else { @($Value) }
            foreach ($x in $src) {
                if ($null -eq $x) { continue }
                if ($ForWrite -and -not ($x -is [string])) { return (& $bad 'every entry must be text') }
                $t = "$x".Trim().ToLowerInvariant()
                if (-not $t) { continue }
                # a read keeps an entry as it is written (the old readers compared text); a WRITE takes well-formed entries only
                if ("$($d.type)" -eq 'ids') {
                    $gid = [guid]::Empty
                    if ([guid]::TryParse($t, [ref]$gid)) { $t = $gid.ToString() } elseif ($ForWrite) { return (& $bad "'$t' is not a tenant id (a GUID)") }
                } elseif ($ForWrite -and $t -notmatch '^[^@\s<>"'',;]+@[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$') { return (& $bad "'$t' is not an e-mail address") }
                if (-not $items.Contains($t)) { $items.Add($t) }
            }
            if ($items.Count -gt 50) { return (& $bad 'at most 50 entries') }
            if ($items.Count -eq 0) { return $unset }
            return [pscustomobject]@{ ok = $true; set = $true; value = @($items.ToArray()); error = '' }
        }
    }
    if ("$($d.type)" -eq 'keyids') {
        # case matters in a key id. A read drops anything that is not a key id (never widened to "any key"); a WRITE refuses it.
        $keys = New-Object System.Collections.Generic.List[string]
        foreach ($x in @(@($Value) | ForEach-Object { if ($null -ne $_) { "$_" -split '[,;\s]+' } })) {
            $t = "$x".Trim()
            if (-not $t) { continue }
            if ($t -cnotmatch '^[A-Za-z0-9_-]{43}$') { if ($ForWrite) { return (& $bad "'$t' is not a signing key id (43 characters of base64url)") }; continue }
            if (-not $keys.Contains($t)) { $keys.Add($t) }
        }
        if ($keys.Count -gt 50) { return (& $bad 'at most 50 entries') }
        if ($keys.Count -eq 0) { return $unset }
        return [pscustomobject]@{ ok = $true; set = $true; value = @($keys.ToArray()); error = '' }
    }
    return (& $bad "unknown type '$($d.type)'")
}

function ConvertTo-PimGovernedSettingJson {
    <# PURE. A checked value -> the exact JSON text stored; $null for "not set". A list is always a JSON array. #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    switch ("$($Definition.type)") {
        { $_ -in @('flag', 'bool') } { if ([bool]$Value) { return 'true' } else { return 'false' } }
        'count' { return ([int]$Value).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'text' { return ('[' + (ConvertTo-Json -InputObject "$Value" -Compress) + ']') }
        default {
            $a = @(@($Value) | Where-Object { "$_".Trim() })
            if ($a.Count -eq 0) { return $null }
            return ('[' + (@($a | ForEach-Object { ConvertTo-Json -InputObject "$_" -Compress }) -join ',') + ']')
        }
    }
}

function ConvertFrom-PimGovernedSettingJson {
    <#
      PURE. Stored JSON text -> @{ ok; set; value; error } (ConvertTo-PimGovernedSettingValue of the parsed value). A switch
      (flag / bool) counts from the store ONLY as a real JSON boolean -- what the one writer stores; the text "true", 1 or
      "on" in a row is NOT usable (the fail-safe value applies), so a hand-made row cannot open a door.
    #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Json)
    if ($null -eq $Json -or $Json -is [System.DBNull] -or -not "$Json".Trim()) { return [pscustomobject]@{ ok = $true; set = $false; value = $null; error = '' } }
    $v = $null
    try { $v = ConvertFrom-Json -InputObject "$Json" } catch { return [pscustomobject]@{ ok = $false; set = $false; value = $null; error = 'the stored value is not JSON' } }
    $strict = ("$($Definition.type)" -in @('flag', 'bool'))
    return (ConvertTo-PimGovernedSettingValue -Definition $Definition -Value $v -ForWrite:$strict)
}

function Test-PimGovernedSettingWeakens {
    <#
      PURE. Does the change -Before -> -After (typed values, $null = not set) WEAKEN the control? -> @{ weakens; why }.
        on       now true where it was not (for a flag: an explicit OFF that is cleared weakens too -- not set may mean on)
        higher   a cap that is raised, or removed (not set = no lowering at all)
        added    an entry added to the list
        removed  an entry removed from the list
        sends-more  a part of the reports to Invardia that was not sent and now is (per part, 'not named' = its shipped default)
        turned-on / turned-off / raised   the same, with 'not set' counted as the shipped default (so clearing an explicit
                 value weakens when the default is the weaker one, and setting the default explicitly does not)
    #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Before, [AllowNull()][object]$After)
    $d = $Definition
    $effB = if ($null -eq $Before) { $d.default } else { $Before }; $effA = if ($null -eq $After) { $d.default } else { $After }
    switch ("$($d.weakens)") {
        'turned-on'  { if ($effA -eq $true -and $effB -ne $true) { return [pscustomobject]@{ weakens = $true; why = "$($d.key) switched ON" } } }
        'turned-off' { if ($effA -eq $false -and $effB -ne $false) { return [pscustomobject]@{ weakens = $true; why = "$($d.key) switched OFF" } } }
        'raised'     { if ([int]$effA -gt [int]$effB) { return [pscustomobject]@{ weakens = $true; why = "$($d.key) raised from $effB to $effA" } } }
        'lowered'    {
            if ($null -ne $Before -and $null -eq $After) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): $Before was cleared (what the job was deployed with decides again)" } }
            if ($null -ne $Before -and $null -ne $After -and [int]$After -lt [int]$Before) { return [pscustomobject]@{ weakens = $true; why = "$($d.key) lowered from $Before to $After" } }
        }
        'on' {
            if ($After -eq $true -and $Before -ne $true) { return [pscustomobject]@{ weakens = $true; why = "$($d.key) switched ON" } }
            if ("$($d.type)" -eq 'flag' -and $Before -eq $false -and $null -eq $After) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): the explicit OFF was cleared (not set is ON in a test tenant)" } }
        }
        'higher' {
            if ($null -ne $Before -and $null -eq $After) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): the lower limit of $Before was removed" } }
            if ($null -ne $Before -and $null -ne $After -and [int]$After -gt [int]$Before) { return [pscustomobject]@{ weakens = $true; why = "$($d.key) raised from $Before to $After" } }
        }
        'added' {
            $exact = ("$($d.type)" -eq 'keyids')   # two key ids that differ only in case are two keys
            $b = @(@($Before) | Where-Object { "$_".Trim() } | ForEach-Object { if ($exact) { "$_".Trim() } else { "$_".Trim().ToLowerInvariant() } })
            $new = @(@($After) | Where-Object { "$_".Trim() } | ForEach-Object { if ($exact) { "$_".Trim() } else { "$_".Trim().ToLowerInvariant() } } | Where-Object { $b -cnotcontains $_ })
            if ($new.Count) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): added $($new -join ', ')" } }
        }
        'removed' {
            $a = @(@($After) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
            $gone = @(@($Before) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $a -notcontains $_ })
            if ($gone.Count) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): removed $($gone -join ', ')" } }
        }
        'sends-more' {
            $mb = ConvertTo-PimUplinkBlockMap $Before; $ma = ConvertTo-PimUplinkBlockMap $After
            $more = @(Get-PimUplinkBlockCatalog | Where-Object { (Get-PimUplinkBlockRank -Block $_ -Map $ma) -gt (Get-PimUplinkBlockRank -Block $_ -Map $mb) } | ForEach-Object { "$($_.name)" })
            if ($more.Count) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): now also sends $($more -join ', ')" } }
        }
    }
    return [pscustomobject]@{ weakens = $false; why = '' }
}

# ---- the SQL ----------------------------------------------------------------------------------------------------------
function Get-PimGovernedSettingTableDdl {
    <# PURE. The temporal table + its history table. Idempotent (IF OBJECT_ID ... IS NULL). One batch. #>
@"
IF SCHEMA_ID('pim') IS NULL BEGIN BEGIN TRY EXEC ('CREATE SCHEMA pim AUTHORIZATION dbo'); END TRY BEGIN CATCH IF SCHEMA_ID('pim') IS NULL EXEC ('CREATE SCHEMA pim'); END CATCH END;
IF OBJECT_ID('pim.Setting') IS NULL
BEGIN
    CREATE TABLE pim.Setting (
        Scope       NVARCHAR(20)  NOT NULL CONSTRAINT DF_pim_Setting_Scope DEFAULT N'install',
        ScopeId     NVARCHAR(100) NOT NULL CONSTRAINT DF_pim_Setting_ScopeId DEFAULT N'self',
        [Key]       NVARCHAR(200) NOT NULL,
        ValueJson   NVARCHAR(MAX) NULL,
        ChangedBy   NVARCHAR(200) NOT NULL,
        Reason      NVARCHAR(400) NOT NULL,
        ChangedUtc  DATETIME2     NOT NULL CONSTRAINT DF_pim_Setting_Changed DEFAULT SYSUTCDATETIME(),
        ValidFrom   DATETIME2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL,
        ValidTo     DATETIME2 GENERATED ALWAYS AS ROW END HIDDEN NOT NULL,
        PERIOD FOR SYSTEM_TIME (ValidFrom, ValidTo),
        CONSTRAINT PK_pim_Setting PRIMARY KEY (Scope, ScopeId, [Key]),
        CONSTRAINT CK_pim_Setting_Scope CHECK (Scope IN (N'install'))
    ) WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = pim.SettingHistory));
END
"@
}

function Get-PimGovernedSettingWriterTriggerSql {
    <# PURE. The one-writer guard: an AFTER trigger that refuses any write not made by pim.usp_SettingSet. Its own batch. #>
@"
CREATE OR ALTER TRIGGER pim.TR_Setting_OneWriter ON pim.Setting
AFTER INSERT, UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    IF ISNULL(TRY_CONVERT(INT, SESSION_CONTEXT(N'pim_setting_writer')), 0) <> 1
        THROW 51100, 'pim.Setting is written only by pim.usp_SettingSet: nothing was changed.', 1;
END
"@
}

function Get-PimGovernedSettingProcedureSql {
    <#
      PURE. pim.usp_SettingSet -- THE ONE WRITER. One transaction: read the value before (locked), write the row (or
      nothing when it is byte-for-byte unchanged), write the audit row (pim.AuditEvents, Action 'setting.change'), and
      return @changed / @beforeJson / @afterJson. ChangedBy and Reason are required. @ValueJson NULL = not set.
      Its own batch (CREATE OR ALTER keeps the grants).
    #>
    $act = Get-PimGovernedSettingAuditAction
@"
CREATE OR ALTER PROCEDURE pim.usp_SettingSet
    @Scope NVARCHAR(20), @ScopeId NVARCHAR(100), @Key NVARCHAR(200), @ValueJson NVARCHAR(MAX),
    @ChangedBy NVARCHAR(200), @Reason NVARCHAR(400), @ActorSource NVARCHAR(100) = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    -- DATA-IN-SQL-1 marker v1
    IF @ChangedBy IS NULL OR LTRIM(RTRIM(@ChangedBy)) = N'' THROW 51101, 'pim.usp_SettingSet: ChangedBy is required.', 1;
    IF @Reason IS NULL OR LTRIM(RTRIM(@Reason)) = N'' THROW 51102, 'pim.usp_SettingSet: Reason is required.', 1;
    IF @Key IS NULL OR LTRIM(RTRIM(@Key)) = N'' THROW 51103, 'pim.usp_SettingSet: Key is required.', 1;
    IF @ValueJson IS NOT NULL AND ISJSON(@ValueJson) = 0 AND TRY_CONVERT(FLOAT, @ValueJson) IS NULL AND @ValueJson NOT IN (N'true', N'false')
        THROW 51104, 'pim.usp_SettingSet: ValueJson is not JSON.', 1;
    DECLARE @before NVARCHAR(MAX) = NULL, @had BIT = 0;
    BEGIN TRANSACTION;
        SELECT @before = ValueJson, @had = 1 FROM pim.Setting WITH (UPDLOCK, HOLDLOCK)
         WHERE Scope = @Scope AND ScopeId = @ScopeId AND [Key] = @Key;
        IF @had = 1 AND ((@before IS NULL AND @ValueJson IS NULL)
                         OR (@before IS NOT NULL AND @ValueJson IS NOT NULL AND CAST(@before AS VARBINARY(MAX)) = CAST(@ValueJson AS VARBINARY(MAX))))
        BEGIN
            COMMIT TRANSACTION;
            SELECT CAST(0 AS BIT) AS changed, @before AS beforeJson, @ValueJson AS afterJson, CAST(1 AS BIT) AS existed;
            RETURN;
        END
        EXEC sp_set_session_context N'pim_setting_writer', 1;
        IF @had = 1
            UPDATE pim.Setting SET ValueJson = @ValueJson, ChangedBy = @ChangedBy, Reason = @Reason, ChangedUtc = SYSUTCDATETIME()
             WHERE Scope = @Scope AND ScopeId = @ScopeId AND [Key] = @Key;
        ELSE
            INSERT pim.Setting (Scope, ScopeId, [Key], ValueJson, ChangedBy, Reason, ChangedUtc)
            VALUES (@Scope, @ScopeId, @Key, @ValueJson, @ChangedBy, @Reason, SYSUTCDATETIME());
        EXEC sp_set_session_context N'pim_setting_writer', NULL;
        INSERT pim.AuditEvents (Actor, ActorSource, Action, Target, BeforeJson, AfterJson, Result)
        VALUES (@ChangedBy, @ActorSource, N'$act', @Key,
                N'{"value":' + ISNULL(@before, N'null') + N',"existed":' + CASE WHEN @had = 1 THEN N'true' ELSE N'false' END + N'}',
                N'{"value":' + ISNULL(@ValueJson, N'null') + N',"reason":"' + STRING_ESCAPE(@Reason, 'json') + N'"}',
                N'ok');
    COMMIT TRANSACTION;
    SELECT CAST(1 AS BIT) AS changed, @before AS beforeJson, @ValueJson AS afterJson, @had AS existed;
END
"@
}

function Initialize-PimGovernedSettingStore {
    <#
      Creates the table, the one-writer trigger and the procedure. Idempotent. NEVER throws (a store must still open):
      the result says what is in place. -Exec { param($sql) } is the test seam.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Exec = $null)
    $run = if ($Exec) { $Exec } else { $csI = $ConnectionString; { param($sql) [void](Invoke-PimSqlNonQuery -ConnectionString $csI -Sql $sql) } }
    $done = New-Object System.Collections.Generic.List[string]; $err = ''
    foreach ($step in @(@('table', (Get-PimGovernedSettingTableDdl)), @('trigger', (Get-PimGovernedSettingWriterTriggerSql)), @('procedure', (Get-PimGovernedSettingProcedureSql)))) {
        try { & $run $step[1]; $done.Add($step[0]) }
        catch { $err = "$($step[0]): " + ((("$($_.Exception.Message)") -split "`n")[0]).Trim(); break }
    }
    if ($err) { Write-Warning "[store] the protection settings table pim.Setting is not complete -- $err. The governed settings read their fail-safe values until it is." }
    return [pscustomobject]@{ ok = (-not $err); done = @($done.ToArray()); error = $err }
}

function Read-PimGovernedSettingRows {
    <# The stored rows of this install: hashtable Key -> ValueJson text ($null for a row with no value). THROWS when the store cannot be read. -Query { param($sql, $params) } is the test seam. #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null, [ValidateSet('pim.Setting', 'pim.vw_WorkerGoverned')][string]$From = 'pim.Setting')
    $sql = 'SELECT [Key], ValueJson FROM pim.Setting WHERE Scope = @s AND ScopeId = @sid;'
    $p = @{ s = (Get-PimGovernedSettingScope); sid = (Get-PimGovernedSettingScopeId) }
    if ($From -ne 'pim.Setting') { $sql = 'SELECT [Key], ValueJson FROM pim.vw_WorkerGoverned;'; $p = @{} }   # the view has only this installation's
    $rows = if ($Query) { @(& $Query $sql $p) } else { @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql $sql -Parameters $p) }
    $out = @{}
    foreach ($r in $rows) { if ($null -ne $r) { $out["$($r.Key)"] = $(if ($null -eq $r.ValueJson -or $r.ValueJson -is [System.DBNull]) { $null } else { "$($r.ValueJson)" }) } }
    return $out
}

function Get-PimGovernedSettingAbsentSql {
    <#
      PURE. ACCESS-UPGRADE-GAP-1: is pim.Setting (and its history) PROVEN not to exist? OBJECT_ID alone is no proof: it is also NULL
      for a caller that may not see the object -- so absent = 1 only for a caller with SELECT on the whole schema pim.
    #>
    return "SELECT CASE WHEN OBJECT_ID(N'pim.Setting') IS NULL AND OBJECT_ID(N'pim.SettingHistory') IS NULL AND HAS_PERMS_BY_NAME(N'pim', N'SCHEMA', N'SELECT') = 1 THEN 1 ELSE 0 END AS tableAbsent;"
}

function Test-PimGovernedStoreAbsent {
    # did the last read of this process PROVE that the settings table does not exist yet? Any other failed read = $false.
    $c = $global:PIM_GovernedSettings
    return [bool](($c -is [System.Collections.IDictionary]) -and -not [bool]$c['ok'] -and $c['absent'] -eq $true)
}

function Update-PimGovernedSettingCache {
    <#
      Read the governed rows into $global:PIM_GovernedSettings = @{ ok; rows; atUtc; error; absent }. NEVER throws: a failed read
      is recorded as ok = $false, which makes every governed key read its failSafe value until the next good read.
      absent = $true (ok stays $false): the table is PROVEN not to exist yet -- the previous updater put this release's jobs on
      before this release's own updater made it. Only Get-PimGovernedSettingOrLegacy, Get-PimDownlinkRingInUse and
      Get-PimGovernedSettingOwnStricter use it.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $c = @{ ok = $false; rows = @{}; atUtc = [datetime]::UtcNow; error = ''; absent = $false }
    try {
        if (-not $Query -and -not "$ConnectionString".Trim()) { throw 'no store connection' }
        try { $c.rows = Read-PimGovernedSettingRows -ConnectionString $ConnectionString -Query $Query }
        catch {
            # WORKER-OWN-LIST-1: the server worker has no right on the table; it reads the few settings it goes by through its view
            if ("$($_.Exception.Message)" -notmatch 'permission was denied' -or -not (Get-Command Get-PimWorkerGovernedNames -ErrorAction SilentlyContinue) -or "$env:PIM_SCHED_INSTANCE".Trim() -notlike 'hybrid*') { throw }
            $first = $_
            try { $c.rows = Read-PimGovernedSettingRows -ConnectionString $ConnectionString -Query $Query -From 'pim.vw_WorkerGoverned'; $c['only'] = @(Get-PimWorkerGovernedNames) }
            catch { throw $first }   # the view is not there yet, or not for this identity: as before
        }
        $c.ok = $true
    } catch {
        $c.error = ((("$($_.Exception.Message)") -split "`n")[0]).Trim()
        if ($c.error -match 'pim\.Setting\b') {   # the server names the table: ask whether it is there at all
            try {
                $ab = @(if ($Query) { & $Query (Get-PimGovernedSettingAbsentSql) @{} } else { Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql (Get-PimGovernedSettingAbsentSql) -Parameters @{} })
                $c.absent = [bool]($ab.Count -eq 1 -and "$($ab[0].tableAbsent)" -eq '1')
            } catch { $c.absent = $false }
        }
        Write-Warning "[settings] the governed settings (pim.Setting) could not be read ($($c.error)) -- every one of them reads its fail-safe value."
    }
    $global:PIM_GovernedSettings = $c
    return $c
}

function Get-PimGovernedSettingOwnStricter {
    <#
      ACCESS-UPGRADE-GAP-1. The value a governed setting has while its table is PROVEN not to exist yet: the failSafe value, or
      this process's own variable (the catalog's legacyEnv names, the ones the import copies) when that is set, usable and
      STRICTER. Never weaker than the shipped fail-safe value, and never weaker than the previous release was with that variable.
      Every other state (a good read, a failed read without that proof) = the failSafe value, and nothing is read.
      The parts of the reports ('blocks') have their own reader and a failSafe value that is already the strictest one.
    #>
    param([Parameter(Mandatory)][object]$Definition)
    $d = $Definition
    $best = $d.failSafe
    if (-not (Test-PimGovernedStoreAbsent) -or "$($d.type)" -eq 'blocks') { return , $best }   # the comma keeps an empty list a list
    foreach ($en in @($d.legacyEnv)) {
        if (-not "$en".Trim()) { continue }
        $raw = [Environment]::GetEnvironmentVariable("$en")
        if (-not "$raw".Trim()) { continue }
        if ("$($d.importMatch)" -and "$raw".Trim() -notmatch "$($d.importMatch)") { continue }   # a spelling the old reader did not know
        $cv = ConvertTo-PimGovernedSettingValue -Definition $d -Value "$raw"
        if (-not $cv.ok -or -not $cv.set) { continue }                                              # not usable: never counts
        $v = $cv.value
        if ("$($d.type)" -eq 'emails') { $v = @(@($v) | Where-Object { (ConvertTo-PimGovernedSettingValue -Definition $d -Value @("$_") -ForWrite).ok }); if (-not $v.Count) { continue } }
        if ("$($d.weakens)" -eq 'raised' -and [int]$v -lt 1) { continue }                           # 0 hours meant 'not set'
        if ((Test-PimGovernedSettingWeakens -Definition $d -Before $best -After $v).weakens) { continue }
        $best = $v
    }
    return , $best
}

function Get-PimGovernedSettingState {
    <#
      The value of -Key in THIS process and where it comes from: @{ key; value; source; set; error }.
        source 'process' | 'store' | 'default' | 'failsafe'. See the read order at the top of this file.
      -ConnectionString + -MaxAgeSeconds: refresh the cache first when it is older than that (the Manager's 15 s cache).
      THROWS on a key that is not in the catalog (a programming error).
    #>
    param([Parameter(Mandatory)][string]$Key, [string]$ConnectionString = '', [int]$MaxAgeSeconds = -1)
    $d = Get-PimGovernedSettingDefinition -Key $Key
    if ($null -eq $d) { throw "Get-PimGovernedSettingState: '$Key' is not a governed setting (engine/_shared/PIM-GovernedSettings.ps1)" }
    $mk = { param($v, $src, $set, $err) [pscustomobject]@{ key = "$($d.key)"; value = $v; source = $src; set = [bool]$set; error = "$err"; default = $d.default; failSafe = $d.failSafe } }
    if ("$($d.global)") {
        $g = Get-Variable -Name "$($d.global)" -Scope Global -ValueOnly -ErrorAction SilentlyContinue
        $gc = ConvertTo-PimGovernedSettingValue -Definition $d -Value $g
        if ($gc.ok -and $gc.set) { return (& $mk $gc.value 'process' $true '') }
    }
    if ($MaxAgeSeconds -ge 0 -and "$ConnectionString".Trim()) {
        $c0 = $global:PIM_GovernedSettings
        $stale = (-not ($c0 -is [System.Collections.IDictionary])) -or (-not ($c0['atUtc'] -is [datetime])) -or (([datetime]::UtcNow - [datetime]$c0['atUtc']).TotalSeconds -ge $MaxAgeSeconds)
        if ($stale) { [void](Update-PimGovernedSettingCache -ConnectionString $ConnectionString) }
    }
    $c = $global:PIM_GovernedSettings
    if (-not ($c -is [System.Collections.IDictionary])) { return (& $mk $d.default 'default' $false '') }   # no store read in this process
    if (-not [bool]$c['ok']) { return (& $mk (Get-PimGovernedSettingOwnStricter -Definition $d) 'failsafe' $false "the store could not be read: $($c['error'])") }
    if ($c['only'] -and @($c['only']) -notcontains "$($d.key)") { return (& $mk $d.failSafe 'failsafe' $false 'this setting is not among what the server worker reads') }
    $rows = $c['rows']
    if (-not ($rows -is [System.Collections.IDictionary]) -or -not $rows.Contains("$($d.key)")) { return (& $mk $d.default 'default' $false '') }
    $sv = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $rows["$($d.key)"]
    if (-not $sv.ok) { return (& $mk $d.failSafe 'failsafe' $false "the stored value is not usable: $($sv.error)") }
    if (-not $sv.set) { return (& $mk $d.default 'default' $false '') }
    return (& $mk $sv.value 'store' $true '')
}

function Get-PimGovernedSettingValue {
    <# The typed value of -Key (see Get-PimGovernedSettingState). For a list wrap the call in @( ). #>
    param([Parameter(Mandatory)][string]$Key, [string]$ConnectionString = '', [int]$MaxAgeSeconds = -1)
    return (Get-PimGovernedSettingState -Key $Key -ConnectionString $ConnectionString -MaxAgeSeconds $MaxAgeSeconds).value
}

# ---- DATA-PIM-011: the ONE reader of the report switches -------------------------------------------------------------
function Get-PimUplinkSwitchOwnText {
    <#
      THE ONE environment read of the report switches (DATA-PIM-011, the expand step: this release copies them into the
      store; the read goes in the next one). -Block: a line of Get-PimUplinkBlockCatalog. 'on' | 'off' | ''.
    #>
    param([Parameter(Mandatory)][object]$Block)
    return (ConvertTo-PimUplinkSwitchWord ([Environment]::GetEnvironmentVariable("$($Block.env)")))
}

function Get-PimUplinkSwitchText {
    <#
      The switch of one part of the reports to Invardia: '1' (on), '0' (off) or '' (not named: the shipped default of the part
      applies). Every switch rule of the uplink takes this text, so the rules themselves are unchanged. -Name: the part
      (ADDITIVE, SignIn, ReleaseControl ...). In this order:
        1. $global:PIM_UplinkBlocks (in-process: a test) decides alone.
        2. OFF in this process's own environment -> off. A part an install switched off is never sent: not before the copy
           ran, not after it, and not from a process whose own switch differs from the engine's (this release).
        3. the switches could not be read or copied (Update-PimUplinkSwitchCache, Set-PimUplinkSwitchHold), or a failed store
           read -> off. -WhenUnread '' gives another answer for a use where nothing leaves the install.
        4. the stored row (pim.Setting 'UplinkBlocks'), also one that was reset to 'not set' -> what it says.
        5. no row at all (nothing was copied, nobody set it) -> ON in this process's own environment, else the default.
    #>
    param([Parameter(Mandatory)][string]$Name, [string]$WhenUnread = '0')
    $n = "$Name".Trim().ToLowerInvariant()
    $b0 = $null; foreach ($x in @(Get-PimUplinkBlockCatalog)) { if ("$($x.name)" -ceq $n) { $b0 = $x; break } }
    if ($null -eq $b0) { return '' }   # not switchable
    $say = { param($list) $m = ConvertTo-PimUplinkBlockMap $list; $v = $(if ($m.ContainsKey('*')) { "$($m['*'])" } else { "$($m[$n])" }); if ($v -eq 'on') { '1' } elseif ($v -eq 'off') { '0' } else { '' } }
    $st = Get-PimGovernedSettingState -Key 'UplinkBlocks'
    if ($st.source -eq 'process') { return (& $say $st.value) }
    $own = Get-PimUplinkSwitchOwnText -Block $b0
    if ($own -eq 'off') { return '0' }
    if ("$($global:PIM_UplinkSwitchHold)".Trim() -or $st.source -eq 'failsafe') { return $WhenUnread }
    if ($st.source -eq 'store') { return (& $say $st.value) }
    $c = $global:PIM_GovernedSettings
    if ($c -is [System.Collections.IDictionary] -and $c['rows'] -is [System.Collections.IDictionary] -and $c['rows'].Contains('UplinkBlocks')) { return '' }   # reset to 'not set'
    return $(if ($own -eq 'on') { '1' } else { '' })
}

function Set-PimUplinkSwitchHold {
    <# -Reason: from now on this process sends no switchable part (the switches are not known). '' = known again. #>
    param([AllowEmptyString()][string]$Reason = '')
    if ("$Reason".Trim() -and "$($global:PIM_UplinkSwitchHold)" -ne "$Reason") { Write-Warning "[uplink] the switches of the reports to Invardia are not known ($Reason) -- no part that can be switched off is sent until they are read" }
    $global:PIM_UplinkSwitchHold = "$Reason".Trim()
}

function Update-PimUplinkSwitchCache {
    <#
      Read the switches just before a report is built. A failed read holds every switchable part (Set-PimUplinkSwitchHold) and
      leaves the other governed settings of this process as they were read before. Returns whether they were read. Never throws.
      -CopyFailed '<why>': the updater could not copy the switches this run -- held, whatever the store says.
    #>
    param([AllowEmptyString()][AllowNull()][string]$ConnectionString = '', [string]$CopyFailed = '', [scriptblock]$Query = $null)
    $prev = $global:PIM_GovernedSettings
    $c = Update-PimGovernedSettingCache -ConnectionString "$ConnectionString" -Query $Query
    if (-not $c.ok) { $global:PIM_GovernedSettings = $prev; Set-PimUplinkSwitchHold -Reason $(if ("$($c.error)") { "$($c.error)" } else { 'the store could not be read' }); return $false }
    if ("$CopyFailed".Trim()) { $global:PIM_UplinkSwitchCopyFailed = "$CopyFailed".Trim() }
    Set-PimUplinkSwitchHold -Reason "$($global:PIM_UplinkSwitchCopyFailed)"
    return (-not "$($global:PIM_UplinkSwitchHold)")
}

function Get-PimGovernedSettingOrLegacy {
    <#
      DATA-PIM-011, the EXPAND step: a governed setting whose old variable still counts in THIS release while nothing is stored.
      The caller reads its own variable and hands the text in (-LegacyRaw); this file never reads it. Order:
        an in-process value                          -> that value (source 'process')
        the store read FAILED / an unusable value    -> the failSafe value (source 'failsafe') -- never the variable
        the table is PROVEN not to exist yet         -> as "no row" with -LegacyRaw set; without it the failSafe value (or this
                                                        process's own stricter one, Get-PimGovernedSettingOwnStricter)
        a row exists, also one with no value         -> the store decides (source 'store' or 'default')
        no row, or no store read in this process     -> -LegacyRaw when it is set (source 'environment', raw = the text as it
                                                        was written), else the default
      @{ key; value; source; raw; error }
    #>
    param([Parameter(Mandatory)][string]$Key, [AllowNull()][AllowEmptyString()][string]$LegacyRaw = '')
    $st = Get-PimGovernedSettingState -Key $Key
    $out = [pscustomobject]@{ key = $st.key; value = $st.value; source = "$($st.source)"; raw = ''; error = "$($st.error)" }
    $abs = ("$($st.source)" -eq 'failsafe' -and (Test-PimGovernedStoreAbsent))
    if (("$($st.source)" -ne 'default' -and -not $abs) -or -not "$LegacyRaw".Trim()) { return $out }
    if ($abs) { $out.error = '' }
    $c = $global:PIM_GovernedSettings
    if ($c -is [System.Collections.IDictionary] -and $c['rows'] -is [System.Collections.IDictionary] -and $c['rows'].Contains("$($st.key)")) { return $out }   # reset on purpose: the store decides
    $cv = ConvertTo-PimGovernedSettingValue -Definition (Get-PimGovernedSettingDefinition -Key $Key) -Value "$LegacyRaw"
    $out.source = 'environment'; $out.raw = "$LegacyRaw".Trim()
    if ($cv.ok -and $cv.set) { $out.value = $cv.value } elseif (-not $cv.ok) { $out.value = $st.failSafe; $out.error = "$($cv.error)" }
    return $out
}

function Send-PimGovernedSettingAlert {
    <#
      Raise the safety alert for one governed change. NEVER throws. Through Send-PimSafetyAlert (PIM-DisableGuard.ps1:
      the alert recipients + the alert feed) when it is loaded; else the change is recorded in the alert feed only
      (New-PimAlertRecord / Write-PimAlertFeedSql) and the result says it was not mailed. -Send { param($title, $detail) }
      is the test seam. Returns @{ raised; status; detail }.
    #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Before, [AllowNull()][object]$After,
          [string]$ChangedBy = '', [string]$Reason = '', [string]$Why = '', [string]$ConnectionString = '', [scriptblock]$Send = $null)
    $d = $Definition
    $fmt = { param($v) if ($null -eq $v) { 'not set' } elseif ($v -is [bool]) { if ($v) { 'on' } else { 'off' } } else { (@($v) -join ', ') } }
    $title = "Protection setting changed: $($d.label)"
    $detail = ("{0} ({1}) was changed from '{2}' to '{3}' by {4}. Reason: {5}.{6}" -f $d.label, $d.key, (& $fmt $Before), (& $fmt $After), $(if ($ChangedBy) { $ChangedBy } else { 'an unknown actor' }), $(if ($Reason) { $Reason } else { '-' }), $(if ($Why) { " This weakens a control: $Why." } else { '' }))
    try {
        if ($Send) { $r = & $Send $title $detail; return [pscustomobject]@{ raised = $true; status = "$(if ($r -and $r.status) { $r.status } else { 'sent' })"; detail = $detail } }
        if (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue) {
            $r = Send-PimSafetyAlert -Title $title -Detail $detail -Event 'setting-change' -Tab 'settings' -SwallowScope 'governed-setting-alert' -DebounceMinutes 0 `
                     -Headline 'A protection setting of PIM Manager was changed.' -Action 'Check that the change was intended. Every change is in the audit trail (setting.change).' `
                     -Who 'A SuperAdmin' -Problem $detail -Todo 'Confirm the change, or set it back on the Settings page.'
            return [pscustomobject]@{ raised = $true; status = "$($r.status)"; detail = $detail }
        }
        if ("$ConnectionString".Trim() -and (Get-Command New-PimAlertRecord -ErrorAction SilentlyContinue) -and (Get-Command Write-PimAlertFeedSql -ErrorAction SilentlyContinue)) {
            $sr = [ordered]@{ event = 'setting-change'; fired = $true; sent = 0; recipients = @(); reason = 'the mail sender is not loaded in this process' }
            [void](Write-PimAlertFeedSql -ConnectionString $ConnectionString -Record (New-PimAlertRecord -Event 'setting-change' -Title $title -Detail $detail -LinkTab 'settings' -SendResult $sr -Instance 'manager'))
            return [pscustomobject]@{ raised = $true; status = 'recorded'; detail = $detail }
        }
        Write-Warning "[settings] $title -- the alert could not be raised in this process (no sender, no feed): $detail"
        return [pscustomobject]@{ raised = $false; status = 'no-sender'; detail = $detail }
    } catch {
        Write-Warning "[settings] $title -- the alert failed: $($_.Exception.Message)"
        return [pscustomobject]@{ raised = $false; status = 'failed'; detail = $detail }
    }
}

function Get-PimGovernedSettingErrorText {
    <#
      PURE. What a person reads when the protection settings cannot be read or saved. An installation that comes from an older release
      has the new web app some minutes before the update job has made the table, the procedure and the rights on them: that is said in
      plain words with what finishes it. Every other fault keeps its own text.
    #>
    param([string]$Message = '')
    $m = ((("$Message") -split "`n")[0]).Trim()
    if ($m -match "Invalid object name 'pim\.Setting|Could not find stored procedure 'pim\.usp_SettingSet|permission was denied on the object '(usp_SettingSet|Setting)'") {
        return 'the update of this installation is not finished yet. The next run of the update job finishes it by itself; try again after that'
    }
    return $m
}

function Set-PimGovernedSetting {
    <#
      THE WRITER (the only one): checks -Value against the definition (strict), writes it through pim.usp_SettingSet
      (which writes the audit row), reads the cache again, and raises the alert when the change weakens the control
      (a door: on every change). -Reset writes "not set". NEVER throws; returns
        @{ ok; changed; key; before; after; weakens; why; alert; error }.
      -ChangedBy and -Reason are required (the procedure refuses without them).
      Seams: -Exec { param($sql, $params) -> rows } replaces SQL; -Send replaces the alert sender.
    #>
    param([Parameter(Mandatory)][string]$Key, [AllowNull()][object]$Value, [switch]$Reset,
          [Parameter(Mandatory)][string]$ChangedBy, [Parameter(Mandatory)][string]$Reason, [string]$ActorSource = '',
          [string]$ConnectionString = '', [scriptblock]$Exec = $null, [scriptblock]$Send = $null, [switch]$NoAlert)
    $res = [ordered]@{ ok = $false; changed = $false; key = $Key; before = $null; after = $null; weakens = $false; why = ''; alert = $null; error = '' }
    $d = Get-PimGovernedSettingDefinition -Key $Key
    # the copies of the update job's values are written by the copy only: a value stored by anybody else would do nothing
    if ($null -eq $d -and "$ChangedBy" -ceq (Get-PimGovernedSettingMirrorActor)) { $d = @(Get-PimUpdateJobCopyCatalog | Where-Object { "$($_.key)" -ieq "$Key".Trim() })[0] }
    if ($null -eq $d) { $res.error = "'$Key' is not a governed setting"; return [pscustomobject]$res }
    $res.key = "$($d.key)"
    if (-not "$ChangedBy".Trim() -or -not "$Reason".Trim()) { $res.error = 'who changes it and why are both required'; return [pscustomobject]$res }
    $json = $null; $typed = $null
    if (-not $Reset) {
        $c = ConvertTo-PimGovernedSettingValue -Definition $d -Value $Value -ForWrite
        if (-not $c.ok) { $res.error = "$($c.error)"; return [pscustomobject]$res }
        if ($c.set) { $typed = $c.value; $json = ConvertTo-PimGovernedSettingJson -Definition $d -Value $c.value }
    }
    $sql = 'EXEC pim.usp_SettingSet @Scope = @s, @ScopeId = @sid, @Key = @k, @ValueJson = @v, @ChangedBy = @by, @Reason = @why, @ActorSource = @src;'
    $p = @{ s = (Get-PimGovernedSettingScope); sid = (Get-PimGovernedSettingScopeId); k = "$($d.key)"; v = $json; by = "$ChangedBy".Trim(); why = "$Reason".Trim(); src = $(if ("$ActorSource".Trim()) { "$ActorSource".Trim() } else { $null }) }
    $row = $null
    try {
        $rows = if ($Exec) { @(& $Exec $sql $p) } else { @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql $sql -Parameters $p) }
        $row = @($rows | Where-Object { $null -ne $_ })[0]
    } catch { $res.error = "not saved: " + (Get-PimGovernedSettingErrorText -Message "$($_.Exception.Message)"); return [pscustomobject]$res }
    if ($null -eq $row) { $res.error = 'not saved: the procedure returned no result'; return [pscustomobject]$res }
    $bv = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $row.beforeJson
    $res.before = $(if ($bv.ok -and $bv.set) { $bv.value } else { $null })
    $res.after = $typed
    $res.changed = [bool]$row.changed
    $res.ok = $true
    # the cache of this process reads the new value at once
    if ($global:PIM_GovernedSettings -is [System.Collections.IDictionary] -and [bool]$global:PIM_GovernedSettings['ok'] -and $global:PIM_GovernedSettings['rows'] -is [System.Collections.IDictionary]) {
        $global:PIM_GovernedSettings['rows']["$($d.key)"] = $json
    }
    if ($res.changed) {
        $w = Test-PimGovernedSettingWeakens -Definition $d -Before $res.before -After $res.after
        $res.weakens = [bool]$w.weakens; $res.why = "$($w.why)"
        if (-not $NoAlert -and ($res.weakens -or "$($d.alertOn)" -eq 'change')) {
            $res.alert = Send-PimGovernedSettingAlert -Definition $d -Before $res.before -After $res.after -ChangedBy $ChangedBy -Reason $Reason -Why $res.why -ConnectionString $ConnectionString -Send $Send
        }
    }
    return [pscustomobject]$res
}

# ---- DATA-IN-SQL-1 point 3: the copy from an environment, kept in step on every run (never weaker) -------------------
function Get-PimGovernedSettingMirrorActor { <# PURE. LITERAL. ChangedBy of every row the copy writes: the rows it owns. #> 'system:updater' }

function Read-PimGovernedSettingOwners {
    <# Who last wrote each stored row of this install: hashtable Key -> ChangedBy. THROWS when the store cannot be read. -Query { param($sql, $params) } is the test seam. #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $sql = 'SELECT [Key], ChangedBy FROM pim.Setting WHERE Scope = @s AND ScopeId = @sid;'
    $p = @{ s = (Get-PimGovernedSettingScope); sid = (Get-PimGovernedSettingScopeId) }
    $rows = if ($Query) { @(& $Query $sql $p) } else { @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql $sql -Parameters $p) }
    $out = @{}
    foreach ($r in $rows) { if ($null -ne $r) { $out["$($r.Key)"] = "$($r.ChangedBy)" } }
    return $out
}

function Import-PimGovernedSettingsFromEnvironment {
    <#
      Run by the updater (step 2-ds) on EVERY run. The knobs and doors read ONLY pim.Setting (an environment value is never
      read for a value); the copy keeps its OWN rows in step with the environments, idempotent, but only ever TIGHTER once a
      row exists: a change that would weaken a protection is withheld (said, counted 'withheld') -- only a SuperAdmin on the
      Settings page weakens one (audited, alerted). For every governed key:
        * set in one of -Sources, no row yet          -> INSERTED through pim.usp_SettingSet (ChangedBy 'system:updater',
                                                          the Reason names the variable and the source: the audit row)
        * set, a row the copy wrote, another value     -> UPDATED the same way when it does not weaken; else withheld
        * set, a row the copy wrote, the same value    -> nothing written
        * NOT set anywhere, a row the copy wrote       -> CLEARED to "not set" (never deleted: pim.SettingHistory keeps the
                                                          old value) -- only when every source was read (-SourcesComplete)
                                                          and clearing does not weaken; else withheld (a setting marked
                                                          keepWhenUnset is never cleared: its deploy writes the store itself)
        * a row written by anybody else                -> never touched (the line says so)
        * who wrote the rows cannot be read            -> a row that exists is not touched this run (new keys still copied)
      Every write is read back and compared. Two sources that disagree: the value that APPLIED BEFORE wins -- an engine knob
      takes the engine job's value (role 'engine'), a door the Manager app's (role 'manager'); otherwise the first listed --
      and a WARNING is recorded in the result (warnings[] and a line; no alert, no block). A value
      that is not usable is NOT copied (the row stays as it is). NEVER throws: a failed copy is said (ok = $false) and
      nothing else is affected. Returns @{ ok; imported; updated; cleared; kept; skipped; withheld; warnings[]; lines[] }.
      The update job's own values (Get-PimUpdateJobCopyCatalog) are copied by the same rules from the source with role 'updater',
      in BOTH directions, and cleared only when the update job itself was read. For these the job ALWAYS wins, whoever wrote
      the row: a difference is overwritten and the audit row has before, after and "the update job decides". jobCopy in the
      result says if these copies are in step (the updater reports it when not: Register-PimUpdateJobCopyReport); such a failure
      does not turn ok to $false -- ok is about the settings whose STORED value decides (the updater holds report parts on it).
        -Sources  @( @{ name = 'the PIM Manager app'; role = 'manager'; values = @{ PIM_API_APPS_OPEN = '1'; ... } }, ... ) in
                  priority order after the role rule (role: 'engine' | 'manager' | 'updater' | 'downlink' | absent).
      Seams: -ReadRows { } -> hashtable Key -> json; -ReadOwners { } -> hashtable Key -> ChangedBy (with -ReadRows and no
      -ReadOwners, who wrote a row is unknown: existing rows are not touched); -Exec as Set-PimGovernedSetting.
    #>
    param([object[]]$Sources = @(), [string]$ConnectionString = '', [scriptblock]$ReadRows = $null, [scriptblock]$Exec = $null,
          [scriptblock]$ReadOwners = $null, [bool]$SourcesComplete = $true)
    $out = [ordered]@{ ok = $true; imported = 0; updated = 0; cleared = 0; kept = 0; skipped = 0; withheld = 0; warnings = @(); lines = @()
                      # the copies of the update job's values alone: ok, why not, and the keys where the job and the database differed
                      jobCopy = [pscustomobject]@{ ok = $false; why = 'the database could not be read'; differed = @() } }
    $lines = New-Object System.Collections.Generic.List[string]
    $jobBad = [System.Collections.Generic.List[string]]::new(); $jobDiff = [System.Collections.Generic.List[string]]::new()
    $warn = [System.Collections.Generic.List[string]]::new()
    $mine = Get-PimGovernedSettingMirrorActor
    $rows = $null
    try { $rows = if ($ReadRows) { & $ReadRows } else { Read-PimGovernedSettingRows -ConnectionString $ConnectionString } }
    catch { $out.ok = $false; $lines.Add("governed settings: the store could not be read, nothing copied this run ($((("$($_.Exception.Message)") -split "`n")[0]))"); $out.lines = @($lines.ToArray()); return [pscustomobject]$out }
    if (-not ($rows -is [System.Collections.IDictionary])) { $rows = @{} }
    $owners = $null
    try { $owners = if ($ReadOwners) { & $ReadOwners } elseif (-not $ReadRows) { Read-PimGovernedSettingOwners -ConnectionString $ConnectionString } else { $null } }
    catch { $owners = $null; $out.ok = $false; $lines.Add("governed settings: who wrote the stored values could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- values already in the table are not re-synced this run") }
    if ($null -ne $owners -and -not ($owners -is [System.Collections.IDictionary])) { $owners = $null }
    $readBack = { param($k) $rb = if ($ReadRows) { & $ReadRows } else { Read-PimGovernedSettingRows -ConnectionString $ConnectionString }; $rb[$k] }
    foreach ($d in @(@(Get-PimGovernedSettingCatalog) + @(Get-PimUpdateJobCopyCatalog))) {
        $key = "$($d.key)"
        $isJob = ("$($d.kind)" -eq 'job')
        $has = $rows.Contains($key)
        $cur = if ($has) { $rows[$key] } else { $null }
        $own = if ($null -ne $owners -and $owners.Contains($key)) { "$($owners[$key])" } else { '' }
        $isMine = ($has -and ($isJob -or $own -ceq $mine))   # a job copy: the update job wins, whoever wrote the row
        $found = @()
        # The value that APPLIED BEFORE wins: an engine knob was read by the engine job from its own environment, a door by the
        # Manager app from its own. A source marked with that role is taken first, whatever order the sources were listed in;
        # the rest keep their order. (A source without a role: the listed order alone, as before.)
        $wantRole = if ("$($d.kind)" -eq 'door') { 'manager' } else { 'engine' }
        $ordered = @(@($Sources | Where-Object { $null -ne $_ -and "$(Get-PimGovernedSourceRole $_)" -eq $wantRole }) + @($Sources | Where-Object { $null -ne $_ -and "$(Get-PimGovernedSourceRole $_)" -ne $wantRole }))
        if ("$($d.importRole)") {
            $onlyRole = "$($d.importRole)"
            # The managing tenant's own Manager pins its signing key: copied only when this store certainly has no pull job of its
            # own (every job read, none that runs the pull without saying which store) -- a pull must never inherit the Manager's keys.
            if ("$($d.importRoleWithout)" -and $SourcesComplete -and -not @($Sources | Where-Object { $null -ne $_ -and ("$(Get-PimGovernedSourceRole $_)" -eq $onlyRole -or [bool]$_.pullOfUnknownStore) }).Count) { $onlyRole = "$($d.importRoleWithout)" }
            $ordered = @($ordered | Where-Object { "$(Get-PimGovernedSourceRole $_)" -eq $onlyRole })   # DATA-PIM-011: only the container that read it
        }
        if ($isJob -and -not $ordered.Count) {
            if (-not $jobBad.Contains('the update job was not read')) { $jobBad.Add('the update job was not read'); $lines.Add('governed settings: the update job was not read this run -- the copies of its settings are left as they are (not cleared)') }
            $out.skipped++; continue
        }
        foreach ($s in $ordered) {
            if ($null -eq $s) { continue }
            $vals = $s.values
            if ("$($d.type)" -eq 'blocks') {   # DATA-PIM-011: all switches of one container are ONE value, copied in one step
                $bl = @(Get-PimUplinkBlocksFromEnvironment -Values $vals)
                if ($bl.Count) { $found += [pscustomobject]@{ source = "$($s.name)"; env = 'the report switches (PIM_UPLINK_* / PIM_Telemetry_*)'; raw = ($bl -join ';') } }
                continue
            }
            foreach ($en in @($d.legacyEnv)) {
                $v = $null
                if ($vals -is [System.Collections.IDictionary]) { if ($vals.Contains($en)) { $v = $vals[$en] } } elseif ($vals -and $vals.PSObject.Properties[$en]) { $v = $vals.PSObject.Properties[$en].Value }
                if ($null -ne $v -and "$v".Trim() -and (-not "$($d.importMatch)" -or "$v".Trim() -match "$($d.importMatch)")) { $found += [pscustomobject]@{ source = "$($s.name)"; env = $en; raw = "$v".Trim() } }
            }
        }
        # Two environments that hold DIFFERENT values for one setting: a warning in the result, every run it is so (no alert,
        # no block) -- the value that applied before is the one copied.
        if ($found.Count -gt 1) {
            $fz = @($found | ForEach-Object { $o0 = ConvertTo-PimGovernedSettingValue -Definition $d -Value $_.raw; if ($o0.ok -and $o0.set) { ConvertTo-PimGovernedSettingJson -Definition $d -Value $o0.value } else { "unusable:$($_.raw)" } } | Select-Object -Unique)
            if ($fz.Count -gt 1) {
                $wtxt = "governed settings: WARNING $key is set to different values in $(@($found | ForEach-Object { "$($_.env) in $($_.source)" }) -join ', ') -- $($found[0].source) is used (it applied this setting before); align the others"
                $warn.Add($wtxt); $lines.Add($wtxt)
            }
        }
        if (-not $found.Count) {
            # no longer set in any environment: the copy's row is cleared (not set), never deleted
            if (-not ($isMine -and $null -ne $cur -and "$cur".Trim())) { continue }
            if ([bool]$d.keepWhenUnset) { $out.skipped++; continue }
            if (-not $SourcesComplete -and -not $isJob) { $out.skipped++; $lines.Add("governed settings: $key is not set in the environments read this run, but not every environment could be read -- the copy is not cleared this run"); continue }
            $cb = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $cur
            $wk = Test-PimGovernedSettingWeakens -Definition $d -Before $(if ($cb.ok -and $cb.set) { $cb.value } else { $null }) -After $null
            if ($wk.weakens) { $out.skipped++; $out.withheld++; $lines.Add("governed settings: $key is no longer set in any environment, but clearing it would weaken a protection ($($wk.why)) -- NOT cleared; the stored value decides (a SuperAdmin changes it on the Settings page)"); continue }
            $whyC = if ($isJob) { $jobDiff.Add($key); "copy only, the update job decides: $(@($d.legacyEnv) -join ' / ') is not set on the update job, the database held a value -- the copy is cleared" } else { "copy kept in step: $(if ("$($d.type)" -eq 'blocks') { "$($d.label)" } else { @($d.legacyEnv) -join ' / ' }) is no longer set in any environment (cleared; the history keeps the old value)" }
            $w = Set-PimGovernedSetting -Key $key -Reset -ChangedBy $mine -Reason $whyC -ActorSource 'env-import' `
                     -ConnectionString $ConnectionString -Exec $Exec -NoAlert
            if (-not $w.ok) { if ($isJob) { $jobBad.Add("$key was not cleared ($($w.error))") } else { $out.ok = $false }; $lines.Add("governed settings: $key was NOT cleared ($($w.error)) -- the next run tries again"); continue }
            $back = $null; try { $back = & $readBack $key } catch { $back = 'unreadable' }
            if ($null -ne $back -and "$back".Trim()) { if ($isJob) { $jobBad.Add("$key reads back wrong after it was cleared") } else { $out.ok = $false }; $lines.Add("governed settings: $key was cleared but reads back as '$back' -- the next run tries again"); continue }
            $out.cleared++
            $lines.Add("governed settings: $key cleared in the store (no environment sets it any more), audited; read back equal")
            continue
        }
        if ($has -and -not $isMine) {
            $out.skipped++
            if ($null -ne $owners) { $out.kept++; $lines.Add("governed settings: $key was set by $(if ($own) { $own } else { 'somebody else' }), not by the copy -- left as it is") }
            continue
        }
        $first = $found[0]
        $cv = ConvertTo-PimGovernedSettingValue -Definition $d -Value $first.raw
        if (-not $cv.ok -or -not $cv.set) { $out.skipped++; if ($isJob) { $jobBad.Add("$($first.env) is not usable ($($cv.error))") }; $lines.Add("governed settings: $($first.env) in $($first.source) is not usable ($($cv.error)) -- NOT imported; $key $(if ($has) { 'keeps its stored copy' } else { 'keeps its default' })"); continue }
        if ($has -and "$($d.type)" -eq 'blocks') {
            # part by part, the one that sends LESS: one part that would be opened again never keeps another part's new OFF out
            $cbB = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $cur
            if (-not $cbB.ok) { $out.ok = $false; $out.skipped++; $lines.Add("governed settings: the stored $key is not usable ($($cbB.error)) -- nothing copied over it; a SuperAdmin sets it on the Settings page"); continue }
            $cbV = $(if ($cbB.set) { @($cbB.value) } else { @() })
            $tight = @(Join-PimUplinkBlockTightest -A $cbV -B $cv.value)
            if ((Test-PimGovernedSettingWeakens -Definition $d -Before $cbV -After $cv.value).weakens) { $out.withheld++; $lines.Add("governed settings: $($first.env) in $($first.source) would send more than the stored $key -- that part is NOT copied; the stored value decides (a SuperAdmin changes it on the Settings page)") }
            if (-not (Test-PimGovernedSettingWeakens -Definition $d -Before $tight -After $cbV).weakens) { $out.skipped++; continue }   # nothing tighter
            $cv = [pscustomobject]@{ ok = $true; set = [bool]$tight.Count; value = $tight; error = '' }
            if (-not $cv.set) {
                # only opt-ins were stored and none is set any more: the row says 'not set'
                $w = Set-PimGovernedSetting -Key $key -Reset -ChangedBy $mine -Reason "copy kept in step: $($first.env) in $($first.source) changed (settings move to the database)" -ActorSource 'env-import' -ConnectionString $ConnectionString -Exec $Exec -NoAlert
                if ($w.ok) { $out.cleared++; $lines.Add("governed settings: $key cleared in the store (its parts are no longer switched on in $($first.source)), audited") } else { $out.ok = $false; $lines.Add("governed settings: $key was NOT cleared ($($w.error)) -- the next run tries again") }
                continue
            }
        }
        $want = ConvertTo-PimGovernedSettingJson -Definition $d -Value $cv.value
        if ($has -and "$cur" -ceq "$want") { $out.skipped++; continue }   # in step
        if ($has) {
            # the store decides (the environment is never read for a value): a change in an environment may TIGHTEN the copy's
            # row, never weaken it -- otherwise editing a container would silently open a door or raise a cap again
            $cb = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $cur
            $wk = Test-PimGovernedSettingWeakens -Definition $d -Before $(if ($cb.ok -and $cb.set) { $cb.value } else { $null }) -After $cv.value
            if ($wk.weakens) { $out.skipped++; $out.withheld++; $lines.Add("governed settings: $($first.env) in $($first.source) would weaken a protection ($($wk.why)) -- NOT copied; the stored value decides (a SuperAdmin changes it on the Settings page)"); continue }
        }
        $differ = @($found | Where-Object { "$($d.type)" -ne 'blocks' } | Where-Object { $o = ConvertTo-PimGovernedSettingValue -Definition $d -Value $_.raw; (ConvertTo-PimGovernedSettingJson -Definition $d -Value $o.value) -cne $want })
        $why = if ($has) { "copy kept in step: $($first.env) in $($first.source) changed (settings move to the database)" } else { "copy of $($first.env) from $($first.source) (settings move to the database)" }
        # the audit row holds before and after; the reason says who decides, so the audit page and its export say it too
        if ($isJob) { if ($has) { $jobDiff.Add($key) }; $why = "copy only, the update job decides: $($first.env) from $($first.source)$(if ($has) { ' differed from the database -- the copy follows the job' })" }
        $w = Set-PimGovernedSetting -Key $key -Value $(if ("$($d.type)" -in @('flag', 'bool')) { [bool]$cv.value } else { $cv.value }) -ChangedBy $mine -Reason $why -ActorSource 'env-import' `
                 -ConnectionString $ConnectionString -Exec $Exec -NoAlert
        if (-not $w.ok) { if ($isJob) { $jobBad.Add("$key was not copied ($($w.error))") } else { $out.ok = $false }; $lines.Add("governed settings: $key was NOT copied from $($first.env) ($($w.error)) -- the next run tries again"); continue }
        $back = $null; try { $back = & $readBack $key } catch { $back = $null }
        $same = ("$back" -ceq "$want")
        if (-not $same) { if ($isJob) { $jobBad.Add("$key reads back as another value") } else { $out.ok = $false } }
        if ($has) { $out.updated++ } else { $out.imported++ }
        $lines.Add(("governed settings: {0} {1} = {2} from {3} ({4}) in the store, audited; {5}{6}" -f $key, $(if ($has) { 'updated' } else { 'imported' }), $want, $first.env, $first.source,
            $(if ($same -and $isJob) { "read back equal -- a copy: the update job's own value still decides" } elseif ($same) { 'read back equal -- the stored value decides, the environment value is not read' } else { "read back DIFFERS ('$back')" }),
            $(if ($differ.Count) { "; NOTE: $(@($differ | ForEach-Object { "$($_.env) in $($_.source)" }) -join ', ') held another value" } else { '' })))
    }
    $out.jobCopy = [pscustomobject]@{ ok = ($jobBad.Count -eq 0); why = (@($jobBad.ToArray()) -join '; '); differed = @($jobDiff.ToArray()) }
    $out.warnings = @($warn.ToArray())
    $out.lines = @($lines.ToArray())
    return [pscustomobject]$out
}

function Register-PimUpdateJobCopyReport {
    <#
      DATA-PIM-011: the copy of the update job's settings failed -> ONE warning a day for the heartbeat, through the updater's own
      register-once run report (Register-PimTrustStaleReport, PIM-JobLanes.ps1; the engine's uplink sends it). The update is not
      affected: the job's own values decide. NEVER throws. Returns @{ done; reason }: done = registered now or already today;
      not done (the database cannot be reached) = the caller tries again later in the run. Seams: -GetSetting / -SetSetting.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    try {
        if (-not (Get-Command Register-PimTrustStaleReport -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ done = $false; reason = 'the run report is not loaded' } }
        $csR = $ConnectionString
        if (-not $GetSetting -and -not "$csR".Trim()) { return [pscustomobject]@{ done = $false; reason = 'no database connection' } }
        if (-not $GetSetting) { $GetSetting = { param($n) Get-PimSqlSettingRaw -ConnectionString $csR -Name $n } }
        if (-not $SetSetting) { $SetSetting = { param($n, $v) Set-PimSqlSetting -ConnectionString $csR -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } }
        $day = $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $r = Register-PimTrustStaleReport -Job 'pim-update' -Part 'settings-copy' -Code 'UPDATE-SETTINGS-COPY-FAILED' -SinceUtc $day -NowUtc $NowUtc -GetSetting $GetSetting -SetSetting $SetSetting
        return [pscustomobject]@{ done = [bool]($r.registered -or "$($r.reason)" -eq 'already registered'); reason = "$(if ($r.registered) { 'registered' } else { $r.reason })" }
    } catch { return [pscustomobject]@{ done = $false; reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Get-PimGovernedSourceRole {
    <# PURE. The role of one import source: 'engine' (the engine job), 'manager' (the PIM Manager app), 'updater' (the update job), 'downlink' (the managed-tenant pull job of this store) or '' (any other). #>
    param([AllowNull()][object]$Source)
    if ($null -eq $Source) { return '' }
    $r = if ($Source -is [System.Collections.IDictionary]) { if ($Source.Contains('role')) { $Source['role'] } else { $null } } elseif ($Source.PSObject.Properties['role']) { $Source.role } else { $null }
    $t = "$r".Trim().ToLowerInvariant()
    if ($t -in @('engine', 'manager', 'updater', 'downlink')) { return $t }
    return ''
}

function Get-PimGovernedDownlinkSourceRole {
    <#
      PURE. 'downlink' when -Job (an ARM job object) is the managed-tenant pull job AND works on the store -StoreConnection names;
      else ''. The pull job is known by the script it runs, never by its name. The store is compared because a managing tenant can
      host the pull of ANOTHER tenant: what that job trusts belongs in that tenant's store, never in this one.
    #>
    param([AllowNull()][object]$Job, [AllowNull()][AllowEmptyString()][string]$StoreConnection)
    if ($null -eq $Job -or $null -eq $Job.properties -or $null -eq $Job.properties.template) { return '' }
    $cmd = @(foreach ($c in @($Job.properties.template.containers)) { if ($c) { @($c.command) + @($c.args) } }) -join ' '
    if ($cmd -notmatch '(?i)downlink-job-entry\.ps1') { return '' }
    $vals = Get-PimEnvironmentValueMap -Resource $Job
    $norm = { param($s) (("$s".Trim().ToLowerInvariant()) -replace '^tcp:', '') -replace ',\d+$', '' }
    $srv = & $norm $vals['PIM_SqlServer']; $db = "$($vals['PIM_SqlDatabase'])".Trim().ToLowerInvariant(); if (-not $db) { $db = 'pimplatform' }
    $csSrv = ''; $csDb = ''
    foreach ($kv in @("$StoreConnection" -split ';')) {
        $p = @("$kv" -split '=', 2); if ($p.Count -ne 2) { continue }
        switch -Regex ($p[0].Trim()) { '^(?i)(server|data source)$' { $csSrv = & $norm $p[1] } '^(?i)(database|initial catalog)$' { $csDb = $p[1].Trim().ToLowerInvariant() } }
    }
    if ($srv -and $srv -eq $csSrv -and $db -eq $csDb) { return 'downlink' }
    return ''
}

# ---- DATA-PIM-011: the managed tenant's own ring ----------------------------------------------------------------------
function Test-PimPullOfUnknownStore {
    <# PURE. $true when -Job runs the managed-tenant pull but its definition does not say which server it works on (absent, or a secret reference). #>
    param([AllowNull()][object]$Job)
    if ($null -eq $Job -or $null -eq $Job.properties -or $null -eq $Job.properties.template) { return $false }
    $cmd = @(foreach ($c in @($Job.properties.template.containers)) { if ($c) { @($c.command) + @($c.args) } }) -join ' '
    if ($cmd -notmatch '(?i)downlink-job-entry\.ps1') { return $false }
    return (-not "$((Get-PimEnvironmentValueMap -Resource $Job)['PIM_SqlServer'])".Trim())
}

function Get-PimDownlinkRingCopyMarker { <# PURE. LITERAL. The name in pim.Settings 'EnvImportDone' that says: the copied ring was read back. #> 'DownlinkRing' }

function Resolve-PimDownlinkJobRing {
    <#
      PURE. Which ring does a pull job's own DEFINITION (ARM shape) give the pull today? The same answer as
      downlink-job-entry.ps1, or a refusal -- never a guess:
        -SlaveRing <n> on the command line beats PIM_SlaveRing. The number is in the present order (0 dev, 1 test, 2 broad) only
        when PIM_RingOrder is dev-first; without it the job is older and the number is turned round (2 - n). PIM_SlaveRing is
        always in the present order.
      Refused (ok = $false): not exactly one container running the entry script with -File; a word on its command line that is
      not a known parameter with one value (an abbreviation, -SlaveRing:1, a value by position, a parameter given twice); a ring
      that is not one digit; an old-order number above 2; one of the two variables given twice, in another spelling or as a
      secret; no ring named at all. Returns @{ ok; ring; source; reason }.
    #>
    param([AllowNull()][object]$Job)
    $no = { param($why) [pscustomobject]@{ ok = $false; ring = $null; source = ''; reason = "$why" } }
    $tpl = $null; try { if ($Job) { $tpl = $Job.properties.template } } catch { $tpl = $null }
    if (-not $tpl) { return (& $no 'there is no job definition') }
    $cs = @(@($tpl.containers) | Where-Object { $_ })
    if ($cs.Count -ne 1) { return (& $no "the job has $($cs.Count) containers, not one") }
    $w = @(@($cs[0].command) + @($cs[0].args) | Where-Object { $null -ne $_ } | ForEach-Object { "$_" })
    $at = @(for ($i = 0; $i -lt $w.Count; $i++) { if ($w[$i] -match '(?i)(^|[\\/])downlink-job-entry\.ps1$') { $i } })
    if ($at.Count -ne 1 -or $at[0] -lt 1 -or $w[$at[0] - 1] -ine '-File') { return (& $no 'the job does not run the pull script as one plain -File command') }
    $known = @('Scenario', 'TenantId', 'SlaveRing', 'BaselineUrl', 'BaselineAccessToken', 'BaselineDocPath', 'CentralKillUrl', 'TenantBundleUrl', 'EngineScope', 'EngineMode', 'SlaveAdminPrefixes', 'AllowRetraction')
    $given = @{}
    for ($i = $at[0] + 1; $i -lt $w.Count; $i++) {
        $name = $(if ($w[$i] -match '^-([A-Za-z]+)$') { $Matches[1] } else { '' })
        if ($name -ieq 'WhatIfMode') { continue }
        if (-not $name -or $known -notcontains $name) { return (& $no 'the command line of the job holds a word that is not a known parameter written in full') }
        if ($given.ContainsKey($name.ToLowerInvariant())) { return (& $no "-$name is given twice") }
        if ($i + 1 -ge $w.Count -or $w[$i + 1] -match '^-[A-Za-z]') { return (& $no "-$name has no value") }
        $given[$name.ToLowerInvariant()] = $w[$i + 1]; $i++
    }
    $var = @{}
    foreach ($n in @('PIM_RingOrder', 'PIM_SlaveRing')) {
        $hits = @(@($cs[0].env) | Where-Object { $_ -and "$($_.name)" -ieq $n })
        if ($hits.Count -gt 1) { return (& $no "$n is set more than once") }
        if ($hits.Count -and ("$($hits[0].name)" -cne $n)) { return (& $no "$n is set in another spelling ($($hits[0].name))") }
        if ($hits.Count -and "$($hits[0].secretRef)".Trim()) { return (& $no "$n is a secret reference") }
        $var[$n] = $(if ($hits.Count) { "$($hits[0].value)".Trim() } else { '' })
    }
    if ($given.ContainsKey('slavering')) {
        $t = "$($given['slavering'])"
        if ($t -cnotmatch '^[0-9]$') { return (& $no "-SlaveRing '$t' is not one digit") }
        if ($var['PIM_RingOrder'] -ieq 'dev-first') { return [pscustomobject]@{ ok = $true; ring = [int]$t; source = "-SlaveRing $t"; reason = '' } }
        if ([int]$t -gt 2) { return (& $no "-SlaveRing $t is in the old ring order, which has no ring above 2") }
        return [pscustomobject]@{ ok = $true; ring = (2 - [int]$t); source = "-SlaveRing $t in the old ring order (0 = broad)"; reason = '' }
    }
    if ($var['PIM_SlaveRing'] -cmatch '^[0-9]$') { return [pscustomobject]@{ ok = $true; ring = [int]$var['PIM_SlaveRing']; source = "PIM_SlaveRing $($var['PIM_SlaveRing'])"; reason = '' } }
    if ($var['PIM_SlaveRing']) { return (& $no "PIM_SlaveRing '$($var['PIM_SlaveRing'])' is not one digit") }
    return (& $no 'the job names no ring (the pull then uses ring 0)')
}

function Copy-PimDownlinkRingToStore {
    <#
      DATA-PIM-011, the EXPAND step for the ring -- run by the updater (step 2-ds) with the pull job(s) of THIS store. When no ring is
      stored, the ring the job gives the pull today is written through the one writer (audited, ChangedBy the updater), read back, and
      only then recorded as copied (pim.Settings 'EnvImportDone'); until that record exists the pull keeps using the job's own
      argument. A ring somebody else stored, or one that was copied, is never touched. An unknown or ambiguous argument, or two pull
      jobs that disagree, is NOT copied: a WARNING line on every run, and the argument stays in use.
      NEVER throws. Returns @{ ok; copied; finding; lines[] }. Seams: -ReadRows / -ReadOwners / -Exec / -GetSetting / -SetSetting.
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [string]$ConnectionString = '', [scriptblock]$ReadRows = $null, [scriptblock]$ReadOwners = $null,
          [scriptblock]$Exec = $null, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $out = [ordered]@{ ok = $true; copied = $false; finding = ''; lines = @() }
    $js = @(@($Jobs) | Where-Object { $_ })
    if (-not $js.Count) { return [pscustomobject]$out }
    $key = 'DownlinkRing'; $mark = Get-PimDownlinkRingCopyMarker; $mine = Get-PimGovernedSettingMirrorActor
    try {
        $rows = if ($ReadRows) { & $ReadRows } else { Read-PimGovernedSettingRows -ConnectionString $ConnectionString }
        $owners = if ($ReadOwners) { & $ReadOwners } else { Read-PimGovernedSettingOwners -ConnectionString $ConnectionString }
        $marker = Read-PimEnvImportMarker -ConnectionString $ConnectionString -GetSetting $GetSetting
        $has = $rows.Contains($key)
        $settled = ($has -and ("$($owners[$key])" -cne $mine -or $marker.ContainsKey($mark)))
        $res = @($js | ForEach-Object { Resolve-PimDownlinkJobRing -Job $_ })
        $bad = @($res | Where-Object { -not $_.ok })
        $rings = @($res | Where-Object { $_.ok } | ForEach-Object { [int]$_.ring } | Select-Object -Unique)
        if ($settled) {
            $sv = ConvertFrom-PimGovernedSettingJson -Definition (Get-PimGovernedSettingDefinition -Key $key) -Json $rows[$key]
            if ($sv.ok -and $sv.set -and -not $bad.Count -and $rings.Count -eq 1 -and $rings[0] -ne [int]$sv.value) { $out.lines = @("governed settings: the ring stored for this tenant is $($sv.value); the pull job was deployed with ring $($rings[0]) -- the stored ring is used") }
            return [pscustomobject]$out
        }
        $why = if ($bad.Count) { "$($bad[0].reason)" } elseif ($rings.Count -ne 1) { "the $($js.Count) pull jobs of this store do not agree (rings $($rings -join ', '))" } else { '' }
        if ($why) {
            $out.finding = $why
            $out.lines = @("governed settings: WARNING the ring of this managed tenant was NOT copied: $why. The pull keeps using what its job says. Set 'Ring of this managed tenant' in PIM Manager (Settings > Protection settings), or deploy the pull job again with -SlaveRing")
            return [pscustomobject]$out
        }
        $ring = [int]$rings[0]
        $w = Set-PimGovernedSetting -Key $key -Value $ring -ChangedBy $mine -Reason "copy of $($res[0].source) from the pull job (settings move to the database)" -ActorSource 'env-import' -ConnectionString $ConnectionString -Exec $Exec -NoAlert
        if (-not $w.ok) { throw "not written: $($w.error)" }
        $back = "$((& { if ($ReadRows) { & $ReadRows } else { Read-PimGovernedSettingRows -ConnectionString $ConnectionString } })[$key])"
        if ($back -cne "$ring") { throw "written as $ring but reads back as '$back'" }
        Add-PimEnvImportMarker -ConnectionString $ConnectionString -Names @($mark) -GetSetting $GetSetting -SetSetting $SetSetting
        if (-not (Read-PimEnvImportMarker -ConnectionString $ConnectionString -GetSetting $GetSetting).ContainsKey($mark)) { throw 'the record that it was read back could not be read' }
        $out.copied = $true
        $out.lines = @("governed settings: $key imported = $ring from $($res[0].source) of the pull job, audited; read back equal -- the stored ring decides from now on")
    } catch {
        $out.ok = $false
        $out.lines = @("governed settings: the ring of this managed tenant was NOT copied this run ($((("$($_.Exception.Message)") -split "`n")[0])) -- the pull keeps using what its job says; the next run tries again")
    }
    return [pscustomobject]$out
}

function Get-PimDownlinkRingInUse {
    <#
      DATA-PIM-011: the ring THIS pull uses. -JobRing is what the job's own argument / variables gave (already in the present order).
        a stored ring                                -> that ring; a ring the updater COPIED counts only once the copy was read back
        nothing stored (or cleared)                  -> -JobRing, as before
        the table is PROVEN not to exist yet         -> -JobRing: nothing can be stored (Test-PimGovernedStoreAbsent)
        the store could not be read, or its value is
        not a ring                                   -> ok = $false: a pull that does not know its ring does not run
      Call after Update-PimGovernedSettingCache. Seams: -ReadOwners { }, -GetSetting { param($n) }. Returns @{ ok; ring; source; reason }.
    #>
    param([Parameter(Mandatory)][int]$JobRing, [string]$ConnectionString = '', [scriptblock]$ReadOwners = $null, [scriptblock]$GetSetting = $null)
    $key = 'DownlinkRing'
    $st = Get-PimGovernedSettingState -Key $key
    if ("$($st.source)" -eq 'failsafe' -and (Test-PimGovernedStoreAbsent)) { return [pscustomobject]@{ ok = $true; ring = $JobRing; source = 'job'; reason = "ring ${JobRing}: what this job was deployed with (the settings table is not made yet)" } }
    if ("$($st.source)" -eq 'failsafe') { return [pscustomobject]@{ ok = $false; ring = $null; source = 'failsafe'; reason = "the ring of this tenant could not be read ($($st.error))" } }
    if ("$($st.source)" -eq 'process') { return [pscustomobject]@{ ok = $true; ring = [int]$st.value; source = 'process'; reason = "ring $($st.value): set in this process" } }
    if ("$($st.source)" -ne 'store') { return [pscustomobject]@{ ok = $true; ring = $JobRing; source = 'job'; reason = "ring ${JobRing}: what this job was deployed with (no ring is stored)" } }
    try {
        $owners = if ($ReadOwners) { & $ReadOwners } else { Read-PimGovernedSettingOwners -ConnectionString $ConnectionString }
        if ("$($owners[$key])" -ceq (Get-PimGovernedSettingMirrorActor) -and -not (Read-PimEnvImportMarker -ConnectionString $ConnectionString -GetSetting $GetSetting).ContainsKey((Get-PimDownlinkRingCopyMarker))) {
            return [pscustomobject]@{ ok = $true; ring = $JobRing; source = 'job'; reason = "ring ${JobRing}: what this job was deployed with (the stored copy was not read back yet)" }
        }
    } catch { return [pscustomobject]@{ ok = $false; ring = $null; source = 'failsafe'; reason = "whether the stored ring may be used could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    return [pscustomobject]@{ ok = $true; ring = [int]$st.value; source = 'store'; reason = "ring $($st.value): read from the database" }
}

function Get-PimEnvironmentValueMap {
    <# PURE. The PIM_* name/value pairs of one container (ARM app or job object: properties.template.containers[].env, plain values only). #>
    param([AllowNull()][object]$Resource)
    $m = @{}
    if ($null -eq $Resource -or $null -eq $Resource.properties -or $null -eq $Resource.properties.template) { return $m }
    foreach ($c in @($Resource.properties.template.containers)) {
        foreach ($e in @($c.env)) { if ($e -and "$($e.name)" -like 'PIM_*' -and "$($e.value)".Trim() -and -not $m.ContainsKey("$($e.name)")) { $m["$($e.name)"] = "$($e.value)".Trim() } }
    }
    return $m
}

# ---- the "imported once" marker of the one-time environment imports (pim.Settings 'EnvImportDone') -------------------
function Get-PimEnvImportMarkerName { 'EnvImportDone' }

function Read-PimEnvImportMarker {
    <# The names already imported: hashtable name -> UTC text. THROWS when the store cannot be read. -GetSetting { param($n) } is the test seam. #>
    param([string]$ConnectionString = '', [scriptblock]$GetSetting = $null)
    $v = if ($GetSetting) { & $GetSetting (Get-PimEnvImportMarkerName) } else { Get-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimEnvImportMarkerName) }
    if ($v -is [string]) { if ("$v".Trim()) { try { $v = $v | ConvertFrom-Json } catch { $v = $null } } else { $v = $null } }
    $m = @{}
    if ($v -is [System.Collections.IDictionary]) { foreach ($k in @($v.Keys)) { $m["$k"] = "$($v[$k])" } }
    elseif ($null -ne $v) { foreach ($p in @($v.PSObject.Properties)) { $m["$($p.Name)"] = "$($p.Value)" } }
    return $m
}

function Add-PimEnvImportMarker {
    <# Record -Names as imported (read, add, write). THROWS on a store error. -GetSetting / -SetSetting { param($n, $json) } are the test seams. #>
    param([string]$ConnectionString = '', [string[]]$Names = @(), [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $m = Read-PimEnvImportMarker -ConnectionString $ConnectionString -GetSetting $GetSetting
    $now = [datetime]::UtcNow.ToString('o')
    foreach ($n in @($Names)) { if ("$n".Trim() -and -not $m.ContainsKey("$n")) { $m["$n"] = $now } }
    $o = [ordered]@{}; foreach ($k in @($m.Keys | Sort-Object)) { $o[$k] = $m[$k] }
    $json = ConvertTo-Json -InputObject $o -Compress
    if ($SetSetting) { & $SetSetting (Get-PimEnvImportMarkerName) $json } else { Set-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimEnvImportMarkerName) -ValueJson $json }
}

function Get-PimEnvImportSourceValue {
    <# PURE. The first non-blank value of -Name in -Sources (priority order) -> @{ found; source; value; others[] } (others: sources holding ANOTHER value). #>
    param([object[]]$Sources = @(), [Parameter(Mandatory)][string]$Name)
    $hits = @()
    foreach ($s in @($Sources)) {
        if ($null -eq $s) { continue }
        $vals = $s.values; $v = $null
        if ($vals -is [System.Collections.IDictionary]) { if ($vals.Contains($Name)) { $v = $vals[$Name] } } elseif ($vals -and $vals.PSObject.Properties[$Name]) { $v = $vals.PSObject.Properties[$Name].Value }
        if ($null -ne $v -and "$v".Trim()) { $hits += [pscustomobject]@{ source = "$($s.name)"; value = "$v".Trim() } }
    }
    if (-not $hits.Count) { return [pscustomobject]@{ found = $false; source = ''; value = ''; others = @() } }
    $others = @($hits | Select-Object -Skip 1 | Where-Object { $_.value -cne $hits[0].value } | ForEach-Object { $_.source })
    return [pscustomobject]@{ found = $true; source = $hits[0].source; value = $hits[0].value; others = $others }
}

# ---- DATA-PIM-002: the ONE-TIME import of an environment value into pim.Settings ------------------------------------
function Get-PimEnvImportStoreSettingNames {
    <#
      PURE. LITERALS. The pim.Settings names whose reader took PIM_<Name> from the process environment until DATA-PIM-002
      (Get-PimFeatureSettingSource, Get-PimAdminLifecycleSetting, Get-PimPolicySetting, Get-PimReconcileRemovalMode,
      Test-PimAdminMailboxForwardingEnabled, Test-PimIntakeConfigured). The two discovery auto-import names are NOT here: they
      were never read from the environment (PIM-FeatureSettings.ps1).
    #>
    $feature = @()
    if (Get-Command Get-PimFeatureSettingCatalog -ErrorAction SilentlyContinue) {
        $feature = @(Get-PimFeatureSettingCatalog | Where-Object { "$($_.name)" -notlike 'DiscoveryAutoImport*' } | ForEach-Object { "$($_.name)" })
    } else {
        $feature = @('ApprovalRequestTtlHours', 'BreakGlassChangeTtlHours', 'OwnerExtendMaxDays', 'RequireGroupOwners', 'StaleGroupDays', 'RequiredAuthMethods',
                     'TapCreateLeadHours', 'TapReissueUntilOnboarded', 'AdminMailboxForwarding', 'DiscoveryNotifyRecipients', 'IntakeEnabled', 'AccessPackagesEnabled')
    }
    $lifecycle = @('EnableAutomaticOffboarding', 'EnableGroupRetirement', 'ConfigVariant', 'GroupPrefix', 'OffboardCleanupMode', 'TapDeliveryChannels')
    $policy = @('ReconcileRemovalMode', 'PawEnforcement', 'PawEnforcementForSuperAdmin', 'PawPolicy', 'PawSignals', 'PawDetection', 'EnforcePaw', 'JobSchedule',
                'SupportFunctions', 'RemoveTypeLeftovers', 'ReachPolicy', 'NarrowDeltaMembershipReads', 'NarrowDeltaGroupMembersReads', 'LifecycleDateFields',
                'IntakeAutoApplyTypes', 'GraphBatchReads', 'EscalationPolicy', 'EnforcedBaselineTags', 'DelegationPlane', 'AzResPolicyVerifyDelaySeconds',
                'AzResPolicyPatchCooldownSeconds', 'ApproverMatrix')
    return @(@($feature) + $lifecycle + $policy + @((Get-PimEnvImportStoreSettingRoles).Keys) | Select-Object -Unique)
}

function Get-PimEnvImportStoreSettingRoles {
    <#
      PURE. LITERALS. DATA-PIM-011, the EXPAND step: names whose readers already prefer pim.Settings and still fall back to the
      environment in this release (the fallback goes in the next one). The value is which container's value applied:
        'engine' | 'manager'  only that container read it, so a value set anywhere else is not copied
        'same'                both read it: copied only when every environment that sets it holds the same value
    #>
    return [ordered]@{ GroupOwnersEligible = 'engine'; GroupOwnerMigration = 'engine'; GroupOwnerEligibleDays = 'engine'; MspMasterName = 'manager'; TimeZone = 'same' }
}

function ConvertTo-PimEnvImportStoreJson {
    <#
      PURE. An environment text -> the JSON text stored in pim.Settings, as the store's reader takes it: a feature setting
      is converted to its type (the Settings page's own format: a JSON boolean / number / array / string), so a switch like
      AdminMailboxForwarding (store = JSON boolean only) keeps working; anything else is stored as the JSON string it was
      read as. @{ ok; json; error }.
    #>
    param([Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Text)
    $d = $null
    if (Get-Command Get-PimFeatureSettingDefinition -ErrorAction SilentlyContinue) { $d = Get-PimFeatureSettingDefinition -Name $Name }
    if ($null -eq $d) { return [pscustomobject]@{ ok = $true; json = (ConvertTo-Json -InputObject "$Text" -Compress); error = '' } }
    $c = ConvertTo-PimFeatureSettingValue -Definition $d -Value $Text
    if (-not $c.valid -or -not $c.set) { return [pscustomobject]@{ ok = $false; json = $null; error = "$(if ($c.error) { $c.error } else { 'empty' })" } }
    $json = switch ("$($d.type)") {
        'bool' { if ([bool]$c.value) { 'true' } else { 'false' } }
        'int'  { ([int]$c.value).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'list' { '[' + (@(@($c.value) | ForEach-Object { ConvertTo-Json -InputObject "$_" -Compress }) -join ',') + ']' }
        default { ConvertTo-Json -InputObject "$($c.value)" -Compress }
    }
    return [pscustomobject]@{ ok = $true; json = $json; error = '' }
}

function Import-PimStoreSettingsFromEnvironment {
    <#
      DATA-PIM-002 / DATA-IN-SQL-1 point 3 -- run by the updater (step 2-ds). For every name of Get-PimEnvImportStoreSettingNames:
      when PIM_<Name> is set in one of -Sources and pim.Settings holds NO value for it, the value is written ONCE
      (Set-PimSqlSetting), read back and compared, recorded in the audit trail (pim.AuditEvents, Action 'setting.env-import',
      Actor 'system:updater', the variable and its source) and in the marker pim.Settings 'EnvImportDone' -- so a value a
      SuperAdmin later resets is never imported again. A name the store already holds is never touched (the store decides;
      the env value is ignored). NEVER throws. Returns @{ ok; imported; skipped; lines[] } (one line per imported value).
      Seams: -GetRaw { param($n) -> raw text or $null }, -SetJson { param($n, $json) }, -Audit { param($name, $after) },
      -GetSetting / -SetSetting (the marker).
    #>
    param([object[]]$Sources = @(), [string]$ConnectionString = '', [scriptblock]$GetRaw = $null, [scriptblock]$SetJson = $null, [scriptblock]$Audit = $null,
          [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $out = [ordered]@{ ok = $true; imported = 0; skipped = 0; lines = @() }
    $lines = New-Object System.Collections.Generic.List[string]
    if (-not $GetRaw) { $csG = $ConnectionString; $GetRaw = { param($n) Get-PimSqlSettingRaw -ConnectionString $csG -Name $n } }
    if (-not $SetJson) { $csS = $ConnectionString; $SetJson = { param($n, $j) Set-PimSqlSetting -ConnectionString $csS -Name $n -ValueJson $j } }
    if (-not $Audit) { $csA = $ConnectionString; $Audit = { param($n, $after) Write-PimSqlAuditEvent -ConnectionString $csA -Actor 'system:updater' -ActorSource 'env-import' -Action 'setting.env-import' -Target $n -Before $null -After $after } }
    $marker = $null
    try { $marker = Read-PimEnvImportMarker -ConnectionString $ConnectionString -GetSetting $GetSetting }
    catch { $out.ok = $false; $lines.Add("settings: the store could not be read, nothing imported this run ($((("$($_.Exception.Message)") -split "`n")[0]))"); $out.lines = @($lines.ToArray()); return [pscustomobject]$out }
    $done = New-Object System.Collections.Generic.List[string]
    $roles = Get-PimEnvImportStoreSettingRoles
    foreach ($n in @(Get-PimEnvImportStoreSettingNames)) {
        $envName = "PIM_$n"
        $role = "$($roles[$n])"
        $from = if ($role -in @('engine', 'manager')) { @($Sources | Where-Object { $null -ne $_ -and (Get-PimGovernedSourceRole $_) -eq $role }) }
                elseif ($role -eq 'same') { @($Sources | Where-Object { $null -ne $_ -and (Get-PimGovernedSourceRole $_) -in @('engine', 'manager') }) } else { $Sources }
        $hit = Get-PimEnvImportSourceValue -Sources $from -Name $envName
        if (-not $hit.found) { continue }
        if ($marker.ContainsKey($envName)) { $out.skipped++; continue }
        if ($role -eq 'same' -and @($hit.others).Count) { $out.skipped++; $lines.Add("settings: $envName holds different values in $($hit.source) and $(@($hit.others) -join ', ') -- NOT imported; each keeps its own value. Set $n in PIM Manager"); continue }
        try {
            $raw = & $GetRaw $n
            $cur = $null; if ($null -ne $raw -and "$raw".Trim()) { try { $cur = "$raw" | ConvertFrom-Json } catch { $cur = "$raw" } }
            $blank = ($null -eq $cur) -or ($cur -is [string] -and -not $cur.Trim())
            if (-not $blank) { $out.skipped++; continue }   # the store holds a value: the store decides
            $cv = ConvertTo-PimEnvImportStoreJson -Name $n -Text $hit.value
            if (-not $cv.ok) { $out.skipped++; $lines.Add("settings: $envName in $($hit.source) is not usable ($($cv.error)) -- NOT imported; $n keeps its default"); continue }
            & $SetJson $n $cv.json
            $back = & $GetRaw $n
            $same = ("$back" -ceq "$($cv.json)")
            if (-not $same) { $out.ok = $false; $lines.Add("settings: $n was written from $envName but reads back as '$back' -- NOT recorded as imported; the next run tries again"); continue }
            & $Audit $n ([ordered]@{ value = $cv.json; env = $envName; source = "$($hit.source)"; rule = 'one-time import: settings live in the database' })
            $done.Add($envName)
            $out.imported++
            $lines.Add(("settings: imported {0} = {1} from {2} ({3}) into pim.Settings once, audited; read back equal -- the environment value is ignored from now on{4}" -f $n, $cv.json, $envName, $hit.source,
                $(if (@($hit.others).Count) { "; NOTE: $(@($hit.others) -join ', ') held another value" } else { '' })))
        } catch { $out.ok = $false; $lines.Add("settings: $n was NOT imported from $envName ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next run tries again") }
    }
    if ($done.Count) {
        try { Add-PimEnvImportMarker -ConnectionString $ConnectionString -Names @($done.ToArray()) -GetSetting $GetSetting -SetSetting $SetSetting }
        catch { $out.ok = $false; $lines.Add("settings: the import marker could not be written ($((("$($_.Exception.Message)") -split "`n")[0])) -- the imported values stay; a value reset later may be imported again") }
    }
    $out.lines = @($lines.ToArray())
    return [pscustomobject]$out
}
