#Requires -Version 5.1
<#
  PIM-InstallNames.ps1 -- framework §12.11c NAMING (CR5) item 6, PIM 100.149:
  EVERY resource / identity name of THIS installation is read from ONE place, never from a literal in code, so the old
  names (every install today) and the standard ones (caj-pim-engine, caj-pim-updater, ... for NEW installs, and for an
  existing install after JOB-RENAME 3.0.68 -- web apps are never renamed) work side by side.

  🔒 Owner 2026-10-14: "but remember it must work for existing customers". TODAY'S NAME IS THE DEFAULT: an install with no
  record and no variable resolves exactly the names it runs with now -- no migration, no rename, nothing to set.

  Resolution, per role (first that answers):
    1. the install record: pim.Settings 'InstallNames' { web; engine; updater; asbuilt; asbuiltIdentity; sqlAdminGroup;
       publish; downlink; requests; dbinit; dbinitIdentity; recordedUtc } -- written by the updater (New-PimInstallNamesRecord) from what it was
       deployed with, and by setup at a new install (CR5 step 2)
    2. the environment variables an install already carries (PIM_ManagerApp, PIM_TickJobName, PIM_UpdateJobName,
       PIM_SqlAdminGroupName, PIM_ENGINE_JOB_NAME, PIM_SQL_ADMIN_GROUP, the tick's id PIM_TickJobId)
    3. today's name (Get-PimInstallNameDefaults)
  A record read that fails is never an error: the next source answers (a name is never blocked by a store read).
  Seams: -Record (a hashtable / object), $global:PIM_InstallNames (preloaded record; tests).
  ASCII only; PS 5.1-safe; pure except the one cached store read.
#>
Set-StrictMode -Off

# the one list of standard names. Not there or not readable: only a name no standard name can look like is taken for an old one.
if (-not (Get-Command Get-PimStandardNameTable -ErrorAction SilentlyContinue)) {
    try {
        . (Join-Path $PSScriptRoot 'PIM-StandardNames.ps1')
    } catch { Write-Verbose "the list of standard names is not loaded: $($_.Exception.Message)" }
}

function Get-PimInstallNameDefaults {
    # PURE. Today's names -- the names every existing install runs with. A literal table in a FUNCTION (the child-scope
    # trap: a $script: table is $null when a caller dot-sources this from another scope).
    return [ordered]@{
        web             = 'ca-pim-manager'
        engine          = 'ca-pim-tick'
        updater         = 'ca-pim-update'
        asbuilt         = 'caj-pim-asbuilt'
        asbuiltIdentity = 'id-pim-asbuilt'
        sqlAdminGroup   = 'grp-pim-sql-admins'
        publish         = 'ca-pim-publish'
        downlink        = 'ca-pim-downlink-s6'
        requests        = 'ca-pim-rfa'
        dbinit          = 'ca-pim-dbinit'      # OPEN-06: the in-network database job (manual trigger), every install
        dbinitIdentity  = 'id-pim-dbinit'      # OPEN-06: its dedicated identity (created by the updater with the job)
    }
}

function Get-PimInstallNameRoles { return @((Get-PimInstallNameDefaults).Keys) }

# ---- CR5 STEP 2 (framework §12.11c items 2-4, PIM 100.149 step 2) -- THE NEW NAMES, NEW INSTALLS ONLY ---------------------
# Azure cannot rename a container app / job: an EXISTING install keeps today's names for good, and the record (above)
# tells every reader which names it runs with. A NEW install takes these only when setup's switch is on
# (-NewInstallNames / PIM_Setup_NewInstallNames, OFF by default -- with it off setup creates exactly today's names).
function Get-PimInstallNameNewDefaults {
    # PURE. The CR5 / NAMING-PROGRAMME-1 names (framework naming-standard.json, owner 2026-11-09): caj-pim-<purpose> JOBS,
    # id-pim-<role> identities, grp-pim-<purpose> groups. WEB APPS ARE NEVER RENAMED (owner 2026-11-09): the Manager stays
    # ca-pim-manager and the access request broker ca-pim-rfa -- at a new install too. The names an earlier step gave a new
    # install (ca-pim-web, ca-pim-engine, ca-pim-requests) stay RECOGNISED (Get-PimInstallNameLegacyNames). JOB-RENAME
    # (3.0.68, tools/setup/Rename-PimJobs.ps1) moves an existing install's jobs to these names.
    return [ordered]@{
        web             = 'ca-pim-manager'
        engine          = 'caj-pim-engine'
        updater         = 'caj-pim-updater'
        asbuilt         = 'caj-pim-docs'       # "Installation documentation" (framework naming-standard.json, docs role)
        asbuiltIdentity = 'id-pim-docs'        # owner 2026-11-09: the docs job runs as id-pim-docs (id-pim-asbuilt = today's name)
        sqlAdminGroup   = 'grp-pim-sql-admins'
        publish         = 'caj-pim-publish'
        downlink        = 'caj-pim-downlink'
        requests        = 'ca-pim-rfa'
        dbinit          = 'caj-pim-dbinit'
        dbinitIdentity  = 'id-pim-dbinit'
    }
}

function Get-PimInstallNameLegacyNames {
    # PURE. Names a role carried at SOME install that are neither today's nor the standard one: the CR5 step-2 names new
    # installs got 2026-11-04 .. 3.0.67 (ca-pim-web / ca-pim-engine / ca-pim-requests). A reader that FINDS a resource still
    # answers to them (an install made with them keeps working); setup never gives them to a new install.
    return @{ web = @('ca-pim-web'); engine = @('ca-pim-engine'); requests = @('ca-pim-requests') }
}

function Get-PimInstallNameSet {
    # PURE. The whole name table for a setup run: -New = the CR5 names, else today's.
    param([switch]$New)
    if ($New) { return (Get-PimInstallNameNewDefaults) }
    return (Get-PimInstallNameDefaults)
}

function Get-PimInstallNameCandidates {
    <#
      PURE. Every name -Role can carry at ANY install (today's first, then the standard name, then the legacy CR5 names) --
      for a reader that has no record and must FIND the resource (ops / support scripts, name-pattern discovery): an old
      install answers to the first, a renamed / new one to the second, an install made 2026-11-04 .. 3.0.67 to the third.
      -Preferred (a name the caller already knows) goes first.
    #>
    param([Parameter(Mandatory)][string]$Role, [AllowEmptyString()][string]$Preferred = '')
    $d = Get-PimInstallNameDefaults
    if (-not $d.Contains($Role)) { throw "Get-PimInstallNameCandidates: unknown role '$Role' (known: $((Get-PimInstallNameRoles) -join ', '))" }
    $n = Get-PimInstallNameNewDefaults
    $lg = Get-PimInstallNameLegacyNames
    $legacy = @(if ($lg.ContainsKey($Role)) { $lg[$Role] })
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($x in @(@("$Preferred".Trim(), "$($d[$Role])", "$($n[$Role])") + $legacy)) { if ((Test-PimInstallNameValue $x) -and -not $out.Contains($x)) { [void]$out.Add($x) } }
    return @($out.ToArray())
}

function Test-PimInstallNameIsRole {
    # PURE. Is -Name one of the names -Role carries at any install (today's or the CR5 one; case-insensitive)?
    param([Parameter(Mandatory)][string]$Role, [AllowEmptyString()][string]$Name)
    $n = "$Name".Trim(); if (-not $n) { return $false }
    return [bool](@(Get-PimInstallNameCandidates -Role $Role | Where-Object { $_ -ieq $n }).Count)
}

function Get-PimInstallIdentityNames {
    <#
      PURE. framework §12.11c item 3: one identity per role, id-pim-<role>. RECORDED for the owner's CR8 build, NOT created
      by setup: PIM's web app, engine job and updater run as their SYSTEM-assigned identities (an identity Azure names
      after the resource -- ca-pim-web, ca-pim-engine, caj-pim-updater at a new install), and moving them to user-assigned
      identities is the CR8 "one identity per role" change (token by client id, every grant on the new principal).
    #>
    return [ordered]@{ web = 'id-pim-web'; engine = 'id-pim-engine'; updater = 'id-pim-updater'; mcp = 'id-pim-mcp' }
}

function Test-PimNewInstallNamesSwitch {
    <#
      The setup switch for CR5 step 2 -- ON BY DEFAULT since 2026-11-04 (framework §5.5 "THE AGREED LIST", owner: "fx tick ...
      we dont use that"; wizard "On now"): a NEW install gets ca-pim-manager / caj-pim-engine / caj-pim-updater (3.0.68: the
      web app is never renamed; jobs are caj-pim-<purpose>; before 3.0.68 ca-pim-web / ca-pim-engine). An EXISTING install
      keeps its names whatever this says (Resolve-PimSetupInstallNameChoice reads the resource group). -Explicit (a bound
      -NewInstallNames / a config value) wins; else $env:PIM_Setup_NewInstallNames, else $global:PIM_Setup_NewInstallNames:
      1 / true / yes / on = on, anything else given = off. Nothing given = ON.
    #>
    param([AllowNull()][object]$Explicit = $null)
    $on = { param($v) return ("$v".Trim() -match '^(?i)(1|true|yes|on)$') }
    if ($null -ne $Explicit -and "$Explicit".Trim() -ne '') { return [bool](& $on $Explicit) }
    if ("$($env:PIM_Setup_NewInstallNames)".Trim()) { return [bool](& $on $env:PIM_Setup_NewInstallNames) }
    if ($null -ne $global:PIM_Setup_NewInstallNames) { return [bool](& $on $global:PIM_Setup_NewInstallNames) }
    return $true
}

function Resolve-PimSetupInstallNameChoice {
    <#
      PURE. Which name set a setup run uses in ONE resource group, from what is already there (Azure cannot rename):
        today's web app / engine or updater job present -> today's names (an existing install; a requested switch is refused)
        a CR5 web app / engine or updater job present    -> the CR5 names (an install made with them, re-run without the switch)
        nothing of PIM present                           -> what was requested (-RequestNew)
        the resource group could not be read (-ReadOk:$false) and new names requested -> today's names (never guess "new")
      -ExistingApps / -ExistingJobs: the container app / job names in the group. Returns @{ useNew; reason; refused; existing }.
      JOB-RENAME (3.0.68): the web app is never renamed (ca-pim-manager at every install), so the JOBS decide: a standard /
      legacy-CR5 engine or updater job (caj-pim-engine, caj-pim-updater, ca-pim-engine) or the legacy web ca-pim-web = an
      install on the new names -- also a RENAMED install, whose old jobs are kept (disabled) beside the new ones. -existing
      carries the names the group really holds per role (web / engine / updater), so a re-run never makes a second one.
    #>
    param([bool]$RequestNew = $false, [string[]]$ExistingApps = @(), [string[]]$ExistingJobs = @(), [bool]$ReadOk = $true)
    $d = Get-PimInstallNameDefaults; $n = Get-PimInstallNameNewDefaults; $lg = Get-PimInstallNameLegacyNames
    $apps = @(@($ExistingApps) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $jobs = @(@($ExistingJobs) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $newEngine = @(@($n.engine) + @($lg.engine)); $newWeb = @($lg.web)
    $hasNewJobs = [bool](@($jobs | Where-Object { $newEngine -contains $_ -or $_ -eq $n.updater }).Count)
    $hasNewWeb  = [bool](@($apps | Where-Object { $newWeb -contains $_ }).Count)
    $hasToday   = ($apps -contains $d.web) -or ($jobs -contains $d.engine) -or ($jobs -contains $d.updater)
    $first = { param($have, $want) foreach ($w in @($want)) { if ($have -contains "$w".ToLowerInvariant()) { return "$w" } }; return '' }
    if ($hasNewJobs -or $hasNewWeb) {
        $ex = @{ web = (& $first $apps (@($newWeb) + @($n.web))); engine = (& $first $jobs $newEngine); updater = (& $first $jobs @($n.updater)) }
        $renamed = ($jobs -contains $d.engine) -or ($jobs -contains $d.updater)
        return @{ useNew = $true; refused = $false; existing = $ex
                  reason = $(if ($renamed) { "this install's jobs were renamed to the standard names ($($ex.engine) / $($ex.updater); the old jobs are kept, disabled) -- kept" } else { "this install already runs with the new names ($(@($ex.web, $ex.engine) | Where-Object { $_ }) -join ' / ')) -- kept" }) }
    }
    if ($hasToday) {
        if ($RequestNew) { return @{ useNew = $false; refused = $true; reason = "this resource group already runs PIM Manager under today's names ($($d.web) / $($d.engine)) -- Azure cannot rename a container app or job, so the install keeps them (Rename-PimJobs.ps1 moves its jobs)" } }
        return @{ useNew = $false; refused = $false; reason = "today's names (an existing install)" }
    }
    if ($RequestNew -and -not $ReadOk) { return @{ useNew = $false; refused = $true; reason = 'the resource group could not be read, so a new install cannot be proven -- today''s names are used' } }
    if ($RequestNew) { return @{ useNew = $true; refused = $false; reason = 'a new install with the new names (PIM_Setup_NewInstallNames)' } }
    return @{ useNew = $false; refused = $false; reason = "today's names (PIM_Setup_NewInstallNames is off)" }
}

# ---- CR5 ITEM 5 (framework §12.11c item 5) -- THE DISPLAY NAMES PEOPLE READ --------------------------------------------
# "Short code in Azure, full name where people read": the product is PIM Manager, never PIM4EntraPS. These helpers map a
# display name PIM gave an object in earlier releases to the name it carries now, and back -- so every FINDER can look for
# both (an object the update renamed must still be found by the setup scripts, and vice versa). Only names PIM itself gave
# are mapped: a name a customer chose is never one of them. Kept: the mailbox ADDRESS, mailNickname, the Exchange scope.
function Test-PimSenderOldDisplayName {
    # PURE. Is -Name a display name PIM gave a SENDER MAILBOX before the owner's 'PIM Manager' (2026-10-18)?
    # 'PIM4EntraPS Engine (notifications)', 'PIM4EntraPS Engine (<part>, notifications)', and the never-approved
    # 'PIM Manager (notifications)' / 'PIM Manager (<part>, notifications)' that 2.4.647-2.4.650 wrote.
    param([AllowEmptyString()][string]$Name)
    return [bool]("$Name".Trim() -match '^(?i)(PIM4EntraPS Engine|PIM Manager) \((.+, )?notifications\)$')
}

function ConvertTo-PimNewDisplayName {
    # PURE. The display name an object PIM named in an earlier release carries now ('' = not one of PIM's old names).
    param([AllowEmptyString()][string]$Name)
    $s = "$Name".Trim()
    # The SENDER MAILBOX (owner 2026-10-18 ~19:20Z): every one is 'PIM Manager' -- no '(notifications)', no install / ring
    # part; the address tells them apart.
    if (Test-PimSenderOldDisplayName $s) { return 'PIM Manager' }
    if ($s -match '^(?i)PIM4EntraPS Engine(?<r>( .*)?)$')  { return "PIM Manager Engine$($Matches['r'])" }
    if ($s -match '^(?i)PIM4EntraPS Deploy(?<r>( .*)?)$')  { return "PIM Manager Deploy$($Matches['r'])" }
    if ($s -match '^(?i)PIM4EntraPS Manager(?<r>( .*)?)$') { return "PIM Manager$($Matches['r'])" }
    return ''
}

function ConvertTo-PimOldDisplayName {
    # PURE. The earlier-release name of a display name PIM gives now ('' = not one of PIM's names).
    param([AllowEmptyString()][string]$Name)
    $s = "$Name".Trim()
    if ($s -match '^(?i)PIM Manager \(notifications\)$') { return 'PIM4EntraPS Engine (notifications)' }
    if ($s -match '^(?i)PIM Manager Engine(?<r>( .*)?)$')  { return "PIM4EntraPS Engine$($Matches['r'])" }
    if ($s -match '^(?i)PIM Manager Deploy(?<r>( .*)?)$')  { return "PIM4EntraPS Deploy$($Matches['r'])" }
    if ($s -match '^(?i)PIM Manager(?<r>( .*)?)$')         { return "PIM4EntraPS Manager$($Matches['r'])" }
    return ''
}

function Get-PimDisplayNameForms {
    # PURE. -Name and its other form (earlier / current release), -Name first: what a finder searches for.
    param([AllowEmptyString()][string]$Name)
    $s = "$Name".Trim()
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($x in @($s, (ConvertTo-PimNewDisplayName $s), (ConvertTo-PimOldDisplayName $s))) {
        if ("$x".Trim() -and -not @($out | Where-Object { $_ -ieq "$x" }).Count) { [void]$out.Add("$x") }
    }
    return @($out.ToArray())
}

function Test-PimDisplayNameIsNewerForm {
    # PURE. Is -Current the CURRENT form of -Wanted (an old name)? A setup script that still asks for the old name must
    # then leave the object alone -- never rename it back.
    param([AllowEmptyString()][string]$Current, [AllowEmptyString()][string]$Wanted)
    $nw = ConvertTo-PimNewDisplayName $Wanted
    return [bool]($nw -and "$Current".Trim() -ieq $nw)
}

function Test-PimRenameDisplayNamesSwitch {
    <#
      The update's switch for CR5 item 5 (OFF by default until the owner switches it on): -Explicit (a stored setting the
      caller read, pim.Settings 'PIM_Update_RenameDisplayNames') wins; else $env:PIM_Update_RenameDisplayNames, else
      $global:PIM_Update_RenameDisplayNames. 1 / true / yes / on = on.
    #>
    param([AllowNull()][object]$Explicit = $null)
    $on = { param($v) return ("$v".Trim() -match '^(?i)(1|true|yes|on)$') }
    if ($null -ne $Explicit -and "$Explicit".Trim() -ne '') { return [bool](& $on $Explicit) }
    if ("$($env:PIM_Update_RenameDisplayNames)".Trim()) { return [bool](& $on $env:PIM_Update_RenameDisplayNames) }
    if ($null -ne $global:PIM_Update_RenameDisplayNames) { return [bool](& $on $global:PIM_Update_RenameDisplayNames) }
    return $false
}

function Test-PimInstallNameValue {
    # PURE. An Azure resource / group name we accept from a record or a variable: 2-90 of letters, digits, '-', '_', '.'.
    param([AllowNull()][string]$Value)
    return [bool]("$Value".Trim() -match '^[A-Za-z0-9][A-Za-z0-9._-]{1,89}$')
}

function Get-PimInstallNameFromEnvironment {
    # The value an existing install carries in its environment for -Role ('' = none). The tick's id (/.../jobs/<name>)
    # names the engine too.
    param([Parameter(Mandatory)][string]$Role)
    $vars = switch ($Role) {
        'web'           { @('PIM_ManagerApp') }
        'engine'        { @('PIM_TickJobName', 'PIM_ENGINE_JOB_NAME') }   # JOB-RENAME switches these (Rename-PimJobs.ps1)
        'updater'       { @('PIM_UpdateJobName') }
        'sqlAdminGroup' { @('PIM_SqlAdminGroupName', 'PIM_SQL_ADMIN_GROUP') }
        default         { @() }
    }
    foreach ($v in $vars) { $x = "$([Environment]::GetEnvironmentVariable($v))".Trim(); if (Test-PimInstallNameValue $x) { return $x } }
    if ($Role -eq 'engine') {
        $id = "$env:PIM_TickJobId".Trim()
        $m = [regex]::Match($id, '(?i)/providers/Microsoft\.App/jobs/([^/]+)$')
        if ($m.Success -and (Test-PimInstallNameValue $m.Groups[1].Value)) { return $m.Groups[1].Value }
    }
    return ''
}

function Get-PimInstallNamesRecord {
    <#
      The stored install record (pim.Settings 'InstallNames'), read ONCE per process and cached; $null when there is none
      or it cannot be read (never throws). $global:PIM_InstallNames, when set, is the record (preloaded / tests).
      -Refresh reads again.
    #>
    param([switch]$Refresh)
    if ($null -ne $global:PIM_InstallNames) { return $global:PIM_InstallNames }
    if (-not $Refresh -and $script:PimInstallNamesRead) { return $script:PimInstallNamesCache }
    $rec = $null
    try {
        $cs = $null
        if ("$($global:PIM_EngineSqlCs)".Trim()) { $cs = "$($global:PIM_EngineSqlCs)" }
        elseif (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { $cs = Get-PimSqlSettingsConnectionString }
        if ("$cs".Trim() -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
            $rec = Get-PimSqlSetting -ConnectionString $cs -Name 'InstallNames'
            if ($rec -is [string]) { try { $rec = $rec | ConvertFrom-Json } catch { $rec = $null } }
        }
    } catch { $rec = $null }
    $script:PimInstallNamesCache = $rec
    $script:PimInstallNamesRead = $true
    return $rec
}

function Get-PimInstallName {
    <#
      THE name of one part of this installation. -Role: web | engine | updater | asbuilt | asbuiltIdentity | sqlAdminGroup |
      publish | downlink | requests | dbinit | dbinitIdentity. Record -> environment -> today's name (see the header). -Record overrides the stored record
      (a caller that already holds it; tests). Never throws for a known role; an unknown role throws (a typo must not
      silently become someone else's resource).
    #>
    param([Parameter(Mandatory)][string]$Role, [AllowNull()][object]$Record = $null, [switch]$NoRecord)
    $defaults = Get-PimInstallNameDefaults
    if (-not $defaults.Contains($Role)) { throw "Get-PimInstallName: unknown role '$Role' (known: $((Get-PimInstallNameRoles) -join ', '))" }
    $rec = if ($NoRecord) { $null } elseif ($null -ne $Record) { $Record } else { Get-PimInstallNamesRecord }
    if ($null -ne $rec) {
        $v = ''
        if ($rec -is [System.Collections.IDictionary]) { if ($rec.Contains($Role)) { $v = "$($rec[$Role])".Trim() } }
        elseif ($rec.PSObject.Properties[$Role]) { $v = "$($rec.$Role)".Trim() }
        if (Test-PimInstallNameValue $v) { return $v }
    }
    $e = Get-PimInstallNameFromEnvironment -Role $Role
    if ($e) { return $e }
    return [string]$defaults[$Role]
}

function New-PimInstallNamesRecord {
    <#
      PURE. The record the updater stores: -Names (role -> name; empty / invalid left out) merged over -Current (what is
      stored). A role the caller does not know keeps its stored value. Returns @{ record; changed }.
    #>
    param([hashtable]$Names = @{}, [AllowNull()][object]$Current = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [ordered]@{}
    foreach ($r in (Get-PimInstallNameRoles)) {
        $cur = ''
        if ($null -ne $Current) {
            if ($Current -is [System.Collections.IDictionary]) { if ($Current.Contains($r)) { $cur = "$($Current[$r])".Trim() } }
            elseif ($Current.PSObject.Properties[$r]) { $cur = "$($Current.$r)".Trim() }
        }
        $new = if ($Names.ContainsKey($r)) { "$($Names[$r])".Trim() } else { '' }
        if (Test-PimInstallNameValue $new) { $out[$r] = $new } elseif (Test-PimInstallNameValue $cur) { $out[$r] = $cur }
    }
    $changed = $false
    foreach ($r in @($out.Keys)) {
        $cur = ''
        if ($null -ne $Current) {
            if ($Current -is [System.Collections.IDictionary]) { if ($Current.Contains($r)) { $cur = "$($Current[$r])".Trim() } }
            elseif ($Current.PSObject.Properties[$r]) { $cur = "$($Current.$r)".Trim() }
        }
        if ($cur -ne $out[$r]) { $changed = $true }
    }
    $out['recordedUtc'] = $NowUtc.ToUniversalTime().ToString('o')
    return @{ record = $out; changed = $changed }
}

# ---- MOVE-IDENTITIES-INSTALLNAMES-1 (2026-12-07, found at a test install) -----------------------------------------------
# The identity mover switched the docs job to its standard identity id-pim-docs but left the install record naming
# id-pim-asbuilt, so the updater's as-built converge put the old identity back and checked the old one's write right. The
# mover now writes the moved role's identity name into the record THROUGH THE DATABASE JOB (PIM_DBINIT_INSTALL_NAMES, the
# same job and identity that already makes its database user -- no new right) and the job reads it back. ONLY the identity
# names of the record are accepted here, and only standard id-pim-<word> values.
function Get-PimInstallNamesIdentityKeys {
    # PURE. LITERAL. The record keys that hold an IDENTITY name, by the mover's role word.
    return [ordered]@{ asbuilt = @('asbuiltIdentity'); dbinit = @('dbinitIdentity') }
}

function Get-PimInstallNamesDbInitSettingName { return 'PIM_DBINIT_INSTALL_NAMES' }

function ConvertTo-PimInstallNamesIdentityAsk {
    <#
      PURE. The database job's PIM_DBINIT_INSTALL_NAMES (JSON object: record key -> identity name) -> @{ ok; names; reason }.
      REFUSED: not JSON / not an object / empty / a key that is not an identity key of the record / a value that is not a
      standard id-pim-<word> name. Nothing else of the record can be changed through it.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $t = "$Value".Trim()
    if (-not $t) { return @{ ok = $false; names = @{}; reason = "$(Get-PimInstallNamesDbInitSettingName) is empty" } }
    $o = $null
    try { $o = $t | ConvertFrom-Json -ErrorAction Stop } catch { return @{ ok = $false; names = @{}; reason = "$(Get-PimInstallNamesDbInitSettingName) is not valid JSON: $($_.Exception.Message)" } }
    if ($null -eq $o -or $o -is [string] -or $o -is [array] -or $o -is [ValueType]) { return @{ ok = $false; names = @{}; reason = "$(Get-PimInstallNamesDbInitSettingName) is not a JSON object" } }
    $allowed = @((Get-PimInstallNamesIdentityKeys).Values | ForEach-Object { $_ })
    $names = @{}
    foreach ($p in @($o.PSObject.Properties)) {
        $k = "$($p.Name)".Trim(); $v = "$($p.Value)".Trim()
        $hit = @($allowed | Where-Object { $_ -ceq $k })
        if (-not $hit.Count) { return @{ ok = $false; names = @{}; reason = "'$k' is not an identity name of the install record (allowed: $($allowed -join ', '))" } }
        if ($v -cnotmatch '^id-pim-[a-z0-9]+$') { return @{ ok = $false; names = @{}; reason = "'$v' ($k) is not a standard id-pim-<role> identity name" } }
        $names[$k] = $v
    }
    if (-not $names.Count) { return @{ ok = $false; names = @{}; reason = "$(Get-PimInstallNamesDbInitSettingName) names no identity" } }
    return @{ ok = $true; names = $names; reason = '' }
}

function Invoke-PimInstallNamesIdentityStep {
    <#
      The database job's 'install-names' step: -Read { <the stored record or $null> } (a read that THROWS fails the step --
      never read as "nothing stored"), New-PimInstallNamesRecord merges -Names over it (every other key kept), -Write
      { param($record) } only when it changed, then -Read again and every asked name must be there. Never throws:
      @{ ok; changed; record; lines }.
    #>
    param([Parameter(Mandatory)][hashtable]$Names, [Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][scriptblock]$Write)
    $lines = New-Object System.Collections.Generic.List[string]
    $want = (@($Names.Keys | Sort-Object) | ForEach-Object { "$_=$($Names[$_])" }) -join ', '
    $cur = $null
    try { $cur = & $Read } catch { $lines.Add("install names NOT written: the stored record could not be read ($($_.Exception.Message)) -- refusing to overwrite an unread record"); return @{ ok = $false; changed = $false; record = $null; lines = @($lines.ToArray()) } }
    if ($cur -is [string] -and "$cur".Trim()) { $lines.Add('install names NOT written: the stored InstallNames is not a JSON object -- refusing to overwrite it'); return @{ ok = $false; changed = $false; record = $null; lines = @($lines.ToArray()) } }
    $m = New-PimInstallNamesRecord -Names $Names -Current $cur
    if ($m.changed) {
        try { & $Write ([pscustomobject]$m.record) } catch { $lines.Add("install names NOT written ($want): $($_.Exception.Message)"); return @{ ok = $false; changed = $false; record = $null; lines = @($lines.ToArray()) } }
    }
    $back = $null
    try { $back = & $Read } catch { $lines.Add("install names written but NOT read back: $($_.Exception.Message)"); return @{ ok = $false; changed = $m.changed; record = $null; lines = @($lines.ToArray()) } }
    $bad = @()
    foreach ($k in @($Names.Keys)) {
        $v = ''
        if ($null -ne $back) {
            if ($back -is [System.Collections.IDictionary]) { if ($back.Contains($k)) { $v = "$($back[$k])".Trim() } }
            elseif ($back.PSObject.Properties[$k]) { $v = "$($back.$k)".Trim() }
        }
        if ($v -cne "$($Names[$k])") { $bad += "$k reads back '$v', not '$($Names[$k])'" }
    }
    if ($bad.Count) { $lines.Add("install names did NOT land: $($bad -join '; ')"); return @{ ok = $false; changed = $m.changed; record = $back; lines = @($lines.ToArray()) } }
    $lines.Add("install names verified: $want$(if ($m.changed) { ' (written)' } else { ' (already recorded)' })")
    return @{ ok = $true; changed = $m.changed; record = $back; lines = @($lines.ToArray()) }
}

# ---- NAMING-PROGRAMME-1 (framework naming-standard.json roles 'pull' + 'sqlsetup', Invardia 2026-12-12) -------------------
# Two user-assigned identities of an install carry the installation token in their name today:
#   the image-pull identity       id-pim-<token>      -> standard id-pim-pull      (its ONLY right: AcrPull on acrpim<token>)
#   the private-SQL setup identity id-pim-sql-<token> -> standard id-pim-sqlsetup  (private SQL only: Entra admin of the SQL
#                                                        server / member of grp-pim-sql-admins, the temporary Key Vault
#                                                        Secrets Officer on the one secret pim-first-superadmin)
# A NEW install creates the standard names. An EXISTING install keeps its old names until the programme's rename run moves
# it -- never a code change. So every lookup below is ORDERED and EXPLICIT: (1) a name the caller already knows, (2) the
# standard name, (3) the old name built from the token, (4) the ONE identity that matches the old name's pattern (never a
# guess between several). The old-pattern step can never pick a standard role identity (id-pim-web, id-pim-docs, ...):
# every standard name is refused by name first, and the pull pattern needs a digit (no standard role word has one).
function Get-PimPullIdentityName { return 'id-pim-pull' }
function Get-PimSqlSetupIdentityName { return 'id-pim-sqlsetup' }

function Get-PimStandardIdentityNames {
    <#
      PURE. Every standard id-pim-<role> identity name (PIM-StandardNames.ps1), plus names that are not the standard's but are never an
      install's pull or SQL setup identity either: id-pim-mcp, the docs role's earlier id-pim-asbuilt, the hybrid worker's role word.
      Without the list: those and the two names this file itself needs (Test-PimStandardNamesKnown says which it is).
    #>
    $std = @(); if (Get-Command Get-PimStandardNameTable -ErrorAction SilentlyContinue) { try { $std = @(Get-PimStandardNameTable | ForEach-Object { "$($_.identity)".Trim() } | Where-Object { $_ }) } catch { $std = @() } }
    return @(@($std) + @('id-pim-mcp', 'id-pim-asbuilt', 'id-pim-hybrid-worker', (Get-PimPullIdentityName), (Get-PimSqlSetupIdentityName)) | Select-Object -Unique)
}

function Test-PimStandardNamesKnown {
    <# PURE. Is the list of standard names loaded and not empty? Never throws. #>
    if (-not (Get-Command Get-PimStandardNameTable -ErrorAction SilentlyContinue)) { return $false }
    try { return [bool](@(Get-PimStandardNameTable | Where-Object { "$($_.identity)".Trim() }).Count) } catch { return $false }
}

function Test-PimStandardIdentityName {
    # PURE. Is -Name one of the standard / role identity names (case-insensitive)?
    param([AllowEmptyString()][string]$Name)
    $n = "$Name".Trim(); if (-not $n) { return $false }
    return [bool](@(Get-PimStandardIdentityNames | Where-Object { $_ -ieq $n }).Count)
}

function Get-PimInstallOwnNames {
    <#
      The names that are THIS installation's own -- its apps, jobs and identities: what the install record says (-Record; else what
      Get-PimInstallName answers), every name a PIM role can carry, and the standard's (PIM-StandardNames.ps1). -Also = names the caller runs
      with. Something else in the same resource group is not PIM's own, whoever made it. Test with Test-PimInstallOwnName.
    #>
    param([AllowNull()][object]$Record = $null, [AllowEmptyCollection()][string[]]$Also = @())
    $out = [System.Collections.Generic.List[string]]::new()
    $add = { param($x) $x = "$x".Trim().ToLowerInvariant(); if ($x -and -not $out.Contains($x)) { $out.Add($x) } }
    foreach ($r in @(Get-PimInstallNameRoles | Where-Object { $_ -ne 'sqlAdminGroup' })) {
        & $add (Get-PimInstallName -Role $r -Record $Record)
        foreach ($c in @(Get-PimInstallNameCandidates -Role $r)) { & $add $c }
    }
    if (Get-Command Get-PimStandardNameTable -ErrorAction SilentlyContinue) { try { foreach ($t in @(Get-PimStandardNameTable)) { foreach ($c in @($t.jobs) + @($t.app)) { & $add $c } } } catch { Write-Verbose "standard names not read: $($_.Exception.Message)" } }
    foreach ($c in @(Get-PimStandardIdentityNames) + @($Also)) { & $add $c }
    return $out.ToArray()
}

function Test-PimInstallOwnName {
    <# PURE. Is -Name one of -Own (Get-PimInstallOwnNames)? A managed tenant's pull job may carry its number: ca-pim-downlink-s<n>. #>
    param([AllowNull()][AllowEmptyString()][string]$Name, [AllowEmptyCollection()][string[]]$Own = @())
    $x = "$Name".Trim().ToLowerInvariant(); if (-not $x) { return $false }
    return [bool]($Own -contains $x -or $x -cmatch '^caj?-pim-downlink-s\d+$')
}

function Test-PimOldPullIdentityName {
    <#
      PURE. The OLD image-pull identity name id-pim-<token> (naming-standard.json oldNames pattern ^id-pim-[a-z]*[0-9][a-z0-9]*$).
      Never a standard / role identity, never the SQL setup identity id-pim-sql-*. With -Token only id-pim-<token> itself.
      Without the list of standard names a token without a digit is refused too: it could spell a role.
    #>
    param([AllowEmptyString()][string]$Name, [AllowEmptyString()][string]$Token = '')
    $n = "$Name".Trim().ToLowerInvariant()
    if (-not $n -or (Test-PimStandardIdentityName $n) -or $n -like 'id-pim-sql*') { return $false }
    $t = "$Token".Trim().ToLowerInvariant()
    if ($t) { return ($n -ceq "id-pim-$t" -and ((Test-PimStandardNamesKnown) -or $n -cmatch '^id-pim-[a-z]*[0-9][a-z0-9]*$')) }
    return ($n -cmatch '^id-pim-[a-z]*[0-9][a-z0-9]*$')
}

function Test-PimOldSqlSetupIdentityName {
    <#
      PURE. The OLD private-SQL setup identity name id-pim-sql-<token> (naming-standard.json oldNames pattern
      ^id-pim-sql-[a-z0-9]+$). Never a standard name. With -Token only id-pim-sql-<token> itself.
    #>
    param([AllowEmptyString()][string]$Name, [AllowEmptyString()][string]$Token = '')
    $n = "$Name".Trim().ToLowerInvariant()
    if (-not $n -or (Test-PimStandardIdentityName $n)) { return $false }
    $t = "$Token".Trim().ToLowerInvariant()
    if ($t) { return ($n -ceq "id-pim-sql-$t") }
    return ($n -cmatch '^id-pim-sql-[a-z0-9]+$')
}

function Test-PimPullIdentityName {
    # PURE. Is -Name an install's image-pull identity -- the standard id-pim-pull or an old id-pim-<token>?
    param([AllowEmptyString()][string]$Name)
    return ("$Name".Trim() -ieq (Get-PimPullIdentityName)) -or (Test-PimOldPullIdentityName -Name $Name)
}

function Test-PimSqlSetupIdentityName {
    # PURE. Is -Name an install's private-SQL setup identity -- the standard id-pim-sqlsetup or an old id-pim-sql-<token>?
    param([AllowEmptyString()][string]$Name)
    return ("$Name".Trim() -ieq (Get-PimSqlSetupIdentityName)) -or (Test-PimOldSqlSetupIdentityName -Name $Name)
}

function Get-PimInstallIdentityCandidates {
    <#
      PURE. The names to look up, IN ORDER, for -Role pull | sqlsetup: -Preferred (a name the caller already knows), the
      standard name, then the old name from -Token (id-pim-<token> / id-pim-sql-<token>; only when it is a valid old name --
      a token that would spell a standard role name is never used).
    #>
    param([Parameter(Mandatory)][ValidateSet('pull', 'sqlsetup')][string]$Role, [AllowEmptyString()][string]$Token = '', [AllowEmptyString()][string]$Preferred = '')
    $t = "$Token".Trim().ToLowerInvariant()
    $out = New-Object System.Collections.Generic.List[string]
    $add = { param($x) $x = "$x".Trim(); if ($x -and -not @($out | Where-Object { $_ -ieq $x }).Count) { [void]$out.Add($x) } }
    & $add $Preferred
    if ($Role -eq 'pull') {
        & $add (Get-PimPullIdentityName)
        if ($t -and (Test-PimOldPullIdentityName -Name "id-pim-$t" -Token $t)) { & $add "id-pim-$t" }
    } else {
        & $add (Get-PimSqlSetupIdentityName)
        if ($t -and (Test-PimOldSqlSetupIdentityName -Name "id-pim-sql-$t" -Token $t)) { & $add "id-pim-sql-$t" }
    }
    return @($out.ToArray())
}

function Select-PimInstallIdentity {
    <#
      PURE. Pick the install's -Role pull | sqlsetup identity from -Identities (the resource group's user-assigned identities:
      objects with name, or only id). Order: each Get-PimInstallIdentityCandidates name (exact, case-insensitive), then the
      ONE identity matching the old pattern (more than one = none, with a note). -Exclude: names never chosen (e.g. an
      identity a container app carries). Returns @{ identity; name; source = preferred|standard|old-name|old-pattern|'';
      note }.
    #>
    param([Parameter(Mandatory)][ValidateSet('pull', 'sqlsetup')][string]$Role, [AllowEmptyCollection()][object[]]$Identities = @(),
          [AllowEmptyString()][string]$Token = '', [AllowEmptyString()][string]$Preferred = '', [AllowEmptyCollection()][string[]]$Exclude = @())
    $nameOf = { param($o) $n = ''
        if ($o -is [string]) { $n = $o } elseif ($o -is [System.Collections.IDictionary]) { $n = "$($o['name'])"; if (-not $n) { $n = "$($o['id'])" } }
        elseif ($null -ne $o) { $n = "$($o.name)"; if (-not $n) { $n = "$($o.id)" } }
        return (@("$n" -split '/' | Where-Object { $_ })[-1]) }
    $ex = @($Exclude | Where-Object { "$_".Trim() } | ForEach-Object { (@("$_" -split '/' | Where-Object { $_ })[-1]).ToLowerInvariant() })
    $ids = @(@($Identities) | Where-Object { $null -ne $_ -and "$(& $nameOf $_)".Trim() -and $ex -notcontains "$(& $nameOf $_)".ToLowerInvariant() })
    $std = if ($Role -eq 'pull') { Get-PimPullIdentityName } else { Get-PimSqlSetupIdentityName }
    $res = @{ identity = $null; name = ''; source = ''; note = '' }
    foreach ($c in @(Get-PimInstallIdentityCandidates -Role $Role -Token $Token -Preferred $Preferred)) {
        $hit = @($ids | Where-Object { "$(& $nameOf $_)" -ieq $c })[0]
        if ($null -ne $hit) {
            $res.identity = $hit; $res.name = "$(& $nameOf $hit)"
            $res.source = if ("$Preferred".Trim() -and $c -ieq "$Preferred".Trim()) { 'preferred' } elseif ($c -ieq $std) { 'standard' } else { 'old-name' }
            return $res
        }
    }
    $pat = @($ids | Where-Object { $n = "$(& $nameOf $_)"; if ($Role -eq 'pull') { Test-PimOldPullIdentityName -Name $n } else { Test-PimOldSqlSetupIdentityName -Name $n } })
    if ($pat.Count -eq 1) { $res.identity = $pat[0]; $res.name = "$(& $nameOf $pat[0])"; $res.source = 'old-pattern'; return $res }
    $what = if ($Role -eq 'pull') { 'image-pull' } else { 'private-SQL setup' }
    if ($pat.Count -gt 1) { $res.note = "$($pat.Count) old $what identities ($(@($pat | ForEach-Object { & $nameOf $_ }) -join ', ')) -- none is guessed; name it explicitly" }
    else { $res.note = "no $what identity ($std or its old name) in the resource group" }
    return $res
}

function Test-PimSqlSetupAdminCurrent {
    <#
      PURE. The deploy's freshness probe for a PRIVATE-SQL install (Invoke-PimDeployAll Test-HostingPrereqsPresent): is the
      SQL server administered by the install's SQL setup identity? CURRENT when
        (a) the server's Entra admin IS the setup identity (single-principal design), or
        (b) the server's Entra admin is the SQL admin GROUP (by login = -GroupName, or the admin SID = -GroupObjectId) AND the
            setup identity is a member of it (-GroupMemberIds: the group's member object ids, $null = not readable).
      Returns $true (current), $false (not current) or $null (the group's members could not be read: undetermined).
    #>
    param([AllowEmptyString()][string]$AdminSid, [AllowEmptyString()][string]$AdminLogin, [AllowEmptyString()][string]$SetupObjectId,
          [AllowEmptyString()][string]$GroupName = 'grp-pim-sql-admins', [AllowEmptyString()][string]$GroupObjectId = '',
          [AllowNull()][object[]]$GroupMemberIds = $null)
    $sid = "$AdminSid".Trim().ToLowerInvariant(); $oid = "$SetupObjectId".Trim().ToLowerInvariant()
    if (-not $oid -or -not $sid) { return $false }
    if ($sid -eq $oid) { return $true }
    $isGroup = ("$GroupName".Trim() -and "$AdminLogin".Trim() -ieq "$GroupName".Trim()) -or ("$GroupObjectId".Trim() -and $sid -eq "$GroupObjectId".Trim().ToLowerInvariant())
    if (-not $isGroup) { return $false }
    if ($null -eq $GroupMemberIds) { return $null }
    return [bool](@(@($GroupMemberIds) | Where-Object { "$_".Trim().ToLowerInvariant() -eq $oid }).Count)
}
