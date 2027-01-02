<#
.SYNOPSIS
    FLEET-SETUPSTEPS (framework contract, agreed with Invardia 2026-11-03; the same field from SI, PIM and EPS):
    the heartbeat field `setupSteps` -- one entry per ONE-TIME install step, with its state from a REAL check.

.DESCRIPTION
    Shape (Invardia ignores unknown keys; at most 50 entries):
        setupSteps: [ { key; title; state = ok | missing | n/a | unknown; since; how = updater | support-app | customer;
                        checkedAt = <ISO UTC>; detail = <= 200 chars, no secrets } ]
      + state = wider (RIGHTS-SCOPE-WIDER-1, Invardia wire PIM 3.1.108): key live-rights-wider-<n>, plus { identity = the resource name id-pim-<role>
        always; role = the role definition GUID; heldScope; approvedScope = full ARM scope ids; principalId = optional GUID }
    RULES
      * one entry per one-time step (the step list below is THE list -- install-steps S1-S16);
      * the state comes from a REAL check: the updater reads its facts on every run (Get-PimSetupStepUpdaterFacts) and
        stores them in pim.Settings 'UpdateState'.setupFacts; the heartbeat adds what it reads itself (the setup Controls,
        supportSqlAccess). A fact that could not be read is 'unknown' -- NEVER a guessed ok;
      * `how` = who can fix it.
    WHERE THE FACTS COME FROM
      updater (UpdateState.setupFacts)  private network (the Container Apps environment's internal flag), the Jobs Operator role
                                        + SchedulerTickJobId (converge-defaults lines), CR8 (ACR admin user, Key Vault purge
                                        protection, no SAS in PIM_UPDATE_SOURCE_URL, SQL auditing), the front state (Key Vault
                                        key 'signin-front' + SQL schema 'signin'), the front's private Key Vault, the pull /
                                        publish jobs' Reader on themselves, the as-built storage + rights, the database
                                        job (OPEN-06: present, on version, its identity in the SQL admin group), the
                                        identity names (NAM-03: every role runs as id-pim-<role>, no old identity holds rights),
                                        SEC-10: the vaults' purge protection + soft delete, and the secrets of the container
                                        apps + jobs (Key Vault references or plain -- counts only; ARM GET, no new right)
      updater (UpdateState, own keys)   sqlAccess (run 1 / run 2 / updater in the admin group), signIn (the layer),
                                        enginePermissions (the 95.2i check: Graph + the Reader at the tenant root)
      heartbeat                         Controls (mail-sender, licence-valid, uplink-key, update-ring, identity-permissions),
                                        supportSqlAccess { group; dbUser }, PermissionSnapshot (the Manager's check, or the
                                        engine's own refresh when it is older than 24 h -- SETUPSTEPS-TRUTH (b))
      both (SETUPSTEPS-TRUTH (a))       the read-only SIGNED procedure [pim].[usp_AccessFacts] (Read-PimAccessFacts below): the
                                        Support app's database user + run 2, seen with EXECUTE only (absent = today's read)
    PURE first (New-PimSetupSteps and every mapper -- offline-tested in tests/Test-PimSetupSteps.ps1), then the one reader
    the updater calls (Get-PimSetupStepUpdaterFacts; ARM GET + one SQL scalar through seams; never throws, never writes).
    PS 5.1 + 7, no modules, no az, ASCII only.
#>
#Requires -Version 5.1
Set-StrictMode -Off
if (-not (Get-Command Get-PimUplinkSwitchText -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-GovernedSettings.ps1') }   # DATA-PIM-011: the report switches live in pim.Setting
# SEC-10: keyvault-secrets-only takes WHO fixes it from the updater's move (Get-PimSkvSetupStepState) -- loaded when present.
if (-not (Get-Command Get-PimSkvSetupStepState -ErrorAction SilentlyContinue)) { $__pimSkvLib = Join-Path $PSScriptRoot 'PIM-SecretsToKeyVault.ps1'; if (Test-Path -LiteralPath $__pimSkvLib) { . $__pimSkvLib } }
# PRIVATE-NO-TLS-INSPECT-1: the default-route check of 'private-no-tls-inspection' (Get-PimTlsApplianceDefaultRoute)
if (-not (Get-Command Get-PimTlsApplianceDefaultRoute -ErrorAction SilentlyContinue)) { $__pimTlsLib = Join-Path $PSScriptRoot 'PIM-TlsInspection.ps1'; if (Test-Path -LiteralPath $__pimTlsLib) { . $__pimTlsLib } }

# ---------------------------------------------------------------------------------------------------------------------
# THE STEP LIST (install-steps S1-S16). Literal-returning function: child-scope safe ($script: defaults are $null there).
# since = the release that first needs the step; how = who can fix it.
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimSetupStepCatalog {
    return @(
        [ordered]@{ key = 'mail-sender';              title = 'Mail sender set up';                                  since = '2.4.0';   how = 'customer' }
        [ordered]@{ key = 'private-network';          title = 'Private network (opt-in)';                            since = '3.0.19';  how = 'support-app' }
        # PRIVATE-NO-TLS-INSPECT-1 (framework, owner 2026-12-07): a private install whose subnets send 0.0.0.0/0 to a firewall
        # appliance -- the customer confirms the firewall does not inspect TLS to PIM's hosts; unknown until the pool is Succeeded.
        [ordered]@{ key = 'private-no-tls-inspection'; title = 'No TLS inspection on the firewall (private network)';  since = '3.1.84';  how = 'customer' }
        [ordered]@{ key = 'support-arm';              title = 'Support app: subscription rights';                    since = '2.4.649'; how = 'customer' }
        [ordered]@{ key = 'support-sql';              title = 'Support app: database access';                        since = '2.4.649'; how = 'support-app' }
        # SUPPORT-IN-SQL-GROUP-FAULT-1 (Invardia yes 2026-12-25; the rule SQLADMIN-SUPPORT-NEVER-1): the Support app as a member or an owner of the
        # SQL admin group is a fault of its own, so it is a task at Invardia and not only a line in a log. PIM never removes it.
        [ordered]@{ key = 'support-not-sql-admin';    title = 'Support app: not in the SQL admin group';             since = '3.1.118'; how = 'support-app' }
        [ordered]@{ key = 'asbuilt-storage';          title = 'Installation documentation: storage, identity and job';                  since = '2.4.581'; how = 'updater' }
        [ordered]@{ key = 'asbuilt-rights';           title = 'Installation documentation: write right and support role';               since = '2.4.581'; how = 'customer' }
        [ordered]@{ key = 'signin-front';             title = 'Sign-in front in place of Easy Auth';                 since = '2.4.655'; how = 'support-app' }
        [ordered]@{ key = 'front-state';              title = 'Sign-in front key and database schema';               since = '2.4.656'; how = 'support-app' }
        [ordered]@{ key = 'cr8-hardening';            title = 'Registry, Key Vault, update source and SQL audit hardening'; since = '2.4.632'; how = 'support-app' }
        [ordered]@{ key = 'sql-least-privilege';      title = 'Database least privilege (run 1 and run 2)';         since = '2.4.644'; how = 'support-app' }
        [ordered]@{ key = 'updater-not-sql-admin';    title = 'Updater out of the SQL admin group';                  since = '2.4.645'; how = 'support-app' }
        [ordered]@{ key = 'engine-graph-permissions'; title = 'Engine Microsoft Graph permissions';                  since = '2.4.0';   how = 'customer' }
        [ordered]@{ key = 'jobs-operator';            title = 'Manager may start the engine after a change';         since = '2.4.547'; how = 'support-app' }
        [ordered]@{ key = 'licence';                  title = 'Licence and install key';                             since = '2.4.500'; how = 'support-app' }
        [ordered]@{ key = 'update-ring';              title = 'Update ring set';                                     since = '2.4.323'; how = 'support-app' }
        [ordered]@{ key = 'engine-root-reader';       title = 'Engine Reader at the tenant root';                    since = '2.4.529'; how = 'customer' }
        [ordered]@{ key = 'front-private-kv';         title = 'Private Key Vault for the sign-in front';             since = '2.4.656'; how = 'support-app' }
        # SETUPSTEPS-TRUTH (e): the updater may NOT assign roles (P9) -- it only notes the refusal; the Support app grants it
        # (ops grant-job-self-reader.ps1).
        [ordered]@{ key = 'job-self-reader';          title = 'Pull / publish jobs read their own runs';             since = '2.4.636'; how = 'support-app' }
        # OPEN-06 / NO-PERSON-DB-ADMIN: the in-network database job, its version and its identity in the SQL admin group (the
        # updater creates the job; the Support app adds the identity to the group -- the updater never writes a membership).
        [ordered]@{ key = 'db-job';                   title = 'Database job (no person needs database admin)';       since = '3.0.36';  how = 'support-app' }
        # NAM-03 / framework 12.11c item 3 + ruling (b) (key agreed by Invardia 2026-11-07): every role runs as id-pim-<role> and
        # no old identity still holds rights (the updater reads the apps / jobs / identities and the old ones' rights:
        # Read-PimIdentityNamesFact, PIM-IdentitySplit.ps1; the Support app moves an identity -- Move-PimIdentities.ps1).
        # SEC-10 (framework ALIGN-AUTO-ALL item 1; key names are Invardia's, how 'updater' as the framework says): the install's
        # Key Vault has purge protection (and soft delete) on; every secret PIM uses is a Key Vault secret or reference -- none
        # in plain app settings / container env / job definitions (Get-PimSetupSecretPlainCount; the detail names counts only).
        [ordered]@{ key = 'keyvault-purge-protection'; title = 'Key Vault purge protection on';                      since = '3.1.1';   how = 'updater' }
        [ordered]@{ key = 'keyvault-secrets-only';    title = 'Secrets only in Key Vault';                          since = '3.1.1';   how = 'updater' }
        # SECRETS-WRITE (key + states agreed by Invardia 2026-12-11): the 3.1.89 updater moves a custom-named SMTP relay secret
        # ONCE to the declared name (Invoke-PimShoRelayNameMove). The fact relaySecretName = moved | not-needed | failed; the
        # step's state stays in the closed list (moved / not-needed -> ok, failed -> missing) and its detail STARTS with that
        # word, so Invardia can count the installs that moved. Never a secret name in the detail.
        [ordered]@{ key = 'relay-secret-name';        title = 'Relay password under its declared secret name';       since = '3.1.89';  how = 'updater' }
        [ordered]@{ key = 'identity-names';           title = 'Identity names follow the standard (id-pim-<role>)';  since = '3.0.57';  how = 'support-app' }
        # BUILT-IN-AUTH-1 (owner 2026-11-14): the Manager on Microsoft's built-in sign-in, the ONE standard (no client secret, token
        # store, account picker, 8-hour session, no front container, the web identity without a Key Vault role). The updater only
        # REPORTS it (engine/_shared/PIM-BuiltinAuth.ps1 Invoke-PimBuiltinAuthCheck); setup fixes it (Set-PimManagerEasyAuth.ps1).
        [ordered]@{ key = 'builtin-signin';           title = 'Microsoft built-in sign-in (the standard)';            since = '3.1.26';  how = 'support-app' }
        # ENGINE-RIGHT-LEFT-1 (framework RIGHTS-1 point 7b; Invardia 2026-12-25): is a right of the engine left on the update job that it needs no
        # more? missing = yes, ok = no, n/a = it still needs it (it waits for the image job), unknown = not known (never ok). Its own key:
        # live-rights-engine is the read of ALL the engine's rights.
        [ordered]@{ key = 'engine-updater-right';     title = 'Engine: no right left on the update job';              since = '3.1.118';  how = 'support-app' }
        # ENGINE-RIGHT-NEEDED-GONE-1: the other question, its own key, because the answer is the opposite act: missing = the engine still has to repair the
        # update job and has no right to (give it back); ok = it has it; n/a = the image job repairs that job; unknown = not known
        [ordered]@{ key = 'engine-repairs-updater';   title = 'Engine: can repair the update job';                    since = '3.1.118';  how = 'support-app' }
        # UPDATER-SWEEP-RIGHT-1 (Invardia 2026-12-08; framework RIGHTS-1.8 key live-rights-<role>): the updater's own rights, read
        # live. 3.1.84 reads ONE of them -- EXECUTE on the support-grant sweep procedure; held = unknown (partly read, never ok)
        # until the full RIGHTS-1.8 read of the updater's rights is built; missing = missing, granted by the Support app.
        [ordered]@{ key = 'live-rights-updater';      title = 'Updater: its own rights (live read)';                  since = '3.1.84';  how = 'support-app' }
    )
}
function Get-PimSetupStepMax { return 50 }
function Get-PimSetupStepDetailMax { return 200 }
# 'wrong' (RIGHTS-NO-GAPS-1 point 6, 3.1.109): a right held with another condition than approved -- the wider fields + approvedCondition
function Get-PimSetupStepStateList { return @('ok', 'missing', 'n/a', 'unknown', 'waiting-customer', 'wider', 'wrong') }
function Test-PimSetupStepHasField { <# PURE. Is the field there at all (a null value counts)? #> param([AllowNull()][object]$Object, [string]$Name) if ($Object -is [System.Collections.IDictionary]) { return [bool]$Object.Contains($Name) }; return [bool]($null -ne $Object -and $Object.PSObject.Properties[$Name]) }
# RIGHTS-SCOPE-WIDER-1 wire (Invardia, PIM 3.1.108): a 'wider' entry carries exactly these four fields on top of the step fields
function Get-PimSetupStepWiderFields { return @('identity', 'role', 'heldScope', 'approvedScope', 'principalId') }   # principalId optional
function Test-PimSetupStepWiderValues {
    # PURE. The wider fields as Invardia takes them: role = a role definition GUID (never a name); identity = ALWAYS the resource
    # name id-pim-<role> (a GUID alone = identity-unknown, refused; never a rights-list key); principalId = optional, a GUID when
    # present (compared, never used); heldScope / approvedScope = full ARM scope ids ('/'...). A 'wider' entry with approvedScope sent
    # as null = the list has no row for the role (remove only). A 'wrong' entry has approvedCondition too (null = none is approved).
    param([AllowNull()][object]$Entry)
    $isWrong = ("$(Get-PimSetupStepField $Entry 'state')" -ceq 'wrong')
    if ($isWrong -ne (Test-PimSetupStepHasField $Entry 'approvedCondition') -or -not (Test-PimSetupStepHasField $Entry 'approvedScope')) { return $false }
    if ("$(Get-PimSetupStepField $Entry 'approvedCondition')".Length -gt 4000) { return $false }
    $guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    if ("$(Get-PimSetupStepField $Entry 'role')" -notmatch $guid) { return $false }
    if ("$(Get-PimSetupStepField $Entry 'identity')" -cnotmatch '^id-pim-[a-z0-9-]+$') { return $false }
    $pr = Get-PimSetupStepField $Entry 'principalId'
    if ($null -ne $pr -and "$pr" -notmatch $guid) { return $false }
    foreach ($f in 'heldScope', 'approvedScope') { if ($f -eq 'approvedScope' -and -not $isWrong -and $null -eq (Get-PimSetupStepField $Entry $f)) { continue }; $s = "$(Get-PimSetupStepField $Entry $f)"; if (-not $s.StartsWith('/') -or $s -match '\s' -or $s.Length -gt 400) { return $false } }
    return $true
}
function Test-PimSetupStepTicketId { <# PURE. A customer ticket id SUP-yyyy-nnnnn (framework WAITING-CUSTOMER, 2026-11-08). #> param([AllowNull()][string]$Id) return [bool]("$Id" -cmatch '^SUP-\d{4}-\d{5}$') }
function Get-PimSetupStepHowList { return @('updater', 'support-app', 'customer') }
function Get-PimSetupStepFreshDays { return 7 }

# ---------------------------------------------------------------------------------------------------------------------
# PURE helpers
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimSetupStepField {
    # PURE. A property of a PSCustomObject or a dictionary; $null when absent.
    param([AllowNull()][object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    if ($Object -is [string]) { return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function ConvertTo-PimSetupStepObject {
    # PURE. A stored value as an object: JSON text (also double-encoded) is parsed; unparsable = $null.
    param([AllowNull()][object]$Value)
    $v = $Value
    for ($i = 0; $i -lt 2 -and $v -is [string]; $i++) {
        $s = "$v".Trim(); if (-not $s) { return $null }
        try { $v = $s | ConvertFrom-Json } catch { return $null }
    }
    return $v
}

function ConvertTo-PimSetupStepUtc {
    # PURE. A time (text / [datetime] / [datetimeoffset]) -> UTC [datetime], or $null.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $s = "$Value".Trim(); if (-not $s) { return $null }
    try { return ([datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)) } catch { return $null }
}

function ConvertTo-PimSetupStepBool {
    # PURE. $true / $false / 'true' / 'false' / 1 / 0 -> [bool]; anything else (incl. $null) -> $null (= not known).
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $s = "$Value".Trim().ToLowerInvariant()
    if ($s -in @('true', '1', 'yes')) { return $true }
    if ($s -in @('false', '0', 'no')) { return $false }
    return $null
}

function Test-PimSetupStepSecretText {
    # PURE. Does the text look like it carries a secret? (SAS, account key, password, bearer / JWT, a private key, an install key.)
    param([AllowNull()][string]$Text)
    $t = "$Text"
    if (-not $t) { return $false }
    return [bool]($t -match '(?i)(\bsig=|\bsv=\d|SharedAccessSignature|AccountKey=|password\s*[=:]|pwd\s*=|client_secret|secret\s*[=:]|\bBearer\s+[A-Za-z0-9._-]{8,}|\beyJ[A-Za-z0-9_-]{10,}|-----BEGIN|\binv-[A-Za-z0-9_-]{20,})')
}

function ConvertTo-PimSetupStepDetail {
    # PURE. The detail as it may leave: one line, no secret (a secret-looking text is replaced), at most 200 characters.
    param([AllowNull()][string]$Text)
    $t = ("$Text" -replace '[\r\n\t]+', ' ' -replace '\s{2,}', ' ').Trim()
    if (Test-PimSetupStepSecretText -Text $t) { $t = 'detail withheld (it looked like it carried a secret)' }
    $max = Get-PimSetupStepDetailMax
    if ($t.Length -gt $max) { $t = $t.Substring(0, $max - 3) + '...' }
    return $t
}

function Test-PimSetupStepEntry {
    # PURE. Is one entry valid in the agreed shape? (kebab key, known state / how, a version since, ISO checkedAt, a safe detail)
    param([AllowNull()][object]$Entry)
    if ($null -eq $Entry) { return $false }
    $k = "$(Get-PimSetupStepField $Entry 'key')"
    if ($k -notmatch '^[a-z0-9]+(-[a-z0-9]+)*$' -or $k.Length -gt 60) { return $false }
    if ("$(Get-PimSetupStepField $Entry 'state')" -cnotin (Get-PimSetupStepStateList)) { return $false }
    # 'waiting-customer' carries its ticket (SUP-yyyy-nnnnn); a ticket on any other state is not the agreed shape
    $tk = Get-PimSetupStepField $Entry 'ticket'
    if ("$(Get-PimSetupStepField $Entry 'state')" -ceq 'waiting-customer') { if (-not (Test-PimSetupStepTicketId -Id "$tk")) { return $false } }
    elseif ($null -ne $tk) { return $false }
    # 'wider' carries its fields, valid (Test-PimSetupStepWiderValues); any other state carries none of them
    if ("$(Get-PimSetupStepField $Entry 'state')" -cin @('wider', 'wrong')) { if (-not (Test-PimSetupStepWiderValues -Entry $Entry)) { return $false } }
    elseif (@(@(Get-PimSetupStepWiderFields) + 'approvedCondition' | Where-Object { $null -ne (Get-PimSetupStepField $Entry $_) }).Count) { return $false }
    if ("$(Get-PimSetupStepField $Entry 'how')" -cnotin (Get-PimSetupStepHowList)) { return $false }
    if ("$(Get-PimSetupStepField $Entry 'since')" -notmatch '^\d{1,4}\.\d{1,6}\.\d{1,6}$') { return $false }
    if ("$(Get-PimSetupStepField $Entry 'checkedAt')" -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $false }
    $t = "$(Get-PimSetupStepField $Entry 'title')"; if (-not $t.Trim() -or $t.Length -gt 100) { return $false }
    $d = "$(Get-PimSetupStepField $Entry 'detail')"
    if ($d.Length -gt (Get-PimSetupStepDetailMax) -or (Test-PimSetupStepSecretText -Text $d)) { return $false }
    return $true
}

function Get-PimSetupStepControl {
    # PURE. The state of one setup Control (Get-PimSetupControlStates output) by id; $null when absent.
    param([object[]]$Controls = @(), [string]$Id)
    foreach ($c in @($Controls | Where-Object { $null -ne $_ })) { if ("$(Get-PimSetupStepField $c 'id')" -eq $Id) { return $c } }
    return $null
}

function Test-PimUpdateSourceUrlNoSas {
    # PURE. CR8 step 5: PIM_UPDATE_SOURCE_URL carries no SAS (no query string with sig= / sv= / se=). Empty = no SAS ($true).
    param([AllowNull()][string]$Url)
    $u = "$Url".Trim()
    if (-not $u) { return $true }
    $q = ''; $i = $u.IndexOf('?'); if ($i -ge 0) { $q = $u.Substring($i + 1) }
    return -not [bool]($q -match '(?i)(^|&)(sig|sv|se|sp|st|skoid)=')
}

function ConvertFrom-PimSetupConvergeLines {
    <#
      PURE. The converge-defaults lines (Invoke-PimUpdateConvergeDefaults .lines: id; level; text) -> the Jobs Operator facts:
        jobsOperator  RETIRED (SECURE-WEB-1, 2026-11-14): always $null -- the Manager holds no job right any more
        webNeverRightsClear  'manager-never-rights': 'none held' = $true, 'HELD' = $false, 'not checked' = $null
        tickJobIdSet  'tick-start': already set / set / kept = $true, 'not set' = $false, 'not checked' = $null (informative only)
    #>
    param([object[]]$Lines = @())
    # 'engine-updater-rights': every variant of Get-PimEngineUpdaterRightDecision, the warning first (it holds the words 'none held' or 'WAITS' too).
    # engineUpdaterRightsNoRepair = $true: the right is still needed and NOT there; engineUpdaterRightsWait = $true: needed and there. Another text or
    # no line = all three $null = not known.
    $o = [ordered]@{ jobsOperator = $null; webNeverRightsClear = $null; tickJobIdSet = $null; engineUpdaterRightsClear = $null; engineUpdaterRightsWait = $null; engineUpdaterRightsNoRepair = $null }
    foreach ($l in @($Lines | Where-Object { $null -ne $_ })) {
        $id = "$(Get-PimSetupStepField $l 'id')"; $tx = "$(Get-PimSetupStepField $l 'text')"; $lv = "$(Get-PimSetupStepField $l 'level')"
        if ($id -eq 'manager-never-rights') {
            if ($tx -match '-- none held') { $o.webNeverRightsClear = $true } elseif ($tx -match '-- HELD') { $o.webNeverRightsClear = $false } else { $o.webNeverRightsClear = $null }
        } elseif ($id -eq 'engine-updater-rights') {
            if ($tx -match 'cannot put the update job back') { $o.engineUpdaterRightsNoRepair = $true } elseif ($tx -match '-- none held \(correct\)') { $o.engineUpdaterRightsClear = $true } elseif ($tx -match '-- HELD') { $o.engineUpdaterRightsClear = $false } elseif ($tx -match '-- WAITS') { $o.engineUpdaterRightsWait = $true }
        } elseif ($id -eq 'tick-start') {
            if ($tx -match 'not checked|not converged') { $o.tickJobIdSet = $null }
            elseif ($tx -match 'not set') { $o.tickJobIdSet = $false }
            elseif ($lv -eq 'changed' -or $tx -match 'already set|-- kept|-- set') { $o.tickJobIdSet = $true }
        }
    }
    return $o
}

function ConvertFrom-PimSetupJobSelfIdResult {
    <#
      PURE. The pull / publish jobs' Reader on themselves (Invoke-PimJobSelfIdUpdate: ok; log[]; notes[]) -> ok | missing | n/a | $null.
      No such job at this install = n/a; a refusal note = missing; the jobs could not be listed = $null (unknown).
    #>
    param([AllowNull()][object]$Result)
    if ($null -eq $Result) { return $null }
    $log = @(@(Get-PimSetupStepField $Result 'log') | Where-Object { $_ })
    $notes = @(@(Get-PimSetupStepField $Result 'notes') | Where-Object { $_ })
    if (@($notes | Where-Object { "$_" -match "'Reader' on itself is not assigned|no identity to grant" }).Count) { return 'missing' }
    if (@($log | Where-Object { "$_" -match "'Reader' on itself (ensured|already assigned)" }).Count) { return 'ok' }
    if ("$(Get-PimSetupStepField $Result 'detail')" -match 'could not be listed') { return $null }
    if (-not $log.Count -and -not $notes.Count) { return 'n/a' }
    return $null
}

function ConvertFrom-PimSetupSqlAuditResult {
    # PURE. SQL auditing (Invoke-PimSqlAuditConverge: ok; lines[]) -> $true (on) / $false (refused, still off) / $null (not checked).
    param([AllowNull()][object]$Result)
    if ($null -eq $Result) { return $null }
    $lines = @(@(Get-PimSetupStepField $Result 'lines') | Where-Object { $_ })
    if (@($lines | Where-Object { "$(Get-PimSetupStepField $_ 'text')" -match 'not checked' }).Count) { return $null }
    $ok = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $Result 'ok')
    return $ok
}

function Get-PimSetupStepAsBuiltFacts {
    <#
      The as-built entries. Get-PimAsBuiltSetupState (engine/_shared/PIM-AsBuilt.ps1, PURE; storage = ok|missing|denied|unknown,
      rights = ok|missing|unknown, detail) is called when it exists -- with whatever of -Result / -Converge / -Lines it declares;
      absent (an older build) = both 'unknown', detail 'not checked by this version'. Never throws.
    #>
    param([AllowNull()][object]$AsBuiltResult)
    $cmd = Get-Command Get-PimAsBuiltSetupState -ErrorAction SilentlyContinue
    if (-not $cmd) { return [ordered]@{ asBuiltStorage = 'unknown'; asBuiltRights = 'unknown'; asBuiltDetail = 'not checked by this version' } }
    try {
        $args2 = @{}
        foreach ($n in @('Result', 'Converge', 'ConvergeResult', 'AsBuilt')) { if ($cmd.Parameters.ContainsKey($n)) { $args2[$n] = $AsBuiltResult } }
        if ($cmd.Parameters.ContainsKey('Lines')) { $args2['Lines'] = @(Get-PimSetupStepField $AsBuiltResult 'lines') }
        $r = Get-PimAsBuiltSetupState @args2
        $st = "$(Get-PimSetupStepField $r 'storage')".Trim().ToLowerInvariant()
        $rt = "$(Get-PimSetupStepField $r 'rights')".Trim().ToLowerInvariant()
        if ($st -notin @('ok', 'missing', 'denied', 'unknown')) { $st = 'unknown' }
        if ($rt -notin @('ok', 'missing', 'unknown')) { $rt = 'unknown' }
        return [ordered]@{ asBuiltStorage = $st; asBuiltRights = $rt; asBuiltDetail = "$(Get-PimSetupStepField $r 'detail')" }
    } catch {
        return [ordered]@{ asBuiltStorage = 'unknown'; asBuiltRights = 'unknown'; asBuiltDetail = "the installation documentation state could not be read: $(((("$($_.Exception.Message)") -split "`n")[0]).Trim())" }
    }
}

function Get-PimSetupStepDbJobFacts {
    <#
      OPEN-06: the 'db-job' facts. Get-PimDbInitSetupState (engine/_shared/PIM-DbInitJob.ps1, PURE; dbJob = ok|missing|unknown,
      dbJobDetail) is called when it exists; absent (a build without it) = 'unknown', detail 'not checked by this version'.
      Never throws.
    #>
    param([AllowNull()][object]$DbInitResult)
    if (-not (Get-Command Get-PimDbInitSetupState -ErrorAction SilentlyContinue)) { return [ordered]@{ dbJob = 'unknown'; dbJobDetail = 'not checked by this version' } }
    try {
        $r = Get-PimDbInitSetupState -Result $DbInitResult
        $st = "$(Get-PimSetupStepField $r 'dbJob')".Trim().ToLowerInvariant()
        if ($st -notin @('ok', 'missing', 'unknown')) { $st = 'unknown' }
        return [ordered]@{ dbJob = $st; dbJobDetail = "$(Get-PimSetupStepField $r 'dbJobDetail')" }
    } catch {
        return [ordered]@{ dbJob = 'unknown'; dbJobDetail = "the database job state could not be read: $(((("$($_.Exception.Message)") -split "`n")[0]).Trim())" }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# SEC-10: THE KEY VAULT FACTS (PURE) -- the updater reads ARM (GET only), these judge what it read
# ---------------------------------------------------------------------------------------------------------------------
function ConvertTo-PimSetupStepCount {
    # PURE. A whole number >= 0 (int / long / its text) -> [int]; anything else (incl. $null) -> $null (= not read).
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $null }
    $n = 0L
    if ([long]::TryParse("$Value".Trim(), [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$n) -and $n -le [int]::MaxValue) { return [int]$n }
    return $null
}

function Get-PimSetupKeyVaultPurgeFacts {
    <#
      PURE. The vaults of the resource group (ARM GET .../providers/Microsoft.KeyVault/vaults, its value[]) ->
        kvVaultCount    how many vaults
        kvPurgeProtection  $true = every vault has enablePurgeProtection true; $false = at least one has not; $null = no vault
        kvNoPurgeCount  how many have not
        kvSoftDelete    $false = at least one vault says enableSoftDelete false; else $true (Azure keeps soft delete on for
                        every vault and refuses purge protection without it -- an absent value is on); $null = no vault
    #>
    param([object[]]$Vaults = @())
    $kvs = @(@($Vaults) | Where-Object { $null -ne $_ })
    $o = [ordered]@{ kvVaultCount = $kvs.Count; kvPurgeProtection = $null; kvNoPurgeCount = 0; kvSoftDelete = $null }
    if (-not $kvs.Count) { return $o }
    $noPurge = @($kvs | Where-Object { (ConvertTo-PimSetupStepBool (Get-PimSetupStepField (Get-PimSetupStepField $_ 'properties') 'enablePurgeProtection')) -ne $true })
    $o.kvNoPurgeCount = $noPurge.Count
    $o.kvPurgeProtection = ($noPurge.Count -eq 0)
    $o.kvSoftDelete = -not [bool](@($kvs | Where-Object { (ConvertTo-PimSetupStepBool (Get-PimSetupStepField (Get-PimSetupStepField $_ 'properties') 'enableSoftDelete')) -eq $false }).Count)
    return $o
}

function Test-PimSetupSecretEnvName {
    # PURE. Does a container environment variable NAME say it carries a secret? (a password, a client secret, an API / account /
    # install / private key, a connection string, a SAS). Names like ..._URL / ..._NAME / ..._ID / ..._RING never match.
    # 2026-11-17: a name ENDING in Id / Url / Uri / Name (..._ID, ...KeyId, ..._URL) says WHERE a secret or key lives, never
    # the secret itself (PIM_BaselineSigningKeyId is a Key Vault key URL) -- never a secret, whatever words come before it.
    param([AllowNull()][string]$Name)
    $n = "$Name".Trim()
    if ($n -cmatch '(_(?i:ID|URL|URI|NAME)|Id|Url|Uri|Name)$') { return $false }
    return [bool]($n -match '(?i)(SECRET|PASSWORD|PASSWD|(^|_)PWD($|_)|API_?KEY|ACCOUNT_?KEY|CONNECTION_?STRING|(^|_)SAS($|_)|PRIVATE_?KEY|INSTALL_?KEY|UPLINK_?KEY|SIGNING_?KEY)')
}

function Get-PimSetupSecretPlainCount {
    <#
      PURE. SEC-10 keyvault-secrets-only: the container apps and jobs of the resource group (ARM GET of their lists; ARM never
      returns a secret's value, only its name and, for a Key Vault reference, its keyVaultUrl) ->
        scanned   how many apps + jobs were looked at
        values    secrets stored IN the app / job definition (configuration.secrets[] without a keyVaultUrl)
        env       container env entries with a plain value that is a secret (a secret-named variable with a value, or a
                  value that looks like a secret -- Test-PimSetupStepSecretText); a secretRef is never counted here (its
                  secret is judged in 'values')
      Counts ONLY -- no name and no value leaves this function.
    #>
    param([object[]]$Resources = @())
    $res = @(@($Resources) | Where-Object { $null -ne $_ })
    $values = 0; $envN = 0
    foreach ($r in $res) {
        $p = Get-PimSetupStepField $r 'properties'
        foreach ($s in @(Get-PimSetupStepField (Get-PimSetupStepField $p 'configuration') 'secrets')) {
            if ($null -eq $s) { continue }
            # BUILT-IN-AUTH-1: 'override-use-mi-fic-assertion-client-id' holds the web identity's CLIENT id (an identifier the platform
            # reads to find the federated credential's identity) -- NOT a secret, and never counted as one
            if ("$(Get-PimSetupStepField $s 'name')" -ieq 'override-use-mi-fic-assertion-client-id') { continue }
            if (-not "$(Get-PimSetupStepField $s 'keyVaultUrl')".Trim()) { $values++ }
        }
        $tpl = Get-PimSetupStepField $p 'template'
        foreach ($c in @(@(Get-PimSetupStepField $tpl 'containers') + @(Get-PimSetupStepField $tpl 'initContainers'))) {
            if ($null -eq $c) { continue }
            foreach ($e in @(Get-PimSetupStepField $c 'env')) {
                if ($null -eq $e -or "$(Get-PimSetupStepField $e 'secretRef')".Trim()) { continue }
                $v = "$(Get-PimSetupStepField $e 'value')"
                if (-not $v.Trim()) { continue }
                if ((Get-Command Test-PimSkvImageListSetting -ErrorAction SilentlyContinue) -and (Test-PimSkvImageListSetting -Name "$(Get-PimSetupStepField $e 'name')" -Value $v)) { continue }   # BUG-SKV-IMAGEMAP-1
                if ((Test-PimSetupSecretEnvName -Name "$(Get-PimSetupStepField $e 'name')") -or (Test-PimSetupStepSecretText -Text $v)) { $envN++ }
            }
        }
    }
    return [ordered]@{ scanned = $res.Count; values = $values; env = $envN }
}

# ---------------------------------------------------------------------------------------------------------------------
# SETUPSTEPS-TRUTH (a): THE ACCESS FACTS, read through the read-only SIGNED procedure [pim].[usp_AccessFacts]
# (engine/_shared/PIM-SqlAccess.ps1 Get-PimSqlAccessFactsProcedureText; installed by an admin run). The engine's and the
# updater's least-privilege database users may not see OTHER database users (no VIEW DEFINITION, by design); the procedure
# is signed by a certificate whose user holds VIEW DEFINITION only, so a caller with EXECUTE alone gets the FACTS (counts
# and one SID), never the principals. Absent / unsigned / not answered = $null (unknown) -- the caller keeps today's read.
# Here: the caller's half (PURE text + parser, and one reader that never throws), loaded by the heartbeat AND the updater.
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimAccessFactsProcedureName { <# PURE. The procedure's name in the schema pim (a literal; PIM-SqlAccess.ps1). #> return '[pim].[usp_AccessFacts]' }

function Get-PimAccessFactsCallSql {
    <#
      PURE. The ONE call: EXEC [pim].[usp_AccessFacts] with three COMPARED values (the procedure never executes them):
        -AppIds        the Support app ids Microsoft Graph named (GUIDs only; anything else is dropped)
        -DbUserName    the Support app's database user name (Grant-PimSupportAccess default 'invardia-support')
        -RuntimeUsers  the web app's and the engine's database user names (run 2: do they still hold db_datareader / db_datawriter?)
      A name that is not a safe database user name (no comma, no quote) is dropped, never sent.
    #>
    param([string[]]$AppIds = @(), [string]$DbUserName = 'invardia-support', [string[]]$RuntimeUsers = @())
    $safe = '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$'
    $ids = @(@($AppIds) | ForEach-Object { $g = [guid]::Empty; if ([guid]::TryParse("$_".Trim(), [ref]$g) -and $g -ne [guid]::Empty) { $g.ToString() } } | Select-Object -Unique)
    $rt = @(@($RuntimeUsers) | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match $safe } | Select-Object -Unique)
    $du = $(if ("$DbUserName".Trim() -match $safe) { "N'$("$DbUserName".Trim())'" } else { 'NULL' })
    # OWN-PLACE-1: the procedure in the schema pimaccess where it is there, else by its name in the schema pim
    return ("DECLARE @pimFacts NVARCHAR(100) = CASE WHEN OBJECT_ID(N'pimaccess.usp_AccessFacts') IS NOT NULL THEN N'[pimaccess].[usp_AccessFacts]' ELSE N'$(Get-PimAccessFactsProcedureName)' END; EXEC @pimFacts @AppIds = N'$($ids -join ',')', @DbUserName = $du, @RuntimeUsers = N'$($rt -join ',')';")
}

function ConvertFrom-PimSetupStepSid {
    # PURE. A SID as SQL returns it from CONVERT(NVARCHAR, sid, 1) ('0x' + 32 hex, Guid.ToByteArray order) -> the app id; else ''.
    param([AllowNull()][string]$Sid)
    if ("$Sid".Trim() -notmatch '^(0x)?([0-9a-fA-F]{32})$') { return '' }
    $hex = $Matches[2]; $b = New-Object byte[] 16
    for ($i = 0; $i -lt 16; $i++) { $b[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    return ([guid]::new([byte[]]$b)).ToString()
}

function ConvertFrom-PimAccessFactsAnswer {
    <#
      PURE. The procedure's ONE scalar 'v1|visible|sidUsers|sidInRole|namedSid|namedInRole|runtimeFound|broadUsers' ->
      @{ visible; sidUsers; sidInRole; namedExists; namedAppId; namedInRole; runtimeFound; broadUsers } (the same keys the
      heartbeat's own read gives, so Resolve-PimUplinkSupportDbUser judges both alike). Anything else THROWS.
    #>
    param([AllowNull()]$Raw)
    if ("$Raw".Trim() -notmatch '^v1\|([01])\|(\d+)\|(\d+)\|((0x)?[0-9A-Fa-f]*)\|(\d+)\|(\d+)\|(\d+)$') { throw 'the access facts procedure did not answer in its agreed form' }
    $sid = "$($Matches[4])"
    return @{ visible = ($Matches[1] -eq '1'); sidUsers = [int]$Matches[2]; sidInRole = [int]$Matches[3]
              namedExists = [bool]$sid; namedAppId = (ConvertFrom-PimSetupStepSid $sid); namedInRole = [int]$Matches[6]
              runtimeFound = [int]$Matches[7]; broadUsers = [int]$Matches[8] }
}

function Test-PimAccessFactsAbsent {
    # PURE. Is this error the procedure missing on this install (no admin run has installed it yet)?
    param([AllowNull()][string]$Message)
    return [bool]("$Message" -match '(?i)Could not find stored procedure|Msg 2812|usp_AccessFacts.{0,40}(not found|does not exist)')
}

function Read-PimAccessFacts {
    <#
      ONE read through the signed procedure. NEVER throws. -Scalar { param($sql) } = one scalar from the PIM database.
      Returns @{ present = $true | $false | $null; facts = <ConvertFrom-PimAccessFactsAnswer> | $null; reason }:
        present $true   it answered; facts.visible says whether its signature let it see the other users (an UNSIGNED --
                        tampered / re-created -- procedure answers visible = 0: the caller treats that as not determined)
        present $false  not installed on this install (today's behaviour: the caller keeps its own read / unknown)
        present $null   it could not be called (no EXECUTE, a timeout, a bad answer) -- unknown
    #>
    param([AllowNull()][scriptblock]$Scalar, [string[]]$AppIds = @(), [string]$DbUserName = 'invardia-support', [string[]]$RuntimeUsers = @())
    if (-not $Scalar) { return @{ present = $null; facts = $null; reason = 'no database session' } }
    try {
        $raw = & $Scalar (Get-PimAccessFactsCallSql -AppIds $AppIds -DbUserName $DbUserName -RuntimeUsers $RuntimeUsers)
        $f = ConvertFrom-PimAccessFactsAnswer $raw
        if (-not $f.visible) { return @{ present = $true; facts = $f; reason = 'the access facts procedure is not signed (it sees only itself) -- not determined' } }
        return @{ present = $true; facts = $f; reason = '' }
    } catch {
        $m = ((("$($_.Exception.Message)") -split "`n")[0]).Trim()
        if (Test-PimAccessFactsAbsent $m) { return @{ present = $false; facts = $null; reason = 'the access facts procedure is not installed here (an admin run installs it)' } }
        return @{ present = $null; facts = $null; reason = "the access facts procedure could not be read: $m" }
    }
}

function Get-PimAccessFactsRun2 {
    <#
      PURE. Run 2 (framework 12.23 P8: no runtime user -- web / engine -- holds db_datareader / db_datawriter any more) from a
      Read-PimAccessFacts result: $true / $false, or $null when not determined (absent, unsigned, or none of the named runtime
      users exists -- 0 of 0 is never "done").
    #>
    param([AllowNull()][object]$Read)
    if ($null -eq $Read -or $Read.present -ne $true -or $null -eq $Read.facts -or -not $Read.facts.visible) { return $null }
    if ([int]$Read.facts.runtimeFound -lt 1) { return $null }
    return ([int]$Read.facts.broadUsers -eq 0)
}

# ---------------------------------------------------------------------------------------------------------------------
# THE BUILDER (PURE)
# ---------------------------------------------------------------------------------------------------------------------
function New-PimSetupSteps {
    <#
      PURE. The setupSteps array from the facts. -Facts (dictionary or object, every part optional):
        Updater           UpdateState.setupFacts (Get-PimSetupStepUpdaterFacts) -- incl. checkedUtc
        UpdateState       pim.Settings 'UpdateState' (sqlAccess, signIn, enginePermissions, tsUtc)
        Controls          Get-PimSetupControlStates output (id; state; value)
        SupportSqlAccess  { group; dbUser } (the heartbeat's own read)
        SupportConsent    pim.Settings 'SupportConsentState' (OPEN-01: the updater's last consent decision; consent none -> n/a)
        Permissions       pim.Settings 'PermissionSnapshot' (the Manager's last check)
        NowUtc            the heartbeat's time
      A missing fact = 'unknown' with a detail saying what was not read. Every entry validated (Test-PimSetupStepEntry);
      at most 50. Returns @( [ordered]@{ key; title; state; since; how; checkedAt; detail } ).
    #>
    param([AllowNull()][object]$Facts)
    $now = ConvertTo-PimSetupStepUtc (Get-PimSetupStepField $Facts 'NowUtc'); if (-not $now) { $now = [datetime]::UtcNow }
    $iso = { param($t) $u = ConvertTo-PimSetupStepUtc $t; if (-not $u) { $u = $now }; $u.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $up = ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'Updater')
    $us = ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'UpdateState')
    $ctl = @(Get-PimSetupStepField $Facts 'Controls')
    $ssa = ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'SupportSqlAccess')
    $perm = ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'Permissions')
    $upAt = Get-PimSetupStepField $up 'checkedUtc'
    $usAt = Get-PimSetupStepField $us 'tsUtc'
    $noUp = 'not read: no updater run has recorded this check yet'
    $uf = { param($n) if ($null -eq $up) { return $null }; return (Get-PimSetupStepField $up $n) }
    $ub = { param($n) ConvertTo-PimSetupStepBool (& $uf $n) }

    $res = @{}
    $set = { param($key, $state, $detail, $at) $res[$key] = @{ state = $state; detail = "$detail"; at = $at } }

    # ---- S1 mail-sender (heartbeat Control) ------------------------------------------------------------------------
    $c = Get-PimSetupStepControl -Controls $ctl -Id 'mail-sender'
    switch ("$(Get-PimSetupStepField $c 'state')") {
        'ok'      { & $set 'mail-sender' 'ok' 'the mail sender is set up' (Get-PimSetupStepField $c 'checkedUtc') }
        'missing' { & $set 'mail-sender' 'missing' 'no mail sender is set up (Get Started > Mail sender; the customer''s Exchange admin)' (Get-PimSetupStepField $c 'checkedUtc') }
        'wrong'   { & $set 'mail-sender' 'missing' 'the last test mail failed: the mail sender does not work' (Get-PimSetupStepField $c 'checkedUtc') }
        # MAIL-OFF-1 (2026-11-17): mail switched off on purpose (MailMode none) -> n/a, neutral
        'unknown' {
            if ("$(Get-PimSetupStepField $c 'reason')" -eq 'not-applicable') { & $set 'mail-sender' 'n/a' 'not set up (on purpose): mail is switched off in Settings > Mail & alerting' (Get-PimSetupStepField $c 'checkedUtc') }
            else { & $set 'mail-sender' 'unknown' 'not read: the mail settings could not be read' $null }
        }
        default   { & $set 'mail-sender' 'unknown' 'not read: the mail settings could not be read' $null }
    }

    # ---- S2 private-network (updater: the Container Apps environment's internal flag) --------------------------------
    $pn = & $ub 'privateNetwork'
    if ($null -eq $up) { & $set 'private-network' 'unknown' $noUp $null }
    elseif ($pn -eq $true) { & $set 'private-network' 'ok' 'the Container Apps environment is on an internal virtual network' $upAt }
    elseif ($pn -eq $false) { & $set 'private-network' 'n/a' 'public environment (a private network is opt-in)' $upAt }
    else { & $set 'private-network' 'unknown' 'not read: the Container Apps environment could not be read' $upAt }

    # ---- PRIVATE-NO-TLS-INSPECT-1 private-no-tls-inspection (updater: the PIM subnets' default route + the build pool) ----
    $tr = & $ub 'tlsApplianceRoute'
    $tp = "$(& $uf 'tlsPoolState')".Trim()
    if ($null -eq $up) { & $set 'private-no-tls-inspection' 'unknown' $noUp $null }
    elseif ($pn -eq $false) { & $set 'private-no-tls-inspection' 'n/a' 'public environment: no firewall exemption is needed' $upAt }
    elseif ($pn -ne $true -or $null -eq $tr) { & $set 'private-no-tls-inspection' 'unknown' 'not read: the routes of the PIM subnets could not be read' $upAt }
    elseif ($tr -eq $false) { & $set 'private-no-tls-inspection' 'n/a' 'no default route through a firewall appliance on the PIM subnets' $upAt }
    elseif ($tp -eq 'Succeeded') { & $set 'private-no-tls-inspection' 'ok' 'outbound goes through a firewall appliance, and the build pool reached Succeeded through it' $upAt }
    else { & $set 'private-no-tls-inspection' 'unknown' 'not determined: outbound goes through a firewall appliance -- confirm it does not inspect TLS to the PIM hosts; checked again when the build pool reaches Succeeded' $upAt }

    # ---- S3a support-arm (Invardia's own app; PIM has no read of it) -----------------------------------------------
    & $set 'support-arm' 'unknown' 'not checked by PIM: Invardia reads its own Support app''s rights' $null

    # ---- S3b support-sql (heartbeat supportSqlAccess) --------------------------------------------------------------
    # SUPPORT-IN-SQL-GROUP-FAULT-1: member OR owner = missing (an owner can make itself a member); only a "no" to both is ok
    $sag = ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'SupportSqlGroup')
    if ($null -eq $sag) { & $set 'support-not-sql-admin' 'unknown' 'not read: who is in the SQL admin group was not checked this heartbeat' $null }
    else {
        $sagIn = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $sag 'inGroup'); $sagAt = Get-PimSetupStepField $sag 'checkedUtc'
        $sagAs = (@(Get-PimSetupStepField $sag 'roles') | Where-Object { $_ -in @('member', 'owner') }) -join ' and '
        if ($sagIn -eq $true) { & $set 'support-not-sql-admin' 'missing' "SECURITY: the Invardia Support app is $(if ($sagAs) { $sagAs } else { 'member or owner' }) of the SQL admin group and may never be. Invardia looks at it; PIM Manager takes nothing away itself" $sagAt }
        elseif ($sagIn -eq $false) { & $set 'support-not-sql-admin' 'ok' 'the Invardia Support app is neither a member nor an owner of the SQL admin group' $sagAt }
        else { & $set 'support-not-sql-admin' 'unknown' 'not determined: whether the Invardia Support app is a member or an owner of the SQL admin group could not be read' $sagAt }
    }
    # SUPPORT-CLOSE-READ-1: a support session whose end has passed and that has no closing time is never called closed (first: a detail is cut)
    if (Get-Command Get-PimSupportSessionByTime -ErrorAction SilentlyContinue) {
        $sbt = Get-PimSupportSessionByTime -Record (ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'SupportConsent')) -NowUtc $now
        if ($sbt.count) { $res['support-not-sql-admin'].detail = "$($sbt.count) support session(s): $($sbt.text) (latest end $($sbt.endUtc)); $($res['support-not-sql-admin'].detail)" }
    }
    # and a close that is not proven for a day, or that does not end by itself, is this step's: one step is one task at Invardia, however often it is sent
    if (Get-Command Get-PimSupportCloseUnproven -ErrorAction SilentlyContinue) {
        $scu = Get-PimSupportCloseUnproven -Record (ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'SupportConsent')) -NowUtc $now
        if ($scu) { $res['support-not-sql-admin'].state = 'missing'; $res['support-not-sql-admin'].detail = "$scu; $($res['support-not-sql-admin'].detail)" }
    }
    if ($null -eq $ssa) { & $set 'support-sql' 'unknown' 'not read: the Support app''s database access was not checked this heartbeat' $null }
    else {
        $g = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $ssa 'group'); $d = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $ssa 'dbUser')
        $at = Get-PimSetupStepField $ssa 'checkedUtc'
        # ALIGN 2026-11-04 (framework "setupSteps on the heartbeat", Invardia commit 45ea65b; SECAUDIT-1a / OPEN-01): ok = the
        # standing READ-ONLY role + the just-in-time grant path (the signed pimsupport procedures) are in place. The SQL admin
        # group / db_owner no longer make this ok -- standing admin access is what SECAUDIT-1a removes. Read, never inferred:
        # readOnly is sent only when the JIT procedures answered; jitOpen false WITHOUT readOnly = the JIT path is not set up.
        $ro = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $ssa 'readOnly'); $jo = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $ssa 'jitOpen')
        $standing = (@($(if ($g -eq $true) { 'SQL admin group' }), $(if ($d -eq $true) { 'db_owner' })) | Where-Object { $_ }) -join ' + '
        # OPEN-01 (framework "SUPPORT ACCESS" point 1): the standing read-only access = the role pim_support_read (SELECT on the
        # product schemas only). Consent none (Invardia's answer, as the UPDATER last applied it -- pim.Settings
        # SupportConsentState) = NO Support database user, as agreed: n/a, never 'missing'.
        $scRec = ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'SupportConsent')
        $scLevel = "$(Get-PimSetupStepField $scRec 'consent')".Trim().ToLowerInvariant()
        if ($scLevel -eq 'none' -and $ro -ne $true -and $jo -ne $true) { & $set 'support-sql' 'n/a' 'the customer gave no consent to support database access (none): no Support database user, as agreed' $at }
        elseif ($ro -eq $true) { & $set 'support-sql' 'ok' 'the standing read-only access (pim_support_read) and the just-in-time grant path are in place' $at }
        elseif ($ro -eq $false) { & $set 'support-sql' 'missing' 'the just-in-time grant path is in place, the standing read-only access is missing (role pim_support_read)' $at }
        elseif ($jo -eq $false) { & $set 'support-sql' 'missing' ("the just-in-time grant path is not set up on this install$(if ($standing) { " (standing access meanwhile: $standing)" })") $at }
        else { & $set 'support-sql' 'unknown' 'not determined: the just-in-time access state could not be read' $at }
    }
    # SUPPORT-SQL-JIT-1 (framework rule, owner 2026-11-09): the Support app has no standing SQL admin right: its database
    # access is opened for a support session or an active ticket, and closed again. A PERMANENT member / owner assignment of the
    # Support app there (read by the updater, pim.Settings SupportConsentState.sqlGroup.permanent) is a FINDING, said first in
    # plain words -- the state stays what the database read says; its removal is a separate recorded step, never this code.
    $sgRec = Get-PimSetupStepField (ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'SupportConsent')) 'sqlGroup'
    $sgPerm = @(@(Get-PimSetupStepField $sgRec 'permanent') | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Sort-Object -Unique)
    # IDENTITY-MOVE-1 13: once the updater's swap is done (sqlGroup.swapDone, no permanent read back) the step says
    # "time-limited (swapped <utc>)" first. Its state stays what the database read says (ok when the read-only user + the
    # just-in-time path are in place) -- the swap never makes a missing database part look done.
    $sgSwap = ConvertTo-PimSetupStepUtc (Get-PimSetupStepField $sgRec 'swapDone')
    # SUPPORT-SQL-VERSION-1 (3.1.93): the updater's read of the installed support SQL version (pim.Settings SupportConsentState
    # .supportSql = ok | differs | missing | unknown, against this release's SHA-256). The detail STARTS with 'support-sql <word>';
    # differs / missing turn an ok step into missing (the support objects are not this release's yet -- the updater's refresh
    # starts the consent job's install step); unknown / absent (an older updater) changes nothing.
    $svRec = ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'SupportConsent')
    $svState = "$(Get-PimSetupStepField $svRec 'supportSql')".Trim().ToLowerInvariant()
    if ($svState -in @('ok', 'differs', 'missing') -and $res.ContainsKey('support-sql')) {
        $svDet = "$(Get-PimSetupStepField $svRec 'supportSqlDetail')".Trim()
        $svOwn = @(@(Get-PimSetupStepField $svRec 'dbOwners') | Where-Object { "$_".Trim() })   # 3.1.97: who is in db_owner, by name
        $res['support-sql'].detail = "support-sql $svState$(if ($svDet) { " ($svDet)" })$(if ($svOwn.Count) { "; members of db_owner: $($svOwn -join ', ')" }); $($res['support-sql'].detail)"
        if ($svState -in @('differs', 'missing') -and $res['support-sql'].state -eq 'ok') { $res['support-sql'].state = 'missing' }
        # 3.1.97: a right the support SQL sets is not there (the updater starts the install step again), and who is in db_owner -- the
        # ones that are not expected first (reported, never removed)
        $svGone = "$(Get-PimSetupStepField $svRec 'supportSqlRightsMissing')".Trim()
        if ($svGone) { $res['support-sql'].detail = "missing: $svGone; $($res['support-sql'].detail)"; if ($res['support-sql'].state -eq 'ok') { $res['support-sql'].state = 'missing' } }
        $svOth = @(@(Get-PimSetupStepField $svRec 'dbOwnersOther') | Where-Object { "$_".Trim() })
        if ($svOth.Count) { $res['support-sql'].detail = "NOT expected in db_owner: $($svOth -join ', '); $($res['support-sql'].detail)" }
        # NO-RIGHT-TAKEN-1 (3.1.118): a right nobody planned is reported by name and never taken away; the step's state stays what it is
        $svExt = @(@(Get-PimSetupStepField $svRec 'rightsExtra') | Where-Object { "$_".Trim() })
        if ($svExt.Count) { $res['support-sql'].detail = "SECURITY FINDING, rights that are not planned: $($svExt -join ', '); $($res['support-sql'].detail)" }
    }
    if ($sgPerm.Count -and $res.ContainsKey('support-sql')) {
        $sgWarn = "WARNING: the Support app holds a PERMANENT $($sgPerm -join ' + ') assignment on the SQL admin group (SQL admin with no support session open)"
        $res['support-sql'].detail = "$sgWarn; $($res['support-sql'].detail)"
    } elseif ($sgSwap -and $res.ContainsKey('support-sql')) {
        $res['support-sql'].detail = "time-limited (swapped $($sgSwap.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture))); $($res['support-sql'].detail)"
    }

    # ---- S4a / S4b as-built (updater, Get-PimAsBuiltSetupState) ------------------------------------------------------
    if ($null -eq $up) { & $set 'asbuilt-storage' 'unknown' $noUp $null; & $set 'asbuilt-rights' 'unknown' $noUp $null }
    else {
        $abs = "$(& $uf 'asBuiltStorage')".Trim().ToLowerInvariant(); $abr = "$(& $uf 'asBuiltRights')".Trim().ToLowerInvariant()
        $abd = "$(& $uf 'asBuiltDetail')".Trim()
        switch ($abs) {
            'ok'      { & $set 'asbuilt-storage' 'ok' $(if ($abd) { $abd } else { 'the installation documentation storage, identity and job are in place' }) $upAt }
            'missing' { & $set 'asbuilt-storage' 'missing' $(if ($abd) { $abd } else { 'the installation documentation storage, identity or job is missing' }) $upAt }
            'denied'  { & $set 'asbuilt-storage' 'missing' $(if ($abd) { $abd } else { 'the installation documentation storage was refused (a tenant policy)' }) $upAt }
            default   { & $set 'asbuilt-storage' 'unknown' $(if ($abd) { $abd } else { 'not checked by this version' }) $upAt }
        }
        switch ($abr) {
            'ok'      { & $set 'asbuilt-rights' 'ok' 'the installation documentation job may write its PDF and the support role exists' $upAt }
            'missing' { & $set 'asbuilt-rights' 'missing' $(if ($abd) { $abd } else { 'the installation documentation write right or the support role is missing (an Owner grants them)' }) $upAt }
            default   { & $set 'asbuilt-rights' 'unknown' $(if ($abd) { $abd } else { 'not checked by this version' }) $upAt }
        }
    }

    # ---- S5 signin-front (UpdateState.signIn) ------------------------------------------------------------------------
    $si = Get-PimSetupStepField $us 'signIn'; $layer = "$(Get-PimSetupStepField $si 'layer')".Trim().ToLowerInvariant()
    switch ($layer) {
        'signin-front' { & $set 'signin-front' 'ok' "the Manager signs in through the opt-in sign-in front$(if ("$(Get-PimSetupStepField $si 'version')".Trim() -match '^\d+(\.\d+){1,3}$') { " $("$(Get-PimSetupStepField $si 'version')".Trim())" })" $usAt }
        # BUILT-IN-AUTH-1 (owner 2026-11-14): Microsoft's built-in sign-in IS the standard -- the front is opt-in, never a gap
        'easyauth'     { & $set 'signin-front' 'ok' 'the Manager signs in with Microsoft''s built-in sign-in (the standard; the sign-in front is opt-in) -- see builtin-signin' $usAt }
        'none'         { & $set 'signin-front' 'missing' 'the Manager has no sign-in layer in front of it' $usAt }
        default        { & $set 'signin-front' 'unknown' 'not read: the updater has not recorded the Manager''s sign-in layer' $usAt }
    }

    # ---- S5b front-state (updater: Key Vault key + SQL schema; only behind the front) ------------------------------
    if ($layer -in @('easyauth', 'none')) { & $set 'front-state' 'n/a' 'the sign-in front is not in use' $usAt }
    elseif ($null -eq $up) { & $set 'front-state' 'unknown' $noUp $null }
    else {
        $fk = & $ub 'frontKey'; $fs = & $ub 'frontSqlSchema'
        if ($fk -eq $true -and $fs -eq $true) { & $set 'front-state' 'ok' 'the front''s Key Vault key and database schema exist' $upAt }
        elseif ($fk -eq $false -or $fs -eq $false) { & $set 'front-state' 'missing' ("missing: " + ((@($(if ($fk -eq $false) { "Key Vault key 'signin-front'" }), $(if ($fs -eq $false) { "database schema 'signin'" })) | Where-Object { $_ }) -join ', ')) $upAt }
        else { & $set 'front-state' 'unknown' 'not read: the front''s Key Vault key or database schema could not be read' $upAt }
    }

    # ---- S6 cr8-hardening (updater) ----------------------------------------------------------------------------------
    if ($null -eq $up) { & $set 'cr8-hardening' 'unknown' $noUp $null }
    else {
        $items = [ordered]@{ 'registry admin user off' = (& $ub 'acrAdminOff'); 'Key Vault purge protection' = (& $ub 'kvPurgeProtection')
                             'update source without SAS' = (& $ub 'sourceUrlNoSas'); 'SQL auditing on' = (& $ub 'sqlAudit') }
        $bad = @($items.Keys | Where-Object { $items[$_] -eq $false }); $unk = @($items.Keys | Where-Object { $null -eq $items[$_] })
        if ($bad.Count) { & $set 'cr8-hardening' 'missing' ("not done: $($bad -join ', ')$(if ($unk.Count) { "; not read: $($unk -join ', ')" })") $upAt }
        elseif ($unk.Count) { & $set 'cr8-hardening' 'unknown' ("not read: $($unk -join ', ')") $upAt }
        else { & $set 'cr8-hardening' 'ok' ("registry admin user off, Key Vault purge protection on, no SAS in the update source, SQL auditing on" + $(if ("$(& $uf 'sqlAuditKept')".Trim()) { " (the customer's own audit target is kept, PIM changed nothing: $("$(& $uf 'sqlAuditKept')".Trim()))" } else { '' })) $upAt }
    }

    # ---- S7/S8 sql-least-privilege, S9 updater-not-sql-admin (UpdateState.sqlAccess) --------------------------------
    $sa = Get-PimSetupStepField $us 'sqlAccess'; $saAt = Get-PimSetupStepField $sa 'checkedUtc'; if (-not $saAt) { $saAt = $usAt }
    if ($null -eq $sa) { & $set 'sql-least-privilege' 'unknown' 'not read: the updater has not recorded the database access model' $null; & $set 'updater-not-sql-admin' 'unknown' 'not read: the updater has not recorded the database access model' $null }
    else {
        $model = "$(Get-PimSetupStepField $sa 'model')"; $r1 = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $sa 'run1'); $r2 = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $sa 'run2')
        # SQLACCESS-STORED (2026-11-05): run2Source 'stored' = the updater could not read run 2 live (it left the SQL admin group
        # and no readable facts procedure) and carried its STORED cut-over record -- ok, said as stored, with the record's time
        # and why the live read was not possible. No record and no read = unknown WITH the reason (never a bare "could not be read").
        $r2Src = "$(Get-PimSetupStepField $sa 'run2Source')".Trim(); $r2Why = "$(Get-PimSetupStepField $sa 'run2Reason')".Trim()
        $r2At = "$(Get-PimSetupStepField $sa 'run2CheckedUtc')".Trim()
        if ($model -eq 'least-privilege' -and $r1 -eq $true -and $r2 -eq $true) {
            if ($r2Src -eq 'stored') { & $set 'sql-least-privilege' 'ok' ("run 1 and run 2 done (run 2: stored cut-over record$(if ($r2At) { " of $r2At" }); not read live: $(if ($r2Why) { $r2Why } else { 'the live read is not permitted' }))") $saAt }
            else { & $set 'sql-least-privilege' 'ok' 'least privilege: run 1 and run 2 are done' $saAt }
        }
        # NO-RIGHT-TAKEN-1 (3.1.118): run 2 only takes rights away, so it is no open setup step
        elseif ($model -eq 'least-privilege' -and $r1 -eq $true -and $r2 -eq $false) { & $set 'sql-least-privilege' 'ok' 'every part has the rights it needs in the database; broader rights from an earlier version stay' $saAt }
        elseif ($model -eq 'broad' -or $r1 -eq $false -or $r2 -eq $false) { & $set 'sql-least-privilege' 'missing' ("not done: " + ((@($(if ($r1 -ne $true) { 'run 1' }), $(if ($r2 -ne $true) { 'run 2' })) | Where-Object { $_ }) -join ', ')) $saAt }
        elseif ($model -eq 'least-privilege' -and $r1 -eq $true) { & $set 'sql-least-privilege' 'unknown' ("not determined: run 1 done; run 2 not read, no stored cut-over record: $(if ($r2Why) { $r2Why } else { 'the updater did not say why' })") $saAt }
        else { & $set 'sql-least-privilege' 'unknown' 'not determined: the access model could not be read' $saAt }
        # SCHEMA-OWNER-1 (3.1.109): database check 3 not ok = this step is not done, whatever the roles say (neutral words: a customer reads them)
        $d3 = "$(& $uf 'dbCheck3')".Trim().ToLowerInvariant(); $d3t = "$(& $uf 'dbCheck3Detail')".Trim(); $slp = $res['sql-least-privilege']
        if ($d3 -eq 'missing') { & $set 'sql-least-privilege' 'missing' "$(if ($slp.state -eq 'missing') { "$($slp.detail); " })$d3t" $saAt }
        elseif ($d3 -eq 'unknown' -and $slp.state -eq 'ok') { & $set 'sql-least-privilege' 'unknown' "$d3t; $($slp.detail)" $saAt }
        $ia = ConvertTo-PimSetupStepBool (Get-PimSetupStepField $sa 'updaterInAdminGroup')
        if ($ia -eq $false) { & $set 'updater-not-sql-admin' 'ok' 'the updater is not in the SQL admin group' $saAt }
        elseif ($ia -eq $true) { & $set 'updater-not-sql-admin' 'ok' 'the updater is in the SQL admin group from an earlier version; it stays there' $saAt }
        else { & $set 'updater-not-sql-admin' 'unknown' 'not determined: the SQL admin group could not be read' $saAt }
    }

    # ---- S10 engine-graph-permissions + S14 engine-root-reader (UpdateState.enginePermissions, else the Manager) -------
    $ep = Get-PimSetupStepField $us 'enginePermissions'; $epAt = Get-PimSetupStepField $ep 'checkedUtc'
    $gs = "$(Get-PimSetupStepField $ep 'graphState')"
    $psAt = ConvertTo-PimSetupStepUtc (Get-PimSetupStepField $perm 'checkedUtc')
    $psFresh = ($perm -and $psAt -and ($now - $psAt).TotalDays -le (Get-PimSetupStepFreshDays) -and (ConvertTo-PimSetupStepBool (Get-PimSetupStepField $perm 'readable')) -eq $true)
    $psWho = { if ("$(Get-PimSetupStepField $perm 'source')" -eq 'engine') { "engine's own" } else { "PIM Manager's" } }
    if ($gs -eq 'ok') { & $set 'engine-graph-permissions' 'ok' 'the engine holds every Microsoft Graph permission this version needs' $epAt }
    elseif ($gs -eq 'missing') {
        $mg = @(@(Get-PimSetupStepField $ep 'missingGraph') | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' })
        & $set 'engine-graph-permissions' 'missing' ("missing: $($mg -join ', ')") $epAt
    } else {
        $ic = Get-PimSetupStepControl -Controls $ctl -Id 'identity-permissions'
        switch ("$(Get-PimSetupStepField $ic 'state')") {
            # SETUPSTEPS-TRUTH (b): the snapshot is the PIM Manager's check OR the engine's own daily refresh (source = engine)
            'ok'      { & $set 'engine-graph-permissions' 'ok' "from the $(& $psWho) permission check (7 days or newer)" (Get-PimSetupStepField $ic 'checkedUtc') }
            'missing' { & $set 'engine-graph-permissions' 'missing' "the $(& $psWho) permission check found missing permissions (Home > Permissions)" (Get-PimSetupStepField $ic 'checkedUtc') }
            default   {
                $why = "$(Get-PimSetupStepField $ep 'reason')".Trim()
                & $set 'engine-graph-permissions' 'unknown' $(if ($why) { "not checked: $why" } else { 'not checked: no readable permission check from the last 7 days' }) $epAt
            }
        }
    }
    $as = "$(Get-PimSetupStepField $ep 'azureState')"
    $ma = @(@(Get-PimSetupStepField $ep 'missingAzure') | ForEach-Object { "$_" })
    if ($as -in @('ok', 'missing')) {
        if (@($ma | Where-Object { $_ -match '^Reader at the tenant root' }).Count) { & $set 'engine-root-reader' 'missing' 'the engine has no Reader at the tenant root management group' $epAt }
        else { & $set 'engine-root-reader' 'ok' 'the engine holds Reader at the tenant root management group' $epAt }
    } elseif ($psFresh -and (ConvertTo-PimSetupStepBool (Get-PimSetupStepField $perm 'rootReader')) -is [bool]) {
        # an engine-made snapshot CARRIES rootReader from the last check that read it (the tick reads no ARM): that time counts
        $rrAt = ConvertTo-PimSetupStepUtc (Get-PimSetupStepField $perm 'rootReaderCheckedUtc'); if (-not $rrAt) { $rrAt = $psAt }
        if ([bool](ConvertTo-PimSetupStepBool (Get-PimSetupStepField $perm 'rootReader'))) { & $set 'engine-root-reader' 'ok' 'from the PIM Manager''s permission check' $rrAt }
        else { & $set 'engine-root-reader' 'missing' 'the PIM Manager''s permission check found no Reader at the tenant root' $rrAt }
    } else { & $set 'engine-root-reader' 'unknown' 'not read: the engine''s Azure role assignments could not be read' $epAt }

    # ---- S11 jobs-operator (updater: converge-defaults) ------------------------------------------------------------
    if ($null -eq $up) { & $set 'jobs-operator' 'unknown' $noUp $null }
    else {
        # SECURE-WEB-1 (framework 12.11f, 2026-11-14): the step's key stays (Invardia's list); its meaning turned around -- the
        # internet-facing Manager must hold NO job right (nor Contributor, role-assignment write, AcrPush, Key Vault secrets).
        # Commit / Run now wait for the next scheduled engine start; SchedulerTickJobId only
        # says where the engine job is (the Manager's permission check reads it; the updater fills it -- ENGINE-PATH-KNOWN-1).
        $wc = & $ub 'webNeverRightsClear'
        if ($wc -eq $true) { & $set 'jobs-operator' 'ok' 'the Manager holds no job right; the engine runs on its schedule' $upAt }
        elseif ($wc -eq $false) { & $set 'jobs-operator' 'missing' 'SECURITY: the Manager still holds a job right or another right an internet-facing app must not hold -- Invardia removes it through the Support app' $upAt }
        else { & $set 'jobs-operator' 'unknown' 'not read: the Manager''s role assignments could not be read' $upAt }
    }

    # ---- S12 licence (heartbeat Controls licence-valid + uplink-key) -----------------------------------------------
    $lv = "$(Get-PimSetupStepField (Get-PimSetupStepControl -Controls $ctl -Id 'licence-valid') 'state')"; $uk = "$(Get-PimSetupStepField (Get-PimSetupStepControl -Controls $ctl -Id 'uplink-key') 'state')"
    if ($lv -eq 'ok' -and $uk -eq 'ok') { & $set 'licence' 'ok' 'a valid licence for this tenant and the Invardia install key are in place' $null }
    elseif ($lv -in @('missing', 'wrong') -or $uk -eq 'missing') { & $set 'licence' 'missing' ("not done: " + ((@($(if ($lv -eq 'missing') { 'no licence' } elseif ($lv -eq 'wrong') { 'the licence is expired or for another tenant' }), $(if ($uk -eq 'missing') { 'no install key' })) | Where-Object { $_ }) -join ', ')) $null }
    else { & $set 'licence' 'unknown' 'not read: the licence could not be read' $null }

    # ---- S13 update-ring (heartbeat Control) ---------------------------------------------------------------------
    $rc = Get-PimSetupStepControl -Controls $ctl -Id 'update-ring'
    switch ("$(Get-PimSetupStepField $rc 'state')") {
        'ok'      { & $set 'update-ring' 'ok' $(if ("$(Get-PimSetupStepField $rc 'value')" -match '^[0-3]$') { "ring $(Get-PimSetupStepField $rc 'value')" } else { 'the ring is set' }) (Get-PimSetupStepField $rc 'checkedUtc') }
        'missing' { & $set 'update-ring' 'missing' 'no update ring is set on the updater' (Get-PimSetupStepField $rc 'checkedUtc') }
        default   { & $set 'update-ring' 'unknown' 'not read: the update state could not be read' $null }
    }

    # ---- S15 front-private-kv (updater: the vaults in the resource group) --------------------------------------------
    if ($null -eq $up) { & $set 'front-private-kv' 'unknown' $noUp $null }
    else {
        switch ("$(& $uf 'frontKvPrivate')") {
            'private'            { & $set 'front-private-kv' 'ok' 'the Key Vault is private and reached through a private endpoint' $upAt }
            'private-no-endpoint'{ & $set 'front-private-kv' 'missing' 'the Key Vault denies public access but has no private endpoint' $upAt }
            'public'             { & $set 'front-private-kv' 'n/a' 'the Key Vault allows public access (a private vault is needed only where a policy denies it)' $upAt }
            'none'               { & $set 'front-private-kv' 'n/a' 'no Key Vault in the resource group' $upAt }
            default              { & $set 'front-private-kv' 'unknown' 'not read: the Key Vaults could not be read' $upAt }
        }
    }

    # ---- S16 job-self-reader (updater: Invoke-PimJobSelfIdUpdate) ---------------------------------------------------
    if ($null -eq $up) { & $set 'job-self-reader' 'unknown' $noUp $null }
    else {
        switch ("$(& $uf 'jobSelfReader')") {
            'ok'      { & $set 'job-self-reader' 'ok' 'every pull / publish job holds Reader on itself' $upAt }
            'missing' { & $set 'job-self-reader' 'missing' 'a pull / publish job has no Reader on itself (the updater may not assign roles -- the Support app grants it)' $upAt }
            'n/a'     { & $set 'job-self-reader' 'n/a' 'no pull or publish job at this install' $upAt }
            default   { & $set 'job-self-reader' 'unknown' 'not read: the jobs could not be listed' $upAt }
        }
    }

    # ---- S17 db-job (updater: Invoke-PimDbInitJobConverge -> Get-PimDbInitSetupState) --------------------------------
    # A state is READ, never inferred: ok only when the updater read the job present, on the Manager's version AND its
    # identity in the SQL admin group (dbJob = 'ok'); anything else it read is missing (with WHICH); not read = unknown.
    if ($null -eq $up) { & $set 'db-job' 'unknown' $noUp $null }
    else {
        $dj = "$(& $uf 'dbJob')".Trim().ToLowerInvariant(); $djd = "$(& $uf 'dbJobDetail')".Trim()
        switch ($dj) {
            'ok'      { & $set 'db-job' 'ok' $(if ($djd) { $djd } else { 'the database job is in place, on this version, its identity in the SQL admin group' }) $upAt }
            'missing' { & $set 'db-job' 'missing' $(if ($djd) { $djd } else { 'the database job, its version or its identity in the SQL admin group is missing' }) $upAt }
            default   { & $set 'db-job' 'unknown' $(if ($djd) { "not determined: $djd" } else { 'not checked by this version' }) $upAt }
        }
    }

    # ---- S18 identity-names (updater: Read-PimIdentityNamesFact, PIM-IdentitySplit.ps1) --------------------------------
    # Framework 12.11c ruling (b), 2026-11-07: ok only when the updater READ every role running as id-pim-<role> AND no old
    # identity (shared id-pim-<token>, a named variant, a system-assigned one) still holding a right; otherwise missing (the
    # detail names them: "app: identity", "clean-up pending: <identity> still holds rights"); nothing to read = n/a; nothing
    # decided / an older updater = unknown.
    if ($null -eq $up) { & $set 'identity-names' 'unknown' $noUp $null }
    else {
        $inm = "$(& $uf 'identityNames')".Trim().ToLowerInvariant(); $inmd = "$(& $uf 'identityNamesDetail')".Trim()
        switch ($inm) {
            'ok'      { & $set 'identity-names' 'ok' $(if ($inmd) { $inmd } else { 'every role runs as id-pim-<role> and no old identity holds rights' }) $upAt }
            'missing' { & $set 'identity-names' 'missing' $(if ($inmd) { $inmd } else { 'a role does not run as id-pim-<role>, or an old identity still holds rights' }) $upAt }
            'n/a'     { & $set 'identity-names' 'n/a' $(if ($inmd) { $inmd } else { 'no container app or job uses a managed identity' }) $upAt }
            default   { & $set 'identity-names' 'unknown' $(if ($inmd) { "not determined: $inmd" } else { 'not checked by this version' }) $upAt }
        }
    }

    # ---- SEC-10 keyvault-purge-protection (updater: the vaults of the resource group, ARM GET) ---------------------------
    # ok only when the updater READ every vault with purge protection on (soft delete is implied: Azure refuses purge
    # protection without it; a vault that says enableSoftDelete false is missing). No vault = n/a. Not read = unknown.
    if ($null -eq $up) { & $set 'keyvault-purge-protection' 'unknown' $noUp $null }
    else {
        $kvn = ConvertTo-PimSetupStepCount (& $uf 'kvVaultCount'); $kpp = & $ub 'kvPurgeProtection'; $ksd = & $ub 'kvSoftDelete'
        $knp = ConvertTo-PimSetupStepCount (& $uf 'kvNoPurgeCount')
        if ($kvn -eq 0 -or ($null -eq $kvn -and "$(& $uf 'frontKvPrivate')" -eq 'none')) { & $set 'keyvault-purge-protection' 'n/a' 'no Key Vault in the resource group' $upAt }
        elseif ($kpp -eq $false -or $ksd -eq $false) {
            $kw = @($(if ($kpp -eq $false) { "purge protection off on $(if ($null -ne $knp -and $null -ne $kvn) { "$knp of $kvn" } else { 'a' }) Key Vault(s)" }), $(if ($ksd -eq $false) { 'soft delete off' }) | Where-Object { $_ })
            & $set 'keyvault-purge-protection' 'missing' ("not done: $($kw -join ', ')") $upAt
        }
        elseif ($kpp -eq $true) { & $set 'keyvault-purge-protection' 'ok' ("purge protection and soft delete are on for $(if ($null -ne $kvn) { "all $kvn" } else { 'every' }) Key Vault(s) in the resource group") $upAt }
        else { & $set 'keyvault-purge-protection' 'unknown' 'not read: the Key Vaults could not be read' $upAt }
    }

    # ---- SEC-10 keyvault-secrets-only (updater: the container apps + jobs, ARM GET; Get-PimSetupSecretPlainCount) -------
    # ok = every secret of every app / job is a Key Vault reference and no plain container setting carries one; the detail
    # names COUNTS only -- never a secret, never its name. No app or job = n/a. Not read (an older updater, a refused list) = unknown.
    if ($null -eq $up) { & $set 'keyvault-secrets-only' 'unknown' $noUp $null }
    else {
        $ssn = ConvertTo-PimSetupStepCount (& $uf 'secretsScanned'); $spv = ConvertTo-PimSetupStepCount (& $uf 'plainSecretValues'); $spe = ConvertTo-PimSetupStepCount (& $uf 'plainSecretEnv')
        if ($null -eq $ssn -or $null -eq $spv -or $null -eq $spe) { & $set 'keyvault-secrets-only' 'unknown' 'not read: the container apps and jobs could not be read' $upAt }
        elseif ($ssn -eq 0) { & $set 'keyvault-secrets-only' 'n/a' 'no container app or job in the resource group' $upAt }
        elseif (($spv + $spe) -eq 0) { & $set 'keyvault-secrets-only' 'ok' "every secret of the $ssn container apps and jobs is a Key Vault reference; none in plain settings" $upAt }
        else {
            $sw = @($(if ($spv) { "$spv stored as a Container Apps secret value" }), $(if ($spe) { "$spe in plain container settings" }) | Where-Object { $_ })
            & $set 'keyvault-secrets-only' 'missing' ("$($spv + $spe) secret(s) outside Key Vault: $($sw -join ', ') (names not sent)") $upAt
            # SEC-10 mover (Invardia 2026-11-11): the updater moves them itself once its vault rights are in place; while the
            # one-time grant is missing, the Support app fixes it (how = support-app) and the updater's reason is appended.
            if (Get-Command Get-PimSkvSetupStepState -ErrorAction SilentlyContinue) {
                $skv = Get-PimSkvSetupStepState -Facts $up
                # SECURE-WEB-1 F1 a (3.1.26): when the ONLY plain secrets left are the Manager's (they stay app secrets by
                # design -- the mover's secretsToKeyVaultStay) the step is n/a, never left open
                $sty = ConvertTo-PimSetupStepCount (& $uf 'secretsToKeyVaultStay')
                if ($skv.state -in @('ok', 'n/a') -and $null -ne $sty -and $sty -gt 0 -and ($spv + $spe) -le $sty) {
                    & $set 'keyvault-secrets-only' 'n/a' ("n/a -- the Manager's secrets stay app secrets ($($spv + $spe), names not sent); every other secret is a Key Vault reference") $upAt
                }
                elseif ($skv.state -eq 'missing' -and $skv.how -eq 'support-app') {
                    $res['keyvault-secrets-only'].how = 'support-app'
                    if ("$($skv.detail)".Trim()) { $res['keyvault-secrets-only'].detail = "$($res['keyvault-secrets-only'].detail); $($skv.detail)" }
                }
            }
        }
    }

    # ---- SECRETS-WRITE relay-secret-name (updater: Invoke-PimShoRelayNameMove, the one-time move of a custom relay name) ----
    # moved / not-needed = ok, failed = missing; the detail starts with the fact's own word (moved / not-needed / failed) and
    # never names a secret; an older updater (no fact) = unknown.
    if ($null -eq $up) { & $set 'relay-secret-name' 'unknown' $noUp $null }
    else {
        $rsn = "$(& $uf 'relaySecretName')".Trim().ToLowerInvariant(); $rsd = "$(& $uf 'relaySecretNameDetail')".Trim()
        switch ($rsn) {
            'moved'      { & $set 'relay-secret-name' 'ok' ("moved: $(if ($rsd) { $rsd } else { 'the relay password was moved once to its declared secret name; the old secret is disabled, never deleted' })") $upAt }
            'not-needed' { & $set 'relay-secret-name' 'ok' ("not-needed: $(if ($rsd) { $rsd } else { 'the relay password already uses its declared secret name' })") $upAt }
            'failed'     { & $set 'relay-secret-name' 'missing' ("failed: $(if ($rsd) { $rsd } else { 'the one-time move did not finish; the old setting is kept and the next run tries again' })") $upAt }
            default      { & $set 'relay-secret-name' 'unknown' 'not checked by this version' $upAt }
        }
    }

    # ---- BUILT-IN-AUTH-1 builtin-signin (updater: Invoke-PimBuiltinAuthCheck, READ ONLY) ------------------------------
    # ok only when the updater READ the Manager, its sign-in settings, the web identity's roles and the app registration and all
    # are the standard; any difference = missing (named); the opt-in front = n/a; nothing read / an older updater = unknown.
    if ($null -eq $up) { & $set 'builtin-signin' 'unknown' $noUp $null }
    else {
        $bis = "$(& $uf 'builtinSignin')".Trim().ToLowerInvariant(); $bid = "$(& $uf 'builtinSigninDetail')".Trim()
        switch ($bis) {
            'ok'      { & $set 'builtin-signin' 'ok' $(if ($bid) { $bid } else { 'Microsoft built-in sign-in as the standard (no client secret, token store, account picker, 8-hour session)' }) $upAt }
            'missing' { & $set 'builtin-signin' 'missing' $(if ($bid) { $bid } else { 'the sign-in is not the standard' }) $upAt }
            'n/a'     { & $set 'builtin-signin' 'n/a' $(if ($bid) { $bid } else { 'the opt-in sign-in front is in use' }) $upAt }
            default   { & $set 'builtin-signin' 'unknown' $(if ($bid) { "not determined: $bid" } else { 'not checked by this version' }) $upAt }
        }
    }

    # ---- ENGINE-RIGHT-LEFT-1 engine-updater-right (updater: converge-defaults 'engine-updater-rights') ----------------
    if ($null -eq $up) { & $set 'engine-updater-right' 'unknown' $noUp $null }
    else {
        $euc = & $ub 'engineUpdaterRightsClear'
        if ((& $ub 'engineUpdaterRightsNoRepair') -eq $true) { & $set 'engine-updater-right' 'n/a' 'the engine still needs its right on the update job, and it is not there: see "Engine: can repair the update job"' $upAt }
        elseif ((& $ub 'engineUpdaterRightsWait') -eq $true) { & $set 'engine-updater-right' 'n/a' 'waits for the image job: until that job repairs the update job, the engine needs its right on the update job' $upAt }
        elseif ($euc -eq $false) { & $set 'engine-updater-right' 'ok' 'the engine has a right on the update job from an earlier version; it stays there' $upAt }
        elseif ($euc -eq $true) { & $set 'engine-updater-right' 'ok' 'the engine has no right on the update job' $upAt }
        else { & $set 'engine-updater-right' 'unknown' 'not read: the engine''s rights on the update job could not be read' $upAt }
    }
    # ---- ENGINE-RIGHT-NEEDED-GONE-1 engine-repairs-updater: the same line, the other question. HELD or none = the image job repairs that job -------
    if ($null -eq $up) { & $set 'engine-repairs-updater' 'unknown' $noUp $null }
    elseif ((& $ub 'engineUpdaterRightsNoRepair') -eq $true) { & $set 'engine-repairs-updater' 'missing' 'the engine has no Contributor on the update job and still needs it: nobody can repair that job. Invardia support or an administrator gives it back' $upAt }
    elseif ((& $ub 'engineUpdaterRightsWait') -eq $true) { & $set 'engine-repairs-updater' 'ok' 'the engine has Contributor on the update job, until the image job repairs it' $upAt }
    elseif ($null -ne (& $ub 'engineUpdaterRightsClear')) { & $set 'engine-repairs-updater' 'n/a' 'the image job repairs the update job: the engine needs no right there' $upAt }
    else { & $set 'engine-repairs-updater' 'unknown' 'not read: the engine''s rights on the update job could not be read' $upAt }

    # ---- UPDATER-SWEEP-RIGHT-1 live-rights-updater (updater: Read-PimUpdaterSupportSweepRightFact, one SQL SELECT) ------
    # missing = the updater's database user may NOT run the support-grant sweep (named, granted by the Support app); held =
    # unknown "partly read" -- only this one right is read yet, so never ok; the procedure not installed = n/a; not read = unknown.
    if ($null -eq $up) { & $set 'live-rights-updater' 'unknown' $noUp $null }
    else {
        $lru = "$(& $uf 'updaterSweepRight')".Trim().ToLowerInvariant(); $lrd = "$(& $uf 'updaterSweepRightDetail')".Trim()
        switch ($lru) {
            'missing' { & $set 'live-rights-updater' 'missing' $(if ($lrd) { $lrd } else { 'missing (Invardia support grants it): EXECUTE on the support-grant sweep procedure' }) $upAt }
            'ok'      { & $set 'live-rights-updater' 'unknown' ("not determined (partly read): $(if ($lrd) { $lrd } else { 'it may run the support-grant sweep' }); its other rights are not read yet") $upAt }
            'n/a'     { & $set 'live-rights-updater' 'unknown' ("not determined (partly read): $(if ($lrd) { $lrd } else { 'no support-session procedures here' }); its other rights are not read yet") $upAt }
            default   { & $set 'live-rights-updater' 'unknown' $(if ($lrd) { "not determined: $lrd" } else { 'not checked by this version' }) $upAt }
        }
        # TOKEN-DENY-EVERY-RUN-1 (3.1.93), changed by UPDATER-REVOKE-GRANT-IN-SETUP-1 (3.1.97, owner decision 4d0824ec): this step names
        # ONE missing right, EXECUTE on the sweep procedure, and never asks for db_owner. An updater without db_owner (tokenDenyDbOwner
        # false) cannot correct database check 1 itself: the support SQL step sets it (Get-PimSupportJitReadRoleSql), so it is never a
        # missing right of the updater -- but it is called set ONLY when it was read back through the signed state procedure; else
        # 'not confirmed'. What an updater with db_owner read back = said as before.
        $tdo = ConvertTo-PimSetupStepBool (& $uf 'tokenDenyDbOwner'); $tds = "$(& $uf 'tokenDeny')".Trim().ToLowerInvariant(); $tdd = "$(& $uf 'tokenDenyDetail')".Trim()
        # The detail is cut at 200 characters (Get-PimSetupStepDetailMax): a right the updater misses comes first, then this check, then
        # the rest. The words are neutral (a customer reads them); a text of an older version is never shown as it was.
        $lrMiss = if ($lru -eq 'missing') { "$($res['live-rights-updater'].detail)" } else { '' }
        $tdLine = if ($tds -in @('ok', 'missing', 'n/a') -and $tdd -like 'database check 1:*') { $tdd } elseif ($tds -eq 'ok') { 'database check 1: ok' } else { 'database check 1: not confirmed, the next update run reads it again' }
        $tdShort = ($tdo -ne $false -and $tds -eq 'missing')   # an updater that can correct it and has not yet: the step is missing
        if ($tdo -eq $false -or ($tds -in @('ok', 'missing') -and $tdd)) {
            $res['live-rights-updater'].detail = $(if ($lrMiss) { "$lrMiss; $tdLine" } else { "$tdLine; $($res['live-rights-updater'].detail)" })
            if ($tdShort -and $tdd) { $res['live-rights-updater'].state = 'missing' }
        }
        # SUPPORT-READ-VIEW-CHECK-1 (3.1.97): database check 2 needs a correction = the step is
        # missing (a fault already said stays first); checked and clean, or not readable, is said in the detail only
        # (the detail is neutral on purpose: a customer can read it -- the reason is in Invardia's internal note)
        $tvs = "$(& $uf 'dbCheck2')".Trim().ToLowerInvariant(); $tvd = "$(& $uf 'dbCheck2Detail')".Trim()
        if ($tvs -eq 'missing') {
            $tvPrev = "$(if ($lrMiss) { "$lrMiss; " })$(if ($tdShort -and $tdd) { "$tdLine; " })"   # only what is missing: the whole must fit
            & $set 'live-rights-updater' 'missing' ("${tvPrev}$(if ($tvd) { $tvd } else { 'The database needs a correction (check 2). Invardia support does it.' })") $upAt
        } elseif ($tvs -in @('ok', 'unknown') -and $tvd) {
            # beside check 1, so that the cut never takes it off
            $was = "$($res['live-rights-updater'].detail)"; $at = $was.IndexOf($tdLine)
            $res['live-rights-updater'].detail = $(if ($at -ge 0) { $was.Insert($at + $tdLine.Length, "; $tvd") } elseif ($lrMiss) { "$was; $tvd" } else { "$tvd; $was" })
        }
    }

    # ---- RIGHTS-1.8 live-rights-<role> (updater: Read-PimLiveRights, setupFacts.liveRights) -- every identity against the approved list
    # The updater's own read goes into its step above: what it misses comes first; with nothing missing and its database part read, the
    # step says ok. The other identities of this install get a step each (appended below; an identity that is not here gets none).
    $lrAll = @(& $uf 'liveRights' | Where-Object { $_ -and "$(Get-PimSetupStepField $_ 'role')" -match '^[a-z0-9]+(-[a-z0-9]+)*$' -and "$(Get-PimSetupStepField $_ 'state')" -in @('ok', 'missing', 'unknown') })
    $lrOwn = @($lrAll | Where-Object { "$(Get-PimSetupStepField $_ 'role')" -eq 'updater' })[0]
    if ($lrOwn -and $res['live-rights-updater']) {
        $lc = $res['live-rights-updater']; $lrTxt = "$(Get-PimSetupStepField $lrOwn 'detail')"; $lrSt = "$(Get-PimSetupStepField $lrOwn 'state')"
        $lc.detail = ("$($lc.detail)" -replace 'not determined \(partly read\): ', '' -replace '; its other rights are not read yet', '').Trim()
        if ($lrSt -eq 'missing') { $lc.state = 'missing'; $lc.detail = "$lrTxt; $($lc.detail)" }
        else { if ($lc.state -eq 'unknown' -and "$(& $uf 'updaterSweepRight')" -in @('ok', 'n/a')) { $lc.state = $lrSt }; $lc.detail = "$($lc.detail); $lrTxt" }
    }

    # ---- assemble, in the catalog's order; validate; cap -------------------------------------------------------------
    # WAITING-CUSTOMER (framework, Invardia 2026-11-08): a step that is still MISSING and has a customer ticket recorded
    # (pim.Settings 'SetupStepTickets' { "<key>": "SUP-yyyy-nnnnn" }) reports 'waiting-customer' + ticket -- counted apart from
    # the gaps. Only while it is missing: once the live read says ok, the ticket no longer matters. A malformed id is ignored.
    $tkt = ConvertTo-PimSetupStepObject (Get-PimSetupStepField $Facts 'Tickets')
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in (Get-PimSetupStepCatalog)) {
        $r = $res[$c.key]
        if (-not $r) { $r = @{ state = 'unknown'; detail = 'not read'; at = $null } }
        # SEC-10 (Invardia 2026-11-11): a step may say WHO fixes it from the live facts (keyvault-secrets-only: support-app while
        # the one-time vault grant is missing -- the updater may not assign roles, P9); otherwise the catalog's 'how'.
        $howE = if ($r.ContainsKey('how') -and "$($r.how)" -in (Get-PimSetupStepHowList)) { "$($r.how)" } else { $c.how }
        $e = [ordered]@{ key = $c.key; title = $c.title; state = "$($r.state)"; since = $c.since; how = $howE
                         checkedAt = (& $iso $r.at); detail = (ConvertTo-PimSetupStepDetail -Text $r.detail) }
        $tid = "$(Get-PimSetupStepField $tkt $c.key)".Trim()
        if ($e.state -eq 'missing' -and (Test-PimSetupStepTicketId -Id $tid)) {
            $e.state = 'waiting-customer'; $e['ticket'] = $tid
            $e.detail = ConvertTo-PimSetupStepDetail -Text "waiting for the customer ($tid): $($r.detail)"
        }
        if (Test-PimSetupStepEntry -Entry $e) { $out.Add($e) }
        if ($out.Count -ge (Get-PimSetupStepMax)) { break }
    }
    foreach ($x in @($lrAll | Where-Object { "$(Get-PimSetupStepField $_ 'role')" -ne 'updater' } | Sort-Object { "$(Get-PimSetupStepField $_ 'role')" })) {
        if ($out.Count -ge (Get-PimSetupStepMax)) { break }
        $xr = "$(Get-PimSetupStepField $x 'role')"
        $e = [ordered]@{ key = "live-rights-$xr"; title = "Rights of the identity id-pim-$xr (live read)"; state = "$(Get-PimSetupStepField $x 'state')"; since = '3.1.99'; how = 'support-app'
                         checkedAt = (& $iso $upAt); detail = (ConvertTo-PimSetupStepDetail -Text "$(Get-PimSetupStepField $x 'detail')") }
        if (Test-PimSetupStepEntry -Entry $e) { $out.Add($e) }
    }
    # RIGHTS-SCOPE-WIDER-1 wire (Invardia, PIM 3.1.108): one entry per right an identity holds ABOVE its approved place, state
    # 'wider' with { identity; role; heldScope; approvedScope } (the read of Read-PimLiveRights, carried in liveRights[].wider). The
    # identities' own live-rights-<role> states above are unchanged. A row not in the exact shape is dropped (never half sent).
    $wn = 0; $cn = 0
    foreach ($x in @($lrAll | Sort-Object { "$(Get-PimSetupStepField $_ 'role')" })) {
        foreach ($w in @(Get-PimSetupStepField $x 'wider')) {
            if ($null -eq $w -or $out.Count -ge (Get-PimSetupStepMax)) { continue }
            # RIGHTS-NO-GAPS-1 point 6 (3.1.109): a right held with another condition than approved = state 'wrong', key
            # live-rights-wrong-<role>-<n>; the condition it is held with is not sent
            if ("$(Get-PimSetupStepField $w 'state')" -ceq 'wrong') {
                $cn++; $cA = Get-PimSetupStepField $w 'approvedCondition'
                $e = [ordered]@{ key = "live-rights-wrong-$(Get-PimSetupStepField $x 'role')-$cn"; title = 'A right held with another condition than approved (live read)'; state = 'wrong'; since = '3.1.109'; how = 'support-app'
                                 checkedAt = (& $iso $upAt)
                                 detail = (ConvertTo-PimSetupStepDetail -Text "$(Get-PimSetupStepField $w 'identity') holds role $(Get-PimSetupStepField $w 'role') at $(Get-PimSetupStepField $w 'heldScope') with another condition than approved ($(if ($null -eq $cA) { 'none' } else { 'the list names one' })).")
                                 identity = "$(Get-PimSetupStepField $w 'identity')"; role = "$(Get-PimSetupStepField $w 'role')"
                                 heldScope = "$(Get-PimSetupStepField $w 'heldScope')"; approvedScope = "$(Get-PimSetupStepField $w 'approvedScope')"; approvedCondition = $cA }
                if ("$(Get-PimSetupStepField $w 'principalId')".Trim()) { $e['principalId'] = "$(Get-PimSetupStepField $w 'principalId')".Trim() }
                if (Test-PimSetupStepEntry -Entry $e) { $out.Add($e) } else { $cn-- }
                continue
            }
            if ("$(Get-PimSetupStepField $w 'state')" -cne 'wider') { continue }
            # approvedScope sent as null: the list has no row for this role (remove only); not sent at all = not the shape, dropped
            if (-not (Test-PimSetupStepHasField $w 'approvedScope')) { continue }
            $wA = Get-PimSetupStepField $w 'approvedScope'; if ($null -ne $wA) { $wA = "$wA" }
            $wn++
            $e = [ordered]@{ key = "live-rights-wider-$wn"; title = 'A right held wider than approved (live read)'; state = 'wider'; since = '3.1.108'; how = 'support-app'
                             checkedAt = (& $iso $upAt)
                             detail = (ConvertTo-PimSetupStepDetail -Text "$(Get-PimSetupStepField $w 'identity') holds role $(Get-PimSetupStepField $w 'role') at $(Get-PimSetupStepField $w 'heldScope'); approved: $(if ($null -eq $wA) { 'nowhere, the list has no row for it' } else { $wA }). Invardia support removes it.")
                             identity = "$(Get-PimSetupStepField $w 'identity')"; role = "$(Get-PimSetupStepField $w 'role')"
                             heldScope = "$(Get-PimSetupStepField $w 'heldScope')"; approvedScope = $wA }
            if ("$(Get-PimSetupStepField $w 'principalId')".Trim()) { $e['principalId'] = "$(Get-PimSetupStepField $w 'principalId')".Trim() }
            if (Test-PimSetupStepEntry -Entry $e) { $out.Add($e) } else { $wn-- }
        }
    }
    return @($out.ToArray())
}

# ---------------------------------------------------------------------------------------------------------------------
# THE HEARTBEAT SIDE
# ---------------------------------------------------------------------------------------------------------------------
function Test-PimUplinkSetupStepsOn {
    # PURE. PIM_UPLINK_SETUPSTEPS: ON by default (Invardia ignores what it does not know); 0 / false / off / no = off.
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'SETUPSTEPS'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Add-PimUplinkSetupStepsField {
    <#
      Puts setupSteps on the heartbeat -Record and PROVES the record's JSON text (a JSON array of objects, under Windows
      PowerShell 5.1 too -- the Controls lesson): not an array = the field is removed with one warning. Never throws.
      Returns $true when it went on.
    #>
    param([Parameter(Mandatory)][object]$Record, [AllowNull()][object[]]$Steps)
    $s = @(@($Steps) | Where-Object { Test-PimSetupStepEntry -Entry $_ })
    if (-not $s.Count) { return $false }
    try {
        $Record | Add-Member -NotePropertyName 'setupSteps' -NotePropertyValue ([object[]]$s) -Force
        $t = ''; try { $t = "$($Record | ConvertTo-Json -Depth 6 -Compress)" } catch { $t = '' }
        if ($t.Contains('"setupSteps":[{')) { return $true }
        $Record.PSObject.Properties.Remove('setupSteps')
        Write-Warning '[uplink] setupSteps could not be written as a JSON array -- the heartbeat goes without it.'
    } catch { try { $Record.PSObject.Properties.Remove('setupSteps') } catch { } }
    return $false
}

# ---------------------------------------------------------------------------------------------------------------------
# THE UPDATER SIDE (I/O through seams; READ ONLY; never throws)
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimSetupStepTlsFacts {
    <#
      READ ONLY. PRIVATE-NO-TLS-INSPECT-1: the facts of 'private-no-tls-inspection'. -Arm { param($method, $path, $body) }
      (GET only). The apps subnet (-AppsSubnetId) and every agent pool's subnet of the registries in -ResourceGroupPath:
      applianceRoute = $true when one of them sends 0.0.0.0/0 to a VirtualAppliance (Get-PimTlsApplianceDefaultRoute),
      $false when every one was read and none does, $null when a read failed and none was found; poolState = the first
      pool's provisioningState ('' = no pool, $null = not read).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$ResourceGroupPath, [string]$AppsSubnetId = '')
    $out = @{ applianceRoute = $null; poolState = $null }
    if (-not (Get-Command Get-PimTlsApplianceDefaultRoute -ErrorAction SilentlyContinue)) { return $out }
    $items = { param($a) if ($null -eq $a) { @() } elseif ($a.PSObject.Properties['value']) { @(@($a.value) | Where-Object { $_ }) } else { @($a) } }
    $subnets = New-Object System.Collections.Generic.List[string]
    $unread = $false
    if ("$AppsSubnetId".Trim()) { $subnets.Add("$AppsSubnetId".Trim()) } else { $unread = $true }
    try {
        $pools = @()
        foreach ($r in @(& $items (& $Arm 'GET' "$ResourceGroupPath/providers/Microsoft.ContainerRegistry/registries?api-version=2023-07-01" $null))) {
            $pools += @(& $items (& $Arm 'GET' "$ResourceGroupPath/providers/Microsoft.ContainerRegistry/registries/$($r.name)/agentPools?api-version=2019-06-01-preview" $null))
        }
        $out.poolState = $(if ($pools.Count) { "$($pools[0].properties.provisioningState)".Trim() } else { '' })
        foreach ($p in $pools) { $ps = "$($p.properties.virtualNetworkSubnetResourceId)".Trim(); if ($ps -and -not $subnets.Contains($ps)) { $subnets.Add($ps) } }
    } catch { $unread = $true }
    $found = $false
    foreach ($sid in $subnets) {
        try {
            $sn = & $Arm 'GET' "$sid`?api-version=2023-09-01" $null
            $rtId = "$($sn.properties.routeTable.id)".Trim()
            if ($rtId) {
                $rt = & $Arm 'GET' "$rtId`?api-version=2023-09-01" $null
                if ((Get-PimTlsApplianceDefaultRoute -RouteTable $rt).appliance) { $found = $true }
            }
        } catch { $unread = $true }
    }
    $out.applianceRoute = $(if ($found) { $true } elseif ($unread) { $null } else { $false })
    return $out
}

function Get-PimSetupStepUpdaterFacts {
    <#
      The updater's facts for setupSteps, gathered during its converge (update-job-entry step 2g) and stored in
      pim.Settings 'UpdateState'.setupFacts. READ ONLY: ARM GET + one SQL scalar; every read that fails leaves its fact $null
      (= unknown), never a guess. Never throws.
        -Arm       { param($method, $path, $body) } -- called with 'GET' only
        -SqlScalar { param($sql) }                   -- one read-only scalar ($null = no store)
        -ConvergeLines   Invoke-PimUpdateConvergeDefaults .lines
        -JobSelfId       Invoke-PimJobSelfIdUpdate result
        -SqlAudit        Invoke-PimSqlAuditConverge result
        -AsBuilt         Invoke-PimAsBuiltConverge result
        -DbInit          Invoke-PimDbInitJobConverge result (OPEN-06; $null = not converged this run -> db-job unknown)
        -SourceUrl       PIM_UPDATE_SOURCE_URL
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$ManagerApp = 'ca-pim-manager', [Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$SqlScalar,
          [object[]]$ConvergeLines = @(), [AllowNull()][object]$JobSelfId, [AllowNull()][object]$SqlAudit, [AllowNull()][object]$AsBuilt,
          [AllowNull()][object]$DbInit,
          [AllowNull()][string]$SourceUrl = $env:PIM_UPDATE_SOURCE_URL, [datetime]$NowUtc = [datetime]::UtcNow)
    $f = [ordered]@{ checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                     privateNetwork = $null; jobsOperator = $null; webNeverRightsClear = $null; engineUpdaterRightsClear = $null; engineUpdaterRightsWait = $null; engineUpdaterRightsNoRepair = $null; tickJobIdSet = $null
                     acrAdminOff = $null; kvPurgeProtection = $null; sourceUrlNoSas = $null; sqlAudit = $null; sqlAuditKept = ''
                     frontKey = $null; frontSqlSchema = $null; frontKvPrivate = $null; jobSelfReader = $null
                     asBuiltStorage = 'unknown'; asBuiltRights = 'unknown'; asBuiltDetail = ''
                     dbJob = 'unknown'; dbJobDetail = ''
                     # SEC-10: $null = not read (unknown), never a guess
                     kvVaultCount = $null; kvNoPurgeCount = $null; kvSoftDelete = $null
                     secretsScanned = $null; plainSecretValues = $null; plainSecretEnv = $null
                     # BUILT-IN-AUTH-1: set by the updater from Invoke-PimBuiltinAuthCheck (ok | missing | n/a | unknown); $null = not checked
                     builtinSignin = $null; builtinSigninDetail = ''
                     # PRIVATE-NO-TLS-INSPECT-1: a default route to a firewall appliance on the apps / pool subnet; the pool's state
                     tlsApplianceRoute = $null; tlsPoolState = $null }
    try { $dj = Get-PimSetupStepDbJobFacts -DbInitResult $DbInit; $f.dbJob = $dj.dbJob; $f.dbJobDetail = (ConvertTo-PimSetupStepDetail -Text $dj.dbJobDetail) } catch { }
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $items = { param($a) if ($null -eq $a) { @() } elseif ($a.PSObject.Properties['value']) { @(@($a.value) | Where-Object { $_ }) } else { @($a) } }
    try { $cl = ConvertFrom-PimSetupConvergeLines -Lines $ConvergeLines; $f.jobsOperator = $cl.jobsOperator; $f.webNeverRightsClear = $cl.webNeverRightsClear; $f.engineUpdaterRightsClear = $cl.engineUpdaterRightsClear; $f.engineUpdaterRightsWait = $cl.engineUpdaterRightsWait; $f.engineUpdaterRightsNoRepair = $cl.engineUpdaterRightsNoRepair; $f.tickJobIdSet = $cl.tickJobIdSet } catch { }
    try { $f.jobSelfReader = ConvertFrom-PimSetupJobSelfIdResult -Result $JobSelfId } catch { }
    try { $f.sqlAudit = ConvertFrom-PimSetupSqlAuditResult -Result $SqlAudit } catch { }
    # 3.1.82 review C (2): the customer's OWN audit target was kept (nothing written) -- said in plain words on the step
    try { if ($SqlAudit -and $SqlAudit.PSObject.Properties['foreignTarget'] -and "$($SqlAudit.foreignTarget)".Trim()) { $f.sqlAuditKept = (ConvertTo-PimSetupStepDetail -Text "$($SqlAudit.foreignTarget)") } } catch { }
    try { $f.sourceUrlNoSas = [bool](Test-PimUpdateSourceUrlNoSas -Url $SourceUrl) } catch { }
    try { $ab = Get-PimSetupStepAsBuiltFacts -AsBuiltResult $AsBuilt; $f.asBuiltStorage = $ab.asBuiltStorage; $f.asBuiltRights = $ab.asBuiltRights; $f.asBuiltDetail = (ConvertTo-PimSetupStepDetail -Text $ab.asBuiltDetail) } catch { }
    # private network: the Manager app -> its environment -> vnetConfiguration.internal
    try {
        $app = & $Arm 'GET' "$rg/providers/Microsoft.App/containerApps/$ManagerApp`?api-version=2025-01-01" $null
        $envId = "$($app.properties.managedEnvironmentId)".Trim(); if (-not $envId) { $envId = "$($app.properties.environmentId)".Trim() }
        if ($envId) {
            $env1 = & $Arm 'GET' "$envId`?api-version=2025-01-01" $null
            $int = ConvertTo-PimSetupStepBool $env1.properties.vnetConfiguration.internal
            $f.privateNetwork = $(if ($int -eq $true) { $true } else { $false })
            $tlsAppsSn = "$($env1.properties.vnetConfiguration.infrastructureSubnetId)".Trim()
        }
    } catch { }
    # PRIVATE-NO-TLS-INSPECT-1: the apps subnet and every build pool's subnet -- a 0.0.0.0/0 route to a VirtualAppliance on
    # either = a firewall that sees all outbound traffic; the pool's provisioning state says whether it got through. READ only.
    if ($f.privateNetwork -eq $true) {
        try { $tf = Get-PimSetupStepTlsFacts -Arm $Arm -ResourceGroupPath $rg -AppsSubnetId "$tlsAppsSn"; $f.tlsApplianceRoute = $tf.applianceRoute; $f.tlsPoolState = $tf.poolState } catch { }
    }
    # CR8: the registries in the resource group -- every one with the admin user off
    try {
        $regs = @(& $items (& $Arm 'GET' "$rg/providers/Microsoft.ContainerRegistry/registries?api-version=2023-07-01" $null))
        if ($regs.Count) { $f.acrAdminOff = -not [bool](@($regs | Where-Object { (ConvertTo-PimSetupStepBool $_.properties.adminUserEnabled) -eq $true }).Count) }
    } catch { }
    # CR8 purge protection, the front's private vault, the front key: the vaults in the resource group
    try {
        $kvs = @(& $items (& $Arm 'GET' "$rg/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" $null))
        # SEC-10 keyvault-purge-protection: how many vaults, purge protection on every one, soft delete (Get-PimSetupKeyVaultPurgeFacts)
        $kp = Get-PimSetupKeyVaultPurgeFacts -Vaults $kvs
        $f.kvVaultCount = $kp.kvVaultCount; $f.kvNoPurgeCount = $kp.kvNoPurgeCount; $f.kvSoftDelete = $kp.kvSoftDelete
        if (-not $kvs.Count) { $f.frontKvPrivate = 'none' }
        else {
            $f.kvPurgeProtection = $kp.kvPurgeProtection
            $priv = @($kvs | Where-Object { "$($_.properties.publicNetworkAccess)" -ieq 'Disabled' })
            if (-not $priv.Count) { $f.frontKvPrivate = 'public' }
            elseif (@($priv | Where-Object { @($_.properties.privateEndpointConnections | Where-Object { $_ }).Count -eq 0 }).Count) { $f.frontKvPrivate = 'private-no-endpoint' }
            else { $f.frontKvPrivate = 'private' }
            $found = $false; $unread = $false
            foreach ($kv in $kvs) {
                try { $k = & $Arm 'GET' "$rg/providers/Microsoft.KeyVault/vaults/$($kv.name)/keys/signin-front?api-version=2023-07-01" $null; if ($k) { $found = $true; break } }
                catch { if ("$($_.Exception.Message)" -notmatch '(?i)\b404\b|NotFound|KeyNotFound') { $unread = $true } }
            }
            $f.frontKey = $(if ($found) { $true } elseif ($unread) { $null } else { $false })
        }
    } catch { }
    # SEC-10 keyvault-secrets-only: the container apps AND jobs of the resource group (ARM GET of the two lists; ARM returns a
    # secret's name and Key Vault reference, never its value). Both lists read = counts; either refused = not read ($null).
    try {
        $apps = @(& $items (& $Arm 'GET' "$rg/providers/Microsoft.App/containerApps?api-version=2025-01-01" $null))
        $jobs = @(& $items (& $Arm 'GET' "$rg/providers/Microsoft.App/jobs?api-version=2025-01-01" $null))
        $pc = Get-PimSetupSecretPlainCount -Resources (@($apps) + @($jobs))
        $f.secretsScanned = $pc.scanned; $f.plainSecretValues = $pc.values; $f.plainSecretEnv = $pc.env
    } catch { }
    # the front's database schema
    if ($SqlScalar) {
        try { $v = & $SqlScalar "SELECT CASE WHEN SCHEMA_ID(N'signin') IS NULL THEN 0 ELSE 1 END"; $b = ConvertTo-PimSetupStepBool $v; if ($b -is [bool]) { $f.frontSqlSchema = $b } } catch { }
    }
    return $f
}
