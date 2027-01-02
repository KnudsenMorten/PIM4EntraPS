<#
  PIM4EntraPS -- notifications (REST-only, no modules). Renders the shipped mail
  templates (the SQL template store pim.Settings['MailTemplates'], seeded from templates/mail/*.mailtemplate.html) and sends via
  Microsoft Graph /users/<sender>/sendMail (app-only, Mail.Send). Ported from
  Send-PimTemplatedMail / ConvertTo-PimMailRendering in PIM-Functions.psm1.

  Config:
    $global:PIM_MailSender        UPN of the shared sender mailbox (required to send)
    $global:PIM_MailRedirectAllTo lab/test: every mail goes here instead of the real
                                  recipient (original surfaced as {{RedirectedFrom}})
    $global:PIM_MailTemplateDir   override the templates/mail location
  Render is split from send so it is unit-testable with no network.
#>
Set-StrictMode -Off
if (-not (Get-Command Resolve-PimOwnerId -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-OwnerIdentity.ps1') }   # TYPED-OWNER-1
if (-not (Get-Command Get-PimEngineStartsWithin -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-Wake.ps1') }   # the one text for how soon the engine starts

# The notification BATCH logic (daily summary / tier 0-1 report / approval escalation /
# ServiceNow intake) lives in PIM-Notifications.ps1 -- load it alongside the sender so
# any context that dot-sources PIM-Notify also gets the aggregation/render-prep + intake
# broker (idempotent: re-defining the functions is harmless).
if ($PSScriptRoot) {
    $__pimNotifBatch = Join-Path $PSScriptRoot 'PIM-Notifications.ps1'
    if ((Test-Path -LiteralPath $__pimNotifBatch) -and -not (Get-Command Get-PimDailySummary -ErrorAction SilentlyContinue)) { . $__pimNotifBatch }
    # The ONE mail template store (SQL pim.Settings['MailTemplates']) the send path renders from.
    $__pimMailStore = Join-Path $PSScriptRoot 'PIM-MailTemplateStore.ps1'
    if (Test-Path -LiteralPath $__pimMailStore) { . $__pimMailStore }
    # MAIL-1: the transport (shared mailbox | SMTP relay | none) -- the one setting every mail of this environment follows.
    $__pimMailTransport = Join-Path $PSScriptRoot 'PIM-MailTransport.ps1'
    if (Test-Path -LiteralPath $__pimMailTransport) { . $__pimMailTransport }
    # ONE-SENDER-1 point D: the daily Graph probe of every sending identity (PIM-MailSenderProbe.ps1)
    $__pimMailProbe = Join-Path $PSScriptRoot 'PIM-MailSenderProbe.ps1'
    if (Test-Path -LiteralPath $__pimMailProbe) { . $__pimMailProbe }
    # MAIL-2 (framework §12.11, PIM §100.5): the designed layout (logo, summary, blue audience button, footer) and the
    # per-recipient notification preferences the senders read at send time.
    foreach ($__pimMail2 in 'PIM-MailLayout.ps1', 'PIM-MailNotifications.ps1', 'PIM-GetStartedReminder.ps1', 'PIM-ReportPdf.ps1') {
        $__pimMail2Path = Join-Path $PSScriptRoot $__pimMail2
        if (Test-Path -LiteralPath $__pimMail2Path) { . $__pimMail2Path }
    }
    # PIM 100.135: a failure mail names each cause and its fix in plain words -- from the failure catalog (its classes and
    # their customer-ready solutions). Loaded only when this process does not have it yet.
    $__pimFailCat = Join-Path $PSScriptRoot 'PIM-FailureCatalog.ps1'
    if ((Test-Path -LiteralPath $__pimFailCat) -and -not (Get-Command Get-PimFailureClassification -ErrorAction SilentlyContinue)) { . $__pimFailCat }
    # PIM 100.70 / framework 8.14: the name a mail SHOWS (Invardia's cached name, else the configured one) -- display only.
    $__pimEnvName = Join-Path $PSScriptRoot 'PIM-EnvironmentName.ps1'
    if ((Test-Path -LiteralPath $__pimEnvName) -and -not (Get-Command Get-PimEnvironmentDisplayName -ErrorAction SilentlyContinue)) { . $__pimEnvName }
}

# --- EMAIL CONTROLS authority (the GUI-state == actual-behavior fix) -----------
# The Manager persists the kill switch / redirect-all / allowlist to SQL pim.Settings
# under 'EmailControls' and mirrors them to $global:PIM_Mail* so its OWN process honours
# them live. But a COLD-booted scheduled job (daily-summary / tier-report / escalations)
# or a one-shot engine run never ran that mirror, so the kill switch would NOT stop the
# send -- the exact "kill switch that doesn't actually stop sends" gap. The two helpers
# below make the SEND PATH itself authoritative against the persisted store, so EVERY
# process honours the GUI-saved controls. FAIL-SAFE throughout: a store-read failure
# NEVER clears an existing kill switch and never relaxes the allowlist/redirect.
function Set-PimEmailControlsGlobals {
    # PURE: apply an EmailControls record { killSwitch; redirectAllTo; allowlist[] } to the
    # $global:PIM_Mail* the send path reads. Accepts a hashtable, PSCustomObject, or a JSON
    # string (SQL keeps scalars as text). FAIL-SAFE: an ON kill switch is only ever turned
    # ON here, never OFF (a malformed/blank record can't silently re-enable sending); the
    # allowlist/redirect are only set from a well-formed record. Returns the applied shape.
    # -Authoritative: the record is the operator's SAVE (the Manager applies its own save through this) -- the kill switch
    # follows it both ways. Without it (a store hydrate) the kill switch is only ever ARMED here.
    # MAIL-2 (owner-approved 2026-10-09): a well-formed record whose redirectAllTo is present and BLANK clears the redirect
    # (it used to be set-only, so a cleared redirect stayed in force in a running process until a restart). A record
    # without the key, or a malformed one, leaves the redirect as it is.
    param([object]$EmailControls, [switch]$Authoritative)
    $rec = $EmailControls
    if ($rec -is [string]) { $s = "$rec".Trim(); if ($s) { try { $rec = $s | ConvertFrom-Json } catch { $rec = $null } } else { $rec = $null } }
    $get = {
        param($obj, $name)
        if ($null -eq $obj) { return $null }
        if ($obj -is [System.Collections.IDictionary]) { if ($obj.Contains($name)) { return $obj[$name] } ; return $null }
        $p = $obj.PSObject.Properties[$name]; if ($p) { return $p.Value } else { return $null }
    }
    $has = {
        param($obj, $name)
        if ($null -eq $obj) { return $false }
        if ($obj -is [System.Collections.IDictionary]) { return [bool]$obj.Contains($name) }
        return [bool]$obj.PSObject.Properties[$name]
    }
    $kill = & $get $rec 'killSwitch'
    # 100.40 (f) / framework 12.16: a row saved in the person-set form (marker defaultsModel) stores the kill switch only
    # when a person set it -- absent there = the PRODUCT default (off today). An older row without the key is unchanged.
    if ($null -eq $kill -and $null -ne $rec -and (Get-Command Test-PimSettingPersonSetRow -ErrorAction SilentlyContinue) -and (Test-PimSettingPersonSetRow -Stored $rec)) {
        try { $kill = (Get-PimSettingEffective -Name 'EmailControls' -Stored $rec)['killSwitch'] } catch { $kill = $null }
    }
    if ($null -ne $kill -and [bool]$kill){ $global:PIM_MailKillSwitch = $true }   # a hydrate only ever ARMS
    elseif ($Authoritative -and $null -ne $kill) { $global:PIM_MailKillSwitch = $false }   # the operator's save disarms
    $redir = & $get $rec 'redirectAllTo'
    if ($null -ne $redir -and "$redir".Trim()) { $global:PIM_MailRedirectAllTo = "$redir".Trim() }
    elseif ((& $has $rec 'redirectAllTo') -and -not "$redir".Trim()) { $global:PIM_MailRedirectAllTo = '' }
    $allow = & $get $rec 'allowlist'
    if ($null -ne $allow) { $global:PIM_MailAllowlist = @(@($allow) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
    return [pscustomobject]@{ killSwitch = [bool]$global:PIM_MailKillSwitch; redirectAllTo = "$($global:PIM_MailRedirectAllTo)"; allowlist = @($global:PIM_MailAllowlist) }
}
function Initialize-PimEmailControlsFromStore {
    # Make the send path authoritative against SQL pim.Settings: read 'EmailControls'
    # directly and apply it to the $global:PIM_Mail* globals BEFORE sending, so a cold
    # scheduled job / engine run honours a GUI-set kill switch / redirect / allowlist.
    # Hydrates ONCE per process by default (cheap; -Force re-reads). FAIL-SAFE: any read
    # failure leaves the current globals untouched -- it never clears an armed kill switch
    # and never opens the allowlist. No-op (returns $false) when no store is configured.
    param([switch]$Force)
    if ($script:PimEmailControlsHydrated -and -not $Force) { return $false }
    if (-not (Get-Command Import-PimSettingsFromStore -ErrorAction SilentlyContinue)) { return $false }
    $n = -1
    try { $n = Import-PimSettingsFromStore } catch { $n = -1 }   # applies EmailControls via Set-PimEmailControlsGlobals
    if ($n -ge 0) { $script:PimEmailControlsHydrated = $true; return $true }
    return $false   # store unreachable -> leave globals as-is (fail-safe), retry next send
}

function Get-PimPortalBaseUrl {
    <#
      §79.3 -- the PIM Manager's address for links in mail. Order: the 'ManagerUrl' setting (pim.Settings, hydrated into
      $global:PIM_NamingConventions; a hosted Manager records its own address there on its first request), else
      $global:PIM_ManagerUrl, else env PIM_MANAGER_URL. '' when unknown -- a mail is then sent without a link, never with a
      guessed one. Only https:// (or http://localhost for a local Manager) is accepted.
    #>
    $v = ''
    if ($global:PIM_NamingConventions -is [System.Collections.IDictionary] -and $global:PIM_NamingConventions.Contains('ManagerUrl')) { $v = "$($global:PIM_NamingConventions['ManagerUrl'])" }
    if (-not $v.Trim() -and "$($global:PIM_ManagerUrl)".Trim()) { $v = "$($global:PIM_ManagerUrl)" }
    if (-not $v.Trim() -and "$($env:PIM_MANAGER_URL)".Trim()) { $v = "$($env:PIM_MANAGER_URL)" }
    $v = $v.Trim().Trim('"').TrimEnd('/')
    if ($v -notmatch '^(?i)(https://[^\s/?#]+|http://(localhost|127\.0\.0\.1)(:\d+)?)$') { return '' }
    return $v
}

function Get-PimPortalLink {
    # §79.3 -- the deep link for one mail: base + '/?tab=<page>'. The page comes from the caller (Tokens.PortalTab, then
    # Tokens.AlertTab) or the mail type's own page. Returns @{ base; url; tab } (url '' when no base is known).
    param([string]$Type, [hashtable]$Tokens = @{})
    # A credential delivery goes to a sponsor / department owner who usually has no Manager access -- no link there.
    if ("$Type" -match '^(tap-delivery|ad-password-delivery)$') { return [pscustomobject]@{ base = ''; tab = ''; url = '' } }
    # RFA-MAIL-2 (owner 2026-11-25): an RFA mail carries its OWN button (the access portal for the requester, Access requests
    # for an owner) -- never the generic "Open in PIM Manager" (a consultant has no Manager access)
    if ("$Type" -eq 'rfa-notice') { return [pscustomobject]@{ base = ''; tab = ''; url = '' } }
    $base = Get-PimPortalBaseUrl
    $tab = ''
    foreach ($k in 'PortalTab', 'AlertTab') { if (-not $tab -and $Tokens -and $Tokens.ContainsKey($k) -and "$($Tokens[$k])".Trim() -match '^[a-z0-9-]+$') { $tab = "$($Tokens[$k])".Trim() } }
    if (-not $tab) {
        $tab = switch -Regex ("$Type") {
            '^access-review'   { 'accessreview'; break }
            '^approval'        { 'approvals'; break }
            '^(new-admin|offboarding|tap-delivery|ad-password)' { 'accounts'; break }
            '^discovery'       { 'discovery'; break }
            '^emergency'       { 'emergency'; break }
            '^tier-report'     { 'reports'; break }
            '^update-outcome'  { 'jobs'; break }
            default            { 'home' }
        }
    }
    # §79.8: Tokens.PortalQuery deep-links one record on that page (e.g. person=<upn> on the owner page). Each value is
    # URL-encoded; a malformed query is dropped rather than shipped, so a link never carries caller-built text raw.
    $q = ''
    if ($Tokens -and $Tokens.ContainsKey('PortalQuery') -and "$($Tokens['PortalQuery'])".Trim()) {
        $parts = foreach ($kv in ("$($Tokens['PortalQuery'])".Trim() -split '&')) {
            if ($kv -match '^([a-z][a-z0-9]{0,30})=(.{1,200})$') { '{0}={1}' -f $Matches[1], [uri]::EscapeDataString($Matches[2]) }
        }
        if (@($parts).Count) { $q = '&' + (@($parts) -join '&') }
    }
    [pscustomobject]@{ base = $base; tab = $tab; url = $(if ($base) { "$base/?tab=$tab$q" } else { '' }) }
}

function Get-PimNotifyTemplateDir {
    if ($global:PIM_MailTemplateDir) { return "$($global:PIM_MailTemplateDir)" }
    if ($PSScriptRoot) { return (Join-Path (Resolve-Path "$PSScriptRoot\..\..").Path 'templates\mail') }
    return $null
}
function Get-PimNotifyTemplate {
    # Path of the SHIPPED template for a type (the store's default), or $null. There is no
    # <type>.mailtemplate.custom.html any more -- customisation lives in the SQL template store.
    param([Parameter(Mandatory)][string]$Type)
    $dir = Get-PimNotifyTemplateDir; if (-not $dir) { return $null }
    $p = Join-Path $dir "$Type.mailtemplate.html"; if (Test-Path -LiteralPath $p) { return $p }
    return $null
}
function Get-PimNotifyTemplateText {
    # Resolve the EFFECTIVE template body for a type from the ONE template store
    # (SQL pim.Settings['MailTemplates'], PIM-MailTemplateStore.ps1), else the shipped file for a
    # type the store has not been seeded with yet. Returns @{ text; source } or $null.
    # REMOVED 2026-09-13 (operator: one template store in SQL): the MailTemplateOverrides layer and
    # the <type>.mailtemplate.custom.html file override are not read.
    param([Parameter(Mandatory)][string]$Type)
    if (Get-Command Get-PimMailTemplateEffective -ErrorAction SilentlyContinue) {
        $e = Get-PimMailTemplateEffective -Type $Type -TemplateDir (Get-PimNotifyTemplateDir)
        if ($e) { return @{ text = $e.text; source = $e.source } }
        return $null
    }
    $shipped = Get-PimNotifyTemplate -Type $Type
    if ($shipped) { return @{ text = (Get-Content -LiteralPath $shipped -Raw -Encoding UTF8); source = 'shipped' } }
    return $null
}
function ConvertTo-PimNotifyRendering {
    # PURE: template text + tokens -> @{ Subject; BodyHtml; BodyText }. Subject from a
    # leading <!-- subject: ... --> comment. Unknown {{tokens}} render empty (warned).
    param([Parameter(Mandatory)][string]$TemplateText, [Parameter(Mandatory)][hashtable]$Tokens)
    $subject = 'PIM Manager notification'
    if ($TemplateText -match '<!--\s*subject:\s*(.+?)\s*-->') { $subject = $Matches[1] }
    $render = {
        param([string]$text)
        foreach ($k in $Tokens.Keys) { $text = $text -replace ('\{\{' + [regex]::Escape($k) + '\}\}'), ([string]$Tokens[$k] -replace '\$', '$$$$') }
        $leftover = @([regex]::Matches($text, '\{\{(\w+)\}\}') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
        if ($leftover.Count -gt 0) { Write-Warning "  [Mail] unknown token(s): $($leftover -join ', ') -- rendered empty."; $text = [regex]::Replace($text, '\{\{\w+\}\}', '') }
        $text
    }
    $subject  = & $render $subject
    $bodyHtml = & $render $TemplateText
    $bodyText = $bodyHtml -replace '<!--.*?-->', ''
    $bodyText = $bodyText -replace '(?i)<br\s*/?>', "`r`n" -replace '(?i)</(p|div|li|h[1-6]|tr)>', "`r`n"
    $bodyText = $bodyText -replace '<[^>]+>', '' -replace '&nbsp;', ' ' -replace '&amp;', '&' -replace '&lt;', '<' -replace '&gt;', '>' -replace '&quot;', '"'
    $bodyText = (($bodyText -split "`r?`n" | ForEach-Object { $_.TrimEnd() }) -join "`r`n") -replace "(`r`n){3,}", "`r`n`r`n"
    @{ Subject = $subject; BodyHtml = $bodyHtml; BodyText = $bodyText.Trim() }
}
function Resolve-PimMailSendIdentity {
    <#
      WHICH principal sends the mail (PIM 65.11, operator decision 2026-09-13).
      Hosted (Container Apps / App Service expose IDENTITY_ENDPOINT or MSI_ENDPOINT) -> the host's
      MANAGED IDENTITY, even when an engine SPN is also configured: the scoped Exchange
      'Application Mail.Send' assignment is made for the tick job's managed identity, so sending as
      the SPN from a container would be refused. Not hosted -> the engine SPN (certificate).
      Neither -> 'ambient' (a dev session), named as such rather than guessed.
      Returns { kind = managed-identity|engine-spn|ambient; hosted; clientId; label }. Reads only
      the environment and the engine globals; no network.
    #>
    [CmdletBinding()] param()
    $hosted = [bool]("$($env:IDENTITY_ENDPOINT)".Trim() -or "$($env:MSI_ENDPOINT)".Trim())
    if ($hosted) {
        $miCid = if ("$($global:PIM_ManagedIdentityClientId)".Trim()) { "$($global:PIM_ManagedIdentityClientId)".Trim() }
                 elseif ("$($env:PIM_ManagedIdentityClientId)".Trim()) { "$($env:PIM_ManagedIdentityClientId)".Trim() } else { '' }
        $label = if ($miCid) { "managed identity (client id $miCid)" } else { 'managed identity (system-assigned)' }
        return [pscustomobject]@{ kind = 'managed-identity'; hosted = $true; clientId = $miCid; label = $label }
    }
    $cid = "$($global:PIM_ClientId)".Trim()
    if (-not $cid) { $cid = "$($env:PIM_ClientId)".Trim() }
    $thumb = "$($global:PIM_CertThumbprint)".Trim()
    if (-not $thumb) { $thumb = "$($env:PIM_CertThumbprint)".Trim() }
    if ($cid -and $thumb) {
        return [pscustomobject]@{ kind = 'engine-spn'; hosted = $false; clientId = $cid; label = "engine SPN $cid (certificate)" }
    }
    return [pscustomobject]@{ kind = 'ambient'; hosted = $false; clientId = $cid; label = 'ambient identity (no managed identity and no engine SPN certificate configured)' }
}

function Get-PimMailSendDenialMessage {
    <#
      PURE. Turn a sendMail refusal into a message that NAMES the identity and the fix, or return ''
      when the error is not an authorization refusal (a throttle or a bad address must not be
      reported as a missing grant). Mail.Send here is the SCOPED Exchange RBAC assignment, never a
      tenant-wide Graph consent -- the remedy says so, so nobody "fixes" it by granting the wide one.
    #>
    # -ObjectId / -TenantId (2026-11-09, owner at internal after the identity move: the message named a placeholder and an
    # internal path): the REAL object id of the identity that was refused (the one it SIGNS IN AS) and the tenant -- the fix
    # is then the PUBLISHED two-line command (Get-PimSupportScriptCommand) with those values filled in.
    [CmdletBinding()] param([object]$Identity, [string]$Sender, [string]$ErrorText, [string]$ObservedAppId = '', [string]$ObjectId = '', [string]$TenantId = '')
    $e = "$ErrorText"
    if ($e -notmatch '(?i)ErrorAccessDenied|Authorization_RequestDenied|AccessDenied|Access is denied|\b403\b|Forbidden|MailboxNotEnabledForRESTAPI') { return '' }
    $who = if ($Identity -and "$($Identity.label)".Trim()) { "$($Identity.label)" } else { 'the current identity' }
    if ("$ObservedAppId".Trim()) { $who = "$who, token appId $ObservedAppId" }
    $box = "$Sender".Trim(); $local = ($box -split '@')[0]; $dom = if ($box -match '@') { ($box -split '@')[1] } else { '' }
    $tid = if ("$TenantId".Trim()) { "$TenantId".Trim() } else { '<tenant id>' }
    $oid = if ("$ObjectId".Trim()) { "$ObjectId".Trim() } else { '<object id of this identity>' }
    $run = switch ("$($Identity.kind)") {
        'managed-identity' { ".\Initialize-PimMailSender.ps1 -TenantId $tid -ManagedIdentityObjectId $oid" + $(if ($local) { " -MailboxName $local" } else { '' }) + $(if ($dom) { " -MailDomain $dom" } else { '' }) }
        'engine-spn'       { ".\Initialize-PimMailSender.ps1 -TenantId $tid -EngineAppId $(if ("$($Identity.clientId)".Trim()) { "$($Identity.clientId)".Trim() } else { '<engine app id>' })" + $(if ($local) { " -MailboxName $local" } else { '' }) + $(if ($dom) { " -MailDomain $dom" } else { '' }) }
        default            { '' }
    }
    $fix = if ($run -and (Get-Command Get-PimSupportScriptCommand -ErrorAction SilentlyContinue)) {
        "Fix (an Exchange or Global Administrator, browser sign-in) -- gives this identity the send right scoped to '$Sender' only: " + ((Get-PimSupportScriptCommand -Script 'Initialize-PimMailSender' -Run @($run)) -join ' ; ')
    } elseif ($run) { "Fix (an Exchange or Global Administrator): download Initialize-PimMailSender.ps1 from Invardia and run: $run" }
    else { 'Configure the engine identity (managed identity when hosted, engine SPN certificate otherwise) and give it the scoped Exchange assignment.' }
    # The raw error's first line only when it is not PIM's own generic Graph hint (that hint named a tenant-wide Mail.Send,
    # which contradicts this message -- PIM-AuthDiagnostics no longer hints on /sendMail, this is the second guard).
    $first = (($e -split "`n")[0]) -replace "(?i)\s*The engine app \(SPN\) is missing the Graph application role\(s\):.*$", ''
    return ("mail send DENIED as {0}: this identity has no Exchange 'Application Mail.Send' assignment for the sender mailbox '{1}' (sending is granted per mailbox by Exchange RBAC for Applications -- do NOT grant tenant-wide Graph Mail.Send). {2} Error: {3}" -f $who, $Sender, $fix, $first)
}

function Test-PimMailHasInstallKey {
    <#
      MAIL-ENV: does this install HAVE an Invardia install key it may USE? The product's own resolver
      (Resolve-PimInvardiaInstallKey: the key in pim.Settings, never an environment value, '' for a
      Community install whose user said no) when this process loaded it; else the same rule inline. -GetSetting may be $null
      (no store): then the answer is no. Never throws. The key itself never leaves this function.
    #>
    param([AllowNull()][scriptblock]$GetSetting = $null)
    try {
        if (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue) { return [bool]"$(Resolve-PimInvardiaInstallKey -GetSetting $GetSetting)".Trim() }
        if (-not $GetSetting) { return $false }
        $c = $null; try { $c = & $GetSetting 'InvardiaConnect'; if ($c -is [string] -and $c.Trim().StartsWith('{')) { $c = $c | ConvertFrom-Json } } catch { $c = $null }
        if ($c -and $c -isnot [string] -and $c.PSObject.Properties['connect'] -and $c.connect -eq $false) { return $false }
        $k = ''; try { $k = "$(& $GetSetting 'InvardiaInstallKey')".Trim() } catch { $k = '' }
        return [bool]($k -match '^inv-[A-Za-z0-9_-]{20,100}$')
    } catch { return $false }
}

function Get-PimMailTenantNameKnown {
    <# MAIL-ENV: the tenant display name this process knows -- $global:PIM_TenantName, else the engine's tenant cache 'tenant-org'
       (Graph organization, written by the tenant-cache job). '' when neither. Never throws. #>
    $tn = "$($global:PIM_TenantName)".Trim()
    if ($tn) { return $tn }
    try {
        if (Get-Command Get-PimTenantCacheEntry -ErrorAction SilentlyContinue) {
            $o = Get-PimTenantCacheEntry -Kind 'tenant-org' -WarningAction SilentlyContinue
            if ($o) { foreach ($p in 'tenantName', 'displayName') { if ($o.PSObject.Properties[$p] -and "$($o.$p)".Trim()) { return "$($o.$p)".Trim() } } }
        }
    } catch { }
    return ''
}

function Get-PimMailEnvironmentInfo {
    <#
      MAIL-1 + MAIL-ENV (framework 12.11a, owner 2026-11-12 "owner mails name environments" -- "[PROD]" alone did not say
      which of ~15 installs sent a mail): what names THIS environment in a mail --
      @{ name; displayName; tag; tenantName; tenantId; version; portal; source }.
        displayName (= name)  Resolve-PimMailEnvironmentName: $global:PIM_EnvironmentName, else Invardia's cached displayName
                              (pim.Settings 'InvardiaEnvironment', written by the uplink job with the install key -- the last
                              good value is kept when Invardia is unreachable) ONLY when the install has a key, else the
                              configured 'EnvironmentName', else the tenant name, else "tenant <id>" -- never empty.
        tag                   the configured 'EnvironmentName' ("PROD") when the display name is something else.
      NO network call here: with no install key nothing Invardia sent is used and nothing is asked. Re-read at most every
      10 minutes per process (a long-running Manager sees a rename); never throws (a mail is never blocked).
    #>
    param([string]$PortalBase = '')
    $fresh = $false
    if ($script:PimMailEnvInfo) {
        $fresh = $true
        try { if ($script:PimMailEnvInfoAt -and ([datetime]::UtcNow - $script:PimMailEnvInfoAt).TotalMinutes -ge 10) { $fresh = $false } } catch { }
    }
    if (-not $fresh) {
        $inv = $null; $cfg = $null; $getS = $null
        if ((Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
            try {
                $cs = Get-PimSqlSettingsConnectionString
                if ($cs) {
                    # a PLAIN scriptblock (Test-PimHybridWorker L19): it reads $cs through dynamic scope; a closure could not see Get-PimSqlSetting
                    $getS = { param($n) Get-PimSqlSetting -ConnectionString $cs -Name $n }
                    try { $inv = & $getS 'InvardiaEnvironment' } catch { $inv = $null }
                    try { $cfg = & $getS 'EnvironmentName' } catch { $cfg = $null }
                }
            } catch { $getS = $null }
        }
        $hasKey = Test-PimMailHasInstallKey -GetSetting $getS
        $tn = Get-PimMailTenantNameKnown; $tid = "$($global:PIM_TenantId)".Trim()
        $ver = ''
        try { $vf = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'VERSION'; if (Test-Path -LiteralPath $vf) { $ver = "$(Get-Content -Raw -LiteralPath $vf)".Trim() } } catch { }
        $res = $null
        if (Get-Command Resolve-PimMailEnvironmentName -ErrorAction SilentlyContinue) {
            try { $res = Resolve-PimMailEnvironmentName -Override "$($global:PIM_EnvironmentName)" -Invardia $inv -HasInstallKey $hasKey -Configured $cfg -TenantName $tn -TenantId $tid } catch { $res = $null }
        }
        if (-not $res) {
            # PIM-EnvironmentName.ps1 not loaded: the old order -- the environment NAME first, a tenant id only as the last
            # resort and then SAID to be one (owner 2026-10-13) -- and never empty
            $n = "$($global:PIM_EnvironmentName)".Trim(); if (-not $n -and $cfg -is [string]) { $n = $cfg.Trim() }
            $res = @{ displayName = $(if ($n) { $n } elseif ($tn) { $tn } elseif ($tid) { "tenant $tid" } else { 'Unnamed environment' }); tag = ''; tenantName = $tn; tenantId = $tid; source = 'fallback' }
        }
        $script:PimMailEnvInfo = @{ name = "$($res.displayName)"; displayName = "$($res.displayName)"; tag = "$($res.tag)"; tenantName = "$($res.tenantName)"; tenantId = "$($res.tenantId)"; version = $ver; source = "$($res.source)" }
        $script:PimMailEnvInfoAt = [datetime]::UtcNow
    }
    $i = @{} + $script:PimMailEnvInfo
    if (-not "$($i['displayName'])".Trim()) { $i['displayName'] = "$($i['name'])" }
    if (-not $i.ContainsKey('tag')) { $i['tag'] = '' }
    $i['portal'] = "$PortalBase".Trim()
    return $i
}

function Save-PimMailSendProof {
    <#
      MAIL CHECK (owner 2026-10-08: "test exactly what is needed"): record THIS identity's last REAL send result, so Get
      Started > Mail sender and the Home banner can say per sending identity "proven" / "failed" / "not proven yet" instead
      of guessing that its scoped send right works. pim.Settings 'MailSendProof' = { engine: {...}; manager: {...} }, each
      @{ ok; at; reason; mode; sender }. The role is the Manager when this process is the Manager (Set-PimManagerSetting is
      loaded), else the engine; $global:PIM_MailProofRole overrides. Written at most every 15 minutes per process unless the
      result or the settings change. NEVER throws: a proof that cannot be written must not fail the mail.
      TEST seam: $global:PIM_MailProofWriter = param($Role, $Record).
    #>
    param([bool]$Ok, [string]$Reason = '', [string]$Mode = '', [string]$Sender = '')
    try {
        $role = if ("$($global:PIM_MailProofRole)".Trim()) { "$($global:PIM_MailProofRole)".Trim() } elseif (Get-Command Set-PimManagerSetting -ErrorAction SilentlyContinue) { 'manager' } else { 'engine' }
        $one = "$Reason" -replace "[\r\n]+", ' '; if ($one.Length -gt 300) { $one = $one.Substring(0, 300) }
        $rec = [ordered]@{ ok = $Ok; at = (Get-Date).ToUniversalTime().ToString('o'); reason = $one; mode = "$Mode"; sender = "$Sender".Trim() }
        $key = "$role|$Ok|$Mode|$("$Sender".Trim().ToLowerInvariant())"
        if ($script:PimMailProofLast -and $script:PimMailProofLast.key -eq $key -and ((Get-Date) - $script:PimMailProofLast.at).TotalMinutes -lt 15) { return }
        $script:PimMailProofLast = @{ key = $key; at = (Get-Date) }
        if ($global:PIM_MailProofWriter -is [scriptblock]) { & $global:PIM_MailProofWriter $role $rec | Out-Null; return }
        $merge = { param($cur) $o = [ordered]@{}; if ($cur) { foreach ($p in @($cur.PSObject.Properties)) { if ($p.Name -in 'engine', 'manager') { $o[$p.Name] = $p.Value } } }; $o[$role] = $rec; $o }
        if (Get-Command Set-PimManagerSetting -ErrorAction SilentlyContinue) {
            $cur = $null; try { $cur = Get-PimManagerSetting -Name 'MailSendProof' } catch { $script:PimMailProofLast = $null; throw }   # not read = not written: the other side's proof is kept
            if ($cur -is [string]) { try { $cur = $cur | ConvertFrom-Json } catch { $cur = $null } }
            Set-PimManagerSetting -Name 'MailSendProof' -Value (& $merge $cur)
            return
        }
        if ((Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) -and (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) {
            $cs = Get-PimSqlSettingsConnectionString
            if (-not $cs) { return }
            $cur = $null; try { $cur = Get-PimSqlSetting -ConnectionString $cs -Name 'MailSendProof' } catch { $script:PimMailProofLast = $null; throw }
            if ($cur -is [string]) { try { $cur = $cur | ConvertFrom-Json } catch { $cur = $null } }
            Set-PimSqlSetting -ConnectionString $cs -Name 'MailSendProof' -Value (& $merge $cur)
        }
    } catch { Write-Verbose "  [Mail] the send proof could not be recorded: $($_.Exception.Message)" }
}

# =====================================================================================================================
# MAIL-STEP-PROOF (owner 2026-10-09: "i have run 3 cmdlet, and test mail works - but it still shows eros"). "Send test mail"
# proves BOTH sending identities: the Manager sends its own test at once, and queues ONE engine test send in pim.Settings
# 'MailEngineTest'. The engine job (ca-pim-tick, Start-PimScheduler -Once) sends it at the start of its next run as ITS OWN
# identity through Send-PimNotifyMail -- so the proof is recorded exactly as a real engine send records it (MailSendProof
# .engine: ok, or FAILED with the reason, e.g. 403 ErrorAccessDenied).
#   record: @{ id; status = queued | sending | sent | failed; to; by; sender; mode; queuedUtc; claimedUtc; at; reason }
# =====================================================================================================================
function New-PimMailEngineTestRequest {
    # PURE. The record the Manager writes when Send test mail is pressed.
    param([Parameter(Mandatory)][string]$To, [string]$By = '', [string]$Mode = 'sharedMailbox', [string]$Sender = '', [datetime]$NowUtc = [datetime]::UtcNow)
    return [ordered]@{ id = [guid]::NewGuid().ToString(); status = 'queued'; to = "$To".Trim(); by = "$By".Trim(); sender = "$Sender".Trim(); mode = "$Mode".Trim()
                       queuedUtc = $NowUtc.ToUniversalTime().ToString('o'); claimedUtc = ''; at = ''; reason = '' }
}

function Get-PimMailEngineTestAction {
    <#
      PURE. Should THIS engine run send the queued engine test mail? Returns @{ act; reason }.
        queued                                  -> act
        sending, claimed more than 15 min ago   -> act again (the run that claimed it died)
        older than -MaxAgeHours (24)            -> no (a stale request is never sent days later)
        no / invalid recipient, sent, failed    -> no
    #>
    param([AllowNull()]$Request, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeHours = 24)
    $g = { param($n) if ($null -eq $Request) { $null } elseif ($Request -is [System.Collections.IDictionary]) { $Request[$n] } elseif ($Request.PSObject.Properties[$n]) { $Request.$n } else { $null } }
    if ($null -eq $Request) { return @{ act = $false; reason = 'no engine test mail is queued' } }
    $st = "$(& $g 'status')".Trim().ToLowerInvariant()
    $to = "$(& $g 'to')".Trim()
    $parse = { param($s) $d = [datetime]::MinValue; $sty = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
               if ("$s".Trim() -and [datetime]::TryParse("$s", [Globalization.CultureInfo]::InvariantCulture, $sty, [ref]$d)) { $d.ToUniversalTime() } else { $null } }
    $now = $NowUtc.ToUniversalTime()
    if ($st -notin @('queued', 'sending')) { return @{ act = $false; reason = "the engine test mail is already $(if ($st) { $st } else { 'handled' })" } }
    if ($to -notmatch '^[^@\s;,<>]+@[^@\s;,<>]+\.[^@\s;,<>]+$') { return @{ act = $false; reason = 'the queued engine test mail has no valid recipient' } }
    $q = & $parse (& $g 'queuedUtc')
    if (-not $q -or ($now - $q).TotalHours -gt $MaxAgeHours) { return @{ act = $false; reason = "the queued engine test mail is older than $MaxAgeHours h -- not sent (press Send test mail again)" } }
    if ($st -eq 'sending') {
        $c = & $parse (& $g 'claimedUtc')
        if ($c -and ($now - $c).TotalMinutes -lt 15) { return @{ act = $false; reason = 'another engine run is sending the test mail' } }
    }
    return @{ act = $true; reason = 'an engine test mail is queued' }
}

function Invoke-PimMailEngineTest {
    <#
      The ENGINE side (called by Start-PimScheduler -Once before the tick, main instance only). Sends the queued engine test
      mail as this process's identity (the engine job's) and records the result on the request; the send proof itself is
      recorded by Send-PimNotifyMail (role engine), unthrottled for this one send. Returns @{ ran; sent; detail }. NEVER throws.
      -Reader / -Writer: test seams (param($Name) / param($Name, $Value)); default Get-PimSetting / Set-PimSetting.
    #>
    param([datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Reader, [scriptblock]$Writer, [switch]$WhatIf)
    try {
        if (-not $Reader) { if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { $Reader = { param($n) Get-PimSetting -Name $n } } else { return @{ ran = $false; sent = $false; detail = 'no settings store in this process' } } }
        if (-not $Writer) { if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) { $Writer = { param($n, $v) Set-PimSetting -Name $n -Value $v | Out-Null } } else { return @{ ran = $false; sent = $false; detail = 'no settings store in this process' } } }
        $req = & $Reader 'MailEngineTest'
        if ($req -is [string]) { try { $req = $req | ConvertFrom-Json } catch { $req = $null } }
        $plan = Get-PimMailEngineTestAction -Request $req -NowUtc $NowUtc
        if (-not $plan.act) { return @{ ran = $false; sent = $false; detail = $plan.reason } }
        if ($WhatIf) { return @{ ran = $false; sent = $false; detail = 'whatif -- the queued engine test mail would be sent' } }
        $rec = [ordered]@{}
        if ($req -is [System.Collections.IDictionary]) { foreach ($k in @($req.Keys)) { $rec["$k"] = $req[$k] } }
        else { foreach ($p in @($req.PSObject.Properties)) { $rec[$p.Name] = $p.Value } }
        $rec['status'] = 'sending'; $rec['claimedUtc'] = $NowUtc.ToUniversalTime().ToString('o')
        & $Writer 'MailEngineTest' $rec
        # ONE-SENDER-1 A1 (Invardia 2026-11-26): a test queued for a PENDING SMTP From (the request's fromPending, still the
        # pending one now) is sent AS that From; only its pass makes it the relay's From (Complete-PimSmtpFromPending below)
        $pendFrom = "$(if ($rec.Contains('fromPending')) { $rec['fromPending'] })".Trim(); $pendRec = $null; $pendUnsettled = ''
        if ($pendFrom -and (Get-Command ConvertTo-PimSmtpFromPending -ErrorAction SilentlyContinue)) {
            $pendRec = $null; try { $pendRec = ConvertTo-PimSmtpFromPending -Value (& $Reader (Get-PimSmtpFromPendingSettingName)) } catch { $pendRec = $null }
            if ($null -eq $pendRec -or $pendRec.from -ine $pendFrom) { $pendFrom = ''; $pendRec = $null }
        } else { $pendFrom = '' }
        $prevRole = $global:PIM_MailProofRole
        $prevOv = $global:PIM_SmtpFromOverride
        $global:PIM_MailProofRole = 'engine'
        if ($pendFrom) { $global:PIM_SmtpFromOverride = $pendFrom }
        $script:PimMailProofLast = $null   # this one send is always recorded (never throttled away)
        $r = $null
        try {
            $r = Send-PimNotifyMail -Type 'alert-notice' -Recipient "$($rec['to'])" -Tokens @{
                AlertTitle = 'PIM Manager engine test mail'; AlertEvent = 'mail-test'; AlertTab = 'getstarted'
                AlertDetail = 'This test mail was sent by the PIM engine job as its own identity, because Send test mail was pressed in Get Started / Settings > Mail & alerting. It proves that the engine can send TAP codes, reminders and alerts.'
                AlertHeadline = 'Mail from the PIM engine works.'; AlertAction = 'Nothing to do -- this was a test.'
                # PIM 100.105: who acts / status / problem / what to do (a test: the product works, nobody has to act)
                AlertWho = 'Customer'; AlertStatus = 'Information'; AlertProblem = 'This is a test mail: the PIM Manager engine can send mail'; AlertTodo = 'Nothing to do, this was a test'
                WhenUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
        } catch {
            $r = @{ sent = $false; reason = "$($_.Exception.Message)" }
            # FIXED 2026-11-26 (3.1.71 review K3): a send that THREW while testing a pending SMTP From carried no sentAs / from,
            # so Complete-PimSmtpFromPending recorded no lastTest and the UI showed "pending" with no reason. When the mode is
            # smtp and this send went out with the pending From as its override, the failure is recorded AS that From's test
            # (sentAs 'smtp', from = the pending From) -- with $ok false it records lastTest { ok = false; reason } and
            # settles nothing as good.
            $ctMode = ''; try { if (Get-Command Get-PimMailMode -ErrorAction SilentlyContinue) { $ctMode = "$(Get-PimMailMode)" } } catch { $ctMode = '' }
            if ($pendFrom -and $ctMode -ieq 'smtp' -and "$($global:PIM_SmtpFromOverride)".Trim() -ieq $pendFrom) { $r['sentAs'] = 'smtp'; $r['from'] = $pendFrom }
        }
        finally { $global:PIM_MailProofRole = $prevRole; $global:PIM_SmtpFromOverride = $prevOv }
        $ok = ("$($r.sent)" -match '(?i)^true$')
        $one = "$($r.reason)" -replace "[\r\n]+", ' '; if ($one.Length -gt 300) { $one = $one.Substring(0, 300) }
        $rec['status'] = $(if ($ok) { 'sent' } else { 'failed' }); $rec['at'] = (Get-Date).ToUniversalTime().ToString('o'); $rec['reason'] = $(if ($ok) { '' } else { $one })
        # R6-07 (review round 1): under redirect-all the mail goes to the redirect address -- the proof and the answer name WHO got it
        $sentTo = "$($rec['to'])"; if ($r -and "$($r.recipient)".Trim()) { $sentTo = "$($r.recipient)".Trim() }
        if ($sentTo -ne "$($rec['to'])") { $rec['redirectedTo'] = $sentTo }
        try { & $Writer 'MailEngineTest' $rec } catch { Write-Warning "  [Mail] the engine test mail result could not be recorded: $($_.Exception.Message)" }
        if ($pendFrom) {
            # ONE-SENDER-1 A1: pass -> the pending From becomes the From (then the proof below is taken against it); failure ->
            # the current From stays and is NOT marked failed (the proof is skipped: it was not the From mail goes out as)
            try {
                $relRaw = $null; try { $relRaw = & $Reader 'SmtpRelay' } catch { $relRaw = $null }
                $msRaw = ''; try { $msRaw = "$(& $Reader 'MailSender')" } catch { $msRaw = '' }
                # 3.1.71 I4 (3.1.70 re-review B7): settled ONLY by a send that went out over the SMTP relay as the pending From
                # (the send path's sentAs + from); a test that went out over Graph (mode switched after it was queued) leaves it pending
                $cp = Complete-PimSmtpFromPending -Pending $pendRec -Relay $relRaw -MailSender $msRaw -Ok $ok -Reason $one -TestedFrom $pendFrom `
                        -SentAs "$(if ($r) { $r.sentAs })" -SentFrom "$(if ($r) { $r.from })" -NowUtc $NowUtc
                if ($cp.promote) {
                    & $Writer 'SmtpRelay' $cp.relay
                    if ("$($cp.mailSender)".Trim()) { & $Writer 'MailSender' "$($cp.mailSender)"; $global:PIM_MailSender = "$($cp.mailSender)" }
                    $global:PIM_SmtpRelay = $cp.relay
                }
                if ($null -ne $cp.pending) { & $Writer (Get-PimSmtpFromPendingSettingName) $cp.pending }
                Write-Host "  [Mail] $($cp.line)" -ForegroundColor $(if ($cp.promote) { 'Green' } else { 'Yellow' })
                if (-not $cp.settled) { $pendUnsettled = "$($cp.line)" }
            } catch { Write-Warning "  [Mail] the pending From could not be settled: $($_.Exception.Message) -- the relay keeps its current From" }
            if (-not $ok) { return @{ ran = $true; sent = $false; detail = "engine test mail as the NEW From $pendFrom NOT sent: $one -- mail keeps going out as the current From" } }
        }
        # SECURE-WEB-1 (3.1.26): the web app no longer sends a test mail of its own, so THIS send is the test-mail proof the
        # Get Started step reads (pim.Settings 'MailLastTest', against the settings it was sent with) -- and, for an SMTP relay
        # with a sign-in, the engine reads the relay password from Key Vault as ITS identity (the web reads no secret) and
        # records only whether it could (pim.Settings 'MailSmtpPasswordCheck'; the value is never kept).
        try { Save-PimMailEngineTestProof -Ok $ok -Reason $(if ($ok) { '' } else { $one }) -To $sentTo -Reader $Reader -Writer $Writer -NowUtc $NowUtc } catch { Write-Warning "  [Mail] the test-mail proof could not be recorded: $($_.Exception.Message)" }
        return @{ ran = $true; sent = $ok; detail = $(if ($ok) { "engine test mail sent to $sentTo$(if ($sentTo -ne "$($rec['to'])") { " (redirected from $($rec['to']))" })$(if ($pendUnsettled) { " -- $pendUnsettled" })" } else { "engine test mail NOT sent: $one" }) }
    } catch {
        return @{ ran = $false; sent = $false; detail = "the engine test mail failed: $($_.Exception.Message)" }
    }
}

function Save-PimMailEngineTestProof {
    <#
      SECURE-WEB-1 (3.1.26). After the engine's test mail: record the proof the Get Started step reads -- pim.Settings
      'MailLastTest' @{ ok; fingerprint; mode; at; reason; to; by = 'engine' } against the CURRENT settings
      (Get-PimMailTestFingerprint) -- and, for an SMTP relay with a user name, 'MailSmtpPasswordCheck' @{ readable; reason;
      vaultName; secretName; at }: whether THIS process (the engine identity) can read the relay password. The value is
      discarded at once and never written anywhere. -Reader / -Writer as Invoke-PimMailEngineTest. Never throws.
    #>
    param([bool]$Ok, [string]$Reason = '', [string]$To = '', [scriptblock]$Reader, [scriptblock]$Writer, [datetime]$NowUtc = [datetime]::UtcNow,
          # test seam: param($Config) -> the password ('' = none); default Get-PimSmtpRelayPassword
          [scriptblock]$PasswordReader)
    try {
        if (-not $Reader -or -not $Writer) { return }
        if (-not (Get-Command Get-PimMailTestFingerprint -ErrorAction SilentlyContinue)) { return }
        $val = { param($n) $v = $null; try { $v = & $Reader $n } catch { $v = $null }; if ($v -is [string]) { $t = "$v".Trim(); if ($t.StartsWith('{')) { try { $v = $t | ConvertFrom-Json } catch { } } else { $v = $t.Trim('"') } }; $v }
        $mode = ConvertTo-PimMailMode -Value (& $val 'MailMode'); $sender = "$(& $val 'MailSender')".Trim()
        if (-not $mode) { $mode = 'sharedMailbox' }   # the same default Get-PimMailSetupState reads the proof with
        $relay = ConvertTo-PimSmtpRelayConfig -Value (& $val 'SmtpRelay')
        $fp = Get-PimMailTestFingerprint -Mode $mode -Sender $sender -Smtp $relay.config
        $at = $NowUtc.ToUniversalTime().ToString('o')
        & $Writer 'MailLastTest' ([ordered]@{ ok = [bool]$Ok; fingerprint = $fp; mode = $mode; at = $at; reason = "$Reason"; to = "$To"; by = 'engine' })
        if ($mode -eq 'smtp' -and $relay.ok -and "$($relay.config.username)".Trim()) {
            $pc = [ordered]@{ readable = $false; reason = ''; vaultName = "$($relay.config.vaultName)"; secretName = "$($relay.config.secretName)"; at = $at }
            try {
                $__smtpSecret = if ($PasswordReader) { "$(& $PasswordReader $relay.config)" } else { "$(Get-PimSmtpRelayPassword -Config $relay.config)" }
                $pc.readable = [bool]$__smtpSecret; if (-not $__smtpSecret) { $pc.reason = 'the secret is empty' }
                $__smtpSecret = $null
            } catch { $pc.reason = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
            & $Writer 'MailSmtpPasswordCheck' $pc
        }
    } catch { Write-Warning "  [Mail] the engine test-mail proof was not recorded: $($_.Exception.Message)" }
}

function Get-PimNotifyCredentialMailTypes {
    # The mail kinds that carry a credential (a TAP, a first password). They are only ever sent by the engine itself, never
    # handed through a queue (a queue entry is stored and audited -- a credential must never be).
    @('tap-delivery', 'ad-password-delivery')
}

function ConvertTo-PimNotifyMailWay {
    <#
      PURE. ADMIN-TAKEOVER-1: the 'route' of a queued mail -> how THIS mail goes, or $null for the ordinary way. Only the two warnings
      about where mail goes have one: each goes to the person's own address, never to "all mail to one address". 'before' = the setting
      from before the change (mode, sender, mail server, allow list); without it the mail goes by today's setting.
      Returns @{ before; mode; sender; relay; allowlist }.
    #>
    param([Parameter(Mandatory)][string]$MailType, [string]$Event = '', [AllowNull()][object]$Route = $null)
    if ($null -eq $Route) { return $null }
    if ($MailType -ne 'mail-receiver-change' -and -not ($MailType -eq 'alert-notice' -and $Event -eq 'mail-route-change')) { return $null }
    $f = { param($o, $n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$n] } elseif ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    $was = & $f $Route 'before'
    if ($null -eq $was) { return @{ before = $false; mode = ''; sender = ''; relay = $null; allowlist = @() } }
    return @{ before = $true; mode = "$(& $f $was 'mode')"; sender = "$(& $f $was 'sender')".Trim(); relay = (& $f $was 'relay')
              allowlist = @(@(& $f $was 'allowlist') | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
}

function New-PimNotifyMailAction {
    <#
      PURE. SECURE-WEB-1 (3.1.26): the payload of ONE queued notify request the web app hands to the engine (pim.ChangeQueue,
      Kind Action, type 'notify-mail'; the engine sends it through Invoke-PimQueueNotifyMail, PIM-QueueActions.ps1):
      @{ type = 'notify-mail'; mailType; tokens; recipients; attachments; event; raisedBy; raisedUtc }. -Attachments
      @{ name; contentType; bytes } travel as base64. Throws on a credential mail kind or no recipient (nothing is queued).
    #>
    param([Parameter(Mandatory)][string]$MailType, [hashtable]$Tokens = @{}, [string[]]$Recipients = @(), [object[]]$Attachments = @(),
          [string]$Event = '', [string]$RaisedBy = '', [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][object]$Route = $null)
    if ((Get-PimNotifyCredentialMailTypes) -contains "$MailType") { throw "a '$MailType' mail carries a credential and is sent only by the engine itself -- it is never queued" }
    $to = @(@($Recipients) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $to.Count) { throw 'no recipient -- nothing to queue' }
    $tk = [ordered]@{}; if ($Tokens) { foreach ($k in @($Tokens.Keys)) { $tk["$k"] = $Tokens[$k] } }
    $att = @(@($Attachments) | Where-Object { $_ } | ForEach-Object {
        $b = $null; if ($_ -is [System.Collections.IDictionary]) { $b = $_['bytes'] } elseif ($_.PSObject.Properties['bytes']) { $b = $_.bytes }
        @{ name = "$($_.name)"; contentType = "$($_.contentType)"; base64 = $(if ($b) { [Convert]::ToBase64String([byte[]]$b) } else { '' }) } })
    $act = [ordered]@{ type = 'notify-mail'; mailType = "$MailType"; tokens = $tk; recipients = $to; attachments = $att
                       event = "$Event"; raisedBy = "$RaisedBy"; raisedUtc = $NowUtc.ToUniversalTime().ToString('o') }
    if ($null -ne $Route) { $act['route'] = $Route }   # ConvertTo-PimNotifyMailWay
    return $act
}

function Save-PimMailNotSentReport {
    <#
      DATA-PIM-011: a mail that was NOT sent because the mail settings could not be read must reach Invardia, never only a log
      line. ONE warning per mail type and UTC day through the register-once run report (Register-PimTrustStaleReport,
      PIM-JobLanes.ps1; the uplink job sends it) -- never a mail, never a recipient, only the mail's type name.
      The database is usually the thing that is away, so the entry waits in this process ($global:PIM_MailUnsentPending) and is
      tried again on the next unsent mail, on the next good settings read (Import-PimSettingsFromStore) and at the end of a tick.
      NEVER throws. -Type '' = only try what waits. Returns @{ registered; pending; reason }. Seams: -GetSetting / -SetSetting.
    #>
    param([string]$Type = '', [string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $res = [ordered]@{ registered = 0; pending = 0; reason = '' }
    try {
        if (-not ($global:PIM_MailUnsentPending -is [hashtable])) { $global:PIM_MailUnsentPending = @{} }
        if ("$Type".Trim()) {
            $day = $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            $global:PIM_MailUnsentPending["$("$Type".Trim().ToLowerInvariant())|$day"] = $true
        }
        if ($global:PIM_MailUnsentPending.Count) {
            if (-not (Get-Command Register-PimTrustStaleReport -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-JobLanes.ps1') }
            $seam = @{}
            if ($GetSetting) { $seam = @{ GetSetting = $GetSetting; SetSetting = $SetSetting } }
            elseif ("$ConnectionString".Trim() -or -not (Get-Command Get-PimSchedulerLeaseStoreCs -ErrorAction SilentlyContinue)) {
                $csM = $(if ("$ConnectionString".Trim()) { $ConnectionString } else { "$(Get-PimSqlSettingsConnectionString)" })
                if (-not "$csM".Trim()) { throw 'no database connection' }
                $seam = @{ GetSetting = { param($n) Get-PimSqlSettingRaw -ConnectionString $csM -Name $n }; SetSetting = { param($n, $v) Set-PimSqlSetting -ConnectionString $csM -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } }
            }
            foreach ($k in @($global:PIM_MailUnsentPending.Keys | Sort-Object)) {
                $mt, $since = "$k" -split '\|', 2
                $r = Register-PimTrustStaleReport -Job 'pim-uplink' -Part "mail.$mt" -Code 'MAIL-SETTINGS-UNREAD' -SinceUtc $since -NowUtc $NowUtc @seam
                if (-not $r.registered -and "$($r.reason)" -ne 'already registered') { $res.reason = "$($r.reason)"; break }   # the store is away: keep all, try later
                if ($r.registered) { $res.registered++ }
                $global:PIM_MailUnsentPending.Remove($k)
            }
        }
    } catch { $res.reason = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    $res.pending = $(if ($global:PIM_MailUnsentPending -is [hashtable]) { $global:PIM_MailUnsentPending.Count } else { 0 })
    return [pscustomobject]$res
}

function Send-PimNotifyMail {
    # Render type+tokens and send via Graph sendMail. Returns @{ sent; recipient; subject;
    # rendered; reason }. No send (returns rendered only) when -WhatIf / $global:WhatIfMode,
    # no sender configured, or no template -- so it is safe to call unconditionally.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][hashtable]$Tokens, [string]$Recipient, [switch]$WhatIf,
          # §79.14: files to attach -- each @{ name; contentType; bytes = [byte[]] } (a CAB workbook on a policy hold).
          [object[]]$Attachments = @(),
          # ADMIN-TAKEOVER-1: only from ConvertTo-PimNotifyMailWay: to the person's own address, by the setting from before a change
          [AllowNull()][hashtable]$Way = $null)
    $rcpt = $Recipient
    $wayBefore = [bool]($Way -and $Way.before)

    # --- AUTHORITATIVE EMAIL CONTROLS: hydrate from SQL pim.Settings before sending,
    # so a COLD-booted scheduled job / engine run honours the GUI-saved kill switch /
    # redirect / allowlist -- not just the Manager's in-process globals. Fail-safe: a
    # read failure leaves the current globals untouched (never disarms a kill switch).
    if (Get-Command Initialize-PimEmailControlsFromStore -ErrorAction SilentlyContinue) { [void](Initialize-PimEmailControlsFromStore) }

    # --- EMAIL CONTROLS (PIM s29) ------------------------------------
    # 1) Global email KILL SWITCH: when $global:PIM_MailKillSwitch is set, OR the
    #    'alerting.email' feature is disabled/unlicensed, EVERY send is a no-op.
    #    Honoured here so every send path + every job/scheduler is covered at the
    #    one chokepoint. A disabled feature performs NO sends, no matter the trigger.
    if ($global:PIM_MailKillSwitch) { return @{ sent = $false; recipient = $rcpt; reason = 'email kill switch on' } }
    if ((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and -not (Test-PimFeatureAvailable -Key 'alerting.email' -Quiet)) {
        return @{ sent = $false; recipient = $rcpt; reason = 'email feature disabled' }
    }
    # SECURE-WEB-1 (3.1.26): the internet-facing web app (PIM Manager) sends NO mail itself -- its identity holds no
    # Exchange send right. It sets $global:PIM_NotifyMailQueue; a real send in that process is handed to it (a queued notify
    # request the ENGINE sends at its next run, through this same function). A preview (-WhatIf) still renders. A mail that
    # carries a credential is never queued (a queue entry is stored and audited): refused, nothing is sent.
    if ($global:PIM_NotifyMailQueue -is [scriptblock] -and -not $WhatIf -and -not $global:WhatIfMode) {
        if ((Get-PimNotifyCredentialMailTypes) -contains "$Type") { return @{ sent = $false; queued = $false; recipient = $rcpt; reason = "a '$Type' mail is sent only by the engine -- not from the web app" } }
        try {
            $q = & $global:PIM_NotifyMailQueue "$Type" $Tokens @("$rcpt" -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) @($Attachments)
            return @{ sent = $false; queued = [bool]$q.queued; queueId = "$($q.id)"; recipient = $rcpt
                      reason = $(if ($q.queued) { "queued; the engine sends it at its next run ($(Get-PimEngineStartsWithin))" } else { "not queued: $($q.reason)" }) }
        } catch { return @{ sent = $false; queued = $false; recipient = $rcpt; reason = "not queued: $($_.Exception.Message)" } }
    }
    # 2) Override/redirect target -- $global:PIM_MailRedirectAllTo handled below
    #    (existing behaviour). 3) Allowlist: when $global:PIM_MailAllowlist is a
    #    non-empty set, a recipient NOT on it (after redirect resolution) is dropped.
    if (-not $Way -and $global:PIM_MailRedirectAllTo -and "$($global:PIM_MailRedirectAllTo)".Trim()) {
        $redir = "$($global:PIM_MailRedirectAllTo)".Trim()
        if ($rcpt -and $rcpt -ne $redir) { $Tokens = @{} + $Tokens; $Tokens['RedirectedFrom'] = $rcpt; Write-Host "  [Mail] redirect: '$rcpt' -> $redir" -ForegroundColor DarkYellow }
        $rcpt = $redir
    }
    # Allowlist (PIM s29): when configured + non-empty, drop any recipient
    # not on it (after the redirect resolution above). Empty/unset = no restriction.
    # 71.19: -Recipient may name SEVERAL addresses (a sponsor department can have more than one owner, and the operator's
    # rule is that they all get the mail). They are carried as one ';'-joined string so every caller keeps its signature,
    # and split here into one message with several toRecipients -- one mail, one TAP code, all the owners.
    $rcptList = @("$rcpt" -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $allow = @($(if ($wayBefore) { $Way.allowlist } else { $global:PIM_MailAllowlist }) | Where-Object { "$_".Trim() })
    if ($allow.Count -gt 0 -and $rcptList.Count) {
        $allowLc = @($allow | ForEach-Object { "$_".Trim().ToLowerInvariant() })
        $kept = @($rcptList | Where-Object { $allowLc -contains "$_".ToLowerInvariant() })
        if (-not $kept.Count) { Write-Host "  [Mail] '$rcpt' not on allowlist -- not sent." -ForegroundColor DarkYellow; return @{ sent = $false; recipient = $rcpt; reason = 'recipient not on allowlist' } }
        if ($kept.Count -ne $rcptList.Count) { Write-Host "  [Mail] allowlist dropped $($rcptList.Count - $kept.Count) of $($rcptList.Count) recipient(s)." -ForegroundColor DarkYellow }
        $rcptList = $kept; $rcpt = ($kept -join ';')
    }
    # TYPED-OWNER-1: an address that was chosen as owner and belongs to another account now gets no mail of PIM Manager.
    # Where that can't be known now (.unknown) the mail goes: one read that fails never stops the mail to everybody.
    if ($rcptList.Count -and -not $WhatIf) {
        $__own = Select-PimOwnerMailAddress -Addresses $rcptList -AccountState $(if (Get-Command Get-PimMailAccountState -ErrorAction SilentlyContinue) { { param($a) Get-PimMailAccountState -Address $a } } else { $null })
        if (@($__own.dropped).Count) {
            Write-Warning "  [Mail] not sent to $(@($__own.dropped) -join ', '): the address belongs to another account now than when this owner was chosen. Confirm the owner under Reviews & controls > Departments & owners."
            $rcptList = @(@($__own.keep) + @($__own.unknown) | Where-Object { $_ }); $rcpt = ($rcptList -join ';')
            if (-not $rcptList.Count) { return @{ sent = $false; recipient = ''; reason = 'the address belongs to another account now' } }
        }
    }
    $tpl = Get-PimNotifyTemplateText -Type $Type
    if (-not $tpl) { return @{ sent = $false; recipient = $rcpt; reason = "no template '$Type'" } }
    # §79.3 (operator 2026-09-25: "verify all emails include links to the portal"): the link is added HERE, at the one
    # chokepoint, so every mail carries it -- including a template a customer edited in the store before the link existed.
    $portal = Get-PimPortalLink -Type $Type -Tokens $Tokens
    if ($portal.url) {
        $Tokens = @{} + $Tokens; $Tokens['PortalUrl'] = $portal.base; $Tokens['PortalLink'] = $portal.url
        # The review / approval templates carry their own button ({{ReviewUrl}} / {{ApprovalUrl}}) that no caller filled --
        # a dead link in every reminder. An empty one now points at the same page.
        foreach ($k in 'ReviewUrl', 'ApprovalUrl') { if (-not "$($Tokens[$k])".Trim()) { $Tokens[$k] = $portal.url } }
    }
    # PIM 100.135 (Invardia's format): an approval mail says the decision AND the deadline in its subject -- the phrase is
    # never empty (a request without a known deadline waits until it is decided).
    if ("$Type" -match '^approval-' -and -not "$($Tokens['DecisionDeadline'])".Trim()) { $Tokens = @{} + $Tokens; $Tokens['DecisionDeadline'] = 'it waits for your decision' }
    $envF = Get-PimMailEnvironmentInfo -PortalBase "$($portal.base)"
    $envFrame = @{ name = $envF.name; tenantName = $envF.tenantName; tenantId = $envF.tenantId; version = $envF.version }
    $homeF = ''; $notifF = ''
    if ("$($portal.base)".Trim()) {
        $homeF = "$($portal.base)".Trim()
        if (Get-Command Get-PimAudienceLink -ErrorAction SilentlyContinue) { try { $notifF = "$((Get-PimAudienceLink -Type 'settings' -Base $portal.base -LinkTab 'settings' -Query 'section=notifications').url)" } catch { $notifF = '' } }
    }
    # PIM 100.135: the ALERT mail is built HERE, at the one chokepoint, in Invardia's format (New-PimEventMail): logo, "PIM
    # Manager for <environment> - <topic>", a calm summary, facts, the causes with their fixes, ONE button to the alert's
    # page, Details for support, footer -- from the caller's tokens (the four words of 100.105 decide the kind of mail) and
    # what the product knows of this environment. AlertTable is that whole mail; AlertSubject is "<environment>: <what>".
    $alertModel = $null
    if ("$Type" -eq 'alert-notice' -and (Get-Command Add-PimAlertMailTokens -ErrorAction SilentlyContinue)) {
        try {
            $am = Add-PimAlertMailTokens -Tokens $Tokens -Environment $envFrame -PortalUrl "$($portal.url)" -HomeUrl $homeF -NotificationsUrl $notifF
            $Tokens = $am.tokens; $alertModel = $am.model
        } catch {
            Write-Warning "  [Mail] the alert mail could not be built ($($_.Exception.Message)) -- the alert is sent with its title and detail only."
            $Tokens = @{} + $Tokens; [void]$Tokens.Remove('AlertFindings')
            $Tokens['AlertTable'] = '<p><b>' + [System.Net.WebUtility]::HtmlEncode("$($Tokens['AlertTitle'])") + '</b></p><p>' + "$($Tokens['AlertDetail'])" + '</p>'
            $Tokens['AlertSubject'] = "$($Tokens['AlertTitle'])"
        }
    }
    # RFA-MAIL-2: an RFA mail whose sender passed only the old tokens (Headline / Detail / Action) gets the designed layout
    if ("$Type" -eq 'rfa-notice' -and -not "$($Tokens['RfaMailHtml'])".Trim() -and (Get-Command New-PimRfaMailHtml -ErrorAction SilentlyContinue)) {
        try {
            $rm = ConvertTo-PimRfaMailModelFromTokens -Tokens $Tokens
            if (-not "$($rm.environment)".Trim()) { $rm.environment = "$($envF.displayName)" }
            if (-not "$($rm.company)".Trim()) { $rm.company = $(if ("$($envF.displayName)".Trim()) { "$($envF.displayName)" } else { "$($envF.tenantName)" }) }
            if (-not "$($rm.tenantName)".Trim()) { $rm.tenantName = "$($envF.tenantName)" }
            $rm.tenantId = "$($envF.tenantId)"; $rm.version = "$($envF.version)"
            $Tokens = @{} + $Tokens; $Tokens['RfaMailHtml'] = New-PimRfaMailHtml -Model $rm
        } catch { Write-Verbose "  [Mail] the RFA layout could not be built ($($_.Exception.Message))" }
    }
    $r = ConvertTo-PimNotifyRendering -TemplateText $tpl.text -Tokens $Tokens
    # RFA-MAIL-2: the designed RFA mail's text part reads as plain text (&middot; / &rarr; and the like decoded)
    # and the template's notes (subject / tokens / comments) are not sent in the body
    if ("$Type" -eq 'rfa-notice' -and "$($Tokens['RfaMailHtml'])".Trim()) { $r.BodyText = [System.Net.WebUtility]::HtmlDecode("$($r.BodyText)"); $r.BodyHtml = [regex]::Replace("$($r.BodyHtml)", '(?s)<!--.*?-->', '').Trim() }
    if ($alertModel -and "$($tpl.text)" -match '\{\{AlertTable\}\}') {
        # the plain-text part carries the same content, in the same order
        try { $r.BodyText = "$($alertModel.mail.text)" } catch { }
        # the template's own <html>/<body> wrapper and its comments (subject / tokens / notes) are not content: the designed
        # mail is the body (the logo markers <!--pim-logo--> stay -- the wordmark replaces them when the PNG is missing)
        if ($r.BodyHtml -match 'class="pim-mail"') {
            $mb = [regex]::Match($r.BodyHtml, '(?is)<body\b[^>]*>(.*)</body>')
            $inner = if ($mb.Success) { $mb.Groups[1].Value } else { [regex]::Replace($r.BodyHtml, '(?is)</?html\b[^>]*>', '') }
            $r.BodyHtml = ([regex]::Replace($inner, '(?s)<!--(?!/?pim-logo-->).*?-->', '')).Trim()
        }
    }
    # the subject of the shipped alert template (old or new) is the model's "<environment>: <what happened>"; a subject a
    # customer wrote is kept (the environment is still put first below)
    if ($alertModel -and "$($tpl.text)" -match '<!--\s*subject:\s*(\[PIM Alert\]\s*\{\{AlertTitle\}\}|\{\{AlertSubject\}\})\s*-->') { $r.Subject = "$($alertModel.subject)" }
    # §100.5 MAIL-2 leftover (b) -> PIM 100.135: a TEMPLATE mail (not built by New-PimEventMail / New-PimMailDocument) is put in
    # Invardia's structure here -- logo, "PIM Manager for <environment> - <topic>", the calm summary of its type, facts, its
    # own content unchanged, ONE blue button, Details for support, footer -- with a text part in the same order. A template
    # that opts out (<!-- pim-no-layout -->) or is already designed keeps its body; the old button / MAIL-1 footer below apply.
    if ((Get-Command New-PimFramedMail -ErrorAction SilentlyContinue) -and $r.BodyHtml -notmatch 'class="pim-mail"' -and $tpl.text -notmatch '<!--\s*pim-no-layout\s*-->') {
        try {
            $fm = New-PimFramedMail -BodyHtml $r.BodyHtml -BodyText "$($r.BodyText)" -Subject "$($r.Subject)" -Type $Type -Button $(if ($portal.url) { @{ url = $portal.url; label = '' } } else { $null }) `
                        -HomeUrl $homeF -NotificationsUrl $notifF -Environment $envFrame
            if ($fm -and "$($fm.html)".Trim()) { $r.BodyHtml = $fm.html; $r.BodyText = $fm.text }
        } catch { Write-Verbose "  [Mail] the designed layout could not be applied ($($_.Exception.Message)) -- the template is sent as it is" }
    }
    if ($portal.url -and $r.BodyHtml -notmatch [regex]::Escape($portal.base)) {
        # MAIL-2 item 1: the blue button (a coloured link, no table -- SUP-2026-00083).
        $block = if (Get-Command New-PimMailButton -ErrorAction SilentlyContinue) { New-PimMailButton -Url $portal.url -Label 'Open in PIM Manager' } else { '' }
        if (-not $block) {
            $block = '<p style="margin:18px 0 0 0;font-family:''Segoe UI'',Helvetica,Arial,sans-serif;font-size:14px;"><a href="' + [System.Net.WebUtility]::HtmlEncode($portal.url) +
                     '" style="display:inline-block;background:#0969da;color:#ffffff;text-decoration:none;padding:8px 14px;border-radius:6px;">Open in PIM Manager &rarr;</a></p>'
        }
        $r.BodyHtml = if ($r.BodyHtml -match '(?i)</body>') { [regex]::Replace($r.BodyHtml, '(?i)</body>', ($block -replace '\$', '$$$$') + '</body>', 1) } else { $r.BodyHtml + $block }
        $r.BodyText = "$($r.BodyText)`r`n`r`nOpen in PIM Manager: $($portal.url)"
    }
    # MAIL-1 (framework §12.3, operator 2026-10-07: "for all emails in any solution, we need to include environment name in
    # the footer" -- a hold mail said only "this tenant"): EVERY mail names its environment, at this one chokepoint -- the
    # subject starts with it and the footer carries environment, tenant name + id, PIM Manager version and the link.
    $envInfo = Get-PimMailEnvironmentInfo -PortalBase "$($portal.base)"
    $envFirstLine = ''
    # Framework §12.11a MAIL-3 (CR6): EVERY subject, here at the one chokepoint -- "[<environment>] <severity word: >what
    # happened [<ticket>] [PIM Manager]", max 120 characters; the old [..] tags ("[PIM Alert]", "[PIM Discovery]") dropped,
    # never prefixed twice. The alert mail's severity comes from its model, a template mail's from its type / MailSeverity.
    if (Get-Command Get-PimMailSubjectLine -ErrorAction SilentlyContinue) {
        $sevS = if ($alertModel) { "$($alertModel.severity)" } elseif (Get-Command Get-PimMailTypeSeverity -ErrorAction SilentlyContinue) { Get-PimMailTypeSeverity -Type $Type -Tokens $Tokens } else { '' }
        # MAIL-ENV (framework 12.11a): "[<tag>] <display name>: ..." -- the prefix comes from Get-PimMailEnvironmentPrefix, and the
        # body's FIRST line names the same display name (+ the tenant) -- Add-PimMailEnvironmentFirstLine, below the footer
        $mailWhat = "$($r.Subject)"
        $r.Subject = Get-PimMailSubjectLine -EnvironmentName "$($envInfo.tag)" -DisplayName "$($envInfo.displayName)" -TenantId "$($envInfo.tenantId)" -What $mailWhat -Severity $sevS -Ticket "$($Tokens['Ticket'])"
        $envFirstLine = Get-PimMailSubjectLine -EnvironmentName "$($envInfo.tag)" -DisplayName "$($envInfo.displayName)" -TenantId "$($envInfo.tenantId)" -What $mailWhat -Severity $sevS -Ticket "$($Tokens['Ticket'])" -Part firstLine
    }
    # StartsWith, never -like: '[...]' is a wildcard character SET to -like ("[Contoso]*" matched "CUSTOM ...")
    elseif ($envInfo.name -and -not "$($r.Subject)".StartsWith("[$($envInfo.name)]", [System.StringComparison]::OrdinalIgnoreCase)) { $r.Subject = "[$($envInfo.name)] $($r.Subject)" }
    # MAIL-2: a designed mail (PIM-MailLayout.ps1 New-PimMailDocument) carries its OWN footer with the same facts -- one footer,
    # not two. Every other mail gets the MAIL-1 footer here, as before.
    if ($envInfo.name -and $r.BodyHtml -notmatch 'class="pim-env-footer"') {
        $enc = { param($v) [System.Net.WebUtility]::HtmlEncode("$v") }
        $foot = '<p class="pim-env-footer" style="margin:22px 0 0 0;padding-top:8px;border-top:1px solid #d0d7de;font-family:''Segoe UI'',Helvetica,Arial,sans-serif;font-size:12px;color:#57606a;">' +
                'Environment: <b>' + (& $enc $envInfo.name) + '</b>' + $(if ("$($envInfo.tag)".Trim()) { ' [' + (& $enc $envInfo.tag) + ']' } else { '' }) +
                $(if ($envInfo.tenantName -or $envInfo.tenantId) { ' &middot; tenant ' + (& $enc $envInfo.tenantName) + $(if ($envInfo.tenantId) { ' (' + (& $enc $envInfo.tenantId) + ')' } else { '' }) } else { '' }) +
                $(if ($envInfo.version) { ' &middot; PIM Manager ' + (& $enc $envInfo.version) } else { '' }) +
                $(if ($envInfo.portal) { ' &middot; <a href="' + (& $enc $envInfo.portal) + '" style="color:#0969da;">' + (& $enc $envInfo.portal) + '</a>' } else { '' }) + '</p>'
        $r.BodyHtml = if ($r.BodyHtml -match '(?i)</body>') { [regex]::Replace($r.BodyHtml, '(?i)</body>', ($foot -replace '\$', '$$$$') + '</body>', 1) } else { $r.BodyHtml + $foot }
        $r.BodyText = "$($r.BodyText)`r`n`r`n-- Environment: $($envInfo.name)" + $(if ("$($envInfo.tag)".Trim()) { " [$($envInfo.tag)]" } else { '' }) + $(if ($envInfo.tenantName -or $envInfo.tenantId) { " | tenant $($envInfo.tenantName) ($($envInfo.tenantId))" } else { '' }) +
                      $(if ($envInfo.version) { " | PIM Manager $($envInfo.version)" } else { '' }) + $(if ($envInfo.portal) { " | $($envInfo.portal)" } else { '' })
    }
    # MAIL-ENV (framework 12.11a, owner 2026-11-12): the FIRST line of every body names the environment by its display name
    # and the tenant by its name ("<display name>: <what happened>" / "Tenant: <name>"); the tenant id is in the footer /
    # Details for support. Built from the same prefix as the subject (Get-PimMailEnvironmentPrefix).
    if (-not $envFirstLine -and (Get-Command Get-PimMailSubjectLine -ErrorAction SilentlyContinue)) { $envFirstLine = Get-PimMailSubjectLine -EnvironmentName "$($envInfo.tag)" -DisplayName "$($envInfo.displayName)" -TenantId "$($envInfo.tenantId)" -What "$($r.Subject)" -Part firstLine }
    if ($envFirstLine -and (Get-Command Add-PimMailEnvironmentFirstLine -ErrorAction SilentlyContinue)) {
        $efl = Add-PimMailEnvironmentFirstLine -BodyHtml "$($r.BodyHtml)" -BodyText "$($r.BodyText)" -Line $envFirstLine -TenantName "$($envInfo.tenantName)"
        $r.BodyHtml = $efl.html; $r.BodyText = $efl.text
    }
    # MAIL-2 item 4: the LOGO. A designed mail references it as cid:pim-logo; it travels as an INLINE attachment (the PNG the
    # docs already ship -- SVG is not drawn by Outlook or most webmail). No PNG in this runtime -> the text wordmark takes its
    # place, so a mail never shows a broken image. A mail that does not reference it gets no logo attachment.
    $Attachments = @(@($Attachments) | Where-Object { $_ })
    if ($r.BodyHtml -match 'cid:pim-logo') {
        $logo = if (Get-Command Get-PimMailLogoAttachment -ErrorAction SilentlyContinue) { Get-PimMailLogoAttachment } else { $null }
        if ($logo) {
            if (-not @($Attachments | Where-Object { "$($_.contentId)" -eq 'pim-logo' }).Count) { $Attachments = @($Attachments) + @($logo) }
        } else {
            $wm = if (Get-Command Get-PimMailWordmarkHtml -ErrorAction SilentlyContinue) { Get-PimMailWordmarkHtml } else { '<b>PIM Manager</b>' }
            $r.BodyHtml = [regex]::Replace($r.BodyHtml, '(?s)<!--pim-logo-->.*?<!--/pim-logo-->', ($wm -replace '\$', '$$$$'))
            $r.BodyHtml = [regex]::Replace($r.BodyHtml, '<img\b[^>]*cid:pim-logo[^>]*>', ($wm -replace '\$', '$$$$'))
        }
    }
    $r['Attachments'] = @($Attachments | ForEach-Object { "$($_.name)" })
    $sender = "$($global:PIM_MailSender)".Trim()
    # MAIL-1 (framework 12.3, owner 2026-10-08: "2 options: shared mailbox or smtp relay"): ONE setting picks the transport.
    # 'none' is checked BEFORE -WhatIf on purpose: Test-PimTapMailReady probes with -WhatIf, and a switched-off environment
    # must answer "not sent" there too (the trap that function's docstring describes for a missing sender).
    $mailMode = if (Get-Command Get-PimMailMode -ErrorAction SilentlyContinue) { Get-PimMailMode } else { 'sharedMailbox' }
    if ($wayBefore) { $sender = "$($Way.sender)"; $mailMode = "$($Way.mode)" }
    if ($mailMode -eq 'none') {
        # MAIL-OFF-1 (2026-11-17): switched off on purpose -- not sent, ONE info line a day, no proof written (a stale
        # 'failed' proof must never make a deliberate "no mail" look broken); off = $true tells a caller it is deliberate.
        if (-not ($WhatIf -or $global:WhatIfMode) -and (Get-Command Write-PimMailOffNotice -ErrorAction SilentlyContinue)) { try { [void](Write-PimMailOffNotice -Type $Type) } catch { } }
        return @{ sent = $false; off = $true; recipient = $rcpt; subject = $r.Subject; rendered = $r; reason = 'mail is switched off on purpose (Settings > Mail & alerting: not set up)' }
    }
    # DATA-PIM-011: a FAILED READ = NO SEND. A store is configured and this process has never read it: the stored mode may be
    # 'none', the stored sender another one, the kill switch on. Checked before -WhatIf, so Test-PimTapMailReady refuses too.
    # A process that has read the settings once keeps sending through an outage; without a store nothing changes.
    if ("$($global:PIM_SettingsReadState)" -eq 'failed') {
        $why = 'the mail settings could not be read from the database, so it is not known if and how this environment sends mail'
        $told = ''
        if (-not ($WhatIf -or $global:WhatIfMode)) {   # a preview or a readiness check loses no mail
            $ur = Save-PimMailNotSentReport -Type $Type
            $told = $(if ($ur.pending) { ' The warning for support is recorded as soon as the database answers.' } else { ' A warning for support is recorded.' })
        }
        Write-Warning "  [Mail] $why -- '$Type' is not sent.$told"
        return @{ sent = $false; recipient = $rcpt; subject = $r.Subject; rendered = $r; reason = $why }
    }
    if ($WhatIf -or $global:WhatIfMode) { return @{ sent = $false; recipient = $rcpt; subject = $r.Subject; rendered = $r; reason = 'whatif' } }
    if ($mailMode -eq 'smtp') {
        $relay = $(if ($wayBefore) { ConvertTo-PimSmtpRelayConfig -Value $Way.relay } else { Get-PimSmtpRelayConfig })
        if (-not $relay.ok) {
            $why = 'the SMTP relay is not configured correctly: ' + (@($relay.errors.Values) -join ' ')
            Write-Warning "  [Mail] $why -- rendered only, not sent."
            return @{ sent = $false; recipient = $rcpt; subject = $r.Subject; rendered = $r; reason = $why; sentAs = 'smtp' }
        }
        if (-not $rcpt) { return @{ sent = $false; subject = $r.Subject; rendered = $r; reason = 'no recipient' } }
        if (-not $rcptList.Count) { $rcptList = @($rcpt) }
        # ONE-SENDER-1 (3.1.69 review): the relay's From is its own proven 'from' when set, else pim.Settings MailSender; a
        # different MailSender is DRIFT (reported by the mail check / heartbeat), never switched to unproven
        $smtpFrom = if (Get-Command Get-PimSmtpFromAddress -ErrorAction SilentlyContinue) { Get-PimSmtpFromAddress -MailSender $sender -Config $relay.config } else { "$($relay.config.from)" }
        # ONE-SENDER-1 A1 (Invardia 2026-11-26): ONLY the engine's test mail of a PENDING From sets this (Invoke-PimMailEngineTest)
        # -- that one send goes out as the new From; every other mail keeps the relay's current From
        $smtpFromOv = $(if ($wayBefore) { '' } else { "$($global:PIM_SmtpFromOverride)".Trim() })
        if ($smtpFromOv) { $smtpFrom = $smtpFromOv; $smtpConfig = [ordered]@{}; foreach ($__k in @($relay.config.Keys)) { $smtpConfig[$__k] = $relay.config[$__k] }; $smtpConfig['from'] = $smtpFromOv }
        else { $smtpConfig = $relay.config }
        # MAIL-UTF8-1: what leaves PIM is a document that declares UTF-8 ($r.BodyHtml, the rendered content, stays as it is)
        $sm = Send-PimSmtpMail -Config $smtpConfig -Recipients $rcptList -Subject $r.Subject -BodyHtml (ConvertTo-PimMailHtmlDocument -Html $r.BodyHtml) -BodyText $r.BodyText -Attachments $Attachments -From $smtpFrom
        if (-not $sm.sent) { Write-Warning "  [Mail] send failed ($Type -> $rcpt) via SMTP relay: $($sm.reason)" }
        # a FAILED test of a pending From is not a failure of the From mail goes out as -- no send proof for it
        # nor does a mail by the earlier setting prove anything about today's
        if (-not $wayBefore -and (-not $smtpFromOv -or $sm.sent)) { Save-PimMailSendProof -Ok ([bool]$sm.sent) -Reason "$($sm.reason)" -Mode 'smtp' -Sender "$smtpFrom" }
        # 3.1.71 I4: 'from' = the From this send went out as (Complete-PimSmtpFromPending settles a pending From only on it)
        return @{ sent = [bool]$sm.sent; recipient = $rcpt; subject = $r.Subject; rendered = $r; reason = "$($sm.reason)"; sentAs = 'smtp'; from = "$smtpFrom" }
    }
    if (-not $sender) { Write-Warning "  [Mail] `$global:PIM_MailSender not set -- rendered only, not sent."; return @{ sent = $false; recipient = $rcpt; subject = $r.Subject; rendered = $r; reason = 'no sender' } }
    if (-not $rcpt)   { return @{ sent = $false; subject = $r.Subject; rendered = $r; reason = 'no recipient' } }
    if (-not $rcptList.Count) { $rcptList = @($rcpt) }
    $body = @{ message = @{ subject = $r.Subject; body = @{ contentType = 'HTML'; content = (ConvertTo-PimMailHtmlDocument -Html $r.BodyHtml) }
                            toRecipients = @($rcptList | ForEach-Object { @{ emailAddress = @{ address = $_ } } }) }; saveToSentItems = $false }
    $att = @(@($Attachments) | Where-Object { $_ -and $_.bytes -and "$($_.name)".Trim() } | ForEach-Object {
        $ga = @{ '@odata.type' = '#microsoft.graph.fileAttachment'; name = "$($_.name)"; contentType = $(if ("$($_.contentType)".Trim()) { "$($_.contentType)" } else { 'application/octet-stream' })
           contentBytes = [Convert]::ToBase64String([byte[]]$_.bytes) }
        # MAIL-2: an inline image (the logo) carries its Content-ID, so <img src="cid:..."> finds it
        if ("$($_.contentId)".Trim()) { $ga['contentId'] = "$($_.contentId)".Trim(); $ga['isInline'] = [bool]$_.isInline }
        $ga })
    if ($att.Count) { $body.message['attachments'] = $att }
    $sendAs = Resolve-PimMailSendIdentity
    # ONE-SENDER-1 point D: before the FIRST send of this (hosted) process, the sender check runs when the stored one is due
    # (the daily job keeps it fresh) -- once per process, never fatal, never in -WhatIf (returned above)
    if ($env:IDENTITY_ENDPOINT -and (Get-Command Invoke-PimMailSenderProbeScheduled -ErrorAction SilentlyContinue)) { try { [void](Invoke-PimMailSenderProbeScheduled -BeforeFirstSend) } catch { } }
    # MAIL-1 (framework 12.3, 3.1.88): the engine REFUSES a shared-mailbox send while the stored sender check says 'failed'
    # (no send right, or a tenant-wide Mail.Send) or 'pending' -- checked again once first when the record is old. A check
    # with no clear answer ('not-verified' / none yet) does not block: logged once per process, the heartbeat shows it.
    if ($env:IDENTITY_ENDPOINT -and (Get-Command Resolve-PimMailScopeSendGate -ErrorAction SilentlyContinue) -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue) -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) {
        $gcs = $null; try { $gcs = Get-PimSqlSettingsConnectionString } catch { $gcs = $null }
        if ("$gcs".Trim()) {
            $gate = Resolve-PimMailScopeSendGate -Sender $sender -Read { Get-PimSqlSetting -ConnectionString $gcs -Name (Get-PimMailSenderProbeSettingName) } -Recheck { Invoke-PimMailSenderProbeScheduled -Force }
            if (-not $gate.allow) {
                $why = "not sent: $($gate.reason) -- PIM Manager > Get Started > Mail sender shows the fix"
                Write-Warning "  [Mail] $why ($Type -> $rcpt)"
                if (-not $wayBefore) { Save-PimMailSendProof -Ok $false -Reason "$why" -Mode 'sharedMailbox' -Sender $sender }
                return @{ sent = $false; refused = $true; recipient = $rcpt; subject = $r.Subject; rendered = $r; reason = $why; sentAs = $sendAs.kind }
            }
            if ($gate.observe -and -not $script:PimMailScopeObserveLogged) { $script:PimMailScopeObserveLogged = $true; Write-Host "  [Mail] sending as $sender; the scope is not verified yet ($($gate.reason))" }
        }
    }
    # Splat the switch only when it is set: offline suites stub Invoke-PimGraph with a fixed
    # parameter list, and an unconditional -UseManagedIdentity would break every one of them.
    $graphArgs = @{ Method = 'POST'; Path = "/users/$sender/sendMail"; Body = $body }
    if ($sendAs.kind -eq 'managed-identity') { $graphArgs['UseManagedIdentity'] = $true }
    try {
        Invoke-PimGraph @graphArgs | Out-Null
        if (-not $wayBefore) { Save-PimMailSendProof -Ok $true -Mode 'sharedMailbox' -Sender $sender }
        return @{ sent = $true; recipient = $rcpt; subject = $r.Subject; rendered = $r; sentAs = $sendAs.kind }
    }
    catch {
        $em = "$($_.Exception.Message) $($_.ErrorDetails.Message)".Trim()
        $obs = ''
        try {
            if ($sendAs.kind -eq 'managed-identity' -and (Get-Command Get-PimTokenAppId -ErrorAction SilentlyContinue)) {
                $obs = Get-PimTokenAppId -Token (Get-PimRestToken -Resource 'graph' -UseManagedIdentity)
            }
        } catch { $obs = '' }
        # the refused identity's REAL object id (its service principal, by the client id it signed in with) for the fix command
        $denOid = ''
        try {
            $denCid = if ("$obs".Trim()) { "$obs".Trim() } else { "$($sendAs.clientId)".Trim() }
            if ($denCid) { $denOid = "$(@((Invoke-PimGraph -Path ("/servicePrincipals?`$filter=appId eq '{0}'&`$select=id" -f $denCid)).value)[0].id)".Trim() }
        } catch { $denOid = '' }
        $denied = Get-PimMailSendDenialMessage -Identity $sendAs -Sender $sender -ErrorText $em -ObservedAppId $obs -ObjectId $denOid -TenantId "$($global:PIM_TenantId)"
        $why = if ($denied) { $denied } else { $em }
        Write-Warning "  [Mail] send failed ($Type -> $rcpt) as $($sendAs.label): $why"
        if (-not $wayBefore) { Save-PimMailSendProof -Ok $false -Reason "$why" -Mode 'sharedMailbox' -Sender $sender }
        return @{ sent = $false; recipient = $rcpt; subject = $r.Subject; rendered = $r; reason = $why; sentAs = $sendAs.kind }
    }
}

function Test-PimTapMailReady {
    <#
      Can a TAP mail actually be DELIVERED to this recipient, right now?

      🪤 THE TRAP THIS FUNCTION EXISTS TO AVOID. The obvious pre-check is to call
      Send-PimNotifyMail -WhatIf and look at the reason -- and it is WRONG. In
      PIM-Notify.ps1 the -WhatIf early-return sits BEFORE the 'no sender' and
      'no recipient' checks, so on a tenant with NO notification sender
      configured a -WhatIf probe returns reason='whatif' and looks perfectly
      healthy. That is exactly the tenant this guard is for: the one whose TAP
      mail was never going to arrive.

      So the sender and the recipient are checked EXPLICITLY here, and -WhatIf
      is used only for what it can genuinely answer (kill switch, disabled
      feature, allowlist, missing template).

      Returns @{ ok; reason; plain }. plain = only when mail as a whole is not set up here: that in plain words, for a page
      or a job line ('mail isn''t set up'); absent when something else is in the way. Never throws -- a mail-readiness probe that
      throws would fail the request for a reason the operator cannot action.
    #>
    param([string]$Recipient, [string]$Reason)

    if (-not "$Recipient".Trim()) {
        # 71.19: the rule is the SPONSOR DEPARTMENT's owners, so say that -- the old text sent people to ManagerEmail,
        # which is not the mechanism any more. -Reason carries the resolver's own sentence (which admin, which
        # department, what is missing) when the caller has it.
        $why = "$Reason".Trim()
        # 2026-09-21 (operator, on the run log: "terrible error messages"): the resolver's sentence already says the
        # department rule, and this appended it AGAIN -- every refusal read the same instruction twice. Say the missing
        # thing once, then ONE fix line (which now includes the tenant's alert recipients, the last fallback).
        $fix = "Fix: set the admin's Department and give that department Owners (PIM-Definitions-Departments), or set an alert recipient (Home > Alerting), or a per-admin MailForwardAddress."
        return @{ ok = $false; reason = ("nobody to send the TAP to -- " + $(if ($why) { ($why -replace "\s*--\s*an admin's mail goes to its SPONSOR DEPARTMENT's owners, so set the admin's Department and give that department Owners\s*$", '') } else { "this admin has no resolvable recipient" }) + ". " + $fix) }
    }
    # 🔴 HYDRATE BEFORE JUDGING. Measured live on a test tenant 2026-08-25: this guard refused ALL SIX admins
    # with "no notification sender is configured" while pim.Settings held a perfectly good
    # 'MailSender' (PIM-Engine@<tenant>). The sender was never missing -- it had not been READ yet.
    # Send-PimNotifyMail hydrates at L169, but this guard runs BEFORE that call and reads the raw
    # global, so on a cold engine run (the scheduled tick Job is always cold) it saw an empty value
    # and refused every account. The engine then healed nothing, every run, silently.
    # 🪤 Same shape as the trap in this function's own docstring: checking a value EARLY is right,
    # but only if what populates it ran earlier still. An "is it configured?" test that runs before
    # configuration is loaded does not report the config -- it reports its own ordering.
    # Fail-safe: Initialize-PimEmailControlsFromStore leaves the globals untouched when the store is
    # unreachable, so this can only ever ADD a sender, never clear one.
    # 🪤 ...BUT HYDRATE ONCE, NOT ONCE PER ROW. This guard is called INSIDE a per-admin loop
    # (Get-PimAdminTapState), so on a tenant with N admins it did N SQL round-trips to read the same
    # global mail configuration. Measured live 2026-09-12: /api/admin-tap timed out at 120s.
    # The sender is tenant-wide, so re-reading it per admin cannot change the answer -- it only
    # costs a round-trip each time.
    # 🔑 Still fail-safe and still ordered correctly: hydration happens on the FIRST call (the
    # original defect was that it never happened at all), and is skipped only once a sender is
    # actually populated. An unset sender re-reads every time, so a store that becomes reachable
    # mid-run is still picked up.
    if (((-not "$($global:PIM_MailSender)".Trim()) -or (-not "$($global:PIM_MailMode)".Trim())) -and (Get-Command Initialize-PimEmailControlsFromStore -ErrorAction SilentlyContinue)) {
        # once per process (Initialize-PimEmailControlsFromStore remembers a successful read), so not once per admin row
        try { [void](Initialize-PimEmailControlsFromStore) } catch { }
    }
    # MAIL-1: an SMTP relay environment has no sender MAILBOX -- it is ready when its relay record is valid.
    $tapMode = if (Get-Command Get-PimMailMode -ErrorAction SilentlyContinue) { Get-PimMailMode } else { 'sharedMailbox' }
    if ($tapMode -eq 'none') { return @{ ok = $false; plain = 'mail is switched off'; reason = 'mail is switched off for this environment (mail mode none) -- the TAP cannot be delivered' } }
    if ($tapMode -eq 'smtp') {
        $relay = Get-PimSmtpRelayConfig
        if (-not $relay.ok) { return @{ ok = $false; plain = "the mail server (SMTP relay) isn't set up correctly"; reason = 'the SMTP relay is not configured correctly: ' + (@($relay.errors.Values) -join ' ') } }
    }
    elseif (-not "$($global:PIM_MailSender)".Trim()) {
        return @{ ok = $false; plain = "mail isn't set up"; reason = 'no notification sender is configured (PIM_MailSender) -- the tenant cannot send mail at all' }
    }
    if (-not (Get-Command Send-PimNotifyMail -ErrorAction SilentlyContinue)) {
        return @{ ok = $false; reason = 'the notification path (Send-PimNotifyMail) is not available in this runtime' }
    }
    # Everything the -WhatIf path CAN answer: kill switch, disabled feature,
    # allowlist, missing template. It renders but never sends.
    try {
        # 🪤 BUG-85 -- THE PROBE MUST CARRY EVERY TOKEN THE TEMPLATE USES, OR IT CRIES WOLF.
        # This token set was missing TapStartLocal / TapStartUtc / TapLifetimeMinutes, so each
        # readiness check rendered the real template with holes in it and warned
        #     [Mail] unknown token(s): TapStartLocal, TapStartUtc, TapLifetimeMinutes -- rendered empty.
        # Measured 2026-08-27: three admins produced three of those warnings during a run whose
        # ACTUAL TAP mails were complete and correct -- the real send at
        # PIM-EngineProviders.ps1:2450 passes all six. The warning named a live delivery defect
        # that did not exist, in the one mail where "valid until when?" is the whole point, and it
        # cost a full image-content investigation to disprove.
        # A diagnostic that reports a fault in the thing it is only pretending to do is worse than
        # no diagnostic. Keep this set in step with templates/mail/tap-delivery.mailtemplate.html.
        $probeTokens = @{
            UserPrincipalName = 'probe'; TapCode = ''; TapExpiresUtc = ''
            TapStartLocal = ''; TapStartUtc = ''; TapLifetimeMinutes = ''
        }
        $probe = Send-PimNotifyMail -Type 'tap-delivery' -Tokens $probeTokens -Recipient $Recipient -WhatIf
        $reason = "$($probe.reason)"
        if ($reason -and $reason -ne 'whatif') { return @{ ok = $false; reason = $reason } }
    } catch {
        return @{ ok = $false; reason = "mail pre-check failed: $($_.Exception.Message)" }
    }
    return @{ ok = $true; reason = '' }
}
