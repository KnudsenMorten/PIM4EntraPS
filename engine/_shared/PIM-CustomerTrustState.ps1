<#
.SYNOPSIS
  CUSTOMER-TRUST-LAYER-1 (framework; owner 2026-12-09): the READ side of the customer trust layer -- the recorded fact, the
  heartbeat field TrustLayer, the expiry warnings (30 / 14 / 7 days and at expiry) and the read-only view the Manager shows.

.DESCRIPTION
  The layer itself (the customer's CA bundle in the install's own Key Vault secret 'customer-trust-ca', mounted into the
  Manager app and the jobs) is put on and taken off ONLY by Invardia support with the customer, through the setup script
  tools/setup/Set-PimCustomerTrustCa.ps1 (engine/_shared/PIM-CustomerTrust.ps1). OFF by default; never self-service; no
  switch in the Manager.

  THE FACT (pim.Settings 'CustomerTrustState'): the updater reads the vault secret and every app / job and records the
  shared helper's heartbeat value (Get-CustomerTrustHeartbeat: { enabled; certs[{ subject; thumbprint; notAfter }];
  notMounted[]; invalidBlocks; readUtc }) -- NEVER the PEM. Everything in this file reads only that fact:
    New-PimUplinkTrustLayerField      the heartbeat field TrustLayer (switch PIM_UPLINK_TRUSTLAYER, ON by default)
    Get-PimCustomerTrustExpiryDecision PURE: which warning fires now, once per threshold per certificate; a renewed
                                      certificate (thumbprint gone, or more than 30 days left) closes its warning
    Invoke-PimCustomerTrustCheckJob   the scheduler job 'trust-check': mails each warning (Alerting event
                                      'customer-ca-cert') and records the open warnings (pim.Settings 'CustomerTrustAlerts')
    ConvertTo-PimCustomerTrustView    the read-only model of the Manager's "Customer certificates" card
  Not set = enabled false = no warning, nothing open. PURE except the job (its store / mail calls are seams). ASCII only;
  PowerShell 5.1 + 7; no module.
#>
#Requires -Version 5.1
Set-StrictMode -Off
if (-not (Get-Command Get-PimUplinkSwitchText -ErrorAction SilentlyContinue)) { $__ctGov = Join-Path $PSScriptRoot 'PIM-GovernedSettings.ps1'; if (Test-Path -LiteralPath $__ctGov) { . $__ctGov } }   # DATA-PIM-011: the report switches live in pim.Setting (this form, so the support-script build leaves it out)
. (Join-Path $PSScriptRoot 'PIM-MailCount.ps1')   # MAIL-COUNT-TRUE-1 (a plain line, so the support-script build inlines it; pure, harmless twice)

function Get-PimCustomerTrustStateSettingName { <# PURE. LITERAL. The pim.Settings row of the recorded fact. #> return 'CustomerTrustState' }
function Get-PimCustomerTrustAlertSettingName { <# PURE. LITERAL. The pim.Settings row of the open expiry warnings. #> return 'CustomerTrustAlerts' }
function Get-PimCustomerTrustAlertEvent { <# PURE. LITERAL. The Alerting event the warnings are mailed under. #> return 'customer-ca-cert' }
function Get-PimCustomerTrustThresholds { <# PURE. LITERAL. Days before expiry a warning fires (0 = at expiry). #> return @(30, 14, 7, 0) }
function Get-PimCustomerTrustSecretName { <# PURE. LITERAL. The vault secret (the shared helper's SecretName). #> return 'customer-trust-ca' }
function Get-PimCtWeakAuditAction { <# PURE. LITERAL. The audit action of an accepted-weak customer root (CUSTOMER-TRUST-LAYER-1 v7 point 4). #> return 'customertrust.accepted-weak' }

function Get-PimCtWeakText {
    <#
      PURE. LITERAL. CUSTOMER-TRUST-LAYER-1 v7 point 4 (owner 2026-12-09: "it is customer responsibility so we cannot req things
      if we can make it work"): the framework's shared texts for a customer root CA accepted with a weaker key, WORD FOR WORD
      (the framework's customer trust Text set):
        CT-SCRIPT-WEAK      setup / script output, one per warning of the shared helper ({warning} = the helper's Warnings[] item)
        CT-SCRIPT-WEAK-END  setup / script output, once after an accepted write
        CT-GUI-WEAK         the Manager's card (Support > About), one per accepted-weak certificate ({subject}, {bits})
    #>
    param([Parameter(Mandatory)][ValidateSet('CT-SCRIPT-WEAK', 'CT-SCRIPT-WEAK-END', 'CT-GUI-WEAK')][string]$Id,
          [AllowEmptyString()][string]$Warning = '', [AllowEmptyString()][string]$Subject = '', [int]$Bits = 0)
    switch ($Id) {
        'CT-SCRIPT-WEAK'     { return "WARNING: $Warning" }
        'CT-SCRIPT-WEAK-END' { return "The certificate was accepted on your company's responsibility: its key is weaker than recommended (2048 bits or more). Ask your firewall team to reissue the CA with at least 2048 bits when you can." }
        'CT-GUI-WEAK'        { return "Accepted on your company's responsibility: '$Subject' has a $Bits-bit RSA key (2048 bits or more is recommended)." }
    }
}

function Test-PimUplinkTrustLayerOn {
    <#
      PURE. THE ONE SWITCH of the heartbeat field TrustLayer. ON by default (Invardia's uplink accepts it since back office
      1.0.1726, 2026-12-09); PIM_UPLINK_TRUSTLAYER = 0 / false / off / no switches it off.
    #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'TRUSTLAYER'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Get-PimCtField {
    <# PURE. A field of a hashtable or an object ($null when absent). #>
    param([AllowNull()][object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function ConvertFrom-PimCtStored {
    <# PURE. A stored value (JSON text or an object) -> an object, or $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) {
        $t = "$Value".Trim()
        if (-not $t) { return $null }
        try { return ($t | ConvertFrom-Json) } catch { return $null }
    }
    return $Value
}

function ConvertTo-PimCtUtc {
    <# PURE. An ISO time (text or [datetime]) -> a UTC [datetime], or $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $t = "$Value".Trim(); if (-not $t) { return $null }
    try { return [DateTimeOffset]::Parse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime } catch { return $null }
}

function Format-PimCtUtc {
    param([datetime]$Utc)
    return $Utc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function Test-PimCtNoPem {
    <# PURE. $true when no text in the value looks like a PEM block or a key (the fact and the heartbeat never carry one). #>
    param([AllowNull()][object]$Value)
    $txt = ''
    try { $txt = "$($Value | ConvertTo-Json -Depth 8 -Compress)" } catch { $txt = "$Value" }
    return -not ($txt -match '(?i)-----BEGIN|-----END|PRIVATE KEY')
}

function ConvertTo-PimCustomerTrustFact {
    <#
      PURE. A recorded fact (or the helper's heartbeat value) -> the agreed shape, or $null when it is not one:
        [ordered]@{ enabled; certs[<=10]{ subject; thumbprint; notAfter }; notMounted[<=40]; invalidBlocks; readUtc }
      Anything else is dropped; a value that carries anything like a PEM is refused whole ($null).
    #>
    param([AllowNull()][object]$Fact)
    $f = ConvertFrom-PimCtStored $Fact
    if ($null -eq $f) { return $null }
    if (-not (Test-PimCtNoPem $f)) { return $null }
    $en = Get-PimCtField $f 'enabled'
    if ($null -eq $en) { return $null }
    $enabled = ("$en" -match '^(?i)(true|1)$')
    $read = ConvertTo-PimCtUtc (Get-PimCtField $f 'readUtc')
    if ($null -eq $read) { return $null }
    $certs = New-Object System.Collections.Generic.List[object]
    $nm = New-Object System.Collections.Generic.List[string]
    $inv = 0
    if ($enabled) {
        foreach ($c in @(Get-PimCtField $f 'certs')) {
            if ($null -eq $c -or $certs.Count -ge 10) { continue }
            $tp = "$(Get-PimCtField $c 'thumbprint')".Trim().ToLowerInvariant()
            $na = ConvertTo-PimCtUtc (Get-PimCtField $c 'notAfter')
            if ($tp -notmatch '^[0-9a-f]{64}$' -or $null -eq $na) { continue }
            $sj = ("$(Get-PimCtField $c 'subject')" -replace '[\r\n\t]+', ' ').Trim()
            if ($sj.Length -gt 256) { $sj = $sj.Substring(0, 256) }
            if (-not $sj) { $sj = '?' }
            $ce = [ordered]@{ subject = $sj; thumbprint = $tp; notAfter = (Format-PimCtUtc $na) }
            # CUSTOMER-TRUST-LAYER-1 v7 point 4: a root accepted with a weaker key carries its key size (LOCAL only -- the
            # heartbeat field keeps the agreed keys, New-PimUplinkTrustLayerField drops it). Only 1024..2047 is a weak root.
            $wb = 0; if ([int]::TryParse("$(Get-PimCtField $c 'weakBits')", [ref]$wb) -and $wb -ge 1024 -and $wb -lt 2048) { $ce['weakBits'] = [int]$wb }
            $certs.Add($ce)
        }
        foreach ($n in @(Get-PimCtField $f 'notMounted')) {
            $s = "$n".Trim()
            if ($s -cmatch '^[a-z0-9][a-z0-9-]{0,62}$' -and -not $nm.Contains($s) -and $nm.Count -lt 40) { $nm.Add($s) }
        }
        $iv = 0; if ([int]::TryParse("$(Get-PimCtField $f 'invalidBlocks')", [ref]$iv)) { $inv = [Math]::Max(0, [Math]::Min(100, $iv)) }
    }
    $o = [ordered]@{ enabled = [bool]$enabled; certs = [object[]]@($certs.ToArray()); notMounted = [string[]]@($nm.ToArray()); invalidBlocks = [int]$inv; readUtc = (Format-PimCtUtc $read) }
    # the secret is SET but this run could not read it -- kept LOCALLY (pim.Settings, the GUI) as unreadable + the
    # reason; the heartbeat field says it as state + reason (New-PimUplinkTrustLayerField)
    if ($enabled -and "$(Get-PimCtField $f 'unreadable')" -match '^(?i)(true|1)$') {
        $why = ("$(Get-PimCtField $f 'unreadableReason')" -replace '[\r\n\t]+', ' ').Trim(); if ($why.Length -gt 200) { $why = $why.Substring(0, 200) }
        $o['unreadable'] = $true; $o['unreadableReason'] = $why
    }
    # the vault secret was DELETED OUTSIDE setup while PIM apps / jobs still referenced it -- the updater
    # took the layer off them so they start (removedOutside + the names it cleaned); kept LOCALLY like unreadable (the heartbeat
    # field carries only the agreed keys). Never a plain "off": the expiry warnings stay open, its own warning fires.
    if (-not $enabled -and "$(Get-PimCtField $f 'removedOutside')" -match '^(?i)(true|1)$') {
        $rn = New-Object System.Collections.Generic.List[string]
        foreach ($n in @(Get-PimCtField $f 'removedNames')) { $s = "$n".Trim(); if ($s -cmatch '^[a-z0-9][a-z0-9-]{0,62}$' -and -not $rn.Contains($s) -and $rn.Count -lt 40) { $rn.Add($s) } }
        $o['removedOutside'] = $true; $o['removedNames'] = [string[]]@($rn.ToArray())
    }
    return $o
}

function New-PimUplinkTrustLayerField {
    <#
      PURE. The heartbeat field TrustLayer from the recorded fact (pim.Settings 'CustomerTrustState'): the agreed shape, or
      $null when no fact is recorded yet (the field is then left out -- never invented). Not set = { enabled false, certs [],
      notMounted [], invalidBlocks 0, readUtc }. NEVER the PEM (a fact that carries one is refused whole). -On = the switch.
    #>
    param([AllowNull()][object]$Fact, [bool]$On = (Test-PimUplinkTrustLayerOn))
    if (-not $On) { return $null }
    $o = ConvertTo-PimCustomerTrustFact -Fact $Fact
    if ($null -ne $o) {
        # Invardia's ruling 2026-12-28: state (ok | unreadable) and, when unreadable, the reason (at most 200 characters)
        $bad = [bool]($o.Contains('unreadable') -and $o['unreadable'])
        $why = "$($o['unreadableReason'])"
        foreach ($k in @('unreadable', 'unreadableReason', 'removedOutside', 'removedNames')) { $o.Remove($k) }   # the agreed keys only (Invardia's TrustLayer contract)
        foreach ($c in @($o.certs)) { if ($c -is [System.Collections.IDictionary] -and $c.Contains('weakBits')) { $c.Remove('weakBits') } }   # v7: local only
        $o['state'] = $(if ($bad) { 'unreadable' } else { 'ok' })
        if ($bad) { $o['reason'] = $(if ($why) { $why } else { 'the certificate could not be read' }) }
    }
    return $o
}

function ConvertTo-PimCtAlertState {
    <# PURE. The stored open warnings -> @{ <thumbprint> = @{ subject; notAfter; fired = int[]; firedUtc } }. #>
    param([AllowNull()][object]$State)
    $out = @{}
    $s = ConvertFrom-PimCtStored $State
    $certs = Get-PimCtField $s 'certs'
    if ($null -eq $certs) { return $out }
    $pairs = if ($certs -is [System.Collections.IDictionary]) { @($certs.Keys | ForEach-Object { @{ k = "$_"; v = $certs[$_] } }) } else { @($certs.PSObject.Properties | ForEach-Object { @{ k = $_.Name; v = $_.Value } }) }
    foreach ($p in $pairs) {
        $tp = "$($p.k)".Trim().ToLowerInvariant()
        if ($tp -notmatch '^[0-9a-f]{64}$') { continue }
        $fired = @(@(Get-PimCtField $p.v 'fired') | ForEach-Object { $x = 0; if ([int]::TryParse("$_", [ref]$x)) { $x } } | Where-Object { $null -ne $_ } | Sort-Object -Unique -Descending)
        $out[$tp] = @{ subject = "$(Get-PimCtField $p.v 'subject')"; notAfter = "$(Get-PimCtField $p.v 'notAfter')"; fired = [int[]]@($fired); firedUtc = "$(Get-PimCtField $p.v 'firedUtc')" }
    }
    return $out
}

function Get-PimCustomerTrustExpiryDecision {
    <#
      PURE. -Fact: the recorded fact; -State: the open warnings as stored (pim.Settings 'CustomerTrustAlerts').
      Per certificate of a SET layer with at most 30 days left: the thresholds it has reached (30 / 14 / 7 days, 0 = expired);
      the ones not fired before fire ONCE -- as ONE warning naming the most urgent of them (a certificate first read at 5 days
      left gets the 7-day warning, never three mails). A warning CLOSES by itself when a renewed certificate is read: its
      thumbprint is no longer in the bundle, or it has more than 30 days left. Not set (enabled false) = every warning closed,
      nothing fires. No fact recorded = nothing changes.
      Returns @{ fire = @( @{ thumbprint; subject; notAfter; threshold; daysLeft } ); closed = string[]; state (to store);
                 changed }.
    #>
    param([AllowNull()][object]$Fact, [AllowNull()][object]$State, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime()
    $prev = ConvertTo-PimCtAlertState $State
    $fire = New-Object System.Collections.Generic.List[object]
    $closed = New-Object System.Collections.Generic.List[string]
    $f = ConvertTo-PimCustomerTrustFact -Fact $Fact
    if ($null -eq $f) {
        return @{ fire = @(); closed = @(); state = @{ certs = $prev; conditions = (ConvertTo-PimCtConditionState $State) }; changed = $false }
    }
    $next = @{}
    if ($f.enabled) {
        foreach ($c in @($f.certs)) {
            $na = ConvertTo-PimCtUtc $c.notAfter
            $days = ($na - $now).TotalDays
            if ($days -gt 30) { continue }
            $reached = @(Get-PimCustomerTrustThresholds | Where-Object { if ($_ -eq 0) { $days -le 0 } else { $days -le $_ } })
            $had = if ($prev.ContainsKey($c.thumbprint)) { $prev[$c.thumbprint] } else { $null }
            $firedBefore = @(if ($had) { @($had.fired) })   # @( ) around the if: a one-item list would unroll to a number
            $new = @($reached | Where-Object { $firedBefore -notcontains $_ })
            $entry = @{ subject = $c.subject; notAfter = $c.notAfter; fired = [int[]]@(@(@($firedBefore) + @($reached)) | Sort-Object -Unique -Descending); firedUtc = $(if ($had) { "$($had.firedUtc)" } else { '' }) }
            if ($new.Count) {
                $t = [int](@($new | Sort-Object)[0])
                $fire.Add(@{ thumbprint = $c.thumbprint; subject = $c.subject; notAfter = $c.notAfter; threshold = $t; daysLeft = [int][Math]::Floor($days) })
                $entry.firedUtc = (Format-PimCtUtc $now)
            }
            $next[$c.thumbprint] = $entry
        }
    }
    # the secret was deleted OUTSIDE setup -- the expiry warnings are NEVER closed on that path (nobody
    # renewed anything; the certificate is simply gone), they stay open as they were
    $ro = [bool](-not $f.enabled -and $f.Contains('removedOutside'))
    if ($ro) { foreach ($k in @($prev.Keys)) { $next[$k] = $prev[$k] } }
    foreach ($k in @($prev.Keys)) { if (-not $next.ContainsKey($k)) { $closed.Add($k) } }
    # CUSTOMER-TRUST-LAYER-1 point 7: the two conditions -- "set but not mounted on <app/job>" and "set but unreadable" (invalid
    # blocks). Each fires ONCE when it opens and CLOSES by itself when it is fixed (or the layer is taken off).
    $prevC = ConvertTo-PimCtConditionState $State
    $nextC = @{}
    # the secret is set but this run could NOT read it -- its own warning (the not-mounted list is then only a
    # placeholder that keeps the card from showing green, so it does not fire)
    $unr = [bool]($f.enabled -and $f.Contains('unreadable'))
    if ($unr) {
        $nextC['unreadable'] = @{ detail = "$($f.unreadableReason)"; firedUtc = $(if ($prevC.ContainsKey('unreadable')) { "$($prevC['unreadable'].firedUtc)" } else { Format-PimCtUtc $now }) }
        if (-not $prevC.ContainsKey('unreadable')) { $fire.Add(@{ kind = 'unreadable'; reason = "$($f.unreadableReason)"; thumbprint = ''; subject = ''; notAfter = ''; threshold = -1; daysLeft = 0 }) }
    }
    if ($unr -and $prevC.ContainsKey('not-mounted')) { $nextC['not-mounted'] = $prevC['not-mounted'] }
    if (-not $unr -and $f.enabled -and @($f.notMounted).Count) {
        $nextC['not-mounted'] = @{ detail = (@($f.notMounted) -join ', '); firedUtc = $(if ($prevC.ContainsKey('not-mounted')) { "$($prevC['not-mounted'].firedUtc)" } else { Format-PimCtUtc $now }) }
        if (-not $prevC.ContainsKey('not-mounted')) { $fire.Add(@{ kind = 'not-mounted'; names = @($f.notMounted); thumbprint = ''; subject = ''; notAfter = ''; threshold = -1; daysLeft = 0 }) }
    }
    if ($ro) {
        $nextC['removed-outside'] = @{ detail = (@($f.removedNames) -join ', '); firedUtc = $(if ($prevC.ContainsKey('removed-outside')) { "$($prevC['removed-outside'].firedUtc)" } else { Format-PimCtUtc $now }) }
        if (-not $prevC.ContainsKey('removed-outside')) { $fire.Add(@{ kind = 'removed-outside'; names = @($f.removedNames); thumbprint = ''; subject = ''; notAfter = ''; threshold = -1; daysLeft = 0 }) }
    }
    if ($f.enabled -and [int]$f.invalidBlocks -gt 0) {
        $nextC['invalid'] = @{ detail = "$([int]$f.invalidBlocks)"; firedUtc = $(if ($prevC.ContainsKey('invalid')) { "$($prevC['invalid'].firedUtc)" } else { Format-PimCtUtc $now }) }
        if (-not $prevC.ContainsKey('invalid')) { $fire.Add(@{ kind = 'invalid'; count = [int]$f.invalidBlocks; thumbprint = ''; subject = ''; notAfter = ''; threshold = -1; daysLeft = 0 }) }
    }
    foreach ($k in @($prevC.Keys)) { if (-not $nextC.ContainsKey($k)) { $closed.Add($k) } }
    $changed = ($fire.Count -gt 0 -or $closed.Count -gt 0 -or @($next.Keys | Where-Object { -not $prev.ContainsKey($_) }).Count -gt 0 -or
                @($nextC.Keys | Where-Object { "$($nextC[$_].detail)" -ne $(if ($prevC.ContainsKey($_)) { "$($prevC[$_].detail)" } else { '' }) }).Count -gt 0)
    return @{ fire = @($fire.ToArray()); closed = @($closed.ToArray()); state = @{ certs = $next; conditions = $nextC }; changed = [bool]$changed }
}

function ConvertTo-PimCtConditionState {
    <# PURE. The stored open condition warnings -> @{ 'not-mounted' | 'invalid' | 'unreadable' | 'removed-outside' = @{ detail; firedUtc } }. #>
    param([AllowNull()][object]$State)
    $out = @{}
    $c = Get-PimCtField (ConvertFrom-PimCtStored $State) 'conditions'
    foreach ($k in @('not-mounted', 'invalid', 'unreadable', 'removed-outside')) {
        $v = Get-PimCtField $c $k
        if ($null -ne $v) { $out[$k] = @{ detail = "$(Get-PimCtField $v 'detail')"; firedUtc = "$(Get-PimCtField $v 'firedUtc')" } }
    }
    return $out
}

function Get-PimCustomerTrustAlertText {
    <#
      PURE. The words of ONE warning (customer-visible): @{ title; headline; problem; todo; detail }.
      every value from the customer's certificate (its subject), from Azure (app / job names) or from an error (the reason) is
      HTML-ENCODED exactly once in every field that goes into a mail as HTML, and left plain where the mail template encodes it:
        title           fixed words only (no customer value)
        problem, todo   PLAIN -- the alert mail encodes them (PIM-MailLayout.ps1 Add-PimAlertMailTokens: AlertProblem /
                        AlertTodo / AlertHeading / AlertSummary through ConvertTo-PimMailText); encoding here would show "&lt;"
        headline        HTML-ENCODED -- AlertHeadline goes into a customer-edited template as it is (PIM-Notify.ps1
                        ConvertTo-PimNotifyRendering replaces {{tokens}} raw)
        detail          HTML -- every value encoded (AlertDetail is HTML: PIM-Notify.ps1 AlertTable, the model's detailHtml)
      The findings line (Invoke-PimCustomerTrustCheckJob) stays plain: the mail encodes each finding (ConvertTo-PimAlertFindingRows).
    #>
    param([Parameter(Mandatory)][hashtable]$Fire)
    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
    $done = { param($title, $problem, $todo, $extraHtml) @{ title = $title; headline = (& $enc $problem); problem = $problem; todo = $todo; detail = ((& $enc $problem) + $extraHtml + '<br><br>' + (& $enc $todo)) } }
    if ("$($Fire.kind)" -eq 'not-mounted') {
        $problem = "Your company's CA certificate for the firewall is set up in PIM Manager, but not on: $(@($Fire.names) -join ', '). Their connections through the firewall can fail."
        return (& $done 'The customer CA certificate is not on every part of PIM Manager' $problem 'Ask Invardia support to check the certificate setup for these parts of PIM Manager.' '')
    }
    if ("$($Fire.kind)" -eq 'unreadable') {
        $problem = "PIM Manager could not read your company's CA certificate for the firewall this time ($($Fire.reason)). Nothing was changed; it tries again on its next check."
        return (& $done 'PIM Manager could not read the customer CA certificate' $problem 'If this warning stays, ask Invardia support to check that PIM Manager may read the certificate.' '')
    }
    if ("$($Fire.kind)" -eq 'removed-outside') {
        $problem = "Your own CA certificate was deleted outside PIM Manager's setup. PIM no longer uses it, so your jobs can start ($(@($Fire.names) -join ', ')). PIM does not remove its read access to the certificate."
        return (& $done 'The customer CA certificate in PIM Manager was deleted outside setup' $problem 'To use a certificate again, ask Invardia support to set it up with you.' '')
    }
    if ("$($Fire.kind)" -eq 'invalid') {
        $problem = "$([int]$Fire.count) part(s) of the CA certificate file stored for your firewall cannot be used by PIM Manager."
        return (& $done 'Part of the customer CA certificate in PIM Manager cannot be used' $problem 'Ask Invardia support to set up the certificate file again.' '')
    }
    $when = "$($Fire.notAfter)".Substring(0, [Math]::Min(10, "$($Fire.notAfter)".Length))
    if ([int]$Fire.threshold -eq 0) {
        $title = 'A customer CA certificate in PIM Manager has expired'
        $problem = "The CA certificate '$($Fire.subject)' that PIM Manager trusts for your firewall expired on $when. Connections through the firewall can fail."
    } else {
        $title = "A customer CA certificate in PIM Manager expires in $([int]$Fire.threshold) days or less"
        $problem = "The CA certificate '$($Fire.subject)' that PIM Manager trusts for your firewall expires on $when."
    }
    $todo = 'Get the renewed CA certificate from your firewall team and ask Invardia support to update it in PIM Manager.'
    return (& $done $title $problem $todo ('<br><br>Certificate: ' + (& $enc $Fire.subject) + '<br>SHA-256 thumbprint: ' + (& $enc $Fire.thumbprint) + '<br>Expires: ' + (& $enc $Fire.notAfter)))
}

function Invoke-PimCustomerTrustCheckJob {
    <#
      The scheduler job 'trust-check' (every 6 h). Reads the recorded fact and the open warnings, mails each warning that
      fires (Alerting event 'customer-ca-cert', through the scheduler's alert sender), and stores the open warnings. Reports
      only: it changes nothing in Azure. Seams: -GetSetting { param($Name) } / -SetSetting { param($Name, $Json) } / -Send
      { param($Fire, $Text) } (default Send-PimJobAlertViaNotify). Never sends the PEM (the fact never holds it).
    #>
    param([object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf, [scriptblock]$GetSetting, [scriptblock]$SetSetting, [scriptblock]$Send)
    if (-not $GetSetting -or -not $SetSetting) {
        $cs = $null
        if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { try { $cs = Get-PimSqlSettingsConnectionString } catch { $cs = $null } }
        if (-not $cs) { throw '[trust-check] no SQL store -- the customer certificate fact cannot be read' }
        $script:PimCtJobCs = $cs
        if (-not $GetSetting) { $GetSetting = { param($n) Get-PimSqlSettingRaw -ConnectionString $script:PimCtJobCs -Name $n } }
        if (-not $SetSetting) { $SetSetting = { param($n, $j) Set-PimSqlSetting -ConnectionString $script:PimCtJobCs -Name $n -ValueJson $j } }
    }
    $script:PimCtMailCount = New-PimMailCount
    if (-not $Send) {
        $Send = { param($fireItem, $text)
            if (-not (Get-Command Send-PimJobAlertViaNotify -ErrorAction SilentlyContinue)) { return $false }
            $am = @{}
            if (Get-Command Get-PimAlertMailArgs -ErrorAction SilentlyContinue) {
                $am = Get-PimAlertMailArgs -Command 'Send-PimJobAlertViaNotify' -Who 'Customer' -Status "Needs customer's action" -Problem $text.problem -Todo $text.todo `
                        -Findings @(@{ kind = 'Customer CA certificate'; name = $(if ("$($fireItem.thumbprint)") { "{0} (SHA-256 {1}), expires {2}" -f $fireItem.subject, $fireItem.thumbprint, $fireItem.notAfter } else { "$($fireItem.subject)" }) })
            }
            # MAIL-COUNT-TRUE-1: only a mail that went out counts; anything else is tried again next run
            $mc = Send-PimJobAlertCounted -Alert (@{ Event = (Get-PimCustomerTrustAlertEvent); Title = $text.title; Detail = $text.detail; LinkTab = 'support'; DebounceMinutes = 0; Headline = $text.headline; Action = $text.todo } + $am)
            Add-PimMailCount -Count $script:PimCtMailCount -More $mc
            return ([int]$mc.sent -gt 0)
        }
    }
    $fact = & $GetSetting (Get-PimCustomerTrustStateSettingName)
    $state = & $GetSetting (Get-PimCustomerTrustAlertSettingName)
    $d = Get-PimCustomerTrustExpiryDecision -Fact $fact -State $state -NowUtc $NowUtc
    $sent = 0
    if (-not $WhatIf) {
        # a warning counts as FIRED only when its send succeeded; a failed or throwing send puts the entry
        # back as it was, so the next run tries it again
        $prevCerts = ConvertTo-PimCtAlertState $state; $prevConds = ConvertTo-PimCtConditionState $state
        foreach ($fi in @($d.fire)) {
            $tx = Get-PimCustomerTrustAlertText -Fire $fi
            if ("$($fi.kind)" -in @('not-mounted', 'invalid', 'unreadable', 'removed-outside')) { $fi['subject'] = $(if ($fi.kind -eq 'invalid') { 'the stored certificate file' } elseif ($fi.kind -eq 'unreadable') { 'the certificate could not be read' } elseif ($fi.kind -eq 'removed-outside') { 'deleted outside setup' } else { "not on: $(@($fi.names) -join ', ')" }) }
            $ok = $false
            try { $ok = [bool](& $Send $fi $tx) } catch { $ok = $false; Write-Warning "[trust-check] the warning could not be sent (tried again next run): $($_.Exception.Message)" }
            if ($ok) { $sent++; continue }
            $d.changed = $true
            if ("$($fi.kind)" -in @('not-mounted', 'invalid', 'unreadable', 'removed-outside')) {
                if ($prevConds.ContainsKey($fi.kind)) { $d.state.conditions[$fi.kind] = $prevConds[$fi.kind] } else { $d.state.conditions.Remove($fi.kind) }
            } else {
                if ($prevCerts.ContainsKey($fi.thumbprint)) { $d.state.certs[$fi.thumbprint] = $prevCerts[$fi.thumbprint] } else { $d.state.certs.Remove($fi.thumbprint) }
            }
        }
        if ($d.changed) { & $SetSetting (Get-PimCustomerTrustAlertSettingName) ([pscustomobject]$d.state | ConvertTo-Json -Depth 6 -Compress) }
    }
    $set = ConvertTo-PimCustomerTrustFact -Fact $fact
    $what = if ($null -eq $set) { 'not read yet' } elseif ($set.enabled) { "set, $(@($set.certs).Count) certificate(s)" } else { 'not set' }
    return (Complete-PimJobMailResult -Job 'trust-check' -WarnOnly -Count $script:PimCtMailCount -Result ([pscustomobject]@{ ran = $true; whatIf = [bool]$WhatIf; fired = @($d.fire).Count; sent = $sent; closed = @($d.closed).Count
        detail = ("trust-check: customer CA certificates {0}; {1} warning(s) due, {2} closed" -f $what, @($d.fire).Count, @($d.closed).Count) }))
}

function ConvertTo-PimCustomerTrustView {
    <#
      PURE. The read-only model of the Manager's "Customer certificates" card (Support > About): on / off, each certificate's
      subject / SHA-256 thumbprint / expiry / days left, the apps and jobs where it is set but not mounted, and the open
      warnings. No PEM, no edit action -- the layer is changed only by Invardia support with the setup script.
    #>
    param([AllowNull()][object]$Fact, [AllowNull()][object]$Alerts, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime()
    $f = ConvertTo-PimCustomerTrustFact -Fact $Fact
    $how = 'Set up and changed only by Invardia support together with you (Set-PimCustomerTrustCa.ps1). There is no switch in PIM Manager.'
    if ($null -eq $f) { return [ordered]@{ ok = $true; known = $false; set = $false; readUtc = ''; certs = @(); notMounted = @(); invalidBlocks = 0; alerts = @(); note = 'Not read yet: the update check records it.'; how = $how } }
    $certs = @(foreach ($c in @($f.certs)) {
        $days = [int][Math]::Floor(((ConvertTo-PimCtUtc $c.notAfter) - $now).TotalDays)
        $cv = [ordered]@{ subject = $c.subject; thumbprint = $c.thumbprint; notAfter = $c.notAfter; daysLeft = $days; status = $(if ($days -lt 0) { 'expired' } elseif ($days -le 30) { 'expiring' } else { 'ok' }) }
        # CUSTOMER-TRUST-LAYER-1 v7 point 4: an accepted-weak root shows CT-GUI-WEAK, word for word; any other certificate none
        if ($c.Contains('weakBits')) { $cv['weakBits'] = [int]$c.weakBits; $cv['weak'] = (Get-PimCtWeakText -Id 'CT-GUI-WEAK' -Subject "$($c.subject)" -Bits ([int]$c.weakBits)) }
        $cv
    })
    $st = ConvertTo-PimCtAlertState $Alerts
    $al = @(foreach ($k in @($st.Keys | Sort-Object)) {
        $e = $st[$k]
        $t = if (@($e.fired).Count) { [int](@($e.fired) | Sort-Object | Select-Object -First 1) } else { 30 }
        [ordered]@{ thumbprint = $k; subject = $e.subject; notAfter = $e.notAfter; threshold = $t; firedUtc = $e.firedUtc
                    text = $(if ($t -eq 0) { "Expired $("$($e.notAfter)".Substring(0, [Math]::Min(10, "$($e.notAfter)".Length)))" } else { "Expires in $t days or less" }) }
    })
    $cs = ConvertTo-PimCtConditionState $Alerts
    if ($cs.ContainsKey('not-mounted')) { $al += [ordered]@{ thumbprint = ''; subject = 'Set but not mounted'; notAfter = ''; threshold = -1; firedUtc = $cs['not-mounted'].firedUtc; text = "Not on: $($cs['not-mounted'].detail)" } }
    if ($cs.ContainsKey('invalid')) { $al += [ordered]@{ thumbprint = ''; subject = 'Set but unreadable'; notAfter = ''; threshold = -1; firedUtc = $cs['invalid'].firedUtc; text = "$($cs['invalid'].detail) part(s) of the stored file cannot be used" } }
    if ($f.Contains('unreadable')) { $al += [ordered]@{ thumbprint = ''; subject = 'Set but not read'; notAfter = ''; threshold = -1; firedUtc = $f.readUtc; text = "The update check could not read the certificate this time ($($f.unreadableReason)). Nothing was changed." } }
    if ($f.Contains('removedOutside')) { $al += [ordered]@{ thumbprint = ''; subject = 'Deleted outside setup'; notAfter = ''; threshold = -1; firedUtc = $f.readUtc; text = "The certificate was deleted outside PIM Manager's setup. PIM no longer uses it ($(@($f.removedNames) -join ', ')). PIM does not remove its read access to it. To use a certificate again, ask Invardia support to set it up with you." } }
    $note = if ($f.Contains('removedOutside')) { 'Deleted outside setup: PIM no longer uses it. PIM does not remove its read access.' } elseif ($f.Contains('unreadable')) { 'Set, but not read this time: nothing was changed.' } elseif (-not $f.enabled) { 'Off: no customer CA certificate is set.' } elseif (@($f.notMounted).Count) { 'Set, but not mounted on every app and job.' } else { 'On.' }
    return [ordered]@{ ok = $true; known = $true; set = [bool]$f.enabled; readUtc = $f.readUtc; certs = [object[]]@($certs); notMounted = [string[]]@($f.notMounted)
                       invalidBlocks = [int]$f.invalidBlocks; alerts = [object[]]@($al); note = $note; how = $how }
}

function Test-PimCtLayerPresent {
    <#
      PURE, PowerShell 5.1-safe, NO helper needed. Does ONE app / job (its ARM object as read) carry any part of the customer CA
      layer: a template volume named 'customer-trust' or a configuration secret named 'customer-trust-ca'?
    #>
    param([AllowNull()][object]$Resource)
    $p = Get-PimCtField $Resource 'properties'
    foreach ($v in @(Get-PimCtField (Get-PimCtField $p 'template') 'volumes')) { if ($v -and "$(Get-PimCtField $v 'name')" -eq 'customer-trust') { return $true } }
    foreach ($s in @(Get-PimCtField (Get-PimCtField $p 'configuration') 'secrets')) { if ($s -and "$(Get-PimCtField $s 'name')" -eq (Get-PimCustomerTrustSecretName)) { return $true } }
    return $false
}

function Get-PimCtSetupGuard {
    <#
      PURE, 5.1-safe. A setup run that CANNOT keep the layer (Windows PowerShell 5.1: the helper needs PowerShell 7) must not
      rewrite an app / job that carries it. -Resources: the install's apps + jobs as read; -CanKeep: the run can keep it.
      @{ refuse; names; message } -- refuse = at least one carries it and the run cannot keep it.
    #>
    param([AllowEmptyCollection()][object[]]$Resources = @(), [bool]$CanKeep)
    $names = @(@($Resources | Where-Object { $_ -and (Test-PimCtLayerPresent -Resource $_) }) | ForEach-Object { "$(Get-PimCtField $_ 'name')" })
    $refuse = (-not $CanKeep) -and $names.Count -gt 0
    $msg = if ($refuse) { "the customer CA layer is set up here (on: $($names -join ', ')); run setup from PowerShell 7 so it is kept. Nothing was written." } else { '' }
    return @{ refuse = [bool]$refuse; names = [string[]]$names; message = $msg }
}
function Assert-PimCtSetupCanKeep {
    <#
      5.1-safe. a setup / deploy script that CANNOT carry the customer CA layer into its writes (Windows
      PowerShell 5.1, or the PowerShell 7 library not loaded) must not write an app / job that carries it. Call it at the START of
      the script, after sign-in, BEFORE any write: -Arm { param($Method, $Path, $Body) } (ARM GET; the path carries its
      api-version), the install's resource group. When the layer is on any of its apps / jobs and the carry cannot run, it THROWS
      "REFUSED: the customer CA layer is set up here ...; run setup from PowerShell 7 so it is kept. Nothing was written." A list
      that cannot be read throws as well (fail closed); ONLY a resource group that does not exist yet (ResourceGroupNotFound / a
      bare 404 on the RG-scoped list) is no layer -- a wrong subscription or any other error is REFUSED.
      -CanKeep: default = the carry function is loaded (Add-PimCtLayerToJobWrite, engine\_shared\PIM-CustomerTrust.ps1).
      Returns the guard (@{ refuse; names; message }) when it does not refuse.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [bool]$CanKeep = [bool](Get-Command Add-PimCtLayerToJobWrite -ErrorAction SilentlyContinue))
    if ($CanKeep) { return @{ refuse = $false; names = @(); message = '' } }
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App"
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($kind in @('containerApps', 'jobs')) {
        $next = "$rg/$kind`?api-version=2025-01-01"; $guard = 0
        while ($next -and $guard -lt 50) {
            $guard++; $r = $null; $err = $null
            try { $r = & $Arm 'GET' $next $null } catch { $err = "$($_.Exception.Message)" }
            if ($err) {
                # ONLY the resource group not existing yet counts as "no layer" -- ResourceGroupNotFound, or a
                # bare HTTP 404 on this RG-scoped list that names no other cause; anything else (a wrong subscription, no right, a
                # throttle) stops the run (fail closed)
                $rgGone = ($err -match 'ResourceGroupNotFound') -or ($err -match '\b404\b' -and $err -notmatch '(?i)subscription|[a-z]+NotFound|authoriz|forbidden|denied')
                if ($rgGone) { break }
                throw "REFUSED: the customer CA layer could not be checked before writing ($((($err -split "`n")[0]))). Nothing was written." }
            $next = $null
            foreach ($x in @(Get-PimCtField $r 'value')) { if ($null -ne $x) { $all.Add($x) } }
            $nl = Get-PimCtField $r 'nextLink'; if ($nl) { $next = "$nl" }
        }
    }
    $g = Get-PimCtSetupGuard -Resources @($all.ToArray()) -CanKeep $false
    if ($g.refuse) { throw "REFUSED: $($g.message)" }
    return $g
}
function Add-PimCtLayerToResource {
    <#
      5.1-safe entry for a deploy script's FULL-body write of a PIM job / app: -Resource is the body
      (@{ properties = @{ configuration; template } ... }). PowerShell 7 with engine\_shared\PIM-CustomerTrust.ps1 loaded: the
      layer the resource carries NOW rides into -Resource.properties (Add-PimCtLayerToJobWrite; it throws REFUSED when it cannot).
      Otherwise (5.1, or the library not loaded): Assert-PimCtSetupCanKeep -- throws REFUSED when the layer is on any PIM app / job.
      Returns -Resource (its properties replaced when the layer was carried).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$Name, [string]$Kind = 'job', [Parameter(Mandatory)][System.Collections.IDictionary]$Resource, [string]$VaultName = '')
    if (-not (Get-Command Add-PimCtLayerToJobWrite -ErrorAction SilentlyContinue)) {
        [void](Assert-PimCtSetupCanKeep -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -CanKeep $false)
        return $Resource
    }
    $Resource['properties'] = Add-PimCtLayerToJobWrite -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -Kind $Kind -Properties $Resource['properties'] -VaultName $VaultName
    return $Resource
}
