# PIM4EntraPS -- change queue + full/delta run modes.
# Dot-sourced by PIM-Functions.psm1 and standalone by the pim-manager.
#
# Problem: today a run reconciles EVERYTHING (1-2 hours before a single change
# shows up). Fix: the GUI "commit" ENQUEUES only the changed items; the engine
# drains the queue fast (DELTA), instead of a full sweep (FULL).
#
# Pure, storage-agnostic core (change records + net-fold + ordered apply plan),
# fully testable offline. Persistence is a thin adapter (JSON file now; the SQL
# queue table lands with the SQL-only data layer -- Get-PimChangeQueueDdl below).
#
# A change record:
#   @{ id; entity; key; op(Create|Update|Remove); payload; enqueuedUtc; by; status }
# entity = a definitions/assignments base (e.g. PIM-Definitions-Tasks); key = the
# row's natural key within that base.

Set-StrictMode -Off

# Apply ORDER: definitions before the assignments that reference them; within a
# pass, creates/updates before removes; assignment removes before definition
# removes (so you never orphan a binding). Lower rank applies first.
function Get-PimEntityOrderRank {
    param([string]$Entity)
    $e = "$Entity".ToLowerInvariant()
    if ($e -like '*definitions*') { return 0 }
    if ($e -like '*assignments*') { return 1 }
    return 2
}

function New-PimChange {
    <#
      §65 -- Kind/Origin default to the ORIGINAL behaviour (DesiredState + Proposal) so every
      existing caller keeps its exact semantics without being touched. A caller that means
      something else must say so, which is the point: an imperative action or an operator-authorised
      entry is never produced by accident.

      🔒 status ALWAYS starts 'pending'. Nothing here can mint a pre-committed entry -- committing
      is an operator act on a stored row (§65.7), not a property of construction. If this ever grows
      a -Status parameter, the commit gate has been bypassed.
    #>
    param(
        [Parameter(Mandatory)][string]$Entity,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][ValidateSet('Create','Update','Remove')][string]$Op,
        [object]$Payload,
        [string]$By = "$env:USERNAME",
        [string]$EnqueuedUtc,
        [ValidateSet('DesiredState','Action')][string]$Kind = 'DesiredState',
        [ValidateSet('Proposal','Authorised')][string]$Origin = 'Proposal',
        # Why the operator asked for it. Carried for revokes because the Graph call already demands
        # one, and an audit trail that loses it is worse than the synchronous call it replaced.
        [string]$Justification = ''
    )
    if (-not $EnqueuedUtc) { $EnqueuedUtc = ([datetime]::UtcNow).ToString('o') }
    return [pscustomobject]@{
        id = [guid]::NewGuid().ToString(); entity = "$Entity"; key = "$Key"; op = "$Op"
        payload = $Payload; enqueuedUtc = "$EnqueuedUtc"; by = "$By"; status = 'pending'
        kind = "$Kind"; origin = "$Origin"; justification = "$Justification"
        committedBy = ''; committedUtc = ''; attempts = 0; lastError = ''; appliedUtc = ''
    }
}

# Fold a chronological list of changes on the SAME (entity,key) to its NET op:
#   Create then Remove   -> (none, cancelled)
#   Create then Update   -> Create (payload from the update)
#   Update then Remove   -> Remove
#   Remove then Create   -> Update (re-add)
#   last write wins for payload otherwise
function Resolve-PimNetChange {
    param([Parameter(Mandatory)][object[]]$Changes)
    $ordered = @($Changes | Sort-Object { $_.enqueuedUtc })
    $netOp = $null; $payload = $null; $first = $ordered[0]
    foreach ($c in $ordered) {
        switch ("$($c.op)") {
            'Create' { if ($netOp -eq 'Remove') { $netOp = 'Update' } else { $netOp = 'Create' }; $payload = $c.payload }
            'Update' { if ($netOp -eq 'Create') { $netOp = 'Create' } elseif ($netOp -eq 'Remove') { $netOp = 'Update' } else { $netOp = 'Update' }; $payload = $c.payload }
            'Remove' { if ($netOp -eq 'Create') { $netOp = $null; $payload = $null } else { $netOp = 'Remove'; $payload = $c.payload } }
        }
    }
    if (-not $netOp) { return $null }   # cancelled out
    return [pscustomobject]@{
        entity = "$($first.entity)"; key = "$($first.key)"; op = $netOp; payload = $payload
        by = "$($ordered[-1].by)"; enqueuedUtc = "$($ordered[-1].enqueuedUtc)"
    }
}

# Collapse a raw queue to net changes (dedup per entity|key, cancellations dropped).
function Get-PimQueueNetChanges {
    param([object[]]$Queue = @())
    $groups = @{}
    foreach ($c in @($Queue)) {
        $k = ("$($c.entity)|$($c.key)").ToLowerInvariant()
        if (-not $groups.ContainsKey($k)) { $groups[$k] = New-Object System.Collections.Generic.List[object] }
        $groups[$k].Add($c)
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($k in $groups.Keys) {
        $net = Resolve-PimNetChange -Changes $groups[$k].ToArray()
        if ($net) { $out.Add($net) }
    }
    return $out.ToArray()
}

# Ordered apply plan from a queue: net changes sorted by entity rank then op
# (Create/Update before Remove within definitions; for removes, assignments before
# definitions via descending entity rank).
function Get-PimQueueApplyPlan {
    param([object[]]$Queue = @())
    $net = @(Get-PimQueueNetChanges -Queue $Queue)
    $opRank = @{ Create = 0; Update = 0; Remove = 1 }
    $creates = @($net | Where-Object { $_.op -ne 'Remove' } | Sort-Object { Get-PimEntityOrderRank $_.entity }, { "$($_.key)" })
    # removes apply in REVERSE entity order (assignments before definitions)
    $removes = @($net | Where-Object { $_.op -eq 'Remove' } | Sort-Object { - (Get-PimEntityOrderRank $_.entity) }, { "$($_.key)" })
    return @($creates + $removes)
}

# Run set for the engine: DELTA = just the queue's net plan; FULL = upsert
# (Create/Update) changes for EVERY desired item (full reconcile). $DesiredItems
# rows are objects with .entity + .key (+ payload = the row).
function Get-PimRunSet {
    param(
        [Parameter(Mandatory)][ValidateSet('Full','Delta')][string]$Mode,
        [object[]]$Queue = @(),
        [object[]]$DesiredItems = @()
    )
    if ($Mode -eq 'Delta') { return @(Get-PimQueueApplyPlan -Queue $Queue) }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($d in @($DesiredItems)) {
        $out.Add([pscustomobject]@{ entity = "$($d.entity)"; key = "$($d.key)"; op = 'Update'; payload = $d.payload; by = 'full-run'; enqueuedUtc = ([datetime]::UtcNow).ToString('o') })
    }
    return @($out.ToArray() | Sort-Object { Get-PimEntityOrderRank $_.entity }, { "$($_.key)" })
}

# --- persistence: SQL pim.ChangeQueue ONLY ------------------------------------
# 🔴 IMP-40 (§33.28): Read-/Add-/Clear-PimChangeQueue kept the queue in a JSON FILE. Nothing in v2 read it,
# and the one writer -- the scheduler's discovery handler, on a SQL failure -- wrote proposals into a file that
# is EPHEMERAL in a container and that queue-apply never drains, so they were lost while the job reported
# success. PIM v2 is SQL-only: the queue is pim.ChangeQueue (Add-PimSqlQueueChange / Get-PimSqlQueue,
# PIM-SqlStore.ps1), and a failed enqueue FAILS the job. The file functions are gone so nothing can reach for them.

# SQL queue table DDL (Phase-6 SQL-only data layer will create this).
function Get-PimChangeQueueDdl {
    <#
      §65 -- THE QUEUE IS A SHARED REVIEW SURFACE, not an internal staging buffer.

      Two dimensions the original table could not express, and one lifecycle:

        Kind   DesiredState : Payload IS a pim.Rows row (today's behaviour)
               Action       : Payload is an imperative directory operation (revoke, TAP reset,
                              session revoke) that is NEVER written to pim.Rows
        Origin Proposal     : discovery proposed it
               Authorised   : an operator action in the GUI created it

      🔒 ORIGIN DOES NOT GRANT THE RIGHT TO APPLY -- THE COMMIT DOES (§65.7). Only Status='committed'
      is drained, which is what keeps BUG-135's "propose-don't-auto-map" rule intact: a discovery
      proposal is never applied because nobody committed it, not because the queue refuses its kind.

      🔒 EVERY DEFAULT PRESERVES TODAY'S BEHAVIOUR. An existing row backfills to
      DesiredState + Proposal + pending, so nothing already queued starts draining because this
      shipped. Asserted in tests/Test-PimChangeQueue.ps1, not reasoned about.

      🪤 THE COLUMNS BELOW ARE WHY BUG-152 WAS UNFIXABLE IN PLACE. With one Status for the whole
      batch and no per-entry outcome, "retry what failed" had nothing to retry FROM -- see
      Invoke-PimSqlCommit's old blanket `UPDATE ... WHERE Status='pending'`.
    #>
    return @"
IF SCHEMA_ID('pim') IS NULL BEGIN BEGIN TRY EXEC ('CREATE SCHEMA pim AUTHORIZATION dbo'); END TRY BEGIN CATCH IF SCHEMA_ID('pim') IS NULL EXEC ('CREATE SCHEMA pim'); END CATCH END;
IF OBJECT_ID('pim.ChangeQueue') IS NULL
CREATE TABLE pim.ChangeQueue (
    Id           UNIQUEIDENTIFIER NOT NULL PRIMARY KEY DEFAULT NEWID(),
    Entity       NVARCHAR(100)  NOT NULL,
    [Key]        NVARCHAR(400)  NOT NULL,
    Op           NVARCHAR(10)   NOT NULL CONSTRAINT CK_ChangeQueue_Op CHECK (Op IN ('Create','Update','Remove')),
    Payload      NVARCHAR(MAX)  NULL,         -- JSON
    EnqueuedUtc  DATETIME2      NOT NULL CONSTRAINT DF_ChangeQueue_Enq DEFAULT SYSUTCDATETIME(),
    [By]         NVARCHAR(200)  NULL,
    Status       NVARCHAR(20)   NOT NULL CONSTRAINT DF_ChangeQueue_Status DEFAULT 'pending'
);
-- §65 columns, added idempotently so an EXISTING store (internal already has this table) migrates
-- in place. A NOT NULL column with a DEFAULT backfills every existing row, which is what makes the
-- "nothing already queued starts draining" guarantee true rather than aspirational.
IF COL_LENGTH('pim.ChangeQueue','Kind') IS NULL
    ALTER TABLE pim.ChangeQueue ADD Kind NVARCHAR(20) NOT NULL
        CONSTRAINT DF_ChangeQueue_Kind DEFAULT 'DesiredState';
IF COL_LENGTH('pim.ChangeQueue','Origin') IS NULL
    ALTER TABLE pim.ChangeQueue ADD Origin NVARCHAR(20) NOT NULL
        CONSTRAINT DF_ChangeQueue_Origin DEFAULT 'Proposal';
IF COL_LENGTH('pim.ChangeQueue','Justification') IS NULL
    ALTER TABLE pim.ChangeQueue ADD Justification NVARCHAR(1000) NULL;
IF COL_LENGTH('pim.ChangeQueue','CommittedBy') IS NULL
    ALTER TABLE pim.ChangeQueue ADD CommittedBy NVARCHAR(200) NULL;
IF COL_LENGTH('pim.ChangeQueue','CommittedUtc') IS NULL
    ALTER TABLE pim.ChangeQueue ADD CommittedUtc DATETIME2 NULL;
IF COL_LENGTH('pim.ChangeQueue','Attempts') IS NULL
    ALTER TABLE pim.ChangeQueue ADD Attempts INT NOT NULL
        CONSTRAINT DF_ChangeQueue_Attempts DEFAULT 0;
IF COL_LENGTH('pim.ChangeQueue','LastAttemptUtc') IS NULL
    ALTER TABLE pim.ChangeQueue ADD LastAttemptUtc DATETIME2 NULL;
IF COL_LENGTH('pim.ChangeQueue','LastError') IS NULL
    ALTER TABLE pim.ChangeQueue ADD LastError NVARCHAR(MAX) NULL;
IF COL_LENGTH('pim.ChangeQueue','AppliedUtc') IS NULL
    ALTER TABLE pim.ChangeQueue ADD AppliedUtc DATETIME2 NULL;
-- The applying identity, so a drain can be attributed to ca-pim-tick vs a host run (§64.7 trap 1:
-- the runtime identity is the one fact every wrong diagnosis this month started by assuming).
IF COL_LENGTH('pim.ChangeQueue','AppliedBy') IS NULL
    ALTER TABLE pim.ChangeQueue ADD AppliedBy NVARCHAR(200) NULL;
-- DISCARD (2026-09-12): an operator removes a stale pending/failed entry from the open work WITHOUT
-- deleting it (section 65.8 retains history). Additive + nullable, so an unmigrated store is unaffected.
IF COL_LENGTH('pim.ChangeQueue','DiscardedBy') IS NULL
    ALTER TABLE pim.ChangeQueue ADD DiscardedBy NVARCHAR(200) NULL;
IF COL_LENGTH('pim.ChangeQueue','DiscardedUtc') IS NULL
    ALTER TABLE pim.ChangeQueue ADD DiscardedUtc DATETIME2 NULL;
IF COL_LENGTH('pim.ChangeQueue','DiscardReason') IS NULL
    ALTER TABLE pim.ChangeQueue ADD DiscardReason NVARCHAR(1000) NULL;

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_ChangeQueue_Pending' AND object_id=OBJECT_ID('pim.ChangeQueue'))
    CREATE INDEX IX_ChangeQueue_Pending ON pim.ChangeQueue (Status, EnqueuedUtc);
-- The drain's own predicate (Status + Kind), so claiming work does not scan the whole queue.
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_ChangeQueue_Drain' AND object_id=OBJECT_ID('pim.ChangeQueue'))
    CREATE INDEX IX_ChangeQueue_Drain ON pim.ChangeQueue (Status, Kind, EnqueuedUtc);
"@
}

# The queue's vocabulary, in ONE place so a typo cannot invent a state. Every consumer -- the GUI,
# the drain, the gates -- validates against these rather than matching strings inline.
function Get-PimQueueVocabulary {
    return [pscustomobject]@{
        Kinds    = @('DesiredState','Action')
        Origins  = @('Proposal','Authorised')
        # pending   -> nobody has committed it yet; NEVER drained (this is BUG-135's rule)
        # committed -> an operator selected it; the drain will claim it
        # applying  -> CLAIMED by a drain and in flight. Only ACTIONS reach this state: a directory
        #              call cannot be rolled back the way a pim.Rows write can, so the claim happens
        #              BEFORE the effect. A row stuck here means a drain died mid-action -- which is
        #              exactly what you want to be able to see, rather than having a second drain
        #              silently re-issue the same revoke.
        # applied   -> the effect was re-read and CONFIRMED (§65.8: not "the POST returned 200")
        # failed    -> attempts exhausted, or terminal; RETAINED and surfaced, never deleted
        # discarded -> an operator took a pending/failed entry OUT of the open work, with a reason;
        #              RETAINED (never deleted) and never drained -- the drain only claims 'committed'
        Statuses = @('pending','committed','applying','applied','failed','discarded')
        Terminal = @('applied','failed','discarded')
    }
}

# ---- KEEP-NEWER-QUEUE-1: a queued change is written on the line as it is NOW -----------------------------------------
function ConvertTo-PimQueueFieldText {
    # PURE. One value of a line as text that can be compared: a moment in UTC, '' for nothing.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return $(if ($Value.Kind -eq [DateTimeKind]::Local) { $Value.ToUniversalTime() } else { $Value }).ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [string] -or $Value -is [ValueType]) { return "$Value".Trim() }
    return ($Value | ConvertTo-Json -Depth 8 -Compress)
}

function Get-PimQueueField {
    # PURE. One field of a line (or $null for no line), as text.
    param([AllowNull()][object]$Line, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Line) { return '' }
    $p = $Line.PSObject.Properties[$Name]; if ($p) { return (ConvertTo-PimQueueFieldText $p.Value) }
    return ''
}

function Test-PimQueueOffboards {
    <# PURE. Does this waiting change switch the person of this line off, and is that not so on the line yet? A change that was closed as "not done, because ..." waits no more. #>
    param([Parameter(Mandatory)][object]$Change, [AllowNull()][object]$Row)
    if ("$($Change.entity)" -ne 'Account-Definitions-Admins' -or "$($Change.op)" -ne 'Update' -or $null -eq $Change.payload) { return $false }
    if ("$($Change.status)" -notin 'pending', 'committed', 'applying', 'failed') { return $false }
    if ("$($Change.status)" -eq 'failed' -and "$($Change.lastError)" -like 'not done, because*') { return $false }
    $status = Get-PimQueueField $Change.payload 'AccountStatus'
    if ($status -in 'Disabled', 'Revoked', 'Removed', 'Deleted' -and $status -ine (Get-PimQueueField $Row 'AccountStatus')) { return $true }
    $day = Get-PimQueueField $Change.payload 'AutoDisableDate'
    if (-not $day -or $day -eq (Get-PimQueueField $Row 'AutoDisableDate')) { return $false }
    $asked = [datetime]::UtcNow; try { $asked = [datetimeoffset]::Parse((ConvertTo-PimQueueFieldText $Change.enqueuedUtc), [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal').UtcDateTime } catch { }
    try { $end = ConvertTo-PimEndDateUtc -Value $Change.payload.AutoDisableDate } catch { return $true }   # nobody can read it: it may be one
    return ($null -ne $end -and $end -le $asked.AddMinutes(5))
}

function Test-PimQueueByAdministrator {
    <# PURE. Was this change of an account's end or status made by an administrator, as the change journal has it? An owner of a department, a job and an unknown author are not. #>
    param([AllowEmptyString()][string]$Source, [AllowEmptyString()][string]$By, [bool]$AsOwner)
    if ($AsOwner -or -not $By.Trim() -or $By -match '^\s*system') { return $false }
    if ($Source -in 'gui', 'undo', 'restore') { return $true }
    return ($Source -eq 'queue' -and $By -match '[@\\]')   # a change of a person that went through the list of changes; a job has no address
}

function Get-PimQueueWas {
    <#
      PURE. The line as the person had it when the change was queued, for every entry, also one that an older version queued: -Later is
      what the change journal has about this line since then, oldest first: { before; after; soon; older; by; at }. soon = within seconds
      of the queueing (two clocks); older = written by a change that was queued before this one, so it is no newer decision.
      Returns @{ was; by; at; takenBack }: was = $null when there was no line; by / at = who changed the line last since then;
      takenBack = who took the place back since then (Action became Remove), as text, '' = nobody; ended = the request portal ended its own
      hours on the line at the promised moment, which nobody decided (an end before that moment is somebody's decision);
      endBy / statusBy = the last change of the end / the status that an administrator made ({ line; by; at }), $null = no administrator did.
    #>
    param([Parameter(Mandatory)][object]$Change, [AllowNull()][object]$Now, [AllowEmptyCollection()][object[]]$Later = @())
    if (-not $Later.Count) { return @{ was = $Now; by = ''; at = ''; takenBack = ''; ended = $false } }
    $states = @(, $Later[0].before) + @($Later | ForEach-Object { , $_.after }); $at = 0
    # the queued line holds every field as it was read, so a state that differs in another field than the ones that are asked for is not the one
    $same = { param($s) if ($null -eq $s) { return $false }
        foreach ($p in $Change.payload.PSObject.Properties) { if ($p.Name -notin 'AccountStatus', 'AutoDisableDate', 'LeftBy', 'LeftUtc', 'Action' -and (Get-PimQueueField $s $p.Name) -cne (ConvertTo-PimQueueFieldText $p.Value)) { return $false } }; return $true }
    if ("$($Change.op)" -ne 'Create' -and $null -ne $Change.payload -and -not (& $same $states[0])) {
        for ($i = 1; $i -lt $states.Count; $i++) { if (($Later[$i - 1].soon -or $null -eq $states[0]) -and (& $same $states[$i])) { $at = $i; break } }
    }
    $was = $states[$at]; if ($null -ne $was) { $was = $was | Select-Object * }
    $o = @{ was = $was; by = ''; at = ''; takenBack = ''; ended = $false; endBy = $null; statusBy = $null }
    for ($i = $at; $i -lt $Later.Count; $i++) {
        $l = $Later[$i]
        if (-not $l.older) {
            $o.by = "$($l.by)"; $o.at = "$($l.at)"
            if ($null -ne $l.after -and (Test-PimQueueByAdministrator -Source "$($l.source)" -By "$($l.by)" -AsOwner ([bool]$l.asOwner))) {
                $mine = @{ line = $l.after; by = "$($l.by)"; at = "$($l.at)" }
                if ($null -eq $l.before -or (Get-PimQueueField $l.before 'AutoDisableDate') -ine (Get-PimQueueField $l.after 'AutoDisableDate')) { $o.endBy = $mine }
                if ($null -eq $l.before -or (Get-PimQueueField $l.before 'AccountStatus') -ine (Get-PimQueueField $l.after 'AccountStatus')) { $o.statusBy = $mine }
            }
            # the portal's job writes an end that was missing: it was promised already, so nobody changed the end
            if ("$($l.source)" -eq 'rfa-portal' -and $null -ne $o.was -and $null -ne $l.before -and -not (Get-PimQueueField $l.before 'RfaEndUtc') -and (Get-PimQueueField $l.after 'RfaEndUtc')) {
                $o.was | Add-Member -NotePropertyName RfaEndUtc -NotePropertyValue $l.after.RfaEndUtc -Force
            }
            if ((Get-PimQueueField $l.after 'Action') -ieq 'Remove' -and (Get-PimQueueField $l.before 'Action') -ine 'Remove') {
                $end = $null; try { $end = [datetimeoffset]::Parse((Get-PimQueueField $l.before 'RfaEndUtc'), [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal').UtcDateTime } catch { }
                if ("$($l.source)" -eq 'rfa-portal' -and $end -and $end -le ([datetime]$l.utc).AddMinutes(5)) { $o.ended = $true } else { $o.takenBack = "$($l.by) took it back on $($l.at)" }
            }
            continue
        }
        if ($null -eq $l.after) { $o.was = $null; continue }
        if ($null -eq $o.was) { $o.was = $l.after | Select-Object *; continue }
        foreach ($p in $l.after.PSObject.Properties) { if ((Get-PimQueueField $l.before $p.Name) -cne (ConvertTo-PimQueueFieldText $p.Value)) { $o.was | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force } }
    }
    return $o
}

function Resolve-PimQueueWrite {
    <#
      PURE. What a confirmed change of a list may write now. -Now: the line as it is stored ($null = none). -Was: Get-PimQueueWas.
      -KeptWhy: Get-PimQueueKeptWhy. -Others: the lines { key; line } on which this account stands under another name now.
      Returns { do; key; line; why }: write (line = the whole line to store), delete, nothing (it is as asked already), or notdone (why).
      key = the line it is about; it differs from the change's own only when the line of a person who leaves got another name.
      Only the fields the change is about are written. A field that somebody else changed since is never written over.
      A person who leaves: the switching off goes on when other fields changed, and when the status is another way of being off. It stops
      only for another account under this name, or when an administrator set a status that keeps the person, moved the last day later or took it
      away. What the owner of a department, a job or an unknown author changed there never keeps the person.
      An end date nobody can read keeps nobody.
    #>
    param([Parameter(Mandatory)][object]$Change, [AllowNull()][object]$Now, [Parameter(Mandatory)][hashtable]$Was, [string]$KeptWhy = '', [AllowEmptyCollection()][object[]]$Others = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $new = $Change.payload; $old = $Was.was; $op = "$($Change.op)"; $key = "$($Change.key)"
    $by = $(if ("$($Was.by)".Trim()) { " (changed by $($Was.by)$(if ("$($Was.at)") { ", $($Was.at)" }))" } else { '' })
    $out = { param($do, $line, $why) [pscustomobject]@{ do = $do; key = $key; line = $line; why = $why } }
    $moved = { param($f) (Get-PimQueueField $Now $f) -ine (Get-PimQueueField $old $f) }
    $take = { param([string[]]$fields) if (-not $fields.Count) { return (& $out 'nothing' $null '') }
        $line = $Now | Select-Object *; foreach ($f in $fields) { $line | Add-Member -NotePropertyName $f -NotePropertyValue $new.PSObject.Properties[$f].Value -Force }; return (& $out 'write' $line '') }
    $names = @(@($(if ($null -ne $Now) { $Now.PSObject.Properties.Name })) + @($(if ($null -ne $old) { $old.PSObject.Properties.Name })) | Where-Object { $_ -and $_ -notlike '_*' } | Sort-Object -Unique)
    $changed = @($names | Where-Object { & $moved $_ })

    $given = { param($line) $v = Get-PimQueueField $line 'Action'; if ($v) { $v } else { 'Assign' } }   # no action on a line = the right is given

    if ($op -eq 'Remove') {
        if ($null -eq $Now) { return (& $out 'nothing' $null '') }
        if ($null -eq $old) { return (& $out 'notdone' $null "this line was made after the removal was asked for$by") }
        if ((Get-PimQueueField $Now 'Action') -ieq 'Remove' -and (& $moved 'Action')) { return (& $out 'nothing' $null '') }   # taken back meanwhile: the engine takes the access and then the line
        # Only what decides about the access can keep the line: who, which group or role, the action, the start or the end. A note, a ring or a department never does.
        $decides = '^(User(name|PrincipalName|Id)|ObjectId|(Target|Source)?GroupTag|Group(Name|Id)|Role(DefinitionName|DefinitionId|Name|Id)?|AdministrativeUnitTag|AUDisplayName|AzScope(Permission)?|Workload|Scope|Permissions|DataSources|Action|AccountStatus|Lifecycle|Permanent|NumOfDaysWhenExpire|AutoExtend|\w*(Start|End|Expiry|Disable|Offboard)(Date|DateTime|Utc))$'
        $kept = @($changed | Where-Object { $_ -match $decides -and -not ($_ -eq 'Action' -and (& $given $Now) -ieq (& $given $old)) })
        if ($kept.Count) { return (& $out 'notdone' $null "the line was changed after the removal was asked for: $($kept -join ', ')$by") }
        return (& $out 'delete' $null '')
    }
    if ($null -eq $new) { return (& $out 'notdone' $null 'the change does not say what to write') }
    $ranks = @{ 'disabled' = 1; 'revoked' = 2; 'removed' = 3; 'deleted' = 4 }
    $rank = [int]$ranks[(Get-PimQueueField $new 'AccountStatus').ToLowerInvariant()]
    $day = { param($line) if ($null -eq $line -or -not $line.PSObject.Properties['AutoDisableDate']) { return $null }; try { return (ConvertTo-PimEndDateUtc -Value $line.AutoDisableDate) } catch { return $null } }
    $about = @($new.PSObject.Properties.Name | Where-Object { (Get-PimQueueField $new $_) -cne (Get-PimQueueField $old $_) })   # what this change is about
    $askedAt = $NowUtc; try { $askedAt = [datetimeoffset]::Parse((ConvertTo-PimQueueFieldText $Change.enqueuedUtc), [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal').UtcDateTime } catch { }
    $newDay = & $day $new
    # switched off by the status, or by a last day that was over when it was asked for (Offboard, also the one of an older version)
    if ($op -eq 'Update' -and "$($Change.entity)" -eq 'Account-Definitions-Admins' -and (($rank -and ('AccountStatus' -in $about -or -not $about.Count)) -or ('AutoDisableDate' -in $about -and $newDay -and $newDay -le $askedAt.AddMinutes(5)))) {
        $a = Get-PimQueueField $new 'UserPrincipalName'; $b = Get-PimQueueField $Now 'UserPrincipalName'
        if ($null -eq $Now -or ($a -and $b -and $a -ine $b)) {
            if ($Others.Count -gt 1) { return (& $out 'notdone' $null "$a stands on more than one line now: $(@($Others.key) -join ', '). Look at them and switch the account off there") }
            if ($Others.Count -eq 1) { $key = "$($Others[0].key)"; $Now = $Others[0].line; if ($null -eq $old) { $old = $Now } }
            elseif ($null -eq $Now) { return (& $out 'write' $new '') }   # taken off the list meanwhile: nobody keeps the person, so the account is still switched off
            else { return (& $out 'notdone' $null "the line is about another account now: it was $a, it is $b$by. Look if $a must still be switched off") }
        }
        $status = Get-PimQueueField $Now 'AccountStatus'; $isRank = [int]$ranks[$status.ToLowerInvariant()]
        $on = { param($line) (Get-PimQueueField $line 'AccountStatus') -in '', 'Enabled' }
        # hours that were asked for in the request portal switch an account on for a while: nobody decided that the person stays
        if ((& $on $Now) -and ($null -eq $old -or -not (& $on $old)) -and -not (Get-PimQueueField $Now 'RfaWindowEndUtc') -and $Was.statusBy -and (& $on $Was.statusBy.line)) { return (& $out 'notdone' $null "somebody switched the account on again after this was asked for (AccountStatus) (changed by $($Was.statusBy.by), $($Was.statusBy.at))") }
        $isDay = & $day $Now; $isText = Get-PimQueueField $Now 'AutoDisableDate'; $dayMoved = & $moved 'AutoDisableDate'
        $keeps = { param($line) $d = & $day $line; -not (Get-PimQueueField $line 'AutoDisableDate') -or ($d -and $d -gt $NowUtc) }
        if ($dayMoved -and $isText -ne (Get-PimQueueField $new 'AutoDisableDate') -and (& $keeps $Now) -and $Was.endBy -and (& $keeps $Was.endBy.line)) {
            return (& $out 'notdone' $null "somebody $(if ($isText) { "set the last day (AutoDisableDate) to $($isDay.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC" } else { 'took the last day (AutoDisableDate) away' }) after this was asked for (changed by $($Was.endBy.by), $($Was.endBy.at))")
        }
        $line = $Now | Select-Object *; $n = 0
        $put = { param($f, $v) if ((ConvertTo-PimQueueFieldText $v) -ine (Get-PimQueueField $line $f)) { $line | Add-Member -NotePropertyName $f -NotePropertyValue $v -Force; 1 } }
        if ($rank -gt $isRank) { $n += @(& $put 'AccountStatus' $new.AccountStatus).Count }   # never milder than what is there
        if ('AutoDisableDate' -in $about) {
            # a last day that somebody wrote meanwhile and that is over stays; who offboarded is written beside it, with that same moment
            $stays = $dayMoved -and $isDay -and $isDay -le $NowUtc
            if (-not $stays) { $n += @(& $put 'AutoDisableDate' $new.AutoDisableDate).Count }
            if ((Get-PimQueueField $new 'LeftBy') -and -not ($stays -and (Get-PimQueueField $Now 'LeftBy') -and (Get-PimQueueField $Now 'LeftUtc') -eq $isText)) {
                $n += @(& $put 'LeftBy' $new.LeftBy).Count; $n += @(& $put 'LeftUtc' $(if ($stays) { $Now.AutoDisableDate } else { $new.LeftUtc })).Count
            }
        }
        return $(if ($n) { & $out 'write' $line '' } else { & $out 'nothing' $null '' })
    }
    if ($op -eq 'Update' -and "$($Change.entity)" -like 'PIM-Assignments-*' -and (Get-PimQueueField $new 'Action') -ieq 'Remove') {
        if ($KeptWhy) { return (& $out 'notdone' $null $KeptWhy) }
        if ($null -eq $Now) { return $(if ($null -eq $old) { & $out 'write' $new '' } else { & $out 'nothing' $null '' }) }
        if ((& $given $Now) -ieq 'Remove') { return (& $out 'nothing' $null '') }
        if ($null -eq $old -or (& $given $Now) -ine (& $given $old)) { return (& $out 'notdone' $null "somebody gave this right again after the removal was asked for$by") }
        return (& $take 'Action')
    }
    if ($op -eq 'Create' -and "$($Change.entity)" -like 'PIM-Assignments-*') {
        # Somebody got a yes for this place. A line that said Remove when it was asked for doesn't stop it, and neither does it when the engine has
        # finished that removal since: the line becomes the place that was asked for. Taken back after it was asked for = the newer decision stays.
        if ($Was.takenBack) { return (& $out 'notdone' $null "$($Was.takenBack), after this place was asked for") }
        if ((Get-PimQueueField $old 'Action') -ieq 'Remove' -or $Was.ended) {
            if ($null -eq $Now) { return (& $out 'write' $new '') }
            if ((Get-PimQueueField $Now 'Action') -ieq 'Remove') {
                # the fields of the place, and nothing of the place that was there before; what else stands on the line (notes, ring) stays
                $line = $Now | Select-Object * -ExcludeProperty 'Action', 'AssignmentType', 'UpdateExisting', 'AutoExtend', 'NumOfDaysWhenExpire', 'Permanent', 'RfaRequestId', 'RfaEndUtc', 'ApprovedBy', 'ApprovedUtc', 'SelfDelegated', 'Justification', 'RequestedUtc'
                foreach ($p in $new.PSObject.Properties) { $line | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force }
                if (-not (Get-PimQueueField $new 'Action')) { $line | Add-Member -NotePropertyName Action -NotePropertyValue 'Assign' -Force }
                return (& $out 'write' $line '')
            }
        }
    }
    if ($null -eq $Now) {
        if ($null -ne $old -or $Was.at) { return (& $out 'notdone' $null "somebody took the line away after this was asked for$by") }
        return (& $out 'write' $new '')
    }
    $set = @($new.PSObject.Properties.Name | Where-Object { (Get-PimQueueField $new $_) -cne (Get-PimQueueField $Now $_) })
    if ($op -eq 'Create') {
        if (-not $set.Count) { return (& $out 'nothing' $null '') }
        return (& $out 'notdone' $null "there is a line with this name already, and a new line never takes its place$by")   # a new line is only for a place that is free
    }
    $set = @($set | Where-Object { $_ -in $about })
    $clash = @($set | Where-Object { & $moved $_ })
    if ($clash.Count) { return (& $out 'notdone' $null "somebody changed the same after this was asked for: $(@($clash | ForEach-Object { "$_ is '$(Get-PimQueueField $Now $_)', asked for was '$(Get-PimQueueField $new $_)'" }) -join '; ')$by") }
    return (& $take $set)
}

function Get-PimQueueKeptWhy {
    <#
      PURE. A right is taken away together with switching an account off. When that was not done because the person is kept, the right stays too.
      -Accounts: the account change of the SAME request (Add-PimSqlQueueChange ties them): { key; upn; status; why }. A removal that was asked
      for by itself, or that an older version queued, has none and is carried out.
      Returns why the right stays, or ''. A right that names the old account in full still goes when only the line is about another account now.
    #>
    param([Parameter(Mandatory)][object]$Change, [AllowEmptyCollection()][object[]]$Accounts = @())
    $who = @('Username', 'UserPrincipalName' | ForEach-Object { Get-PimQueueField $Change.payload $_ } | Where-Object { $_ })[0]
    if (-not $who) { return '' }
    $own = @($Accounts | Where-Object { "$($_.upn)" -ieq $who -or "$($_.key)" -ieq $who })[0]
    if ($null -eq $own -or "$($own.status)" -ne 'failed' -or "$($own.why)" -notlike 'not done, because*') { return '' }
    if ($who -like '*@*' -and ("$($own.why)" -like '*another account now*' -or "$($own.why)" -like '*more than one line now*')) { return '' }
    return "the account $who was not switched off: $("$($own.why)" -replace '^not done, because ', '')"
}
