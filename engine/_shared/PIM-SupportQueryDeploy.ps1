#Requires -Version 5.1
<#
  PIM-SupportQueryDeploy.ps1 -- PRIVATE-SUPPORT-READ-1 v4: the ADMIN deploy of the support read schema (pimsupportread), run by
  the database job's step support-read ONLY (tools/pim-engine/dbinit-job-entry.ps1, inside the network, as the SQL admin).

  A SEPARATE file on purpose: it holds the security statements (CREATE USER, GRANT, DENY) of the read identity, and the update
  path must carry none (tests/Test-PimSqlAccess L2 scans everything the updater dot-sources). The updater loads
  PIM-SupportQuery.ps1 (names, converge, registration) and never this file; the database job loads both.

  Needs PIM-SupportQuery.ps1 (the names, the views) and, for the batches and the read-back, the vendored shared helper
  (vendor/support-query/SupportQuery.ps1: Get-SupportQueryJournalSql, Get-SupportQueryOwnershipSql, Test-SupportQueryOwnership,
  Get-SupportQueryViewHash). NOTHING here touches the server's network settings or a firewall rule. ASCII only.
#>
Set-StrictMode -Off

# ---- the admin deploy (the database job, step support-read) ---------------------------------------------------------------
function Split-PimSupportQuerySqlBatches {
    <# PURE. A script with GO lines -> its batches (a GO line alone, any case, optional spaces); empty batches dropped. #>
    param([AllowEmptyString()][string]$Sql)
    $parts = [regex]::Split(("$Sql".Replace("`r`n", "`n")), '(?im)^[ \t]*GO[ \t]*$')
    return @($parts | ForEach-Object { "$_".Trim("`n") } | Where-Object { "$_".Trim() })
}
function Get-PimSupportQueryReaderGrants {
    <#
      PURE. LITERAL. The read identity's EXACT rights (point 3, owner decision 15f4b90b): each @{ state; perm; class; target }.
      GRANT SELECT on each pimsupportread view (+ the helper's audit view), EXECUTE on the journal procedure and on the signed
      read-only state procedure, VIEW DEFINITION on the database (metadata only; it includes VIEW SECURITY DEFINITION), CONNECT
      (every database user); DENY SELECT / INSERT / UPDATE / DELETE / ALTER on PIM's base schemas (+ EXECUTE except pimsupport),
      DENY INSERT / UPDATE / DELETE / ALTER on pimsupportread. Nothing else -- no table right, no role, no write.
    #>
    $n = Get-PimSupportQueryNames
    $g = New-Object System.Collections.Generic.List[object]
    $add = { param($st, $p, $c, $t) $g.Add([pscustomobject]@{ state = $st; perm = $p; class = $c; target = $t }) }
    foreach ($view in @((Get-PimSupportQueryViews).Keys) + @('SupportQueryAuditVisible')) { & $add 'GRANT' 'SELECT' 'OBJECT' "$($n.readSchema).$view" }
    & $add 'GRANT' 'EXECUTE' 'OBJECT' "$($n.readSchema).usp_SupportQueryJournal"
    & $add 'GRANT' 'EXECUTE' 'OBJECT' $n.stateProcedure
    & $add 'GRANT' 'VIEW DEFINITION' 'DATABASE' ''
    & $add 'GRANT' 'CONNECT' 'DATABASE' ''
    foreach ($sc in Get-PimSupportQueryDenySchemas) {
        foreach ($p in @('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'ALTER')) { & $add 'DENY' $p 'SCHEMA' $sc }
        if ($sc -ne 'pimsupport') { & $add 'DENY' 'EXECUTE' 'SCHEMA' $sc }
    }
    foreach ($p in @('INSERT', 'UPDATE', 'DELETE', 'ALTER')) { & $add 'DENY' $p 'SCHEMA' $n.readSchema }
    return @($g.ToArray())
}
function Get-PimSupportQueryAdminBatches {
    <#
      PURE (the helper must be loaded: Get-SupportQueryJournalSql). The deploy of the read schema, in order, each a batch:
        1 a guard: PIM's base schema exists (else nothing is created);
        2 the helper's journal script VERBATIM (Get-SupportQueryJournalSql -Product pim -BaseSchema pim -ReaderPrincipal
          id-pim-support-read): the read schema owned by pim's owner, the two append-only ledger tables, the shape check that
          stops the deploy, the journal procedure and the customer-facing audit view;
        3 each of the 15 views (CREATE OR ALTER, its exact text: the batch starts with its CREATE line);
        4 the read identity's database user (WITH SID from its client id, TYPE = E -- never FROM EXTERNAL PROVIDER; a name taken
          by another principal STOPS the deploy) and its exact rights (Get-PimSupportQueryReaderGrants).
      -ReaderClientId: the client id of id-pim-support-read. Throws on a client id that is not a GUID.
    #>
    param([Parameter(Mandatory)][string]$ReaderClientId)
    if (-not (Test-PimSupportQueryGuid $ReaderClientId)) { throw "support read: '$ReaderClientId' is not the read identity's client id" }
    if (-not (Get-Command Get-SupportQueryJournalSql -ErrorAction SilentlyContinue)) { throw 'support read: the shared helper (vendor/support-query/SupportQuery.ps1) is not loaded' }
    $n = Get-PimSupportQueryNames
    $cid = ([guid]"$ReaderClientId".Trim()).ToString('D')
    $u = $n.identityName
    $b = New-Object System.Collections.Generic.List[string]
    $b.Add("IF SCHEMA_ID(N'$($n.baseSchema)') IS NULL THROW 50030, N'support read: the base schema [$($n.baseSchema)] does not exist yet - the schema step runs first', 1;")
    foreach ($x in (Split-PimSupportQuerySqlBatches (Get-SupportQueryJournalSql -Product $n.product -BaseSchema $n.baseSchema -ReaderPrincipal $u))) { $b.Add($x) }
    foreach ($t in (Get-PimSupportQueryViews).Values) { $b.Add("$t".TrimEnd("`n")) }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("DECLARE @sid varbinary(16) = CAST(CAST(N'$cid' AS uniqueidentifier) AS varbinary(16)), @s nvarchar(max);")
    $lines.Add("IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$u' AND (sid <> @sid OR type <> 'E'))")
    $lines.Add("  THROW 50031, N'support read: another principal already has the name $u - an admin must resolve it', 1;")
    $lines.Add("IF DATABASE_PRINCIPAL_ID(N'$u') IS NULL")
    $lines.Add("BEGIN SET @s = N'CREATE USER [$u] WITH SID = ' + CONVERT(nvarchar(40), @sid, 1) + N', TYPE = E;'; EXEC sys.sp_executesql @s; END")
    foreach ($gr in (Get-PimSupportQueryReaderGrants)) {
        if ($gr.perm -eq 'CONNECT') { continue }   # CREATE USER grants it
        if ($gr.class -eq 'DATABASE') { $lines.Add("$($gr.state) $($gr.perm) TO [$u];"); continue }
        $parts = "$($gr.target)".Split('.')
        if ($gr.class -eq 'SCHEMA') { $lines.Add("IF SCHEMA_ID(N'$($parts[0])') IS NOT NULL $($gr.state) $($gr.perm) ON SCHEMA::[$($parts[0])] TO [$u];"); continue }
        $lines.Add("IF OBJECT_ID(N'[$($parts[0])].[$($parts[1])]') IS NOT NULL $($gr.state) $($gr.perm) ON OBJECT::[$($parts[0])].[$($parts[1])] TO [$u];")
    }
    $b.Add(($lines -join "`n"))
    return @($b.ToArray())
}
function Get-PimSupportQueryReaderRightsSql {
    <# PURE. The read-back of the reader's OWN rights (@Reader = its user name): every permission row + every role membership.
       3.1.92 internal read (2026-12-13): every text column carries COLLATE DATABASE_DEFAULT -- the catalog's columns
       (Latin1_General_CI_AS_KS_WS on Azure SQL) and the literals (the database default, e.g. SQL_Latin1_General_CP1_CI_AS) do
       not mix in a UNION ALL ("Cannot resolve collation conflict"), which failed the support-read step on every Azure install. #>
    return @'
SELECT p.state_desc COLLATE DATABASE_DEFAULT AS State, p.permission_name COLLATE DATABASE_DEFAULT AS Permission, p.class_desc COLLATE DATABASE_DEFAULT AS Class,
  (CASE p.class WHEN 0 THEN N'' WHEN 3 THEN SCHEMA_NAME(p.major_id)
    WHEN 1 THEN OBJECT_SCHEMA_NAME(p.major_id) + N'.' + OBJECT_NAME(p.major_id) + CASE WHEN p.minor_id <> 0 THEN N'.' + COL_NAME(p.major_id, p.minor_id) ELSE N'' END
    ELSE CONCAT(N'class', p.class, N':', p.major_id) END) COLLATE DATABASE_DEFAULT AS Target
FROM sys.database_permissions AS p
WHERE p.grantee_principal_id = DATABASE_PRINCIPAL_ID(@Reader)
UNION ALL
SELECT N'MEMBER' COLLATE DATABASE_DEFAULT AS State, r.name COLLATE DATABASE_DEFAULT AS Permission, N'ROLE' COLLATE DATABASE_DEFAULT AS Class, N'' COLLATE DATABASE_DEFAULT AS Target
FROM sys.database_role_members AS m
JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id
WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(@Reader);
'@
}
function Test-PimSupportQueryReaderRights {
    <#
      PURE. The reader's rights as read back (-Rows: State / Permission / Class / Target) against Get-PimSupportQueryReaderGrants.
      Refused: a missing GRANT (a view, the procedures, VIEW DEFINITION), a missing DENY on [pim] (the base schema the journal
      lives in), ANY other GRANT (a table, a schema, a write, DDL), a grant WITH GRANT OPTION, any role membership. A DENY on
      a schema that does not exist on this install is not required. Returns @{ ok; problems }.
    #>
    param([AllowNull()][object[]]$Rows)
    $p = New-Object System.Collections.Generic.List[string]
    $rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $rows.Count) { return [pscustomobject]@{ ok = $false; problems = @('the read identity has no database user or no rights (nothing read back)') } }
    $key = { param($st, $perm, $cls, $tgt) ("{0}|{1}|{2}|{3}" -f "$st".Trim().ToUpperInvariant(), "$perm".Trim().ToUpperInvariant(), ("$cls".Trim().ToUpperInvariant() -replace '^OBJECT_OR_COLUMN$', 'OBJECT'), "$tgt".Trim()) }
    $want = @{}; foreach ($g in (Get-PimSupportQueryReaderGrants)) { $want[(& $key $g.state $g.perm $g.class $g.target)] = $g }
    $have = @{}
    foreach ($r in $rows) {
        $st = "$($r.State)".Trim().ToUpperInvariant()
        if ($st -eq 'MEMBER') { $p.Add("the read identity is a member of the role '$($r.Permission)' -- it holds no role"); continue }
        if ($st -eq 'GRANT_WITH_GRANT_OPTION') { $p.Add("a grant WITH GRANT OPTION: $($r.Permission) on $($r.Class) $($r.Target)"); continue }
        $k = & $key $st $r.Permission $r.Class $r.Target
        $have[$k] = $true
        if ($st -eq 'GRANT' -and -not $want.ContainsKey($k)) { $p.Add("a right outside the approved list: GRANT $($r.Permission) on $($r.Class) $($r.Target)") }
    }
    foreach ($k in $want.Keys) {
        $g = $want[$k]
        if ($have.ContainsKey($k)) { continue }
        if ($g.state -eq 'GRANT' -and $g.perm -ne 'CONNECT') { $p.Add("missing: GRANT $($g.perm) on $($g.class) $($g.target)".TrimEnd()); continue }
        if ($g.state -eq 'DENY' -and $g.target -eq (Get-PimSupportQueryNames).baseSchema) { $p.Add("missing: DENY $($g.perm) on SCHEMA $($g.target) (the base schema)") }
    }
    return [pscustomobject]@{ ok = ($p.Count -eq 0); problems = @($p.ToArray()) }
}
function Invoke-PimSupportQueryDeploy {
    <#
      The database job's step support-read (dbinit, as the SQL admin -- inside the network). Runs the admin batches in order,
      stopping at the first error (sqlcmd -b), then reads it ALL back: the helper's ownership read-back (Objects / Tables /
      Dependencies -> Test-SupportQueryOwnership: the journal procedure + audit view exact text, the ledger tables' full shape,
      every pimsupportread object owned by pim's owner, no synonym / function in a view), each view's text against the pack's
      viewSha256 (Get-SupportQueryViewHash), and the reader's own rights (Test-PimSupportQueryReaderRights). Never throws.
        -Exec { param($sqlText) }                       one batch (throws on an error)
        -Rows { param($text, [object[]]$parameters) }   rows of a read-back (each param @{ Name; DbType; Size; Value })
        -Pack                                          the parsed query pack (for the viewSha256 check)
      Returns @{ ok; lines; problems }. NOTHING here touches the server's network settings or a firewall rule.
    #>
    param([Parameter(Mandatory)][string]$ReaderClientId, [Parameter(Mandatory)][scriptblock]$Exec, [Parameter(Mandatory)][scriptblock]$Rows,
          [AllowNull()][System.Collections.IDictionary]$Pack)
    $lines = New-Object System.Collections.Generic.List[string]; $probs = New-Object System.Collections.Generic.List[string]
    $n = Get-PimSupportQueryNames
    try {
        $batches = Get-PimSupportQueryAdminBatches -ReaderClientId $ReaderClientId
        $i = 0
        foreach ($bt in $batches) {
            $i++
            try { [void](& $Exec $bt) }
            catch { $probs.Add("batch $i of $($batches.Count) failed: $((("$($_.Exception.Message)") -split "`n")[0])"); break }
        }
        if (-not $probs.Count) { $lines.Add("support read: $($batches.Count) batches applied (journal verbatim from the shared helper, $(@((Get-PimSupportQueryViews).Keys).Count) views, the reader $($n.identityName) and its rights)") }
        if (-not $probs.Count) {
            $pR = @{ Name = '@ReadSchema'; DbType = 'String'; Size = 128; Value = $n.readSchema }
            $pB = @{ Name = '@BaseSchema'; DbType = 'String'; Size = 128; Value = $n.baseSchema }
            $q = Get-SupportQueryOwnershipSql
            # the seam returns its rows as ONE array object: assign first, then filter -- @(& $Rows ...) would wrap it a second time
            $rowsOf = { param($text, $params) $x = & $Rows $text $params; return , @($x | Where-Object { $null -ne $_ }) }
            $obj = & $rowsOf $q.Objects @($pR, $pB); $tab = & $rowsOf $q.Tables @($pB); $dep = & $rowsOf $q.Dependencies @($pR)
            $own = Test-SupportQueryOwnership -Product $n.product -ReaderPrincipal $n.identityName -Rows $obj -TableRows $tab -DependencyRows $dep
            foreach ($e in @($own.Errors)) { $probs.Add("read-back: $e") }
            # every view's deployed text = the text the signed pack was built from
            $views = Get-PimSupportQueryViews
            $defs = @{}; foreach ($o in $obj) { if ("$($o.ObjectType)".Trim() -eq 'V' -and "$($o.ObjectName)") { $defs["$($o.ObjectName)"] = "$($o.Definition)" } }
            foreach ($vn in $views.Keys) {
                if (-not $defs.ContainsKey($vn)) { $probs.Add("read-back: the view $($n.readSchema).$vn is missing"); continue }
                if ((Get-SupportQueryViewHash -Definition $defs[$vn]) -cne (Get-SupportQueryViewHash -Definition $views[$vn])) { $probs.Add("read-back: the view $($n.readSchema).$vn is not the shipped text") }
            }
            foreach ($dn in $defs.Keys) { if (-not $views.Contains($dn) -and $dn -cne 'SupportQueryAuditVisible') { $probs.Add("read-back: an extra view $($n.readSchema).$dn (not in PIM's list)") } }
            if ($Pack) {
                foreach ($pq in @($Pack['queries'])) {
                    $pv = "$($pq['view'])"
                    if (-not $views.Contains($pv)) { $probs.Add("the pack query '$($pq['name'])' names a view PIM does not ship ($pv)"); continue }
                    if ((Get-SupportQueryViewHash -Definition $views[$pv]) -cne "$($pq['viewSha256'])") { $probs.Add("the pack query '$($pq['name'])' carries a viewSha256 that is not its view's") }
                }
            }
            $rrRows = & $rowsOf (Get-PimSupportQueryReaderRightsSql) @(@{ Name = '@Reader'; DbType = 'String'; Size = 128; Value = $n.identityName })
            $rr = Test-PimSupportQueryReaderRights -Rows $rrRows
            foreach ($e in @($rr.problems)) { $probs.Add("reader rights: $e") }
            if (-not $probs.Count) { $lines.Add("support read: read back -- journal + audit view exactly the helper's, ledger tables as shipped, $($views.Count) views as the pack names them, $($n.identityName) holds exactly its approved rights (DENY on PIM's base schemas)") }
        }
    } catch { $probs.Add("support read: $((("$($_.Exception.Message)") -split "`n")[0])") }
    foreach ($e in $probs) { $lines.Add("support read: PROBLEM $e") }
    return [pscustomobject]@{ ok = ($probs.Count -eq 0); lines = @($lines.ToArray()); problems = @($probs.ToArray()) }
}
