<#
.SYNOPSIS
    IMAGE-STATUS-15MIN-1 point 5 (PIM 3.1.102): may the image update job report its own status to Invardia? The shared image-update tool
    (from 1.2.5) runs this file once at the start of every run and takes its one output value as the answer.

.DESCRIPTION
    The answer is the customer's own switch for the Invardia support link (the feature telemetry.uplink, pim.Settings 'FeatureGates'),
    read here and now, so it holds also while PIM's updater stands still:
      on    the feature is on, or was never set (its default)
      off   it is switched off
      unknown   it could not be read, for any reason. Only "on" sends, so nothing is sent; the tool's log then does not say "switched off"
      rights-gap: ...  (3.1.103) the database refused the read: the job's identity lacks SELECT on pim.Settings (or a database user).
                It names the missing right (RIGHTS-NO-GAPS-1, in PIM's rights list); nothing is sent, and it is never "off"
    It runs in a runspace INSIDE the tool's process. So: nothing but the one value comes out, nothing goes to the error stream, no
    environment variable, working directory or process-wide handler is changed, the connection is closed, and none of PIM's libraries is
    loaded (the job runs close to its memory limit). One token, one query; both end well inside the tool's 30 seconds.
    It reads: IU_CLIENT_ID (the job's identity), PIM_SqlServer, PIM_SqlDatabase -- set by PIM on the job; none of them is a secret.
#>
$answer = 'unknown'; $cn = $null
try {
    $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
    $server = "$([Environment]::GetEnvironmentVariable('PIM_SqlServer'))".Trim(); $db = "$([Environment]::GetEnvironmentVariable('PIM_SqlDatabase'))".Trim()
    $ep = "$([Environment]::GetEnvironmentVariable('IDENTITY_ENDPOINT'))".Trim(); $hd = "$([Environment]::GetEnvironmentVariable('IDENTITY_HEADER'))".Trim(); $id = "$([Environment]::GetEnvironmentVariable('IU_CLIENT_ID'))".Trim()
    if ($server -match '^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})?\.database\.windows\.net$' -and $db -match '^[A-Za-z0-9_-]{1,128}$' -and $ep -and $hd) {
        $type = 'Microsoft.Data.SqlClient.SqlConnection' -as [type]
        if (-not $type) { $type = 'System.Data.SqlClient.SqlConnection' -as [type] }
        if (-not $type) {
            # the client PIM's image carries, with the files beside it; never an assembly-resolve handler (it would outlive this runspace)
            $dll = "$([Environment]::GetEnvironmentVariable('PIM_SQLCLIENT_DLL'))".Trim()
            $dir = if ([IO.Directory]::Exists($dll)) { $dll } elseif ([IO.File]::Exists($dll)) { [IO.Path]::GetDirectoryName($dll) } else { '' }
            if ($dir) { foreach ($f in [IO.Directory]::GetFiles($dir, '*.dll')) { try { [void][Reflection.Assembly]::LoadFrom($f) } catch { $null = $_ } } }
            $type = 'Microsoft.Data.SqlClient.SqlConnection' -as [type]
        }
        if ($type) {
            $uri = "$ep`?resource=$([uri]::EscapeDataString('https://database.windows.net/'))&api-version=2019-08-01$(if ($id) { "&client_id=$([uri]::EscapeDataString($id))" })"
            $tok = (Invoke-RestMethod -Uri $uri -Headers @{ 'X-IDENTITY-HEADER' = $hd } -TimeoutSec 8).access_token
            $cn = $type::new("Server=tcp:$server,1433;Database=$db;Encrypt=True;TrustServerCertificate=False;Connection Timeout=8;Pooling=False")
            $cn.AccessToken = $tok; $cn.Open()
            $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 8; $cmd.CommandText = "SELECT ValueJson FROM pim.Settings WHERE Name = N'FeatureGates'"
            $raw = $cmd.ExecuteScalar(); $cmd.Dispose()
            $text = if ($null -eq $raw -or $raw -is [DBNull]) { '' } else { "$raw".Trim() }
            if (-not $text) { $answer = 'on' }   # read, and nothing was ever set: the default
            else {
                # the full type name: "-is [pscustomobject]" is also true for a number or a text that came out of the pipeline
                $g = ConvertFrom-Json -InputObject $text -NoEnumerate
                if ($g -is [System.Management.Automation.PSCustomObject] -and $g.PSObject.Properties['gates']) { $g = $g.gates }
                if ($null -eq $g) { $answer = 'on' }
                elseif ($g -is [System.Management.Automation.PSCustomObject]) {
                    $v = if ($g.PSObject.Properties['telemetry.uplink']) { "$($g.'telemetry.uplink')".Trim() } else { 'true' }
                    if ($v -match '^(?i)(true|1)$') { $answer = 'on' } elseif ($v -match '^(?i)(false|0)$') { $answer = 'off' }
                }
            }
        }
    }
} catch {
    $answer = 'unknown'
    # FW-1219-NOTICES (f) / RIGHTS-NO-GAPS-1 (3.1.103): "could not read" is told apart from "off". When the database REFUSED the
    # read (no SELECT on pim.Settings, or no database user for the job's identity), the one answer names the missing right; the
    # tool sends nothing either way (only "on" sends) and never reads it as "switched off".
    $why = ''; $ex = $_.Exception
    for ($i = 0; $ex -and $i -lt 6; $i++) { $why += " $($ex.Message)"; $ex = $ex.InnerException }
    if ($why -match '(?i)SELECT permission was denied|permission was denied on the object|Login failed for user|Cannot open database') { $answer = 'rights-gap: the image job''s identity needs SELECT on pim.Settings' }
} finally { if ($cn) { try { $cn.Dispose() } catch { $null = $_ } } }
$answer
