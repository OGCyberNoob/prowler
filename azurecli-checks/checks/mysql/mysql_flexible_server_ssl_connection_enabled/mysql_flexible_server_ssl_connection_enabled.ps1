# mysql_flexible_server_ssl_connection_enabled
# PASS when the require_secure_transport server parameter is ON (case-insensitive).
# One `parameter list` per server (Prowler: configurations.list_by_server). When the
# parameter exists the finding's resource id is the configuration id, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json mysql flexible-server list --subscription $SUBSCRIPTION_ID `
    --query '[].{id: id, name: name, location: location}')

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    $r = Az-Try mysql flexible-server parameter list --subscription $SUBSCRIPTION_ID `
        -g (Rg-FromId $s.id) -s $s.name --query "[?name=='require_secure_transport'].{id: id, value: value}"
    if (-not $r.Ok) {
        [Console]::Error.WriteLine($r.Error)
        $failed = 1
        continue
    }
    $paramId = if ($r.Data.Count -gt 0) { "$($r.Data[0].id)" } else { '' }
    $value = if ($r.Data.Count -gt 0) { "$($r.Data[0].value)" } else { '' }
    if (-not $paramId) {
        Emit FAIL $s.id $s.name $s.location "SSL connection is disabled for server $($s.name)."
    } elseif ($value -eq 'on') {
        Emit PASS $paramId $s.name $s.location "SSL connection is enabled for server $($s.name)."
    } else {
        Emit FAIL $paramId $s.name $s.location "SSL connection is disabled for server $($s.name)."
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read the server parameters of one or more servers' }
