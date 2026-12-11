# mysql_flexible_server_minimum_tls_version_12
# PASS when the tls_version server parameter exists and allows neither TLSv1.0
# nor TLSv1.1 (exact, case-sensitive match on the comma-separated list).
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
        -g (Rg-FromId $s.id) -s $s.name --query "[?name=='tls_version'].{id: id, value: value}"
    if (-not $r.Ok) {
        [Console]::Error.WriteLine($r.Error)
        $failed = 1
        continue
    }
    $paramId = if ($r.Data.Count -gt 0) { "$($r.Data[0].id)" } else { '' }
    $value = if ($r.Data.Count -gt 0) { "$($r.Data[0].value)" } else { '' }
    if (-not $paramId) {
        Emit FAIL $s.id $s.name $s.location "TLS version is not configured in server $($s.name)."
    } elseif (",$value," -clike '*,TLSv1.0,*' -or ",$value," -clike '*,TLSv1.1,*') {
        Emit FAIL $paramId $s.name $s.location "TLS version is $value in server $($s.name). There is at least one version of TLS that is considered insecure."
    } else {
        Emit PASS $paramId $s.name $s.location "TLS version is $value in server $($s.name). This version of TLS is considered secure."
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read the server parameters of one or more servers' }
