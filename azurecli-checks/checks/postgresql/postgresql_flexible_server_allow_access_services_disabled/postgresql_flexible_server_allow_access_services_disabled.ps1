# postgresql_flexible_server_allow_access_services_disabled
# FAIL when a firewall rule 0.0.0.0 - 0.0.0.0 ("Allow public access from any
# Azure service") exists on the flexible server.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json postgres flexible-server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $open = @(Az-Json postgres flexible-server firewall-rule list --subscription $SUBSCRIPTION_ID `
                -g (Rg-FromId $s.id) -n $s.name `
                --query "length([?startIpAddress=='0.0.0.0' && endIpAddress=='0.0.0.0'])")
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        $failed = 1
        continue
    }
    if ($open.Count -gt 0 -and "$($open[0])" -match '^\d+$' -and [long]"$($open[0])" -gt 0) {
        Emit FAIL $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has allow public access from any Azure service enabled"
    } else {
        Emit PASS $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has allow public access from any Azure service disabled"
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read firewall rules of one or more flexible servers' }
