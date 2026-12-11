# sqlserver_unrestricted_inbound_access
# FAIL when the SQL server has a firewall rule 0.0.0.0 - 255.255.255.255.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json sql server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $open = @(Az-Json sql server firewall-rule list --subscription $SUBSCRIPTION_ID `
            -g (Rg-FromId $s.id) -s $s.name `
            --query "length([?startIpAddress=='0.0.0.0' && endIpAddress=='255.255.255.255'])")
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        $failed = 1
        continue
    }
    if ("$($open[0])" -match '^\d+$' -and [int]"$($open[0])" -gt 0) {
        Emit FAIL $s.id $s.name $s.location "SQL Server $($s.name) has firewall rules allowing 0.0.0.0-255.255.255.255."
    } else {
        Emit PASS $s.id $s.name $s.location "SQL Server $($s.name) does not have firewall rules allowing 0.0.0.0-255.255.255.255."
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read the firewall rules of one or more SQL servers' }
