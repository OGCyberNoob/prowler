# sqlserver_microsoft_defender_enabled
# PASS when the server security alert policy (Microsoft Defender for SQL /
# Advanced Threat Protection, securityAlertPolicies/Default) is Enabled.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json sql server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $state = Rest-Json "$ARM_URL$($s.id)/securityAlertPolicies/Default?api-version=2021-11-01" 'properties.state'
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        [Console]::Error.WriteLine("azcc: could not read security alert policy of SQL server $($s.name)")
        $failed = 1
        continue
    }
    if ("$state" -ceq 'Enabled') {
        Emit PASS $s.id $s.name $s.location "SQL Server $($s.name) has microsoft defender enabled."
    } else {
        Emit FAIL $s.id $s.name $s.location "SQL Server $($s.name) has microsoft defender disabled."
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read the security alert policy of one or more SQL servers' }
