# postgresql_flexible_server_connection_throttling_on
# PASS when the connection_throttle.enable server parameter is ON (case-insensitive).
# The parameter does not exist on PostgreSQL 16+; such servers report FAIL (as Prowler).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json postgres flexible-server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $value = @(Az-Json postgres flexible-server parameter list --subscription $SUBSCRIPTION_ID `
                -g (Rg-FromId $s.id) -s $s.name --query "[?name=='connection_throttle.enable'].value | [0]")
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        $failed = 1
        continue
    }
    # -eq compares case-insensitively.
    if ($value.Count -gt 0 -and "$($value[0])" -eq 'ON') {
        Emit PASS $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has connection_throttling enabled"
    } else {
        Emit FAIL $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has connection_throttling disabled"
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read server parameters of one or more flexible servers' }
