# postgresql_flexible_server_log_disconnections_on
# PASS when the log_disconnections server parameter is ON (case-insensitive).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json postgres flexible-server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $value = @(Az-Json postgres flexible-server parameter list --subscription $SUBSCRIPTION_ID `
                -g (Rg-FromId $s.id) -s $s.name --query "[?name=='log_disconnections'].value | [0]")
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        $failed = 1
        continue
    }
    # -eq compares case-insensitively.
    if ($value.Count -gt 0 -and "$($value[0])" -eq 'ON') {
        Emit PASS $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has log_disconnections enabled"
    } else {
        Emit FAIL $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has log_disconnections disabled"
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read server parameters of one or more flexible servers' }
