# postgresql_flexible_server_log_retention_days_greater_3
# PASS when the logfiles.retention_days server parameter is between 4 and 7
# days (Prowler: 3 < value < 8; 7 is the maximum Azure allows).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json postgres flexible-server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $value = @(Az-Json postgres flexible-server parameter list --subscription $SUBSCRIPTION_ID `
                -g (Rg-FromId $s.id) -s $s.name --query "[?name=='logfiles.retention_days'].value | [0]")
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        $failed = 1
        continue
    }
    $days = if ($value.Count -gt 0) { "$($value[0])" } else { '' }
    if (-not $days) {
        Emit FAIL $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has log_retention disabled"
    } elseif ($days -match '^\d+$' -and [decimal]$days -gt 3 -and [decimal]$days -lt 8) {
        Emit PASS $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has log_retention set to $days"
    } else {
        Emit FAIL $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has log_retention set to $days"
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read server parameters of one or more flexible servers' }
