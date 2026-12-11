# sqlserver_auditing_retention_90_days
# Every server-level blob auditing policy must be Enabled with a retention of
# more than 90 days. Servers without auditing policies produce no finding.
# Note (Prowler parity): retentionDays 0 (= unlimited in Azure) is reported FAIL.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json sql server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $policies = @(Rest-Json "$ARM_URL$($s.id)/auditingSettings?api-version=2021-11-01" `
                'value[].{state: properties.state, days: properties.retentionDays}')
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        [Console]::Error.WriteLine("azcc: could not read auditing settings of SQL server $($s.name)")
        $failed = 1
        continue
    }
    $status = ''
    $msg = ''
    foreach ($p in $policies) {
        if ("$($p.state)" -eq '') { continue }
        $days = 0
        if ("$($p.days)" -match '^\d+$') { $days = [int]"$($p.days)" }
        if ($p.state -ceq 'Enabled') {
            if ($days -le 90) {
                $status = 'FAIL'
                $msg = "SQL Server $($s.name) has auditing retention less than 91 days."
                break
            }
            $status = 'PASS'
            $msg = "SQL Server $($s.name) has auditing retention greater than 90 days."
        } else {
            $status = 'FAIL'
            $msg = "SQL Server $($s.name) has auditing disabled."
            break
        }
    }
    if ($status) { Emit $status $s.id $s.name $s.location $msg }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read auditing settings of one or more SQL servers' }
