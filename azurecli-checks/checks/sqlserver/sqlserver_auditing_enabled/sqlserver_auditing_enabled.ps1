# sqlserver_auditing_enabled
# FAIL when any server-level blob auditing policy of the SQL server is Disabled
# (Prowler: server_blob_auditing_policies.list_by_server, state == "Disabled").
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json sql server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $disabled = Rest-Json "$ARM_URL$($s.id)/auditingSettings?api-version=2021-11-01" `
            "length(value[?properties.state=='Disabled'])"
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        [Console]::Error.WriteLine("azcc: could not read auditing settings of SQL server $($s.name)")
        $failed = 1
        continue
    }
    if ("$disabled" -match '^\d+$' -and [int]"$disabled" -gt 0) {
        Emit FAIL $s.id $s.name $s.location "SQL Server $($s.name) does not have any auditing policy configured."
    } else {
        Emit PASS $s.id $s.name $s.location "SQL Server $($s.name) has an auditing policy configured."
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read auditing settings of one or more SQL servers' }
