# sqlserver_va_scan_reports_configured
# PASS when vulnerability assessment is enabled and scan reports go to subscription admins or to at least one email address.
# Source: server vulnerability assessment (vulnerabilityAssessments/default) via ARM;
# "enabled" means a storageContainerPath is configured (classic VA). Servers using
# the newer express-configuration VA have no storage path and report FAIL, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json sql server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$vaQuery = @'
{hasPath: properties.storageContainerPath != null, scans: properties.recurringScans.isEnabled || `false`, admins: properties.recurringScans.emailSubscriptionAdmins || `false`, emails: length(properties.recurringScans.emails || `[]`), path: properties.storageContainerPath || ''}
'@

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    try {
        $va = Rest-Json "$ARM_URL$($s.id)/vulnerabilityAssessments/default?api-version=2021-11-01" $vaQuery
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        [Console]::Error.WriteLine("azcc: could not read vulnerability assessment of SQL server $($s.name)")
        $failed = 1
        continue
    }
    if ("$($va.path)" -eq '') {
        Emit FAIL $s.id $s.name $s.location "SQL Server $($s.name) has vulnerability assessment disabled."
    } elseif ((Is-True $va.admins) -or ("$($va.emails)" -match '^\d+$' -and [int]"$($va.emails)" -gt 0)) {
        Emit PASS $s.id $s.name $s.location "SQL Server $($s.name) has vulnerability assessment enabled and scan reports configured."
    } else {
        Emit FAIL $s.id $s.name $s.location "SQL Server $($s.name) has vulnerability assessment enabled but no scan reports configured."
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read the vulnerability assessment of one or more SQL servers' }
