# sqlserver_tde_encryption_enabled
# One finding per user database (master is ignored): PASS when Transparent
# Data Encryption is Enabled.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json sql server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    $rg = Rg-FromId $s.id
    try {
        $dbs = @(Az-Json sql db list --subscription $SUBSCRIPTION_ID -g $rg -s $s.name `
                --query "[].{id: id, name: name, location: location}")
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        $failed = 1
        continue
    }
    foreach ($db in $dbs) {
        # -eq compares case-insensitively (master / MASTER).
        if (-not $db.id -or "$($db.name)" -eq 'master') { continue }
        try {
            $state = @(Az-Json sql db tde show --subscription $SUBSCRIPTION_ID -g $rg -s $s.name -d $db.name --query 'state')
        } catch {
            [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
            $failed = 1
            continue
        }
        if ("$($state[0])" -ceq 'Enabled') {
            Emit PASS $db.id $db.name $db.location "Database $($db.name) from SQL Server $($s.name) has TDE enabled"
        } else {
            Emit FAIL $db.id $db.name $db.location "Database $($db.name) from SQL Server $($s.name) has TDE disabled"
        }
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read the TDE state of one or more SQL databases' }
