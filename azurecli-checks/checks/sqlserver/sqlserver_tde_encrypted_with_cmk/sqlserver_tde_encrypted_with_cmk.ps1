# sqlserver_tde_encrypted_with_cmk
# For SQL servers with at least one user database (master is ignored): PASS when
# the TDE protector is a customer-managed key (serverKeyType AzureKeyVault) and
# TDE is Enabled on every user database.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json sql server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location}")

$failed = 0
foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    $rg = Rg-FromId $s.id
    try {
        $dbs = @(Az-Json sql db list --subscription $SUBSCRIPTION_ID -g $rg -s $s.name --query '[].name')
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        $failed = 1
        continue
    }
    # -ne compares case-insensitively (master / MASTER).
    $userDbs = @($dbs | Where-Object { "$_" -ne '' -and "$_" -ne 'master' })
    if ($userDbs.Count -eq 0) { continue }

    try {
        $keyType = @(Az-Json sql server tde-key show --subscription $SUBSCRIPTION_ID -g $rg -s $s.name --query 'serverKeyType')
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        $failed = 1
        continue
    }
    if ("$($keyType[0])" -cne 'AzureKeyVault') {
        Emit FAIL $s.id $s.name $s.location "SQL Server $($s.name) has TDE disabled without CMK."
        continue
    }
    $status = 'PASS'
    $msg = "SQL Server $($s.name) has TDE enabled with CMK."
    foreach ($db in $userDbs) {
        try {
            $state = @(Az-Json sql db tde show --subscription $SUBSCRIPTION_ID -g $rg -s $s.name -d $db --query 'state')
        } catch {
            [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
            $failed = 1
            $status = ''
            break
        }
        if ("$($state[0])" -cne 'Enabled') {
            $status = 'FAIL'
            $msg = "SQL Server $($s.name) has TDE disabled with CMK."
            break
        }
    }
    if ($status) { Emit $status $s.id $s.name $s.location $msg }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read the TDE configuration of one or more SQL servers' }
