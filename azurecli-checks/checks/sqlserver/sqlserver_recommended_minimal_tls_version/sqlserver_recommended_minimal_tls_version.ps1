# sqlserver_recommended_minimal_tls_version
# PASS when the server's minimalTlsVersion is one of the configured
# recommended_minimal_tls_versions (default 1.2, 1.3).
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Recommended versions: quotes, backticks and backslashes removed, blanks trimmed.
$versions = @((Cfg 'recommended_minimal_tls_versions' '1.2,1.3') -split ',' |
        ForEach-Object { ($_ -replace '["`\\]', '').Trim() } | Where-Object { $_ })
$pretty = $versions -join ', '

$servers = @(Az-Json sql server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location, tls: minimalTlsVersion}")

foreach ($s in $servers) {
    $tls = "$($s.tls)"
    # JMESPath contains() compared case-sensitively in the bash version.
    if ($tls -ne '' -and $versions -ccontains $tls) {
        Emit PASS $s.id $s.name $s.location "SQL Server $($s.name) is using version $tls as minimal accepted which is recommended."
    } else {
        $shown = if ($tls -ne '') { $tls } else { 'None' }
        Emit FAIL $s.id $s.name $s.location "SQL Server $($s.name) is using TLS version $shown as minimal accepted which is not recommended. Please use one of the recommended versions: $pretty."
    }
}
