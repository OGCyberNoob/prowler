# mysql_flexible_server_geo_redundant_backup_enabled
# PASS when backup.geoRedundantBackup is Enabled.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[].[
  (backup.geoRedundantBackup == 'Enabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Geo-redundant backup is ',
            (backup.geoRedundantBackup == 'Enabled' && 'enabled') || 'disabled',
            ' for server ', name, '.'])
]
'@
Az-Json mysql flexible-server list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
