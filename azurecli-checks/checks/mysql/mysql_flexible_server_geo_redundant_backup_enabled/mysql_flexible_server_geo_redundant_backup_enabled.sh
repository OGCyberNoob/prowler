#!/usr/bin/env bash
# mysql_flexible_server_geo_redundant_backup_enabled
# PASS when backup.geoRedundantBackup is Enabled.
source "${AZCC_LIB:?}/common.sh"

az_tsv mysql flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (backup.geoRedundantBackup == 'Enabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Geo-redundant backup is ',
            (backup.geoRedundantBackup == 'Enabled' && 'enabled') || 'disabled',
            ' for server ', name, '.'])
]" | emit_rows
