#!/usr/bin/env bash
# postgresql_flexible_server_geo_redundant_backup_enabled
# PASS when backup.geoRedundantBackup is Enabled.
source "${AZCC_LIB:?}/common.sh"

az_tsv postgres flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (backup.geoRedundantBackup == 'Enabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Flexible Postgresql server ', name,
            (backup.geoRedundantBackup == 'Enabled' && ' has geo-redundant backup enabled.')
            || ' does not have geo-redundant backup enabled.'])
]" | emit_rows
