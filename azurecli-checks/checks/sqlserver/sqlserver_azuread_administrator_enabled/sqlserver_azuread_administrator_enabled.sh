#!/usr/bin/env bash
# sqlserver_azuread_administrator_enabled
# PASS when the SQL server has an external (Microsoft Entra / Active Directory)
# administrator (administrators.administratorType == ActiveDirectory).
source "${AZCC_LIB:?}/common.sh"

az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (administrators.administratorType == 'ActiveDirectory' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['SQL Server ', name,
            (administrators.administratorType == 'ActiveDirectory' && ' has an Active Directory administrator.')
            || ' does not have an Active Directory administrator.'])
]" | emit_rows
