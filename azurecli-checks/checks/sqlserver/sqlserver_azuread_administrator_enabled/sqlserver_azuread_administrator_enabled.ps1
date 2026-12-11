# sqlserver_azuread_administrator_enabled
# PASS when the SQL server has an external (Microsoft Entra / Active Directory)
# administrator (administrators.administratorType == ActiveDirectory).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json sql server list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (administrators.administratorType == 'ActiveDirectory' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['SQL Server ', name,
            (administrators.administratorType == 'ActiveDirectory' && ' has an Active Directory administrator.')
            || ' does not have an Active Directory administrator.'])
]
'@ | Emit-Rows
