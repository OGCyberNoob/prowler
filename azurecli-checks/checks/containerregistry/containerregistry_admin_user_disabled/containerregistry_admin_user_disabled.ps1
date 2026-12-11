# containerregistry_admin_user_disabled
# PASS when the registry's admin user is disabled (adminUserEnabled != true).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json acr list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (adminUserEnabled == `true` && 'FAIL') || 'PASS',
  id, name, location,
  join('', ['Container Registry ', name, ' has its admin user ',
            (adminUserEnabled == `true` && 'enabled.') || 'disabled.'])
]
'@ | Emit-Rows
