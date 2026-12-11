# network_vnet_ddos_protection_enabled
# PASS when the virtual network has DDoS Network Protection enabled
# (enableDdosProtection).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json network vnet list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (enableDdosProtection == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Virtual network \'', name, '\' ',
            (enableDdosProtection == `true` && 'has DDoS protection enabled.') || 'does not have DDoS protection enabled.'])
]
'@ | Emit-Rows
