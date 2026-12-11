# defender_auto_provisioning_log_analytics_agent_vms_on
# PASS when each auto-provisioning setting (normally 'default') is 'On'.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json security auto-provisioning-setting list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (autoProvision == 'On' && 'PASS') || 'FAIL',
  id, name, 'global',
  join('', ['Defender Auto Provisioning Log Analytics Agents is set to ',
            (autoProvision == 'On' && 'ON.') || 'OFF.'])
]
'@ | Emit-Rows
