# databricks_workspace_no_public_ip_enabled
# PASS when secure cluster connectivity (parameters.enableNoPublicIp.value) is
# true, FAIL when false, MANUAL when the workspace does not expose the setting
# (e.g. serverless workspaces). Workspaces are listed through ARM (no extension).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Databricks/workspaces?api-version=2023-02-01" @'
value[].[
  (properties.parameters.enableNoPublicIp.value == `null` && 'MANUAL')
    || (properties.parameters.enableNoPublicIp.value == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Databricks workspace ', name, ' ',
    (properties.parameters.enableNoPublicIp.value == `null`
      && 'does not expose secure cluster connectivity (no public IP) settings (for example, serverless workspaces have no public-IP cluster nodes); verify the network configuration manually.')
    || (properties.parameters.enableNoPublicIp.value == `true`
      && 'has secure cluster connectivity (no public IP) enabled.')
    || 'does not have secure cluster connectivity (no public IP) enabled.'])
]
'@ | Emit-Rows
