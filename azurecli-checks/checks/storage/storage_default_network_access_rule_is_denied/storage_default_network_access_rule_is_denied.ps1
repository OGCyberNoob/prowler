# storage_default_network_access_rule_is_denied
# FAIL when the network rule set default action is Allow.
# Evaluation is done entirely by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  ((networkRuleSet.defaultAction != 'Allow') && 'PASS') || 'FAIL',
  id, name, location,
  ((networkRuleSet.defaultAction != 'Allow') && join('', ['Storage account ', name, ' has network access rule set to Deny.'])) || join('', ['Storage account ', name, ' has network access rule set to Allow.'])
]
'@ | Emit-Rows
