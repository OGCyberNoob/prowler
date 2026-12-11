#!/usr/bin/env bash
# aiservices_account_network_acls_default_action_deny
# PASS when public network access is Disabled, or when networkAcls.defaultAction
# is Deny (selected networks only). Unset defaultAction = Allow.
source "${AZCC_LIB:?}/common.sh"

az_tsv cognitiveservices account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((properties.publicNetworkAccess == 'Disabled'
     || contains(['Deny', 'deny', 'DENY'], properties.networkAcls.defaultAction || 'Allow')) && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AI services account ', name, ' (kind ', kind || '', ') ',
    (properties.publicNetworkAccess == 'Disabled' && 'has public network access disabled.')
    || (contains(['Deny', 'deny', 'DENY'], properties.networkAcls.defaultAction || 'Allow') && 'restricts public network access to selected networks.')
    || 'allows public network access from all networks.'])
]" | emit_rows
