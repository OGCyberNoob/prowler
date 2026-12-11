#!/usr/bin/env bash
# containerregistry_uses_private_link
# PASS when the registry has at least one private endpoint connection.
source "${AZCC_LIB:?}/common.sh"

az_tsv acr list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (length(privateEndpointConnections || \`[]\`) > \`0\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Container Registry ', name, ' ',
            (length(privateEndpointConnections || \`[]\`) > \`0\` && 'uses') || 'does not use',
            ' a private link.'])
]" | emit_rows
