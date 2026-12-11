#!/usr/bin/env bash
# containerregistry_admin_user_disabled
# PASS when the registry's admin user is disabled (adminUserEnabled != true).
source "${AZCC_LIB:?}/common.sh"

az_tsv acr list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (adminUserEnabled == \`true\` && 'FAIL') || 'PASS',
  id, name, location,
  join('', ['Container Registry ', name, ' has its admin user ',
            (adminUserEnabled == \`true\` && 'enabled.') || 'disabled.'])
]" | emit_rows
