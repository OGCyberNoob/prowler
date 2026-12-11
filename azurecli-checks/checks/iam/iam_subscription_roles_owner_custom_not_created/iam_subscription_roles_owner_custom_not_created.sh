#!/usr/bin/env bash
# iam_subscription_roles_owner_custom_not_created
# Every custom role definition visible at the subscription scope: FAIL when it
# has an assignable scope (any scope starting with '/') and its permissions
# contain the '*' action (a custom "owner" role). Evaluated in JMESPath.
source "${AZCC_LIB:?}/common.sh"

bad="(length(assignableScopes[?starts_with(@, '/')] || \`[]\`) > \`0\` && contains(permissions[].actions[] || \`[]\`, '*'))"
az_tsv role definition list --custom-role-only true --scope "/subscriptions/${SUBSCRIPTION_ID}" \
  --subscription "$SUBSCRIPTION_ID" --query "[].[
    (${bad} && 'FAIL') || 'PASS',
    id, roleName, 'global',
    join('', ['Role ', roleName, (${bad} && ' is a custom owner role.') || ' is not a custom owner role.'])
  ]" | emit_rows
