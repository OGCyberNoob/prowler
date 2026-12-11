#!/usr/bin/env bash
# entra_policy_restricts_user_consent_for_apps  (tenant scope, Microsoft Graph)
# PASS when no permissionGrantPoliciesAssigned entry contains 'ManagePermissionGrantsForSelf' (users cannot consent to apps).
# Graph application permission (pipeline service principal): Policy.Read.All
source "${AZCC_LIB:?}/common.sh"

ok="(defaultUserRolePermissions != null && length(defaultUserRolePermissions.permissionGrantPoliciesAssigned[?contains(@, 'ManagePermissionGrantsForSelf')] || \`[]\`) == \`0\`)"
rest_tsv "${GRAPH_URL}/v1.0/policies/authorizationPolicy" "[[
  (${ok} && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  (${ok} && 'Entra does not allow users to consent apps accessing company data on their behalf')
    || 'Entra allows users to consent apps accessing company data on their behalf'
]]" | emit_rows
