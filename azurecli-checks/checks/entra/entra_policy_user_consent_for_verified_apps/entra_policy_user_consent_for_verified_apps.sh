#!/usr/bin/env bash
# entra_policy_user_consent_for_verified_apps  (tenant scope, Microsoft Graph)
# FAIL when a permissionGrantPoliciesAssigned entry contains 'ManagePermissionGrantsForSelf.microsoft-user-default-legacy' (users may consent to any app, verified or not).
# Graph application permission (pipeline service principal): Policy.Read.All
source "${AZCC_LIB:?}/common.sh"

bad="(defaultUserRolePermissions != null && length(defaultUserRolePermissions.permissionGrantPoliciesAssigned[?contains(@, 'ManagePermissionGrantsForSelf.microsoft-user-default-legacy')] || \`[]\`) > \`0\`)"
rest_tsv "${GRAPH_URL}/v1.0/policies/authorizationPolicy" "[[
  (${bad} && 'FAIL') || 'PASS',
  id, displayName || 'Authorization Policy', 'global',
  (${bad} && 'Entra allows users to consent apps accessing company data on their behalf.')
    || 'Entra does not allow users to consent non-verified apps accessing company data on their behalf.'
]]" | emit_rows
