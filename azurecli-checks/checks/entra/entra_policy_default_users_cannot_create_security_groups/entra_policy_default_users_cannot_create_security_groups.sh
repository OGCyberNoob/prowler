#!/usr/bin/env bash
# entra_policy_default_users_cannot_create_security_groups  (tenant scope, Microsoft Graph)
# PASS when non-admin users cannot create security groups.
# Graph application permission (pipeline service principal): Policy.Read.All
source "${AZCC_LIB:?}/common.sh"

# Prowler: PASS when defaultUserRolePermissions exists and allowedToCreateSecurityGroups is not true.
rest_tsv "${GRAPH_URL}/v1.0/policies/authorizationPolicy" "[[
  ((defaultUserRolePermissions != null && defaultUserRolePermissions.allowedToCreateSecurityGroups != \`true\`) && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  ((defaultUserRolePermissions != null && defaultUserRolePermissions.allowedToCreateSecurityGroups != \`true\`) && 'Non-privileged users are not able to create security groups via the Access Panel and the Azure administration portal.') || 'Non-privileged users are able to create security groups via the Access Panel and the Azure administration portal.'
]]" | emit_rows
