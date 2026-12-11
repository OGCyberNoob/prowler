#!/usr/bin/env bash
# entra_policy_ensure_default_user_cannot_create_apps  (tenant scope, Microsoft Graph)
# PASS when non-admin users cannot register applications.
# Graph application permission (pipeline service principal): Policy.Read.All
source "${AZCC_LIB:?}/common.sh"

# Prowler: PASS when defaultUserRolePermissions exists and allowedToCreateApps is not true.
rest_tsv "${GRAPH_URL}/v1.0/policies/authorizationPolicy" "[[
  ((defaultUserRolePermissions != null && defaultUserRolePermissions.allowedToCreateApps != \`true\`) && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  ((defaultUserRolePermissions != null && defaultUserRolePermissions.allowedToCreateApps != \`true\`) && 'App creation is disabled for non-admin users.') || 'App creation is not disabled for non-admin users.'
]]" | emit_rows
