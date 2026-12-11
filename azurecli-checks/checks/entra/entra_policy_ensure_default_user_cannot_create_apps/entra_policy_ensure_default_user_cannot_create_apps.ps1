# entra_policy_ensure_default_user_cannot_create_apps  (tenant scope, Microsoft Graph)
# PASS when non-admin users cannot register applications.
# Graph application permission (pipeline service principal): Policy.Read.All
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Prowler: PASS when defaultUserRolePermissions exists and allowedToCreateApps is not true.
Rest-Json "$GRAPH_URL/v1.0/policies/authorizationPolicy" @'
[[
  ((defaultUserRolePermissions != null && defaultUserRolePermissions.allowedToCreateApps != `true`) && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  ((defaultUserRolePermissions != null && defaultUserRolePermissions.allowedToCreateApps != `true`) && 'App creation is disabled for non-admin users.') || 'App creation is not disabled for non-admin users.'
]]
'@ | Emit-Rows
