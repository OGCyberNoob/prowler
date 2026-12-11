# entra_policy_ensure_default_user_cannot_create_tenants  (tenant scope, Microsoft Graph)
# PASS when non-admin users cannot create tenants.
# Graph application permission (pipeline service principal): Policy.Read.All
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Prowler: PASS when defaultUserRolePermissions exists and allowedToCreateTenants is not true.
Rest-Json "$GRAPH_URL/v1.0/policies/authorizationPolicy" @'
[[
  ((defaultUserRolePermissions != null && defaultUserRolePermissions.allowedToCreateTenants != `true`) && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  ((defaultUserRolePermissions != null && defaultUserRolePermissions.allowedToCreateTenants != `true`) && 'Tenants creation is disabled for non-admin users.') || 'Tenants creation is not disabled for non-admin users.'
]]
'@ | Emit-Rows
