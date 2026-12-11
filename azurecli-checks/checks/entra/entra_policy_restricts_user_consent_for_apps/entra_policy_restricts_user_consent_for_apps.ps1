# entra_policy_restricts_user_consent_for_apps  (tenant scope, Microsoft Graph)
# PASS when no permissionGrantPoliciesAssigned entry contains 'ManagePermissionGrantsForSelf' (users cannot consent to apps).
# Graph application permission (pipeline service principal): Policy.Read.All
. (Join-Path $env:AZCC_LIB 'common.ps1')

$ok = @'
(defaultUserRolePermissions != null && length(defaultUserRolePermissions.permissionGrantPoliciesAssigned[?contains(@, 'ManagePermissionGrantsForSelf')] || `[]`) == `0`)
'@
$q = @'
[[
  ({{OK}} && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  ({{OK}} && 'Entra does not allow users to consent apps accessing company data on their behalf')
    || 'Entra allows users to consent apps accessing company data on their behalf'
]]
'@.Replace('{{OK}}', $ok)
Rest-Json "$GRAPH_URL/v1.0/policies/authorizationPolicy" $q | Emit-Rows
