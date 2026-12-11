# entra_policy_user_consent_for_verified_apps  (tenant scope, Microsoft Graph)
# FAIL when a permissionGrantPoliciesAssigned entry contains 'ManagePermissionGrantsForSelf.microsoft-user-default-legacy' (users may consent to any app, verified or not).
# Graph application permission (pipeline service principal): Policy.Read.All
. (Join-Path $env:AZCC_LIB 'common.ps1')

$bad = @'
(defaultUserRolePermissions != null && length(defaultUserRolePermissions.permissionGrantPoliciesAssigned[?contains(@, 'ManagePermissionGrantsForSelf.microsoft-user-default-legacy')] || `[]`) > `0`)
'@
$q = @'
[[
  ({{BAD}} && 'FAIL') || 'PASS',
  id, displayName || 'Authorization Policy', 'global',
  ({{BAD}} && 'Entra allows users to consent apps accessing company data on their behalf.')
    || 'Entra does not allow users to consent non-verified apps accessing company data on their behalf.'
]]
'@.Replace('{{BAD}}', $bad)
Rest-Json "$GRAPH_URL/v1.0/policies/authorizationPolicy" $q | Emit-Rows
