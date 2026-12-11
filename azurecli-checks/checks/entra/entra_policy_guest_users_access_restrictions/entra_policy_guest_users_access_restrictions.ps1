# entra_policy_guest_users_access_restrictions  (tenant scope, Microsoft Graph)
# PASS when guestUserRoleId is the 'Restricted Guest User' role (2af84b1e-32c8-42b7-82bc-daa82404023b).
# Graph application permission (pipeline service principal): Policy.Read.All
. (Join-Path $env:AZCC_LIB 'common.ps1')

$RESTRICTED = '2af84b1e-32c8-42b7-82bc-daa82404023b'
$q = @'
[[
  (guestUserRoleId == '{{RESTRICTED}}' && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  (guestUserRoleId == '{{RESTRICTED}}' && 'Guest user access is restricted to properties and memberships of their own directory objects')
    || 'Guest user access is not restricted to properties and memberships of their own directory objects'
]]
'@.Replace('{{RESTRICTED}}', $RESTRICTED)
Rest-Json "$GRAPH_URL/v1.0/policies/authorizationPolicy" $q | Emit-Rows
