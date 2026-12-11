# entra_global_admin_in_less_than_five_users  (tenant scope, Microsoft Graph)
# Counts the users that are direct members of the activated 'Global
# Administrator' directory role (role-assignable groups and service principals
# are not expanded/counted, as in Prowler). PASS when fewer than 5. No finding
# when the role is not activated in the tenant (Prowler behaviour).
# Graph application permissions (pipeline service principal):
#   RoleManagement.Read.Directory (or Directory.Read.All)
. (Join-Path $env:AZCC_LIB 'common.ps1')

$roles = @(Graph-Rows '/v1.0/directoryRoles?$select=id,displayName' "value[?displayName == 'Global Administrator'].id")
if ($roles.Count -eq 0 -or -not $roles[0]) { return }
$rid = "$($roles[0])"

$members = @(Graph-Rows ('/v1.0/directoryRoles/' + $rid + '/members/microsoft.graph.user?$select=id') 'value[].id')
$count = @($members | Where-Object { $_ }).Count

if ($count -lt 5) {
    Emit PASS $rid 'Global Administrator' global "There are $count global administrators."
} else {
    Emit FAIL $rid 'Global Administrator' global "There are $count global administrators. It should be less than five."
}
