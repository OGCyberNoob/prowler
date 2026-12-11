# entra_users_cannot_create_microsoft_365_groups  (tenant scope, Microsoft Graph)
# Looks at the first tenant group setting named 'Group.Unified': PASS when its
# EnableGroupCreation value is not "true". No Group.Unified setting means the
# tenant default (users can create groups) -> FAIL.
# Graph application permissions (pipeline service principal):
#   Directory.Read.All (groupSettings; also covers the default-domain lookup).
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Get-TenantDomain: default domain of the tenant (falls back to the tenant id).
function Get-TenantDomain {
    $d = "$(Az-JsonSoft rest --method get --url ($GRAPH_URL + '/v1.0/domains?$select=id,isDefault') --query 'value[?isDefault].id | [0]')"
    if ($d) { $d } else { $TENANT_ID }
}

$q = @'
value[?displayName == 'Group.Unified'].{
  id: id, name: displayName,
  status: (length(values[?name == 'EnableGroupCreation' && value != 'true'] || `[]`) > `0` && 'PASS') || 'FAIL'}
'@
$rows = @(Graph-Rows '/v1.0/groupSettings' $q)

if ($rows.Count -gt 0) {
    $s = $rows[0]
    if ($s.status -eq 'PASS') {
        Emit PASS $s.id $s.name global 'Users cannot create Microsoft 365 groups.'
    } else {
        Emit FAIL $s.id $s.name global 'Users can create Microsoft 365 groups.'
    }
} else {
    $domain = Get-TenantDomain
    Emit FAIL $TENANT_ID $domain global 'Users can create Microsoft 365 groups.'
}
