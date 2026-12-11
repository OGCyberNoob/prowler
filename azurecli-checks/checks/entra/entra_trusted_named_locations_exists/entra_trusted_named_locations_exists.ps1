# entra_trusted_named_locations_exists  (tenant scope, Microsoft Graph)
# PASS for every named location that is trusted and has IP ranges; one FAIL
# for the tenant when there is none.
# Graph application permissions (pipeline service principal):
#   Policy.Read.All (named locations), Domain.Read.All or Directory.Read.All
#   (tenant default domain for the FAIL finding name; falls back to tenant id).
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Get-TenantDomain: default domain of the tenant (falls back to the tenant id).
function Get-TenantDomain {
    $d = "$(Az-JsonSoft rest --method get --url ($GRAPH_URL + '/v1.0/domains?$select=id,isDefault') --query 'value[?isDefault].id | [0]')"
    if ($d) { $d } else { $TENANT_ID }
}

$q = @'
value[?isTrusted == `true` && length(ipRanges || `[]`) > `0`].{id: id, name: displayName, cidrs: ipRanges[].cidrAddress || `[]`}
'@
$rows = @(Graph-Rows '/v1.0/identity/conditionalAccess/namedLocations' $q)

$found = $false
foreach ($r in $rows) {
    if (-not $r.id) { continue }
    $found = $true
    # Same rendering as Prowler's Python list: ['10.0.0.0/8', '1.2.3.4/32']
    $cidrs = @($r.cidrs | Where-Object { "$_" -ne '' })
    $list = '[]'
    if ($cidrs.Count -gt 0) { $list = "['" + ($cidrs -join "', '") + "']" }
    Emit PASS $r.id $r.name global "Trusted location $($r.name) exists with trusted IP ranges: $list"
}

if (-not $found) {
    $domain = Get-TenantDomain
    Emit FAIL $TENANT_ID $domain global 'There is no trusted location with IP ranges defined.'
}
