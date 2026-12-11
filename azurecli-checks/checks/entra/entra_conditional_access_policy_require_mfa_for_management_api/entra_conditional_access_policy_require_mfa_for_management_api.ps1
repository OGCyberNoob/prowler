# entra_conditional_access_policy_require_mfa_for_management_api  (tenant scope, Microsoft Graph)
# PASS on the first Conditional Access policy that is enabled (report-only
# does not count), includes 'All' users, includes the target application
# 797f4846-ba00-4fd7-ba43-dac1f8f63013 (Windows Azure Service Management API) and has the 'mfa' built-in grant control.
# As in Prowler, user/app exclusions are not evaluated. One finding per tenant.
# Graph application permission (pipeline service principal): Policy.Read.All
. (Join-Path $env:AZCC_LIB 'common.ps1')

$TARGET = '797f4846-ba00-4fd7-ba43-dac1f8f63013'
$q = @'
value[?state == 'enabled'
    && contains(conditions.users.includeUsers || `[]`, 'All')
    && contains(conditions.applications.includeApplications || `[]`, '{{TARGET}}')
    && contains(grantControls.builtInControls || `[]`, 'mfa')].{id: id, name: displayName}
'@.Replace('{{TARGET}}', $TARGET)
$match = @(Graph-Rows '/v1.0/identity/conditionalAccess/policies?$select=id,displayName,state,conditions,grantControls' $q)

if ($match.Count -gt 0) {
    $m = $match[0]
    Emit PASS $m.id $m.name global "Conditional Access Policy requires MFA for management API."
} else {
    Emit FAIL 'Conditional Access Policy' 'Conditional Access Policy' global "Conditional Access Policy does not require MFA for management API."
}
