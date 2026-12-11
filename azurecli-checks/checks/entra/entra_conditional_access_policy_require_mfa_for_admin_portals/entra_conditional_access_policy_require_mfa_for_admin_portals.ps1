# entra_conditional_access_policy_require_mfa_for_admin_portals  (tenant scope, Microsoft Graph)
# PASS on the first Conditional Access policy that is enabled (report-only
# does not count), includes 'All' users, includes the target application
# MicrosoftAdminPortals (Microsoft Admin Portals) and has the 'mfa' built-in grant control.
# As in Prowler, user/app exclusions are not evaluated. One finding per tenant.
# Graph application permission (pipeline service principal): Policy.Read.All
. (Join-Path $env:AZCC_LIB 'common.ps1')

$TARGET = 'MicrosoftAdminPortals'
$q = @'
value[?state == 'enabled'
    && contains(conditions.users.includeUsers || `[]`, 'All')
    && contains(conditions.applications.includeApplications || `[]`, '{{TARGET}}')
    && contains(grantControls.builtInControls || `[]`, 'mfa')].{id: id, name: displayName}
'@.Replace('{{TARGET}}', $TARGET)
$match = @(Graph-Rows '/v1.0/identity/conditionalAccess/policies?$select=id,displayName,state,conditions,grantControls' $q)

if ($match.Count -gt 0) {
    $m = $match[0]
    Emit PASS $m.id $m.name global "Conditional Access Policy requires MFA for Microsoft Admin Portals."
} else {
    Emit FAIL 'Conditional Access Policy' 'Conditional Access Policy' global "Conditional Access Policy does not require MFA for Microsoft Admin Portals."
}
