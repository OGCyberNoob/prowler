# entra_authentication_methods_policy_strong_auth_enforced  (tenant scope, Microsoft Graph)
# PASS when BOTH: the MFA registration campaign
# (registrationEnforcement.authenticationMethodsRegistrationCampaign.state) is
# 'enabled' AND at least one strong method (microsoftAuthenticator, fido2,
# x509Certificate) is enabled in the authentication methods policy.
# Graph application permissions (pipeline service principal):
#   Policy.Read.All (authenticationMethodsPolicy), Domain.Read.All or
#   Directory.Read.All (tenant default domain used in the message).
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Get-TenantDomain: default domain of the tenant (falls back to the tenant id).
function Get-TenantDomain {
    $d = "$(Az-JsonSoft rest --method get --url ($GRAPH_URL + '/v1.0/domains?$select=id,isDefault') --query 'value[?isDefault].id | [0]')"
    if ($d) { $d } else { $TENANT_ID }
}

$STRONG = "['#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration', '#microsoft.graph.fido2AuthenticationMethodConfiguration', '#microsoft.graph.x509CertificateAuthenticationMethodConfiguration']"
$q = @'
{
  id: id || '',
  campaign: registrationEnforcement.authenticationMethodsRegistrationCampaign.state || '',
  types: authenticationMethodConfigurations[?state == 'enabled' && contains({{STRONG}}, "@odata.type")]."@odata.type" || `[]`
}
'@.Replace('{{STRONG}}', $STRONG)
$policy = Rest-Json "$GRAPH_URL/v1.0/policies/authenticationMethodsPolicy" $q
$policyId = "$($policy.id)"
$campaign = "$($policy.campaign)"

$domain = Get-TenantDomain

# "#microsoft.graph.fido2AuthenticationMethodConfiguration" -> "fido2"
$names = @()
foreach ($t in @($policy.types)) {
    if (-not $t) { continue }
    $m = "$t"
    $m = $m.Substring($m.LastIndexOf('.') + 1)
    $m = $m -creplace 'AuthenticationMethodConfiguration$', ''
    $names += $m
}
$methods = $names -join ', '

if ($campaign -ceq 'enabled' -and $methods) {
    Emit PASS $policyId 'Authentication Methods Policy' global `
        "Strong authentication is enforced for tenant ${domain}: the MFA registration campaign is enabled and strong methods are enabled ($methods)."
} else {
    $issues = @()
    if ($campaign -cne 'enabled') { $issues += 'the MFA registration campaign is not enabled' }
    if (-not $methods) { $issues += 'no strong authentication methods (Microsoft Authenticator, FIDO2, or X.509 Certificate) are enabled' }
    Emit FAIL $policyId 'Authentication Methods Policy' global `
        "Strong authentication is not enforced for tenant ${domain}: $($issues -join '; ')."
}
