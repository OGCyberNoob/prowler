#!/usr/bin/env bash
# entra_authentication_methods_policy_strong_auth_enforced  (tenant scope, Microsoft Graph)
# PASS when BOTH: the MFA registration campaign
# (registrationEnforcement.authenticationMethodsRegistrationCampaign.state) is
# 'enabled' AND at least one strong method (microsoftAuthenticator, fido2,
# x509Certificate) is enabled in the authentication methods policy.
# Graph application permissions (pipeline service principal):
#   Policy.Read.All (authenticationMethodsPolicy), Domain.Read.All or
#   Directory.Read.All (tenant default domain used in the message).
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

STRONG="['#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration', '#microsoft.graph.fido2AuthenticationMethodConfiguration', '#microsoft.graph.x509CertificateAuthenticationMethodConfiguration']"
row=$(rest_tsv "${GRAPH_URL}/v1.0/policies/authenticationMethodsPolicy" "[[
  id || '',
  registrationEnforcement.authenticationMethodsRegistrationCampaign.state || '',
  join(',', authenticationMethodConfigurations[?state == 'enabled' && contains(${STRONG}, \"@odata.type\")].\"@odata.type\" || \`[]\`)
]]")
IFS="$US" read -r pid campaign types < <(tsv_safe <<<"$row")
[[ "$pid" == "None" ]] && pid=""

domain=$(az rest --method get --url "${GRAPH_URL}/v1.0/domains?\$select=id,isDefault" \
  --query "value[?isDefault].id | [0]" --only-show-errors -o tsv 2>/dev/null || true)
[[ -z "$domain" || "$domain" == "None" ]] && domain="$TENANT_ID"

# "#microsoft.graph.fido2AuthenticationMethodConfiguration" -> "fido2"
methods=""
IFS=',' read -r -a _types <<<"$types"
for t in "${_types[@]}"; do
  [[ -z "$t" ]] && continue
  m=${t##*.}
  m=${m%AuthenticationMethodConfiguration}
  methods+="${methods:+, }$m"
done

if [[ "$campaign" == "enabled" && -n "$methods" ]]; then
  emit PASS "$pid" "Authentication Methods Policy" global \
    "Strong authentication is enforced for tenant ${domain}: the MFA registration campaign is enabled and strong methods are enabled (${methods})."
else
  issues=""
  [[ "$campaign" != "enabled" ]] && issues="the MFA registration campaign is not enabled"
  [[ -z "$methods" ]] && issues+="${issues:+; }no strong authentication methods (Microsoft Authenticator, FIDO2, or X.509 Certificate) are enabled"
  emit FAIL "$pid" "Authentication Methods Policy" global \
    "Strong authentication is not enforced for tenant ${domain}: ${issues}."
fi
