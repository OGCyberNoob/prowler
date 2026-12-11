#!/usr/bin/env bash
# entra_conditional_access_policy_require_mfa_for_management_api  (tenant scope, Microsoft Graph)
# PASS on the first Conditional Access policy that is enabled (report-only
# does not count), includes 'All' users, includes the target application
# 797f4846-ba00-4fd7-ba43-dac1f8f63013 (Windows Azure Service Management API) and has the 'mfa' built-in grant control.
# As in Prowler, user/app exclusions are not evaluated. One finding per tenant.
# Graph application permission (pipeline service principal): Policy.Read.All
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

TARGET='797f4846-ba00-4fd7-ba43-dac1f8f63013'
match=$(graph_rows "/v1.0/identity/conditionalAccess/policies?\$select=id,displayName,state,conditions,grantControls" "value[?state == 'enabled'
    && contains(conditions.users.includeUsers || \`[]\`, 'All')
    && contains(conditions.applications.includeApplications || \`[]\`, '${TARGET}')
    && contains(grantControls.builtInControls || \`[]\`, 'mfa')].[id, displayName]")
match=${match%%$'\n'*}

if [[ -n "$match" ]]; then
  IFS="$US" read -r pid pname < <(tsv_safe <<<"$match")
  emit PASS "$pid" "$pname" global "Conditional Access Policy requires MFA for management API."
else
  emit FAIL "Conditional Access Policy" "Conditional Access Policy" global "Conditional Access Policy does not require MFA for management API."
fi
