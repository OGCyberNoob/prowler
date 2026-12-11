#!/usr/bin/env bash
# entra_conditional_access_policy_require_mfa_for_admin_portals  (tenant scope, Microsoft Graph)
# PASS on the first Conditional Access policy that is enabled (report-only
# does not count), includes 'All' users, includes the target application
# MicrosoftAdminPortals (Microsoft Admin Portals) and has the 'mfa' built-in grant control.
# As in Prowler, user/app exclusions are not evaluated. One finding per tenant.
# Graph application permission (pipeline service principal): Policy.Read.All
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

TARGET='MicrosoftAdminPortals'
match=$(graph_rows "/v1.0/identity/conditionalAccess/policies?\$select=id,displayName,state,conditions,grantControls" "value[?state == 'enabled'
    && contains(conditions.users.includeUsers || \`[]\`, 'All')
    && contains(conditions.applications.includeApplications || \`[]\`, '${TARGET}')
    && contains(grantControls.builtInControls || \`[]\`, 'mfa')].[id, displayName]")
match=${match%%$'\n'*}

if [[ -n "$match" ]]; then
  IFS="$US" read -r pid pname < <(tsv_safe <<<"$match")
  emit PASS "$pid" "$pname" global "Conditional Access Policy requires MFA for Microsoft Admin Portals."
else
  emit FAIL "Conditional Access Policy" "Conditional Access Policy" global "Conditional Access Policy does not require MFA for Microsoft Admin Portals."
fi
