#!/usr/bin/env bash
# entra_global_admin_in_less_than_five_users  (tenant scope, Microsoft Graph)
# Counts the users that are direct members of the activated 'Global
# Administrator' directory role (role-assignable groups and service principals
# are not expanded/counted, as in Prowler). PASS when fewer than 5. No finding
# when the role is not activated in the tenant (Prowler behaviour).
# Graph application permissions (pipeline service principal):
#   RoleManagement.Read.Directory (or Directory.Read.All)
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

rid=$(graph_rows "/v1.0/directoryRoles?\$select=id,displayName" "value[?displayName == 'Global Administrator'].id")
rid=${rid%%$'\n'*}
[[ -z "$rid" ]] && exit 0

members=$(graph_rows "/v1.0/directoryRoles/${rid}/members/microsoft.graph.user?\$select=id" "value[].[id]")
count=$(grep -c . <<<"$members" || true)

if (( count < 5 )); then
  emit PASS "$rid" "Global Administrator" global "There are ${count} global administrators."
else
  emit FAIL "$rid" "Global Administrator" global "There are ${count} global administrators. It should be less than five."
fi
