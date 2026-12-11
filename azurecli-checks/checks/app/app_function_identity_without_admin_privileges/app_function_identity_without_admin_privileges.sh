#!/usr/bin/env bash
# app_function_identity_without_admin_privileges
# Function apps (kind functionapp*) with a managed identity: FAIL when the
# identity's principal holds Owner, Contributor, Role Based Access Control
# Administrator or User Access Administrator in a role assignment at the
# subscription scope (atScope(), same as Prowler). Functions without an
# identity are skipped. Two calls: sites list + role assignment list.
source "${AZCC_LIB:?}/common.sh"

functions=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || '', 'functionapp') && identity.type != null && identity.type != 'None'].[id, name, location, identity.principalId || 'None']")
[[ -z "${functions//[[:space:]]/}" ]] && exit 0

# principalId <TAB> role definition GUID, for the four admin roles only.
admin_assignments=$(arm_rows \
  "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&\$filter=atScope()" \
  "value[?ends_with(properties.roleDefinitionId, 'b24988ac-6180-42a0-ab88-20f7382dd24c') || ends_with(properties.roleDefinitionId, '8e3af657-a8ff-443c-a75c-2fe8c4bcb635') || ends_with(properties.roleDefinitionId, 'f58310d9-a9f6-439a-9e8d-f62e7b41a168') || ends_with(properties.roleDefinitionId, '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9')].[properties.principalId, properties.roleDefinitionId]")

role_name() {
  case "${1##*/}" in
    b24988ac-6180-42a0-ab88-20f7382dd24c) printf 'Contributor' ;;
    8e3af657-a8ff-443c-a75c-2fe8c4bcb635) printf 'Owner' ;;
    f58310d9-a9f6-439a-9e8d-f62e7b41a168) printf 'Role Based Access Control Administrator' ;;
    18d7d88d-d35e-4fb5-a5c3-7773c20a72d9) printf 'User Access Administrator' ;;
  esac
}

while IFS="$US" read -r id name loc principal; do
  [[ -z "${id:-}" ]] && continue
  roles=()
  while IFS="$US" read -r agent role_def; do
    [[ -z "${agent:-}" ]] && continue
    [[ "$principal" != "None" && "${agent,,}" == "${principal,,}" ]] && roles+=("$(role_name "$role_def")")
  done < <(tsv_safe <<<"$admin_assignments")
  if (( ${#roles[@]} == 0 )); then
    emit PASS "$id" "$name" "$loc" "Function $name has a managed identity enabled but without admin privileges."
  elif (( ${#roles[@]} == 1 )); then
    emit FAIL "$id" "$name" "$loc" "Function $name has a managed identity enabled and it is configure with admin privileges using role ${roles[0]}."
  else
    joined=$(printf '%s, ' "${roles[@]}")
    emit FAIL "$id" "$name" "$loc" "Function $name has a managed identity enabled and it is configure with admin privileges using roles: ${joined%, }."
  fi
done < <(tsv_safe <<<"$functions")
