#!/usr/bin/env bash
# iam_custom_role_has_permissions_to_administer_resource_locks
# Same walk as Prowler: custom roles are reported in API order with FAIL until
# the first role whose actions match ^Microsoft.Authorization/locks/.* (PASS),
# then the evaluation stops. No custom roles -> no finding.
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

GS=$'\x1d'
rows=$(az_tsv role definition list --custom-role-only true --scope "/subscriptions/${SUBSCRIPTION_ID}" \
  --subscription "$SUBSCRIPTION_ID" --query "[].[id, roleName, join('${GS}', permissions[].actions[] || \`[]\`)]")

while IFS="$US" read -r rid rname actions; do
  [[ -z "${rid:-}" ]] && continue
  found=0
  IFS="$GS" read -r -a _acts <<<"$actions"
  for a in "${_acts[@]}"; do
    # Python re.search('^Microsoft.Authorization/locks/.*'): '.' is any char.
    if [[ "$a" =~ ^Microsoft.Authorization/locks/ ]]; then found=1; break; fi
  done
  if (( found )); then
    emit PASS "$rid" "$rname" global "Role ${rname} has permission to administer resource locks."
    break
  fi
  emit FAIL "$rid" "$rname" global "Role ${rname} has no permission to administer resource locks."
done < <(tsv_safe <<<"$rows")
