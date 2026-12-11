#!/usr/bin/env bash
# postgresql_flexible_server_enforce_ssl_enabled
# PASS when the require_secure_transport server parameter is ON (case-insensitive).
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv postgres flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! value=$(az_tsv postgres flexible-server parameter list --subscription "$SUBSCRIPTION_ID" \
    -g "$(rg_from_id "$id")" -s "$name" --query "[?name=='require_secure_transport'].value | [0]"); then
    rc=1
    continue
  fi
  if [[ "${value^^}" == "ON" ]]; then
    emit PASS "$id" "$name" "$loc" "Flexible Postgresql server ${name} has enforce ssl enabled"
  else
    emit FAIL "$id" "$name" "$loc" "Flexible Postgresql server ${name} has enforce ssl disabled"
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
