#!/usr/bin/env bash
# postgresql_flexible_server_log_disconnections_on
# PASS when the log_disconnections server parameter is ON (case-insensitive).
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv postgres flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! value=$(az_tsv postgres flexible-server parameter list --subscription "$SUBSCRIPTION_ID" \
    -g "$(rg_from_id "$id")" -s "$name" --query "[?name=='log_disconnections'].value | [0]"); then
    rc=1
    continue
  fi
  if [[ "${value^^}" == "ON" ]]; then
    emit PASS "$id" "$name" "$loc" "Flexible Postgresql server ${name} has log_disconnections enabled"
  else
    emit FAIL "$id" "$name" "$loc" "Flexible Postgresql server ${name} has log_disconnections disabled"
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
