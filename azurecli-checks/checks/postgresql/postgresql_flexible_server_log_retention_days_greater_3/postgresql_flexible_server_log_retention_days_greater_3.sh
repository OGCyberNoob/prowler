#!/usr/bin/env bash
# postgresql_flexible_server_log_retention_days_greater_3
# PASS when the logfiles.retention_days server parameter is between 4 and 7
# days (Prowler: 3 < value < 8; 7 is the maximum Azure allows).
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv postgres flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! days=$(az_tsv postgres flexible-server parameter list --subscription "$SUBSCRIPTION_ID" \
    -g "$(rg_from_id "$id")" -s "$name" --query "[?name=='logfiles.retention_days'].value | [0]"); then
    rc=1
    continue
  fi
  [[ "$days" == "None" ]] && days=""
  if [[ -z "$days" ]]; then
    emit FAIL "$id" "$name" "$loc" "Flexible Postgresql server ${name} has log_retention disabled"
  elif [[ "$days" =~ ^[0-9]+$ ]] && ((10#$days > 3 && 10#$days < 8)); then
    emit PASS "$id" "$name" "$loc" "Flexible Postgresql server ${name} has log_retention set to ${days}"
  else
    emit FAIL "$id" "$name" "$loc" "Flexible Postgresql server ${name} has log_retention set to ${days}"
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
