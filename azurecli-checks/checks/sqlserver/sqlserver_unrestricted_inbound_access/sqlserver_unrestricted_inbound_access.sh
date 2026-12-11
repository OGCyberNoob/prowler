#!/usr/bin/env bash
# sqlserver_unrestricted_inbound_access
# FAIL when the SQL server has a firewall rule 0.0.0.0 - 255.255.255.255.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! open=$(az_tsv sql server firewall-rule list --subscription "$SUBSCRIPTION_ID" \
    -g "$(rg_from_id "$id")" -s "$name" \
    --query "length([?startIpAddress=='0.0.0.0' && endIpAddress=='255.255.255.255'])"); then
    rc=1
    continue
  fi
  if [[ "${open:-0}" =~ ^[0-9]+$ ]] && ((open > 0)); then
    emit FAIL "$id" "$name" "$loc" "SQL Server ${name} has firewall rules allowing 0.0.0.0-255.255.255.255."
  else
    emit PASS "$id" "$name" "$loc" "SQL Server ${name} does not have firewall rules allowing 0.0.0.0-255.255.255.255."
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
