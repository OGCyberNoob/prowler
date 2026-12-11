#!/usr/bin/env bash
# postgresql_flexible_server_allow_access_services_disabled
# FAIL when a firewall rule 0.0.0.0 - 0.0.0.0 ("Allow public access from any
# Azure service") exists on the flexible server.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv postgres flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! open=$(az_tsv postgres flexible-server firewall-rule list --subscription "$SUBSCRIPTION_ID" \
    -g "$(rg_from_id "$id")" -n "$name" \
    --query "length([?startIpAddress=='0.0.0.0' && endIpAddress=='0.0.0.0'])"); then
    rc=1
    continue
  fi
  if [[ "${open:-0}" =~ ^[0-9]+$ ]] && ((open > 0)); then
    emit FAIL "$id" "$name" "$loc" "Flexible Postgresql server ${name} has allow public access from any Azure service enabled"
  else
    emit PASS "$id" "$name" "$loc" "Flexible Postgresql server ${name} has allow public access from any Azure service disabled"
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
