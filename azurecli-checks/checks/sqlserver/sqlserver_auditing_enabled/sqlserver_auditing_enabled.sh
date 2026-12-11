#!/usr/bin/env bash
# sqlserver_auditing_enabled
# FAIL when any server-level blob auditing policy of the SQL server is Disabled
# (Prowler: server_blob_auditing_policies.list_by_server, state == "Disabled").
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! disabled=$(rest_tsv "${ARM_URL}${id}/auditingSettings?api-version=2021-11-01" \
    "length(value[?properties.state=='Disabled'])"); then
    echo "azcc: could not read auditing settings of SQL server ${name}" >&2
    rc=1
    continue
  fi
  if [[ "${disabled:-0}" =~ ^[0-9]+$ ]] && ((disabled > 0)); then
    emit FAIL "$id" "$name" "$loc" "SQL Server ${name} does not have any auditing policy configured."
  else
    emit PASS "$id" "$name" "$loc" "SQL Server ${name} has an auditing policy configured."
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
