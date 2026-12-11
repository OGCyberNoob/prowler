#!/usr/bin/env bash
# mysql_flexible_server_audit_log_connection_activated
# PASS when the audit_log_events server parameter includes CONNECTION
# (comma-separated list, case-insensitive).
# One `parameter list` per server (Prowler: configurations.list_by_server). When the
# parameter exists the finding's resource id is the configuration id, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv mysql flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! param=$(az_tsv mysql flexible-server parameter list --subscription "$SUBSCRIPTION_ID" \
    -g "$(rg_from_id "$id")" -s "$name" --query "[?name=='audit_log_events'].[id, value || '']"); then
    rc=1
    continue
  fi
  IFS="$US" read -r param_id value < <(tsv_safe <<<"$param")
  if [[ -z "${param_id:-}" ]]; then
    emit FAIL "$id" "$name" "$loc" "Audit log is disabled for server ${name}."
  elif [[ ",${value,,}," == *",connection,"* ]]; then
    emit PASS "$param_id" "$name" "$loc" "Audit log is enabled for server ${name}."
  else
    emit FAIL "$param_id" "$name" "$loc" "Audit log is disabled for server ${name}."
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
