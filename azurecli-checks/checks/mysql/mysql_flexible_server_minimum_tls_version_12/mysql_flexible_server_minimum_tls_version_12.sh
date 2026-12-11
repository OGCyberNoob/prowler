#!/usr/bin/env bash
# mysql_flexible_server_minimum_tls_version_12
# PASS when the tls_version server parameter exists and allows neither TLSv1.0
# nor TLSv1.1 (exact, case-sensitive match on the comma-separated list).
# One `parameter list` per server (Prowler: configurations.list_by_server). When the
# parameter exists the finding's resource id is the configuration id, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv mysql flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! param=$(az_tsv mysql flexible-server parameter list --subscription "$SUBSCRIPTION_ID" \
    -g "$(rg_from_id "$id")" -s "$name" --query "[?name=='tls_version'].[id, value || '']"); then
    rc=1
    continue
  fi
  IFS="$US" read -r param_id value < <(tsv_safe <<<"$param")
  if [[ -z "${param_id:-}" ]]; then
    emit FAIL "$id" "$name" "$loc" "TLS version is not configured in server ${name}."
  elif [[ ",${value}," == *",TLSv1.0,"* || ",${value}," == *",TLSv1.1,"* ]]; then
    emit FAIL "$param_id" "$name" "$loc" "TLS version is ${value} in server ${name}. There is at least one version of TLS that is considered insecure."
  else
    emit PASS "$param_id" "$name" "$loc" "TLS version is ${value} in server ${name}. This version of TLS is considered secure."
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
