#!/usr/bin/env bash
# sqlserver_microsoft_defender_enabled
# PASS when the server security alert policy (Microsoft Defender for SQL /
# Advanced Threat Protection, securityAlertPolicies/Default) is Enabled.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! state=$(rest_tsv "${ARM_URL}${id}/securityAlertPolicies/Default?api-version=2021-11-01" \
    "properties.state"); then
    echo "azcc: could not read security alert policy of SQL server ${name}" >&2
    rc=1
    continue
  fi
  if [[ "$state" == "Enabled" ]]; then
    emit PASS "$id" "$name" "$loc" "SQL Server ${name} has microsoft defender enabled."
  else
    emit FAIL "$id" "$name" "$loc" "SQL Server ${name} has microsoft defender disabled."
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
