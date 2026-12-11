#!/usr/bin/env bash
# sqlserver_tde_encryption_enabled
# One finding per user database (master is ignored): PASS when Transparent
# Data Encryption is Enabled.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name]")

rc=0
while IFS="$US" read -r id name; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  rg=$(rg_from_id "$id")
  if ! dbs=$(az_tsv sql db list --subscription "$SUBSCRIPTION_ID" -g "$rg" -s "$name" --query "[].[id, name, location]"); then
    rc=1
    continue
  fi
  while IFS="$US" read -r db_id db loc; do
    [[ -z "${db_id:-}" || "${db,,}" == "master" ]] && continue
    if ! state=$(az_tsv sql db tde show --subscription "$SUBSCRIPTION_ID" -g "$rg" -s "$name" -d "$db" --query "state"); then
      rc=1
      continue
    fi
    if [[ "$state" == "Enabled" ]]; then
      emit PASS "$db_id" "$db" "$loc" "Database ${db} from SQL Server ${name} has TDE enabled"
    else
      emit FAIL "$db_id" "$db" "$loc" "Database ${db} from SQL Server ${name} has TDE disabled"
    fi
  done < <(tsv_safe <<<"$dbs")
done < <(tsv_safe <<<"$servers")
exit "$rc"
