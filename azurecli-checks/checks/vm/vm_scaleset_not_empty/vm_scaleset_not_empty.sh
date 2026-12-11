#!/usr/bin/env bash
# vm_scaleset_not_empty
# FAIL when the scale set has no VM instances (az vmss list-instances, one
# call per scale set, same API Prowler uses).
source "${AZCC_LIB:?}/common.sh"

rows=$(az_tsv vmss list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  count=$(az_tsv vmss list-instances --subscription "$SUBSCRIPTION_ID" \
    --resource-group "$(rg_from_id "$id")" --name "$name" --query "length(@)")
  if [[ "${count:-0}" =~ ^[0-9]+$ ]] && (( count > 0 )); then
    emit PASS "$id" "$name" "$loc" "Scale set '$name' has $count VM instances."
  else
    emit FAIL "$id" "$name" "$loc" "Scale set '$name' is empty: no VM instances present."
  fi
done < <(tsv_safe <<<"$rows")
