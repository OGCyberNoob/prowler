#!/usr/bin/env bash
# aks_network_policy_enabled
# FAIL when networkProfile.networkPolicy is unset or "none" (case-insensitive).
source "${AZCC_LIB:?}/common.sh"

rows=$(az_tsv aks list --subscription "$SUBSCRIPTION_ID" \
  --query "[?kubernetesVersion].[id, name, location, networkProfile.networkPolicy || '']")

while IFS="$US" read -r id name loc policy; do
  [[ -z "${id:-}" ]] && continue
  policy="${policy// /}"
  if [[ -z "$policy" || "${policy,,}" == "none" ]]; then
    emit FAIL "$id" "$name" "$loc" "Network policy is not enabled for cluster '$name'."
  else
    emit PASS "$id" "$name" "$loc" "Network policy is enabled for cluster '$name'."
  fi
done < <(tsv_safe <<<"$rows")
