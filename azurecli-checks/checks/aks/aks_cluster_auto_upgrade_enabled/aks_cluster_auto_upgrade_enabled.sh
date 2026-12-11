#!/usr/bin/env bash
# aks_cluster_auto_upgrade_enabled
# PASS when autoUpgradeProfile.upgradeChannel is set and is not "none"
# (case-insensitive, so compared in bash). Like Prowler, only clusters that
# report a kubernetesVersion are evaluated.
source "${AZCC_LIB:?}/common.sh"

rows=$(az_tsv aks list --subscription "$SUBSCRIPTION_ID" \
  --query "[?kubernetesVersion].[id, name, location, autoUpgradeProfile.upgradeChannel || '']")

while IFS="$US" read -r id name loc channel; do
  [[ -z "${id:-}" ]] && continue
  channel="${channel// /}"
  if [[ -n "$channel" && "${channel,,}" != "none" ]]; then
    emit PASS "$id" "$name" "$loc" "Cluster '$name' has auto-upgrade channel."
  else
    emit FAIL "$id" "$name" "$loc" "Cluster '$name' does not have auto-upgrade configured."
  fi
done < <(tsv_safe <<<"$rows")
