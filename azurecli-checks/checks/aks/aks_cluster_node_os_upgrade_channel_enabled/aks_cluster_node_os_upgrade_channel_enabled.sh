#!/usr/bin/env bash
# aks_cluster_node_os_upgrade_channel_enabled
# PASS when autoUpgradeProfile.nodeOsUpgradeChannel is one AKS applies
# (NodeImage or SecurityPatch, case-insensitive). "None"/"Unmanaged" FAIL,
# as does an unset channel.
source "${AZCC_LIB:?}/common.sh"

rows=$(az_tsv aks list --subscription "$SUBSCRIPTION_ID" \
  --query "[?kubernetesVersion].[id, name, location, autoUpgradeProfile.nodeOsUpgradeChannel || '']")

while IFS="$US" read -r id name loc channel; do
  [[ -z "${id:-}" ]] && continue
  channel="${channel// /}"
  case "${channel,,}" in
    nodeimage | securitypatch)
      emit PASS "$id" "$name" "$loc" "Cluster '$name' has AKS-managed node OS auto-upgrade channel '$channel'." ;;
    "")
      emit FAIL "$id" "$name" "$loc" "Cluster '$name' does not have a node OS auto-upgrade channel configured." ;;
    *)
      emit FAIL "$id" "$name" "$loc" "Cluster '$name' has node OS auto-upgrade channel '$channel', which is not applied by AKS." ;;
  esac
done < <(tsv_safe <<<"$rows")
