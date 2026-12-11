#!/usr/bin/env bash
# vm_scaleset_associated_with_load_balancer
# PASS when any NIC IP configuration of the scale set's VM profile references a
# load balancer backend address pool; the pool names are listed.
source "${AZCC_LIB:?}/common.sh"

rows=$(az_tsv vmss list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location,
  join(',', virtualMachineProfile.networkProfile.networkInterfaceConfigurations[].ipConfigurations[].loadBalancerBackendAddressPools[].id || \`[]\`)]")

while IFS="$US" read -r id name loc pools; do
  [[ -z "${id:-}" ]] && continue
  if [[ -n "$pools" ]]; then
    names=""
    IFS=',' read -r -a arr <<<"$pools"
    for p in "${arr[@]}"; do
      [[ -n "$p" ]] && names+="${names:+, }${p##*/}"
    done
    emit PASS "$id" "$name" "$loc" "Scale set '$name' is associated with load balancer backend pool(s): $names."
  else
    emit FAIL "$id" "$name" "$loc" "Scale set '$name' is not associated with any load balancer backend pool."
  fi
done < <(tsv_safe <<<"$rows")
