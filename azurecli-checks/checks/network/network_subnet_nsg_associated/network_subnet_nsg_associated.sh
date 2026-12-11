#!/usr/bin/env bash
# network_subnet_nsg_associated
# Every subnet must have a Network Security Group associated. Azure-managed
# subnets (GatewaySubnet, AzureFirewallSubnet, AzureFirewallManagementSubnet,
# AzureBastionSubnet, RouteServerSubnet) are skipped, as in Prowler.
# Findings use the subnet id, "<vnet>/<subnet>" as name and the VNet location.
source "${AZCC_LIB:?}/common.sh"

# One "V" row per VNet followed by one "S" row per subnet ("-" = no NSG).
rows=$(az_tsv network vnet list --subscription "$SUBSCRIPTION_ID" --query "[].[
  [['V', name, location]],
  (subnets || \`[]\`)[].['S', id, name, networkSecurityGroup.id || '-']
][][]")

vnet_name="" vnet_loc=""
while IFS="$US" read -r kind a b c; do
  case "${kind:-}" in
    V) vnet_name="$a" vnet_loc="$b" ;;
    S)
      case "$b" in
        GatewaySubnet | AzureFirewallSubnet | AzureFirewallManagementSubnet | AzureBastionSubnet | RouteServerSubnet) continue ;;
      esac
      if [[ "$c" != "-" ]]; then
        emit PASS "$a" "${vnet_name}/${b}" "$vnet_loc" "Subnet '${b}' in VNet '${vnet_name}' has an NSG associated."
      else
        emit FAIL "$a" "${vnet_name}/${b}" "$vnet_loc" "Subnet '${b}' in VNet '${vnet_name}' does not have an NSG associated."
      fi
      ;;
  esac
done < <(tsv_safe <<<"$rows")
