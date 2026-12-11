# network_subnet_nsg_associated
# Every subnet must have a Network Security Group associated. Azure-managed
# subnets (GatewaySubnet, AzureFirewallSubnet, AzureFirewallManagementSubnet,
# AzureBastionSubnet, RouteServerSubnet) are skipped, as in Prowler.
# Findings use the subnet id, "<vnet>/<subnet>" as name and the VNet location.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$vnets = @(Az-Json network vnet list --subscription $SUBSCRIPTION_ID --query @'
[].{name: name, location: location,
    subnets: (subnets || `[]`)[].{id: id, name: name, nsg: networkSecurityGroup.id}}
'@)

# Subnet names are matched case-sensitively, as in the bash check.
$managed = 'GatewaySubnet', 'AzureFirewallSubnet', 'AzureFirewallManagementSubnet', 'AzureBastionSubnet', 'RouteServerSubnet'

foreach ($v in $vnets) {
    foreach ($s in @($v.subnets)) {
        if ($null -eq $s) { continue }
        if ($s.name -cin $managed) { continue }
        if ($s.nsg) {
            Emit PASS $s.id "$($v.name)/$($s.name)" $v.location "Subnet '$($s.name)' in VNet '$($v.name)' has an NSG associated."
        } else {
            Emit FAIL $s.id "$($v.name)/$($s.name)" $v.location "Subnet '$($s.name)' in VNet '$($v.name)' does not have an NSG associated."
        }
    }
}
