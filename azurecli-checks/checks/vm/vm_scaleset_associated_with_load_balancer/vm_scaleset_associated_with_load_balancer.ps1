# vm_scaleset_associated_with_load_balancer
# PASS when any NIC IP configuration of the scale set's VM profile references a
# load balancer backend address pool; the pool names are listed.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$rows = @(Az-Json vmss list --subscription $SUBSCRIPTION_ID --query @'
[].{id: id, name: name, location: location,
  pools: join(',', virtualMachineProfile.networkProfile.networkInterfaceConfigurations[].ipConfigurations[].loadBalancerBackendAddressPools[].id || `[]`)}
'@)

foreach ($r in $rows) {
    if (-not $r.id) { continue }
    $pools = "$($r.pools)"
    if ($pools) {
        $names = @($pools -split ',' | Where-Object { $_ } |
                ForEach-Object { $_.Substring($_.LastIndexOf('/') + 1) }) -join ', '
        Emit PASS $r.id $r.name $r.location "Scale set '$($r.name)' is associated with load balancer backend pool(s): $names."
    } else {
        Emit FAIL $r.id $r.name $r.location "Scale set '$($r.name)' is not associated with any load balancer backend pool."
    }
}
