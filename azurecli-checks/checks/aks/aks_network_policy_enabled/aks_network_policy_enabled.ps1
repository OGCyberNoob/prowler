# aks_network_policy_enabled
# FAIL when networkProfile.networkPolicy is unset or "none" (case-insensitive).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$clusters = @(Az-Json aks list --subscription $SUBSCRIPTION_ID `
    --query '[?kubernetesVersion].{id: id, name: name, location: location, policy: networkProfile.networkPolicy}')

foreach ($c in $clusters) {
    $policy = "$($c.policy)" -replace ' ', ''
    if (-not $policy -or $policy -eq 'none') {
        Emit FAIL $c.id $c.name $c.location "Network policy is not enabled for cluster '$($c.name)'."
    } else {
        Emit PASS $c.id $c.name $c.location "Network policy is enabled for cluster '$($c.name)'."
    }
}
