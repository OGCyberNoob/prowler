# aks_cluster_node_os_upgrade_channel_enabled
# PASS when autoUpgradeProfile.nodeOsUpgradeChannel is one AKS applies
# (NodeImage or SecurityPatch, case-insensitive). "None"/"Unmanaged" FAIL,
# as does an unset channel.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$clusters = @(Az-Json aks list --subscription $SUBSCRIPTION_ID `
    --query '[?kubernetesVersion].{id: id, name: name, location: location, channel: autoUpgradeProfile.nodeOsUpgradeChannel}')

foreach ($c in $clusters) {
    $channel = "$($c.channel)" -replace ' ', ''
    if ($channel -in 'nodeimage', 'securitypatch') {
        Emit PASS $c.id $c.name $c.location "Cluster '$($c.name)' has AKS-managed node OS auto-upgrade channel '$channel'."
    } elseif (-not $channel) {
        Emit FAIL $c.id $c.name $c.location "Cluster '$($c.name)' does not have a node OS auto-upgrade channel configured."
    } else {
        Emit FAIL $c.id $c.name $c.location "Cluster '$($c.name)' has node OS auto-upgrade channel '$channel', which is not applied by AKS."
    }
}
