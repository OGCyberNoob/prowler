# aks_cluster_auto_upgrade_enabled
# PASS when autoUpgradeProfile.upgradeChannel is set and is not "none"
# (case-insensitive). Like Prowler, only clusters that report a
# kubernetesVersion are evaluated.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$clusters = @(Az-Json aks list --subscription $SUBSCRIPTION_ID `
    --query '[?kubernetesVersion].{id: id, name: name, location: location, channel: autoUpgradeProfile.upgradeChannel}')

foreach ($c in $clusters) {
    $channel = "$($c.channel)".Trim()
    if ($channel -and $channel -ne 'none') {
        Emit PASS $c.id $c.name $c.location "Cluster '$($c.name)' has auto-upgrade channel."
    } else {
        Emit FAIL $c.id $c.name $c.location "Cluster '$($c.name)' does not have auto-upgrade configured."
    }
}
