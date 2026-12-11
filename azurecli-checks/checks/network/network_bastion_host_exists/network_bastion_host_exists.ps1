# network_bastion_host_exists
# PASS for every Bastion Host in the subscription; one FAIL for the
# subscription when there is none. ARM is used because `az network bastion`
# needs the bastion extension.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$hosts = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Network/bastionHosts?api-version=2024-05-01" `
        "value[].['PASS', id, name, location, join('', ['Bastion Host ', name, ' exists in the subscription.'])]")

if ($hosts.Count -gt 0) {
    $hosts | Emit-Rows
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' 'Bastion Host from the subscription does not exist'
}
