# defender_ensure_iot_hub_defender_is_on
# PASS for each IoT Security Solution whose status is 'Enabled'; FAIL on the
# subscription when there is no IoT Security Solution at all.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[].{
  status: (status == 'Enabled' && 'PASS') || 'FAIL',
  id: id, name: name,
  msg: join('', ['The security solution ', name, ' is ', (status == 'Enabled' && 'enabled.') || 'disabled.'])
}
'@
$rows = @(Az-Json security iot-solution list --subscription $SUBSCRIPTION_ID --query $q)

if ($rows.Count -gt 0) {
    foreach ($r in $rows) { Emit $r.status $r.id $r.name 'global' $r.msg }
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' 'No IoT Security Solutions found in the subscription.'
}
