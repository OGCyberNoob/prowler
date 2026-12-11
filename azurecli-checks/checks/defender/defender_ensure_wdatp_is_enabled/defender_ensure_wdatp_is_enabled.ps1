# defender_ensure_wdatp_is_enabled
# PASS when the Defender for Cloud 'WDATP' setting is enabled; FAIL (on the
# subscription) when the setting does not exist.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[?name=='WDATP'] | [:1].{
  status: (enabled == `true` && 'PASS') || 'FAIL',
  id: id, name: name,
  msg: join('', ['Microsoft Defender for Endpoint integration is ', (enabled == `true` && 'enabled.') || 'disabled.'])
}
'@
$rows = @(Az-Json security setting list --subscription $SUBSCRIPTION_ID --query $q)

if ($rows.Count -gt 0) {
    foreach ($r in $rows) { Emit $r.status $r.id $r.name 'global' $r.msg }
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' 'Microsoft Defender for Endpoint integration not exists.'
}
