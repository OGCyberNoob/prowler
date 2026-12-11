# appinsights_ensure_is_configured
# Subscription-level: PASS when at least one Application Insights component
# exists (in the selected resource groups, if any). Uses ARM because
# `az monitor app-insights` is an extension.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$components = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Insights/components?api-version=2020-02-02" `
        'value[].id')

$count = 0
foreach ($cid in $components) {
    if (-not "$cid") { continue }
    if (-not (Rg-Selected "$cid")) { continue }
    $count++
}

if ($count -gt 0) {
    Emit PASS "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' 'There is at least one AppInsight configured.'
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' 'There are no AppInsight configured.'
}
