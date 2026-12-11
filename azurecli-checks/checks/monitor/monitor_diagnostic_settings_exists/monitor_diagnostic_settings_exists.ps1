# monitor_diagnostic_settings_exists
# PASS (reported on the first setting) when the subscription has at least one
# subscription-level diagnostic setting (Activity Log export).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$settings = @(Az-Json monitor diagnostic-settings subscription list --subscription $SUBSCRIPTION_ID `
    --query 'value[0:1].{id: id, name: name}')

if ($settings.Count -gt 0) {
    $s = $settings[0]
    Emit PASS $s.id $s.name 'global' `
        "Diagnostic setting $($s.name) found in the subscription."
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' `
        "No diagnostic settings found in the subscription."
}
