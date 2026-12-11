# monitor_diagnostic_setting_with_appropriate_categories
# PASS (reported on the first compliant setting) when a subscription
# diagnostic setting has the Administrative, Security, Alert and Policy log
# categories enabled.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
value[?length((logs || `[]`)[?enabled == `true` && category == 'Administrative']) > `0`
              && length((logs || `[]`)[?enabled == `true` && category == 'Security']) > `0`
              && length((logs || `[]`)[?enabled == `true` && category == 'Alert']) > `0`
              && length((logs || `[]`)[?enabled == `true` && category == 'Policy']) > `0`
             ] | [0:1].{id: id, name: name}
'@
$settings = @(Az-Json monitor diagnostic-settings subscription list --subscription $SUBSCRIPTION_ID --query $q)

if ($settings.Count -gt 0) {
    $s = $settings[0]
    Emit PASS $s.id $s.name 'global' `
        "Diagnostic setting $($s.name) captures appropriate categories in the subscription."
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' `
        "No diagnostic setting captures all appropriate categories (Administrative, Security, Alert, Policy) in the subscription."
}
