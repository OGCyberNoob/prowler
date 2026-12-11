#!/usr/bin/env bash
# defender_ensure_wdatp_is_enabled
# PASS when the Defender for Cloud 'WDATP' setting is enabled; FAIL (on the
# subscription) when the setting does not exist.
source "${AZCC_LIB:?}/common.sh"

row=$(az_tsv security setting list --subscription "$SUBSCRIPTION_ID" --query "[?name=='WDATP'] | [:1].[
  (enabled == \`true\` && 'PASS') || 'FAIL',
  id, name, 'global',
  join('', ['Microsoft Defender for Endpoint integration is ', (enabled == \`true\` && 'enabled.') || 'disabled.'])
]")

if [[ -n "$row" ]]; then
  emit_rows <<<"$row"
else
  emit FAIL "/subscriptions/$SUBSCRIPTION_ID" "$SUBSCRIPTION_ID" "global" \
    "Microsoft Defender for Endpoint integration not exists."
fi
