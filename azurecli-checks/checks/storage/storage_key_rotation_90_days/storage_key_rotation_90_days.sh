#!/usr/bin/env bash
# storage_key_rotation_90_days
# Mirrors Prowler: evaluates the account key policy (keyPolicy.keyExpirationPeriodInDays),
# i.e. the key-rotation reminder period, not the age of the keys.
#   no policy / 0 days -> FAIL, > 90 days -> FAIL, otherwise PASS.
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((!(keyPolicy.keyExpirationPeriodInDays > \`0\`) || keyPolicy.keyExpirationPeriodInDays > \`90\`) && 'FAIL') || 'PASS',
  id, name, location,
  (!(keyPolicy.keyExpirationPeriodInDays > \`0\`) && join('', ['Storage account ', name, ' has no key expiration period set.']))
  || (keyPolicy.keyExpirationPeriodInDays > \`90\` && join('', ['Storage account ', name, ' has an invalid key expiration period of ', to_string(keyPolicy.keyExpirationPeriodInDays), ' days.']))
  || join('', ['Storage account ', name, ' has a key expiration period of ', to_string(keyPolicy.keyExpirationPeriodInDays), ' days.'])
]" | emit_rows
