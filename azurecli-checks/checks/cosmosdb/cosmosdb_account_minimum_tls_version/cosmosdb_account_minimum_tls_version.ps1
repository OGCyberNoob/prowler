# cosmosdb_account_minimum_tls_version
# PASS when minimalTlsVersion is Tls12 or Tls13 (missing/legacy fails).
# Evaluation is done entirely by az's JMESPath query (one az call).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json cosmosdb list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (contains(['Tls12', 'Tls13'], minimalTlsVersion || '') && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['CosmosDB account ', name, ' ',
            (contains(['Tls12', 'Tls13'], minimalTlsVersion || '') && 'enforces TLS 1.2 or higher.') || 'does not enforce TLS 1.2 or higher.'])
]
'@ | Emit-Rows
