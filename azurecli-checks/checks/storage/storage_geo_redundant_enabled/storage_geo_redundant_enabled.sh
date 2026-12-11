#!/usr/bin/env bash
# storage_geo_redundant_enabled
# PASS when the SKU is Standard_GRS, Standard_GZRS, Standard_RAGRS or Standard_RAGZRS.
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((contains(['Standard_GRS', 'Standard_GZRS', 'Standard_RAGRS', 'Standard_RAGZRS'], sku.name)) && 'PASS') || 'FAIL',
  id, name, location,
  ((contains(['Standard_GRS', 'Standard_GZRS', 'Standard_RAGRS', 'Standard_RAGZRS'], sku.name)) && join('', ['Storage account ', name, ' has Geo-redundant storage ', sku.name, ' enabled.'])) || join('', ['Storage account ', name, ' does not have Geo-redundant storage enabled, it has ', sku.name || 'None', ' instead.'])
]" | emit_rows
