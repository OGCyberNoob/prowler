#!/usr/bin/env bash
# keyvault_key_rotation_enabled
# PASS when a key's rotation policy has a "Rotate" lifetime action.
# Vaults and their keys are listed through ARM (management plane). Rotation
# policies only exist on the data plane, so they are read with
# `az keyvault key rotation-policy show` against the vault URI returned by ARM.
#   - 404 (no policy)                         -> FAIL (as in Prowler)
#   - any other data-plane error (no access,
#     vault firewall, private endpoint, ...)  -> MANUAL; the remaining keys of
#     that vault are reported MANUAL without further calls.
# Prowler reports FAIL when the data plane is unreachable; MANUAL is used here
# so an access problem is not mistaken for a missing rotation policy.
source "${AZCC_LIB:?}/common.sh"

vaults=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" \
  "value[].[id, name, location, properties.vaultUri || '']")

while IFS="$US" read -r vault_id vault_name vault_loc vault_uri; do
  [[ -z "${vault_id:-}" ]] && continue
  rg_selected "$vault_id" || continue
  [[ "$vault_uri" == "None" ]] && vault_uri=""

  if ! keys=$(arm_rows "${vault_id}/keys?api-version=2023-07-01" "value[].[id, name, location || '']" 2>&1); then
    emit MANUAL "$vault_id" "$vault_name" "$vault_loc" "Could not list the keys of Key Vault ${vault_name} through ARM."
    continue
  fi

  blocked=""
  while IFS="$US" read -r key_id key_name key_loc; do
    [[ -z "${key_id:-}" ]] && continue
    [[ -z "${key_loc:-}" || "$key_loc" == "None" ]] && key_loc="$vault_loc"
    prefix="Key ${key_name} in Key Vault ${vault_name}"

    if [[ -z "$vault_uri" ]]; then
      emit FAIL "$key_id" "$key_name" "$key_loc" "${prefix} does not have a rotation policy set."
      continue
    fi
    if [[ -n "$blocked" ]]; then
      emit MANUAL "$key_id" "$key_name" "$key_loc" "${prefix}: rotation policy could not be read (data plane): ${blocked}"
      continue
    fi

    if actions=$(az keyvault key rotation-policy show --id "${vault_uri%/}/keys/${key_name}" \
      --query "lifetimeActions[].action" --only-show-errors -o tsv 2>&1); then
      if grep -qix 'rotate' <<<"$actions"; then
        emit PASS "$key_id" "$key_name" "$key_loc" "${prefix} has a rotation policy set."
      else
        emit FAIL "$key_id" "$key_name" "$key_loc" "${prefix} does not have a rotation policy set."
      fi
    elif grep -qiE 'not ?found|\(404\)|KeyNotFound' <<<"$actions" && ! grep -qiE 'forbidden|unauthori|denied' <<<"$actions"; then
      emit FAIL "$key_id" "$key_name" "$key_loc" "${prefix} does not have a rotation policy set."
    else
      blocked=$(tr '\n' ' ' <<<"$actions" | cut -c1-300)
      emit MANUAL "$key_id" "$key_name" "$key_loc" "${prefix}: rotation policy could not be read (data plane): ${blocked}"
    fi
  done < <(tsv_safe <<<"$keys")
done < <(tsv_safe <<<"$vaults")
