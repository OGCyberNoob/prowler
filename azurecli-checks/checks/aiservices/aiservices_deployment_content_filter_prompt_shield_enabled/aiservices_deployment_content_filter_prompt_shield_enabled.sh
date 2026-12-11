#!/usr/bin/env bash
# aiservices_deployment_content_filter_prompt_shield_enabled
# For every model deployment of every AI services account: PASS when the
# deployment's content filter (RAI) policy has the `Jailbreak` filter enabled
# and blocking on prompts (Prompt Shields).
# MANUAL when the deployment uses the account default policy (empty
# raiPolicyName, which ARM does not identify), when the policy cannot be read
# or is not found, and (one per account) when the deployments cannot be read.
# Deployments whose enabled capabilities show only non-text models
# (embeddings, image generation) are skipped.
# Per account: 1 ARM call for deployments, +1 for RAI policies only when a
# deployment names a policy.
source "${AZCC_LIB:?}/common.sh"

API="api-version=2024-10-01"

# arm_rows_checked PATH ROWS_QUERY: like arm_rows (all pages) but returns
# non-zero when any az call fails, even when called from an `if` / `||`
# context (where bash ignores errexit, so arm_rows would silently succeed).
arm_rows_checked() {
  local url="${ARM_URL}$1" query="[[['__AZCC_NEXT__', nextLink]], $2][]" out line next
  while [[ -n "$url" ]]; do
    out=$(az rest --method get --url "$url" --query "$query" --only-show-errors -o tsv) || return 1
    next=""
    while IFS= read -r line; do
      if [[ "$line" == __AZCC_NEXT__* ]]; then
        next="${line#__AZCC_NEXT__}"
        next="${next#$'\t'}"
        [[ "$next" == "None" ]] && next=""
      elif [[ -n "$line" ]]; then
        printf '%s\n' "$line"
      fi
    done <<<"$out"
    url="$next"
  done
}

accounts=$(az_tsv cognitiveservices account list --subscription "$SUBSCRIPTION_ID" \
  --query "[].[id, name, location, kind || '']")

# takes_text_prompts "k1,k2" "v1,v2": mirrors Prowler's _takes_text_prompts.
takes_text_prompts() {
  local -a keys vals
  local i enabled=" " text=0 nontext=0
  IFS=',' read -r -a keys <<<"$1"
  IFS=',' read -r -a vals <<<"$2"
  for i in "${!keys[@]}"; do
    [[ "${vals[i]:-}" == [Tt][Rr][Uu][Ee] ]] && enabled+="${keys[i],,} "
  done
  for i in chatcompletion completion responses assistants; do
    [[ "$enabled" == *" $i "* ]] && text=1
  done
  for i in embeddings imagegenerations; do
    [[ "$enabled" == *" $i "* ]] && nontext=1
  done
  ((text == 1 || nontext == 0))
}

while IFS="$US" read -r acc_id acc_name acc_loc acc_kind; do
  [[ -z "${acc_id:-}" ]] && continue
  rg_selected "$acc_id" || continue

  if ! deployments=$(arm_rows_checked "${acc_id}/deployments?${API}" "value[].[
        id, name, properties.model.name || '-', properties.raiPolicyName || '-',
        join(',', keys(properties.capabilities || \`{}\`)) || '-',
        join(',', values(properties.capabilities || \`{}\`)[*].to_string(@)) || '-'
      ]" 2>/dev/null); then
    emit MANUAL "$acc_id" "$acc_name" "$acc_loc" \
      "Deployments of AI services account ${acc_name} (kind ${acc_kind}) could not be read."
    continue
  fi
  [[ -z "$deployments" ]] && continue

  # RAI policies: "<lower name><TAB>Y|N" (Y = Jailbreak filter on prompts, enabled and blocking).
  policies="" policies_ok=1 policies_loaded=0
  while IFS="$US" read -r dep_id dep_name model policy caps_k caps_v; do
    [[ -z "${dep_id:-}" ]] && continue
    takes_text_prompts "${caps_k:-}" "${caps_v:-}" || continue
    # '-' marks an empty field.
    [[ "$model" == "-" || "$model" == "None" ]] && model=""
    [[ "$policy" == "-" || "$policy" == "None" ]] && policy=""
    prefix="AI services deployment ${dep_name} (model ${model}) in account ${acc_name}"

    if [[ -z "$policy" ]]; then
      emit MANUAL "$dep_id" "$dep_name" "$acc_loc" "${prefix} uses the account default content filter policy, which Azure does not identify. Confirm that it blocks jailbreak attempts with Prompt Shields."
      continue
    fi

    if ((policies_loaded == 0)); then
      policies_loaded=1
      if ! policies=$(arm_rows_checked "${acc_id}/raiPolicies?${API}" "value[].[
            name,
            join('|', (properties.contentFilters || \`[]\`)[?enabled == \`true\` && blocking == \`true\`].join(':', [name || '', source || ''])) || '-'
          ]" 2>/dev/null); then
        policies_ok=0
      fi
      policies=$(awk -F'\t' 'NF { printf "%s\t%s\n", tolower($1), tolower($2) }' <<<"$policies")
    fi

    if ((policies_ok == 0)); then
      emit MANUAL "$dep_id" "$dep_name" "$acc_loc" "${prefix} uses content filter policy ${policy}, which could not be read."
      continue
    fi

    filters=$(awk -F'\t' -v p="${policy,,}" '$1 == p { print "|" $2 "|"; found = 1; exit } END { if (!found) print "__AZCC_MISSING__" }' <<<"$policies")
    if [[ "$filters" == "__AZCC_MISSING__" ]]; then
      emit MANUAL "$dep_id" "$dep_name" "$acc_loc" "${prefix} uses content filter policy ${policy}, which was not found on the account."
    elif [[ "$filters" == *"|jailbreak:prompt|"* ]]; then
      emit PASS "$dep_id" "$dep_name" "$acc_loc" "${prefix} uses content filter policy ${policy}, which blocks jailbreak attempts with Prompt Shields."
    else
      emit FAIL "$dep_id" "$dep_name" "$acc_loc" "${prefix} uses content filter policy ${policy}, which does not block jailbreak attempts with Prompt Shields."
    fi
  done < <(tsv_safe <<<"$deployments")
done < <(tsv_safe <<<"$accounts")
