#!/usr/bin/env bash
# iam_subscription_owners_between_2_and_3
# Distinct principals holding the Owner role (8e3af657-...) at or above the
# subscription (atScope(): direct + inherited from management groups / root).
# PASS when 2..3. MANUAL (as in Prowler) when the role assignments cannot be
# read completely.
source "${AZCC_LIB:?}/common.sh"

OWNER='8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
MIN_OWNERS=2
MAX_OWNERS=3
sub_scope="/subscriptions/${SUBSCRIPTION_ID}"
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT

set +e
(set -e; arm_rows "${sub_scope}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&\$filter=atScope()" \
  "value[?ends_with(properties.roleDefinitionId, '/${OWNER}')].[properties.principalId, properties.scope]") \
  >"$TMPD/rows" 2>"$TMPD/err"
rc=$?
set -e
if (( rc != 0 )); then
  cat "$TMPD/err" >&2
  emit MANUAL "$sub_scope" "$SUBSCRIPTION_ID" global "Cannot evaluate the owner count of subscription ${SUBSCRIPTION_ID}: its role assignments could not be read completely. Verify that Microsoft.Authorization/roleAssignments/read (included in Reader) is granted to the scanning identity."
  exit 0
fi

declare -A ALL=() DIRECT=()
while IFS="$US" read -r principal scope; do
  [[ -z "${principal:-}" ]] && continue
  principal=${principal,,}
  ALL["$principal"]=1
  if [[ "${scope,,}" == "${sub_scope,,}" ]]; then DIRECT["$principal"]=1; fi
done < <(tsv_safe <"$TMPD/rows")

owner_count=${#ALL[@]}
direct_count=${#DIRECT[@]}
inherited_count=0
for p in "${!ALL[@]}"; do
  if [[ -z "${DIRECT[$p]:-}" ]]; then inherited_count=$((inherited_count + 1)); fi
done
breakdown="${direct_count} direct, ${inherited_count} inherited"

if (( owner_count >= MIN_OWNERS && owner_count <= MAX_OWNERS )); then
  emit PASS "$sub_scope" "$SUBSCRIPTION_ID" global "Subscription has an owner count of ${owner_count} (${breakdown}), within the recommended ${MIN_OWNERS} to ${MAX_OWNERS}."
else
  emit FAIL "$sub_scope" "$SUBSCRIPTION_ID" global "Subscription has an owner count of ${owner_count} (${breakdown}), outside the recommended ${MIN_OWNERS} to ${MAX_OWNERS}."
fi
