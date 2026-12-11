#!/usr/bin/env bash
# sqlserver_auditing_retention_90_days
# Every server-level blob auditing policy must be Enabled with a retention of
# more than 90 days. Servers without auditing policies produce no finding.
# Note (Prowler parity): retentionDays 0 (= unlimited in Azure) is reported FAIL.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! policies=$(rest_tsv "${ARM_URL}${id}/auditingSettings?api-version=2021-11-01" \
    "value[].[properties.state, to_string(properties.retentionDays)]"); then
    echo "azcc: could not read auditing settings of SQL server ${name}" >&2
    rc=1
    continue
  fi
  status="" msg=""
  while IFS="$US" read -r state days; do
    [[ -z "${state:-}" ]] && continue
    [[ "${days:-}" =~ ^[0-9]+$ ]] || days=0
    if [[ "$state" == "Enabled" ]]; then
      if ((days <= 90)); then
        status=FAIL msg="SQL Server ${name} has auditing retention less than 91 days."
        break
      fi
      status=PASS msg="SQL Server ${name} has auditing retention greater than 90 days."
    else
      status=FAIL msg="SQL Server ${name} has auditing disabled."
      break
    fi
  done < <(tsv_safe <<<"$policies")
  [[ -n "$status" ]] && emit "$status" "$id" "$name" "$loc" "$msg"
done < <(tsv_safe <<<"$servers")
exit "$rc"
