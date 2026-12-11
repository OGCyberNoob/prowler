#!/usr/bin/env bash
# network_rdp_internet_access_restricted
# FAIL when a Network Security Group has a custom security rule that is
#   direction == Inbound, access == Allow,
#   protocol in (TCP, Tcp, *),
#   sourceAddressPrefix in (Internet, *, 0.0.0.0/0),
#   destination port 3389 within destinationPortRange / destinationPortRanges
# Matching is exact and case-sensitive, as in Prowler
# (network_service.security_rule_exposes_port). Default rules and
# sourceAddressPrefixes (plural) are not evaluated, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

PORT="3389"         # empty: any port (UDP check)
PROTOCOLS=" TCP Tcp * "

# _spec_includes_port SPEC PORT: Azure port spec "*", "N" or "N-M" includes PORT.
_spec_includes_port() {
  local spec="$1" port="$2" start end
  spec="${spec#"${spec%%[![:space:]]*}"}"; spec="${spec%"${spec##*[![:space:]]}"}"
  [[ -z "$spec" ]] && return 1
  [[ "$spec" == "*" ]] && return 0
  if [[ "$spec" == *-* ]]; then
    start="${spec%%-*}"; end="${spec#*-}"
    start="${start//[[:space:]]/}"; end="${end//[[:space:]]/}"
    [[ "$start" =~ ^[+]?[0-9]+$ && "$end" =~ ^[+]?[0-9]+$ ]] || return 1
    (( 10#${start#+} <= port && port <= 10#${end#+} ))
    return
  fi
  [[ "$spec" =~ ^[+]?[0-9]+$ ]] || return 1
  (( 10#${spec#+} == port ))
}

# rule_is_open RANGE RANGES PROTOCOL SOURCE ACCESS DIRECTION ("-" = unset)
rule_is_open() {
  local range="$1" ranges="$2" protocol="$3" source="$4" access="$5" direction="$6" spec
  [[ "$access" == "Allow" && "$direction" == "Inbound" ]] || return 1
  [[ "$PROTOCOLS" == *" $protocol "* ]] || return 1
  case "$source" in Internet | '*' | 0.0.0.0/0) ;; *) return 1 ;; esac
  [[ -z "$PORT" ]] && return 0
  [[ "$range" != "-" ]] && _spec_includes_port "$range" "$PORT" && return 0
  if [[ "$ranges" != "-" ]]; then
    IFS=',' read -r -a _specs <<<"$ranges"
    for spec in "${_specs[@]}"; do
      _spec_includes_port "$spec" "$PORT" && return 0
    done
  fi
  return 1
}

# One "N" row per NSG followed by one "R" row per custom security rule.
# Empty values are "-" so that tsv columns never collapse.
rows=$(az_tsv network nsg list --subscription "$SUBSCRIPTION_ID" --query "[].[
  [['N', id, name, location]],
  (securityRules || \`[]\`)[].['R',
    destinationPortRange || '-',
    join(',', destinationPortRanges || \`[]\`) || '-',
    protocol || '-', sourceAddressPrefix || '-', access || '-', direction || '-']
][][]")

nsg_id="" nsg_name="" nsg_loc="" open=0
flush() {
  [[ -z "$nsg_id" ]] && return 0
  if (( open )); then
    emit FAIL "$nsg_id" "$nsg_name" "$nsg_loc" "Security Group ${nsg_name} has RDP internet access allowed."
  else
    emit PASS "$nsg_id" "$nsg_name" "$nsg_loc" "Security Group ${nsg_name} has RDP internet access restricted."
  fi
}
while IFS="$US" read -r kind a b c d e f; do
  case "${kind:-}" in
    N)
      flush
      nsg_id="$a" nsg_name="$b" nsg_loc="$c" open=0
      ;;
    R)
      (( open )) && continue
      rule_is_open "$a" "$b" "$c" "$d" "$e" "$f" && open=1
      ;;
  esac
done < <(tsv_safe <<<"$rows")
flush
