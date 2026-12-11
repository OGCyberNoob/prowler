#!/usr/bin/env bash
# sqlserver_recommended_minimal_tls_version
# PASS when the server's minimalTlsVersion is one of the configured
# recommended_minimal_tls_versions (default 1.2, 1.3).
source "${AZCC_LIB:?}/common.sh"

versions=$(cfg recommended_minimal_tls_versions "1.2,1.3")
# Build a JMESPath JSON array literal and a human readable list.
literal="" pretty=""
IFS=',' read -r -a _v <<<"$versions"
for v in "${_v[@]}"; do
  v="${v//[\"\`\\]/}"
  v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
  [[ -z "$v" ]] && continue
  literal+="${literal:+,}\"$v\""
  pretty+="${pretty:+, }$v"
done

az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (contains(\`[${literal}]\`, minimalTlsVersion || '') && 'PASS') || 'FAIL',
  id, name, location,
  (contains(\`[${literal}]\`, minimalTlsVersion || '') &&
     join('', ['SQL Server ', name, ' is using version ', minimalTlsVersion,
               ' as minimal accepted which is recommended.']))
  || join('', ['SQL Server ', name, ' is using TLS version ', minimalTlsVersion || 'None',
               ' as minimal accepted which is not recommended. Please use one of the recommended versions: ${pretty}.'])
]" | emit_rows
