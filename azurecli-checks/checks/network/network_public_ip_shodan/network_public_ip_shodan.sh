#!/usr/bin/env bash
# network_public_ip_shodan
# Looks every public IP address up in Shodan. Like Prowler, the check produces
# no findings when no Shodan API key is configured (config key
# shodan_api_key / env AZCC_CFG_SHODAN_API_KEY, null by default).
#   FAIL  the IP is listed in Shodan (open ports, ISP, country)
#   PASS  Shodan has no information for the IP
# Other Shodan errors are logged to stderr and produce no finding (as Prowler).
source "${AZCC_LIB:?}/common.sh"

key=$(cfg shodan_api_key)
if [[ -z "$key" || "$key" == "null" || "$key" == "None" ]]; then
  echo "azcc: ${CHECK_ID}: no Shodan API key configured (shodan_api_key); skipping." >&2
  exit 0
fi

ips=$(az_tsv network public-ip list --subscription "$SUBSCRIPTION_ID" \
  --query "[?ipAddress].[id, name, location, ipAddress]")

# Shodan host API base (overridable for testing / proxies).
SHODAN_API="${AZCC_SHODAN_API:-https://api.shodan.io}"

while IFS="$US" read -r ip_id ip_name ip_loc ip; do
  [[ -z "${ip_id:-}" ]] && continue
  # Key is passed through a curl config on stdin so it is not visible in `ps`.
  body=$(printf 'url = "%s/shodan/host/%s?key=%s"\n' "$SHODAN_API" "$ip" "$key" |
    curl -sS --max-time 30 -K - -w '\n%{http_code}' 2>&1) || true
  code="${body##*$'\n'}"
  body="${body%$'\n'*}"
  parsed=$(python3 -I -c '
import json, sys
code, body = sys.argv[1], sys.argv[2]
try:
    d = json.loads(body)
except Exception:
    print("ERR\t" + body[:200].replace("\n", " ")); sys.exit()
if code == "200":
    print("FAIL\t%s\t%s\t%s" % (d.get("ports"), d.get("isp"), d.get("country_name")))
elif "No information available for that IP" in str(d.get("error", "")):
    print("PASS")
else:
    print("ERR\t" + str(d.get("error", body))[:200])
' "$code" "$body")
  IFS="$US" read -r result a b c < <(tsv_safe <<<"$parsed")
  case "$result" in
    FAIL)
      emit FAIL "$ip_id" "$ip_name" "$ip_loc" \
        "Public IP ${ip} listed in Shodan with open ports ${a} and ISP ${b} in ${c}. More info at https://www.shodan.io/host/${ip}."
      ;;
    PASS)
      emit PASS "$ip_id" "$ip_name" "$ip_loc" "Public IP ${ip} is not listed in Shodan."
      ;;
    *)
      echo "azcc: ${CHECK_ID}: Shodan API error for ${ip}: ${a:-$parsed}" >&2
      ;;
  esac
done < <(tsv_safe <<<"$ips")
