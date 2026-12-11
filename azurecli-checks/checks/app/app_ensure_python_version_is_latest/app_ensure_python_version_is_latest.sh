#!/usr/bin/env bash
# app_ensure_python_version_is_latest
# Web apps (kind app*) running Python: PASS when the runtime version is at least
# the configured minimum (cfg python_latest_version, default 3.12). The version comes from
# siteConfig linuxFxVersion when it mentions python, else from siteConfig pythonVersion
# (Windows). Apps not running Python are skipped, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

# parse_runtime_version VALUE -> first dotted number ("8.2" from "PHP|8.2"), empty if none
parse_runtime_version() {
  if [[ "$1" =~ [0-9]+(\.[0-9]+)* ]]; then printf '%s' "${BASH_REMATCH[0]}"; fi
}

# parse_java_version VALUE -> Java major ('JAVA|17-java17'->17, 'TOMCAT|10.0-java11'->11, '1.8'->8)
parse_java_version() {
  local lower="${1,,}" v
  if [[ "$lower" =~ -(java|jre)([0-9]+) ]]; then printf '%s' "$((10#${BASH_REMATCH[2]}))"; return; fi
  v=$(parse_runtime_version "$1")
  [[ -z "$v" ]] && return
  local -a p
  IFS=. read -r -a p <<<"$v"
  if (( ${#p[@]} > 1 && 10#${p[0]} == 1 )); then printf '%s' "$((10#${p[1]}))"; else printf '%s' "$((10#${p[0]}))"; fi
}

# runtime_version_at_least CURRENT MINIMUM: compare only the common components
runtime_version_at_least() {
  [[ -z "$1" || -z "$2" ]] && return 1
  local -a c m
  IFS=. read -r -a c <<<"$1"
  IFS=. read -r -a m <<<"$2"
  local n=${#c[@]} i
  (( ${#m[@]} < n )) && n=${#m[@]}
  for ((i = 0; i < n; i++)); do
    (( 10#${c[i]} > 10#${m[i]} )) && return 0
    (( 10#${c[i]} < 10#${m[i]} )) && return 1
  done
  return 0
}

LANG_KEY="python"
LABEL="Python"
FIELD="pythonVersion"
MINIMUM=$(cfg python_latest_version "3.12")
[[ -z "$MINIMUM" ]] && MINIMUM="3.12"
IS_JAVA=0

apps=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || 'app', 'app')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  # "None" placeholders keep both tsv columns present when a value is empty.
  row=$(rest_tsv "${ARM_URL}${id}/config/web?api-version=2023-12-01" \
    "[[properties.linuxFxVersion || 'None', properties.${FIELD} || 'None']]" 2>/dev/null) || {
    emit MANUAL "$id" "$name" "$loc" "Could not read the configuration of app '$name'."
    continue
  }
  IFS="$US" read -r linux_fx windows_version < <(tsv_safe <<<"$row")
  [[ "$linux_fx" == "None" ]] && linux_fx=""
  [[ "$windows_version" == "None" ]] && windows_version=""
  if [[ "${linux_fx,,}" != *"$LANG_KEY"* && -z "$windows_version" ]]; then
    continue
  fi
  if [[ "${linux_fx,,}" == *"$LANG_KEY"* ]]; then
    framework="$linux_fx"
  elif (( IS_JAVA )); then
    framework="java${windows_version}"
  else
    framework="$windows_version"
  fi
  if (( IS_JAVA )); then
    current=$(parse_java_version "$framework"); wanted=$(parse_java_version "$MINIMUM"); shown_min="java $MINIMUM"
  else
    current=$(parse_runtime_version "$framework"); wanted=$(parse_runtime_version "$MINIMUM"); shown_min="$MINIMUM"
  fi
  if runtime_version_at_least "$current" "$wanted"; then
    emit PASS "$id" "$name" "$loc" "$LABEL version is set to '$framework', which meets the minimum supported version '$shown_min', for app '$name'."
  else
    emit FAIL "$id" "$name" "$loc" "$LABEL version is set to '$framework', which is below the minimum supported version '$shown_min', for app '$name'."
  fi
done < <(tsv_safe <<<"$apps")
