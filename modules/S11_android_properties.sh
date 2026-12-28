#!/bin/bash -p

# EMBA - EMBEDDED LINUX ANALYZER
#
# Copyright 2026 Siemens Energy AG
#
# EMBA comes with ABSOLUTELY NO WARRANTY. This is free software, and you are
# welcome to redistribute it under the terms of the GNU General Public License.
# See LICENSE file for usage of this software.
#
# EMBA is licensed under GPLv3
# SPDX-License-Identifier: GPL-3.0-only
#

# Description: Saves Android properties from extracted firmware without executing them.
#
# Search recursively for regular files named *.prop (including build.prop and
# default.prop) or prop.default. Honor EXCL_FIND and stay on the same filesystem.
#
# Match key=value declarations by namespace prefix, not by full property name.
# The 20 accepted prefixes are:
#   ro. persist. sys. vendor. odm.        System, persistent and manufacturer settings
#   dalvik. debug. service. security.     Runtime, debugging, services and security
#   net. wifi. wlan. bluetooth.           Networking and wireless connectivity
#   gsm. ril. telephony.                 Mobile communications
#   init. dev. log. ctl.                 Initialization, devices, logging and control
#
# After the prefix, require one or more ASCII letters, digits, dots, underscores
# or hyphens. Allow spaces and tabs around the key and value, including empty
# values. Ignore comment lines and import directives.
#
# Collect every matching declaration, including ro.build.version.security_patch
# and vendor.custom.example. Other software also uses .prop files, so the prefix
# filter reduces false positives but can miss Android properties under other
# prefixes such as camera., audio., media. or custom.
#
# Preserve duplicates, declaration order within each file and conflicting values across
# partitions. These are firmware declarations, not resolved runtime values.
# F15 exports them as gst:android:<original-key> in SBOM metadata and records
# source paths, file hashes and their declarations in gst:android:sources.

S11_android_properties() {
  module_log_init "${FUNCNAME[0]}"
  module_title "Android firmware properties"
  pre_module_reporter "${FUNCNAME[0]}"

  local lFILE=""
  local lCOUNT=0
  local lPROPERTIES_ARR=()

  write_csv_log "file" "line" "property" "value"
  while IFS= read -r -d '' lFILE; do
    lPROPERTIES_ARR=()
    android_properties_read_file "${lFILE}"
    if [[ "${#lPROPERTIES_ARR[@]}" -eq 0 ]]; then
      continue
    fi
    android_properties_save_metadata "${lFILE}" "${lPROPERTIES_ARR[@]}"
    lCOUNT=$((lCOUNT + ${#lPROPERTIES_ARR[@]}))
  done < <(find "${FIRMWARE_PATH}" "${EXCL_FIND[@]}" -xdev -type f \( -name '*.prop' -o -name 'prop.default' \) -print0)

  if [[ "${lCOUNT}" -eq 0 ]]; then
    print_output "[-] No Android properties found"
  else
    print_output "[+] Saved ${lCOUNT} Android property declarations (values declared in firmware)"
  fi
  module_end_log "${FUNCNAME[0]}" "${lCOUNT}"
}

android_properties_read_file() {
  local lFILE="${1:-}"
  local lLINE=""
  local lKEY=""
  local lVALUE=""
  local lLINE_NUMBER=0
  local lFIELD=""
  local lCSV_ARR=()

  # lPROPERTIES_ARR belongs to the caller; retain duplicates and source order.
  # Only Android namespaces are accepted, since other software also uses .prop files.
  while IFS= read -r lLINE || [[ -n "${lLINE}" ]]; do
    lLINE_NUMBER=$((lLINE_NUMBER + 1))
    lLINE="${lLINE%$'\r'}"
    if [[ ! "${lLINE}" =~ ^[[:blank:]]*((ro|persist|sys|vendor|odm|dalvik|debug|service|security|net|wifi|wlan|bluetooth|gsm|ril|telephony|init|dev|log|ctl)\.[a-zA-Z0-9_.-]+)[[:blank:]]*=(.*)$ ]]; then
      continue
    fi
    lKEY="${BASH_REMATCH[1]}"
    lVALUE="${BASH_REMATCH[3]}"
    lVALUE="${lVALUE#"${lVALUE%%[![:blank:]]*}"}"
    lVALUE="${lVALUE%"${lVALUE##*[![:blank:]]}"}"
    lPROPERTIES_ARR+=("${lKEY}=${lVALUE}")

    # The shared CSV writer does not escape delimiters. Quote all fields here.
    lCSV_ARR=()
    for lFIELD in "${lFILE}" "${lLINE_NUMBER}" "${lKEY}" "${lVALUE}"; do
      lFIELD="${lFIELD//\"/\"\"}"
      lCSV_ARR+=("\"${lFIELD}\"")
    done
    write_csv_log "${lCSV_ARR[@]}"
    # %q prevents firmware-controlled escapes from changing report formatting.
    printf -v lFIELD '%q=%q' "${lKEY}" "${lVALUE}"
    print_output "[*] ${lFILE}:${lLINE_NUMBER}: ${lFIELD}"
  done <"${lFILE}"
}

android_properties_save_metadata() {
  local lFILE="${1:-}"
  shift
  local lID=""
  local lHASH=""
  lID="$(printf '%s' "${lFILE}" | sha256sum | cut -d ' ' -f1)"
  lHASH="$(sha256sum <"${lFILE}" | cut -d ' ' -f1)"
  mkdir -p "${SBOM_LOG_PATH}/SBOM_metadata/android_properties"

  # Keep evidence separate from components; F15 merges it into BOM metadata.
  jq -n --arg source "${lFILE}" --arg hash "${lHASH}" --args '
    {
      source_path: $source, sha256: $hash,
      properties: [$ARGS.positional[] | index("=") as $i |
        {name: ("gst:android:" + .[:$i]), value: .[$i + 1:]}]
    }' -- "$@" >"${SBOM_LOG_PATH}/SBOM_metadata/android_properties/${lID}.json"
}
