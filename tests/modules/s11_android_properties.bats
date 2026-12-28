#!/usr/bin/env bats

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

load ../setup.bash

setup() {
  setup_emba_test_env
  source "${MOD_DIR}/S11_android_properties.sh"
  source "${MOD_DIR}/F15_cyclonedx_sbom.sh"
  FIRMWARE_PATH="${TMP_DIR}/firmware with spaces"
  SBOM_LOG_PATH="${TMP_DIR}/sbom"
  EXCL_FIND=()
  mkdir -p "${FIRMWARE_PATH}/system" "${FIRMWARE_PATH}/vendor"
  module_log_init() { :; }
  module_title() { :; }
  pre_module_reporter() { :; }
  print_output() { printf '%s\n' "$*" >>"${LOG_FILE}"; }
  module_end_log() { printf '%s\n' "${2}" >"${TMP_DIR}/count"; }
  write_csv_log() { printf '%s;' "$@" >>"${TMP_DIR}/properties.csv"; printf '\n' >>"${TMP_DIR}/properties.csv"; }
}

teardown() {
  teardown_emba_test_env
}

@test "collects patch levels and preserves different values from each partition" {
  printf '%s\n' 'ro.build.version.security_patch=2026-01-05' 'ro.product.model=Test phone' >"${FIRMWARE_PATH}/system/build.prop"
  printf '%s\n' 'ro.vendor.build.version.security_patch=2025-12-05' 'ro.vendor.build.security_patch=2025-12-05' 'ro.product.model=Vendor phone' >"${FIRMWARE_PATH}/vendor/build.prop"
  S11_android_properties
  [ "$(cat "${TMP_DIR}/count")" = 5 ]
  android_properties_metadata >"${TMP_DIR}/metadata.json"
  jq -e '([.[] | select(.name == "gst:android:ro.product.model") | .value] | sort == ["Test phone", "Vendor phone"]) and ([.[] | select(.name == "gst:android:sources") | .value | fromjson | .[]] | length == 2 and all(.[]; (.sha256 | length) == 64 and (.source_path | endswith("/build.prop"))))' "${TMP_DIR}/metadata.json"
  [ "$(find "${SBOM_LOG_PATH}" -maxdepth 1 -name '*.json' | wc -l)" -eq 0 ]
  grep -q '"ro.build.version.security_patch";"2026-01-05";' "${TMP_DIR}/properties.csv"
}

@test "parses CRLF whitespace empty values equals and an unterminated last line" {
  printf ' # ignored\r\n  ro.debuggable = 1 \r\nro.empty=\r\nro.test=a=b # literal\r\nro.last=last' >"${FIRMWARE_PATH}/default.prop"
  S11_android_properties
  android_properties_metadata | jq -e '[.[] | select(.name != "gst:android:sources") | .value] == ["1", "", "a=b # literal", "last"]'
  grep -q ';"5";"ro.last";"last";' "${TMP_DIR}/properties.csv"
}

@test "preserves duplicate declarations and never executes property contents or imports" {
  printf '%s\n' 'ro.test=first' 'ro.test=second' 'ro.test=$(touch SHOULD_NOT_EXIST)' 'import /outside.prop' 'not.an.android.property=no' >"${FIRMWARE_PATH}/prop.default"
  S11_android_properties
  [ ! -e SHOULD_NOT_EXIST ]
  android_properties_metadata | jq -e '[.[] | select(.name == "gst:android:ro.test") | .value] == ["first", "second", "$(touch SHOULD_NOT_EXIST)"]'
}

@test "escapes CSV delimiters and retains literal quotes and backslashes in JSON" {
  printf '%s\n' 'ro.test=a;"b"\c%SPACE%' >"${FIRMWARE_PATH}/vendor/build.prop"
  S11_android_properties
  grep -Fq '"ro.test";"a;""b""\c%SPACE%";' "${TMP_DIR}/properties.csv"
  android_properties_metadata | jq -e '.[0].value == "a;\"b\"\\c%SPACE%"'
}

@test "honors exclusions and ignores unrelated files" {
  printf '%s\n' 'ro.test=excluded' >"${FIRMWARE_PATH}/vendor/build.prop"
  printf '%s\n' 'ro.test=wrong-extension' >"${FIRMWARE_PATH}/system/example.txt"
  printf '%s\n' 'java.property=unrelated' >"${FIRMWARE_PATH}/system/java.prop"
  EXCL_FIND=(-not -path '*/vendor/*')
  S11_android_properties
  [ "$(cat "${TMP_DIR}/count")" = 0 ]
  [ ! -d "${SBOM_LOG_PATH}" ]
}

@test "SPDX annotations retain Android evidence and existing annotations" {
  printf '%s\n' 'ro.build.version.security_patch=2026-01-05' >"${FIRMWARE_PATH}/system/build.prop"
  S11_android_properties
  android_properties_metadata | jq '{metadata: {properties: .}, components: []}' >"${TMP_DIR}/cdx.json"
  printf '%s\n' '{"creationInfo":{"created":"2026-01-06T00:00:00Z"},"annotations":[{"comment":"existing"}]}' >"${TMP_DIR}/spdx.json"
  android_properties_spdx_annotations "${TMP_DIR}/cdx.json" "${TMP_DIR}/spdx.json"
  jq -e '.annotations[0].comment == "existing" and .annotations[1].annotationType == "OTHER" and .annotations[1].annotationDate == .creationInfo.created and (.annotations[1].comment | fromjson | .properties[0].value == "2026-01-05")' "${TMP_DIR}/spdx.json"
}

@test "metadata includes source associations and returns an empty array without evidence" {
  [ "$(android_properties_metadata)" = '[]' ]
  printf '%s\n' 'ro.product.model=System' >"${FIRMWARE_PATH}/system/build.prop"
  printf '%s\n' 'ro.product.model=Vendor' >"${FIRMWARE_PATH}/vendor/build.prop"
  S11_android_properties
  android_properties_metadata | jq -e '
    [.[] | select(.name == "gst:android:sources") | .value | fromjson | .[]] |
    any(.[]; (.source_path | endswith("/system/build.prop")) and .properties[0].value == "System") and
    any(.[]; (.source_path | endswith("/vendor/build.prop")) and .properties[0].value == "Vendor")'
}

@test "SPDX without Android evidence is unchanged and failures preserve original output" {
  printf '%s\n' '{"components":[]}' >"${TMP_DIR}/cdx.json"
  printf '%s\n' '{"creationInfo":{"created":"2026-01-06T00:00:00Z"}}' >"${TMP_DIR}/spdx.json"
  cp "${TMP_DIR}/spdx.json" "${TMP_DIR}/original.json"
  android_properties_spdx_annotations "${TMP_DIR}/cdx.json" "${TMP_DIR}/spdx.json"
  jq -e --slurpfile original "${TMP_DIR}/original.json" '. == $original[0]' "${TMP_DIR}/spdx.json"
  cp "${TMP_DIR}/spdx.json" "${TMP_DIR}/original.json"
  if android_properties_spdx_annotations "${TMP_DIR}/missing.json" "${TMP_DIR}/spdx.json"; then
    return 1
  fi
  cmp "${TMP_DIR}/original.json" "${TMP_DIR}/spdx.json"
  [ ! -e "${TMP_DIR}/spdx.json.android.tmp" ]
}
