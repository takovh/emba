<!-- Copyright 2026 Siemens Energy AG; SPDX-License-Identifier: GPL-3.0-only -->

# Android firmware properties

`S11_android_properties` collects property declarations from extracted `*.prop`
and `prop.default` files. It runs with the default scan and is enabled in the
default SBOM, SBOM/VEX and quick SBOM profiles. For custom profiles, add `S11` to
`SELECT_MODULES`. Add `F15` when an SBOM export is required.

The module accepts Android property namespaces including `ro.`, `persist.`,
`sys.`, `vendor.`, `odm.`, `dalvik.`, `debug.`, `service.`, `security.`, `net.`,
`wifi.`, `wlan.`, `bluetooth.`, `gsm.`, `ril.`, `telephony.`, `init.`, `dev.`,
`log.` and `ctl.`. This includes both vendor security patch spellings:
`ro.vendor.build.version.security_patch` and `ro.vendor.build.security_patch`.

Outputs relative to the scan log directory:

- `s11_android_properties.txt`: module report.
- `csv_logs/s11_android_properties.csv`: source file, line number, property and
  value. Fields are quoted, use semicolon separators and include a trailing
  separator, following the EMBA CSV convention.
- SBOM: all collected properties are stored in CycloneDX
  `metadata.properties`, with names `gst:android:<original-property-name>`
  and their original string values. Duplicate names are retained.
  An additional `gst:android:sources` property contains a JSON string listing
  each source file's path, SHA-256 hash and property declarations, so conflicting
  values can be traced to their sources. Property collection does not create
  components.

F15 merges the collected properties into the metadata of the CycloneDX JSON export
`EMBA_cyclonedx_sbom.json` in the configured SBOM directory. The XML and protobuf
exports use the same metadata. For the SPDX JSON export
`EMBA_cyclonedx_sbom.spdx`, F15 explicitly adds document-level `annotations` with
`annotationType: OTHER`. Each annotation's `comment` is a JSON string containing
`type: emba:android:properties` and the full Android metadata property array,
including source information. Existing SPDX annotations are retained.

Duplicate declarations, empty values and conflicting values from different files
are retained. Leading and trailing value whitespace is removed as in Android
property files. The parser splits at the first `=` and retains subsequent equals
signs, quotes, backslashes and inline `#` characters literally. Files are never
sourced or executed. Import directives and runtime property expansion are not
evaluated; matching files must already be extracted and not excluded from the
scan. The collected data describes firmware declarations, not resolved runtime
values or verification that security fixes were applied.
