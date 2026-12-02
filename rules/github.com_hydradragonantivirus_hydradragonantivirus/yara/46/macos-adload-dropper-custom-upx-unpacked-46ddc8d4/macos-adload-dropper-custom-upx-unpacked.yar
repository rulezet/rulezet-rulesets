rule macos_adload_dropper_custom_upx_unpacked {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1 = "s3.amazonaws.com"
    $string_2 = "~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    $string_3 = "select LSQuarantineAgentBundleIdentifier, LSQuarantineDataURLString from LSQuarantineEvent"

    $import_1 = "_$s10Foundation3URLV15fileURLWithPath"

    $bytes_1 = { 48 B8 2F 62 69 6E 2F 62 61 73 48 ?? ?? 20 }

    $bytes_2 = { 48 BE 63 68 6D 6F 64 20 37 37 48 ?? 37 20 22 00 00 00 00 ?? }

    $bytes_3 = { 48 BF 2F 62 69 6E 2F 62 61 73 48 ?? 68 00 00 00 00 00 00 ?? }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and all of them
}