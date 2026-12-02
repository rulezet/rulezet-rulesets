rule macos_adload_dropper_custom_upx {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $custom_upx_1 = "rgbTEXT"
    $custom_upx_2 = "!bgr"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and $custom_upx_1 in (0..1024) and $custom_upx_2 in (0..1024)
}