rule XProtect_MACOS_8f20223 {
  meta:
    description = "MACOS.8f20223"

  strings:
    $a = { 48 83 c? 77 (0f | 70) ?? }
    $b = "_CGDisplayMoveCursorToPoint"

  condition:
    filesize < 500KB and BINARYALERT_Macho_PRIVATE and all of them
}