rule macos_adload_dropper_cpp_function {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $code = {
      e8 c0 fe 00 00 48 85 c0
      74 23 48 89 c3 48 89 c7
      4c 89 fe 4c 89 e2 e8 b0
      fe 00 00 85 c0 74 16 48
      ff c3 4c 89 f2 48 29 da
      4c 39 e2 7d c5
    }

  condition:
    BINARYALERT_Macho_PRIVATE and $code
}