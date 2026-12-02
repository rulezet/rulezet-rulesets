rule macos_adload_dylibs {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $dylib_pled = "@rpath/pled.dylib"
    $dylib_smsf = "@rpath/smsf.dylib"
    $dylib_asu  = "@rpath/asu.dylib"

  condition:
    BINARYALERT_Macho_PRIVATE and any of them
}