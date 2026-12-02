rule macos_adload_g_go_funcs {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $func_main         = "_main.main"      $func_create_plist = "_main.createPlist"      $func_copy_file    = "_main.copyFile"  
  condition:
    BINARYALERT_Macho_PRIVATE and
    all of them
}