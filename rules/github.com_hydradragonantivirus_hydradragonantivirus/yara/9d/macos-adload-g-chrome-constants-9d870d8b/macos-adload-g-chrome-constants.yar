rule macos_adload_g_chrome_constants {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $chrome_string_corrupt       = "chrome-extension_corrupt"
    $chrome_string_local_storage = ".localstorageasync"
    $prefs_plist_extension_force = "ExtensionInstallForcelist"

  condition:
    BINARYALERT_Macho_PRIVATE and
    all of them
}