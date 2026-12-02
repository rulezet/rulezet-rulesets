rule macos_adload_golang {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $func_main = "_main.main"  
    $target_bundle = "/Library/Application Support/Google/Chrome/"

    $prefs_plist_extension_force = "ExtensionInstallForcelist"
    $prefs_plist_extension_url   = "https://clients2.google.com/service/update2/crx"

    $command_killall = "killall"
    $command_cfprefs = "cfprefs"

  

  condition:
    BINARYALERT_Macho_PRIVATE and
    all of ($func_*) and
    all of ($command_*) and
    $target_bundle and
    all of ($prefs_plist_extension_*)
}