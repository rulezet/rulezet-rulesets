rule macos_adload_g_extension_plist {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $command                                 = "ExtensionInstallForcelist"
    $chrome_url                              = "https://clients2.google.com/service/update2/crx"
    $prefs_plist_golang_pattern_dhelp        = "{{.DHelp}}" fullword
    $prefs_plist_golang_pattern_extension_id = "{{.ExtID}}" fullword
    $prefs_plist_golang_pattern_chelp        = "{{.CHelp}}" fullword
    $prefs_plist_golang_pattern_ehelp        = "{{.EHelp}}"

  condition:
    BINARYALERT_Macho_PRIVATE and
    $command and $chrome_url and any of ($prefs_plist_*)
}