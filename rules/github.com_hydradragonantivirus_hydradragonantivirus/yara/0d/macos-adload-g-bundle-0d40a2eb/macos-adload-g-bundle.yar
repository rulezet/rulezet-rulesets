rule macos_adload_g_bundle {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $func_main       = "_main.main"
    $target_bundle   = "/Library/Application Support/Google/Chrome/"
    $command_killall = "killall"
    $command_cfprefs = "cfprefs"

  condition:
    BINARYALERT_Macho_PRIVATE and
    all of them
}