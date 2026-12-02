rule XProtect_MACOS_e150543 {
  meta:
    description = "MACOS.e150543"

  strings:
    $a1 = "ShellView"
    $a2 = "okEvt"
    $a3 = "closeEvt"
    $a4 = "cancelEvt"
    $a5 = "runModal:"
    $a6 = "Opt:"
    $a7 = "crabs:"
    $a8 = "Tmp:"

  condition:
    BINARYALERT_Macho_PRIVATE and 3 of them and filesize < 200KB
}