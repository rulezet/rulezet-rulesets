rule macos_adload_wwxf_objc {
  meta:
    description = "MACOS.ADLOAD"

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
    Macho and 3 of them and filesize < 200KB
}