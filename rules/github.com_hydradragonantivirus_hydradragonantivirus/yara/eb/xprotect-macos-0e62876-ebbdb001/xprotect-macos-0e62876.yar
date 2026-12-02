rule XProtect_MACOS_0e62876 {
  meta:
    description = "MACOS.0e62876"

  strings:
    $a = "WebtoolsConfig"
    $b = "Starting protector installation"
    $c = "jsFromAppleEventsEnabled"
    $d = "enableJsFromAppleEvents"
    $e = "ClickGenerator"
    $f = "souter"

  condition:
    BINARYALERT_Macho_PRIVATE and 3 of them
}