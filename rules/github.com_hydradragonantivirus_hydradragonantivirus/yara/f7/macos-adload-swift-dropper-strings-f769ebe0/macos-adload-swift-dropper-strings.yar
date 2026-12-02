rule macos_adload_swift_dropper_strings {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $stringA = "_old_sa"
    $stringB = "_env_key"

    $objective_c = "@_objc_retain"

    $libz = "/libz.1.dylib"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 600KB and all of them

}