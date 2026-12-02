rule XProtect_MACOS_CHERRYPIE_A {
  meta:
    description = "MACOS.CHERRYPIE.A"

  strings:
    $ = "failed to create stdin pipe: %v"
    $ = "command finished with error: %v"
    $ = ".DisallowEmpty"
    $ = ".HideText"
    $ = ".NoCancel"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 40MB
}