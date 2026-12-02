rule XProtect_MACOS_SOMA_C {
  meta:
    description = "MACOS.SOMA.C"

  strings:
    $ = { 53 50 (48 61 72 64 | 53 6F 66 74) 77 61 72 65 44 61 74 61 54 79 70 65 }
    $ = "find-generic-password"
    $ = "keychain-db"
    $ = "osascript"
    $ = "authonly"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 2MB
}