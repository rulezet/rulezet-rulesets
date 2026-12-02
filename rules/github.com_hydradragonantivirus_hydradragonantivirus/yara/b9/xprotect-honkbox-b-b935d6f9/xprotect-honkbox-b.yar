rule XProtect_HONKBOX_B {
  meta:
    description = "MACOS.HONKBOX.B"

  strings:
    $ = "BASE64BLOB=\"XQAAgAD//////////"
    $ = "BASE64BLOB | base64 -o \""
    $ = "RANDOM % 1000"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 100MB
}