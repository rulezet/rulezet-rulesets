rule XProtect_HONKBOX_C {
  meta:
    description = "MACOS.HONKBOX.C"

  strings:
    $ = "PLD=\"XQAAgAD//////////"
    $ = "echo $PLD | base64 -d > \""
    $ = "RANDOM % 1000"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 5MB
}