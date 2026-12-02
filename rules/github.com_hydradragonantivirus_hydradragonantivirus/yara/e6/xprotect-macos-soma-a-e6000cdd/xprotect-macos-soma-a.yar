rule XProtect_MACOS_SOMA_A {
  meta:
    description = "MACOS.SOMA.A"

  strings:
    $ = "GrabFirefox"
    $ = "FileGrabber"
    $ = { 47 72 61 62 43 68 72 6f 6d (65 | 69 75 6d) }
    $ = "/sendlog"
    $ = "BuildID"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 200MB
}