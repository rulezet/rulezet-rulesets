rule XProtect_MACOS_ADLOAD_WSS {
  meta:
    description = "MACOS.ADLOAD.WSS"

  strings:
    $a = "m_cursor - m_start >= 2"
    $b = "fill_line_buffer"
    $c = "BerTagged"
    $d = "missing or wrong low surrogate"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 14MB
}