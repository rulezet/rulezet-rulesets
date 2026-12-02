rule macos_adload_websearchstride_strings {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $str_1 = "m_cursor - m_start >= 2"
    $str_2 = "fill_line_buffer"
    $str_3 = "BerTagged"
    $str_4 = "missing or wrong low surrogate"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 14MB
}