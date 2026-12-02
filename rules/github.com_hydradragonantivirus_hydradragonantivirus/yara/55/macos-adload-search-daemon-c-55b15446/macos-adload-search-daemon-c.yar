rule macos_adload_search_daemon_c {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1 = "fill_line_buffer"
    $string_2 = "strequal"
    $string_3 = "m_cursor - m_start >= 2"
    $string_4 = "convert_buffer_utf"
    $string_5 = "kIOMasterPortDefault"
    $string_6 = "kMDItemWhereFroms"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 4MB
}