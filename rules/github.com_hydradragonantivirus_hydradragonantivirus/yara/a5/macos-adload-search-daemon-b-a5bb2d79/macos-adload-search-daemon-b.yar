rule macos_adload_search_daemon_b {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1 = "fill_line_buffer"
    $string_2 = "setBerTagValue:"
    $string_3 = "m_cursor - m_start >= 2"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 2MB
}