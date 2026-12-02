rule XProtect_MACOS_REALSTAR {
  meta:
    description = "MACOS.REALSTAR"

  strings:
    $a = "..utils"
    $b = "..browsers"
    $c = "programmes"
    $d = "..data_stealers.."
    $e = "FireFoxKeyStealer"
    $f = "ChromeKeyStealer"
    $g = "ChromeDataStealer"
    $h = "utils::get_stream_file"
    $i = "utils::get_os_info"
    $j = "utils::make_screen"
    $k = "utils::get_check_browser"
    $l = "utils::get_kc_keys"

  condition:
    BINARYALERT_Macho_PRIVATE and 3 of them
}