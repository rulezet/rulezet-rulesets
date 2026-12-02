rule XProtect_MACOS_a291b70 {
  meta:
    description = "MACOS.a291b70"

  strings:
    $a1  = "/install/agent_update?emid="
    $a2  = "/monetize?session_id="
    $a3  = "/install?session_id="
    $a4  = "/install/first_time?session_id="
    $a5  = "%@?emid=%@&appId=%@"
    $b1  = "com.apple.quarantine"
    $b2  = "get version of application \"Safari\""
    $b3  = "&is_set_sp_approved="
    $b4  = "&is_install_accepted="
    $b5  = "&safari_sp_set="
    $b6  = "Are you sure you want to quit installation ?"
    $b7  = "Quiting will cancel installation"
    $b8  = "ioreg -l | grep -e Manufacturer -e \\'Vendor Name\\'"
    $b9  = "search is designed to provide you the best search experience"
    $b10 = "search results and recommandations in real time, enjoy"

  condition:
    BINARYALERT_Macho_PRIVATE and (2 of ($a*)) and (4 of ($b*)) and filesize < 500KB
}