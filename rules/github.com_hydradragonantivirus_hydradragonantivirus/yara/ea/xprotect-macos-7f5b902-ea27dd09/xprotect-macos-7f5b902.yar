rule XProtect_MACOS_7f5b902 {
  meta:
    description = "MACOS.7f5b902"

  strings:
    $a1 = "/query/to?qi=1&category=web&app_id="
    $a2 = "/install/agent_update?session_id="
    $a3 = "/monetize?session_id="
    $a4 = "/install?session_id="
    $a5 = "/install/first_time?session_id="
    $a6 = "/task-for?emid="
    $b1 = "&ext=1&z=5&query=myQuery"
    $b2 = "com.apple.quarantine"
    $b3 = "get version of application \"Safari\""
    $b4 = "&&is_set_sp_approved="
    $b5 = "&is_install_accepted="
    $b6 = "Are you sure you want to quit installation ?"
    $b7 = "Quiting will cancel installation"

  condition:
    BINARYALERT_Macho_PRIVATE and (1 of ($a*)) and (3 of ($b*)) and filesize < 400KB
}