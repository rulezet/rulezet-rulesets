rule XProtect_MACOS_bb90861 {
  meta:
    description = "MACOS.bb90861"

  strings:
    $s1  = "%s.lck"
    $s2  = "SHELL"
    $s3  = "/bin/zsh"
    $s4  = "_RUN_TAG_SERVER1"
    $s5  = "_RUN_TAG_SERVER2"
    $s6  = "_RUN_TAG_PROXY"
    $s7  = "_RUN_TAG_PROXY_USER"
    $s8  = "_RUN_TAG_PROXY_PWD"
    $s9  = "_RUN_TAG_FORWARD"
    $s10 = "_RUN_TAG_TARGET"
    $s11 = "_RUN_TAG_LISTEN"
    $s12 = "_RUN_TAG_UID"
    $s13 = "_RUN_TAG_TIME_CONN"
    $s14 = "_EXPLORER_FILTER"
    $s15 = "_EXPLORER_DIR_SELF"
    $s16 = "_EXPLORER_DIR_PARENT"
    $s17 = "_EXPLORER_STR_TYPE"
    $s18 = "_EXPLORER_FILE_DELETE_TYPE"
    $s19 = "_FILETIME_STR_TYPE"
    $s20 = "_CMD_TEST"
    $s21 = "_CMD_RUN"
    $s22 = "_TIME_FORMAT"
    $s23 = "_CMD_SUCCESS"
    $s24 = "_CMD_FAILED"
    $s25 = "_PROXY_CONNECT"
    $s26 = "_PROXY_HTTP"
    $s27 = "_PROXY_USER_AGENT"
    $s28 = "_PROXY_KEEP_CONNECTION"
    $s29 = "_PROXY_PROGMA"
    $s30 = "_PROXY_MODE_BASIC"
    $s31 = "_PROXY_MODE_NTLM"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and all of them
}