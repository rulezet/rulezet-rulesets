rule macos_adload_mitmproxy_goproxy_c {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $mitm_always          = ".AlwaysMitm"
    $mitm_connect         = ".MitmConnect"
    $mitm_cooldown        = ".cleanCooldown"
    $mitm_sendNoIntercept = ".sendNoIntercept"

    $regex_apple   = "apple.*avx512f"
    $regex_icloud  = "icloud.*if-matchif-range"
    $regex_allgall = "^.*$allgallp"

    $config_json = "configuration.json"

    $comms_pv       = "p/v"
    $comms_MCExt_GP = "MCExt_GP"

  condition:
    BINARYALERT_Macho_PRIVATE and
    any of ($mitm_*) and
    any of ($regex_*) and
    ($config_json or any of ($comms_*))
}