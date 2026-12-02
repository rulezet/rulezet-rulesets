rule macos_adload_mitmproxy_goproxy_b {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $listen_port       = ":8080"
    $mod_goproxy_func1 = "sendNoIntercept"
    $mod_goproxy_func2 = "generateCertificate"
    $main_func1        = "loadConfigFromArgs"
    $proxy             = "/goproxy/proxy.go"
    $regex_apple       = "apple.*avx512f"
    $regex_icloud      = "icloud.*if-matchif-range"
    $regex_allgall     = "^.*$allgallp"

  condition:
    BINARYALERT_Macho_PRIVATE and 4 of them
}