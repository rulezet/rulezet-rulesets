rule macos_adload_mitmproxy_goproxy: adware {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $mod_goproxy_func1 = "sendNoIntercept"
    $mod_goproxy_func2 = "generateCertificate"
    $main_func1        = "loadConfigFromArgs"
    $main_func2        = "sendPageVisit"
    $listen_port       = ":8080"
    $str_goproxy_func1 = "ReqHostMatches"
    $str1              = "//search.yahoo/etc/protocols127"
    $str2              = "Repeat searchReset"
    $str3              = "v + / @ P [ \t%T%d%v(\") )()\n*."

  condition:
    BINARYALERT_Macho_PRIVATE and any of ($mod_goproxy_func*) and any of ($main_func*) and $listen_port and 2 of ($str*) and filesize < 10MB
}