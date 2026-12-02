rule capa_get_geographical_location: CAPA T1614 {
  meta:
    description  = "get geographical location (converted from capa rule)"
    namespace    = "collection"
    author       = "moritz.raabe"
    scope        = "function"
    attack       = "Discovery::System Location Discovery [T1614]"
    hash         = "9879D201DC5ACA863F357184CD1F170E"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/get-geographical-location.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_bqo = /\bGetLocaleInfo(A|W)?\b/ ascii wide
    $api_bqp = /\bGetLocaleInfoEx(A|W)?\b/ ascii wide
    $re_bqq  = /geolocation/ nocase ascii wide
    $re_bqr  = /geo-location/ nocase ascii wide
    $re_bqs  = /\bcity/ nocase ascii wide
    $re_bqt  = /region_code/ nocase ascii wide
    $re_bqu  = /region_name/ nocase ascii wide
    $re_bqv  = /\bcountry/ nocase ascii wide
    $re_bqw  = /country_code/ nocase ascii wide
    $re_bqx  = /countrycode/ nocase ascii wide
    $re_bqy  = /country_name/ nocase ascii wide
    $re_bqz  = /continent_code/ nocase ascii wide
    $re_bra  = /continent_name/ nocase ascii wide
    $re_brb  = /\blatitude/ nocase ascii wide
    $re_brc  = /\blongitude/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $api_bqo
      or $api_bqp
      or $re_bqq
      or $re_bqr
      or $re_bqs
      or $re_bqt
      or $re_bqu
      or $re_bqv
      or $re_bqw
      or $re_bqx
      or $re_bqy
      or $re_bqz
      or $re_bra
      or $re_brb
      or $re_brc
    )
}