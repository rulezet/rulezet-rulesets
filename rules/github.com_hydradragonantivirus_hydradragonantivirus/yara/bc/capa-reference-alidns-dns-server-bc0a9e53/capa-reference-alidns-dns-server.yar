rule capa_reference_AliDNS_DNS_server: CAPA {
  meta:
    description  = "reference AliDNS DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.alidns.com/"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-alidns-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bbp = "223.5.5.5" ascii wide
    $str_bbq = "223.6.6.6" ascii wide
    $str_bbr = "2400:3200::1" ascii wide
    $str_bbs = "2400:3200:baba::1" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bbp
      or $str_bbq
      or $str_bbr
      or $str_bbs
    )
}