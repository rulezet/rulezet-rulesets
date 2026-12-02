rule capa_reference_L3_DNS_server: CAPA {
  meta:
    description  = "reference L3 DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.quora.com/What-is-a-4-2-2-1-DNS-server"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-l3-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bgr = "4.2.2.1" ascii wide
    $str_bgs = "4.2.2.2" ascii wide
    $str_bgt = "4.2.2.3" ascii wide
    $str_bgu = "4.2.2.4" ascii wide
    $str_bgv = "4.2.2.5" ascii wide
    $str_bgw = "4.2.2.6" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bgr
      or $str_bgs
      or $str_bgt
      or $str_bgu
      or $str_bgv
      or $str_bgw
    )
}