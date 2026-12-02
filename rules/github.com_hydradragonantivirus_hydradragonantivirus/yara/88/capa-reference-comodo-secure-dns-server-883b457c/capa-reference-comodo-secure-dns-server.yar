rule capa_reference_Comodo_Secure_DNS_server: CAPA {
  meta:
    description  = "reference Comodo Secure DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.techradar.com/news/best-dns-server"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-comodo-secure-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bgo = "8.26.56.26" ascii wide
    $str_bgp = "8.20.247.20" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bgo
      or $str_bgp
    )
}