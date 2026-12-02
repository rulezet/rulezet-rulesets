rule capa_reference_Verisign_DNS_server: CAPA {
  meta:
    description  = "reference Verisign DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.techradar.com/news/best-dns-server"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-verisign-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bbm = "64.6.64.6" ascii wide
    $str_bbn = "64.6.65.6" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bbm
      or $str_bbn
    )
}