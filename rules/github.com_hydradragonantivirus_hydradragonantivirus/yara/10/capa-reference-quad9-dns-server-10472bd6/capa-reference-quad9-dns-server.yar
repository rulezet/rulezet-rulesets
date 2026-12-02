rule capa_reference_Quad9_DNS_server: CAPA {
  meta:
    description  = "reference Quad9 DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.techradar.com/news/best-dns-server"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-quad9-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_baq = "9.9.9.9" ascii wide
    $str_bar = "149.112.112.112" ascii wide

  condition:
    capa_pe_file and
    (
      $str_baq
      or $str_bar
    )
}