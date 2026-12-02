rule capa_reference_OpenDNS_DNS_server: CAPA {
  meta:
    description  = "reference OpenDNS DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.techradar.com/news/best-dns-server"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-opendns-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_blj = "208.67.222.222" ascii wide
    $str_blk = "208.67.220.220" ascii wide

  condition:
    capa_pe_file and
    (
      $str_blj
      or $str_blk
    )
}