rule capa_reference_Cloudflare_DNS_server: CAPA {
  meta:
    description  = "reference Cloudflare DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.techradar.com/news/best-dns-server"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-cloudflare-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bhk = "1.1.1.1" ascii wide
    $str_bhl = "1.0.0.1" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bhk
      or $str_bhl
    )
}