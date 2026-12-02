rule capa_reference_kornet_DNS_server: CAPA {
  meta:
    description  = "reference kornet DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://whatismyipaddress.com/ip/168.126.63.1"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-kornet-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bhs = "168.126.63.1" ascii wide  
  condition:
    capa_pe_file and
    (
      $str_bhs
    )
}