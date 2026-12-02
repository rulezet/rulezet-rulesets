rule capa_reference_Hurricane_Electric_DNS_server: CAPA {
  meta:
    description  = "reference Hurricane Electric DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://dns.he.net/"
    references   = "https://dnslytics.com/ip/216.66.1.2"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-hurricane-electric-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bjb = "216.218.130.2" ascii wide      $str_bjc = "216.218.131.2" ascii wide      $str_bjd = "216.218.132.2" ascii wide      $str_bje = "216.66.1.2" ascii wide      $str_bjf = "216.66.80.18" ascii wide  
  condition:
    capa_pe_file and
    (
      $str_bjb
      or $str_bjc
      or $str_bjd
      or $str_bje
      or $str_bjf
    )
}