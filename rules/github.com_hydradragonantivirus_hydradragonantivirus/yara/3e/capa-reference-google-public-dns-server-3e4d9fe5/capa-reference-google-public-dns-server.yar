rule capa_reference_Google_Public_DNS_server: CAPA {
  meta:
    description  = "reference Google Public DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.techradar.com/news/best-dns-server"
    references   = "https://developers.google.com/speed/public-dns/docs/using"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-google-public-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bfl = "8.8.8.8" ascii wide
    $str_bfm = "8.8.4.4" ascii wide
    $str_bfn = "2001:4860:4860::8888" ascii wide
    $str_bfo = "2001:4860:4860::8844" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bfl
      or $str_bfm
      or $str_bfn
      or $str_bfo
    )
}