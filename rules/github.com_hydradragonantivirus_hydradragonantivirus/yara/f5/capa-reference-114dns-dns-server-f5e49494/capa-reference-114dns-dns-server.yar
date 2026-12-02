rule capa_reference_114DNS_DNS_server: CAPA {
  meta:
    description  = "reference 114DNS DNS server (converted from capa rule)"
    namespace    = "communication/dns"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.114dns.com/"
    references   = "https://www.amazon.com/ask/questions/Tx27CUHKMM403NP"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-114dns-dns-server.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bfw = "114.114.114.114" ascii wide
    $str_bfx = "114.114.115.115" ascii wide
    $str_bfy = "114.114.114.119" ascii wide
    $str_bfz = "114.114.115.119" ascii wide
    $str_bga = "114.114.114.110" ascii wide
    $str_bgb = "114.114.115.110" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bfw
      or $str_bfx
      or $str_bfy
      or $str_bfz
      or $str_bga
      or $str_bgb
    )
}