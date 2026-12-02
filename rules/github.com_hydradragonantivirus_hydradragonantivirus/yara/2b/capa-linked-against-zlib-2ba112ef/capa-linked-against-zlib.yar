rule capa_linked_against_ZLIB: CAPA C0060 {
  meta:
    description  = "linked against ZLIB (converted from capa rule)"
    namespace    = "linking/static/zlib"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    mbc          = "Data::Compression Library [C0060]"
    hash         = "6cc148363200798a12091b97a17181a1"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/linking/static/zlib/linked-against-zlib.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_att = /deflate .\\\{,1000\\\} Copyright/ ascii wide
    $re_atu = /inflate .\\\{,1000\\\} Copyright/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_att
      or $re_atu
    )
}