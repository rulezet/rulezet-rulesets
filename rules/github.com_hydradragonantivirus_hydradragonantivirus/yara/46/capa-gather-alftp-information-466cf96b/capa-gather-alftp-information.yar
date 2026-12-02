rule capa_gather_alftp_information: CAPA T1555 {
  meta:
    description  = "gather alftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://en.wikipedia.org/wiki/ALFTP"
    references   = "https://www.altools.co.kr/Main/Default.aspx"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-alftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bzr = "ESTdb2.dat" ascii wide
    $str_bzs = "QData.dat" ascii wide
    $re_bzt  = /\\Estsoft\\ALFTP/ ascii wide

  condition:
    capa_pe_file and
    (
      $str_bzr
      and $str_bzs
      and $re_bzt
    )
}