rule capa_gather_wise_ftp_information: CAPA T1555 {
  meta:
    description  = "gather wise-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.wise-ftp.de/en/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-wise-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_btm = "wiseftpsrvs.ini" ascii wide
    $str_btn = "wiseftp.ini" ascii wide
    $str_bto = "wiseftpsrvs.bin" ascii wide
    $str_btp = "wiseftpsrvs.bin" ascii wide
    $re_btq  = /\\AceBIT/ ascii wide
    $re_btr  = /Software\\AceBIT/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $str_btm
        and $str_btn
        and $str_bto
      )
      or (
        $str_btp
        and (
          $re_btq
          or $re_btr
        )
      )
    )
}