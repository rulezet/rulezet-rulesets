rule capa_gather_smart_ftp_information: CAPA T1555 {
  meta:
    description  = "gather smart-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.smartftp.com/en-us/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-smart-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bsn  = /\\SmartFTP/ ascii wide
    $str_bso = ".xml" ascii wide
    $re_bsp  = /Favorites\.dat/ nocase ascii wide
    $re_bsq  = /History\.dat/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_bsn
        and $str_bso
        and $re_bsp
        and $re_bsq
      )
    )
}