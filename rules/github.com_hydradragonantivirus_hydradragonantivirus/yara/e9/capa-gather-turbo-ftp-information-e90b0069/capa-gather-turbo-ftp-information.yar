rule capa_gather_turbo_ftp_information: CAPA T1555 {
  meta:
    description  = "gather turbo-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.tbsoftinc.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-turbo-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bwi = "addrbk.dat" ascii wide
    $str_bwj = "quick.dat" ascii wide
    $re_bwk  = /installpath/ ascii wide
    $re_bwl  = /Software\\TurboFTP/ ascii wide
    $re_bwm  = /\\TurboFTP/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $str_bwi
        and $str_bwj
      )
      or (
        $re_bwk
        and (
          $re_bwl
          or $re_bwm
        )
      )
    )
}