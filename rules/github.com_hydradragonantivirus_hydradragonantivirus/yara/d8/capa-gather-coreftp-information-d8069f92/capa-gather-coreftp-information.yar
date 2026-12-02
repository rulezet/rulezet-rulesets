rule capa_gather_coreftp_information: CAPA T1555 {
  meta:
    description  = "gather coreftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "http://www.coreftp.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-coreftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bth  = /Software\\FTPWare\\COREFTP\\Sites/ ascii wide
    $str_bti = "Host" ascii wide
    $str_btj = "User" ascii wide
    $str_btk = "Port" ascii wide
    $str_btl = "PthR" ascii wide

  condition:
    capa_pe_file and
    (
      $re_bth
      or (
        $str_bti
        and $str_btj
        and $str_btk
        and $str_btl
      )
    )
}