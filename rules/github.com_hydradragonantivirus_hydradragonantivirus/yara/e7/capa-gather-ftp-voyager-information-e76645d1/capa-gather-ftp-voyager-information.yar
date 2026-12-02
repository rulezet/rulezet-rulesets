rule capa_gather_ftp_voyager_information: CAPA T1555 {
  meta:
    description  = "gather ftp-voyager information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.serv-u.com/free-tools/ftp-voyager-ftp-client-for-windows"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-ftp-voyager-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bwp  = /\\RhinoSoft.com/ ascii wide
    $str_bwq = "FTPVoyager.ftp" ascii wide
    $str_bwr = "FTPVoyager.qc" ascii wide

  condition:
    capa_pe_file and
    (
      $re_bwp
      and $str_bwq
      and $str_bwr
    )
}