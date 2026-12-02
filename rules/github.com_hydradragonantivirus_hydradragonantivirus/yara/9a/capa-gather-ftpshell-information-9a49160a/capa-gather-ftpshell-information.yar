rule capa_gather_ftpshell_information: CAPA T1555 {
  meta:
    description  = "gather ftpshell information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.ftpshell.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-ftpshell-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_buv = "FTPShell" ascii wide
    $str_buw = "ftpshell.fsi" ascii wide

  condition:
    capa_pe_file and
    (
      $str_buv
      and $str_buw
    )
}