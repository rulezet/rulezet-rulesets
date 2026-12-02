rule capa_gather_goftp_information: CAPA T1555 {
  meta:
    description  = "gather goftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.goftp.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-goftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bzy = "GoFTP" ascii wide
    $str_bzz = "Connections.txt" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bzy
      and $str_bzz
    )
}