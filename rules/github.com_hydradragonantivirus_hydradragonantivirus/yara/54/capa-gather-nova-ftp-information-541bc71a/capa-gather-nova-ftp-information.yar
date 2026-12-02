rule capa_gather_nova_ftp_information: CAPA T1555 {
  meta:
    description  = "gather nova-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-nova-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bvu = "NovaFTP.db" ascii wide
    $re_bvv  = /\\INSoftware\\NovaFTP/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $str_bvu
        and $re_bvv
      )
    )
}