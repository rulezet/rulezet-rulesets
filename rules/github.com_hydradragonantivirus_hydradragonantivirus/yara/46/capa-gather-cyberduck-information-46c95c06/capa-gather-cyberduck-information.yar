rule capa_gather_cyberduck_information: CAPA T1555 {
  meta:
    description  = "gather cyberduck information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://cyberduck.io/ftp/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-cyberduck-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bsr  = /\\Cyberduck/ ascii wide
    $str_bss = "user.config" ascii wide
    $str_bst = ".duck" ascii wide

  condition:
    capa_pe_file and
    (
      $re_bsr
      and (
        $str_bss
        or $str_bst
      )
    )
}