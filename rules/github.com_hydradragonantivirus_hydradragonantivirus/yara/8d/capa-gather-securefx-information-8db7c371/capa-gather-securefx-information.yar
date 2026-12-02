rule capa_gather_securefx_information: CAPA T1555 {
  meta:
    description  = "gather securefx information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.vandyke.com/products/securefx/index.html"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-securefx-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_byt  = /\\Sessions/ ascii wide
    $str_byu = ".ini" ascii wide
    $re_byv  = /Config Path/ ascii wide
    $re_byw  = /_VanDyke\\Config\\Sessions/ ascii wide
    $re_byx  = /Software\\VanDyke\\SecureFX/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_byt
      and $str_byu
      and $re_byv
      and (
        $re_byw
        or $re_byx
      )
    )
}