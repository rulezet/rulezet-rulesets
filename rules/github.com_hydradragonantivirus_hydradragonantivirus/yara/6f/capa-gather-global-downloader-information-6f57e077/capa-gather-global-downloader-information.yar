rule capa_gather_global_downloader_information: CAPA T1555 {
  meta:
    description  = "gather global-downloader information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "http://www.actysoft.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-global-downloader-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bxi  = /\\Global Downloader/ ascii wide
    $str_bxj = "SM.arch" ascii wide

  condition:
    capa_pe_file and
    (
      $re_bxi
      and $str_bxj
    )
}