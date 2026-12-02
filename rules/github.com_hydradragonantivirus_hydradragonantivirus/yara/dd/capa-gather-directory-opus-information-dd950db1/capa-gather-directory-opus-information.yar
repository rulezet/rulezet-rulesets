rule capa_gather_directory_opus_information: CAPA T1555 {
  meta:
    description  = "gather directory-opus information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.gpsoft.com.au/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-directory-opus-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_btd  = /\\GPSoftware\\Directory Opus/ ascii wide
    $str_bte = ".oxc" ascii wide
    $str_btf = ".oll" ascii wide
    $str_btg = "ftplast.osd" ascii wide

  condition:
    capa_pe_file and
    (
      $re_btd
      and $str_bte
      and $str_btf
      and $str_btg
    )
}