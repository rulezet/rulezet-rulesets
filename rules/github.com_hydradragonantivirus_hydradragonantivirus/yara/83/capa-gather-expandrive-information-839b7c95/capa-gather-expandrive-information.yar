rule capa_gather_expandrive_information: CAPA T1555 {
  meta:
    description  = "gather expandrive information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.expandrive.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-expandrive-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bzu = /Software\\ExpanDrive\\Sessions/ ascii wide
    $re_bzv = /Software\\ExpanDrive/ ascii wide
    $re_bzw = /ExpanDrive_Home/ ascii wide
    $re_bzx = /\\drives\.js/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_bzu
        or $re_bzv
      )
      and (
        $re_bzw
        or $re_bzx
      )
    )
}