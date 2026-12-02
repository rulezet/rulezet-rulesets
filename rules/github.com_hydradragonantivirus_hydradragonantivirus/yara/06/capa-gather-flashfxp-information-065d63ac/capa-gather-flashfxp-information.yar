rule capa_gather_flashfxp_information: CAPA T1555 {
  meta:
    description  = "gather flashfxp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.flashfxp.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-flashfxp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_byn = /Software\\FlashFXP/ ascii wide
    $re_byo = /DataFolder/ ascii wide
    $re_byp = /Install Path/ ascii wide
    $re_byq = /\\Sites.dat/ ascii wide
    $re_byr = /\\Quick.dat/ ascii wide
    $re_bys = /\\History.dat/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_byn
        and $re_byo
        and $re_byp
      )
      or (
        $re_byq
        and $re_byr
        and $re_bys
      )
    )
}