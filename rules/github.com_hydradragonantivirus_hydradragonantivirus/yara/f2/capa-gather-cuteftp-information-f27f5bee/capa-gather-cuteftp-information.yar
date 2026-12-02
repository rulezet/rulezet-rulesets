rule capa_gather_cuteftp_information: CAPA T1555 {
  meta:
    description  = "gather cuteftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://en.wikipedia.org/wiki/CuteFTP"
    references   = "https://www.globalscape.com/cuteftp"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-cuteftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bsh = /\\sm\.dat/ ascii wide
    $re_bsi = /\\GlobalSCAPE\\CuteFTP/ nocase ascii wide
    $re_bsj = /\\GlobalSCAPE\\CuteFTP Pro/ nocase ascii wide
    $re_bsk = /\\CuteFTP/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_bsh
      and (
        $re_bsi
        or $re_bsj
        or $re_bsk
      )
    )
}