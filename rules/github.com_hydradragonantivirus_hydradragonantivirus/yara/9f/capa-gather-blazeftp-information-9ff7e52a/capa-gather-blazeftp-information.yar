rule capa_gather_blazeftp_information: CAPA T1555 {
  meta:
    description  = "gather blazeftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.slimjet.com/blazeftp/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-blazeftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bws = "BlazeFtp" ascii wide
    $str_bwt = "site.dat" ascii wide
    $str_bwu = "LastPassword" ascii wide
    $str_bwv = "LastAddress" ascii wide
    $str_bww = "LastUser" ascii wide
    $str_bwx = "LastPort" ascii wide
    $re_bwy  = /Software\\FlashPeak\\BlazeFtp\\Settings/ ascii wide

  condition:
    capa_pe_file and
    (
      $str_bws
      and $str_bwt
      and (
        $str_bwu
        or $str_bwv
        or $str_bww
        or $str_bwx
        or $re_bwy
      )
    )
}