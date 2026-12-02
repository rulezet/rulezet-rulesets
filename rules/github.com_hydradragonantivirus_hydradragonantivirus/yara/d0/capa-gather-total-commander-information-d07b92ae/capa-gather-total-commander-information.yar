rule capa_gather_total_commander_information: CAPA T1555 {
  meta:
    description  = "gather total-commander information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.ghisler.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-total-commander-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_byd  = /Software\\Ghisler\\Total Commander/ ascii wide
    $re_bye  = /Software\\Ghisler\\Windows Commander/ ascii wide
    $str_byf = "FtpIniName" ascii wide
    $str_byg = "wcx_ftp.ini" ascii wide
    $re_byh  = /\\GHISLER/ ascii wide
    $str_byi = "InstallDir" ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_byd
        or $re_bye
      )
      and (
        $str_byf
        or $str_byg
        or $re_byh
        or $str_byi
      )
    )
}