rule capa_gather_ffftp_information: CAPA T1555 {
  meta:
    description  = "gather ffftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "http://www2.biglobe.ne.jp/sota/ffftp-e.html"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-ffftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bum  = /Software\\Sota\\FFFTP\\Options/ ascii wide
    $re_bun  = /Software\\Sota\\FFFTP/ ascii wide
    $re_buo  = /CredentialSalt/ ascii wide
    $re_bup  = /CredentialCheck/ ascii wide
    $str_buq = "Password" ascii wide
    $str_bur = "UserName" ascii wide
    $str_bus = "HostAdrs" ascii wide
    $str_but = "RemoteDir" ascii wide
    $str_buu = "Port" ascii wide

  condition:
    capa_pe_file and
    (
      (
        (
          $re_bum
          or $re_bun
        )
        and (
          $re_buo
          or $re_bup
        )
      )
      or (
        $str_buq
        and $str_bur
        and $str_bus
        and $str_but
        and $str_buu
      )
    )
}