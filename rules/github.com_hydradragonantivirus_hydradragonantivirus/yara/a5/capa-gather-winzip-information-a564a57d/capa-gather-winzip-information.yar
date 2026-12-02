rule capa_gather_winzip_information: CAPA T1555 {
  meta:
    description  = "gather winzip information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.winzip.com/win/en/pages/old-brands/nico-mak-computing/index.html"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-winzip-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bts  = /Software\\Nico Mak Computing\\WinZip\\FTP/ ascii wide
    $re_btt  = /Software\\Nico Mak Computing\\WinZip\\mru\\jobs/ ascii wide
    $str_btu = "Site" ascii wide
    $str_btv = "UserID" ascii wide
    $str_btw = "xflags" ascii wide
    $str_btx = "Port" ascii wide
    $str_bty = "Folder" ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_bts
        and $re_btt
      )
      or (
        $str_btu
        and $str_btv
        and $str_btw
        and $str_btx
        and $str_bty
      )
    )
}