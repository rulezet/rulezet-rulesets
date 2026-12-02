rule capa_gather_direct_ftp_information: CAPA T1555 {
  meta:
    description  = "gather direct-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.coffeecup.com/software/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-direct-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bxk  = /Software\\CoffeeCup Software\\Internet\\Profiles/ ascii wide
    $re_bxl  = /\\CoffeeCup Software/ ascii wide
    $str_bxm = "Password" ascii wide
    $str_bxn = "HostName" ascii wide
    $str_bxo = "Port" ascii wide
    $str_bxp = "Username" ascii wide
    $str_bxq = "HostDirName" ascii wide
    $str_bxr = "FTP destination server" ascii wide
    $str_bxs = "FTP destination user" ascii wide
    $str_bxt = "FTP destination password" ascii wide
    $str_bxu = "FTP destination port" ascii wide
    $str_bxv = "FTP destination catalog" ascii wide
    $str_bxw = "FTP profiles" ascii wide

  condition:
    capa_pe_file and
    (
      $re_bxk
      or $re_bxl
      or (
        $str_bxm
        and $str_bxn
        and $str_bxo
        and $str_bxp
        and $str_bxq
      )
      or (
        $str_bxr
        and $str_bxs
        and $str_bxt
        and $str_bxu
        and $str_bxv
        and $str_bxw
      )
    )
}