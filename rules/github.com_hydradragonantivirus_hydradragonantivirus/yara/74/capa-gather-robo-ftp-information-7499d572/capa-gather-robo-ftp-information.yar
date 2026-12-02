rule capa_gather_robo_ftp_information: CAPA T1555 {
  meta:
    description  = "gather robo-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.robo-ftp.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-robo-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_byy  = /SOFTWARE\\Robo-FTP/ ascii wide
    $re_byz  = /\\FTPServers/ ascii wide
    $re_bza  = /FTP File/ ascii wide
    $str_bzb = "FTP Count" ascii wide
    $str_bzc = "Password" ascii wide
    $str_bzd = "ServerName" ascii wide
    $str_bze = "UserID" ascii wide
    $str_bzf = "PortNumber" ascii wide
    $str_bzg = "InitialDirectory" ascii wide
    $str_bzh = "ServerType" ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_byy
        and (
          $re_byz
          or $re_bza
          or $str_bzb
        )
      )
      or (
        $str_bzc
        and $str_bzd
        and $str_bze
        and $str_bzf
        and $str_bzg
        and $str_bzh
      )
    )
}