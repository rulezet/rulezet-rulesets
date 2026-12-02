rule capa_gather_fling_ftp_information: CAPA T1555 {
  meta:
    description  = "gather fling-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.nchsoftware.com/fling/index.html"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-fling-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bsx  = /SOFTWARE\\NCH Software\\Fling\\Accounts/ ascii wide
    $str_bsy = "FtpPassword" ascii wide
    $str_bsz = "_FtpPassword" ascii wide
    $str_bta = "FtpServer" ascii wide
    $str_btb = "FtpUserName" ascii wide
    $str_btc = "FtpDirectory" ascii wide

  condition:
    capa_pe_file and
    (
      $re_bsx
      or (
        $str_bsy
        and $str_bsz
        and $str_bta
        and $str_btb
        and $str_btc
      )
    )
}