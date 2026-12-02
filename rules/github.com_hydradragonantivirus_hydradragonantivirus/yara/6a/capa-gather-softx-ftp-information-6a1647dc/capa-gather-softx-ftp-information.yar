rule capa_gather_softx_ftp_information: CAPA T1555 {
  meta:
    description  = "gather softx-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "http://www.softx.org/ftp.html"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-softx-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_buk = /Software\\FTPClient\\Sites/ ascii wide
    $re_bul = /Software\\SoftX.org\\FTPClient\\Sites/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_buk
      or $re_bul
    )
}