rule capa_gather_bulletproof_ftp_information: CAPA T1555 {
  meta:
    description  = "gather bulletproof-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://bpftp.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-bulletproof-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bzi = ".dat" ascii wide
    $str_bzj = ".bps" ascii wide
    $re_bzk  = /Software\\BPFTP\\Bullet Proof FTP\\Main/ ascii wide
    $re_bzl  = /Software\\BulletProof Software\\BulletProof FTP Client\\Main/ ascii wide
    $re_bzm  = /Software\\BulletProof Software\\BulletProof FTP Client\\Options/ ascii wide
    $re_bzn  = /Software\\BPFTP\\Bullet Proof FTP\\Options/ ascii wide
    $re_bzo  = /Software\\BPFTP/ ascii wide
    $str_bzp = "LastSessionFile" ascii wide
    $str_bzq = "SitesDir" ascii wide

  condition:
    capa_pe_file and
    (
      (
        $str_bzi
        and $str_bzj
      )
      or (
        (
          $re_bzk
          or $re_bzl
          or $re_bzm
          or $re_bzn
          or $re_bzo
        )
        and (
          $str_bzp
          or $str_bzq
        )
      )
    )
}