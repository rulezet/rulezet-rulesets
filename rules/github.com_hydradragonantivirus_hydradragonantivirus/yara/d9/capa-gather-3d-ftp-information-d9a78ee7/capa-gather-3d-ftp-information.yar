rule capa_gather_3d_ftp_information: CAPA T1555 {
  meta:
    description  = "gather 3d-ftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://www.3dftp.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-3d-ftp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_caa = "3D-FTP" ascii wide
    $str_cab = "sites.ini" ascii wide

  condition:
    capa_pe_file and
    (
      $str_caa
      and $str_cab
    )
}