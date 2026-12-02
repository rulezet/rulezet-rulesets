rule capa_gather_filezilla_information: CAPA T1555 {
  meta:
    description  = "gather filezilla information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://filezilla-project.org/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-filezilla-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bxc  = /\\sitemanager\.xml/ ascii wide
    $re_bxd  = /\\recentservers\.xml/ ascii wide
    $re_bxe  = /\\filezilla.xml/ ascii wide
    $re_bxf  = /Software\\FileZilla/ ascii wide
    $str_bxg = "Install_Dir" ascii wide
    $re_bxh  = /Software\\FileZilla Client/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_bxc
        and $re_bxd
        and $re_bxe
      )
      or (
        $re_bxf
        and $str_bxg
        and $re_bxh
      )
    )
}