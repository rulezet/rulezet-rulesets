rule capa_gather_leapftp_information: CAPA T1555 {
  meta:
    description  = "gather leapftp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-leapftp-information.yml"
    comment      = "This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. "
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_cue = "InstallPath" ascii wide
    $str_cuf = "DataDir" ascii wide
    $str_cug = "sites.dat" ascii wide
    $str_cuh = "sites.ini" ascii wide

  condition:
    capa_pe_file and
    (
      (
        $str_cue
        and $str_cuf
        and $str_cug
        and $str_cuh
      )
    )
}