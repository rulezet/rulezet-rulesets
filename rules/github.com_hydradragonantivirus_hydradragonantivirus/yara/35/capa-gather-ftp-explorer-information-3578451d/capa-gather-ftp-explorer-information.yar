rule capa_gather_ftp_explorer_information: CAPA T1555 {
  meta:
    description  = "gather ftp-explorer information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "http://www.ftpx.com/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-ftp-explorer-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bvw  = /profiles\.xml/ ascii wide
    $re_bvx  = /Software\\FTP Explorer\\FTP Explorer\\Workspace\\MFCToolBar-224/ ascii wide
    $re_bvy  = /Software\\FTP Explorer\\Profiles/ ascii wide
    $re_bvz  = /\\FTP Explorer/ ascii wide
    $str_bwa = "Password" ascii wide
    $str_bwb = "Host" ascii wide
    $str_bwc = "Login" ascii wide
    $str_bwd = "InitialPath" ascii wide
    $str_bwe = "PasswordType" ascii wide
    $str_bwf = "Port" ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_bvw
        and (
          $re_bvx
          or $re_bvy
          or $re_bvz
        )
      )
      or (
        $str_bwa
        and $str_bwb
        and $str_bwc
        and $str_bwd
        and $str_bwe
        and $str_bwf
      )
    )
}