rule capa_gather_winscp_information: CAPA T1555 {
  meta:
    description  = "gather winscp information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://winscp.net/eng/download.php"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-winscp-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bux = "Password" ascii wide
    $str_buy = "HostName" ascii wide
    $str_buz = "UserName" ascii wide
    $str_bva = "RemoteDirectory" ascii wide
    $str_bvb = "PortNumber" ascii wide
    $str_bvc = "FSProtocol" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bux
      and $str_buy
      and $str_buz
      and $str_bva
      and $str_bvb
      and $str_bvc
    )
}