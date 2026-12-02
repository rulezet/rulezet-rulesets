rule capa_gather_southriver_webdrive_information: CAPA T1555 {
  meta:
    description  = "gather southriver-webdrive information (converted from capa rule)"
    namespace    = "collection/file-managers"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores [T1555]"
    references   = "https://southrivertech.com/products/webdriveclient/"
    hash         = "5a2f620f29ca2f44fc22df67b674198f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/file-managers/gather-southriver-webdrive-information.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_btz  = /Software\\South River Technologies\\WebDrive\\Connections/ ascii wide
    $str_bua = "PassWord" ascii wide
    $str_bub = "UserName" ascii wide
    $str_buc = "RootDirectory" ascii wide
    $str_bud = "Port" ascii wide
    $str_bue = "ServerType" ascii wide

  condition:
    capa_pe_file and
    (
      $re_btz
      or (
        $str_bua
        and $str_bub
        and $str_buc
        and $str_bud
        and $str_bue
      )
    )
}