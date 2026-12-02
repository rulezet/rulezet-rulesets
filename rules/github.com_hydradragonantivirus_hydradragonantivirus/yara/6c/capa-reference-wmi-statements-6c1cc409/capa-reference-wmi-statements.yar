rule capa_reference_WMI_statements: CAPA T1213 {
  meta:
    description  = "reference WMI statements (converted from capa rule)"
    namespace    = "collection/database/wmi"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "function"
    attack       = "Collection::Data from Information Repositories [T1213]"
    hash         = "al-khaser_x86.exe_:0x433490"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/database/wmi/reference-wmi-statements.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_cai = /SELECT\s+\*\s+FROM\s+CIM_./ ascii wide
    $re_caj = /SELECT\s+\*\s+FROM\s+Win32_./ ascii wide
    $re_cak = /SELECT\s+\*\s+FROM\s+MSAcpi_./ ascii wide

  condition:
    capa_pe_file and
    (
      $re_cai
      or $re_caj
      or $re_cak
    )
}