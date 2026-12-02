rule capa_linked_against_Go_WMI_library: CAPA COLLECTION DATABASE WMI FILE T1213 {
  meta:
    description  = "linked against Go WMI library (converted from capa rule)"
    namespace    = "collection/database/wmi"
    description  = "StackExchange's WMI library is used to interact with WMI."
    scope        = "file"
    attack       = "Collection::Data from Information Repositories [T1213]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/linked-against-go-wmi-library.yml"
    capa_nursery = "True"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $file_str_cek = "github.com/StackExchange/wmi.CreateQuery" ascii wide
    $file_str_cel = "github.com/StackExchange/wmi.Query" ascii wide

  condition:
    capa_pe_file and
    (
      capa_compiled_with_Go

      and (
        $file_str_cek
        or $file_str_cel
      )
    )
}