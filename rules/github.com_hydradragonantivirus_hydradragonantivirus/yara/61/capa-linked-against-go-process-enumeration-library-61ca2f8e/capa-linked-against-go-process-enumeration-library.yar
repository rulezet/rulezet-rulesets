rule capa_linked_against_Go_process_enumeration_library: CAPA HOST_INTERACTION PROCESS LIST FILE T1057 T1518 {
  meta:
    description  = "linked against Go process enumeration library (converted from capa rule)"
    namespace    = "host-interaction/process/list"
    description  = "Enumerating processes using a Go library"
    scope        = "file"
    attack       = "Discovery::Process Discovery [T1057]"
    attack       = "Discovery::Software Discovery [T1518]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/linked-against-go-process-enumeration-library.yml"
    capa_nursery = "True"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $file_str_cdv = "github.com/mitchellh/go-ps.FindProcess" ascii wide
    $file_str_cdw = "github.com/mitchellh/go-ps.Processes" ascii wide

  condition:
    capa_pe_file and
    (
      capa_compiled_with_Go

      and (
        $file_str_cdv
        or $file_str_cdw
      )
    )
}