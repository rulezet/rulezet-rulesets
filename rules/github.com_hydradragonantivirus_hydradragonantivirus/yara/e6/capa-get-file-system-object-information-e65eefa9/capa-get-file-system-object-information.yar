rule capa_get_file_system_object_information: CAPA HOST_INTERACTION FILE_SYSTEM BASICBLOCK T1083 {
  meta:
    description  = "get file system object information (converted from capa rule)"
    namespace    = "host-interaction/file-system"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "basic block"
    attack       = "Discovery::File and Directory Discovery [T1083]"
    hash         = "50D5EE1CE2CA5E30C6B1019EE64EEEC2"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/file-system/get-file-system-object-information.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_amg = /\bSHGetFileInfo(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_amg
    )
}