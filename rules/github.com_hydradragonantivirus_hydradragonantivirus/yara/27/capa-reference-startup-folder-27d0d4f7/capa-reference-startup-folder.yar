rule capa_reference_startup_folder: CAPA T1547_001 {
  meta:
    description  = "reference startup folder (converted from capa rule)"
    namespace    = "persistence/startup-folder"
    author       = "matthew.williams@fireeye.com"
    scope        = "file"
    attack       = "Persistence::Boot or Logon Autostart Execution::Registry Run Keys / Startup Folder [T1547.001]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-startup-folder.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bis = /Start Menu\\Programs\\Startup/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $re_bis
    )
}