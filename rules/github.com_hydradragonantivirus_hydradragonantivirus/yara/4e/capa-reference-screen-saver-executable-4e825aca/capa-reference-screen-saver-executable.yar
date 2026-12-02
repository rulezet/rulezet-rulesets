rule capa_reference_screen_saver_executable: CAPA T1546_002 {
  meta:
    description  = "reference screen saver executable (converted from capa rule)"
    namespace    = "persistence/screensaver"
    author       = "michael.hunhoff@fireeye.com"
    description  = "SCRNSAVE.EXE registry value specifies the name of the screen saver executable file"
    scope        = "function"
    attack       = "Persistence::Event Triggered Execution::Screensaver [T1546.002]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-screen-saver-executable.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bhr = "SCRNSAVE.EXE" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bhr
    )
}