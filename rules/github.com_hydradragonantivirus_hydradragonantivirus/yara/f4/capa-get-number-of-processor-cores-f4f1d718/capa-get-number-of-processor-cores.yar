rule capa_get_number_of_processor_cores: CAPA T1082 {
  meta:
    description  = "get number of processor cores (converted from capa rule)"
    namespace    = "host-interaction/hardware/cpu"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "function"
    attack       = "Discovery::System Information Discovery [T1082]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiVM/Generic.cpp#L207"
    hash         = "al-khaser_x86.exe_:0x435BA0"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/hardware/cpu/get-number-of-processor-cores.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_aog  = /SELECT\s+\*\s+FROM\s+Win32_Processor/ ascii wide
    $str_aoh = "NumberOfCores" ascii wide

  condition:
    capa_pe_file and
    (
      $re_aog
      and $str_aoh
    )
}