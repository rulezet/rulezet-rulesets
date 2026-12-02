rule capa_use_process_doppelganging: CAPA T1055_013 {
  meta:
    description  = "use process doppelganging (converted from capa rule)"
    namespace    = "host-interaction/process/inject"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Process Injection::Process Doppelganging [T1055.013]"
    hash         = "A5D66324DAAEE5672B913AA461D4BD3A"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/process/inject/use-process-doppelganging.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_ape  = /CreateFileTransacted./ ascii wide
    $str_apf = "ZwCreateSection" ascii wide
    $str_apg = "NtCreateSection" ascii wide
    $str_aph = "RollbackTransaction" ascii wide

  condition:
    capa_pe_file and
    (
      $re_ape
      and (
        $str_apf
        or $str_apg
      )
      and $str_aph
    )
}