rule capa_interact_with_driver_via_control_codes: CAPA T1569_002 {
  meta:
    description  = "interact with driver via control codes (converted from capa rule)"
    namespace    = "host-interaction/driver"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    attack       = "Execution::System Services::Service Execution [T1569.002]"
    hash         = "Practical Malware Analysis Lab 10-03.exe_:0x401000"
    hash         = "9412A66BC81F51A1FA916AC47C77E02AC1A7C9DFF543233ED70AA265EF6A1E76"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/driver/interact-with-driver-via-control-codes.yml"
    comment      = "This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. "
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_cqp = /\bDeviceIoControl(A|W)?\b/ ascii wide
    $api_cqq = /\bNtUnloadDriver(A|W)?\b/ ascii wide
    $api_cqr = /\bZwUnloadDriver(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_cqp
      or $api_cqq
      or $api_cqr
    )
}