rule capa_acquire_debug_privileges: CAPA T1134 {
  meta:
    description  = "acquire debug privileges (converted from capa rule)"
    namespace    = "host-interaction/process/modify"
    author       = "william.ballenthin@fireeye.com"
    scope        = "basic block"
    attack       = "Privilege Escalation::Access Token Manipulation [T1134]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/acquire-debug-privileges.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bhc = "SeDebugPrivilege" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bhc
    )
}