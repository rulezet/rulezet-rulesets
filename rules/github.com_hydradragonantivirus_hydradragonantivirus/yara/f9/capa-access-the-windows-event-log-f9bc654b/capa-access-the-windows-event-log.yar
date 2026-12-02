rule capa_access_the_Windows_event_log: CAPA HOST_INTERACTION LOG WINEVT ACCESS FUNCTION E1083_m01 {
  meta:
    description  = "access the Windows event log (converted from capa rule)"
    namespace    = "host-interaction/log/winevt/access"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    mbc          = "Discovery::File and Directory Discovery::Log File [E1083.m01]"
    hash         = "mimikatz.exe_:0x45228B"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/log/winevt/access/access-the-windows-event-log.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_aql = /\bOpenEventLog(A|W)?\b/ ascii wide
    $api_aqm = /\bClearEventLog(A|W)?\b/ ascii wide
    $api_aqn = /\bOpenBackupEventLog(A|W)?\b/ ascii wide
    $api_aqo = /\bReportEvent(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_aql
      or $api_aqm
      or $api_aqn
      or $api_aqo
    )
}