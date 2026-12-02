rule capa_get_Explorer_PID: CAPA T1057 {
  meta:
    description  = "get Explorer PID (converted from capa rule)"
    namespace    = "host-interaction/process/list"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "basic block"
    attack       = "Discovery::Process Discovery [T1057]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiDebug/ParentProcess.cpp"
    hash         = "al-khaser_x86.exe_:0x425210"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/process/list/get-explorer-pid.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_apj = /\bGetShellWindow(A|W)?\b/ ascii wide
    $api_apk = /\bGetWindowThreadProcessId(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_apj
      and $api_apk
    )
}