rule capa_bypass_UAC_via_AppInfo_ALPC: CAPA T1548_002 {
  meta:
    description  = "bypass UAC via AppInfo ALPC (converted from capa rule)"
    namespace    = "host-interaction/uac/bypass"
    author       = "richard.cole@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Abuse Elevation Control Mechanism::Bypass User Access Control [T1548.002]"
    references   = "https://github.com/hfiref0x/UACME/blob/0a4d2bd67f4872c595f0217ef6ebdcf135186945/Source/Akagi/methods/tyranid.c#L597"
    hash         = "2f43138aa75fb12ac482b486cbc98569"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/uac/bypass/bypass-uac-via-appinfo-alpc.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_aqf = "winver.exe" ascii wide
    $str_aqg = "WinSta0\\Default" ascii wide
    $str_aqh = "taskmgr.exe" ascii wide
    $api_aqi = /\bWaitForDebugEvent(A|W)?\b/ ascii wide
    $api_aqj = /\bContinueDebugEvent(A|W)?\b/ ascii wide
    $api_aqk = /\bTerminateProcess(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $str_aqf
      and $str_aqg
      and $str_aqh
      and $api_aqi
      and $api_aqj
      and $api_aqk
    )
}