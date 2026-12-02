rule capa_bypass_UAC_via_token_manipulation: CAPA T1548_002 {
  meta:
    description  = "bypass UAC via token manipulation (converted from capa rule)"
    namespace    = "host-interaction/uac/bypass"
    author       = "richard.cole@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Abuse Elevation Control Mechanism::Bypass User Access Control [T1548.002]"
    references   = "https://github.com/hfiref0x/UACME/blob/0a4d2bd67f4872c595f0217ef6ebdcf135186945/Source/Akagi/methods/tyranid.c#L83"
    hash         = "2f43138aa75fb12ac482b486cbc98569"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/uac/bypass/bypass-uac-via-token-manipulation.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_aqa = "wusa.exe" ascii wide
    $api_aqb = /\bShellExecuteExW(A|W)?\b/ ascii wide
    $api_aqc = /\bImpersonateLoggedOnUser(A|W)?\b/ ascii wide
    $api_aqd = /\bGetStartupInfoW(A|W)?\b/ ascii wide
    $api_aqe = /\bCreateProcessWithLogonW(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $str_aqa
      and $api_aqb
      and $api_aqc
      and $api_aqd
      and $api_aqe
    )
}