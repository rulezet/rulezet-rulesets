rule capa_check_if_process_is_running_under_wine: CAPA T1497_001 B0004 {
  meta:
    description  = "check if process is running under wine (converted from capa rule)"
    namespace    = "anti-analysis/anti-emulation/wine"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    mbc          = "Anti-Behavioral Analysis::Emulator Detection [B0004]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiVM/Wine.cpp"
    hash         = "ccbf7cba35bab56563c0fbe4237fdc41"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-emulation/wine/check-if-process-is-running-under-wine.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_aky  = /SOFTWARE\\Wine/ nocase ascii wide
    $api_akz = /\bGetModuleHandle(A|W)?\b/ ascii wide
    $api_ala = /\bGetProcAddress(A|W)?\b/ ascii wide
    $str_alb = "wine_get_unix_file_name" ascii wide
    $str_alc = "kernel32.dll" ascii wide
    $str_ald = "ntdll.dll" ascii wide

  condition:
    capa_pe_file and
    (
      $re_aky
      or (
        $api_akz
        and $api_ala
        and $str_alb
        and (
          $str_alc
          or $str_ald
        )
      )
    )
}