rule capa_check_for_sandbox_and_av_modules: CAPA B0009 B0007 {
  meta:
    description  = "check for sandbox and av modules (converted from capa rule)"
    namespace    = "anti-analysis/anti-av"
    author       = "@_re_fox"
    scope        = "basic block"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection [B0009]"
    mbc          = "Anti-Behavioral Analysis::Sandbox Detection [B0007]"
    hash         = "ccbf7cba35bab56563c0fbe4237fdc41"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-av/check-for-sandbox-and-av-modules.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_ach = /\bGetModuleHandle(A|W)?\b/ ascii wide
    $re_aci  = /avghook(x|a)\.dll/ nocase ascii wide      $re_acj  = /snxhk\.dll/ nocase ascii wide      $re_ack  = /sf2\.dll/ nocase ascii wide      $re_acl  = /sbiedll\.dll/ nocase ascii wide      $re_acm  = /dbghelp\.dll/ nocase ascii wide      $re_acn  = /api_log\.dll/ nocase ascii wide      $re_aco  = /dir_watch\.dll/ ascii wide      $re_acp  = /pstorec\.dll/ nocase ascii wide      $re_acq  = /vmcheck\.dll/ nocase ascii wide      $re_acr  = /wpespy\.dll/ nocase ascii wide      $re_acs  = /cmdvrt(64|32).dll/ nocase ascii wide      $re_act  = /sxin.dll/ nocase ascii wide      $re_acu  = /dbghelp\.dll/ nocase ascii wide      $re_acv  = /printfhelp\.dll/ nocase ascii wide  
  condition:
    capa_pe_file and
    (
      $api_ach
      and (
        $re_aci
        or $re_acj
        or $re_ack
        or $re_acl
        or $re_acm
        or $re_acn
        or $re_aco
        or $re_acp
        or $re_acq
        or $re_acr
        or $re_acs
        or $re_act
        or $re_acu
        or $re_acv
      )
    )
}