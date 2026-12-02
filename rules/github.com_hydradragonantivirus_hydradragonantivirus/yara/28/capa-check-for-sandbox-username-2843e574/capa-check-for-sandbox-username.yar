rule capa_check_for_sandbox_username: CAPA T1497 B0009 {
  meta:
    description  = "check for sandbox username (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion [T1497]"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection [B0009]"
    references   = "https://github.com/LloydLabs/wsb-detect"
    hash         = "ccbf7cba35bab56563c0fbe4237fdc41"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/check-for-sandbox-username.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_afu = /\bGetUserName(A|W)?\b/ ascii wide
    $re_afv  = /MALTEST/ nocase ascii wide      $re_afw  = /TEQUILABOOMBOOM/ nocase ascii wide      $re_afx  = /SANDBOX/ nocase ascii wide      $re_afy  = /\bVIRUS/ nocase ascii wide      $re_afz  = /MALWARE/ nocase ascii wide      $re_aga  = /SAND\sBOX/ nocase ascii wide      $re_agb  = /Test\sUser/ nocase ascii wide      $re_agc  = /CurrentUser/ nocase ascii wide      $re_agd  = /7SILVIA/ nocase ascii wide      $re_age  = /FORTINET/ nocase ascii wide      $re_agf  = /John\sDoe/ nocase ascii wide      $re_agg  = /Emily/ nocase ascii wide      $re_agh  = /HANSPETER\-PC/ nocase ascii wide      $re_agi  = /HAPUBWS/ nocase ascii wide      $re_agj  = /Hong\sLee/ nocase ascii wide      $re_agk  = /IT\-ADMIN/ nocase ascii wide      $re_agl  = /JOHN\-PC/ nocase ascii wide      $re_agm  = /Johnson/ nocase ascii wide      $re_agn  = /Miller/ nocase ascii wide      $re_ago  = /MUELLER\-PC/ nocase ascii wide      $re_agp  = /Peter\sWilson/ nocase ascii wide      $re_agq  = /SystemIT/ nocase ascii wide      $re_agr  = /Timmy/ nocase ascii wide      $re_ags  = /WIN7\-TRAPS/ nocase ascii wide      $re_agt  = /WDAGUtilityAccount/ nocase ascii wide  
  condition:
    capa_pe_file and
    (
      $api_afu
      and (
        $re_afv
        or $re_afw
        or $re_afx
        or $re_afy
        or $re_afz
        or $re_aga
        or $re_agb
        or $re_agc
        or $re_agd
        or $re_age
        or $re_agf
        or $re_agg
        or $re_agh
        or $re_agi
        or $re_agj
        or $re_agk
        or $re_agl
        or $re_agm
        or $re_agn
        or $re_ago
        or $re_agp
        or $re_agq
        or $re_agr
        or $re_ags
        or $re_agt
      )
    )
}