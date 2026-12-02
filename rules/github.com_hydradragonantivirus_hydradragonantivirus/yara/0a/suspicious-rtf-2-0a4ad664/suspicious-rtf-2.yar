rule suspicious_RTF_2: exploit CVE {
  meta:
    description = "Rule to detect suspicious RTF files potentially dangerous commands/function"
    author      = "Loginsoft Research Unit"
    date        = "2020-05-25"
    hash        = "d63a4d81fc43316490d68554bcfba373"
    hash        = "65cb82f6853bf16f925942c7e00119d6"
    hash        = "a0e6933f4e0497269620f44a083b2ed4"
    tested      = "https://www.hybrid-analysis.com/yara-search/results/0af96a529de7c51d4ac526a1e454e3730566bdb6f3789dedec344d1b185c3e53"

  strings:
    $suspicious_1 = "objupdate" nocase ascii
    $suspicious_2 = /4571[a-zA-Z0-9]+(e|E)2[&""",(e|E)33]/
    $suspicious_3 = /(90){3,20}/
    $suspicious_4 = "6d73687461" nocase ascii

  condition:
    _isRTF and
    $suspicious_1 and (2 of ($suspicious*))
}