rule suspicious_RTF_withShellCode: exploit CVE {
  meta:
    author      = "Rich Warren"
    description = "Attempts to exploit CVE-2017-11882 using Packager"
    reference   = "https://github.com/rxwx/CVE-2017-11882/blob/master/packager_exec_CVE-2017-11882.py"
    tested      = "https://www.hybrid-analysis.com/yara-search/results/89b278531c28b674f23f46b2584c649801f27979be810c1754fdadf6c6081f88"
    hash        = "65cb82f6853bf16f925942c7e00119d6"
    hash        = "a0e6933f4e0497269620f44a083b2ed4"

  strings:
    $suspicious_1 = "Equation.3"
    $suspicious_2 = "Package"
    $suspicious_3 = /03010[0,1][0-9a-fA-F]{108}00/ ascii nocase
    $suspicious_4 = "objclass" ascii nocase
    $suspicious_5 = "6d73687461" nocase ascii  
  condition:
    _isRTF and $suspicious_3 and 2 of them
}