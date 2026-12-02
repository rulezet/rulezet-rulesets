rule suspicious_RTF_usingURLMoniker: exploit CVE {
  meta:
    author      = "Loginsoft Research Unit"
    description = "Detecting malicious files which leverage URLMoniker with HTTP request"
    reference   = "https://www.fireeye.com/blog/threat-research/2017/04/cve-2017-0199-hta-handler.html"
    reference   = "https://blog.nviso.eu/2017/04/12/analysis-of-a-cve-2017-0199-malicious-rtf-document/"
    sample      = "https://github.com/SyFi/cve-2017-0199"
    date        = "2020-06-01"
    tested      = "https://www.hybrid-analysis.com/yara-search/results/c55846e3f40e6ee6e87cfdb942653c738d299298e305b21ed4050d8d189faa81"

  strings:
    $objdata    = "objdata 0105000002000000" nocase
    $urlmoniker = "E0C9EA79F9BACE118C8200AA004BA90B" nocase
    $http       = "68007400740070003a002f002f00" nocase
    $http1      = "http" nocase wide

  condition:
    _isRTF and
    ($objdata and $urlmoniker) or
    ($urlmoniker and (1 of ($http*))) or
    ($objdata and (1 of ($http*)))
}