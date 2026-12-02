rule suspicious_RTF_1: exploit CVE {
  meta:
    description = "Rule to detect suspicious RTF files using known exploits (or) potentially dangerous commands"
    author      = "Loginsoft Research Unit"
    date        = "2020-05-25"
    reference_1 = "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/fileformat/office_ms17_11882.rb%23L85"
    reference_2 = "https://github.com/embedi/CVE-2017-11882/tree/master/example"
    hash        = "6fe87a14b97a5885a341e29e1b923e9c"
    tested      = "https://www.hybrid-analysis.com/yara-search/results/a6212320f1e62190c235b6d953fb3a136f279cecc3ad468fde4c2c7b87140bec"

  strings:
    $suspicious_1 = "Equation.3"      $suspicious_2 = "0a01085a5a"      $suspicious_3 = "4d6963726f736f6674204571756174696f6e20332e30" ascii      $suspicious_4 = "Package"      $suspicious_5 = "0002CE020000000000C000000000000046" ascii nocase      $suspicious_6 = "objclass" ascii nocase

  condition:
    _isRTF and
    4 of ($suspicious_*) and
    ($suspicious_2 and $suspicious_5)
}