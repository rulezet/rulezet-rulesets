rule webshell_php_double_eval_tiny_ren: WEBSHELL PROD {
  meta:
    description = "PHP webshell which probably hides the input inside an eval()ed obfuscated string"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    hash        = "aabfd179aaf716929c8b820eefa3c1f613f8dcac"
    date        = "2021/01/11"
    score       = 50

  strings:
    $payload = /(\beval[\t ]*\([^)]|\bassert[\t ]*\([^)])/ nocase wide ascii
    $fp1     = "clone" fullword wide ascii

  condition:
    filesize > 70 and
    filesize < 300 and
    capa_php_old_safe and
    #payload >= 2 and
    not any of ($fp*)
}