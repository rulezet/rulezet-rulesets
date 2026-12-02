rule webshell_php_strings_susp_ren: WEBSHELL PROD {
  meta:
    description = "typical webshell strings, suspicious"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/12"
    hash        = "0dd568dbe946b5aa4e1d33eab1decbd71903ea04"
    score       = 50

  strings:
    $sstring1 = "eval(\"?>\"" nocase wide ascii

  condition:
    filesize < 700KB and
    capa_php_old_safe and
    not php_false_positive and
    (2 of ($sstring*) or (1 of ($sstring*) and capa_php_input))
}