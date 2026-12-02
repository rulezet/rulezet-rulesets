rule webshell_hunting_php_includer: WEBSHELL HUNT {
  meta:
    description = "Suspicious: Might be PHP webshell includer, check the included file"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/04/17"
    score       = 40

  condition:
    capa_php_old_safe and
    capa_php_include and
    filesize < 50
}