rule webshell_generic_os_strings_ren: WEBSHELL PROD {
  meta:
    description = "typical webshell strings"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/12"
    score       = 50

  strings:
    $fp1 = "http://evil.com/" wide ascii
    $fp2 = "denormalize('/etc/shadow" wide ascii

  condition:
    filesize < 70KB and
    (capa_asp or capa_php_old_safe or capa_jsp_safe) and
    capa_os_strings and
    not any of ($fp*)
}