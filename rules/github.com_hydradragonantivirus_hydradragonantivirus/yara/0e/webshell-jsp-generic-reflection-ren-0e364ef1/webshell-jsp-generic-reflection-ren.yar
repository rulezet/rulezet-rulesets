rule webshell_jsp_generic_reflection_ren: WEBSHELL PROD {
  meta:
    description = "Generic JSP webshell which uses reflection to execute user input"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/07"
    hash        = "62e6c6065b5ca45819c1fc049518c81d7d165744"

  strings:
    $ws_exec  = "invoke" fullword wide ascii
    $ws_class = "Class" fullword wide ascii
    $fp       = "SOAPConnection"

  condition:
    filesize < 10KB and
    all of ($ws_*) and
    capa_jsp_safe and
    capa_jsp_input and
    not $fp
}