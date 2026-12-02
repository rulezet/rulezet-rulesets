rule webshell_jsp_generic_classloader_ren: WEBSHELL PROD {
  meta:
    description = "Generic JSP webshell which uses classloader to execute user input"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    hash        = "6b546e78cc7821b63192bb8e087c133e8702a377d17baaeb64b13f0dd61e2347"
    date        = "2021/01/07"

  strings:
    $exec  = "extends ClassLoader" wide ascii
    $class = "defineClass" fullword wide ascii

  condition:
    filesize < 10KB and
    capa_jsp_safe and
    capa_jsp_input and
    $exec and
    $class
}