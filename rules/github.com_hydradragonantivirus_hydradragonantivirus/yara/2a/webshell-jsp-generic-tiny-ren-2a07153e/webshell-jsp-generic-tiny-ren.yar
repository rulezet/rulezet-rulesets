rule webshell_jsp_generic_tiny_ren: WEBSHELL PROD {
  meta:
    description = "Generic JSP webshell tiny"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/07"
    hash        = "8fd343db0442136e693e745d7af1018a99b042af"

  strings:
    $payload1    = "ProcessBuilder" fullword wide ascii
    $payload2    = "URLClassLoader" fullword wide ascii
        $payload_rt1 = "Runtime" fullword wide ascii
    $payload_rt2 = "getRuntime" fullword wide ascii
    $payload_rt3 = "exec" fullword wide ascii

  condition:
    filesize < 250 and
    capa_jsp_safe and
    capa_jsp_input and
    (
      1 of ($payload*) or
      all of ($payload_rt*)
    )
}