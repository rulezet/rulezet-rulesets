rule webshell_asp_runtime_compile_ren: WEBSHELL PROD {
  meta:
    description = "ASP webshell compiling payload in memory at runtime, e.g. sharpyshell"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    reference   = "https://github.com/antonioCoco/SharPyShell"
    date        = "2021/01/11"
    hash        = "e826c4139282818d38dcccd35c7ae6857b1d1d01"
    hash        = "e20e078d9fcbb209e3733a06ad21847c5c5f0e52"
    hash        = "57f758137aa3a125e4af809789f3681d1b08ee5b"
    type        = "file"

  strings:
    $payload_reflection1      = "System.Reflection" nocase wide ascii
    $payload_reflection2      = "Assembly" fullword nocase wide ascii
    $payload_load_reflection1 = /[."']Load\b/ nocase wide ascii
        $payload_load_reflection2 = /\bGetMethod\(("load|\w)/ nocase wide ascii
    $payload_compile1         = "GenerateInMemory" nocase wide ascii
    $payload_compile2         = "CompileAssemblyFromSource" nocase wide ascii
    $payload_invoke1          = "Invoke" fullword nocase wide ascii
    $payload_invoke2          = "CreateInstance" fullword nocase wide ascii
    $rc_fp1                   = "Request.MapPath"
    $rc_fp2                   = "<body><mono:MonoSamplesHeader runat=\"server\"/>" wide ascii

    $rc_sus1 = "[i] ^= (byte)" wide ascii
    $rc_sus2 = "SharPy" fullword wide ascii
    $rc_sus3 = "i++) int_arr[i] = (int_arr[i] * " wide ascii

  condition:
    capa_asp_input and
    not any of ($rc_fp*) and
    (
      (
        all of ($payload_reflection*) and
        any of ($payload_load_reflection*)
      ) or
      all of ($payload_compile*)
    ) and
    any of ($payload_invoke*) and
    (
      filesize < 10KB or
      (
        filesize < 50KB and
        any of ($rc_sus*)
      )
    )
}