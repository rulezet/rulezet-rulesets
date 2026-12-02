rule webshell_asp_generic_registry_reader_ren: WEBSHELL PROD {
  meta:
    description = "Generic ASP webshell which reads the registry (might look for passwords, license keys, database settings, general recon, ..."
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/03/14"
    score       = 50

  strings:
    $asp_reg1 = "Registry" fullword wide ascii
    $asp_reg2 = "LocalMachine" fullword wide ascii
    $asp_reg3 = "ClassesRoot" fullword wide ascii
    $asp_reg4 = "CurrentUser" fullword wide ascii
    $asp_reg5 = "Users" fullword wide ascii
    $asp_reg6 = "CurrentConfig" fullword wide ascii
    $asp_reg7 = "Microsoft.Win32" fullword wide ascii
    $asp_reg8 = "OpenSubKey" fullword wide ascii

    $sus1 = "shell" fullword nocase wide ascii
    $sus2 = "cmd.exe" fullword wide ascii
    $sus3 = "<form " wide ascii
    $sus4 = "<table " wide ascii
    $sus5 = "System.Security.SecurityException" wide ascii

    $fp1 = "Avira Operations GmbH" wide

  condition:
    capa_asp and
    all of ($asp_reg*) and
    any of ($sus*) and
    not any of ($fp*) and
    (
      filesize < 10KB or
      (
        filesize < 150KB and
        capa_asp_input
      )
    )
}