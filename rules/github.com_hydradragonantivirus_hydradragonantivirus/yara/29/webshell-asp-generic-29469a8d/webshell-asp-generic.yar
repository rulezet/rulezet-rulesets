rule webshell_asp_generic: WEBSHELL PROD {
  meta:
    description = "Generic ASP webshell which uses any eval/exec function indirectly on user input or writes a file"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/03/07"
    score       = 60
    hash        = "a8c63c418609c1c291b3e731ca85ded4b3e0fba83f3489c21a3199173b176a75"

  strings:
    $asp_much_sus7  = "Web Shell" nocase
    $asp_much_sus8  = "WebShell" nocase
    $asp_much_sus3  = "hidded shell"
    $asp_much_sus4  = "WScript.Shell.1" nocase
    $asp_much_sus5  = "AspExec"
    $asp_much_sus14 = "\\pcAnywhere\\" nocase
    $asp_much_sus15 = "antivirus" nocase
    $asp_much_sus16 = "McAfee" nocase
    $asp_much_sus17 = "nishang"
    $asp_much_sus18 = "\"unsafe" fullword wide ascii
    $asp_much_sus19 = "'unsafe" fullword wide ascii
    $asp_much_sus28 = "exploit" fullword wide ascii
    $asp_much_sus30 = "TVqQAAMAAA" wide ascii
    $asp_much_sus31 = "HACKED" fullword wide ascii
    $asp_much_sus32 = "hacked" fullword wide ascii
    $asp_much_sus33 = "hacker" wide ascii
    $asp_much_sus34 = "grayhat" nocase wide ascii
    $asp_much_sus35 = "Microsoft FrontPage" wide ascii
    $asp_much_sus36 = "Rootkit" wide ascii
    $asp_much_sus37 = "rootkit" wide ascii
    $asp_much_sus38 = "/*-/*-*/" wide ascii
    $asp_much_sus39 = "u\"+\"n\"+\"s" wide ascii
    $asp_much_sus40 = "\"e\"+\"v" wide ascii
    $asp_much_sus41 = "a\"+\"l\"" wide ascii
    $asp_much_sus42 = "\"+\"(\"+\"" wide ascii
    $asp_much_sus43 = "q\"+\"u\"" wide ascii
    $asp_much_sus44 = "\"u\"+\"e" wide ascii
    $asp_much_sus45 = "/*//*/" wide ascii
    $asp_much_sus46 = "(\"/*/\"" wide ascii
    $asp_much_sus47 = "eval(eval(" wide ascii
    $asp_much_sus48 = "Shell.Users" wide ascii
    $asp_much_sus49 = "PasswordType=Regular" wide ascii
    $asp_much_sus50 = "-Expire=0" wide ascii
    $asp_much_sus51 = "sh\"&\"el" wide ascii
    $asp_much_sus52 = "<![CDATA[function " wide ascii

    $asp_gen_sus1  = /:\s{0,20}eval\\\}/ nocase wide ascii
    $asp_gen_sus2  = /\.replace\(\/\w\/g/ nocase wide ascii
    $asp_gen_sus6  = "self.delete"
    $asp_gen_sus9  = "\"cmd /c" nocase
    $asp_gen_sus10 = "\"cmd\"" nocase
    $asp_gen_sus11 = "\"cmd.exe" nocase
    $asp_gen_sus12 = "%comspec%" wide ascii
    $asp_gen_sus13 = "%COMSPEC%" wide ascii
        $asp_gen_sus18 = "Hklm.GetValueNames();" nocase
        $asp_gen_sus19 = "http://schemas.microsoft.com/exchange/" wide ascii
    $asp_gen_sus21 = "\"upload\"" wide ascii
    $asp_gen_sus22 = "\"Upload\"" wide ascii
    $asp_gen_sus25 = "shell_" wide ascii
                $asp_gen_sus29 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" fullword wide ascii
    $asp_gen_sus30 = "serv-u" wide ascii
    $asp_gen_sus31 = "Serv-u" wide ascii
    $asp_gen_sus32 = "Army" fullword wide ascii

    $asp_slightly_sus1 = "<pre>" wide ascii
    $asp_slightly_sus2 = "<PRE>" wide ascii

        $asp_gen_obf1 = "\"+\"" wide ascii

    $fp1 = "DataBinder.Eval"

  condition:
    capa_asp and
    not capa_bin_files and
    capa_asp_input and
    capa_asp_payload and
    not any of ($fp*) and
    (
      (
        filesize < 3KB and
        (
          1 of ($asp_slightly_sus*)
        )
      ) or (
        filesize < 25KB and
        (
          1 of ($asp_much_sus*) or
          1 of ($asp_gen_sus*) or
          (#asp_gen_obf1 > 2)
        )
      ) or (
        filesize < 50KB and
        (
          1 of ($asp_much_sus*) or
          3 of ($asp_gen_sus*) or
          (#asp_gen_obf1 > 6)
        )
      ) or (
        filesize < 150KB and
        (
          1 of ($asp_much_sus*) or
          4 of ($asp_gen_sus*) or
          (#asp_gen_obf1 > 6) or
          (
                        capa_asp_write_file and
            (
              1 of ($asp_much_sus*) or
              2 of ($asp_gen_sus*) or
              (#asp_gen_obf1 > 3)
            )
          )
        )
      ) or (
        filesize < 100KB and
        capa_asp_classid
      )
    )
}