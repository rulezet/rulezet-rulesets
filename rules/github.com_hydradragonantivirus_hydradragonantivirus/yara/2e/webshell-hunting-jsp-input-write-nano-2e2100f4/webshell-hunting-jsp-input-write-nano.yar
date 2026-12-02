rule webshell_hunting_jsp_input_write_nano: WEBSHELL HUNT {
  meta:
    description = "Suspicious: JSP file writer: Gets input and writes to disk"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/24"
    score       = 40
    hash        = "108c5eeb85f9a2bfb896a1c42a00978f5770e195"
    hash        = "30dae7c1473b767d44f8e30600891a524ac8dea0"
    hash        = "22609061c167befd5c32b0798eb52e89d68c74ef"

  strings:
    $write1 = "os.write" fullword wide ascii
    $write2 = "FileOutputStream" fullword wide ascii

  condition:
    filesize < 2500 and
    capa_jsp and
    capa_jsp_input and
    1 of ($write*)
}