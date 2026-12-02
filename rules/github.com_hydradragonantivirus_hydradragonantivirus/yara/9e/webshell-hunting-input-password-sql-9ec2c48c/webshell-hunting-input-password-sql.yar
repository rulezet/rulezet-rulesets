rule webshell_hunting_input_password_sql: WEBSHELL HUNT {
  meta:
    description = "Suspicious: JSP SQL tool with password"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/24"
    score       = 40
    hash        = "a20dcd6bfafb313da2ed9e8bf006b0cf6026084c"
    hash        = "e6a33e17569749612b06e3001544b2f04345d5ae"

  strings:
    $pwd1 = "password" fullword nocase wide ascii
    $pwd2 = "pwd" fullword nocase wide ascii
    $sql1 = "jdbc" fullword nocase wide ascii
    $sql2 = "select" fullword nocase wide ascii
    $sql3 = "sql" fullword nocase wide ascii
    $sql4 = "createStatement" fullword nocase wide ascii

  condition:
    filesize < 40KB and
    capa_jsp and
    1 of ($pwd*) and
    3 of ($sql*) and
    capa_jsp_input
}