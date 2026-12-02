rule webshell_hunting_asp_encoded: WEBSHELL HUNT {
  meta:
    description = "Webshell in VBscript or JScript encoded using *.Encode"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/03/07"
    score       = 40

  strings:
    $asp_encoded1 = "VBScript.Encode" nocase wide ascii
    $asp_encoded2 = "JScript.Encode" nocase wide ascii
    $encoded_data = "#@~^" wide ascii

  condition:
    filesize < 2000KB and
    capa_asp and
    any of ($asp_encoded*) and
    $encoded_data
}