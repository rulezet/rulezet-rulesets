rule macos_adload_mitmproxy_pyinstaller {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $mitm           = "mitmproxy"
    $str_pyz        = "out00-PYZ.pyz"
    $str_MEI        = "_MEIPASS"
    $str_pyi_tmpdir = "pyi-runtime-tmpdir"
    $str_partial1   = "gnoreEnvironmentFlag" fullword
    $str_partial2   = "ythonHome" fullword

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and #mitm > 150 and filesize < 20MB
}