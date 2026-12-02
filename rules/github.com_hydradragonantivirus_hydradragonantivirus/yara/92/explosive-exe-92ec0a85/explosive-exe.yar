rule explosive_exe
{
  meta:
    author = "Check Point Software Technologies Inc."
    info = "Explosive EXE"
  strings:
    $DLD_S = "DLD-S:"
    $DLD_E = "DLD-E:"
  condition:
    IsPeFile and all of them
}