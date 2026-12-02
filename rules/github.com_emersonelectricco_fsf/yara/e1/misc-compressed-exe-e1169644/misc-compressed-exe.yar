rule misc_compressed_exe
{
   condition:
      compressed_exe_in_zip or compressed_exe_in_rar
}