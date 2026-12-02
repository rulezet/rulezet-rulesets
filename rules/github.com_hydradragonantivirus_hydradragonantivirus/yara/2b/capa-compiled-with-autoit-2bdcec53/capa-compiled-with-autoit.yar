rule capa_compiled_with_AutoIt: CAPA T1059 {
  meta:
    description  = "compiled with AutoIt (converted from capa rule)"
    namespace    = "compiler/autoit"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    attack       = "Execution::Command and Scripting Interpreter [T1059]"
    hash         = "55D77AB16377A8A314982F723FCC6FAE"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/compiler/autoit/compiled-with-autoit.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bnn = "AutoIt has detected the stack has become corrupt.\n\nStack corruption typically occurs when either the wrong calling convention is used or when the function is called with the wrong number of arguments.\n\nAutoIt supports the __stdcall (WINAPI) and __cdecl calling conventions.  The __stdcall (WINAPI) convention is used by default but __cdecl can be used instead.  See the DllCall() documentation for details on changing the calling convention." ascii wide
    $str_bno = "AutoIt Error" ascii wide
    $re_bnp  = />>>AUTOIT SCRIPT<<</ ascii wide
    $str_bnq = ">>>AUTOIT NO CMDEXECUTE<<<" ascii wide
    $str_bnr = "#requireadmin" ascii wide
    $str_bns = "#OnAutoItStartRegister" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bnn
      or $str_bno
      or $re_bnp
      or $str_bnq
      or $str_bnr
      or $str_bns
    )
}