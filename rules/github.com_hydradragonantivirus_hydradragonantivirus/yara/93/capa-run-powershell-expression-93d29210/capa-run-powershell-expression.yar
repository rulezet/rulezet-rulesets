rule capa_run_PowerShell_expression: CAPA T1059_001 {
  meta:
    description  = "run PowerShell expression (converted from capa rule)"
    namespace    = "load-code/powershell/"
    author       = "anamaria.martinezgom@fireeye.com"
    scope        = "function"
    attack       = "Execution::Command and Scripting Interpreter::PowerShell [T1059.001]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/run-powershell-expression.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bas = / iex\(/ nocase ascii wide
    $re_bat = / iex / nocase ascii wide
    $re_bau = /Invoke-Expression/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_bas
        or $re_bat
        or $re_bau
      )
    )
}