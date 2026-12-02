rule capa_accept_command_line_arguments: CAPA HOST_INTERACTION CLI FUNCTION T1059 {
  meta:
    description  = "accept command line arguments (converted from capa rule)"
    namespace    = "host-interaction/cli"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    attack       = "Execution::Command and Scripting Interpreter [T1059]"
    hash         = "Practical Malware Analysis Lab 10-03.exe_:0x401140"
    hash         = "AFB6EC3D721A5CB67863487B0E51A34C167F629CF701F8BC7A038C117B4DDA44"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/cli/accept-command-line-arguments.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_apc = /\bGetCommandLine(A|W)?\b/ ascii wide
    $api_apd = /\bCommandLineToArgv(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_apc
      or $api_apd
    )
}