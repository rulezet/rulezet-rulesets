rule webshell_php_generic_eval_ren: WEBSHELL PROD {
  meta:
    description = "Generic PHP webshell which uses any eval/exec function in the same line with user input"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    hash        = "a61437a427062756e2221bfb6d58cd62439d09d9"
    hash        = "90c5cc724ec9cf838e4229e5e08955eec4d7bf95"
    date        = "2021/01/07"

  strings:
        $geval = /\b(exec|shell_exec|passthru|system|popen|proc_open|pcntl_exec|eval|assert)[\t ]*(\(base64_decode)?(\(stripslashes)?[\t ]*(\(trim)?[\t ]*\(\$(_POST|_GET|_REQUEST|_SERVER\s?\[['"]HTTP_|GLOBALS\[['"]_(POST|GET|REQUEST))/ wide ascii

  condition:
    filesize < 300KB and
    not php_false_positive and
    $geval
}