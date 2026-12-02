rule capa_compiled_with_exe4j: CAPA {
  meta:
    description  = "compiled with exe4j (converted from capa rule)"
    namespace    = "compiler/exe4j"
    author       = "johnk3r"
    scope        = "file"
    hash         = "6b25f1e754ef486bbb28a66d46bababe"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/compiler/exe4j/compiled-with-exe4j.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bnb = "exe4j_log" ascii wide
    $str_bnc = "install4j_log" ascii wide
    $str_bnd = "exe4j_java_home" ascii wide
    $str_bne = "install4j" ascii wide
    $str_bnf = "exe4j.isinstall4j" ascii wide
    $re_bng  = /com\/exe4j\/runtime\/exe4jcontroller/ nocase ascii wide
    $re_bnh  = /com\/exe4j\/runtime\/winlauncher/ nocase ascii wide
    $str_bni = "EXE4J_LOG" ascii wide
    $str_bnj = "INSTALL4J_LOG" ascii wide
    $str_bnk = "EXE4J_JAVA_HOME" ascii wide
    $str_bnl = "INSTALL4J" ascii wide
    $str_bnm = "EXE4J.ISINSTALL4J" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bnb
      or $str_bnc
      or $str_bnd
      or $str_bne
      or $str_bnf
      or $re_bng
      or $re_bnh
      or $str_bni
      or $str_bnj
      or $str_bnk
      or $str_bnl
      or $str_bnm
    )
}