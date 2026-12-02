rule capa_linked_against_C___regex_library: CAPA {
  meta:
    description  = "linked against C++ regex library (converted from capa rule)"
    namespace    = "linking/static/cppregex"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/linked-against-c-regex-library.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bfp = "regex_error(error_syntax)" ascii wide
    $str_bfq = "regex_error(error_collate): The expression contained an invalid collating element name." ascii wide

  condition:
    capa_pe_file and
    (
      $str_bfp
      or $str_bfq
    )
}