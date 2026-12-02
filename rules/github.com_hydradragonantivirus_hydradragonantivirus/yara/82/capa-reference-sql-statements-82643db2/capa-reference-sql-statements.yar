rule capa_reference_SQL_statements: CAPA T1213 {
  meta:
    description  = "reference SQL statements (converted from capa rule)"
    namespace    = "collection/database/sql"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    attack       = "Collection::Data from Information Repositories [T1213]"
    hash         = "5F66B82558CA92E54E77F216EF4C066C"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/database/sql/reference-sql-statements.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_cah = /SELECT.\\\{,1000\\\}FROM.\\\{,1000\\\}WHERE/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_cah
    )
}