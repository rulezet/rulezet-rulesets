rule capa_linked_against_libcurl: CAPA {
  meta:
    description  = "linked against libcurl (converted from capa rule)"
    namespace    = "linking/static/libcurl"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    hash         = "A90E5B3454AA71D9700B2EA54615F44B"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/linking/static/libcurl/linked-against-libcurl.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_atp = /CLIENT libcurl/ ascii wide
    $re_atq = /curl\.haxx\.se/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_atp
      or $re_atq
    )
}