rule capa_empty_the_recycle_bin: CAPA {
  meta:
    description  = "empty the recycle bin (converted from capa rule)"
    namespace    = "host-interaction/recycle-bin"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/empty-the-recycle-bin.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_bhd = /\bSHEmptyRecycleBin(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_bhd
    )
}