rule capa_hook_routines_via_microsoft_detours: CAPA {
  meta:
    description  = "hook routines via microsoft detours (converted from capa rule)"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.fireeye.com/content/dam/fireeye-www/global/en/blog/threat-research/Flare-On%202017/Challenge7.pdf"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/hook-routines-via-microsoft-detours.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_biq = "dtrR"  
  condition:
    capa_pe_file and
    (
      $num_biq
    )
}