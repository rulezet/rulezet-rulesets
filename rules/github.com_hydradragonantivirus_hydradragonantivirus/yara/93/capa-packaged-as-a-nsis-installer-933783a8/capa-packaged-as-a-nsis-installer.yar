rule capa_packaged_as_a_NSIS_installer: CAPA {
  meta:
    description  = "packaged as a NSIS installer (converted from capa rule)"
    namespace    = "executable/installer/nsis"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    references   = "https://nsis.sourceforge.io/Main_Page"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/packaged-as-a-nsis-installer.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bbo = /http:\/\/nsis\.sf\.net/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_bbo
    )
}