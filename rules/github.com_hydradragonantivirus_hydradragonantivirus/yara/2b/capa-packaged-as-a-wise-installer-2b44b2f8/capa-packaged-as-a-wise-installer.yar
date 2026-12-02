rule capa_packaged_as_a_Wise_installer: CAPA {
  meta:
    description  = "packaged as a Wise installer (converted from capa rule)"
    namespace    = "executable/installer/wiseinstall"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/packaged-as-a-wise-installer.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bgx = "WiseMain" ascii wide
    $re_bgy  = /Wise Installation Wizard/ ascii wide

  condition:
    capa_pe_file and
    (
      $str_bgx
      or $re_bgy
    )
}