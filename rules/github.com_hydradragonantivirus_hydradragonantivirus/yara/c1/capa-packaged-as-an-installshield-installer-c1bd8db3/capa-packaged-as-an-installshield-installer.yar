rule capa_packaged_as_an_InstallShield_installer: CAPA {
  meta:
    description  = "packaged as an InstallShield installer (converted from capa rule)"
    namespace    = "executable/installer/installshield"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/packaged-as-an-installshield-installer.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bji = "InstallShield" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bji
    )
}