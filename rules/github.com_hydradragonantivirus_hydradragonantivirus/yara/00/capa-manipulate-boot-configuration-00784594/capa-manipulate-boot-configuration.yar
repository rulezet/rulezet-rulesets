rule capa_manipulate_boot_configuration: CAPA {
  meta:
    description  = "manipulate boot configuration (converted from capa rule)"
    namespace    = "host-interaction/bootloader"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://docs.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcdedit-command-line-options"
    hash         = "7FBC17A09CF5320C515FC1C5BA42C8B3"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/bootloader/manipulate-boot-configuration.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_aor = /bcdedit.exe/ nocase ascii wide
    $re_aos = /boot.ini/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_aor
      )
      or (
        $re_aos
      )
    )
}