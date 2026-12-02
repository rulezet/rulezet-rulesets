rule capa_read_raw_disk_data: CAPA {
  meta:
    description  = "read raw disk data (converted from capa rule)"
    namespace    = "host-interaction/file-system"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/read-raw-disk-data.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bhw = "\\\\.\\PhysicalDrive0" ascii wide
    $str_bhx = "\\\\.\\C:" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bhw
      or $str_bhx
    )
}