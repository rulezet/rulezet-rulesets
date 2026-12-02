rule capa_read_virtual_disk: CAPA C0056 {
  meta:
    description  = "read virtual disk (converted from capa rule)"
    namespace    = "host-interaction/file-system/read"
    author       = "@_re_fox"
    scope        = "function"
    mbc          = "File System::Read Virtual Disk [C0056]"
    references   = "https://github.com/vxunderground/VXUG-Papers/blob/main/Weaponizing%20Windows%20Virtualization/src.cpp"
    references   = "https://github.com/vxunderground/VXUG-Papers/blob/main/Weaponizing%20Windows%20Virtualization/WeaponizingWindowsVirtualization.pdf"
    hash         = "3265b2b0afc6d2ad0bdd55af8edb9b37"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/file-system/read/read-virtual-disk.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_anh = /\bOpenVirtualDisk(A|W)?\b/ ascii wide
    $api_ani = /\bAttachVirtualDisk(A|W)?\b/ ascii wide
    $api_anj = /\bGetVirtualDiskPhysicalPath(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_anh
      and $api_ani
      and $api_anj
    )
}