rule capa_delete_directory: CAPA HOST_INTERACTION FILE_SYSTEM DELETE FUNCTION C0048 {
  meta:
    description  = "delete directory (converted from capa rule)"
    namespace    = "host-interaction/file-system/delete"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    mbc          = "File System::Delete Directory [C0048]"
    hash         = "Practical Malware Analysis Lab 05-01.dll_:0x10009236"
    hash         = "AFB6EC3D721A5CB67863487B0E51A34C167F629CF701F8BC7A038C117B4DDA44"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/file-system/delete/delete-directory.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_amm = /\bRemoveDirectory(A|W)?\b/ ascii wide
    $api_amn = /\bRemoveDirectoryTransacted(A|W)?\b/ ascii wide
    $api_amo = /\b_rmdir(A|W)?\b/ ascii wide
    $api_amp = /\b_wrmdir(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_amm
      or $api_amn
      or $api_amo
      or $api_amp
    )
}