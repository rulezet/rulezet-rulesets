rule macos_adload_format_strings {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $format_1 = "_Tt%cSs%zu%.*s%s"
    $format_2 = "_Tt%c%zu%.*s%zu%.*s%s"

    $escapes = { 20 0a 0d 09 0c 0b }

    $optional_path                        = ".app/Contents/MacOS/"
    $optional_zip_header                  = { 50 4b 03 04 0a 00 00 00 00 00 }
    $optional_deobfuscate_string_function = "DecompressString"
    $optional_lsgetapp                    = "LSGetApplicationForURL"
    $optional_uuid                        = "_uuid_generate_random"

  condition:
    BINARYALERT_Macho_PRIVATE and
    all of ($format_*) and $escapes and
    any of ($optional_*) and
    filesize < 5MB
}