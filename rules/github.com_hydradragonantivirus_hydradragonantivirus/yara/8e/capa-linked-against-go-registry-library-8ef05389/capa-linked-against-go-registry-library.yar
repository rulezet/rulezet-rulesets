rule capa_linked_against_Go_registry_library: CAPA HOST_INTERACTION REGISTRY FILE {
  meta:
    description  = "linked against Go registry library (converted from capa rule)"
    namespace    = "host-interaction/registry"
    description  = "Uses a Go library for interacting with the Windows registry."
    scope        = "file"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/linked-against-go-registry-library.yml"
    capa_nursery = "True"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $file_str_cer = "golang.org/x/sys/windows/registry.Key.Close" ascii wide
    $file_str_ces = "github.com/golang/sys/windows/registry.Key.Close" ascii wide

  condition:
    capa_pe_file and
    (
      capa_compiled_with_Go

      and (
        $file_str_cer
        or $file_str_ces
      )
    )
}