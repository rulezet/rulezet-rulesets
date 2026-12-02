rule capa_linked_against_Go_static_asset_library: CAPA EXECUTABLE RESOURCE FILE {
  meta:
    description  = "linked against Go static asset library (converted from capa rule)"
    namespace    = "executable/resource"
    description  = "Detects if the Go file includes an static assets."
    scope        = "file"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/linked-against-go-static-asset-library.yml"
    capa_nursery = "True"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $file_str_cfh = "github.com/rakyll/statik/fs.IsDefaultNamespace" ascii wide
    $file_str_cfi = "github.com/rakyll/statik/fs.RegisterWithNamespace" ascii wide
    $file_str_cfj = "github.com/rakyll/statik/fs.NewWithNamespace" ascii wide
    $file_str_cfk = "github.com/rakyll/statik/fs.Register" ascii wide
    $file_str_cfl = "github.com/gobuffalo/packr.NewBox" ascii wide
    $file_str_cfm = "github.com/markbates/pkger.Open" ascii wide
    $file_str_cfn = "github.com/markbates/pkger.Include" ascii wide
    $file_str_cfo = "github.com/markbates/pkger.Parse" ascii wide
    $file_str_cfp = "github.com/GeertJohan/go.rice.FindBox" ascii wide
    $file_str_cfq = "github.com/GeertJohan/go.rice.MustFindBox" ascii wide
    $file_re_cfr  = /\/bindata\.go/ ascii wide      $file_re_cfs  = /\.Asset/ ascii wide
    $file_str_cft = "github.com/lu4p/binclude.Include" ascii wide
    $file_str_cfu = "github.com/omeid/go-resources" ascii wide
    $file_str_cfv = "github.com/pyros2097/go-embed" ascii wide

  condition:
    capa_pe_file and
    (
      capa_compiled_with_Go

      and (
        (
          $file_str_cfh
          or $file_str_cfi
          or $file_str_cfj
          or $file_str_cfk
        )
        or (
          $file_str_cfl
        )
        or (
          $file_str_cfm
          or $file_str_cfn
          or $file_str_cfo
        )
        or (
          $file_str_cfp
          or $file_str_cfq
        )
        or (
          $file_re_cfr
          and $file_re_cfs
        )
        or (
          $file_str_cft
        )
        or (
          $file_str_cfu
        )
        or (
          $file_str_cfv
        )
      )
    )
}