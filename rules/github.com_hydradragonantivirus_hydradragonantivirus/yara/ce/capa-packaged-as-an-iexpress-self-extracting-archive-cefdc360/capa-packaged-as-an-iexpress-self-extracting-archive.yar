rule capa_packaged_as_an_IExpress_self_extracting_archive: CAPA {
  meta:
    description  = "packaged as an IExpress self-extracting archive (converted from capa rule)"
    namespace    = "executable/installer/iexpress"
    author       = "@recvfrom"
    scope        = "file"
    references   = "https://en.wikipedia.org/wiki/IExpress"
    hash         = "ac742739cae0d411dfcb78ae99a7baee"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/executable/installer/iexpress/packaged-as-an-iexpress-self-extracting-archive.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_alj = "wextract_cleanup%d" ascii wide
    $str_alk = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide
    $str_all = "  <description>IExpress extraction tool</description>" ascii wide

  condition:
    capa_pe_file and
    (
      (
        $str_alj
        and $str_alk
      )
      or $str_all
    )
}