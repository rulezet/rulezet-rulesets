import "pe"
rule capa_packed_with_nspack: CAPA T1027_002 F0001 {
  meta:
    description  = "packed with nspack (converted from capa rule)"
    namespace    = "anti-analysis/packer/nspack"
    author       = "@_re_fox"
    scope        = "file"
    attack       = "Defense Evasion::Obfuscated Files or Information::Software Packing [T1027.002]"
    mbc          = "Anti-Static Analysis::Software Packing [F0001]"
    references   = "https://www.hexacorn.com/blog/2016/12/15/pe-section-names-re-visited/"
    hash         = "02179f3ba93663074740b5c0d283bae2"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/packer/nspack/packed-with-nspack.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  condition:
    capa_pe_file and
    (
      for any ade in pe.sections: (ade.name == ".nsp0")
      or for any adf in pe.sections: (adf.name == ".nsp1")
      or for any adg in pe.sections: (adg.name == ".nsp2")
    )
}