rule capa_linked_against_XZip: CAPA C0060 {
  meta:
    description  = "linked against XZip (converted from capa rule)"
    namespace    = "linking/static/xzip"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    mbc          = "Data::Compression Library [C0060]"
    references   = "https://github.com/ValveSoftware/source-sdk-2013/blob/master/sp/src/public/XZip.cpp"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/linked-against-xzip.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bll = "ct_init: length != 256" ascii wide
    $str_blm = "ct_init: dist != 256" ascii wide
    $str_bln = "ct_init: 256+dist != 512" ascii wide
    $str_blo = "bit length overflow" ascii wide
    $str_blp = "code %d bits %d->%d" ascii wide
    $str_blq = "inconsistent bit counts" ascii wide
    $str_blr = "gen_codes: max_code %d " ascii wide
    $str_bls = "dyn trees: dyn %ld, stat %ld" ascii wide
    $str_blt = "bad pack level" ascii wide
    $str_blu = "Code too clever" ascii wide
    $str_blv = "unknown zip result code" ascii wide
    $str_blw = "Culdn't duplicate handle" ascii wide
    $str_blx = "File not found in the zipfile" ascii wide
    $str_bly = "Still more data to unzip" ascii wide
    $str_blz = "Caller: the file had already been partially unzipped" ascii wide
    $str_bma = "Caller: can only get memory of a memory zipfile" ascii wide
    $str_bmb = "Zip-bug: internal initialisation not completed" ascii wide
    $str_bmc = "Zip-bug: an internal error during flation" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bll
      or $str_blm
      or $str_bln
      or $str_blo
      or $str_blp
      or $str_blq
      or $str_blr
      or $str_bls
      or $str_blt
      or $str_blu
      or $str_blv
      or $str_blw
      or $str_blx
      or $str_bly
      or $str_blz
      or $str_bma
      or $str_bmb
      or $str_bmc
    )
}