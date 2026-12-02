rule capa_contains_PDB_path: CAPA {
  meta:
    description  = "contains PDB path (converted from capa rule)"
    namespace    = "executable/pe/pdb"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    hash         = "464EF2CA59782CE697BC329713698CCC"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/executable/pe/pdb/contains-pdb-path.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_alf = /:\\.\\\{,1000\\\}\.pdb/ ascii wide

  condition:
    capa_pe_file and

    $re_alf
}