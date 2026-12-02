rule capa_generate_random_numbers_using_a_Mersenne_Twister: CAPA DATA_MANIPULATION PRNG MERSENNE FUNCTION C0021_005 {
  meta:
    description  = "generate random numbers using a Mersenne Twister (converted from capa rule)"
    namespace    = "data-manipulation/prng/mersenne"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    mbc          = "Cryptography::Generate Pseudo-random Sequence::Mersenne Twister [C0021.005]"
    hash         = "D9630C174B8FF5C0AA26168DF523E63E"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/prng/mersenne/generate-random-numbers-using-a-mersenne-twister.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_axa = { 65 89 07 6C }
    $num_axb = { DF B0 08 99 }
    $num_axc = { 80 56 2C 9D }
    $num_axd = { 00 00 C6 EF }
    $num_axe = { AD 58 3A FF }
    $num_axf = { E9 19 66 A9 5A 6F 02 B5 }
    $num_axg = { 00 00 A6 ED FF 7F D6 71 }

  condition:
    capa_pe_file and
    (
      $num_axa
      or $num_axb
      or $num_axc
      or $num_axd
      or $num_axe
      or $num_axf
      or $num_axg
    )
}