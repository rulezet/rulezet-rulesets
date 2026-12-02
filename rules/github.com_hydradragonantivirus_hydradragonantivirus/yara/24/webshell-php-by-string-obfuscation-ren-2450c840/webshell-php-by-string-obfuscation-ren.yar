rule webshell_php_by_string_obfuscation_ren: WEBSHELL PROD {
  meta:
    description = "PHP file containing obfuscation strings. Might be legitimate code obfuscated for whatever reasons, a webshell or can be used to insert malicious Javascript for credit card skimming"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/09"
    hash        = "e4a15637c90e8eabcbdc748366ae55996dbec926382220c423e754bd819d22bc"

  strings:
    $opbs13 = "{\"_P\"./*-/*-*/\"OS\"./*-/*-*/\"T\"}" wide ascii
    $opbs14 = "/*-/*-*/\"" wide ascii
    $opbs16 = "'ev'.'al'" wide ascii
    $opbs17 = "'e'.'val'" wide ascii
    $opbs18 = "e'.'v'.'a'.'l" wide ascii
    $opbs19 = "bas'.'e6'." wide ascii
    $opbs20 = "ba'.'se6'." wide ascii
    $opbs21 = "as'.'e'.'6'" wide ascii
    $opbs22 = "gz'.'inf'." wide ascii
    $opbs23 = "gz'.'un'.'c" wide ascii
    $opbs24 = "e'.'co'.'d" wide ascii
    $opbs25 = "cr\".\"eat" wide ascii
    $opbs26 = "un\".\"ct" wide ascii
    $opbs27 = "'c'.'h'.'r'" wide ascii
    $opbs28 = "\"ht\".\"tp\".\":/\"" wide ascii
    $opbs29 = "\"ht\".\"tp\".\"s:" wide ascii
    $opbs31 = "'ev'.'al'" nocase wide ascii
    $opbs32 = "eval/*" nocase wide ascii
    $opbs33 = "eval(/*" nocase wide ascii
    $opbs34 = "eval(\"/*" nocase wide ascii
    $opbs36 = "assert/*" nocase wide ascii
    $opbs37 = "assert(/*" nocase wide ascii
    $opbs38 = "assert(\"/*" nocase wide ascii
    $opbs40 = "'ass'.'ert'" nocase wide ascii
    $opbs41 = "${'_'.$_}['_'](${'_'.$_}['__'])" wide ascii
    $opbs44 = "'s'.'s'.'e'.'r'.'t'" nocase wide ascii
    $opbs45 = "'P'.'O'.'S'.'T'" wide ascii
    $opbs46 = "'G'.'E'.'T'" wide ascii
    $opbs47 = "'R'.'E'.'Q'.'U'" wide ascii
    $opbs48 = "se'.(32*2)" nocase
    $opbs49 = "'s'.'t'.'r_'" nocase
    $opbs50 = "'ro'.'t13'" nocase
    $opbs51 = "c'.'od'.'e" nocase
    $opbs53 = "e'. 128/2 .'_' .'d"
        $opbs54 = "<?php                                                                                                                                                                                "      $opbs55 = "=chr(99).chr(104).chr(114);$_"
    $opbs56 = "\\x47LOBAL"
    $opbs57 = "pay\".\"load"
    $opbs58 = "bas'.'e64"
    $opbs59 = "dec'.'ode"
    $opbs60 = "fla'.'te"
        $opbs70 = "riny($_CBFG["
    $opbs71 = "riny($_TRG["
    $opbs72 = "riny($_ERDHRFG["
    $opbs73 = "eval(str_rot13("
    $opbs74 = "\"p\".\"r\".\"e\".\"g\""
    $opbs75 = "$_'.'GET"
    $opbs76 = "'ev'.'al("
        $opbs77 = "\\x65\\x76\\x61\\x6c\\x28" wide ascii nocase

  condition:
    filesize < 500KB and
    capa_php_old_safe and
    any of ($opbs*)
}