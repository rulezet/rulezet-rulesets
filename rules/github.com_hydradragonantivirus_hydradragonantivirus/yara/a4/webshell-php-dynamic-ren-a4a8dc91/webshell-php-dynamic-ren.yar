rule webshell_php_dynamic_ren: WEBSHELL PROD {
  meta:
    description = "PHP webshell using function name from variable, e.g. $a='ev'.'al'; $a($code)"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    hash        = "65dca1e652d09514e9c9b2e0004629d03ab3c3ef"
    hash        = "b8ab38dc75cec26ce3d3a91cb2951d7cdd004838"
    hash        = "c4765e81550b476976604d01c20e3dbd415366df"
    date        = "2021/01/13"
    score       = 60

  strings:
    $pd_fp1 = "whoops_add_stack_frame" wide ascii
    $pd_fp2 = "new $ec($code, $mode, $options, $userinfo);" wide ascii

  condition:
    filesize > 20 and filesize < 200 and
    capa_php_old_safe and
    capa_php_dynamic and
    not any of ($pd_fp*)
}