rule capa_acquire_credentials_from_Windows_Credential_Manager: CAPA T1555_004 {
  meta:
    description  = "acquire credentials from Windows Credential Manager (converted from capa rule)"
    namespace    = "collection"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    attack       = "Credential Access::Credentials from Password Stores::Windows Credential Manager [T1555.004]"
    hash         = "c56af5561e3f20bed435fb4355cffc29"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/acquire-credentials-from-windows-credential-manager.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bqg = ".vcrd" ascii wide
    $str_bqh = "*.vcrd" ascii wide
    $str_bqi = "Policy.vpol" ascii wide
    $re_bqj  = /AppData\\Local\\Microsoft\\(Vault|Credentials)/ ascii wide
    $api_bqk = /\bCredEnumerate(A|W)?\b/ ascii wide
    $re_bql  = /vaultcmd(\.exe)?/ ascii wide
    $re_bqm  = /\/listcreds:/ ascii wide
    $re_bqn  = /"Windows Credentials"/ ascii wide

  condition:
    capa_pe_file and
    (
      $str_bqg
      or $str_bqh
      or $str_bqi
      or $re_bqj
      or $api_bqk
      or (
        (
          $re_bql
          or $re_bqm
          or $re_bqn
        )
      )
    )
}