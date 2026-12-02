rule capa_mine_cryptocurrency: CAPA T1496 {
  meta:
    description  = "mine cryptocurrency (converted from capa rule)"
    namespace    = "impact/cryptocurrency"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    attack       = "Impact::Resource Hijacking [T1496]"
    references   = "https://github.com/ctxis/CAPE/blob/master/modules/signatures/cryptomining.py"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/mine-cryptocurrency.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bjj = "stratum+tcp://" ascii wide
    $str_bjk = "xmrig" ascii wide
    $str_bjl = "xmr-stak" ascii wide
    $str_bjm = "supportxmr.com:" ascii wide
    $str_bjn = "dwarfpool.com:" ascii wide
    $str_bjo = "minergate" ascii wide
    $str_bjp = "xmr." ascii wide
    $str_bjq = "monero." ascii wide
    $str_bjr = "Bitcoin" ascii wide
    $str_bjs = "Bitcoin" ascii wide
    $str_bjt = "BitcoinGold" ascii wide
    $str_bju = "BtcCash" ascii wide
    $str_bjv = "Ethereum" ascii wide
    $str_bjw = "BlackCoin" ascii wide
    $str_bjx = "ByteCoin" ascii wide
    $str_bjy = "EmerCoin" ascii wide
    $str_bjz = "ReddCoin" ascii wide
    $str_bka = "Peercoin" ascii wide
    $str_bkb = "Ripple" ascii wide
    $str_bkc = "Miota" ascii wide
    $str_bkd = "Cardano" ascii wide
    $str_bke = "Lisk" ascii wide
    $str_bkf = "Stratis" ascii wide
    $str_bkg = "Waves" ascii wide
    $str_bkh = "Qtum" ascii wide
    $str_bki = "Stellar" ascii wide
    $str_bkj = "ViaCoin" ascii wide
    $str_bkk = "Electroneum" ascii wide
    $str_bkl = "Dash" ascii wide
    $str_bkm = "Doge" ascii wide
    $str_bkn = "Monero" ascii wide
    $str_bko = "Graft" ascii wide
    $str_bkp = "Zcash" ascii wide
    $str_bkq = "Ya.money" ascii wide
    $str_bkr = "Ya.disc" ascii wide
    $str_bks = "Steam" ascii wide
    $str_bkt = "vk.cc" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bjj
      or $str_bjk
      or $str_bjl
      or $str_bjm
      or $str_bjn
      or $str_bjo
      or $str_bjp
      or $str_bjq
      or $str_bjr
      or $str_bjs
      or $str_bjt
      or $str_bju
      or $str_bjv
      or $str_bjw
      or $str_bjx
      or $str_bjy
      or $str_bjz
      or $str_bka
      or $str_bkb
      or $str_bkc
      or $str_bkd
      or $str_bke
      or $str_bkf
      or $str_bkg
      or $str_bkh
      or $str_bki
      or $str_bkj
      or $str_bkk
      or $str_bkl
      or $str_bkm
      or $str_bkn
      or $str_bko
      or $str_bkp
      or $str_bkq
      or $str_bkr
      or $str_bks
      or $str_bkt
    )
}