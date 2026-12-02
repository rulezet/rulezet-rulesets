rule XProtect_MACOS_61ee022 {
  meta:
    description = "MACOS.61ee022"

  strings:
    $s1  = "https://api.kraken.com/0/public/OHLC?pair="
    $s2  = "https://api.huobi.pro/market/history/kline?period="
    $s3  = "https://api.binance.com/api/v3/klines?interval="
    $s4  = "https://api.kraken.com/0/public/Ticker?pair="
    $s5  = "https://api.huobi.pro/market/detail?symbol="
    $s6  = "https://api.binance.com/api/v3/ticker/24hr?symbol="
    $s7  = "/Volumes/Work/Work/Coding/"
    $s8  = "Email is invalidate."
    $s9  = "Password is incorrect."
    $s10 = "Please input confirm password."
    $s11 = "Please input password."
    $s12 = "Successfully created a new account."
    $s13 = "This account already exists."
    $s14 = "Password is wrong."
    $s15 = "User does not exist!"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and all of them
}