rule webshell_asp_by_string_ren: WEBSHELL PROD {
  meta:
    description = "Known ASP Webshells which contain unique strings, lousy rule for low hanging fruits. Most are catched by other rules in here but maybe these catch different versions."
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/13"
    hash        = "f72252b13d7ded46f0a206f63a1c19a66449f216"

  strings:
        $asp_string1  = "tseuqer lave" wide ascii
    $asp_string2  = ":eval request(" wide ascii
    $asp_string3  = ":eval request(" wide ascii
    $asp_string4  = "SItEuRl=\"http://www.zjjv.com\"" wide ascii
    $asp_string5  = "ServerVariables(\"HTTP_HOST\"),\"gov.cn\"" wide ascii
            $asp_string6  = /e\+.-v\+.-a\+.-l/ wide ascii
    $asp_string7  = "r+x-e+x-q+x-u" wide ascii
    $asp_string8  = "add6bb58e139be10" fullword wide ascii
    $asp_string9  = "WebAdmin2Y.x.y(\"" wide ascii
    $asp_string10 = "<%if (Request.Files.Count!=0) { Request.Files[0].SaveAs(Server.MapPath(Request[" wide ascii
    $asp_string11 = "<% If Request.Files.Count <> 0 Then Request.Files(0).SaveAs(Server.MapPath(Request(" wide ascii
        $asp_string12 = "UmVxdWVzdC5JdGVtWyJ" wide ascii

        $asp_string13 = "UAdgBhAGwAKA" wide ascii
    $asp_string14 = "lAHYAYQBsACgA" wide ascii
    $asp_string15 = "ZQB2AGEAbAAoA" wide ascii
        $asp_string16 = "IAZQBxAHUAZQBzAHQAKA" wide ascii
    $asp_string17 = "yAGUAcQB1AGUAcwB0ACgA" wide ascii
    $asp_string18 = "cgBlAHEAdQBlAHMAdAAoA" wide ascii

    $asp_string19 = "\"ev\"&\"al" wide ascii
    $asp_string20 = "\"Sc\"&\"ri\"&\"p" wide ascii
    $asp_string21 = "C\"&\"ont\"&\"" wide ascii
    $asp_string22 = "\"vb\"&\"sc" wide ascii
    $asp_string23 = "\"A\"&\"do\"&\"d" wide ascii
    $asp_string24 = "St\"&\"re\"&\"am\"" wide ascii
    $asp_string25 = "*/eval(" wide ascii
    $asp_string26 = "\"e\"&\"v\"&\"a\"&\"l" nocase
    $asp_string27 = "<%eval\"\"&(\"" nocase wide ascii
    $asp_string28 = "6877656D2B736972786677752B237E232C2A" wide ascii
    $asp_string29 = "ws\"&\"cript.shell" wide ascii
    $asp_string30 = "SerVer.CreAtEoBjECT(\"ADODB.Stream\")" wide ascii
    $asp_string31 = "ASPShell - web based shell" wide ascii
    $asp_string32 = "<++ CmdAsp.asp ++>" wide ascii
    $asp_string33 = "\"scr\"&\"ipt\"" wide ascii
    $asp_string34 = "Regex regImg = new Regex(\"[a-z|A-Z]{1}:\\\\\\\\[a-z|A-Z| |0-9|\\u4e00-\\u9fa5|\\\\~|\\\\\\\\|_|{|}|\\\\.]*\");" wide ascii
    $asp_string35 = "\"she\"&\"ll." wide ascii
    $asp_string36 = "LH\"&\"TTP" wide ascii
    $asp_string37 = "<title>Web Sniffer</title>" wide ascii
    $asp_string38 = "<title>WebSniff" wide ascii
    $asp_string39 = "cript\"&\"ing" wide ascii
    $asp_string40 = "tcejbOmetsySeliF.gnitpircS" wide ascii
    $asp_string41 = "tcejbOetaerC.revreS" wide ascii
    $asp_string42 = "This file is part of A Black Path Toward The Sun (\"ABPTTS\")" wide ascii
    $asp_string43 = "if ((Request.Headers[headerNameKey] != null) && (Request.Headers[headerNameKey].Trim() == headerValueKey.Trim()))" wide ascii
    $asp_string44 = "if (request.getHeader(headerNameKey).toString().trim().equals(headerValueKey.trim()))" wide ascii
    $asp_string45 = "Response.Write(Server.HtmlEncode(ExcutemeuCmd(txtArg.Text)));" wide ascii
    $asp_string46 = "\"c\" + \"m\" + \"d\"" wide ascii
    $asp_string47 = "\".\"+\"e\"+\"x\"+\"e\"" wide ascii
    $asp_string48 = "<title>ASPXSpy" wide ascii
    $asp_string49 = ".CreateInstance(\"SharPy\");" wide ascii

  condition:
    filesize < 200KB and
    capa_asp and
    any of ($asp_string*)
}