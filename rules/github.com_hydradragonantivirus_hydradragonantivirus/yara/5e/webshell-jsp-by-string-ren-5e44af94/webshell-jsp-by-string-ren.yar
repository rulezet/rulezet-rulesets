rule webshell_jsp_by_string_ren: WEBSHELL PROD {
  meta:
    description = "JSP Webshells which contain unique strings, lousy rule for low hanging fruits. Most are catched by other rules in here but maybe these catch different versions."
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/09"
    hash        = "e9060aa2caf96be49e3b6f490d08b8a996c4b084"
    hash        = "4c2464503237beba54f66f4a099e7e75028707aa"
    hash        = "06b42d4707e7326aff402ecbb585884863c6351a"

  strings:
    $jstring1  = "<title>Boot Shell</title>" wide ascii
    $jstring2  = "String oraPWD=\"" wide ascii
    $jstring3  = "Owned by Chinese Hackers!" wide ascii
    $jstring4  = "AntSword JSP" wide ascii
    $jstring5  = "JSP Webshell</" wide ascii
    $jstring6  = "motoME722remind2012" wide ascii
    $jstring7  = "EC(getFromBase64(toStringHex(request.getParameter(\"password" wide ascii
    $jstring8  = "http://jmmm.com/web/index.jsp" wide ascii
    $jstring9  = "list.jsp = Directory & File View" wide ascii
    $jstring10 = "jdbcRowSet.setDataSourceName(request.getParameter(" wide ascii
    $jstring11 = "Mr.Un1k0d3r RingZer0 Team" wide ascii
    $jstring12 = "MiniWebCmdShell" fullword wide ascii
    $jstring13 = "pwnshell.jsp" fullword wide ascii
    $jstring14 = "session set &lt;key&gt; &lt;value&gt; [class]<br>" wide ascii
    $jstring15 = "Runtime.getRuntime().exec(request.getParameter(" nocase wide ascii
    $jstring16 = "GIF98a<%@page" wide ascii

  condition:
    filesize < 100KB and
    capa_jsp_safe and
    not capa_bin_files and
    any of ($jstring*)
}