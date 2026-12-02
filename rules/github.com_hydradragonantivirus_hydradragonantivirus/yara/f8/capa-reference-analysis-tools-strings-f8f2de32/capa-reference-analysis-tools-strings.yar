rule capa_reference_analysis_tools_strings: CAPA B0013_001 {
  meta:
    description  = "reference analysis tools strings (converted from capa rule)"
    namespace    = "anti-analysis"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "file"
    mbc          = "Discovery::Analysis Tool Discovery::Process Detection [B0013.001]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiAnalysis/process.cpp"
    hash         = "al-khaser_x86.exe_"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/reference-analysis-tools-strings.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_aaz = /ollydbg.exe/ nocase ascii wide
    $re_aba = /ProcessHacker.exe/ nocase ascii wide
    $re_abb = /tcpview.exe/ nocase ascii wide
    $re_abc = /autoruns.exe/ nocase ascii wide
    $re_abd = /autorunsc.exe/ nocase ascii wide
    $re_abe = /filemon.exe/ nocase ascii wide
    $re_abf = /procmon.exe/ nocase ascii wide
    $re_abg = /regmon.exe/ nocase ascii wide
    $re_abh = /procexp.exe/ nocase ascii wide
    $re_abi = /idaq.exe/ nocase ascii wide
    $re_abj = /idaq64.exe/ nocase ascii wide
    $re_abk = /ImmunityDebugger.exe/ nocase ascii wide
    $re_abl = /Wireshark.exe/ nocase ascii wide
    $re_abm = /dumpcap.exe/ nocase ascii wide
    $re_abn = /HookExplorer.exe/ nocase ascii wide
    $re_abo = /ImportREC.exe/ nocase ascii wide
    $re_abp = /PETools.exe/ nocase ascii wide
    $re_abq = /LordPE.exe/ nocase ascii wide
    $re_abr = /SysInspector.exe/ nocase ascii wide
    $re_abs = /proc_analyzer.exe/ nocase ascii wide
    $re_abt = /sysAnalyzer.exe/ nocase ascii wide
    $re_abu = /sniff_hit.exe/ nocase ascii wide
    $re_abv = /windbg.exe/ nocase ascii wide
    $re_abw = /joeboxcontrol.exe/ nocase ascii wide
    $re_abx = /joeboxserver.exe/ nocase ascii wide
    $re_aby = /ResourceHacker.exe/ nocase ascii wide
    $re_abz = /x32dbg.exe/ nocase ascii wide
    $re_aca = /x64dbg.exe/ nocase ascii wide
    $re_acb = /Fiddler.exe/ nocase ascii wide
    $re_acc = /httpdebugger.exe/ nocase ascii wide
    $re_acd = /fakenet.exe/ nocase ascii wide
    $re_ace = /netmon.exe/ nocase ascii wide
    $re_acf = /WPE PRO.exe/ nocase ascii wide
    $re_acg = /decompile.exe/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $re_aaz
      or $re_aba
      or $re_abb
      or $re_abc
      or $re_abd
      or $re_abe
      or $re_abf
      or $re_abg
      or $re_abh
      or $re_abi
      or $re_abj
      or $re_abk
      or $re_abl
      or $re_abm
      or $re_abn
      or $re_abo
      or $re_abp
      or $re_abq
      or $re_abr
      or $re_abs
      or $re_abt
      or $re_abu
      or $re_abv
      or $re_abw
      or $re_abx
      or $re_aby
      or $re_abz
      or $re_aca
      or $re_acb
      or $re_acc
      or $re_acd
      or $re_ace
      or $re_acf
      or $re_acg
    )
}