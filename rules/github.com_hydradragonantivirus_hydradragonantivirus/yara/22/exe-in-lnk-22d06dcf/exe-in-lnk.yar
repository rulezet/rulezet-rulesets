rule EXE_in_LNK
{
meta:
	description = "Identifies executable artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = ".exe" ascii wide nocase
	$ = ".dll" ascii wide nocase
	$ = ".scr" ascii wide nocase
	$ = ".pif" ascii wide nocase
	$ = "This program" ascii wide nocase
	$ = "TVqQAA" ascii wide nocase condition:
	isLNK and any of them
}