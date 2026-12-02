rule Compilation_in_LNK
{
meta:
	description = "Identifies compilation artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = "vbc.exe" ascii wide nocase
	$ = "csc.exe" ascii wide nocase
condition:
	isLNK and any of them
}