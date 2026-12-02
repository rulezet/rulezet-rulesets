rule Flash_in_LNK
{
meta:
	description = "Identifies Adobe Flash artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = ".swf" ascii wide nocase
	$ = ".fws" ascii wide nocase
condition:
	isLNK and any of them
}