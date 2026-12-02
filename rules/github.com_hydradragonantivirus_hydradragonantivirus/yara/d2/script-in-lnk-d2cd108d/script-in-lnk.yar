rule Script_in_LNK
{
meta:
	description = "Identifies scripting artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = "javascript" ascii wide nocase
	$ = "jscript" ascii wide nocase
	$ = "vbscript" ascii wide nocase
	$ = "wscript" ascii wide nocase
	$ = "cscript" ascii wide nocase
	$ = ".js" ascii wide nocase
	$ = ".vb" ascii wide nocase 	$ = ".wsc" ascii wide nocase
	$ = ".wsh" ascii wide nocase
	$ = ".wsf" ascii wide nocase
	$ = ".sct" ascii wide nocase
	$ = ".cmd" ascii wide nocase
	$ = ".hta" ascii wide nocase
	$ = ".bat" ascii wide nocase
	$ = "ActiveXObject" ascii wide nocase
	$ = "eval" ascii wide nocase
condition:
	isLNK and any of them
}