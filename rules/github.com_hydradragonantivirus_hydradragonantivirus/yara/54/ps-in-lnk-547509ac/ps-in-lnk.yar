rule PS_in_LNK
{
meta:
	description = "Identifies PowerShell artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = ".ps1" ascii wide nocase
	$ = "powershell" ascii wide nocase
	$ = "invoke" ascii wide nocase
	$ = "[Convert]" ascii wide nocase
	$ = "FromBase" ascii wide nocase
	$ = "-exec" ascii wide nocase
	$ = "-nop" ascii wide nocase
	$ = "-noni" ascii wide nocase
	$ = "-w hidden" ascii wide nocase
	$ = "-enc" ascii wide nocase
	$ = "-decode" ascii wide nocase
	$ = "bypass" ascii wide nocase
condition:
	isLNK and any of them
}