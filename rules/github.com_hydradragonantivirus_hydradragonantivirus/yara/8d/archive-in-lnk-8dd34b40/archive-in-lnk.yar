rule Archive_in_LNK
{
meta:
	description = "Identifies archive (compressed) files in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = ".7z" ascii wide nocase
	$ = ".zip" ascii wide nocase
	$ = ".cab" ascii wide nocase
	$ = ".iso" ascii wide nocase
	$ = ".rar" ascii wide nocase
	$ = ".bz2" ascii wide nocase
	$ = ".tar" ascii wide nocase
	$ = ".lzh" ascii wide nocase
	$ = ".dat" ascii wide nocase
	$ = "WinRAR\\Rar.exe" ascii wide nocase
	$ = "expand" ascii wide nocase
	$ = "makecab" ascii wide nocase
	$ = "UEsDBA" ascii wide nocase 	$ = "TVNDRg" ascii wide nocase condition:
	isLNK and any of them
}