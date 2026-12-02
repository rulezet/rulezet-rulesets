rule fastposloader: posmalware{

meta:
	author = "Nikolaos Pantazopoulos"
	date = "20/11/2016"
	description = "FastPos malware"

strings:

	$string1 = "keylogaaa9logbbb7"
	$string2 = "\\_hookRecvSrvc\\Release\\_hookRecvSrvc.pdb"
	$string3 = "\\_hookProc\\Release\\_hookProc.pdb"
	$string4 = "statuslog&log=procinstalled"
	$string5 = "\\_hookKlg\\Release\\_hookKlg.pdb"
	$string6 = "CLAXCSSPLS"
	$string7 = "statuslog&log=kbinjected"
	$string8 = "\\_hookLoader\\Release\\_hookLoader.pdb"
 	$string9 = "\\\\.\\mailslot\\trackslot"
condition:
	all of($string*) and IsPeFile
}