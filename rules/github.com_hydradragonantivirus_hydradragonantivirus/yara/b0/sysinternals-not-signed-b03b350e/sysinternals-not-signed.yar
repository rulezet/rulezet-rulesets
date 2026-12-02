rule sysinternals_not_signed
{
strings:
       $sysinternals = "sysinternals" wide nocase
       $url = "technet.microsoft.com" wide 
       $castuff = "Microsoft Code Signing PCA" wide

condition:
       IsPeFile and $sysinternals and ( not $castuff and not $url)
}