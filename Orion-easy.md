![[Pasted image 20261021002139.png]]

![[Pasted image 20261021002148.png]]
let's figure out if it is a vulnerable version 

when enumerating the website endpoints, we found a http://orion.htb/admin/login, which gives the following version 5.6.16
![[Pasted image 20261021003840.png]]
About this version, found CVE-2025-32432 , 
cve is present in metasploit 
![[Pasted image 20261021114047.png]]
