# Writeups

HackTheBox machine writeups and technique notes.

Each writeup covers: enumeration, exploitation path, privilege escalation (where applicable), and key takeaways.

---

## HackTheBox — Machines

### Easy
| Machine | OS | Key Techniques |
|---------|-----|----------------|
| [Lame](Lame-easy.md) | Linux | Samba CVE-2007-2447, username map script command injection |
| [Nibbles](Nibbles-easy.md) | Linux | CVE-2015-6967 file upload RCE, sudo misconfiguration |
| [Nexus](Nexus-easy.md) | Linux | Gitea repo enum, CVE-2026-38526 file upload RCE, Python `os.path.join()` traversal via raw git objects |
| [Orion](Orion-easy.md) | Linux | CVE-2025-32432, Metasploit |
| [Reactor](Reactor-easy.md) | Linux | CVE-2025-66478 Next.js RCE, SQLite loot, MD5 cracking, Node.js `--inspect` hijack |
| [Touch](Touch-easy.md) | Windows | RDP, kiosk escape, MySQL UDF privilege escalation to SYSTEM |

### Medium
| Machine | OS | Key Techniques |
|---------|-----|----------------|
| [DutyBound](DutyBound-medium.md) | Linux | IATA BCBP parser RE, error-based SQLi → PostgreSQL `COPY TO PROGRAM` RCE, X11 keystroke injection, `eval` injection via root systemd CSV processor |
| [Layover](Layover-medium.md) | Windows | RDP, Craft CMS `.env` leak, symmetric key decryption (CRAFT_SECURITY_KEY), credential reuse |
| [Magic](Magic-medium.md) | Linux | SQLi auth bypass, file upload extension bypass, PHP webshell |
| [Principal](Principal-medium.md) | Linux | CVE-2026-29000 pac4j JWT forgery, exposed JWKS public key abuse |
| [Stream](Stream-medium.md) | Linux | Spring Boot Actuator heapdump leak, XXE via lxml, Kafka/ClickHouse pivot, `/proc` race condition for root |
| [Unclaimed](Unclaimed-medium.md) | Windows | MSSQL SQLi via AI chatbot override, server impersonation attack, `xp_cmdshell` |

### Hard
| Machine | OS | Key Techniques |
|---------|-----|----------------|
| [Takeoff](Takeoff-hard.md) | Linux | Go Echo SSTI, arbitrary file read via `.File`, HMAC key recovery, QR code forgery, n8n Execute Command RCE, SUID Bash privesc |

### Insane
| Machine | OS | Key Techniques |
|---------|-----|----------------|
| [Autopilot](Autopilot-insane.md) | Linux + Windows AD | WebDAV PHP webshell, FastCGI UNIX socket pivot, MySQL credential extraction, grommunio admin-api abuse, Postfix hijack → root, AD lateral movement → Domain Admin |

---

## Learning Process Notes

Technique deep-dives written while solving machines — focused on understanding the *why*, not just the *how*.

| Topic | Note |
|-------|------|
| FTP / SFTP | [ftp-sftp.md](learning-process/ftp-sftp.md) |
| Git object path traversal | [git-object-path-traversal.md](learning-process/git-object-path-traversal.md) |
| Go text template SSTI | [go-text-template-ssti.md](learning-process/go-text-template-ssti.md) |
| Length-prefixed format injection | [length-prefixed-format-injection.md](learning-process/length-prefixed-format-injection.md) |
| MySQL UDF privilege escalation | [mysql-udf-privesc.md](learning-process/mysql-udf-privesc.md) |
| n8n privilege escalation | [n8n-privilege-escalation.md](learning-process/n8n-privilege-escalation.md) |
| Redis | [redis.md](learning-process/redis.md) |
| SSH CA abuse | [ssh-ca-abuse.md](learning-process/ssh-ca-abuse.md) |
| SUID privilege escalation | [SUID-priv-escalation.md](learning-process/SUID-priv-escalation.md) |
