# Writeups

HackTheBox machine writeups and technique notes.

Each writeup covers: enumeration, exploitation path, privilege escalation (where applicable), and key takeaways.

---

## HackTheBox — Machines

### Easy
| Machine | OS | Key Techniques |
|---------|-----|----------------|
| [Lame](Lame-easy.md) | Linux | Samba CVE-2007-2447, command injection |
| [Nibbles](Nibbles-easy.md) | Linux | Web enum, sudo misconfiguration |
| [Nexus](Nexus-easy.md) | Linux | — |
| [Orion](Orion-easy.md) | Linux | — |
| [Reactor](Reactor-easy.md) | Linux | — |
| [Touch](Touch-easy.md) | Linux | — |

### Medium
| Machine | OS | Key Techniques |
|---------|-----|----------------|
| [DutyBound](DutyBound-medium.md) | Linux | — |
| [Layover](Layover-medium.md) | Linux | — |
| [Magic](Magic-medium.md) | Linux | — |
| [Principal](Principal-medium.md) | Linux | — |
| [Stream](Stream-medium.md) | Linux | — |
| [Unclaimed](Unclaimed-medium.md) | Linux | — |

### Hard
| Machine | OS | Key Techniques |
|---------|-----|----------------|
| [Takeoff](Takeoff-hard.md) | Linux | — |

### Insane
| Machine | OS | Key Techniques |
|---------|-----|----------------|
| [Autopilot](Autopilot-insane.md) | Linux | — |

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
