# SFTP / FTP

**SFTP (Secure File Transfer Protocol)** : standard networking protocol for secure transfer of files. What makes it different than FTP is that it adds authentication and encryption to file transfer. The S stands for secure shell, as SFTP uses the SSH connection protocol. Uses port 22 by default.

**SSH (Secure Shell)** : authentication based cryptographic connection for network communications.

Username to login without having an account : `anonymous`

## Commands for ftp
- `ascii`, `binary` : set the type of the file transfer
- `get` : copy the file from the ftp to the local machine
- `mget` : copy multiple files, `mget *` copies all the files
- `ls`, `dir`, `cd`, `mkdir`... same as linux
- `put file` : copy a file from the local machine to the remote
- `mput` : copy multiple files from the local to the remote
- `open` : opens a connection with another machine
- `quit`, `close` : stops the connection and exits ftp
