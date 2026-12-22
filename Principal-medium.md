# Principal (HTB) — Medium

## 1. Enumeration

`nmap` shows two interesting services:

- **22** — OpenSSH
- **8080** — HTTP web application

The web app's responses are **Powered by `pac4j-jwt/6.0.3`** — worth noting,
since pac4j is a Java security library that handles authentication, and the
version is pinned to something old enough to be interesting.

Digging through the frontend source, I find `/static/app/app.js`. It leaks a
lot of internal detail, including an endpoint that serves a **JWKS** (JSON Web
Key Set) with a public RSA key:

```json
{"keys":[{"kty":"RSA","e":"AQAB","kid":"enc-key-1","n":"lTh54vtBS1NAWrxAFU1NEZdrVxPeSMhHZ5NpZX-WtBsdWtJRaeeG61iNgYsFUXE9j2MAqmekpnyapD6A9dfSANhSgCF60uAZhnpIkFQVKEZday6ZIxoHpuP9zh2c3a7JrknrTbCPKzX39T6IK8pydccUvRl9zT4E_i6gtoVCUKixFVHnCvBpWJtmn4h3PCPCIOXtbZHAP3Nw7ncbXXNsrO3zmWXl-GQPuXu5-Uoi6mBQbmm0Z0SC07MCEZdFwoqQFC1E6OMN2G-KRwmuf661-uP9kPSXW8l4FutRpk6-LZW5C7gwihAiWyhZLQpjReRuhnUvLbG7I_m2PV0bWWy-Fw"}]}
```

## 2. Foothold

### 2.1 The pac4j JWT vulnerability

The version string points to **[CVE-2026-29000](https://github.com/advisories/GHSA-pm7g-w2cf-q238)**.

The core issue: pac4j builds a session token as an **outer JWT** whose payload
contains a serialized **inner JWT** describing the authenticated user. The
backend verifies the *outer* token (the one it issued), but it does **not**
re-validate the signature of the *inner* user profile token. Because the public
key is exposed via the JWKS endpoint, we can craft a session that the server
trusts while fully controlling the identity claims inside it — including
granting ourselves the `admin` role.

### 2.2 Forging the admin token

Using the exposed public key, I craft a malicious session token carrying admin
claims.

![[Pasted image 20261019171533.png]]

Then I inject it into the frontend from the browser console:

```js
const token = 'TOKEN';
sessionStorage.setItem('auth_token', token);
window.location.href = '/dashboard';
```

This works because the frontend simply reads whatever token is stored in
`sessionStorage` and trusts it — and since the backend never validates the
inner JWT's signature, the forged admin token is accepted.

![[Pasted image 20261019171723.png]]
![[Pasted image 20261019172004.png]]

The admin dashboard leaks deployment credentials:

```
svc-deploy : D3pl0y_$$H_Now42!
```

### 2.3 SSH as svc-deploy

We SSH in with those credentials and grab `user.txt`:

```bash
ssh svc-deploy@<target>
# password: D3pl0y_$$H_Now42!
cat user.txt
```

## 3. Privilege Escalation

The path from `svc-deploy` to `root` abuses an **SSH Certificate Authority
private key** that our user can read through group permissions. Because `sshd`
is configured to trust certificates signed by this CA, we can issue ourselves a
certificate that identifies us as `root` and log in — no password, no root
file ever modified.

### 3.1 Enumerating group membership

The first thing to establish after landing a shell is *who we are* — our UID,
GID, and every group we belong to. Group membership is one of the most
overlooked privesc vectors: a group can grant read/write access to files that
`svc-deploy` wouldn't otherwise be able to touch.

```bash
id
```

Besides the primary group, `svc-deploy` is a member of a second group:
**`deployers`**.

![[Pasted image 20261019172606.png]]

That's the lead. Now the question becomes: *what does the `deployers` group
give us access to that a normal user wouldn't have?*

### 3.2 Finding what deployers can read

We search the filesystem for anything owned by the `deployers` group. The
owning group plus the group-permission bits decide what membership actually
buys us.

```bash
# directories owned by the deployers group
find / -group deployers -type d 2>/dev/null
```

This points to an SSH-related directory under `/opt` that `deployers` has
**read** access to.

![[Pasted image 20261019172745.png]]

### 3.3 Reading the CA private key

Inside that directory sits a file named **`ca`** — and thanks to our group
membership, we can read it. Inspecting it shows it's an **OpenSSH private
key**: specifically the private half of an SSH Certificate Authority.

![[Pasted image 20261019180305.png]]

Why this matters: an SSH CA is a single keypair used to *sign* user (or host)
public keys. Instead of the server keeping a list of every authorized public
key in `authorized_keys`, it's configured to trust **any key that carries a
valid certificate signed by the CA**. Whoever holds the CA **private** key can
mint certificates for *any username they like* — including `root`. Leaking a CA
private key is therefore catastrophic: it's the master key to every account the
CA is trusted for.

### 3.4 Confirming sshd trusts this CA

A private key alone isn't enough — we need to confirm the SSH daemon is
actually configured to trust certificates signed by it. We inspect the sshd
configuration.

```bash
cat /etc/ssh/sshd_config
```

![[Pasted image 20261019180625.png]]

The main config pulls in drop-in files with an include directive:

```
Include /etc/ssh/sshd_config.d/*.conf
```

Reading those drop-in `.conf` files reveals the key directive —
**`TrustedUserCAKeys`** — which tells `sshd` the path to the CA *public* key
whose signatures it will accept for user authentication:

![[Pasted image 20261019180704.png]]

```
TrustedUserCAKeys /opt/principal/ssh/ca.pub
```

This is the confirmation we needed. `sshd` will accept **any** user certificate
signed by the CA whose public key is `ca.pub` — and we hold the matching
**private** key (`ca`). So we can forge a certificate for `root`.

### 3.5 Forging a root certificate and logging in

The exploitation chain, run from `/home/svc-deploy`:

```bash
# 1. Generate a fresh SSH keypair for ourselves (no passphrase)
ssh-keygen -f mykey -N ""

# 2. Copy the CA private key somewhere we control, with strict perms
#    (ssh-keygen refuses to use an overly-permissive key file)
cat /opt/principal/ssh/ca > ca_key
chmod 600 ca_key

# 3. Sign our PUBLIC key with the CA, issuing a certificate that:
#      -I "root"   -> certificate identity (a label, shown in logs)
#      -n root     -> principal: the username(s) the cert is valid for
#      -V +1h      -> validity window of 1 hour
ssh-keygen -s ca_key -I "root" -n root -V +1h mykey.pub

# 4. Authenticate with our private key; ssh automatically presents the
#    certificate (mykey-cert.pub) that now sits alongside it
ssh -i mykey root@localhost
```

Breaking down the critical step (#3):

- `-s ca_key` — sign using the CA **private** key we exfiltrated.
- `mykey.pub` — the subject being certified: *our* freshly generated public key.
- `-n root` — the **principal**. This is what makes the cert valid for the
  `root` account specifically. SSH matches the principals listed in the
  certificate against the username being logged into.
- `-I "root"` — just an identifier string recorded in logs; it doesn't grant
  anything by itself.
- `-V +1h` — bounds the validity period so the cert isn't valid forever.

The command produces `mykey-cert.pub` next to `mykey`. When we run `ssh -i
mykey`, the client automatically offers that certificate.

Since `sshd` trusts certificates signed by this CA (via `TrustedUserCAKeys`),
our forged certificate is accepted as valid proof of identity for the `root`
user — **without needing root's password or any entry in root's
`authorized_keys`**. We get a root shell:

```bash
cat /root/root.txt
```

### 3.6 Why this worked — the takeaway

The box chained two separate trust failures:

1. **Foothold:** the backend trusted an unverified inner JWT, letting us forge
   an admin session.
2. **Root:** an SSH CA private key was readable by a non-privileged group
   (`deployers`), and `sshd` was configured to trust that CA for user
   authentication. Reading a signing key is equivalent to holding the authority
   to impersonate *anyone* — the file permissions on `ca` should have been
   restricted to `root` only.

The general lesson: **a certificate-signing key must be guarded as strictly as
root itself.** Any user who can read it can mint credentials for every identity
the CA is trusted for.
