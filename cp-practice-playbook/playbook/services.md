# Critical services: secure them without breaking them

For each critical service of the README, in this order:

1. **Prove that it works** and note the command.
2. Find **all** its settings files, including included ones, and ask the service for the effective values.
3. Change one group of settings, run the service's own syntax check, reload, test again as in 1.
4. Look at the folder it serves, the account it runs as, its users, and who can reach it.

Same questions everywhere: Does it run as root without need? Can people get in without a password, or with a default one?
Does it talk without encryption where it could encrypt? Does it show its version or folder lists? Who can write to its
files? Does it write logs? Is it reachable from more places than needed? Is there a planted module, plugin, script or user?

## SSH (`/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/`)
- Works: `ssh NAME@localhost` for an authorized user. Effective values: `sshd -T`; with `Match` blocks `sshd -T -C user=NAME`.
- Look at: `PermitRootLogin`, `PermitEmptyPasswords`, `PasswordAuthentication` (the README decides), `X11Forwarding`, `AllowUsers`/`DenyUsers`,
  `AuthorizedKeysFile`, `AuthorizedKeysCommand`, `MaxAuthTries`, `LogLevel`, `UsePAM`, weak `Ciphers`/`MACs`, key files that others can read.
- Check: `sshd -t`, then **reload** and test a new login while the old session stays open.

## Apache (`/etc/apache2`)
- Works: `curl -sI http://localhost/` and each site (`apache2ctl -S`). Syntax: `apache2ctl -t`.
- Look at: `ServerTokens`, `ServerSignature`, `TraceEnable`, `Options Indexes`, `AllowOverride`, `Require all granted` on `/`, status and info pages,
  TLS versions, `.htaccess` files, users in `envvars`, planted modules (`apache2ctl -M`), CGI folders, PHP files that run commands.

## Nginx (`/etc/nginx`)
- Works: `curl`. Everything that is really loaded: `nginx -T`. Syntax: `nginx -t`.
- Look at: `server_tokens`, `autoindex`, `user`, `ssl_protocols`, `location` with `alias` without the closing `/`, `root` that is too high, access to hidden files (`.git`, `.env`).

## PHP
- Which `php.ini` counts: web server `/etc/php/*/{apache2,fpm}/`, not `cli`. Look at `expose_php`, `display_errors`, `allow_url_include`,
  `allow_url_fopen`, `disable_functions`, `file_uploads`, `session.cookie_httponly`, `open_basedir`, `auto_prepend_file`. Restart PHP-FPM or Apache.

## MySQL / MariaDB
- Works: the web application, or `mysql -e 'select 1'`. Look at: users without a password or with `%` as host
  (`select user,host,plugin from mysql.user`), the `test` database, too many rights (`show grants for ...`), `bind-address`, `skip-grant-tables`,
  `local_infile`, `secure_file_priv`, `general_log`, passwords in files that others can read. Change an application's password in both places.

## PostgreSQL
- Works: `su postgres -c 'psql -c "select 1"'`. Look at `pg_hba.conf` (`trust`, `0.0.0.0/0`), `listen_addresses`, `ssl`, `password_encryption`, logging,
  superusers (`\du`), roles without a password.

## Samba (`/etc/samba/smb.conf`)
- Works: `smbclient -L localhost -U NAME`. Effective: `testparm -s`. Look at: guest access, `map to guest`, SMB1 (`server min protocol`), signing and
  encryption, `writable`, `create mask`, `admin users`, `force user`, shares the README does not name, Samba users (`pdbedit -L`), mode of the shared folder.

## FTP (vsftpd, proftpd, pure-ftpd)
- Works: a login as an authorized user, and a transfer. Look at: anonymous login and upload, `chroot`, TLS, the user list, umask, banner, logging, passive ports in the firewall.

## DNS (bind9, Windows DNS)
- Works: `dig @localhost NAME`. Syntax: `named-checkconf`, `named-checkzone`. Look at: `allow-transfer`, `allow-recursion`, `version`, dynamic updates, wrong records.

## Mail (postfix, dovecot), NFS, CUPS, Docker
- Postfix: open relay (`mynetworks`, `smtpd_recipient_restrictions`), TLS, `disable_vrfy_command`, version in the banner. Dovecot: `disable_plaintext_auth`, `ssl`.
- NFS: `/etc/exports` (`no_root_squash`, `*`, `rw`). CUPS: remote administration. Docker: who is in the group, the API on a TCP port, privileged containers.

## Web applications (WordPress, Nextcloud, phpMyAdmin, a shop)
- Admin users of the application itself, default passwords, debug mode (`WP_DEBUG`), file editing, installer or setup pages left over, plugins and
  themes nobody asked for, write rights of the web server on its own code, configuration files that others can read, automatic updates.

## IIS
- Works: `Invoke-WebRequest http://localhost -UseBasicParsing`. Look at: folder listing, detailed errors, logging, application pool account, anonymous
  account, HTTPS and old TLS, handlers and modules nobody needs, `web.config` (passwords, `debug="true"`), WebDAV, FTP sites, request filtering.

## Active Directory and Windows Server roles
- Works: `dcdiag /q`, `nltest /dsgetdc:DOMAIN`, a domain login. Look at: members of the powerful groups, delegation, pre-authentication off, old computer
  accounts, password policy in the **Default Domain Policy** (not the local one), fine-grained policies, GPOs that weaken settings and who may edit them,
  LDAP signing, SMB signing, SYSVOL scripts, DNS zone transfers, `krbtgt` age, reversible encryption. Never remove a role to "fix" it.
- File server: share **and** folder rights. DHCP, print server, WSUS: only what the README names.

## Remote Desktop
- Only if the README wants it. Then: Network Level Authentication, encryption, only named users, no saved passwords, a time limit for idle sessions.

## Browsers (when the README names one)
- It must exist, start, be current and be the default. Look at: safe browsing, pop-ups, tracking, HTTPS-only, saved passwords, extensions, home page,
  certificates, update settings. A setting changed in the wrong profile does not count: use the profile of the README's main user.
