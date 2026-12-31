# Configuration example

Start the server with the base folder as argument: `Rws /path/to/base`.
The base folder must contain:

```
base/
  config/
    server.xml        settings, TLS, JWT key file (this folder)
    db.xml            application database
    auth.xml          authentication database
    jwt.key           JWT signing key (chmod 600, >= 32 bytes) - not in version control
    ACL/acl.conf      Casbin model (only with RWS_ENABLE_CASBIN=ON)
    ACL/groups.csv    seed of the grants, imported into an empty authorization database (optional)
  apps/               one sub-folder per application with rws_app_server_config.xml
```

Relative paths in `server.xml` are resolved from `config/`. Paths in `db.xml` and `auth.xml`
are used as written, so they are relative to the working directory of the process. For SQLite,
`ConnString` is a file path (or `:memory:`); `db=<file>` is accepted too.

Create the first administrator (optional, only when the variables are set):

```sh
RWS_BOOTSTRAP_ADMIN_USER=admin RWS_BOOTSTRAP_ADMIN_PASSWORD='change-me-now' ./Rws /path/to/base
```

Generate a key and protect it:

```sh
head -c 48 /dev/urandom > config/jwt.key && chmod 600 config/jwt.key
```

Generate a test certificate (HTTPS):

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout config/certs/server.key \
  -out config/certs/server.crt -days 365 -subj "/CN=localhost"
```

Note: the grants and memberships are stored in the authentication database, so they survive a restart. The
bootstrap administrator is assigned to `rws_admin` at each start while the bootstrap variables are set. Without
Casbin no request is authorized (see README.md, section Authorization).

The seed `groups.csv` has two kinds of line: `p, subject, permission, METHOD` and `g, user, role`. The permission
of a service is `app:<application>:<Permission>`; the permission of a route added in code is its path. The seed is
imported only into an empty database. To change grants later, use `RwsAdmin`.
