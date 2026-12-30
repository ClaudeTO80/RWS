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
    ACL/groups.csv    Casbin policies (only with RWS_ENABLE_CASBIN=ON)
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

Note: with Casbin enabled, the group memberships created by the bootstrap are kept in memory. They are
recreated at each start only when the bootstrap variables are set. Without Casbin no request is authorized
(see README.md, section Authorization).
