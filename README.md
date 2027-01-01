# RWS server

REST server over HTTP or HTTPS. It is built on cpp-httplib for the transport and on TK4CPP for
cryptography (PBKDF2 passwords), JWT, JSON, XML and SQL access (`TK4CPP::DB`, SQLite and optional PostgreSQL).
Application plugins are shared libraries loaded at start-up.

Poco is no longer used: SQL goes through `TK4CPP::DB` and plugins are loaded through `rws::DynLib`
(a small internal wrapper, see `TODO.md` for the plan to move it into TK4CPP).

Casbin, the authorization back end, is optional and OFF by default. Without it every request
is denied (see the Authorization section below).

## Documents

| File                | Content                                                                   |
| ------------------- | ------------------------------------------------------------------------- |
| `README.md`         | This file: build, run, layout, behaviour                                  |
| `TODO.md`           | Open items, the TK4CPP design for the Poco replacements, and the roadmap   |
| `config/README.md`  | Run-time layout of the base folder and the configuration files            |
| `3rdParty/README.md`| Third-party dependencies and how to provide them                          |
| `docs/archive/REVIEW.md` | Archived review of the original code (in Italian). Superseded by `TODO.md` |

## Requirements

- CMake 3.23 or newer and a C++23 compiler (verified with GCC 13.3)
- OpenSSL 3.0 (HTTPS, and TK4CPP Crypto/JWT)
- libxml2 (TK4CPP XML)
- SQLite3 development files (TK4CPP::DB uses SOCI's SQLite3 driver)
- libpq development files, only with `RWS_ENABLE_POSTGRESQL=ON` (SOCI's PostgreSQL driver)
- Third-party sources in `3rdParty/`: cpp-httplib, TK4CPP, jwt-cpp, nlohmann-json, soci (see `3rdParty/README.md`).
  `casbin-cpp` only when Casbin is enabled.

## Build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/Server/Rws /path/to/base
```

Options:

| Option               | Default | Meaning                                                                 |
| -------------------- | ------- | ----------------------------------------------------------------------- |
| `RWS_ENABLE_TLS`     | ON      | HTTPS support (needs OpenSSL 3)                                         |
| `RWS_ENABLE_CASBIN`  | OFF     | Casbin authorization back end (needs `3rdParty/casbin-cpp`)              |
| `RWS_ENABLE_POSTGRESQL` | OFF | PostgreSQL connector through `TK4CPP::DB` (needs libpq)               |
| `RWS_BUILD_TESTS`    | OFF     | Builds `rws_selftest`                                                   |

Self-test:

```sh
cmake -S . -B build -DRWS_BUILD_TESTS=ON && cmake --build build && ./build/rws_selftest
```

Documentation (API reference from the Doxygen comments, needs `doxygen`; `dot` is optional):

```sh
doxygen Doxyfile      # HTML output in build/doxygen/html, warnings in build/doxygen/warnings.log
```

## Run

The server takes one argument, the base folder. Its layout is described in `config/README.md`.

```sh
RWS_BOOTSTRAP_ADMIN_USER=admin RWS_BOOTSTRAP_ADMIN_PASSWORD='change-me-now' ./build/Server/Rws /path/to/base
```

The bootstrap variables are optional. When both are set, the server creates the `rws_admin` role and the
user, and assigns the role. Nothing is created otherwise: there is no default account.

The JWT signing key comes from `JWT/KeyFile` in `server.xml` or, when that is absent, from the
`RWS_JWT_SECRET` environment variable. The server refuses to start without one.

## Authorization

Authorization is decided per request in a pre-routing handler:

- `OPTIONS` requests get `200` with CORS headers.
- CORS is set by `<CORS><AllowOrigin>` in `server.xml`: an absent element allows every origin (`*`, as before), a
  comma-separated list of `http://` or `https://` origins echoes the request's `Origin` when it is listed, and an
  empty element sends no CORS header. `*` cannot be combined with other origins, and an invalid value stops the
  server at start-up. The preflight allows `Authorization` and `Content-Type` explicitly, because a wildcard does
  not cover `Authorization`.
- A bearer token that does not validate gets `401`.
- A request that matches no registered route gets `404`, before any policy is checked.
- The route gives the permission to check. A service with `<Permission>users:read</Permission>` in the application
  `crm` is checked as `app:crm:users:read`. A route added with `addGet()` and the other methods is checked by its
  path (for example `/auth/v1/login`). A route without a permission is denied to everyone; the server logs a warning
  for it at start-up.
- A request that the back end denies gets `401` (anonymous, with `WWW-Authenticate: Bearer`) or `403`
  (authenticated).

The grants live in the authentication database: `auth_role_permissions` (role, permission, method) and
`auth_user_roles` (user, role). The role `*` holds the rules of anonymous requests. The server reads them at
start-up and again on `SIGHUP`. `config/ACL/groups.csv` is only a seed: it is imported when the database has no grant
at all, and ignored afterwards. The user names `*` and the role names `*` are reserved. A user's membership is read
from the database on each reload, so a role removed from a user stops working at the next reload, not when the token
expires; the roles in the token are informational.

Administration with the `RwsAdmin` executable (same base folder argument as the server):

```sh
RwsAdmin /path/to/base assign alice rws_admin
RwsAdmin /path/to/base grant rws_admin app:crm:users:write POST
RwsAdmin /path/to/base who-can app:crm:users:write POST
RwsAdmin /path/to/base revoke-tokens alice   # refuses alice's tokens issued up to now
kill -HUP <server pid>        # the server reloads the grants and the revocations; a change made without SIGHUP applies at the next start
```

Tokens carry `iat` (issue time) and a random `jti`. The issuer is `auth0` unless `<JWT><Issuer>` in `server.xml`
says otherwise, and every bearer token must carry it. `revoke-tokens` refuses the tokens of one user that were issued
up to the moment of the revocation, so the user's next login works. Tokens are dated in whole seconds: a token issued
in the same second as the revocation is refused as well. Revocation is per user, not per token.

Without Casbin (the default build) no back end is installed, so **every request except `OPTIONS` is denied**.
That includes `/auth/v1/login`, so no client can obtain a token from this build. Build with
`-DRWS_ENABLE_CASBIN=ON` to use the back end. Casbin is built from `3rdParty/casbin-cpp` (see `3rdParty/README.md`).

## Database and plugins

- `db.xml` (application database) and `auth.xml` (authentication database) use `Connector/Type` =
  `SQLite`. For SQLite, `ConnString` is a file path (or `:memory:`), or `db=<file>` in the TK4CPP form.
  PostgreSQL is available only when the server is built with `RWS_ENABLE_POSTGRESQL=ON` (needs libpq); otherwise it is refused with an error.
- Authentication passwords are stored as PBKDF2-SHA256 PHC strings produced by `TK4CPP::Crypto`.
  The legacy `salt` column is kept and written empty.
- Plugins are listed in `apps/<name>/rws_app_server_config.xml`. Each library exports `onLoad` and the service
  functions named in the file. Libraries stay loaded until the server exits.

## Behaviour notes

- Logging goes through `TK4CPP::Logging` to stdout, with one line per record, each flushed when it is written, so
  no line is lost when the process is killed. Warnings and errors carry their level (they used to go to stderr).
- The access log writes the method, the path and the status of each request. The query string is not logged, so a
  credential sent in the URL does not reach the log.
- Relative paths in `server.xml` are resolved from `config/`; paths in `db.xml` and `auth.xml` are relative
  to the working directory.
- `SIGINT` (Ctrl+C) and `SIGTERM` stop the server: the handler only records the signal, and a watcher thread calls
  `RWS::stop()` within about 100 ms. The process then exits with status 0. A signal that arrives before `main` runs
  is not handled and terminates the process with the default action.

## Verification

Checked on Ubuntu 24.04, GCC 13.3, CMake 3.28, Ninja, OpenSSL 3.0, libxml2 2.9, SQLite 3, TK4CPP 1.7.0 on branch
`feature/jwt-claims-revocation` (its `JWTHandler` writes `iat`, `jti` and a configurable `iss`), SOCI, cpp-httplib 0.73.0,
spdlog, with the dependencies outside this repository (`RWS_3RDPARTY_DIR`):

- Release build with TLS on and Casbin off: `rws_selftest` 104 of 104 checks, `rws_lifecycle` passes. Reported on
  2027-01-01. Not run: Debug, `-Werror`, Clang, Windows, a PostgreSQL build.
- Release build with Casbin on (`-DRWS_ENABLE_CASBIN=ON`, casbin-cpp 87d4660): `ctest` 3 of 3 (`rws_selftest`,
  `rws_lifecycle`, `rws_smoke`); the smoke script reports 37 passed, 0 failed. Build with `-j2`: `-j8` ran out of memory.
- `rws_selftest`: all checks pass, covering JSON, PBKDF2 passwords, JWT, the `TK4CPP::DB` authentication
  queries (create, list, role changes), `db.xml` and the filesystem layout.
- Scripted HTTP smoke test `tests/smoke/run_smoke.sh` (run by `ctest` as `rws_smoke` in the Casbin build; it skips with code 77 if `curl` or `sqlite3`/`python3` is missing): a plugin with three services, anonymous `GET` 401, `OPTIONS` 200, invalid bearer 401,
  unknown route 404, grant plus SIGHUP reload, revoke, restart persistence, `RwsAdmin` exit codes, and a server that exits on SIGTERM with status 0.
- HTTP smoke test with the example configuration: anonymous `GET` 401, `OPTIONS` 200, invalid bearer 401,
  `POST /auth/v1/login` 401 (default deny).
- HTTPS smoke test with a self-signed certificate: anonymous `GET` 401, `OPTIONS` 200, plain HTTP to the TLS port
  gets no response.
- Plugin smoke test: a shared library with `onLoad` and one service loaded through `rws::DynLib`. `onLoad` ran and
  the route was registered (401 under default deny, not 404).
- 2026-12-31 (Debug, Linux, GCC 13.3, TK4CPP `feature/section2-dynlib-jwt-logging` at 00bd6d1): plugin loading goes through
  `TK4CPP::DynLib` and the same smoke test gives the same result; log lines appear in stdout as they are written.
  `rws_selftest` 'All checks passed'.
- `RWS_ENABLE_POSTGRESQL=ON` (2026-12-31, Debug, TK4CPP `fad38e7` with `TK4CPP_DB_POSTGRESQL`, libpq 16.16, Unix Makefiles):
  the server builds and links, `RWS_BUILD_TESTS=ON` gives `rws_selftest` 29 of 29 `[ok]`, 0 failed. The selftest does
  not open a PostgreSQL connection, so the PostgreSQL path of `openConnection()` is compiled but not run here.
- 2026-12-31 (Debug, Linux, GCC 13.3, casbin-cpp shallow clone of `main`): `RWS_ENABLE_CASBIN=ON` builds and links;
  `rws_selftest` 'All checks passed' (124 checks, including the allow/deny matrix, reserved names, restart and a
  concurrent check during reloads). The default build passes the same self-test.
- Same day, HTTP smoke test with the Casbin build, one application with three services (two with permissions, one
  without) and the login service: anonymous requests to a permissioned route 401, to an unknown path 404; a member
  of a role 200 for the granted method and 403 otherwise; a route without permission 403 for everyone; a grant made
  with `RwsAdmin` applies after `SIGHUP`, and grants and memberships survive a restart. Not committed as a script.
