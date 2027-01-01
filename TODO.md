# TODO

Status of the Poco removal and the plan for the remaining work. Section 2 describes the TK4CPP side of
the replacement; the rest is RWS work.

## 1. Done in this revision

- [x] Poco::Data removed: SQL uses `TK4CPP::DB` (SOCI, SQLite3) with named parameters (`:name`).
      Code: `Sdk/src/AuthDB.cpp`, `Sdk/src/DbHandler.cpp`, `openConnection()` in `DbHandler.h`.
- [x] Poco::SharedLibrary removed: plugins are loaded by `rws::DynLib` (`Sdk/src/DynLib.cpp`).
- [x] Poco::JSON leftover in a comment removed. No `Poco` include or link remains in the sources or CMake.
- [x] Casbin optional: `RWS_ENABLE_CASBIN` (default OFF). The server starts and denies requests without it.
- [x] `RWS_ENABLE_POSTGRESQL` removed in the Poco-removal revision, and added back (OFF by default) once `TK4CPP::DB`
      had the PostgreSQL driver (see 2.1).
- [x] Authentication back end errors are reported (for example an unreachable database) instead of aborting.
- [x] Self-test ported and extended to the listing and role-removal paths.

## 2. Design: TK4CPP replacements

### 2.1 `TK4CPP::DB` (used by RWS)

Already in TK4CPP: connections, named parameters, transactions (`Transaction` guard and `transaction()`),
`ResultSet`, `Result<T>` errors. RWS uses `connect`, `IConnection::query` and `execute`.

Gaps to close in TK4CPP:

- [x] PostgreSQL backend as an option: `TK4CPP_DB_POSTGRESQL` (default OFF, needs libpq) and the `RWS_ENABLE_POSTGRESQL`
  switch in RWS. `openConnection()` accepts `PostgreSQL` again. Tested in TK4CPP with a local PostgreSQL 16;
  not yet built as part of RWS.
- Connection pooling is not needed yet. `IConnection` is not thread-safe, and RWS serialises access with a mutex.
  If request throughput becomes a problem, a small pool in TK4CPP would replace the single shared connection.

### 2.2 `TK4CPP::DynLib` (new module, used by RWS through `rws::DynLib`)

- [x] Done: `TK4CPP::DynLib` in `modules/DynLib` (TK4CPP repository). `rws::DynLib` is removed; `Sdk/src/Rws.cpp`
  calls `TK4CPP::DynLib::open()` and keeps the libraries in `std::vector<TK4CPP::DynLib::Library>`. Tests: 15 of 15 on
  Linux (shared and static) and 15 of 15 under Wine (MinGW). Not run on Windows.

Interface as implemented (it is the design below with `Result<T>`, a `Binding` argument and `symbolAs<Fn>()`):

```cpp
namespace TK4CPP::DynLib {
    std::string_view suffix() noexcept;                 // ".so", ".dylib", ".dll"
    Result<Library> open(const std::filesystem::path&); // Library owns the handle, unloads in its destructor
    class Library {
    public:
        bool hasSymbol(std::string_view name) const;
        Result<void*> symbol(std::string_view name) const;  // error instead of an exception
    };
}
```

Notes: `Result<T>` instead of exceptions, as in the other modules; Windows uses `LoadLibraryW`/`FreeLibrary`;
the symbol lookup returns `void*` and the caller casts it to the service function type. The `RTLD_NOW` versus lazy
flag is `Binding` (POSIX only).

Migration: once the module exists, `Sdk/src/DynLib.cpp` is removed and `rws::DynLib` becomes a thin alias.

### 2.3 JWT key from file

- [x] Done in TK4CPP (`modules/JWT/src/KeyFile.cpp`): `setSecretKeyFromFile` and `addSigningKeyFromFile` now read the
  file on Windows too. The Windows checks are the owner (must be the current user), the access list (only the owner,
  LocalSystem and Administrators may hold an allow entry; a NULL DACL is rejected), the reparse-point and size rules.
  RWS's `loadSecretKeyFromFile` now only forwards to it. Verified under Wine 9.0 with a harness (12 of 12 checks);
  not run on a real Windows host, and Wine's ACL emulation is not NTFS.

Original plan, kept for the record: make the file read portable in TK4CPP so the Windows build does not
need its own path.

### 2.4 Logging

- [x] Done: `TK4CPP::Logging` (levels, console and file sinks, `flushLevel`) is now used by RWS. Its static library is
  built as position-independent code, which RWS needs because `RwsSdk` is a shared library. `Sdk/src/Rws.cpp`,
  `Sdk/src/Application.cpp` and `Server/src/Server.cpp` log through `rws::log` (`Sdk/include/RwsSdk/Log.h`); `main()`
  sets a console sink with `flushLevel = Trace`, so every line is flushed. The usage text and the CLI argument
  errors in `Server/src/Server.cpp`, and the logo, still go directly to `std::cerr` and `std::cout`.
- Behaviour change: warnings and errors that were on stderr now go to stdout, through the logger, with a level tag.

## 3. RWS: open items

### 3.1 Authorization (Casbin)

- Casbin is optional (`RWS_ENABLE_CASBIN=ON`). It builds and links, and the grants come from the database (see 5.1).
  The default build has no back end, so the login endpoint is unreachable there.
- `AuthorizationHandler` is a process-wide static, set once at start-up. The Casbin enforcer is guarded by one mutex.
- [x] The access log wrote the request target, query string included, so a password sent in the query string reached
  the log. It now logs `req.path` only (`Server/src/Server.cpp`). The login path already takes its credentials in the
  body (`tests/smoke/run_smoke.sh`), so no client change is needed.

### 3.2 Database

- `DbHandler::runQuery` and `runUpdateQuery` take SQL text. Callers must bind values through `Params`; a
  review pass is needed on any new query.
- PostgreSQL: the query placeholder check reads the SQL text (`:name`), and BLOB columns are not tested.
- Schema management (creating the authentication tables) is done by hand. A migration step is missing. The one
  exception is `auth_token_revocation`, created when the database is opened, if it does not exist.
- `AuthDB::update` replaces a user's password; `AuthDB::remove` deletes a user and their role assignments after
  checking the password. Both are implemented and covered by the self-test (REVIEW point 11).

### 3.3 Plugins

- [x] Library lifetime: `RWS::unloadApplication()` and `RWS::loadApplication()` unload and load an application at run
  time. Routes stop at once (404), running requests finish, the optional `onUnload()` runs, then the library is closed.
  Routes added after `start()` cannot be created (cpp-httplib), only bound again. Test: `tests/LifecycleTest.cpp`
  (`rws_lifecycle` in ctest, Linux and Wine).
- [x] A plugin whose `onLoad` throws is not loaded: the exception is logged, the library is closed, no route is
  registered. A service whose route is already served by another application is skipped.
- [x] Windows: the server, the admin tool and the tests build with MinGW and pass under Wine (`rws_selftest`,
  `rws_lifecycle`). Fixes: `-Wa,-mbig-obj`, `LIBXML_STATIC`, Winsock/crypt32/bcrypt at the end of the link line,
  one copy of fmt (TK4CPP::Logging uses the fmt target of the program), dynamic libstdc++. Not run on a real Windows host.

### 3.4 Server

- [x] Signal handling: SIGINT and SIGTERM call `RWS::stop()` through a watcher thread; exit status 0. A signal before `main` is not handled.
- [x] CORS: `<CORS><AllowOrigin>` in `server.xml` (`*`, a list of origins, or disabled). The default is still `*`
      (no element), which is a policy choice to confirm before deployment. The preflight now also lists `Authorization`.
- Done (see 2.4): the logger flushes after every line.
- [x] JWT claims: tokens carry `iat` and a random `jti` (written by TK4CPP `JWTHandler::create()`). The issuer is set
      in `server.xml` (`JWT/Issuer`, default `auth0`) and every token is checked against it in `rws::JWTHandler::accept()`.
      Revocation is per user: `RwsAdmin revoke-tokens <user>` stores the time in `auth_token_revocation`, and the tokens of
      that user issued at or before it are refused after SIGHUP (or at the next start). The `jti` is written but not yet
      used: revocation of single tokens would need a store of identifiers, which this does not add.

### 3.5 Security follow-ups from the review

- Legacy password hashes from the original code cannot be verified by the PBKDF2 path. Users created before this
  revision must be re-created or migrated.
- The JWT key must be at least 32 bytes and is read from file. The owner and permission rules apply on POSIX
  (mode bits) and on Windows (access list, see 2.3).

### 3.6 Tests

- The self-test covers the SQLite path only. Add a PostgreSQL case when 2.1 is done.
- [x] The HTTP smoke test is scripted: `tests/smoke/run_smoke.sh`, run by `ctest` as `rws_smoke` in the Casbin build. HTTPS remains manual.
- HTTPS was smoke-tested in a previous session with a self-signed certificate; repeat it on the final build.

## 4. Repository

- [ ] Add the soci, TK4CPP and other third-party repositories as submodules (see `3rdParty/README.md`).
- [x] Decided: `docs/REVIEW.md` is archived as `docs/archive/REVIEW.md` (kept in Italian).

## 5. Authorization SDK: design

Goal: service developers declare the permissions of their services, and server administrators manage
roles and grants with the simplest tools. Analysis of the current code (`Server/src/Server.cpp`,
`Sdk/src/AuthorizationHandler.cpp`, `Sdk/src/AuthDB.cpp`, `config/ACL/`):

### 5.1 Problems in the current code

Status of each item on the branch `feature/authz-5-1`. Verified with `rws_selftest` (124 checks, Casbin build) and an
HTTP smoke test; see README.md, Verification.

- [x] Two unconnected permission models: `auth_role_permissions` and `auth_user_roles` are read by the authorization path
      (`AuthDB::readGrants` into a `PolicySnapshot`, pushed to Casbin by `AuthHandler::syncAuthorization()`). `setRolePermission`
      now has an effect after a refresh, which every change makes.
- [x] JWT role claim: decided, not used for authorization. The token keeps the claim, but `preRouting` checks the current
      memberships from the database, so a revoked role stops working at the next reload. Changing this would be a
      choice between revocation latency and a stale claim; raise it if you prefer the claim.
- [x] Casbin group memberships persisted: they come from `auth_user_roles`, and the `g` lines of `groups.csv` are imported
      as a seed into an empty database (other `g` lines are refused, not ignored).
- [x] Management interface: `RwsAdmin` (assign, unassign, grant, revoke, who-can, show) and SIGHUP reloads the grants.
      No HTTP endpoint yet (5.2, later step).
- [x] Services declare permissions: `<Permission>` in `<Service>`, checked as `app:<application>:<permission>`. A route
      without `<Permission>` is denied to everyone and logged at start-up.
- [x] Path parameters: the route table matches `:name` segments (`RouteTable`), and Casbin checks the permission name,
      so there is one rule per permission instead of one per literal path. Routes not matched by the table get `404`.
- [x] The anonymous subject `*` is reserved: `createUser`, `createRole` and `setUserRole` refuse it. Casbin subjects are
      prefixed (`user:`, `role:`), so a user named like a role does not inherit the role's rules.
- [x] Thread safety: every Casbin call takes one mutex. Deviation from 5.2: not a `shared_mutex`, because casbin-cpp's
      `Enforce()` writes to a shared evaluator (`m_evalator`), so concurrent reads are not safe in this library.
- [ ] Object-level authorization: not implemented. 5.2 asks for the approach to be defined first (see 5.2 below).
- [x] Tests for authorization: allow/deny matrix, reserved names, restart, deleted roles and users, and a concurrent check
      during reloads, in `tests/SdkSelfTest.cpp` (Casbin build). Found and fixed on the way: a role delete that changed
      rows but reported "not found" left the old rules in place.
- [x] Casbin is built and link-verified: `3rdParty/casbin-cpp` (shallow clone of `main`) builds and links. It is still not a
      submodule (section 4).

### 5.2 Proposed design

- [x] Single source of truth: the authentication database holds the grants and the memberships; the Casbin back end is a
      copy refreshed from it (not a Casbin SQL adapter: casbin-cpp has none for this schema). `groups.csv` is a seed, imported only into an empty database.
- [x] Declarative permissions in `rws_app_server_config.xml`, one `<Permission>` per `<Service>` (e.g. `users:read`).
      The permission is namespaced per application (`app:crm:users:read`). Routes without `<Permission>` stay denied.
      Plugin routes added with `addGet()` and the other methods are checked by their path.
- [x] Authorize on the service identity taken from the registered route (the permission name), not on the raw path.
- [x] Administrator CLI: `grant`, `revoke`, `assign`, `unassign`, `who-can <permission>` (`RwsAdmin`). The dump of routes without a
      permission is logged at start-up as one warning per route. SIGHUP reloads the grants.
- [ ] Later: HTTP endpoints under `/auth/v1/`, protected by the `rws_admin` role.
- [x] Subject: `*` is reserved for anonymous requests (`rws::anonymousSubject`).
- [x] Thread safety: one mutex around the enforcer (see 5.1; `shared_mutex` is not safe with casbin-cpp's `Enforce()`).
- [ ] Object-level authorization: define the approach (Casbin ABAC or service-side checks) before adding it.

### 5.3 Test plan

- [x] Allow/deny matrix in `SdkSelfTest` (anonymous, user without role, user with role, revoked role, unknown permission, empty permission). Unknown routes are checked by the HTTP smoke test only.
- [x] Smoke test with a plugin that declares two services with different permissions: `tests/smoke/` (`crm` plugin, `rws_smoke` in ctest, see 3.6).
- [x] Restart test: grants and role assignments survive a restart (`SdkSelfTest`, and the HTTP smoke test).

### 5.4 Order

1. Single source of truth and persistence (5.2, first two items).
2. Declarative permissions in service configuration.
3. Administrator tools.
4. Tests and thread safety.
5. Object-level authorization, only if needed.
