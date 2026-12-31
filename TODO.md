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

- Casbin is ignored for now (as requested). Build with `RWS_ENABLE_CASBIN=ON` to compile it; a full build and link
  have not been done in this revision.
- Without an authorization back end, the login endpoint is unreachable. Decide the replacement: a static policy
  table in `config/`, or an `AuthorizationClass` implementation that reads the auth database.
- Group memberships created by the bootstrap are kept in memory by Casbin. They must be recreated at each start.
- `AuthorizationHandler` is a process-wide static. Thread-safety of the Casbin enforcer is not verified.

### 3.2 Database

- `DbHandler::runQuery` and `runUpdateQuery` take SQL text. Callers must bind values through `Params`; a
  review pass is needed on any new query.
- PostgreSQL: the query placeholder check reads the SQL text (`:name`), and BLOB columns are not tested.
- Schema management (creating the authentication tables) is done by hand. A migration step is missing.
- `AuthDB::update` replaces a user's password; `AuthDB::remove` deletes a user and their role assignments after
  checking the password. Both are implemented and covered by the self-test (REVIEW point 11).

### 3.3 Plugins

- Library lifetime: libraries stay loaded until exit. Unloading at run time is not supported.
- A plugin whose `onLoad` throws is not guarded yet.
- Windows: `TK4CPP::DynLib` is tested under Wine only (see 2.2). The RWS server itself has not been built for Windows.

### 3.4 Server

- [x] Signal handling: SIGINT and SIGTERM call `RWS::stop()` through a watcher thread; exit status 0. A signal before `main` is not handled.
- [x] CORS: `<CORS><AllowOrigin>` in `server.xml` (`*`, a list of origins, or disabled). The default is still `*`
      (no element), which is a policy choice to confirm before deployment. The preflight now also lists `Authorization`.
- Done (see 2.4): the logger flushes after every line.
- [ ] JWT claims: no `iat`, `jti` or revocation; the issuer is fixed to `auth0`. Blocked: `TK4CPP::JWT::JWTHandler::create()`
      writes these claims, in the TK4CPP repository (its own `@todo` items). Options to decide: change TK4CPP, or create
      tokens in RWS with a per-user cut-off (tokens issued before a revocation time are refused).

### 3.5 Security follow-ups from the review

- Legacy password hashes from the original code cannot be verified by the PBKDF2 path. Users created before this
  revision must be re-created or migrated.
- The JWT key must be at least 32 bytes and is read from file. The owner and permission rules apply on POSIX
  (mode bits) and on Windows (access list, see 2.3).

### 3.6 Tests

- The self-test covers the SQLite path only. Add a PostgreSQL case when 2.1 is done.
- The HTTP and HTTPS smoke tests are manual. Add a scripted version to `tests/`.
- HTTPS was smoke-tested in a previous session with a self-signed certificate; repeat it on the final build.

## 4. Repository

- [ ] Add the soci, TK4CPP and other third-party repositories as submodules (see `3rdParty/README.md`).
- [x] Decided: `docs/REVIEW.md` is archived as `docs/archive/REVIEW.md` (kept in Italian).

## 5. Authorization SDK: design

Goal: service developers declare the permissions of their services, and server administrators manage
roles and grants with the simplest tools. Analysis of the current code (`Server/src/Server.cpp`,
`Sdk/src/AuthorizationHandler.cpp`, `Sdk/src/AuthDB.cpp`, `config/ACL/`):

### 5.1 Problems in the current code

- [ ] Two unconnected permission models: `auth_role_permissions` and `auth_user_roles` (written by `AuthDB`)
      are never read by the authorization path, which uses only `groups.csv` and the in-memory Casbin groups.
      `AuthDB::setRolePermission` has no effect on requests.
- [ ] The JWT role claim is issued (see the `AuthBase` comment) but `preRouting` uses only the user name.
- [ ] Casbin group memberships (`addUserToGroup`) are kept in memory only and are lost at restart. The `g`
      lines of a policy file are ignored by `AuthorizationHandlerCasbin::loadPolicies`.
- [ ] No management interface: no HTTP endpoint and no CLI to grant, revoke or inspect permissions.
- [ ] Services do not declare the permission they need: `rws_app_server_config.xml` has no permission field,
      and policies are global and written by hand in `groups.csv`.
- [ ] Policies match the literal request path (`r.obj == p.obj`): no path parameters (`/users/:id`), one line per route.
- [ ] The anonymous subject `*` shares the namespace of user names. Check whether `createUser` rejects `*`.
- [ ] The Casbin `Enforcer` is shared by the httplib threads without a mutex; `AuthorizationHandler::m_h` is a static.
- [ ] Authorization is per route only (RBAC): there is no support for object-level checks (e.g. a user may change only their own data).
- [ ] No tests for authorization: `tests/SdkSelfTest.cpp` covers only the permission rows in the database.
- [ ] Casbin is not link-verified and `3rdParty/casbin-cpp` is not in the repository.

### 5.2 Proposed design

- [ ] Single source of truth: a Casbin SQL adapter on the authentication database. `auth_user_roles` and
      `auth_role_permissions` are read and written by Casbin. `groups.csv` becomes a seed, loaded only when the database is empty.
- [ ] Declarative permissions in `rws_app_server_config.xml`, one `<Permission>` per `<Service>` (e.g. `users:read`).
      At load time the server generates the rules under a per-application namespace (e.g. `app:crm:users:read`).
      Routes without `<Permission>` stay denied.
- [ ] Authorize on the service identity (`application/service`) taken from the registered route, not on the raw path.
- [ ] Administrator CLI: `grant`, `revoke`, `assign`, `unassign`, `who-can <permission>`, and a dump of the routes without a permission at start-up.
- [ ] Later: HTTP endpoints under `/auth/v1/`, protected by the `rws_admin` role.
- [ ] Subject: a reserved sentinel for anonymous requests that user names cannot take.
- [ ] Thread safety: `std::shared_mutex` around the enforcer (shared reads, exclusive writes).
- [ ] Object-level authorization: define the approach (Casbin ABAC or service-side checks) before adding it.

### 5.3 Test plan

- [ ] Allow/deny matrix in `SdkSelfTest` (anonymous, user without role, user with role, revoked role, unknown route).
- [ ] Smoke test with a plugin that declares two services with different permissions.
- [ ] Restart test: grants and role assignments survive a restart.

### 5.4 Order

1. Single source of truth and persistence (5.2, first two items).
2. Declarative permissions in service configuration.
3. Administrator tools.
4. Tests and thread safety.
5. Object-level authorization, only if needed.
