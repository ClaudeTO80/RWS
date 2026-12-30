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

Proposed interface, close to `rws::DynLib`:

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
the symbol lookup returns `void*` and the caller casts it to the service function type. Unlike Poco, the
module should also offer a flag for `RTLD_NOW` versus lazy binding.

Migration: once the module exists, `Sdk/src/DynLib.cpp` is removed and `rws::DynLib` becomes a thin alias.

### 2.3 JWT key from file

`TK4CPP::JWT::JWTHandler::setSecretKeyFromFile` is POSIX-only. RWS already works around it with the key read in
`JWTHandler::loadSecretKeyFromFile`. Plan: make the file read portable in TK4CPP so the Windows build does not
need its own path.

### 2.4 Logging (candidate, not started)

The server logs to `std::cout`, which is buffered and loses lines on kill. A `TK4CPP::Logging` module with
levels, a flush on each line and a file sink would replace it. TK4CPP_BUILD_LOGGING already exists but is off.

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
- Windows: `DynLib` is written but not built or tested.

### 3.4 Server

- Signal handling (SIGINT/SIGTERM) is not wired to `RWS::stop()`.
- CORS: `Access-Control-Allow-Origin: *` on every response. Make it configurable.
- The stdout logger should flush (see 2.4).
- JWT claims: no `iat`, `jti` or revocation; the issuer is fixed to `auth0`.

### 3.5 Security follow-ups from the review

- Legacy password hashes from the original code cannot be verified by the PBKDF2 path. Users created before this
  revision must be re-created or migrated.
- The JWT key must be at least 32 bytes and is read from file (POSIX mode bits are not checked on Windows).

### 3.6 Tests

- The self-test covers the SQLite path only. Add a PostgreSQL case when 2.1 is done.
- The HTTP and HTTPS smoke tests are manual. Add a scripted version to `tests/`.
- HTTPS was smoke-tested in a previous session with a self-signed certificate; repeat it on the final build.

## 4. Repository

- [ ] Add the soci, TK4CPP and other third-party repositories as submodules (see `3rdParty/README.md`).
- [ ] Decide whether `docs/REVIEW.md` is archived or rewritten in English.
