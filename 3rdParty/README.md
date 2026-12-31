# Third-party code

Every third-party dependency lives in this folder, either as a Git submodule (a link to
the repository) or as a copy of its sources. The top-level `CMakeLists.txt` looks for
the folders below and stops with an error when one is missing.

| Folder             | Source                                             | Used for                                  | Required |
| ------------------ | -------------------------------------------------- | ----------------------------------------- | -------- |
| `cpp-httplib/`     | https://github.com/yhirose/cpp-httplib (MIT)       | HTTP and HTTPS server (header-only)       | yes      |
| `TK4CPP/`          | https://github.com/ClaudeTO80/TK4CPP (MIT)         | Crypto, JSON, XML, JWT, DB                | yes      |
| `soci/`            | https://github.com/SOCI/soci (BSL-1.0)             | Backend of `TK4CPP::DB` (SQLite3); includes `3rdparty/fmt` | yes |
| `jwt-cpp/`         | https://github.com/Thalhammer/jwt-cpp (MIT)        | Needed by `TK4CPP::JWT` (header-only)     | yes      |
| `nlohmann-json/`   | https://github.com/nlohmann/json (MIT)             | Needed by `TK4CPP::JSON` and `TK4CPP::JWT`| yes      |
| `casbin-cpp/`      | https://github.com/casbin/casbin-cpp (Apache-2.0)  | Authorization policies (optional)         | only with `RWS_ENABLE_CASBIN=ON` |
| `spdlog/`          | https://github.com/gabime/spdlog (MIT)            | Backend of `TK4CPP::Logging` (console log lines) | yes      |

Poco is no longer used. SQL goes through `TK4CPP::DB`, and plugins through `rws::DynLib`.

SQLite3 development files are needed from the system (`find_package(SQLite3)`), because SOCI links them statically.

libpq development files are required from the system only when `RWS_ENABLE_POSTGRESQL=ON` (default OFF). The
CMake switch sets `TK4CPP_DB_POSTGRESQL`, which adds SOCI's PostgreSQL driver to `TK4CPP::DB`.

OpenSSL 3.0 is required from the system when `RWS_ENABLE_TLS=ON` (default), because
it is used by cpp-httplib for HTTPS and by TK4CPP for Crypto and JWT.

## Option A: submodules (recommended)

From the repository root:

```sh
git submodule add https://github.com/yhirose/cpp-httplib        3rdParty/cpp-httplib
git submodule add https://github.com/ClaudeTO80/TK4CPP          3rdParty/TK4CPP
git submodule add https://github.com/Thalhammer/jwt-cpp         3rdParty/jwt-cpp
git submodule add https://github.com/nlohmann/json              3rdParty/nlohmann-json
git submodule add https://github.com/SOCI/soci                  3rdParty/soci
git submodule update --init --recursive                         # also fetches soci/3rdparty/fmt
git submodule add https://github.com/gabime/spdlog                  3rdParty/spdlog
git submodule add https://github.com/casbin/casbin-cpp          3rdParty/casbin-cpp   # only if Casbin is used
```

Pin each submodule to a tag or commit that you have tested.

## Option B: copies of the sources

Copy the sources into the folders above, keeping the names. Do not copy only part of a
library: TK4CPP and casbin-cpp need their own `CMakeLists.txt` and their sub-folders.

## Notes

- TK4CPP finds `jwt-cpp`, `nlohmann-json` and `soci` through this folder, not inside its own
  `3rdParty`: the top-level build sets `TK4CPP_THIRD_PARTY_FOLDER` to here.
- Versions used for the build verified in the review: cpp-httplib 0.73.0 (commit c4bf6f5),
  jwt-cpp (commit 16134c9), casbin-cpp (commit 87d4660), TK4CPP 1.7.0 (commit b010e28),
  nlohmann/json (master, shallow clone), soci (shallow clone, with fmt), OpenSSL 3.0.13, GCC 13.3.
  Pin the same or newer tested revisions when you add the submodules.
