#!/usr/bin/env bash
# HTTP smoke test of the Casbin build: starts Rws on a temporary base folder with one application, and checks the
# answers of the server and the changes made with RwsAdmin (grants, reload on SIGHUP, restart, error exit codes).
#
# Usage: run_smoke.sh <Rws> <RwsAdmin> <crm.so> <acl.conf> <rws_app_server_config.xml>
# Exit codes: 0 all checks pass; 1 a check failed; 77 skipped (curl, and sqlite3 or python3, are needed).
set -u

RWS=$1
ADMIN=$2
PLUGIN=$3
ACL=$4
APPXML=$5

command -v curl >/dev/null || { echo "skip: curl not found"; exit 77; }
if command -v sqlite3 >/dev/null; then
	SQL=sqlite3
elif command -v python3 >/dev/null; then
	SQL=python3
else
	echo "skip: neither sqlite3 nor python3 found"
	exit 77
fi

W=$(mktemp -d)
PORT=$((20000 + RANDOM % 20000))
B="http://localhost:$PORT"
JWT_SECRET='smoke-test-secret-key-that-is-longer-than-32-bytes'
PASS=0
FAIL=0
PID=""

cleanup()
{
	if [ -n "$PID" ]; then
		kill "$PID" 2>/dev/null
		wait "$PID" 2>/dev/null
	fi
	rm -rf "$W"
}
trap cleanup EXIT

# Writes the base folder: configuration, database schema, seed and the application.
setup()
{
	mkdir -p "$W/config/ACL" "$W/data" "$W/apps/crm"
	cp "$ACL" "$W/config/ACL/acl.conf"
	cp "$PLUGIN" "$W/apps/crm/crm.so"
	cp "$APPXML" "$W/apps/crm/rws_app_server_config.xml"

	cat > "$W/config/server.xml" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<Server>
	<Name>localhost</Name>
	<Port>$PORT</Port>
	<AuthenticationService>/auth/v1</AuthenticationService>
	<SSL><Enabled>false</Enabled></SSL>
</Server>
XML
	cat > "$W/config/db.xml" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<DB><Connector><Type>SQLite</Type><ConnString>data/app.db</ConnString></Connector></DB>
XML
	cat > "$W/config/auth.xml" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<Authentication><DB><Connector><Type>SQLite</Type><ConnString>data/auth.db</ConnString></Connector></DB></Authentication>
XML
	# The seed: anonymous login, and the rws_admin role may read. Alice is a member.
	printf '%s\n' 'p, *, app:crm:login, POST' 'p, rws_admin, app:crm:users:read, GET' 'g, alice, rws_admin' \
		> "$W/config/ACL/groups.csv"

	local schema='CREATE TABLE auth_user (username TEXT PRIMARY KEY, password TEXT NOT NULL, salt TEXT);
CREATE TABLE auth_role (rolename TEXT PRIMARY KEY, description TEXT);
CREATE TABLE auth_user_roles (username TEXT, rolename TEXT, PRIMARY KEY (username, rolename));
CREATE TABLE auth_role_permissions (rolename TEXT, permission TEXT, resource TEXT, action TEXT);'
	if [ "$SQL" = sqlite3 ]; then
		sqlite3 "$W/data/auth.db" "$schema" || exit 1
	else
		python3 -c 'import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.executescript(sys.argv[2]); c.commit()' \
			"$W/data/auth.db" "$schema" || exit 1
	fi
}

# Starts the server. $1 and $2: bootstrap administrator (empty for none).
start()
{
	cd "$W" || exit 1
	RWS_JWT_SECRET="$JWT_SECRET" RWS_BOOTSTRAP_ADMIN_USER="$1" RWS_BOOTSTRAP_ADMIN_PASSWORD="$2" \
		"$RWS" "$W" > "$W/server.log" 2>&1 &
	PID=$!
	cd - >/dev/null || exit 1
	for _ in $(seq 100); do
		if [ "$(curl -s -o /dev/null -w '%{http_code}' "$B/")" != 000 ]; then
			return 0
		fi
		sleep 0.1
	done
	echo "FAIL: the server did not listen; log:"
	cat "$W/server.log"
	exit 1
}

# Sends SIGTERM and checks that the server exits within ten seconds, with status 0.
stop()
{
	kill "$PID" 2>/dev/null
	for _ in $(seq 100); do
		if ! kill -0 "$PID" 2>/dev/null; then
			break
		fi
		sleep 0.1
	done
	if kill -0 "$PID" 2>/dev/null; then
		FAIL=$((FAIL + 1))
		echo "FAIL: the server did not exit after SIGTERM"
		kill -9 "$PID" 2>/dev/null
		wait "$PID" 2>/dev/null
	else
		wait "$PID"
		if [ $? -eq 0 ]; then
			PASS=$((PASS + 1))
		else
			FAIL=$((FAIL + 1))
			echo "FAIL: the server did not exit with status 0"
		fi
	fi
	PID=""
}

# Sends SIGHUP and waits until the server reports that it reloaded the grants.
reload()
{
	# Count the reports before the signal: the log keeps the reports of earlier reloads.
	local before after
	before=$(grep -c "Authorization reloaded" "$W/server.log")
	kill -HUP "$PID"
	for _ in $(seq 100); do
		after=$(grep -c "Authorization reloaded" "$W/server.log")
		if [ "$after" -gt "$before" ]; then
			return 0
		fi
		sleep 0.1
	done
	echo "FAIL: no reload reported"
	FAIL=$((FAIL + 1))
}

# check <expected status> <label> <curl arguments...>: compares the HTTP status; the body is left in $W/body.
check()
{
	local expected=$1 label=$2
	shift 2
	local got
	got=$(curl -s -o "$W/body" -w '%{http_code}' "$@")
	if [ "$got" = "$expected" ]; then
		PASS=$((PASS + 1))
	else
		FAIL=$((FAIL + 1))
		echo "FAIL: $label: status $got, expected $expected"
	fi
}

# expect_ok <label> <command...>: the command must exit 0.
expect_ok()
{
	local label=$1
	shift
	if "$@" > "$W/out" 2>&1; then
		PASS=$((PASS + 1))
	else
		FAIL=$((FAIL + 1))
		echo "FAIL: $label: $(cat "$W/out")"
	fi
}

# expect_exit <expected code> <label> <command...>
expect_exit()
{
	local code=$1 label=$2
	shift 2
	"$@" > "$W/out" 2>&1
	local got=$?
	if [ "$got" = "$code" ]; then
		PASS=$((PASS + 1))
	else
		FAIL=$((FAIL + 1))
		echo "FAIL: $label: exit $got, expected $code"
	fi
}

# expect_grep <label> <pattern> <command...>: the output of the command must match the pattern.
expect_grep()
{
	local label=$1 pattern=$2
	shift 2
	if "$@" 2>&1 | grep -q "$pattern"; then
		PASS=$((PASS + 1))
	else
		FAIL=$((FAIL + 1))
		echo "FAIL: $label: output does not contain '$pattern'"
	fi
}

# RwsAdmin opens auth.xml relative to the working directory, as the server does: run it from the base folder.
admin()
{
	(cd "$W" && "$ADMIN" "$W" "$@")
}

# login <user> <password>: prints the token, or nothing when the login fails.
login()
{
	curl -s -X POST --data-binary "$1"$'\n'"$2" "$B/crm/v1/login"
}

setup

# Phase 1: the first start imports the seed and bootstraps alice as administrator.
start alice alice-password-123

check 401 "anonymous GET of a permissioned route" "$B/crm/v1/users"
check 404 "anonymous GET of an unknown path" "$B/crm/v1/nope"
check 401 "anonymous GET of a route without permission" "$B/crm/v1/secret"
check 401 "login with a wrong password" -X POST --data-binary $'alice\nwrong' "$B/crm/v1/login"
check 200 "login with the right password" -X POST --data-binary $'alice\nalice-password-123' "$B/crm/v1/login"
TOKEN_ALICE=$(login alice alice-password-123)
check 200 "member of rws_admin reads users" -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users"
check 403 "member of rws_admin writes without a grant" -X POST -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users/5"
check 403 "route without permission is denied to a member" -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/secret"
check 401 "invalid bearer token" -H "Authorization: Bearer not.a.token" "$B/crm/v1/users"
check 200 "CORS preflight" -X OPTIONS "$B/crm/v1/users"

# Phase 2: grants made with RwsAdmin apply after SIGHUP, not before.
expect_ok "grant write to rws_admin" admin grant rws_admin app:crm:users:write POST
check 403 "grant not applied before SIGHUP" -X POST -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users/5"
reload
check 200 "grant applied after SIGHUP, path parameter matched" -X POST -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users/5"
expect_grep "who-can lists alice" "Users: alice" admin who-can app:crm:users:write POST
expect_grep "who-can denies anonymous requests" "Anonymous requests: denied" admin who-can app:crm:users:write POST
expect_exit 2 "an unknown method is refused" admin grant rws_admin x FETCH
expect_exit 1 "a command without arguments is a usage error" "$ADMIN" "$W"
expect_exit 1 "a wrong argument count is a usage error" admin assign onlyone
expect_ok "revoke write from rws_admin" admin revoke rws_admin app:crm:users:write POST
reload
check 403 "revoked grant denied after SIGHUP" -X POST -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users/5"

# Phase 3: a grant survives a restart; a second administrator is added at start-up, then removed with RwsAdmin.
expect_ok "grant write again" admin grant rws_admin app:crm:users:write POST
stop
start bob bob-password-456
check 200 "grant survives a restart" -X POST -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users/5"
TOKEN_BOB=$(login bob bob-password-456)
check 200 "bootstrapped bob is a member of rws_admin" -H "Authorization: Bearer $TOKEN_BOB" "$B/crm/v1/users"
expect_ok "unassign bob" admin unassign bob rws_admin
reload
check 403 "unassigned bob is denied after SIGHUP" -H "Authorization: Bearer $TOKEN_BOB" "$B/crm/v1/users"
check 200 "alice is still a member" -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users"

# Token revocation: RwsAdmin refuses every token of alice issued up to now. The server applies it on SIGHUP.
TOKEN_OLD=$TOKEN_ALICE
expect_ok "revoke the tokens of alice" admin revoke-tokens alice
check 200 "revoked token still accepted before SIGHUP" -H "Authorization: Bearer $TOKEN_OLD" "$B/crm/v1/users"
reload
check 401 "revoked token refused after SIGHUP" -H "Authorization: Bearer $TOKEN_OLD" "$B/crm/v1/users"
# Tokens are dated in whole seconds, so a token issued in the revocation's second would be refused too: wait a second.
sleep 1.1
TOKEN_ALICE=$(login alice alice-password-123)
check 200 "a token issued after the revocation is accepted" -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users"
expect_exit 2 "revoke-tokens of an unknown user is refused" admin revoke-tokens nobody

# Phase 4: show lists the stored rules; a restart without bootstrap keeps them.
expect_grep "show lists the grant of rws_admin" "rws_admin, app:crm:users:read, GET" admin show
stop
start "" ""
check 200 "grants survive a restart without bootstrap" -H "Authorization: Bearer $TOKEN_ALICE" "$B/crm/v1/users"
check 401 "the revocation survives a restart" -H "Authorization: Bearer $TOKEN_OLD" "$B/crm/v1/users"
stop

echo "smoke: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
