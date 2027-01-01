/**
 * @file SdkSelfTest.cpp
 * @brief Self-test of the SDK pieces that do not need a running HTTP server.
 * @details
 * Covers the authentication back end (SQLite, PBKDF2 passwords, JWT tokens), the JSON serialization of the
 * entities and of the responses, the configuration readers and the filesystem layout checks.
 * The executable returns 0 when every check passes and prints the failing check otherwise.
 * @note The test writes its files under a fresh temporary directory and removes it at the end.
 */
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "TK4CPP/DB/DB.h"

#include "RwsSdk/AuthDB.h"
#include "RwsSdk/AuthHandler.h"
#include "RwsSdk/AuthorizationHandler.h"
#include "RwsSdk/Common.h"
#include "RwsSdk/DbHandler.h"
#include "RwsSdk/Entity.h"
#include "RwsSdk/FileSystemHandler.h"
#include "RwsSdk/JWTHandler.h"
#include "RwsSdk/Policy.h"
#include "RwsSdk/RouteTable.h"
#include "RwsSdk/SDK.h"

namespace fs = std::filesystem;

namespace
{
	int g_failures = 0;

	void check(bool condition, const std::string& what)
	{
		std::cout << (condition ? "  [ok]   " : "  [FAIL] ") << what << '\n';
		if (!condition)
			++g_failures;
	}

	void writeFile(const fs::path& path, const std::string& content)
	{
		std::ofstream out(path);
		out << content;
	}

	/// Creates the authentication schema the AuthDB back end expects (see docs/archive/REVIEW.md, section 4).
	void createSchema(const fs::path& dbFile)
	{
		auto conn = TK4CPP::DB::connect({ "sqlite3", "db=" + dbFile.string() });
		if (!conn)
		{
			std::cout << "  [FAIL] cannot open the test database\n";
			std::exit(1);
		}

		for (const char* sql : {
			"CREATE TABLE auth_user (username TEXT PRIMARY KEY, password TEXT NOT NULL, salt TEXT)",
			"CREATE TABLE auth_role (rolename TEXT PRIMARY KEY, description TEXT)",
			"CREATE TABLE auth_user_roles (username TEXT, rolename TEXT, PRIMARY KEY (username, rolename))",
			"CREATE TABLE auth_role_permissions (rolename TEXT, permission TEXT, resource TEXT, action TEXT)" })
		{
			if (!(*conn)->execute(sql))
			{
				std::cout << "  [FAIL] schema statement failed: " << sql << '\n';
				std::exit(1);
			}
		}
	}

	void testJson()
	{
		std::cout << "JSON and entities\n";

		auto user = rws::Entity::create<rws::User>("alice");
		user->addRole(rws::Entity::create<rws::Role>("rws_admin", "administrators"));
		rws::UserSet users;
		users.add(user);

		rws::EntityJsonSerializer ser;
		users.accept(ser);
		const auto& value = ser.result();
		check(value.isArray() && value.size() == 1, "UserSet serializes to an array with one user");

		auto first = value.at(0);
		check(first.has_value() && first->get().contains("roles"), "user object contains roles");

		std::map<std::string, std::any> body{ { "name", std::string("x") }, { "count", 3 }, { "ratio", 0.5 } };
		httplib::Response res;
		rws::sdk::populateResponse(res, 200, body);
		check(res.status == 200 && res.body.find("\"count\"") != std::string::npos, "populateResponse(map) emits JSON");
		check(res.get_header_value("Content-Type") == "application/json", "populateResponse(map) sets application/json");
	}

	void testAuthAndJwt(const fs::path& work)
	{
		std::cout << "Authentication, passwords and JWT\n";

		const fs::path dbFile = work / "auth.db";
		createSchema(dbFile);

		const fs::path authXml = work / "auth.xml";
		writeFile(authXml, "<Authentication><DB><Connector><Type>SQLite</Type><ConnString>" + dbFile.string()
			+ "</ConnString></Connector></DB></Authentication>");

		// Item 13 of docs/archive/REVIEW.md: the facade reports FAILED instead of dereferencing a missing back end.
		check(rws::AuthHandler::authenticate("alice", "x").first == rws::sdk::ExecRes::FAILED,
			"authenticate without a back end reports FAILED");
		check(rws::AuthHandler::createUser("alice", "x").first == rws::sdk::ExecRes::FAILED,
			"createUser without a back end reports FAILED");
		check(rws::AuthHandler::deleteUser("alice").first == rws::sdk::ExecRes::FAILED,
			"deleteUser without a back end reports FAILED");

		const fs::path badXml = work / "auth_bad.xml";
		writeFile(badXml, "<Authentication><DB><Connector><Type>Oracle</Type><ConnString>x</ConnString></Connector></DB></Authentication>");
		check(rws::AuthHandler::create(badXml).first == rws::sdk::ExecRes::FAILED,
			"an unsupported connector is reported, not accepted");
		check(rws::AuthHandler::create(work / "missing_auth.xml").first == rws::sdk::ExecRes::FAILED,
			"a missing auth.xml is reported");

		const auto cfg = rws::AuthHandler::create(authXml);
		check(cfg.first == rws::sdk::ExecRes::OK, "auth.xml is read and the SQLite back end is created");

		check(rws::AuthHandler::createUser("alice", "correct horse battery").first == rws::sdk::ExecRes::OK,
			"createUser stores a PBKDF2 hash");
		check(rws::AuthHandler::createUser("alice", "again").first != rws::sdk::ExecRes::OK,
			"a duplicate user is rejected");
		check(rws::AuthHandler::createRole("rws_admin").first == rws::sdk::ExecRes::OK, "createRole");
		check(rws::AuthHandler::setUserRole("alice", "rws_admin").first == rws::sdk::ExecRes::OK, "setUserRole");

		rws::UserSet users;
		check(rws::AuthHandler::getUsers(users).first == rws::sdk::ExecRes::OK && users.has("alice"),
			"getUsers lists the user with its role");
		rws::RoleSet roles;
		check(rws::AuthHandler::getRoles(roles).first == rws::sdk::ExecRes::OK && roles.has("rws_admin"),
			"getRoles lists the role");
		check(rws::AuthHandler::removeUserRole("alice", "rws_admin").first == rws::sdk::ExecRes::OK,
			"removeUserRole");
		check(rws::AuthHandler::setUserRole("alice", "rws_admin").first == rws::sdk::ExecRes::OK,
			"setUserRole again after removal");

		// A key is required before tokens can be created.
		std::string error;
		check(rws::JWTHandler::loadSecretKey(std::string(40, 'k') + "-test-key", error), "JWT key accepted: " + error);

		const auto ok = rws::AuthHandler::authenticate("alice", "correct horse battery");
		check(ok.first == rws::sdk::ExecRes::OK, "authenticate with the right password");
		check(rws::JWTHandler::validate(ok.second), "token issued by authenticate validates");
		check(rws::JWTHandler::getUser(ok.second) == "alice", "token carries the user claim");

		const auto bad = rws::AuthHandler::authenticate("alice", "wrong");
		check(bad.first != rws::sdk::ExecRes::OK, "authenticate rejects a wrong password");
		check(rws::AuthHandler::authenticate("nobody", "x").first != rws::sdk::ExecRes::OK, "authenticate rejects an unknown user");

		// The last base64url character carries only part of its bits, so changing it can leave the signature
		// unchanged. A character in the middle of the signature always changes it.
		std::string tampered = ok.second;
		const size_t middle = tampered.size() - 20;
		tampered[middle] = (tampered[middle] == 'A') ? 'B' : 'A';
		check(!rws::JWTHandler::validate(tampered), "a tampered token is rejected");
		check(!rws::JWTHandler::validate("not-a-token"), "a malformed token is rejected");

		check(rws::AuthHandler::deleteUser("nobody").first == rws::sdk::ExecRes::DATANOTFOUND,
			"deleteUser reports DATANOTFOUND for an unknown user");

		// The raw key is refused when it is too short.
		check(!rws::JWTHandler::loadSecretKey("short", error), "a short JWT key is refused");

		// Items 10-12 of docs/archive/REVIEW.md, on an AuthDB instance of its own.
		std::string dbError;
		auto db = rws::FactoryAuthDB::create({ "SQLite", dbFile.string() }, dbError);
		check(db != nullptr, "FactoryAuthDB opens the test database: " + dbError);
		auto probe = TK4CPP::DB::connect({ "sqlite3", "db=" + dbFile.string() });
		check(probe.has_value(), "a second connection can read the test database");
		if (!db || !probe)
			return;

		// Item 10: REMOVE deletes only the permission row that matches rolename, resource and method.
		using Perm = rws::AuthBase::USERROLEACTION;
		check(db->setRolePermission("rws_admin", "/api/a", rws::METHOD::GET, Perm::ADD).first == rws::sdk::ExecRes::OK,
			"setRolePermission ADD (/api/a)");
		check(db->setRolePermission("rws_admin", "/api/b", rws::METHOD::GET, Perm::ADD).first == rws::sdk::ExecRes::OK,
			"setRolePermission ADD (/api/b)");
		check(db->setRolePermission("rws_admin", "/api/a", rws::METHOD::GET, Perm::REMOVE).first == rws::sdk::ExecRes::OK,
			"setRolePermission REMOVE (/api/a)");
		auto perms = (*probe)->query("SELECT resource FROM auth_role_permissions WHERE rolename = 'rws_admin' ORDER BY resource");
		const bool onlyB = perms && perms->rows.size() == 1
			&& std::get_if<std::string>(&perms->rows.front().front())
			&& *std::get_if<std::string>(&perms->rows.front().front()) == "/api/b";
		check(onlyB, "after REMOVE only /api/b remains in auth_role_permissions");

		// Item 11: update and remove do real work; they no longer report OK without changing anything.
		check(db->update("alice", "new horse staple", "").first == rws::sdk::ExecRes::OK, "update changes the password");
		check(db->authenticate("alice", "correct horse battery").first != rws::sdk::ExecRes::OK,
			"the old password is refused after update");
		check(db->authenticate("alice", "new horse staple").first == rws::sdk::ExecRes::OK,
			"the new password is accepted after update");
		check(db->remove("alice", "wrong", "").first != rws::sdk::ExecRes::OK, "remove refuses a wrong password");
		check(db->remove("alice", "new horse staple", "").first == rws::sdk::ExecRes::OK,
			"remove deletes the user when the password matches");
		check(db->authenticate("alice", "new horse staple").first != rws::sdk::ExecRes::OK,
			"a removed user cannot authenticate");
		auto links = (*probe)->query("SELECT COUNT(*) FROM auth_user_roles WHERE username = 'alice'");
		check(links && std::get_if<std::int64_t>(&links->rows.front().front()) && *std::get_if<std::int64_t>(&links->rows.front().front()) == 0,
			"remove also deletes the user's role assignments");

		// Item 12: affected-row counts (replacing affectedRowCount()) drive DATANOTFOUND.
		check(db->update("nobody", "x", "").first == rws::sdk::ExecRes::DATANOTFOUND,
			"update reports DATANOTFOUND for an unknown user");
		check(db->deleteUser("nobody").first == rws::sdk::ExecRes::DATANOTFOUND,
			"AuthDB::deleteUser reports DATANOTFOUND for an unknown user");

		// deleteUser removes role assignments too, as remove() does.
		check(db->createUser("bob", "bob password", "").first == rws::sdk::ExecRes::OK, "createUser bob");
		check(db->setUserRole("bob", "rws_admin").first == rws::sdk::ExecRes::OK, "setUserRole bob");
		check(db->deleteUser("bob").first == rws::sdk::ExecRes::OK, "deleteUser removes bob");
		auto bobLinks = (*probe)->query("SELECT COUNT(*) FROM auth_user_roles WHERE username = 'bob'");
		check(bobLinks && std::get_if<std::int64_t>(&bobLinks->rows.front().front())
			&& *std::get_if<std::int64_t>(&bobLinks->rows.front().front()) == 0,
			"deleteUser also deletes the user's role assignments");
		check(db->removeRole("no-such-role").first == rws::sdk::ExecRes::DATANOTFOUND,
			"removeRole reports DATANOTFOUND for an unknown role");
	}

	/// Token claims (iat, jti, issuer) and the per-user revocation of tokens, across a reload and a restart.
	void testClaimsAndRevocation(const fs::path& work)
	{
		std::cout << "Token claims and revocation\n";

		const fs::path dir = work / "revocation";
		fs::create_directories(dir);
		const fs::path dbFile = dir / "auth.db";
		// The schema without auth_token_revocation: opening the database must create that table.
		createSchema(dbFile);
		const fs::path authXml = dir / "auth.xml";
		writeFile(authXml, "<Authentication><DB><Connector><Type>SQLite</Type><ConnString>" + dbFile.string()
			+ "</ConnString></Connector></DB></Authentication>");

		const auto cfg = rws::AuthHandler::create(authXml);
		check(cfg.first == rws::sdk::ExecRes::OK, "the database opens, and auth_token_revocation is created: " + cfg.second);
		check(rws::AuthHandler::createUser("alice", "a long enough password").first == rws::sdk::ExecRes::OK, "alice is created");
		check(rws::AuthHandler::createUser("bob", "another long password").first == rws::sdk::ExecRes::OK, "bob is created");

		// Issuer: the default is auth0, and an invalid value is refused without changing it.
		check(rws::JWTHandler::issuer() == "auth0", "the default issuer is auth0");
		check(!rws::JWTHandler::setIssuer(""), "an empty issuer is refused");
		check(!rws::JWTHandler::setIssuer(std::string(257, 'x')), "an issuer of 257 characters is refused");
		check(rws::JWTHandler::setIssuer("rws-selftest"), "a valid issuer is set");

		const auto aliceLogin = rws::AuthHandler::authenticate("alice", "a long enough password");
		const auto bobLogin = rws::AuthHandler::authenticate("bob", "another long password");
		check(aliceLogin.first == rws::sdk::ExecRes::OK && bobLogin.first == rws::sdk::ExecRes::OK, "both users log in");
		const std::string aliceBefore = aliceLogin.second;
		const std::string bobToken = bobLogin.second;

		check(rws::JWTHandler::accept(aliceBefore), "a fresh token is accepted");
		check(rws::JWTHandler::issuedAt(aliceBefore).has_value(), "the token carries iat");
		const auto idBefore = rws::JWTHandler::tokenId(aliceBefore);
		check(idBefore.has_value() && idBefore->size() == 32, "the token carries a 32-character jti");
		check(rws::JWTHandler::tokenId(bobToken) != idBefore, "two tokens have different jti values");

		// Revocation: every token of alice issued up to now is refused, and bob's tokens are not affected.
		check(rws::AuthHandler::revokeTokens("alice").first == rws::sdk::ExecRes::OK, "revokeTokens accepts alice");
		check(!rws::JWTHandler::accept(aliceBefore), "a token issued before the revocation is refused at once");
		check(rws::JWTHandler::accept(bobToken), "the tokens of another user are not affected");
		check(rws::AuthHandler::revokeTokens("nobody").first != rws::sdk::ExecRes::OK, "revokeTokens refuses an unknown user");
		check(rws::AuthHandler::revokeTokens("").first != rws::sdk::ExecRes::OK, "revokeTokens refuses an empty user");

		// A token issued after the revocation is accepted. Times are whole seconds, so wait past the second.
		std::this_thread::sleep_for(std::chrono::milliseconds(1100));
		const auto aliceAfter = rws::AuthHandler::authenticate("alice", "a long enough password").second;
		check(rws::JWTHandler::accept(aliceAfter), "a token issued after the revocation is accepted");
		check(!rws::JWTHandler::accept(aliceBefore), "the earlier token stays refused");
		check(rws::JWTHandler::tokenId(aliceAfter) != idBefore, "the new token has its own jti");

		// Restart: a new handler on the same database reads the revocation back.
		check(rws::AuthHandler::create(authXml).first == rws::sdk::ExecRes::OK, "the database is opened again");
		check(rws::AuthHandler::syncAuthorization().first == rws::sdk::ExecRes::OK, "the revocations are loaded from the database");
		check(!rws::JWTHandler::accept(aliceBefore), "the revocation survives a restart");
		check(rws::JWTHandler::accept(aliceAfter), "the token issued after the revocation still works after a restart");

		// The table used by SIGHUP replaces the previous one: with no revocation, the old token is valid again.
		rws::JWTHandler::setRevocations({});
		check(rws::JWTHandler::accept(aliceBefore), "setRevocations replaces the table");
		check(rws::AuthHandler::syncAuthorization().first == rws::sdk::ExecRes::OK, "syncAuthorization reloads the table");
		check(!rws::JWTHandler::accept(aliceBefore), "the next synchronization restores the revocation");

		// A token from another issuer is refused when the configured issuer changes.
		rws::JWTHandler::setIssuer("another-issuer");
		check(!rws::JWTHandler::accept(aliceAfter), "a token with another issuer is refused");
		rws::JWTHandler::setIssuer("auth0");
	}

	/// Pure rules: method names, route patterns, the route table and the policy file reader.
	void testRoutesAndPolicyFile(const fs::path& work)
	{
		std::cout << "Routes, methods and the policy file\n";

		check(rws::methodFromString("DELETE") == rws::METHOD::DELETE_, "methodFromString reads DELETE");
		check(!rws::methodFromString("delete"), "methodFromString is case-sensitive");
		check(rws::methodToString(rws::METHOD::DELETE_) == "DELETE", "methodToString writes DELETE");

		check(rws::matchRoute("/users/:id", "/users/42"), "a :param segment matches one segment");
		check(!rws::matchRoute("/users/:id", "/users/"), "a :param segment does not match an empty segment");
		check(!rws::matchRoute("/users/:id", "/users/42/x"), "a :param segment does not match two segments");
		check(!rws::matchRoute("/users", "/users/"), "a trailing slash makes a different path");
		check(rws::matchRoute("/auth/v1/login", "/auth/v1/login"), "a literal route matches itself");
		check(!rws::matchRoute("/a/b", "/a/c"), "a literal route does not match another path");

		rws::RouteTable table;
		table.add(rws::METHOD::GET, "/users/:id", "app:crm:users:read");
		table.add(rws::METHOD::POST, "/users/:id", "app:crm:users:write");
		const auto* hit = table.find(rws::METHOD::POST, "/users/7");
		check(hit && hit->permission == "app:crm:users:write", "find selects the route by method");
		check(table.find(rws::METHOD::DELETE_, "/users/7") == nullptr, "find returns nullptr for an unregistered method");

		const fs::path good = work / "good.csv";
		writeFile(good, "# comment line\n\np, *, /auth/v1/login, POST\n  p , rws_admin , app:crm:users:read , GET  # trailing\ng, alice, rws_admin\n");
		rws::PolicySnapshot snapshot;
		std::string error;
		check(rws::parsePolicyFile(good, snapshot, error), "a valid policy file is read");
		check(snapshot.policies.size() == 2 && snapshot.groupings.size() == 1, "the rules are counted");
		check(snapshot.policies.size() == 2 && snapshot.policies[1].role == "rws_admin"
			&& snapshot.policies[1].permission == "app:crm:users:read" && snapshot.policies[1].method == "GET",
			"fields are trimmed and the comment is ignored");

		const fs::path badMethod = work / "bad_method.csv";
		writeFile(badMethod, "p, rws_admin, x, FETCH\n");
		rws::PolicySnapshot unchanged;
		check(!rws::parsePolicyFile(badMethod, unchanged, error) && error.find("FETCH") != std::string::npos,
			"an unknown method is reported with its name");
		check(unchanged.policies.empty(), "a file with an error adds no rule");

		const fs::path badType = work / "bad_type.csv";
		writeFile(badType, "p, a, b, GET\nx, a, b\n");
		check(!rws::parsePolicyFile(badType, unchanged, error) && error.find(":2:") != std::string::npos,
			"an unknown rule type names its line");
		check(unchanged.policies.empty(), "a file with a later error adds no rule from earlier lines");

		check(!rws::parsePolicyFile(work / "missing.csv", unchanged, error), "a missing policy file is an error");
	}

#ifdef RWS_WITH_CASBIN
	/// The model of config/ACL/acl.conf, written to the work folder so that the test does not depend on the repository.
	constexpr const char* kAclModel = R"(
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = (r.sub == p.sub || g(r.sub, p.sub)) && r.obj == p.obj && r.act == p.act
)";

	/// Points AuthHandler at a fresh authentication database in @p dir, as a server start does.
	bool openFreshAuth(const fs::path& dir)
	{
		fs::create_directories(dir);
		const fs::path dbFile = dir / "auth.db";
		createSchema(dbFile);
		const fs::path authXml = dir / "auth.xml";
		writeFile(authXml, "<Authentication><DB><Connector><Type>SQLite</Type><ConnString>" + dbFile.string()
			+ "</ConnString></Connector></DB></Authentication>");
		return rws::AuthHandler::create(authXml).first == rws::sdk::ExecRes::OK;
	}

	/// Installs a Casbin back end, as a server start does, and loads the grants of the database into it.
	bool installCasbin(const fs::path& modelFile)
	{
		rws::AuthorizationHandler::init(std::make_shared<rws::AuthorizationHandlerCasbin>(modelFile.string()));
		return rws::AuthHandler::syncAuthorization().first == rws::sdk::ExecRes::OK;
	}

	void testAuthorization(const fs::path& work)
	{
		std::cout << "Authorization (Casbin, grants from the database)\n";

		const fs::path model = work / "acl.conf";
		writeFile(model, kAclModel);

		const fs::path dir = work / "authz";
		check(openFreshAuth(dir), "a fresh authentication database is opened");
		check(installCasbin(model), "the back end is installed from an empty database");
		check(rws::AuthHandler::createUser("alice", "a long enough password").first == rws::sdk::ExecRes::OK, "alice is created");
		check(rws::AuthHandler::createRole("rws_admin").first == rws::sdk::ExecRes::OK, "the role rws_admin is created");

		const fs::path seed = work / "groups.csv";
		writeFile(seed, "p, *, /auth/v1/login, POST\np, rws_admin, app:crm:users:read, GET\ng, alice, rws_admin\n");
		check(rws::AuthHandler::importSeed(seed).first == rws::sdk::ExecRes::OK, "the seed is imported into an empty database");

		check(rws::AuthorizationHandler::isAuthorized("*", "/auth/v1/login", "POST"), "anonymous POST to the login route is allowed");
		check(!rws::AuthorizationHandler::isAuthorized("*", "/auth/v1/login", "GET"), "anonymous GET to the login route is denied");
		check(rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:read", "GET"), "a member of the role is allowed");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:read", "POST"), "the method must match");
		check(!rws::AuthorizationHandler::isAuthorized("bob", "app:crm:users:read", "GET"), "a user without a role is denied");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:delete", "GET"), "an unknown permission is denied");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "", "GET"), "an empty permission (no <Permission>) is denied");

		check(rws::AuthHandler::createUser("rws_admin", "a long enough password").first == rws::sdk::ExecRes::OK,
			"a user may have the name of a role");
		check(!rws::AuthorizationHandler::isAuthorized("rws_admin", "app:crm:users:read", "GET"),
			"a user named like a role does not inherit the role's rules");

		// Changes made through the facade reach the back end at once.
		check(rws::AuthHandler::removeUserRole("alice", "rws_admin").first == rws::sdk::ExecRes::OK, "a role is removed from alice");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:read", "GET"), "a removed membership is denied at once");
		check(rws::AuthHandler::setUserRole("alice", "rws_admin").first == rws::sdk::ExecRes::OK, "the role is assigned again");
		check(rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:read", "GET"), "a new membership is allowed at once");

		check(rws::AuthHandler::setRolePermission("rws_admin", "app:crm:users:write", "POST", true).first == rws::sdk::ExecRes::OK,
			"a grant is added");
		check(rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:write", "POST"), "a new grant is allowed at once");
		check(rws::AuthHandler::setRolePermission("rws_admin", "app:crm:users:write", "POST", true).first == rws::sdk::ExecRes::OK,
			"the same grant twice is accepted");
		rws::PolicySnapshot snapshot;
		check(rws::AuthHandler::readGrants(snapshot).first == rws::sdk::ExecRes::OK, "the grants can be read back");
		size_t writeRows = 0;
		for (const auto& p : snapshot.policies)
			writeRows += (p.permission == "app:crm:users:write" && p.role == "rws_admin") ? 1 : 0;
		check(writeRows == 1, "a grant added twice is stored once");

		check(rws::AuthHandler::setRolePermission("rws_admin", "app:crm:users:write", "POST", false).first == rws::sdk::ExecRes::OK,
			"a grant is removed");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:write", "POST"), "a removed grant is denied at once");
		check(rws::AuthHandler::setRolePermission("rws_admin", "x", "FETCH", true).first == rws::sdk::ExecRes::WRONGDATA,
			"an unknown method is refused");

		// Reserved names: the anonymous subject cannot be a user, a role or a member of a role.
		check(rws::AuthHandler::createUser("*", "pwd").first != rws::sdk::ExecRes::OK, "createUser refuses the reserved name");
		check(rws::AuthHandler::createRole("*").first != rws::sdk::ExecRes::OK, "createRole refuses the reserved name");
		check(rws::AuthHandler::setUserRole("alice", "*").first != rws::sdk::ExecRes::OK, "setUserRole refuses the anonymous role");
		check(rws::AuthHandler::setUserRole("*", "rws_admin").first != rws::sdk::ExecRes::OK, "setUserRole refuses the anonymous user");
		const fs::path reservedSeed = work / "reserved_seed.csv";
		writeFile(reservedSeed, "g, *, rws_admin\n");
		check(rws::AuthHandler::importSeed(reservedSeed).first != rws::sdk::ExecRes::OK, "a seed with the reserved name is refused");

		// Deleting a role removes its grants and memberships, so a role created later with the same name starts empty.
		check(rws::AuthHandler::deleteRole("rws_admin").first == rws::sdk::ExecRes::OK, "the role is deleted");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:read", "GET"), "a deleted role grants nothing");
		check(rws::AuthHandler::createRole("rws_admin").first == rws::sdk::ExecRes::OK, "the role is created again");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:read", "GET"), "a new role with an old name starts empty");

		// Restart: a new back end and a new start-up load give the same answers, because the grants are in the database.
		check(rws::AuthHandler::setRolePermission("rws_admin", "app:crm:users:read", "GET", true).first == rws::sdk::ExecRes::OK,
			"the grant is restored before the restart");
		check(rws::AuthHandler::setUserRole("alice", "rws_admin").first == rws::sdk::ExecRes::OK, "alice is a member again");
		check(rws::AuthHandler::create(dir / "auth.xml").first == rws::sdk::ExecRes::OK,
			"the authentication database is opened again, as after a restart");
		check(installCasbin(model), "the back end is installed again from the database");
		check(rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:read", "GET"), "grants survive a restart");
		check(rws::AuthorizationHandler::isAuthorized("*", "/auth/v1/login", "POST"), "anonymous rules survive a restart");

		// Seeding into a database that already has grants changes nothing.
		check(rws::AuthHandler::importSeed(seed).first == rws::sdk::ExecRes::OK, "a seed on a non-empty database is not an error");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:write", "POST"),
			"the seed does not add rules to a non-empty database");

		// Deleting a user removes the membership.
		check(rws::AuthHandler::deleteUser("alice").first == rws::sdk::ExecRes::OK, "alice is deleted");
		check(!rws::AuthorizationHandler::isAuthorized("alice", "app:crm:users:read", "GET"), "a deleted user is denied");

		// Several request threads checking while the grants are reloaded: the back end must not crash or lose its rules.
		check(rws::AuthHandler::createUser("carol", "another password").first == rws::sdk::ExecRes::OK, "carol is created");
		check(rws::AuthHandler::setUserRole("carol", "rws_admin").first == rws::sdk::ExecRes::OK, "carol joins rws_admin");
		std::atomic<int> wrong{ 0 };
		std::vector<std::thread> readers;
		for (int t = 0; t < 4; ++t)
		{
			readers.emplace_back([&wrong] {
				for (int i = 0; i < 500; ++i)
				{
					if (!rws::AuthorizationHandler::isAuthorized("carol", "app:crm:users:read", "GET"))
						++wrong;
				}
			});
		}
		for (int i = 0; i < 20; ++i)
			rws::AuthHandler::syncAuthorization();
		for (auto& th : readers)
			th.join();
		check(wrong.load() == 0, "concurrent checks during reloads keep the answer");
	}
#endif  // RWS_WITH_CASBIN

	void testNoBackEnd()
	{
		std::cout << "No authorization back end\n";
		rws::AuthorizationHandler::init(nullptr);
		check(!rws::AuthorizationHandler::isInstalled(), "no back end is installed");
		check(!rws::AuthorizationHandler::isAuthorized("*", "/auth/v1/login", "POST"), "every request is denied without a back end");
		check(rws::AuthHandler::syncAuthorization().first == rws::sdk::ExecRes::OK,
			"syncAuthorization is a no-op without a back end");
	}

	void testConfig(const fs::path& work)
	{
		std::cout << "Configuration readers\n";

		const fs::path dbFile = work / "db.db";
		createSchema(dbFile);

		const fs::path dbXml = work / "db.xml";
		writeFile(dbXml, "<DB><Connector><Type>SQLite</Type><ConnString>" + dbFile.string() + "</ConnString></Connector></DB>");

		rws::DbHandler db;
		check(db.create(dbXml).first == rws::sdk::ExecRes::OK, "db.xml creates a session");
		check(db.getConnection() != nullptr, "connection is available after create()");

		writeFile(work / "bad.xml", "<DB><Connector><Type>SQLite</Type></Connector></DB>");
		rws::DbHandler broken;
		check(broken.create(work / "bad.xml").first != rws::sdk::ExecRes::OK, "db.xml without ConnString is refused");
	}

	void testFilesystemLayout(const fs::path& work)
	{
		std::cout << "Filesystem layout\n";

		const fs::path base = work / "base";
		fs::create_directories(base / "config");
		fs::create_directories(base / "apps");
		writeFile(base / "config" / "server.xml", "<Server><Name>localhost</Name><Port>18080</Port></Server>");
		writeFile(base / "config" / "db.xml", "<DB/>");

		rws::FileSystemHandler fsh(base);
		check(!fsh.getCfgXmlFile().empty(), "server.xml is found");
		check(!fsh.getAuthXmlFile().empty(), "auth.xml path is set even when the file is missing");
		check(!fs::exists(fsh.getAuthXmlFile()), "auth.xml is optional");
	}
}

/**
 * @brief Runs every self-test check.
 * @return 0 when all checks pass, 1 otherwise.
 */
int main()
{
	const fs::path work = fs::temp_directory_path() / "rws_selftest";
	std::error_code ec;
	fs::remove_all(work, ec);
	fs::create_directories(work);

	testJson();
	testAuthAndJwt(work);
	testClaimsAndRevocation(work);
	testRoutesAndPolicyFile(work);
	testNoBackEnd();
#ifdef RWS_WITH_CASBIN
	testAuthorization(work);
#endif
	testConfig(work);
	testFilesystemLayout(work);

	fs::remove_all(work, ec);

	std::cout << (g_failures == 0 ? "All checks passed\n" : "Some checks failed\n");
	return g_failures == 0 ? 0 : 1;
}
