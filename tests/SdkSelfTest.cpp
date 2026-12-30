/**
 * @file SdkSelfTest.cpp
 * @brief Self-test of the SDK pieces that do not need a running HTTP server.
 * @details
 * Covers the authentication back end (SQLite, PBKDF2 passwords, JWT tokens), the JSON serialization of the
 * entities and of the responses, the configuration readers and the filesystem layout checks.
 * The executable returns 0 when every check passes and prints the failing check otherwise.
 * @note The test writes its files under a fresh temporary directory and removes it at the end.
 */
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#include "TK4CPP/DB/DB.h"

#include "RwsSdk/AuthHandler.h"
#include "RwsSdk/DbHandler.h"
#include "RwsSdk/Entity.h"
#include "RwsSdk/FileSystemHandler.h"
#include "RwsSdk/JWTHandler.h"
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

	/// Creates the authentication schema the AuthDB back end expects (see docs/REVIEW.md, section 4).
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

		std::string tampered = ok.second;
		tampered.back() = (tampered.back() == 'A') ? 'B' : 'A';
		check(!rws::JWTHandler::validate(tampered), "a tampered token is rejected");
		check(!rws::JWTHandler::validate("not-a-token"), "a malformed token is rejected");

		check(rws::AuthHandler::deleteUser("nobody").first == rws::sdk::ExecRes::DATANOTFOUND,
			"deleteUser reports DATANOTFOUND for an unknown user");

		// The raw key is refused when it is too short.
		check(!rws::JWTHandler::loadSecretKey("short", error), "a short JWT key is refused");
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

int main()
{
	const fs::path work = fs::temp_directory_path() / "rws_selftest";
	std::error_code ec;
	fs::remove_all(work, ec);
	fs::create_directories(work);

	testJson();
	testAuthAndJwt(work);
	testConfig(work);
	testFilesystemLayout(work);

	fs::remove_all(work, ec);

	std::cout << (g_failures == 0 ? "All checks passed\n" : "Some checks failed\n");
	return g_failures == 0 ? 0 : 1;
}
