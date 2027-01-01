/**
 * @file RwsAdmin.cpp
 * @brief Administrator command line of RWS: assigns roles, grants and revokes permissions, and shows who may use a
 *        permission. It works on the authentication database named by config/auth.xml.
 * @details Usage: RwsAdmin <base-folder> <command> [arguments]
 *          - assign <user> <role>            adds a user to a role
 *          - unassign <user> <role>          removes a user from a role
 *          - grant <role> <permission> <METHOD>   lets the role use the permission with the method
 *          - revoke <role> <permission> <METHOD>  removes that grant
 *          - who-can <permission> <METHOD>   lists the roles and users that may use it
 *          - revoke-tokens <user>            refuses every token of the user issued up to now
 *          - show                            lists every grant and membership
 *          The role "*" stands for the anonymous requests (for example, the login route).
 *          The running server reads the database at start-up and on SIGHUP: send it SIGHUP after a change.
 *          Relative paths in auth.xml are resolved from the working directory, as for the server.
 * @return 0 on success, 1 on usage errors, 2 when the database cannot be used or a change is refused.
 */
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "TK4CPP/Logging/LogManager.h"

#include "RwsSdk/AuthHandler.h"
#include "RwsSdk/Common.h"
#include "RwsSdk/Policy.h"

namespace
{
	constexpr int exitOk = 0;
	constexpr int exitUsage = 1;
	constexpr int exitFailed = 2;

	void usage(const char* program)
	{
		std::cerr << "Usage: " << program << " <base-folder> <command> [arguments]\n"
			<< "  assign <user> <role>\n"
			<< "  unassign <user> <role>\n"
			<< "  grant <role> <permission> <METHOD>\n"
			<< "  revoke <role> <permission> <METHOD>\n"
			<< "  who-can <permission> <METHOD>\n"
			<< "  revoke-tokens <user>\n"
			<< "  show\n"
			<< "  METHOD is one of GET, POST, PUT, PATCH, DELETE, OPTIONS. The role \"*\" is the anonymous subject.\n"
			<< "  The server applies the change on its next start or after SIGHUP.\n";
	}

	/// Prints the outcome of a change and returns the process exit code.
	int finish(const rws::ActionRes& result)
	{
		if (result.first != rws::sdk::ExecRes::OK)
		{
			std::cerr << "Error: " << result.second << '\n';
			return exitFailed;
		}
		std::cout << "OK";
		if (!result.second.empty() && result.second != "OK")
			std::cout << ": " << result.second;
		std::cout << '\n';
		return exitOk;
	}

	/// Lists the roles and users that may use @p permission with @p method.
	int whoCan(const rws::PolicySnapshot& snapshot, const std::string& permission, const std::string& method)
	{
		std::set<std::string> roles;
		for (const auto& p : snapshot.policies)
		{
			if (p.permission == permission && p.method == method)
				roles.insert(p.role);
		}

		std::cout << "Anonymous requests: " << (roles.count(std::string(rws::anonymousSubject)) ? "allowed" : "denied") << '\n';
		std::cout << "Roles: ";
		for (const auto& r : roles)
		{
			if (r != rws::anonymousSubject)
				std::cout << r << ' ';
		}
		std::cout << '\n';

		std::set<std::string> users;
		for (const auto& g : snapshot.groupings)
		{
			if (roles.count(g.role))
				users.insert(g.user);
		}
		std::cout << "Users:";
		for (const auto& u : users)
			std::cout << ' ' << u;
		std::cout << '\n';
		return exitOk;
	}

	int show(const rws::PolicySnapshot& snapshot)
	{
		std::cout << "Grants (role, permission, method):\n";
		for (const auto& p : snapshot.policies)
			std::cout << "  " << p.role << ", " << p.permission << ", " << p.method << '\n';
		std::cout << "Memberships (user, role):\n";
		for (const auto& g : snapshot.groupings)
			std::cout << "  " << g.user << ", " << g.role << '\n';
		return exitOk;
	}
}

int main(int argc, char** argv)
{
	// Closes the authentication connection before the process exits (see AuthHandler::close()).
	struct AuthCloser
	{
		~AuthCloser() { rws::AuthHandler::close(); }
	} authCloser;

	if (argc < 3)
	{
		usage(argv[0]);
		return exitUsage;
	}

	// Errors only on the console: the administrator sees what the database layer reports.
	TK4CPP::Logging::LogManager::instance().init(
		TK4CPP::Logging::LogConfig::consoleOnly(TK4CPP::Logging::Level::Warn)
			.withPattern("[%Y-%m-%d %H:%M:%S.%e] [%n] [%^%l%$] %v"));

	const std::filesystem::path baseDir(argv[1]);
	const std::string command = argv[2];
	const std::vector<std::string> args(argv + 3, argv + argc);

	const auto argsAre = [&](size_t n) {
		if (args.size() == n)
			return true;
		std::cerr << "Command '" << command << "' takes " << n << " argument(s)\n";
		usage(argv[0]);
		return false;
	};

	const auto authFile = baseDir / "config" / "auth.xml";
	if (const auto r = rws::AuthHandler::create(authFile); r.first != rws::sdk::ExecRes::OK)
	{
		std::cerr << "Error: " << r.second << '\n';
		return exitFailed;
	}

	if (command == "assign" && argsAre(2))
		return finish(rws::AuthHandler::setUserRole(args[0], args[1]));
	if (command == "unassign" && argsAre(2))
		return finish(rws::AuthHandler::removeUserRole(args[0], args[1]));
	if (command == "grant" && argsAre(3))
		return finish(rws::AuthHandler::setRolePermission(args[0], args[1], args[2], true));
	if (command == "revoke" && argsAre(3))
		return finish(rws::AuthHandler::setRolePermission(args[0], args[1], args[2], false));

	if (command == "revoke-tokens" && argsAre(1))
		return finish(rws::AuthHandler::revokeTokens(args[0]));

	if (command == "who-can" && argsAre(2))
	{
		rws::PolicySnapshot snapshot;
		if (const auto r = rws::AuthHandler::readGrants(snapshot); r.first != rws::sdk::ExecRes::OK)
			return finish(r);
		return whoCan(snapshot, args[0], args[1]);
	}

	if (command == "show" && argsAre(0))
	{
		rws::PolicySnapshot snapshot;
		if (const auto r = rws::AuthHandler::readGrants(snapshot); r.first != rws::sdk::ExecRes::OK)
			return finish(r);
		return show(snapshot);
	}

	if (command != "assign" && command != "unassign" && command != "grant" && command != "revoke"
		&& command != "revoke-tokens" && command != "who-can" && command != "show")
		std::cerr << "Unknown command: " << command << '\n';
	usage(argv[0]);
	return exitUsage;
}
