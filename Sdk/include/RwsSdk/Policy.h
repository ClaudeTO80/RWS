/**
 * @file Policy.h
 * @brief The authorization grants as stored in the authentication database, and the policy file reader.
 * @details The authentication database is the single source of truth for authorization:
 * auth_role_permissions holds the grants (role, permission, method) and auth_user_roles holds the memberships
 * (user, role). A PolicySnapshot is a copy of both tables, pushed to the authorization back end after every change.
 */
#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace rws
{
	/// One grant: the role (or the anonymous subject "*") may use the permission with the method.
	struct PolicyRule
	{
		std::string role;        ///< Role name, or "*" for anonymous requests.
		std::string permission;  ///< Permission name, for example "app:crm:users:read" or "/auth/v1/login".
		std::string method;      ///< HTTP method, as in methodToString().
	};

	/// One membership: the user belongs to the role.
	struct GroupingRule
	{
		std::string user;  ///< User name.
		std::string role;  ///< Role name.
	};

	/// The grants and memberships at one point in time.
	struct PolicySnapshot
	{
		std::vector<PolicyRule> policies;     ///< Rows of auth_role_permissions.
		std::vector<GroupingRule> groupings;  ///< Rows of auth_user_roles.
	};

	/// Reads a policy file (the format of config/ACL/groups.csv).
	/// @details Each line is either `p, subject, permission, METHOD` or `g, user, role`. Fields are comma separated
	///          and spaces around them are ignored; "#" starts a comment; empty lines are skipped.
	/// @param file  The file to read.
	/// @param[out] out Rules are appended to it; it is left unchanged when an error is found.
	/// @param[out] error Names the file and the line when a line cannot be read.
	/// @return true when every line was read.
	bool parsePolicyFile(const std::filesystem::path& file, PolicySnapshot& out, std::string& error);
}
