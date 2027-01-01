/**
 * @file AuthHandler.h
 * @brief Static facade over the configured authentication back end.
 */
#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "RwsSdk/SDK.h"
#include "RwsSdk/Entity.h"
#include "RwsSdk/Policy.h"

namespace rws
{
	class AuthBase;

	/// Static facade over the configured authentication back end.
	/// Every call returns FAILED when create() has not configured a back end.
	/// Each change of a grant or a membership (setUserRole, removeUserRole, deleteUser, deleteRole and
	/// setRolePermission) refreshes the authorization back end from the database when it succeeds.
	class AuthHandler
	{
	public:
		/// Reads `<Authentication><DB><Connector>` from auth.xml and creates the back end. A missing file is an error.
		/// @param xmlFileName Path of auth.xml.
		/// @return OK on success; FAILED with a message otherwise.
		static ActionRes create(const std::filesystem::path& xmlFileName);
		/// @copydoc create(const std::filesystem::path&)
		static ActionRes create(const std::string& xmlFileName);
		/// @param user User name. @param cred Password.
		/// @return {OK, token} on success.
		static ActionRes authenticate(const std::string& user, const std::string& cred);
		/// Creates a user.
		static ActionRes createUser(const std::string& user, const std::string& cred);
		/// Creates a role.
		static ActionRes createRole(const std::string& rolename);
		/// Deletes a user, with its memberships.
		static ActionRes deleteUser(const std::string& username);
		/// Deletes a role, with its grants and memberships.
		static ActionRes deleteRole(const std::string& rolename);
		/// Assigns a role to a user.
		static ActionRes setUserRole(const std::string& user, const std::string& rolename);
		/// Removes a role from a user.
		static ActionRes removeUserRole(const std::string& user, const std::string& rolename);
		/// Fills @p users with all users.
		static ActionRes getUsers(rws::UserSet& users);
		/// Fills @p roles with all roles.
		static ActionRes getRoles(rws::RoleSet& roles);
		/// Adds or removes a grant: the role (or "*") may use the permission with the method.
		/// @param method HTTP method, upper case ("GET", "DELETE", ...).
		/// @param add    true to add the grant, false to remove it.
		static ActionRes setRolePermission(const std::string& rolename, const std::string& permission, const std::string& method, bool add);
		/// Copies the grants and the memberships out of the database.
		static ActionRes readGrants(PolicySnapshot& snapshot);
		/// Refuses the tokens of a user issued up to now. The running server applies it at its next synchronization
		/// (start-up, SIGHUP, or the change itself when it runs in the same process).
		static ActionRes revokeTokens(const std::string& user);
		/// Pushes the grants of the database to the authorization back end, and the token revocations to JWTHandler.
		/// Used at start-up and on SIGHUP. The revocations are loaded even when no authorization back end is installed.
		/// @return OK when the back end holds the current grants, or when no back end is installed.
		static ActionRes syncAuthorization();
		/// Releases the back end and its database connection. Call it before the process exits: the connection must be
		/// closed while the database library is still alive, not during static destruction.
		static void close();
		/// Imports the rules of a policy file (see parsePolicyFile()) when the database has no grant at all.
		/// When it has any, the file is ignored and the result says so. Reserved names are refused before anything is written.
		/// @return OK with a message on success; FAILED with the reason otherwise.
		static ActionRes importSeed(const std::filesystem::path& policyFile);
	private:
		static std::shared_ptr<AuthBase> m_authClass;  ///< The configured back end; nullptr until create() succeeds.
	};
}
