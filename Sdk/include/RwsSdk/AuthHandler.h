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

namespace rws
{
	class AuthBase;

	/// Static facade over the configured authentication back end.
	/// Every call returns FAILED when create() has not configured a back end.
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
		/// Deletes a user.
		static ActionRes deleteUser(const std::string& username);
		/// Deletes a role.
		static ActionRes deleteRole(const std::string& rolename);
		/// Assigns a role to a user.
		static ActionRes setUserRole(const std::string& user, const std::string& rolename);
		/// Removes a role from a user.
		static ActionRes removeUserRole(const std::string& user, const std::string& rolename);
		/// Fills @p users with all users.
		static ActionRes getUsers(rws::UserSet& users);
		/// Fills @p roles with all roles.
		static ActionRes getRoles(rws::RoleSet& roles);

	private:
		static std::shared_ptr<AuthBase> m_authClass;  ///< The configured back end; nullptr until create() succeeds.
	};
}
