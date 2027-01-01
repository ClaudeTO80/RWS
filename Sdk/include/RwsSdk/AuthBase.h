/**
 * @file AuthBase.h
 * @brief Abstract authentication back end: user, role and permission management, and JWT issuing.
 */
#pragma once

#include <chrono>
#include <map>
#include <vector>
#include <string>

#include "RwsSdk/Common.h"
#include "RwsSdk/Entity.h"
#include "RwsSdk/Policy.h"
#include "RwsSdk/SDK.h"

namespace rws
{
	/// Base class of the authentication back ends.
	/// authenticate() checks the credentials through authenticateInternal() and, on success, issues a JWT that
	/// carries the user name and the user's roles (see JWTHandler). The management methods are implemented by
	/// each back end (for example AuthDB).
	/// @note The roles in the token are informational. Authorization reads the current memberships from the
	///       database, so a revoked role stops working at the next reload, not when the token expires.
	class AuthBase
	{
	public:
		/// Kind of the entity that a role or a user action applies to.
		enum class SUBTYPE
		{
			USER,  ///< A user.
			ROLE,  ///< A role.
		};

		/// Action of a user-role or role-permission change.
		enum class USERROLEACTION
		{
			ADD,     ///< Add the role or the permission.
			REMOVE,  ///< Remove the role or the permission.
		};

		/*enum class ACTION
		{
			GET,
			POST,
			DELETE_,
			PUT,
		};*/

		/// Passes the configuration values to the back end.
		/// @param values Back-end specific values; AuthDB expects {connector, connection string}.
		void init(const std::vector<std::string>& values);

		/// Checks the credentials and, on success, returns a signed token.
		/// @param uname User name.
		/// @param cred  Password.
		/// @return {OK, token} on success; otherwise the error code and a message.
		ActionRes authenticate(const std::string& uname, const std::string& cred);

		/// @name Back-end operations
		/// Each returns an ActionRes. Implementations report DATANOTFOUND for missing entries and
		/// DATAALREADYDEFINED for duplicates.
		/// @{

		/// Creates a user.
		/// @param uname User name. @param pwd Password. @param data Reserved for extra data; currently unused.
		virtual ActionRes createUser(const std::string& uname, const std::string& pwd, const std::string& data) = 0;
		/// Deletes a user and its role assignments.
		virtual ActionRes deleteUser(const std::string& uname) = 0;
		/// Creates a role.
		virtual ActionRes createRole(const std::string& rolename) = 0;
		/// Deletes a role.
		virtual ActionRes removeRole(const std::string& rolename) = 0;
		/// Adds or removes a permission of a role on a resource and an HTTP method.
		virtual ActionRes setRolePermission(const std::string& rolename, const std::string& resource, METHOD action, USERROLEACTION roleAction) = 0;
		/// Adds or removes a role of a user.
		virtual ActionRes changeUserRole(const std::string& uname, const std::string& rolename, USERROLEACTION action) = 0;
		/// Lists the roles of a user.
		/// @param uname User name.
		/// @param[out] roles Role names.
		virtual ActionRes getUserRoles(const std::string& uname, std::vector<std::string>& roles) = 0;
		/// Replaces the password of a user.
		virtual ActionRes update(const std::string& uname, const std::string& pwd, const std::string& data) = 0;
		/// Deletes a user after checking the password.
		virtual ActionRes remove(const std::string& uname, const std::string& pwd, const std::string& data) = 0;
		/// Assigns a role to a user.
		virtual ActionRes setUserRole(const std::string& user, const std::string& rolename) = 0;
		/// Removes a role from a user.
		virtual ActionRes removeUserRole(const std::string& user, const std::string& rolename) = 0;
		/// Fills @p users with the user named @p user only.
		virtual ActionRes getUsers(rws::UserSet& users, const std::string& user) = 0;
		/// Fills @p users with all users.
		virtual ActionRes getUsers(rws::UserSet& users) = 0;
		/// Fills @p roles with all roles.
		virtual ActionRes getRoles(rws::RoleSet& roles) = 0;
		/// Reads every grant (the permissions of the roles, including those of "*") and every membership.
		/// @param[out] snapshot Replaced with the grants on success.
		virtual ActionRes readGrants(rws::PolicySnapshot& snapshot) = 0;
		/// Records that the tokens of a user issued up to now must be refused. Tokens issued later are not affected.
		/// A second call moves the time forward. The user must exist.
		virtual ActionRes revokeTokens(const std::string& uname) = 0;
		/// Reads the revocation time of every user that has one.
		/// @param[out] revoked Replaced with the map from username to the revocation time, in seconds since the epoch.
		virtual ActionRes readRevocations(std::map<std::string, std::chrono::seconds>& revoked) = 0;
		/// @}

	protected:
		/// Back-end specific initialization, called by init().
		virtual void initInternal(const std::vector<std::string>& values) = 0;
		/// Back-end specific credential check, called by authenticate().
		/// @return OK when the credentials are valid.
		virtual ActionRes authenticateInternal(const std::string& uname, const std::string& cred) = 0;
	private:
		/// Creates the token for a user.
		/// @return The signed token (see JWTHandler::create() for the key requirement).
		std::string createJWT(const std::string& uname, const std::vector<std::string>& roles);
	};

}
