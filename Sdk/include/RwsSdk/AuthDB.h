/**
 * @file AuthDB.h
 * @brief SQL-backed authentication back end (AuthDB) and its factory.
 */
#pragma once

#include <memory>
#include <mutex>

#include "TK4CPP/DB/Connection.h"

#include "RwsSdk/AuthBase.h"
#include "RwsSdk/Entity.h"

namespace rws
{
	/// SQL-backed authentication (SQLite through TK4CPP::DB).
	/// Passwords are stored as PBKDF2-SHA256 PHC strings (TK4CPP::Crypto); the legacy salt column is kept empty.
	/// Every public operation holds an internal mutex, because a TK4CPP::DB connection is not thread-safe.
	/// The tables are auth_user, auth_role, auth_user_roles and auth_role_permissions. This class does not
	/// create them: the schema is managed by hand (see TODO.md, section 3.2).
	/// The names "*" (rws::anonymousSubject) is reserved: it cannot be a user or a role assigned to a user.
	/// As a role in auth_role_permissions it holds the rules of the anonymous requests.
	class AuthDB : public AuthBase
	{
	public:
		/// Verifies a password against the stored hash. Unknown users and wrong passwords give the same message.
		ActionRes authenticateInternal(const std::string& uname, const std::string& cred) override;
		/// Creates a user with a hashed password.
		ActionRes createUser(const std::string& uname, const std::string& pwd, const std::string& data) override;
		/// Deletes a user and its role links in one transaction.
		ActionRes deleteUser(const std::string& uname) override;
		/// Creates a role.
		ActionRes createRole(const std::string& rolename) override;
		/// Deletes a role.
		ActionRes removeRole(const std::string& rolename) override;
		/// Adds or removes a row of auth_role_permissions for a role, resource and HTTP method.
		ActionRes setRolePermission(const std::string& rolename, const std::string& resource, METHOD action, USERROLEACTION roleAction) override;
		/// Adds or removes a role of a user. Same as setUserRole() and removeUserRole().
		ActionRes changeUserRole(const std::string& uname, const std::string& rolename, USERROLEACTION action) override;
		/// Replaces the password of a user.
		ActionRes update(const std::string& uname, const std::string& pwd, const std::string& data) override;
		/// Deletes a user after checking its password.
		ActionRes remove(const std::string& uname, const std::string& pwd, const std::string& data) override;
		/// Assigns a role to a user.
		ActionRes setUserRole(const std::string& user, const std::string& rolename) override;
		/// Removes a role from a user.
		ActionRes removeUserRole(const std::string& user, const std::string& rolename) override;
		/// Lists the roles of a user.
		ActionRes getUserRoles(const std::string& uname, std::vector<std::string>& roles) override;
		/// Fills @p users with all users.
		ActionRes getUsers(rws::UserSet& users) override;
		/// Fills @p users with the user named @p user only.
		ActionRes getUsers(rws::UserSet& users, const std::string& user) override;
		/// Fills @p roles with all roles.
		ActionRes getRoles(rws::RoleSet& roles) override;
		/// Reads auth_role_permissions and auth_user_roles, the input of the authorization back end.
		ActionRes readGrants(rws::PolicySnapshot& snapshot) override;
		/// Stores the current time as the revocation time of a user, in auth_token_revocation.
		ActionRes revokeTokens(const std::string& uname) override;
		/// Reads auth_token_revocation.
		ActionRes readRevocations(std::map<std::string, std::chrono::seconds>& revoked) override;

	protected:
		/// Opens the connection from {connector, connection string}.
		/// @throws std::invalid_argument when the values are missing or the database cannot be opened.
		void initInternal(const std::vector<std::string>& values) override;

	private:
		std::shared_ptr<TK4CPP::DB::IConnection> m_conn{ nullptr };  ///< Connection to the authentication database.
		mutable std::mutex m_mutex;                                  ///< Serializes access to m_conn.
	};

	/// Creates an AuthDB from {connector, connection string}: connector is "SQLite" (see openConnection()).
	class FactoryAuthDB
	{
	public:
		/// Returns nullptr and sets @p error when the connector is not supported or the database cannot be opened.
		/// @param values {connector, connection string}.
		/// @param[out] error Human-readable reason on failure.
		static std::shared_ptr<AuthDB> create(const std::vector<std::string>& values, std::string& error);
	};
}
