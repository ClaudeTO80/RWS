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
	class AuthDB : public AuthBase
	{
	public:
		ActionRes authenticateInternal(const std::string& uname, const std::string& cred) override;
		ActionRes createUser(const std::string& uname, const std::string& pwd, const std::string& data) override;
		ActionRes deleteUser(const std::string& uname) override;
		ActionRes createRole(const std::string& rolename) override;
		ActionRes removeRole(const std::string& rolename) override;
		ActionRes setRolePermission(const std::string& rolename, const std::string& resource, METHOD action, USERROLEACTION roleAction) override;
		ActionRes changeUserRole(const std::string& uname, const std::string& rolename, USERROLEACTION action) override;
		ActionRes update(const std::string& uname, const std::string& pwd, const std::string& data) override;
		ActionRes remove(const std::string& uname, const std::string& pwd, const std::string& data) override;
		ActionRes setUserRole(const std::string& user, const std::string& rolename) override;
		ActionRes removeUserRole(const std::string& user, const std::string& rolename) override;
		ActionRes getUserRoles(const std::string& uname, std::vector<std::string>& roles) override;
		ActionRes getUsers(rws::UserSet& users) override;
		ActionRes getUsers(rws::UserSet& users, const std::string& user) override;
		ActionRes getRoles(rws::RoleSet& roles) override;

	protected:
		void initInternal(const std::vector<std::string>& values) override;

	private:
		std::shared_ptr<TK4CPP::DB::IConnection> m_conn{ nullptr };
		mutable std::mutex m_mutex;
	};

	/// Creates an AuthDB from {connector, connection string}: connector is "SQLite" (see openConnection()).
	class FactoryAuthDB
	{
	public:
		/// Returns nullptr and sets @p error when the connector is not supported or the database cannot be opened.
		static std::shared_ptr<AuthDB> create(const std::vector<std::string>& values, std::string& error);
	};
}
