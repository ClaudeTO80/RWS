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
		/// Reads <Authentication><DB><Connector> from auth.xml and creates the back end. A missing file is an error.
		static ActionRes create(const std::filesystem::path& xmlFileName);
		static ActionRes create(const std::string& xmlFileName);

		static ActionRes authenticate(const std::string& user, const std::string& cred);
		static ActionRes createUser(const std::string& user, const std::string& cred);
		static ActionRes createRole(const std::string& rolename);
		static ActionRes deleteUser(const std::string& username);
		static ActionRes deleteRole(const std::string& rolename);
		static ActionRes setUserRole(const std::string& user, const std::string& rolename);
		static ActionRes removeUserRole(const std::string& user, const std::string& rolename);
		static ActionRes getUsers(rws::UserSet& users);
		static ActionRes getRoles(rws::RoleSet& roles);

	private:
		static std::shared_ptr<AuthBase> m_authClass;
	};
}
