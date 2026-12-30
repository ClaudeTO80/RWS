#pragma once

#include <vector>
#include <string>

#include "RwsSdk/Common.h"
#include "RwsSdk/Entity.h"
#include "RwsSdk/SDK.h"

namespace rws
{
	class AuthBase
	{
	public:


		enum class SUBTYPE
		{
			USER,
			ROLE,
		};

		enum class USERROLEACTION
		{
			ADD,
			REMOVE,
		};

		/*enum class ACTION
		{
			GET,
			POST,
			DELETE_,
			PUT,
		};*/

		void init(const std::vector<std::string>& values);
		ActionRes authenticate(const std::string& uname, const std::string& cred);

		virtual ActionRes createUser(const std::string& uname, const std::string& pwd, const std::string& data) = 0;
		virtual ActionRes deleteUser(const std::string& uname) = 0;
		virtual ActionRes createRole(const std::string& rolename) = 0;
		virtual ActionRes removeRole(const std::string& rolename)=0;
		virtual ActionRes setRolePermission(const std::string& rolename, const std::string& resource, METHOD action, USERROLEACTION roleAction) = 0;
		virtual ActionRes changeUserRole(const std::string& uname, const std::string& rolename, USERROLEACTION action) = 0;
		virtual ActionRes getUserRoles(const std::string& uname, std::vector<std::string>& roles) = 0;
		virtual ActionRes update(const std::string& uname, const std::string& pwd, const std::string& data) = 0;
		virtual ActionRes remove(const std::string& uname, const std::string& pwd, const std::string& data) = 0;
		virtual ActionRes setUserRole(const std::string& user, const std::string& rolename) = 0;
		virtual ActionRes removeUserRole(const std::string& user, const std::string& rolename) = 0;
		virtual ActionRes getUsers(rws::UserSet& users, const std::string& user) = 0;
		virtual ActionRes getUsers(rws::UserSet& users) = 0;
		virtual ActionRes getRoles(rws::RoleSet& roles) = 0;
	protected:
		virtual void initInternal(const std::vector<std::string>& values) = 0;
		virtual ActionRes authenticateInternal(const std::string& uname, const std::string& cred) = 0;
	private:
		std::string createJWT(const std::string& uname, const std::vector<std::string>& roles);
	};

}
