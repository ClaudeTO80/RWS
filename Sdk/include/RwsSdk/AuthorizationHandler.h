#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#ifdef RWS_WITH_CASBIN
#include "casbin/casbin.h"
#endif

namespace rws
{
	class AuthorizationClass
	{
	public:
		virtual bool isAuthorized(const std::string& user, const std::string& path, const std::string& action) = 0;
		virtual bool addPolicy(const std::vector<std::string>& values) = 0;
		virtual bool addUserToGroup(const std::string& usr, const std::string& grp) = 0;
		virtual bool removeUserFromGroup(const std::string& usr, const std::string& grp) = 0;
	};

#ifdef RWS_WITH_CASBIN
	class AuthorizationHandlerCasbin : public AuthorizationClass
	{
	public:

		AuthorizationHandlerCasbin(const std::string& conf);
		AuthorizationHandlerCasbin(const std::string& conf, const std::string& policy);
		void loadPolicies(const std::filesystem::path& policyFile);
		//void addPolicies(const PoliciesValues::PoliciesVector& values);
		//void addPolicy(const PoliciesValues::PolicyValues& values);
		bool isAuthorized(const std::string& user, const std::string& path, const std::string& action) override;
		bool addPolicy(const std::vector<std::string>& values) override;
		bool addUserToGroup(const std::string& usr, const std::string& grp) override;
		bool removeUserFromGroup(const std::string& usr, const std::string& grp) override;
	private:
		std::shared_ptr<casbin::Enforcer> m_e{ nullptr };
	};
#endif  // RWS_WITH_CASBIN

	/// Static access point to the installed authorization back end. Without one, every request is denied.
	class AuthorizationHandler
	{
	public:

		static std::shared_ptr<AuthorizationClass> init(std::shared_ptr<AuthorizationClass> h);
		static bool isAuthorized(const std::string& user, const std::string& path, const std::string& action);
		static bool addPolicy(const std::vector<std::string>& values);
		static bool addUserToGroup(const std::string& usr, const std::string& grp);
		static bool removeUserFromGroup(const std::string& usr, const std::string& grp);
	private:
		static std::shared_ptr<AuthorizationClass> m_h;
	};
}
//std::shared_ptr<AuthorizationClass> AuthorizationHandler::m_h{ nullptr };