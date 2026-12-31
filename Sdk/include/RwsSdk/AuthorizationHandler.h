/**
 * @file AuthorizationHandler.h
 * @brief Authorization back-end interface, the optional Casbin implementation, and the static access point.
 * @details The Casbin implementation is compiled only when the build defines RWS_WITH_CASBIN, which the
 * RWS_ENABLE_CASBIN CMake option does. Without a back end, every request is denied.
 */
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
	/// Interface of an authorization back end.
	class AuthorizationClass
	{
	public:
		/// @param user   Subject: the user name, or "*" for anonymous requests.
		/// @param path   Requested route.
		/// @param action HTTP method.
		/// @return true when the subject may perform the action on the path.
		virtual bool isAuthorized(const std::string& user, const std::string& path, const std::string& action) = 0;
		/// Adds a policy rule.
		/// @param values Rule fields, in the order of the model.
		virtual bool addPolicy(const std::vector<std::string>& values) = 0;
		/// Adds a user to a group (role).
		virtual bool addUserToGroup(const std::string& usr, const std::string& grp) = 0;
		/// Removes a user from a group (role).
		virtual bool removeUserFromGroup(const std::string& usr, const std::string& grp) = 0;
	};

#ifdef RWS_WITH_CASBIN
	/// Authorization back end based on casbin-cpp. The model and the policies come from files.
	class AuthorizationHandlerCasbin : public AuthorizationClass
	{
	public:
		/// Creates an enforcer from a model file, without policies.
		/// @param conf Path of the Casbin model (ACL/acl.conf).
		AuthorizationHandlerCasbin(const std::string& conf);
		/// Creates an enforcer from a model file and a policy file.
		/// @param conf   Path of the Casbin model.
		/// @param policy Path of the policy file.
		AuthorizationHandlerCasbin(const std::string& conf, const std::string& policy);
		/// Loads the "p" lines of a policy file. Lines are comma separated; "#" starts a comment.
		/// @param policyFile Path of the file.
		void loadPolicies(const std::filesystem::path& policyFile);
		//void addPolicies(const PoliciesValues::PoliciesVector& values);
		//void addPolicy(const PoliciesValues::PolicyValues& values);
		/// @copydoc AuthorizationClass::isAuthorized
		bool isAuthorized(const std::string& user, const std::string& path, const std::string& action) override;
		/// @copydoc AuthorizationClass::addPolicy
		bool addPolicy(const std::vector<std::string>& values) override;
		/// @copydoc AuthorizationClass::addUserToGroup
		bool addUserToGroup(const std::string& usr, const std::string& grp) override;
		/// @copydoc AuthorizationClass::removeUserFromGroup
		bool removeUserFromGroup(const std::string& usr, const std::string& grp) override;
	private:
		std::shared_ptr<casbin::Enforcer> m_e{ nullptr };  ///< The enforcer.
	};
#endif  // RWS_WITH_CASBIN

	/// Static access point to the installed authorization back end. Without one, every request is denied.
	class AuthorizationHandler
	{
	public:
		/// Installs a back end. Replaces the previous one.
		/// @param h The back end.
		/// @return @p h.
		static std::shared_ptr<AuthorizationClass> init(std::shared_ptr<AuthorizationClass> h);
		/// @return false when no back end is installed.
		static bool isAuthorized(const std::string& user, const std::string& path, const std::string& action);
		/// @return false when no back end is installed.
		static bool addPolicy(const std::vector<std::string>& values);
		/// @return false when no back end is installed.
		static bool addUserToGroup(const std::string& usr, const std::string& grp);
		/// @return false when no back end is installed.
		static bool removeUserFromGroup(const std::string& usr, const std::string& grp);
	private:
		static std::shared_ptr<AuthorizationClass> m_h;  ///< The installed back end, or nullptr.
	};
}
//std::shared_ptr`<AuthorizationClass>` AuthorizationHandler::m_h{ nullptr };
