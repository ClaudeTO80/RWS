/**
 * @file AuthorizationHandler.h
 * @brief Authorization back end interface, the optional Casbin implementation, and the static access point.
 * @details The back ends do not own the grants: they hold a copy, given to them by reload() from the authentication
 * database (see Policy.h). Subjects are user names, the anonymous subject "*", and roles; a permission is the name
 * of a service ("app:<application>:<permission>") or the path of a route added with RWS::addGet() and the other methods.
 * The Casbin implementation is compiled only when the build defines RWS_WITH_CASBIN, which the RWS_ENABLE_CASBIN
 * CMake option does. Without a back end, every request is denied.
 */
#pragma once

#include <memory>
#include <mutex>
#include <string>

#include "RwsSdk/Policy.h"

#ifdef RWS_WITH_CASBIN
#include "casbin/casbin.h"
#endif

namespace rws
{
	/// Interface of an authorization back end.
	class AuthorizationClass
	{
	public:
		virtual ~AuthorizationClass() = default;
		/// @param user       Subject: the user name, or "*" for anonymous requests.
		/// @param permission Permission name of the route (see RouteEntry).
		/// @param action     HTTP method.
		/// @return true when the subject may use the permission with the method.
		virtual bool isAuthorized(const std::string& user, const std::string& permission, const std::string& action) = 0;
		/// Replaces every rule and membership of the back end with the given snapshot.
		/// @return true when the snapshot was installed.
		virtual bool reload(const PolicySnapshot& snapshot) = 0;
	};

#ifdef RWS_WITH_CASBIN
	/// Authorization back end based on casbin-cpp. The model comes from a file (config/ACL/acl.conf); the rules
	/// come from reload().
	/// @details The Casbin enforcer is not thread-safe: its Enforce() writes to a shared evaluator. Every call
	///          therefore takes the same mutex, and reload() replaces the rules atomically with respect to it.
	class AuthorizationHandlerCasbin : public AuthorizationClass
	{
	public:
		/// Creates an enforcer from a model file, without rules.
		/// @param model Path of the Casbin model (config/ACL/acl.conf).
		explicit AuthorizationHandlerCasbin(const std::string& model);
		/// @copydoc AuthorizationClass::isAuthorized
		bool isAuthorized(const std::string& user, const std::string& permission, const std::string& action) override;
		/// @copydoc AuthorizationClass::reload
		bool reload(const PolicySnapshot& snapshot) override;
	private:
		std::shared_ptr<casbin::Enforcer> m_e{ nullptr };  ///< The enforcer.
		std::mutex m_mutex;                                ///< Serializes every use of m_e.
	};
#endif  // RWS_WITH_CASBIN

	/// Static access point to the installed authorization back end. Without one, every request is denied.
	/// @note init() is meant to run before the server starts serving; the pointer is not replaced afterwards.
	class AuthorizationHandler
	{
	public:
		/// Installs a back end. Replaces the previous one.
		/// @param h The back end.
		/// @return @p h.
		static std::shared_ptr<AuthorizationClass> init(std::shared_ptr<AuthorizationClass> h);
		/// @return true when a back end is installed.
		static bool isInstalled();
		/// @return false when no back end is installed.
		static bool isAuthorized(const std::string& user, const std::string& permission, const std::string& action);
		/// @return false when no back end is installed.
		static bool reload(const PolicySnapshot& snapshot);
	private:
		static std::shared_ptr<AuthorizationClass> m_h;  ///< The installed back end, or nullptr.
	};
}
