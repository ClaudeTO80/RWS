/**
 * @file AuthorizationHandler.cpp
 * @brief Implementation of the Casbin authorization back end (when enabled) and of the static access point.
 */
#include "RwsSdk/AuthorizationHandler.h"

#include "RwsSdk/Common.h"

std::shared_ptr<rws::AuthorizationClass> rws::AuthorizationHandler::m_h{ nullptr };

#ifdef RWS_WITH_CASBIN
namespace
{
	// Users and roles live in one namespace in Casbin: the prefixes keep a user named like a role
	// from inheriting that role's rules. The anonymous subject is never prefixed.
	std::string userSubject(const std::string& user)
	{
		return user == rws::anonymousSubject ? std::string(rws::anonymousSubject) : "user:" + user;
	}

	std::string roleSubject(const std::string& role)
	{
		return role == rws::anonymousSubject ? std::string(rws::anonymousSubject) : "role:" + role;
	}
}

rws::AuthorizationHandlerCasbin::AuthorizationHandlerCasbin(const std::string& model)
{
	m_e = std::make_shared<casbin::Enforcer>(model, "");
}

bool rws::AuthorizationHandlerCasbin::isAuthorized(const std::string& user, const std::string& permission, const std::string& action)
{
	std::scoped_lock lock(m_mutex);
	return m_e->Enforce({ userSubject(user), permission, action });
}

bool rws::AuthorizationHandlerCasbin::reload(const PolicySnapshot& snapshot)
{
	std::scoped_lock lock(m_mutex);
	m_e->ClearPolicy();
	for (const auto& p : snapshot.policies)
		m_e->AddPolicy({ roleSubject(p.role), p.permission, p.method });
	for (const auto& g : snapshot.groupings)
		m_e->AddGroupingPolicy({ userSubject(g.user), roleSubject(g.role) });
	return true;
}
#endif  // RWS_WITH_CASBIN

std::shared_ptr<rws::AuthorizationClass> rws::AuthorizationHandler::init(std::shared_ptr<rws::AuthorizationClass> h)
{
	m_h = h;
	return m_h;
}

bool rws::AuthorizationHandler::isInstalled()
{
	return m_h != nullptr;
}

bool rws::AuthorizationHandler::isAuthorized(const std::string& user, const std::string& permission, const std::string& action)
{
	return m_h ? m_h->isAuthorized(user, permission, action) : false;
}

bool rws::AuthorizationHandler::reload(const PolicySnapshot& snapshot)
{
	return m_h ? m_h->reload(snapshot) : false;
}
