/**
 * @file AuthHandler.cpp
 * @brief Implementation of rws::AuthHandler, the static facade over the authentication back end.
 */
#include "RwsSdk/AuthHandler.h"
#include "RwsSdk/AuthDB.h"
#include "RwsSdk/AuthBase.h"
#include "RwsSdk/AuthorizationHandler.h"
#include "RwsSdk/Common.h"
#include "RwsSdk/JWTHandler.h"
#include "RwsSdk/Log.h"
#include "RwsSdk/XmlUtil.h"

std::shared_ptr<rws::AuthBase> rws::AuthHandler::m_authClass{ nullptr };

namespace
{
	using Status = rws::sdk::ExecRes;
	using Res = rws::ActionRes;

	Res notInitialized()
	{
		return { Status::FAILED, "Authentication back end is not configured" };
	}

	Res ok()
	{
		return { Status::OK, "OK" };
	}

	Res okWith(const std::string& message)
	{
		return { Status::OK, message };
	}

	/// Pushes the grants to the authorization back end after a change attempt. It runs whatever the result is:
	/// a call can change some rows and still report an error, and the back end must not keep the old rules.
	/// A failure of the refresh is logged; it does not replace the result of the change.
	void refreshAfterChange()
	{
		if (auto r = rws::AuthHandler::syncAuthorization(); r.first != Status::OK)
			rws::log::warn() << "Authorization not refreshed after a change: " << r.second;
	}
}

void rws::AuthHandler::close()
{
	m_authClass.reset();
}

rws::ActionRes rws::AuthHandler::create(const std::string& xmlFileName)
{
	return create(std::filesystem::path(xmlFileName));
}

rws::ActionRes rws::AuthHandler::create(const std::filesystem::path& xmlFileName)
{
	if (!std::filesystem::exists(xmlFileName))
		return { sdk::ExecRes::FAILED, "File " + xmlFileName.string() + " cannot be found" };

	auto doc = xml::load(xmlFileName);
	if (!doc)
		return { sdk::ExecRes::FAILED, "File " + xmlFileName.string() + " is not a valid XML document" };

	auto root = doc->root();
	const std::string dbType = xml::text(root, "DB/Connector/Type");
	const std::string dbConnString = xml::text(root, "DB/Connector/ConnString");

	if (dbType.empty() || dbConnString.empty())
		return { sdk::ExecRes::FAILED, "Authentication DB connector (Type and ConnString) is missing" };

	std::string error;
	m_authClass = FactoryAuthDB::create({ dbType, dbConnString }, error);
	if (!m_authClass)
		return { sdk::ExecRes::FAILED, "Authentication back end not created: " + error };

	return { sdk::ExecRes::OK, "OK" };
}

rws::ActionRes rws::AuthHandler::authenticate(const std::string& user, const std::string& cred)
{
	return m_authClass ? m_authClass->authenticate(user, cred) : notInitialized();
}

rws::ActionRes rws::AuthHandler::createUser(const std::string& user, const std::string& cred)
{
	return m_authClass ? m_authClass->createUser(user, cred, "") : notInitialized();
}

rws::ActionRes rws::AuthHandler::createRole(const std::string& rolename)
{
	return m_authClass ? m_authClass->createRole(rolename) : notInitialized();
}

rws::ActionRes rws::AuthHandler::deleteUser(const std::string& username)
{
	if (!m_authClass)
		return notInitialized();
	auto r = m_authClass->deleteUser(username);
	refreshAfterChange();
	return r;
}

rws::ActionRes rws::AuthHandler::deleteRole(const std::string& rolename)
{
	if (!m_authClass)
		return notInitialized();
	auto r = m_authClass->removeRole(rolename);
	refreshAfterChange();
	return r;
}

rws::ActionRes rws::AuthHandler::setUserRole(const std::string& user, const std::string& rolename)
{
	if (!m_authClass)
		return notInitialized();
	auto r = m_authClass->setUserRole(user, rolename);
	refreshAfterChange();
	return r;
}

rws::ActionRes rws::AuthHandler::removeUserRole(const std::string& user, const std::string& rolename)
{
	if (!m_authClass)
		return notInitialized();
	auto r = m_authClass->removeUserRole(user, rolename);
	refreshAfterChange();
	return r;
}

rws::ActionRes rws::AuthHandler::getUsers(rws::UserSet& users)
{
	return m_authClass ? m_authClass->getUsers(users) : notInitialized();
}

rws::ActionRes rws::AuthHandler::getRoles(rws::RoleSet& roles)
{
	return m_authClass ? m_authClass->getRoles(roles) : notInitialized();
}

rws::ActionRes rws::AuthHandler::setRolePermission(const std::string& rolename, const std::string& permission, const std::string& method, bool add)
{
	if (!m_authClass)
		return notInitialized();

	const auto parsed = methodFromString(method);
	if (!parsed)
		return { sdk::ExecRes::WRONGDATA, "Unknown HTTP method: " + method };

	const auto action = add ? AuthBase::USERROLEACTION::ADD : AuthBase::USERROLEACTION::REMOVE;
	auto r = m_authClass->setRolePermission(rolename, permission, *parsed, action);
	refreshAfterChange();
	return r;
}

rws::ActionRes rws::AuthHandler::readGrants(PolicySnapshot& snapshot)
{
	return m_authClass ? m_authClass->readGrants(snapshot) : notInitialized();
}

rws::ActionRes rws::AuthHandler::revokeTokens(const std::string& user)
{
	if (!m_authClass)
		return notInitialized();
	auto r = m_authClass->revokeTokens(user);
	refreshAfterChange();
	return r;
}

rws::ActionRes rws::AuthHandler::syncAuthorization()
{
	if (!m_authClass)
		return notInitialized();

	// The revocations are loaded first and on every path: a token revoked by RwsAdmin must be refused even in a build
	// without an authorization back end. A failed read keeps the table the server already has.
	JWTHandler::RevocationTable revoked;
	if (auto r = m_authClass->readRevocations(revoked); r.first != Status::OK)
		return r;
	JWTHandler::setRevocations(revoked);

	if (!AuthorizationHandler::isInstalled())
		return ok();  // nothing to refresh: every request is denied by the build

	PolicySnapshot snapshot;
	if (auto r = m_authClass->readGrants(snapshot); r.first != Status::OK)
		return r;

	if (!AuthorizationHandler::reload(snapshot))
		return { Status::FAILED, "The authorization back end did not accept the policies" };
	return ok();
}

rws::ActionRes rws::AuthHandler::importSeed(const std::filesystem::path& policyFile)
{
	if (!m_authClass)
		return notInitialized();

	PolicySnapshot seed;
	std::string error;
	if (!parsePolicyFile(policyFile, seed, error))
		return { Status::FAILED, error };

	// Refuse the whole file before writing: a half-imported seed would not be imported again.
	for (const auto& g : seed.groupings)
	{
		if (g.user == anonymousSubject || g.role == anonymousSubject)
			return { Status::WRONGDATA, "The reserved name " + std::string(anonymousSubject) + " cannot be a member of a role" };
	}
	for (const auto& p : seed.policies)
	{
		if (!methodFromString(p.method))
			return { Status::WRONGDATA, "Unknown HTTP method in the seed: " + p.method };
	}

	PolicySnapshot current;
	if (auto r = m_authClass->readGrants(current); r.first != Status::OK)
		return r;
	if (!current.policies.empty() || !current.groupings.empty())
		return okWith("the authorization database already has grants: " + policyFile.string() + " is not imported");

	// A failure part-way leaves the rows already written: they are kept, and the back end is refreshed to match them.
	for (const auto& p : seed.policies)
	{
		auto r = m_authClass->setRolePermission(p.role, p.permission, *methodFromString(p.method), AuthBase::USERROLEACTION::ADD);
		if (r.first != Status::OK)
		{
			refreshAfterChange();
			return r;
		}
	}
	for (const auto& g : seed.groupings)
	{
		auto r = m_authClass->setUserRole(g.user, g.role);
		if (r.first != Status::OK)
		{
			refreshAfterChange();
			return r;
		}
	}

	refreshAfterChange();
	return okWith("imported " + std::to_string(seed.policies.size()) + " grants and " + std::to_string(seed.groupings.size()) + " memberships from " + policyFile.string());
}
