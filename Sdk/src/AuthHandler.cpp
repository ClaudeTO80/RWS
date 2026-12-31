/**
 * @file AuthHandler.cpp
 * @brief Implementation of rws::AuthHandler, the static facade over the authentication back end.
 */
#include "RwsSdk/AuthHandler.h"
#include "RwsSdk/AuthDB.h"
#include "RwsSdk/AuthBase.h"
#include "RwsSdk/XmlUtil.h"

std::shared_ptr<rws::AuthBase> rws::AuthHandler::m_authClass{ nullptr };

namespace
{
	rws::ActionRes notInitialized()
	{
		return { rws::sdk::ExecRes::FAILED, "Authentication back end is not configured" };
	}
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
	return m_authClass ? m_authClass->deleteUser(username) : notInitialized();
}

rws::ActionRes rws::AuthHandler::deleteRole(const std::string& rolename)
{
	return m_authClass ? m_authClass->removeRole(rolename) : notInitialized();
}

rws::ActionRes rws::AuthHandler::setUserRole(const std::string& user, const std::string& rolename)
{
	return m_authClass ? m_authClass->setUserRole(user, rolename) : notInitialized();
}

rws::ActionRes rws::AuthHandler::removeUserRole(const std::string& user, const std::string& rolename)
{
	return m_authClass ? m_authClass->removeUserRole(user, rolename) : notInitialized();
}

rws::ActionRes rws::AuthHandler::getUsers(rws::UserSet& users)
{
	return m_authClass ? m_authClass->getUsers(users) : notInitialized();
}

rws::ActionRes rws::AuthHandler::getRoles(rws::RoleSet& roles)
{
	return m_authClass ? m_authClass->getRoles(roles) : notInitialized();
}
