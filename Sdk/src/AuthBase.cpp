/**
 * @file AuthBase.cpp
 * @brief Implementation of rws::AuthBase: credential check followed by token issuing.
 */
#include "RwsSdk/AuthBase.h"
#include "RwsSdk/JWTHandler.h"

void rws::AuthBase::init(const std::vector<std::string>& values)
{
	initInternal(values);
}

rws::ActionRes rws::AuthBase::authenticate(const std::string& uname, const std::string& cred)
{
	ActionRes output({ rws::sdk::ExecRes::FAILED, "" });
	ActionRes ret = authenticateInternal(uname, cred);

	if (ret.first == rws::sdk::ExecRes::OK)
	{
		std::vector<std::string> roles;
		getUserRoles(uname, roles);
		output.first = ret.first;
		output.second = createJWT(uname, roles);
	}
	else
	{
		output.second = ret.second;
	}

	return output;
}

std::string rws::AuthBase::createJWT(const std::string& uname, const std::vector<std::string>& roles)
{
	return rws::JWTHandler::create(uname, roles);
}
