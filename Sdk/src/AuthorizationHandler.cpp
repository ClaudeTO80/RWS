/**
 * @file AuthorizationHandler.cpp
 * @brief Implementation of the Casbin authorization back end (when enabled) and of the static access point.
 */
#include "RwsSdk/AuthorizationHandler.h"

#include <fstream>
#include <sstream>

#ifdef RWS_WITH_CASBIN
#include "casbin/casbin.h"
#endif

std::shared_ptr<rws::AuthorizationClass> rws::AuthorizationHandler::m_h{ nullptr };

#ifdef RWS_WITH_CASBIN
rws::AuthorizationHandlerCasbin::AuthorizationHandlerCasbin(const std::string& conf)
{
	m_e = std::make_shared<casbin::Enforcer>(conf, "");
}

rws::AuthorizationHandlerCasbin::AuthorizationHandlerCasbin(const std::string& conf, const std::string& policy)
{
	//casbin::Enforcer e(conf, policy);
	m_e = std::make_shared<casbin::Enforcer>(conf, policy);
	//m_e->AddPolicy({ "*", "/auth/v1/login", "POST" });
	//m_e->AddPolicy({ "*", "/ping/v1/call", "GET" });
	//m_e->AddGroupingPolicy();
	/*m_e = std::make_shared<casbin::Enforcer>();
	std::shared_ptr<casbin::Model> model=casbin::Model::NewModelFromFile(conf);
	m_e->SetModel(model);*/
}

void rws::AuthorizationHandlerCasbin::loadPolicies(const std::filesystem::path& policyFile)
{
	std::ifstream infile(policyFile);
	std::string line;
	while (std::getline(infile, line))
	{
		std::vector<std::string> vv;

		std::istringstream f(line);
		size_t pos = line.find("#");
		if (pos != std::string::npos)
			line = line.substr(0, pos);

		if (!line.empty())
		{
			std::string s;
			std::string pol("");
			while (std::getline(f, s, ','))
			{
				if (pol.empty())
					pol = s;
				else
					vv.push_back(s);
			}

			if (pol == "p")
				m_e->AddPolicy(vv);
			/*if (pol == "g")
				m_e->AddNamedGroupingPolicy(vv);*/
		}
	}
}

//void rws::AuthorizationHandlerCasbin::addPolicies(const PoliciesValues::PoliciesVector& values)
//{
//	std::for_each(values.begin(), values.end(), [&](const PoliciesValues::PolicyValues& curr)
//		{
//			m_e->AddPolicy(curr);
//		});
//}
//
//void rws::AuthorizationHandlerCasbin::addPolicy(const PoliciesValues::PolicyValues& values)
//{
//	m_e->AddPolicy(values);
//}

bool rws::AuthorizationHandlerCasbin::addUserToGroup(const std::string& usr, const std::string& grp)
{
	return m_e->AddGroupingPolicy({ usr,grp });
}

bool rws::AuthorizationHandlerCasbin::removeUserFromGroup(const std::string& usr, const std::string& grp)
{
	return m_e->RemoveGroupingPolicy({ usr,grp });
}

bool rws::AuthorizationHandlerCasbin::isAuthorized(const std::string& user, const std::string& path, const std::string& action)
{
	return m_e->Enforce({ user,path,action });
}

bool rws::AuthorizationHandlerCasbin::addPolicy(const std::vector<std::string>& values)
{
	return m_e->AddPolicy(values);
}

#endif  // RWS_WITH_CASBIN

std::shared_ptr<rws::AuthorizationClass> rws::AuthorizationHandler::init(std::shared_ptr<rws::AuthorizationClass> h)
{
	m_h = h;
	return m_h;
}

bool rws::AuthorizationHandler::isAuthorized(const std::string& user, const std::string& path, const std::string& action)
{
	return	m_h.get()
			? m_h->isAuthorized(user, path, action)
			: false;
}

bool rws::AuthorizationHandler::addPolicy(const std::vector<std::string>& values)
{
	return	m_h.get()
			? m_h->addPolicy(values)
			: false;
}

bool rws::AuthorizationHandler::addUserToGroup(const std::string& usr, const std::string& grp)
{
	return	m_h.get()
			? m_h->addUserToGroup(usr, grp)
			: false;
}

bool rws::AuthorizationHandler::removeUserFromGroup(const std::string& usr, const std::string& grp)
{
	return	m_h.get()
			? m_h->removeUserFromGroup(usr, grp)
			: false;
}



