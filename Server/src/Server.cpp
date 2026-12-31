/**
 * @file Server.cpp
 * @brief Entry point of the RWS server executable: argument handling, bootstrap administrator and pre-routing
 *        authorization.
 */
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>

#include "RwsSdk/Rws.h"
#include "RwsSdk/SDK.h"
#include "RwsSdk/AuthHandler.h"
#include "RwsSdk/AuthorizationHandler.h"
#include "RwsSdk/JWTHandler.h"
#include "RwsSdk/Log.h"

namespace
{
	/// Subject used by the authorization policies for requests without a bearer token.
	constexpr std::string_view anonymousSubject = "*";
	constexpr std::string_view bearerPrefix = "Bearer ";

	/// Creates an administrator when RWS_BOOTSTRAP_ADMIN_USER and RWS_BOOTSTRAP_ADMIN_PASSWORD are set.
	/// Nothing is created otherwise: the server does not ship with a default account.
	bool bootstrapAdmin()
	{
		const char* user = std::getenv("RWS_BOOTSTRAP_ADMIN_USER");
		const char* password = std::getenv("RWS_BOOTSTRAP_ADMIN_PASSWORD");
		if (!user || !password || !*user || !*password)
			return true;

		constexpr const char* adminRole = "rws_admin";

		// The role and the user may already exist from a previous start: that is not an error.
		if (auto r = rws::AuthHandler::createRole(adminRole); r.first != rws::sdk::ExecRes::OK)
			rws::log::warn() << "Role " << adminRole << " not created: " << r.second;

		if (auto r = rws::AuthHandler::createUser(user, password); r.first != rws::sdk::ExecRes::OK)
			rws::log::warn() << "User " << user << " not created: " << r.second;

		if (auto r = rws::AuthHandler::setUserRole(user, adminRole); r.first != rws::sdk::ExecRes::OK)
			rws::log::warn() << "Role not assigned: " << r.second;

		if (!rws::AuthorizationHandler::addUserToGroup(user, adminRole))
			rws::log::warn() << "Group membership not added for " << user;

		return true;
	}

	void onException(const httplib::Request&, httplib::Response& res, std::exception_ptr ep)
	{
		try
		{
			if (ep)
				std::rethrow_exception(ep);
		}
		catch (const std::exception& e)
		{
			rws::sdk::populateResponse(res, e);
		}
		catch (...)
		{
			rws::sdk::populateResponse(res, 500, "Unknown error", rws::sdk::ContentType::TEXT_PLAIN);
		}
	}

	/// Authentication and authorization for every request, before routing.
	httplib::Server::HandlerResponse preRouting(const httplib::Request& req, httplib::Response& res)
	{
		res.set_header("Access-Control-Allow-Origin", "*");

		if (req.method == "OPTIONS")
		{
			res.set_header("Access-Control-Allow-Headers", "*");
			res.set_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
			rws::sdk::populateResponse(res, 200, "", rws::sdk::ContentType::TEXT_PLAIN);
			return httplib::Server::HandlerResponse::Handled;
		}

		// User of the request: empty when there is no bearer token.
		std::string user;
		const std::string authHeader = req.get_header_value("Authorization");
		if (authHeader.starts_with(bearerPrefix))
		{
			const std::string token = authHeader.substr(bearerPrefix.size());
			if (!rws::JWTHandler::validate(token))
			{
				rws::sdk::populateResponse(res, 401, "Authentication bearer token is not valid", rws::sdk::ContentType::TEXT_PLAIN);
				return httplib::Server::HandlerResponse::Handled;
			}

			user = rws::JWTHandler::getUser(token);
			if (user.empty())
			{
				rws::sdk::populateResponse(res, 401, "Authentication bearer token does not contain a username", rws::sdk::ContentType::TEXT_PLAIN);
				return httplib::Server::HandlerResponse::Handled;
			}
		}

		// Policies match the path without the query string.
		const std::string subject = user.empty() ? std::string(anonymousSubject) : user;
		if (rws::AuthorizationHandler::isAuthorized(subject, req.path, req.method))
			return httplib::Server::HandlerResponse::Unhandled;

		if (user.empty())
		{
			res.set_header("WWW-Authenticate", "Bearer");
			rws::sdk::populateResponse(res, 401, "Authentication required", rws::sdk::ContentType::TEXT_PLAIN);
		}
		else
		{
			rws::sdk::populateResponse(res, 403, "User is not authorized to access this resource", rws::sdk::ContentType::TEXT_PLAIN);
		}
		return httplib::Server::HandlerResponse::Handled;
	}
}

/**
 * @brief Server entry point.
 * @param argc Number of command-line arguments; one argument (the base folder) is expected.
 * @param argv Command-line arguments: argv[1] is the base folder.
 * @return 0 when the server stops normally, non-zero on configuration or start-up errors.
 */
int main(int argc, char** argv)
{
	// Console output with a flush after every record: a line written before a kill is not lost.
	TK4CPP::Logging::LogManager::instance().init(
		TK4CPP::Logging::LogConfig::consoleOnly(TK4CPP::Logging::Level::Info)
			.withPattern("[%Y-%m-%d %H:%M:%S.%e] [%n] [%^%l%$] %v")
			.withFlushLevel(TK4CPP::Logging::Level::Trace));

	if (argc < 2)
	{
		std::cerr << "Usage: " << argv[0] << " <base-folder>\n"
			<< "  The base folder needs config/server.xml, config/db.xml, config/auth.xml and apps/.\n";
		return 1;
	}

	const std::filesystem::path baseDir(argv[1]);
	if (!std::filesystem::is_directory(baseDir))
	{
		std::cerr << "Base folder does not exist: " << baseDir << '\n';
		return 2;
	}

	rws::RWS srv;
#ifdef RWS_WITH_CASBIN
	const auto aclModel = baseDir / "config" / "ACL" / "acl.conf";
	const auto aclPolicy = baseDir / "config" / "ACL" / "groups.csv";
	if (!std::filesystem::exists(aclModel) || !std::filesystem::exists(aclPolicy))
	{
		std::cerr << "Authorization files not found: " << aclModel << " and " << aclPolicy << '\n';
		return 3;
	}

	if (!srv.init<rws::AuthorizationHandlerCasbin>(baseDir, aclModel.string(), aclPolicy.string()))
		return 4;
#else
	// Built without Casbin (RWS_ENABLE_CASBIN=OFF): no policy is installed, so every request is denied.
	if (!srv.init(baseDir))
		return 4;
	rws::log::warn() << "Authorization: no back end in this build (RWS_ENABLE_CASBIN=OFF), all requests are denied";
#endif

	if (!bootstrapAdmin())
		return 5;

	srv.set_exception_handler(onException);
	srv.set_logger([](const httplib::Request& req, const httplib::Response& res) {
		rws::log::info() << req.method << ' ' << req.target << " -> " << res.status;
		});
	srv.set_pre_routing_handler(preRouting);

	rws::log::info() << "Starting " << srv.name() << " on port " << srv.port()
		<< (srv.tlsEnabled() ? " (HTTPS)" : " (HTTP)");

	return srv.start() ? 0 : 6;
}
