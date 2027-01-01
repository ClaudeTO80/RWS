/**
 * @file Server.cpp
 * @brief Entry point of the RWS server executable: argument handling, bootstrap administrator and pre-routing
 *        authorization.
 */
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "RwsSdk/Rws.h"
#include "RwsSdk/SDK.h"
#include "RwsSdk/AuthHandler.h"
#include "RwsSdk/AuthorizationHandler.h"
#include "RwsSdk/JWTHandler.h"
#include "RwsSdk/Log.h"

namespace
{
	constexpr std::string_view bearerPrefix = "Bearer ";

	/// Signal number of the last SIGINT or SIGTERM, or 0. Written by the signal handler, read by the stop watcher.
	std::atomic<int> g_stopSignal{ 0 };
	static_assert(decltype(g_stopSignal)::is_always_lock_free, "the signal handler needs a lock-free atomic");

	/// Set by SIGHUP: the watcher thread reloads the grants from the authentication database.
	std::atomic<bool> g_reloadRequested{ false };

	void onReloadSignal(int)
	{
		g_reloadRequested.store(true, std::memory_order_relaxed);
	}

	/// Records the signal only: the server is stopped from the watcher thread, not from the handler.
	void onStopSignal(int signal)
	{
		g_stopSignal.store(signal, std::memory_order_relaxed);
	}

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

		// setUserRole() is stored in the database and refreshes the authorization back end: nothing else to do.
		if (auto r = rws::AuthHandler::setUserRole(user, adminRole); r.first != rws::sdk::ExecRes::OK)
			rws::log::warn() << "Role not assigned: " << r.second;

		return true;
	}

	/// Adds the CORS headers for the configured policy: "*" for every origin, a list of origins (the request's
	/// Origin is echoed when it is listed), or nothing when the list is empty.
	void applyCors(const httplib::Request& req, httplib::Response& res, const std::vector<std::string>& origins)
	{
		if (origins.empty())
			return;

		if (origins.front() == "*")
		{
			res.set_header("Access-Control-Allow-Origin", "*");
			return;
		}

		// The header depends on the request's Origin: tell caches so they do not reuse it for another origin.
		res.set_header("Vary", "Origin");
		const std::string origin = req.get_header_value("Origin");
		if (!origin.empty() && std::find(origins.begin(), origins.end(), origin) != origins.end())
			res.set_header("Access-Control-Allow-Origin", origin);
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
	/// The route of the request gives the permission to check; the subject is the user of the bearer token, or "*".
	httplib::Server::HandlerResponse preRouting(const httplib::Request& req, httplib::Response& res, rws::RWS& srv)
	{
		applyCors(req, res, srv.corsOrigins());

		if (req.method == "OPTIONS")
		{
			// Authorization is listed explicitly: a wildcard does not cover it in a CORS preflight.
			if (!srv.corsOrigins().empty())
			{
				res.set_header("Access-Control-Allow-Headers", "Authorization, Content-Type");
				res.set_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
			}
			rws::sdk::populateResponse(res, 200, "", rws::sdk::ContentType::TEXT_PLAIN);
			return httplib::Server::HandlerResponse::Handled;
		}

		// User of the request: empty when there is no bearer token.
		std::string user;
		const std::string authHeader = req.get_header_value("Authorization");
		if (authHeader.starts_with(bearerPrefix))
		{
			const std::string token = authHeader.substr(bearerPrefix.size());
			// accept() checks the signature, expiry and issuer, and the revocation of the user: a token refused
			// by RwsAdmin gets the same answer as an invalid one.
			if (!rws::JWTHandler::accept(token))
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

		// A request that matches no route is refused here, so that no unregistered path reaches httplib unchecked.
		const auto route = srv.findRoute(req.method, req.path);
		if (!route)
		{
			rws::sdk::populateResponse(res, 404, "Not found", rws::sdk::ContentType::TEXT_PLAIN);
			return httplib::Server::HandlerResponse::Handled;
		}

		// A route without a permission (no <Permission> in its service) is denied to everyone.
		const std::string subject = user.empty() ? std::string(rws::anonymousSubject) : user;
		if (!route->permission.empty() && rws::AuthorizationHandler::isAuthorized(subject, route->permission, req.method))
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
	// Installed first, so a Ctrl+C during start-up is recorded and stops the server as soon as it listens.
	std::signal(SIGINT, onStopSignal);
	std::signal(SIGTERM, onStopSignal);
#ifdef SIGHUP
	std::signal(SIGHUP, onReloadSignal);  // reloads the grants from the database without a restart
#endif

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

	// Declared before the server, so it runs after the server is destroyed: the authentication connection is closed
	// while the database library is still alive (see AuthHandler::close()).
	struct AuthCloser
	{
		~AuthCloser() { rws::AuthHandler::close(); }
	} authCloser;

	const std::filesystem::path baseDir(argv[1]);
	if (!std::filesystem::is_directory(baseDir))
	{
		std::cerr << "Base folder does not exist: " << baseDir << '\n';
		return 2;
	}

	rws::RWS srv;
#ifdef RWS_WITH_CASBIN
	const auto aclModel = baseDir / "config" / "ACL" / "acl.conf";
	if (!std::filesystem::exists(aclModel))
	{
		std::cerr << "Authorization model not found: " << aclModel << '\n';
		return 3;
	}

	if (!srv.init<rws::AuthorizationHandlerCasbin>(baseDir, aclModel.string()))
		return 4;
#else
	// Built without Casbin (RWS_ENABLE_CASBIN=OFF): no policy is installed, so every request is denied.
	if (!srv.init(baseDir))
		return 4;
	rws::log::warn() << "Authorization: no back end in this build (RWS_ENABLE_CASBIN=OFF), all requests are denied";
#endif

	// Seed: config/ACL/groups.csv is imported only into an empty authorization database. Later changes are made
	// with RwsAdmin, and the database is the source of truth from then on. A failure is logged, and nothing is granted.
	if (const auto seedFile = baseDir / "config" / "ACL" / "groups.csv"; std::filesystem::exists(seedFile))
	{
		if (auto r = rws::AuthHandler::importSeed(seedFile); r.first == rws::sdk::ExecRes::OK)
			rws::log::info() << r.second;
		else
			rws::log::error() << "Authorization seed not imported: " << r.second;
	}

	if (!bootstrapAdmin())
		return 5;

	if (auto r = rws::AuthHandler::syncAuthorization(); r.first != rws::sdk::ExecRes::OK)
		rws::log::warn() << "Authorization not loaded from the database: " << r.second;

	srv.set_exception_handler(onException);
	srv.set_logger([](const httplib::Request& req, const httplib::Response& res) {
		// Only the path is logged: the query string may carry credentials (for example a password in the URL),
		// so req.target, which includes it, must not reach the log.
		rws::log::info() << req.method << ' ' << req.path << " -> " << res.status;
		});
	srv.set_pre_routing_handler([&srv](const httplib::Request& req, httplib::Response& res) {
		return preRouting(req, res, srv);
		});

	if (srv.corsOrigins().empty())
		rws::log::info() << "CORS disabled: no Access-Control-Allow-Origin header is sent";

	// The watcher is declared after srv, so it is joined before srv is destroyed.
	std::jthread stopWatcher([&srv](std::stop_token token) {
		bool announced = false;
		while (!token.stop_requested())
		{
			if (g_reloadRequested.exchange(false))
			{
				if (auto r = rws::AuthHandler::syncAuthorization(); r.first == rws::sdk::ExecRes::OK)
					rws::log::info() << "Authorization reloaded from the database";
				else
					rws::log::error() << "Authorization reload failed: " << r.second;
			}

			if (g_stopSignal.load(std::memory_order_relaxed) != 0)
			{
				if (!announced)
				{
					rws::log::info() << "Signal " << g_stopSignal.load() << " received: stopping";
					announced = true;
				}
				// stop() does nothing before listen() has bound the socket, so repeat it until start() returns.
				srv.stop();
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(100));
		}
		});

	rws::log::info() << "Starting " << srv.name() << " on port " << srv.port()
		<< (srv.tlsEnabled() ? " (HTTPS)" : " (HTTP)");

	const bool served = srv.start();
	// A stop requested by a signal is a normal shutdown, even when start() reports that it could not listen.
	if (!served && g_stopSignal.load() == 0)
		return 6;
	return 0;
}
