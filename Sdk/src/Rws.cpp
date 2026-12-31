/**
 * @file Rws.cpp
 * @brief Implementation of rws::RWS: configuration reading, start-up, plugin loading and route registration.
 */
#include <algorithm>
#include <charconv>
#include <system_error>
#include <cstdlib>
#include <iostream>
#include <ostream>
#include <string_view>
#include <type_traits>
#include <vector>

#include "RwsSdk/Rws.h"
#include "TK4CPP/DynLib/DynLib.h"
#include "RwsSdk/FileSystemHandler.h"
#include "RwsSdk/Log.h"
#include "RwsSdk/XmlUtil.h"


namespace
{
	/// Resolves a path read from a configuration file: relative paths are relative to the configuration folder.
	std::filesystem::path resolve(const std::string& value, const std::filesystem::path& base)
	{
		if (value.empty())
			return {};

		std::filesystem::path p(value);
		return p.is_relative() ? (base / p) : p;
	}

	bool parseBool(const std::string& value)
	{
		return value == "true" || value == "True" || value == "TRUE" || value == "1" || value == "yes";
	}

	/// Parses the comma-separated CORS origins of server.xml. Each entry is "*" (alone) or an http:// or https:// origin.
	/// @param value Text of <CORS><AllowOrigin>.
	/// @param origins Receives the parsed entries; empty when the value has no entries.
	/// @param error   Receives the reason when the value is rejected.
	/// @return false when an entry is malformed or "*" is combined with other origins.
	bool parseOrigins(const std::string& value, std::vector<std::string>& origins, std::string& error)
	{
		origins.clear();
		std::string_view rest(value);
		while (!rest.empty())
		{
			const auto comma = rest.find(',');
			std::string_view item = rest.substr(0, comma);
			rest = (comma == std::string_view::npos) ? std::string_view{} : rest.substr(comma + 1);

			while (!item.empty() && item.front() == ' ') item.remove_prefix(1);
			while (!item.empty() && item.back() == ' ') item.remove_suffix(1);
			if (item.empty())
				continue;

			if (item != "*" && !item.starts_with("http://") && !item.starts_with("https://"))
			{
				error = "origin must be \"*\" or start with http:// or https://: " + std::string(item);
				return false;
			}
			origins.emplace_back(item);
		}

		if (origins.size() > 1 && std::find(origins.begin(), origins.end(), "*") != origins.end())
		{
			error = "\"*\" cannot be combined with other origins";
			return false;
		}
		return true;
	}
}

const rws::RouteEntry* rws::RWS::findRoute(std::string_view method, std::string_view path) const
{
	const auto parsed = rws::methodFromString(method);
	return parsed ? m_routes.find(*parsed, path) : nullptr;
}

const std::vector<rws::RouteEntry>& rws::RWS::routes() const
{
	return m_routes.entries();
}

void rws::RWS::addGet(const std::string& path, httplib::Server::Handler f)
{
	m_routes.add(METHOD::GET, path, path);
	m_svr->Get(path, f);
}

void rws::RWS::addPost(const std::string& path, httplib::Server::Handler f)
{
	m_routes.add(METHOD::POST, path, path);
	m_svr->Post(path, f);
}

void rws::RWS::addPut(const std::string& path, httplib::Server::Handler f)
{
	m_routes.add(METHOD::PUT, path, path);
	m_svr->Put(path, f);
}

void rws::RWS::addPatch(const std::string& path, httplib::Server::Handler f)
{
	m_routes.add(METHOD::PATCH, path, path);
	m_svr->Patch(path, f);
}

void rws::RWS::addOptions(const std::string& path, httplib::Server::Handler f)
{
	m_routes.add(METHOD::OPTIONS, path, path);
	m_svr->Options(path, f);
}

void rws::RWS::addDelete(const std::string& path, httplib::Server::Handler f)
{
	m_routes.add(METHOD::DELETE_, path, path);
	m_svr->Delete(path, f);
}

void rws::RWS::set_error_handler(std::function<void(const httplib::Request& req, httplib::Response& res)> f)
{
	m_svr->set_error_handler(std::move(f));
}

void rws::RWS::set_exception_handler(std::function<void(const httplib::Request&, httplib::Response&, std::exception_ptr ep)> f)
{
	m_svr->set_exception_handler(std::move(f));
}

void rws::RWS::set_logger(std::function<void(const httplib::Request& req, const httplib::Response& res)> f)
{
	m_svr->set_logger(std::move(f));
}

void rws::RWS::set_pre_routing_handler(std::function<httplib::Server::HandlerResponse(const httplib::Request& req, httplib::Response& res)> f)
{
	m_svr->set_pre_routing_handler(std::move(f));
}

void rws::RWS::set_post_routing_handler(std::function<void(const httplib::Request& req, const httplib::Response& res)> f)
{
	m_svr->set_post_routing_handler(std::move(f));
}

bool rws::RWS::start()
{
	if (!m_svr)
	{
		rws::log::error() << "Server is not initialized";
		return false;
	}

	// SSLServer reports invalid when the certificate or the private key cannot be loaded.
	if (!m_svr->is_valid())
	{
		rws::log::error() << "Server cannot start: TLS certificate or private key could not be loaded";
		return false;
	}

	dumpLogo(std::cout);
	rws::log::info() << "Listening on " << (m_tls.enabled ? "https" : "http") << "://" << m_srvName << ':' << m_srvPort;

	if (!m_svr->listen(m_srvName, m_srvPort))
	{
		rws::log::error() << "Cannot listen on " << m_srvName << ':' << m_srvPort;
		return false;
	}

	return true;
}

void rws::RWS::stop()
{
	if (m_svr)
		m_svr->stop();
}

bool rws::RWS::tlsEnabled() const
{
	return m_tls.enabled;
}

void rws::RWS::dumpLogo(std::ostream& out)
{
	out << " .----------------.  .----------------.  .----------------." << '\n';
	out << "| .--------------. || .--------------. || .--------------. |" << '\n';
	out << "| |  _______     | || | _____  _____ | || |    _______   | |" << '\n';
	out << "| | |_   __ \\    | || ||_   _||_   _|| || |   /  ___  |  | |" << '\n';
	out << "| |   | |__) |   | || |  | | /\\ | |  | || |  |  (__ \\_|  | |" << '\n';
	out << "| |   |  __ /    | || |  | |/  \\| |  | || |   '.___`-.   | |" << '\n';
	out << "| |  _| |  \\ \\_  | || |  |   /\\   |  | || |  |`\\____) |  | |" << '\n';
	out << "| | |____| |___| | || |  |__/  \\__|  | || |  |_______.'  | |" << '\n';
	out << "| |              | || |              | || |              | |" << '\n';
	out << "| '--------------' || '--------------' || '--------------' |" << '\n';
	out << " '----------------'  '----------------'  '----------------'" << '\n';
}

bool rws::RWS::readCfg(const std::filesystem::path& xmlFileName)
{
	auto doc = xml::load(xmlFileName);
	if (!doc)
	{
		rws::log::error() << "Cannot read server configuration " << xmlFileName;
		return false;
	}

	auto root = doc->root();
	if (!root || root->name() != "Server")
	{
		rws::log::error() << "Server configuration must have a <Server> root element: " << xmlFileName;
		return false;
	}

	if (const std::string name = xml::text(root, "Name"); !name.empty())
		m_srvName = name;

	if (const std::string port = xml::text(root, "Port"); !port.empty())
	{
		int value = 0;
		auto [ptr, ec] = std::from_chars(port.data(), port.data() + port.size(), value);
		if (ec != std::errc{} || ptr != port.data() + port.size() || value < 1 || value > 65535)
		{
			rws::log::error() << "Invalid <Port> in " << xmlFileName << ": " << port;
			return false;
		}
		m_srvPort = value;
	}

	m_srvAuthService = xml::text(root, "AuthenticationService");

	const auto configDir = xmlFileName.parent_path();
	m_tls.enabled = parseBool(xml::text(root, "SSL/Enabled"));
	m_tls.certFile = resolve(xml::text(root, "SSL/CertificateFile"), configDir).string();
	m_tls.keyFile = resolve(xml::text(root, "SSL/PrivateKeyFile"), configDir).string();
	m_jwtKeyFile = resolve(xml::text(root, "JWT/KeyFile"), configDir);

	// CORS: no <CORS> element keeps the historical "*" policy; an element with no origins disables the CORS headers.
	if (const auto corsNode = xml::node(root, "CORS/AllowOrigin"))
	{
		std::string error;
		if (!parseOrigins(corsNode->value(), m_corsOrigins, error))
		{
			rws::log::error() << "Invalid <CORS><AllowOrigin> in " << xmlFileName << ": " << error;
			return false;
		}
	}
	else
	{
		m_corsOrigins = { "*" };
	}

	if (const std::string hours = xml::text(root, "JWT/TokenDurationHours"); !hours.empty())
	{
		int value = 0;
		auto [ptr, ec] = std::from_chars(hours.data(), hours.data() + hours.size(), value);
		if (ec == std::errc{} && ptr == hours.data() + hours.size() && value > 0)
			JWTHandler::setTokenDuration(std::chrono::hours(value));
	}

	return true;
}

bool rws::RWS::createServer()
{
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
	if (m_tls.enabled)
		m_svr = std::make_unique<httplib::SSLServer>(m_tls.certFile.c_str(), m_tls.keyFile.c_str());
	else
		m_svr = std::make_unique<httplib::Server>();
#else
	if (m_tls.enabled)
	{
		rws::log::error() << "HTTPS is enabled in server.xml, but this build has no OpenSSL support (configure with RWS_ENABLE_TLS=ON)";
		return false;
	}
	m_svr = std::make_unique<httplib::Server>();
#endif
	return m_svr != nullptr;
}

bool rws::RWS::loadSigningKey()
{
	std::string error;

	if (!m_jwtKeyFile.empty())
	{
		if (JWTHandler::loadSecretKeyFromFile(m_jwtKeyFile, error))
			return true;

		rws::log::error() << "JWT key file " << m_jwtKeyFile << " rejected: " << error;
		return false;
	}

	if (const char* env = std::getenv("RWS_JWT_SECRET"); env && *env)
	{
		if (JWTHandler::loadSecretKey(env, error))
			return true;

		rws::log::error() << "RWS_JWT_SECRET rejected: " << error;
		return false;
	}

	rws::log::error() << "No JWT signing key: set <JWT><KeyFile> in server.xml or the RWS_JWT_SECRET environment variable";
	return false;
}

bool rws::RWS::initInternal(const std::filesystem::path& baseDir)
{
	if (!initFileSystemHandler(baseDir))
	{
		rws::log::error() << "Invalid base folder (it needs config/server.xml, config/db.xml and apps/): " << baseDir;
		return false;
	}

	if (!readCfg(getFileSystemHandler()->getCfgXmlFile()))
		return false;

	if (!createServer())
		return false;

	if (!loadSigningKey())
		return false;

	m_db = std::make_shared<DbHandler>();
	if (const auto res = m_db->create(getFileSystemHandler()->getDbXmlFile()); res.first != sdk::ExecRes::OK)
		rws::log::warn() << "Warning: database not initialized: " << res.second;

	if (const auto res = AuthHandler::create(getFileSystemHandler()->getAuthXmlFile()); res.first != sdk::ExecRes::OK)
		rws::log::warn() << "Warning: authentication not initialized: " << res.second;

	return loadApplications();
}

bool rws::RWS::loadApplications()
{
	if (!initApplicationsHandler())
		return false;

	std::shared_ptr<rws::ApplicationSet> apps = m_appH->getApplications();
	const auto appsPath = getFileSystemHandler()->getAppsPath();

	for (const auto& [appName, app] : *apps)
	{
		auto lib = app->getExecLib();
		if (!lib)
		{
			rws::log::warn() << "Application " << appName << " has no <Library> element: skipped";
			continue;
		}

		std::filesystem::path fullPath = lib->getFullPath();
		if (fullPath.is_relative())
			fullPath = appsPath / fullPath;
		fullPath += TK4CPP::DynLib::suffix();

		if (!std::filesystem::exists(fullPath))
		{
			rws::log::error() << "Library of application " << appName << " not found: " << fullPath;
			continue;
		}

		const auto libPath = std::filesystem::canonical(fullPath);

		auto opened = TK4CPP::DynLib::open(libPath);
		if (!opened)
		{
			rws::log::error() << "Cannot load " << libPath << ": " << opened.error().message;
			continue;
		}

		// The library is owned by m_libraries from this point on, so it stays loaded for the whole life of
		// the server: the routes registered below point into it. Every later "continue" is safe.
		m_libraries.push_back(std::move(*opened));
		const TK4CPP::DynLib::Library& sharedLib = m_libraries.back();

		const auto onLoadSymbol = sharedLib.symbol("onLoad");
		if (!onLoadSymbol)
		{
			rws::log::warn() << "Library " << libPath << " exports no onLoad: skipped";
			continue;
		}

		auto fload = reinterpret_cast<ServiceLoadFun>(*onLoadSymbol);
		fload(libPath.parent_path(), this);

		const auto services = app->getServices();
		if (!services)
			continue;

		for (const auto& [serviceName, service] : *services)
		{
			const std::string& funcName = service->getFuncName();
			const auto funcSymbol = sharedLib.symbol(funcName);  // an empty name is rejected by symbol()
			if (!funcSymbol)
			{
				rws::log::warn() << "Function " << funcName << " of service " << serviceName << " not found: skipped";
				continue;
			}

			auto f = reinterpret_cast<ServiceFunction>(*funcSymbol);
			const std::string route = app->getEntry() + service->getPath();

			// The permission is namespaced by the application, so two applications cannot share a rule by accident.
			// A service without <Permission> is registered, but its route is denied (see Server.cpp).
			const std::string permission = service->getPermission().empty()
				? std::string{}
				: "app:" + appName + ":" + service->getPermission();
			if (permission.empty())
				rws::log::warn() << "Service " << serviceName << " of application " << appName
					<< " has no <Permission>: " << route << " is denied to every request";

			m_routes.add(service->getMethod(), route, permission);
			switch (service->getMethod())
			{
			case rws::METHOD::GET:		m_svr->Get(route, f);		break;
			case rws::METHOD::POST:		m_svr->Post(route, f);		break;
			case rws::METHOD::PUT:		m_svr->Put(route, f);		break;
			case rws::METHOD::PATCH:	m_svr->Patch(route, f);		break;
			case rws::METHOD::OPTIONS:	m_svr->Options(route, f);	break;
			case rws::METHOD::DELETE_:	m_svr->Delete(route, f);	break;
			}
		}
	}

	return true;
}

std::shared_ptr<TK4CPP::DB::IConnection> rws::RWS::getDbConnection() const
{
	return m_db ? m_db->getConnection() : nullptr;
}

const rws::DbHandler* const rws::RWS::getDbHandler()
{
	return m_db.get();
}

const rws::DbHandler* const rws::RWS::getDbHandler() const
{
	return m_db.get();
}

bool rws::RWS::initFileSystemHandler(const std::filesystem::path& baseDir)
{
	if (baseDir.empty())
		return false;

	if (!m_fs)
	{
		auto fs = std::make_shared<rws::FileSystemHandler>(baseDir);
		if (fs->getCfgXmlFile().empty())  // setBasePath() failed: the folder layout is not valid
			return false;
		m_fs = fs;
	}

	return m_fs != nullptr;
}

const rws::FileSystemHandler* const rws::RWS::getFileSystemHandler()
{
	return m_fs.get();
}

const rws::FileSystemHandler* const rws::RWS::getFileSystemHandler() const
{
	return m_fs.get();
}

bool rws::RWS::initApplicationsHandler()
{
	if (!m_appH && getFileSystemHandler() && !getFileSystemHandler()->getAppsPath().empty())
		m_appH = std::shared_ptr<rws::ApplicationsHandler>(new ApplicationsHandler(getFileSystemHandler()->getAppsPath()));

	return m_appH != nullptr;
}

const rws::ApplicationsHandler* const rws::RWS::getApplicationsHandler()
{
	return m_appH.get();
}

const rws::ApplicationsHandler* const rws::RWS::getApplicationsHandler() const
{
	return m_appH.get();
}

const std::string& rws::RWS::name() const
{
	return m_srvName;
}

const std::string& rws::RWS::name()
{
	return m_srvName;
}

const std::vector<std::string>& rws::RWS::corsOrigins() const
{
	return m_corsOrigins;
}

const std::string& rws::RWS::authServiceName() const
{
	return m_srvAuthService;
}

const std::string& rws::RWS::authServiceName()
{
	return m_srvAuthService;
}

int rws::RWS::port()
{
	return m_srvPort;
}

int rws::RWS::port() const
{
	return m_srvPort;
}
