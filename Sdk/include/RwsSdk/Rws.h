#pragma once

#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <type_traits>
#include <vector>

#include "TK4CPP/DB/Connection.h"

#include "RwsSdk/SDK.h"
#include "RwsSdk/Application.h"
#include "RwsSdk/AuthHandler.h"
#include "RwsSdk/AuthorizationHandler.h"
#include "RwsSdk/DbHandler.h"
#include "TK4CPP/DynLib/DynLib.h"
#include "RwsSdk/FileSystemHandler.h"
#include "RwsSdk/JWTHandler.h"

namespace rws
{
	/// HTTP (or HTTPS) REST server. Routes are registered with the httplib-style methods below;
	/// application plugins register their services through their onLoad() entry point.
	class RWS
	{
	public:
		/// Reads server.xml, db.xml, auth.xml and the applications from baseDir. No authorization back end is set:
		/// every request is denied until one is installed with the template overload below (or the build has none).
		bool init(const std::filesystem::path& baseDir)
		{
			return initInternal(baseDir);
		}

		/// Same as above, and installs the authorization back end T (constructed from args).
		template<typename T, typename ...A,
			typename = typename std::enable_if_t<std::is_base_of_v<AuthorizationClass, T>>>
		bool init(const std::filesystem::path& baseDir, A... args)
		{
			if (!initInternal(baseDir))
				return false;

			AuthorizationHandler::init(std::make_shared<T>(args...));
			return true;
		}

		void addGet(const std::string& path, httplib::Server::Handler f);
		void addPost(const std::string& path, httplib::Server::Handler f);
		void addPut(const std::string& path, httplib::Server::Handler f);
		void addPatch(const std::string& path, httplib::Server::Handler f);
		void addOptions(const std::string& path, httplib::Server::Handler f);
		void addDelete(const std::string& path, httplib::Server::Handler f);

		void set_error_handler(std::function<void(const httplib::Request& req, httplib::Response& res)>);
		void set_exception_handler(std::function<void(const httplib::Request&, httplib::Response&, std::exception_ptr ep)>);
		void set_logger(std::function<void(const httplib::Request& req, const httplib::Response& res)>);
		void set_pre_routing_handler(std::function<httplib::Server::HandlerResponse(const httplib::Request& req, httplib::Response& res)>);
		void set_post_routing_handler(std::function<void(const httplib::Request& req, const httplib::Response& res)>);

		/// Starts serving on the configured address. Blocks until stop() is called.
		/// @return false when the server cannot bind or the TLS material cannot be loaded.
		bool start();
		/// Makes start() return. Safe to call from another thread or a signal-handling thread.
		void stop();

		bool tlsEnabled() const;

		bool initFileSystemHandler(const std::filesystem::path& baseDir);
		bool initApplicationsHandler();

		/// Database connection from db.xml; nullptr when the database is not configured or could not be opened.
		std::shared_ptr<TK4CPP::DB::IConnection> getDbConnection() const;

		const rws::DbHandler* const getDbHandler();
		const rws::DbHandler* const getDbHandler() const;

		const rws::FileSystemHandler* const getFileSystemHandler();
		const rws::FileSystemHandler* const getFileSystemHandler() const;

		const rws::ApplicationsHandler* const getApplicationsHandler();
		const rws::ApplicationsHandler* const getApplicationsHandler() const;

		const std::string& name() const;
		const std::string& name();

		const std::string& authServiceName() const;
		const std::string& authServiceName();

		int port();
		int port() const;

	private:
		void dumpLogo(std::ostream& out);
		bool readCfg(const std::filesystem::path& xmlFileName);
		bool createServer();
		bool loadSigningKey();
		bool initInternal(const std::filesystem::path& baseDir);
		bool loadApplications();

	private:
		struct TlsConfig
		{
			bool enabled{ false };
			std::string certFile;
			std::string keyFile;
		};

		std::unique_ptr<httplib::Server> m_svr;   ///< httplib::SSLServer when TLS is enabled, httplib::Server otherwise.
		TlsConfig m_tls;
		std::filesystem::path m_jwtKeyFile;

		std::string m_srvName{ "localhost" };
		std::string m_srvAuthService{ "" };
		int m_srvPort{ 2000 };

		std::shared_ptr<rws::DbHandler> m_db;
		std::shared_ptr<rws::FileSystemHandler> m_fs;
		std::shared_ptr<rws::ApplicationsHandler> m_appH;

		/// Loaded plugin libraries. They must outlive the routes that point into them.
		std::vector<TK4CPP::DynLib::Library> m_libraries;
	};
}
