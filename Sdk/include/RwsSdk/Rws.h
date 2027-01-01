/**
 * @file Rws.h
 * @brief Declaration of rws::RWS, the HTTP(S) REST server class of the SDK.
 */
#pragma once

#include <atomic>
#include <exception>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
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
#include "RwsSdk/RouteTable.h"

namespace rws
{
	/// HTTP (or HTTPS) REST server. Routes are registered with the httplib-style methods below;
	/// application plugins register their services through their onLoad() entry point.
	///
	/// Typical use:
	/// @code
	/// rws::RWS server;
	/// if (!server.init("/path/to/base")) return 1;   // or init`<MyAuth>`(base, args...)
	/// server.start();                                 // blocks until stop() is called
	/// @endcode
	class RWS
	{
	public:
		/// Reads server.xml, db.xml, auth.xml and the applications from baseDir. No authorization back end is set:
		/// every request is denied until one is installed with the template overload below (or the build has none).
		/// @param baseDir Base folder that contains config/ and apps/.
		/// @return true when the server is ready to start().
		bool init(const std::filesystem::path& baseDir)
		{
			return initInternal(baseDir);
		}

		/// Same as above, and installs the authorization back end T (constructed from args).
		/// @tparam T  A class derived from AuthorizationClass.
		/// @tparam A  Constructor argument types of T.
		/// @param baseDir Base folder that contains config/ and apps/.
		/// @param args    Arguments forwarded to the constructor of T.
		/// @return true when the server is ready to start().
		template<typename T, typename ...A,
			typename = typename std::enable_if_t<std::is_base_of_v<AuthorizationClass, T>>>
		bool init(const std::filesystem::path& baseDir, A... args)
		{
			if (!initInternal(baseDir))
				return false;

			AuthorizationHandler::init(std::make_shared<T>(args...));
			return true;
		}

		/// Finds the route that serves a request. Used by the pre-routing handler to pick the permission to check.
		/// @param method HTTP method, upper case.
		/// @param path   Request path, without the query string.
		/// @return A copy of the route, or std::nullopt when no registered route matches (the request must then be refused).
		std::optional<RouteEntry> findRoute(std::string_view method, std::string_view path) const;

		/// @return A copy of every registered route, in registration order.
		std::vector<RouteEntry> routes() const;

		/// Loads an application of the apps folder: opens its library, calls its onLoad() and binds its services.
		/// A failure of onLoad() (an exception) is logged, the library is closed and no route of the application is
		/// registered. A service whose route is already served by another application is skipped.
		/// After start(), only routes that were already registered can be bound again (cpp-httplib cannot add
		/// routes while it serves requests); a new route is then skipped with an error.
		/// Thread-safe with respect to the other application calls, but not to init().
		/// @param appName Name of the application (`<Info><Name>` of its configuration).
		/// @return OK when loaded; DATAALREADYDEFINED when already loaded; DATANOTFOUND when the apps folder has no such
		///         application; FAILED otherwise, with the reason.
		ActionRes loadApplication(const std::string& appName);

		/// Unloads a loaded application: its routes stop serving (requests get 404), the running requests of the
		/// application finish, its optional onUnload() is called and its library is closed.
		/// Must not be called from a route of the same application (that would wait for itself): it fails in that case.
		/// @param appName Name of the application.
		/// @return OK when unloaded; DATANOTFOUND when the application is not loaded; FAILED when called from its own route.
		ActionRes unloadApplication(const std::string& appName);

		/// @return The names of the loaded applications, in alphabetical order.
		std::vector<std::string> loadedApplications() const;

		/// Adds a GET route. Routes of plugins are added by their onLoad() entry point.
		/// @param path Route path.
		/// @param f    Handler.
		void addGet(const std::string& path, httplib::Server::Handler f);
		/// Adds a POST route.
		/// @param path Route path.
		/// @param f    Handler.
		void addPost(const std::string& path, httplib::Server::Handler f);
		/// Adds a PUT route.
		/// @param path Route path.
		/// @param f    Handler.
		void addPut(const std::string& path, httplib::Server::Handler f);
		/// Adds a PATCH route.
		/// @param path Route path.
		/// @param f    Handler.
		void addPatch(const std::string& path, httplib::Server::Handler f);
		/// Adds an OPTIONS route.
		/// @param path Route path.
		/// @param f    Handler.
		void addOptions(const std::string& path, httplib::Server::Handler f);
		/// Adds a DELETE route.
		/// @param path Route path.
		/// @param f    Handler.
		void addDelete(const std::string& path, httplib::Server::Handler f);

		/// Sets the handler of error responses. Forwards to httplib::Server; call before start().
		void set_error_handler(std::function<void(const httplib::Request& req, httplib::Response& res)>);
		/// Sets the handler of exceptions thrown by route handlers. Forwards to httplib::Server; call before start().
		void set_exception_handler(std::function<void(const httplib::Request&, httplib::Response&, std::exception_ptr ep)>);
		/// Sets the access logger. Forwards to httplib::Server; call before start().
		void set_logger(std::function<void(const httplib::Request& req, const httplib::Response& res)>);
		/// Sets the handler called before routing. The authorization checks of the server run here.
		/// Forwards to httplib::Server; call before start().
		void set_pre_routing_handler(std::function<httplib::Server::HandlerResponse(const httplib::Request& req, httplib::Response& res)>);
		/// Sets the handler called after routing. Forwards to httplib::Server; call before start().
		void set_post_routing_handler(std::function<void(const httplib::Request& req, const httplib::Response& res)>);

		/// Starts serving on the configured address. Blocks until stop() is called.
		/// Prints the logo and logs the listening address before it blocks.
		/// @return false when the server cannot bind or the TLS material cannot be loaded.
		bool start();

		/// Makes start() return. Safe to call from another thread or a signal-handling thread.
		void stop();

		/// @return true when the server is configured for HTTPS.
		bool tlsEnabled() const;

		/// Sets the base folder and checks the folder layout (config/server.xml, config/db.xml, apps/).
		/// @param baseDir Base folder of the installation.
		/// @return true when the layout is valid.
		bool initFileSystemHandler(const std::filesystem::path& baseDir);

		/// Creates the applications handler for the apps folder of the base folder.
		/// @return true when the handler exists.
		bool initApplicationsHandler();

		/// Database connection from db.xml; nullptr when the database is not configured or could not be opened.
		std::shared_ptr<TK4CPP::DB::IConnection> getDbConnection() const;

		/// @return The database handler, or nullptr before init().
		const rws::DbHandler* const getDbHandler();
		/// @copydoc getDbHandler()
		const rws::DbHandler* const getDbHandler() const;

		/// @return The file system layout of the base folder, or nullptr before init().
		const rws::FileSystemHandler* const getFileSystemHandler();
		/// @copydoc getFileSystemHandler()
		const rws::FileSystemHandler* const getFileSystemHandler() const;

		/// @return The applications found in the apps folder, or nullptr before init().
		const rws::ApplicationsHandler* const getApplicationsHandler();
		/// @copydoc getApplicationsHandler()
		const rws::ApplicationsHandler* const getApplicationsHandler() const;

		/// @return The server name (the listening address) from server.xml.
		const std::string& name() const;
		/// @copydoc name() const
		const std::string& name();

		/// @return The name of the authentication service from server.xml; empty when not set.
		const std::string& authServiceName() const;
		/// @copydoc authServiceName() const
		const std::string& authServiceName();

		/// @return The origins allowed by CORS, from <CORS><AllowOrigin> in server.xml. The list holds "*" when every
		///         origin is allowed, and is empty when the CORS headers are disabled.
		const std::vector<std::string>& corsOrigins() const;

		/// @return The listening port from server.xml (2000 when not set).
		int port();
		/// @copydoc port()
		int port() const;

	private:
		void dumpLogo(std::ostream& out);
		bool readCfg(const std::filesystem::path& xmlFileName);
		bool createServer();
		bool loadSigningKey();
		bool initInternal(const std::filesystem::path& baseDir);
		bool loadApplications();

		/// Registers a handler in the httplib server only (the route table is not changed). Caller holds
		/// m_routesMutex exclusively, and the server has not started yet.
		void registerHttp(METHOD method, const std::string& path, httplib::Server::Handler handler);

		struct PluginLibrary;  ///< One loaded application library (defined in Plugins.cpp).
		struct RouteSlot;      ///< The httplib handler of one method and pattern, bound to a plugin service (Plugins.cpp).

	private:
		/// TLS settings read from server.xml.
		struct TlsConfig
		{
			bool enabled{ false };   ///< HTTPS is on when true.
			std::string certFile;    ///< Certificate file, resolved from config/.
			std::string keyFile;     ///< Private key file, resolved from config/.
		};

		std::unique_ptr<httplib::Server> m_svr;   ///< httplib::SSLServer when TLS is enabled, httplib::Server otherwise.
		TlsConfig m_tls;                          ///< TLS settings.
		std::filesystem::path m_jwtKeyFile;       ///< JWT signing key file, resolved from config/; empty when not set.

		std::string m_srvName{ "localhost" };     ///< Listening address.
		std::vector<std::string> m_corsOrigins{ "*" }; ///< Origins allowed by CORS; see corsOrigins().
		std::string m_srvAuthService{ "" };       ///< Name of the authentication service.
		int m_srvPort{ 2000 };                    ///< Listening port.

		std::shared_ptr<rws::DbHandler> m_db;             ///< Application database.
		std::shared_ptr<rws::FileSystemHandler> m_fs;     ///< Folder layout.
		std::shared_ptr<rws::ApplicationsHandler> m_appH; ///< Applications found in apps/.

		std::atomic<bool> m_started{ false };     ///< Set by start(): httplib no longer accepts new routes after it.
		mutable std::shared_mutex m_routesMutex;  ///< Guards m_routes: shared for lookups, exclusive for changes.
		RouteTable m_routes;                      ///< Every route with its permission, in registration order.

		mutable std::mutex m_pluginsMutex;        ///< Serializes loadApplication() and unloadApplication().
		/// Loaded applications by name. A library is closed when its entry is removed and no request uses it.
		std::map<std::string, std::shared_ptr<PluginLibrary>> m_plugins;
		/// Every httplib handler registered for a plugin route, by method and pattern. Never removed: a route
		/// is unbound when its application is unloaded, and bound again when it is loaded again.
		std::map<std::pair<METHOD, std::string>, std::shared_ptr<RouteSlot>> m_slots;
	};
}
