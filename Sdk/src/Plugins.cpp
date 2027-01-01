/**
 * @file Plugins.cpp
 * @brief Loading and unloading of the application libraries (plugins) of the server, at start-up and at run time.
 * @details
 * Every route of a plugin is served by an httplib handler that is registered once, for its method and pattern,
 * and that calls the service through a RouteSlot. A slot is bound to the plugin that owns it while the plugin is
 * loaded, and unbound when it is unloaded. This is what makes unloading possible: httplib cannot remove a handler,
 * but an unbound slot answers 404 and holds no reference to the library.
 *
 * Locks, in the order they may be taken:
 *  - RWS::m_pluginsMutex serializes the load and unload calls;
 *  - RWS::m_routesMutex protects the route table and the httplib registrations;
 *  - RouteSlot::mutex protects the owner and the function of a slot (held for a copy only);
 *  - PluginLibrary::guard: a request holds it shared while the service runs; unloading takes it exclusively,
 *    which waits for the running requests of the plugin.
 */
#include <algorithm>
#include <exception>
#include <filesystem>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

#include "RwsSdk/FileSystemHandler.h"
#include "RwsSdk/Log.h"
#include "RwsSdk/Rws.h"
#include "TK4CPP/DynLib/DynLib.h"

namespace
{
	/// Application whose service is running on the current thread, or nullptr. Used to refuse an unload issued
	/// from a route of the same application, which would wait for itself.
	thread_local const void* t_runningApplication = nullptr;

	/// Sets t_runningApplication for the lifetime of a service call.
	class RunningScope
	{
	public:
		explicit RunningScope(const void* application) : m_previous(t_runningApplication)
		{
			t_runningApplication = application;
		}
		~RunningScope()
		{
			t_runningApplication = m_previous;
		}
		RunningScope(const RunningScope&) = delete;
		RunningScope& operator=(const RunningScope&) = delete;
	private:
		const void* m_previous;
	};
}

/// One route handler of a plugin: the function of the service and the plugin that owns it.
struct rws::RWS::RouteSlot
{
	std::mutex mutex;                          ///< Guards owner and function.
	std::shared_ptr<PluginLibrary> owner;      ///< Plugin that serves the route; null when the route is unbound.
	ServiceFunction function{ nullptr };       ///< Service function in the library of owner.
};

/// One loaded application library. The library is closed when this object is destroyed, or when its
/// Library member is reset by unloadApplication() after the running requests have finished.
struct rws::RWS::PluginLibrary
{
	std::string application;                          ///< Application name.
	std::filesystem::path appDir;                     ///< Folder of the library; passed to onLoad() and onUnload().
	TK4CPP::DynLib::Library library;                  ///< The loaded module.
	ServiceUnloadFun unload{ nullptr };               ///< Optional onUnload() of the library.
	std::shared_mutex guard;                          ///< Shared while a request runs; exclusive while unloading.
	bool active{ true };                              ///< Guarded by guard: false once the library is being unloaded.
	std::vector<std::weak_ptr<RouteSlot>> slots;      ///< Slots bound to this library.
};

bool rws::RWS::loadApplications()
{
	if (!initApplicationsHandler())
		return false;

	std::vector<std::string> names;
	for (const auto& [appName, app] : *m_appH->getApplications())
		names.push_back(appName);

	// A failure is logged by loadApplication(); the other applications are still loaded.
	for (const auto& appName : names)
		loadApplication(appName);

	return true;
}

rws::ActionRes rws::RWS::loadApplication(const std::string& appName)
{
	std::lock_guard lifecycle(m_pluginsMutex);

	if (m_plugins.contains(appName))
		return { sdk::ExecRes::DATAALREADYDEFINED, "Application " + appName + " is already loaded" };

	if (!m_appH || !getFileSystemHandler())
		return { sdk::ExecRes::FAILED, "Server is not initialized" };

	std::shared_ptr<Application> app;
	for (auto& [name, candidate] : *m_appH->getApplications())
	{
		if (name == appName)
		{
			app = candidate;
			break;
		}
	}
	if (!app)
		return { sdk::ExecRes::DATANOTFOUND, "Application " + appName + " not found" };

	auto lib = app->getExecLib();
	if (!lib)
	{
		rws::log::warn() << "Application " << appName << " has no <Library> element: skipped";
		return { sdk::ExecRes::WRONGDATA, "Application " + appName + " has no <Library> element" };
	}

	std::filesystem::path fullPath = lib->getFullPath();
	if (fullPath.is_relative())
		fullPath = getFileSystemHandler()->getAppsPath() / fullPath;
	fullPath += TK4CPP::DynLib::suffix();

	if (!std::filesystem::exists(fullPath))
	{
		const std::string message = "Library of application " + appName + " not found: " + fullPath.string();
		rws::log::error() << message;
		return { sdk::ExecRes::FAILED, message };
	}

	const auto libPath = std::filesystem::canonical(fullPath);

	auto opened = TK4CPP::DynLib::open(libPath);
	if (!opened)
	{
		const std::string message = "Cannot load " + libPath.string() + ": " + opened.error().message;
		rws::log::error() << message;
		return { sdk::ExecRes::FAILED, message };
	}

	// Not in m_plugins yet: if anything below fails, this object closes the library when it goes out of scope.
	auto plugin = std::make_shared<PluginLibrary>();
	plugin->application = appName;
	plugin->appDir = libPath.parent_path();
	plugin->library = std::move(*opened);

	const auto onLoadSymbol = plugin->library.symbol("onLoad");
	if (!onLoadSymbol)
	{
		const std::string message = "Library " + libPath.string() + " exports no onLoad: skipped";
		rws::log::warn() << message;
		return { sdk::ExecRes::WRONGDATA, message };
	}

	if (const auto onUnloadSymbol = plugin->library.symbol("onUnload"); onUnloadSymbol)
		plugin->unload = reinterpret_cast<ServiceUnloadFun>(*onUnloadSymbol);

	// The plugin is initialized before any of its routes exists. An exception leaves the library closed and
	// nothing registered; the server keeps running.
	try
	{
		auto fload = reinterpret_cast<ServiceLoadFun>(*onLoadSymbol);
		fload(plugin->appDir, this);
	}
	catch (const std::exception& e)
	{
		const std::string message = "onLoad of application " + appName + " failed: " + e.what() + ": library closed";
		rws::log::error() << message;
		return { sdk::ExecRes::FAILED, message };
	}
	catch (...)
	{
		const std::string message = "onLoad of application " + appName + " failed with an unknown exception: library closed";
		rws::log::error() << message;
		return { sdk::ExecRes::FAILED, message };
	}

	const auto services = app->getServices();
	if (services)
	{
		std::unique_lock routes(m_routesMutex);

		for (const auto& [serviceName, service] : *services)
		{
			const std::string& funcName = service->getFuncName();
			const auto funcSymbol = plugin->library.symbol(funcName);  // an empty name is rejected by symbol()
			if (!funcSymbol)
			{
				rws::log::warn() << "Function " << funcName << " of service " << serviceName << " not found: skipped";
				continue;
			}

			const auto method = service->getMethod();
			const std::string route = app->getEntry() + service->getPath();
			if (m_routes.contains(method, route))
			{
				rws::log::error() << "Service " << serviceName << " of application " << appName << ": route " << route
					<< " is already served by another service: skipped";
				continue;
			}

			// The permission is namespaced by the application, so two applications cannot share a rule by accident.
			// A service without <Permission> is registered, but its route is denied (see Server.cpp).
			const std::string permission = service->getPermission().empty()
				? std::string{}
				: "app:" + appName + ":" + service->getPermission();
			if (permission.empty())
				rws::log::warn() << "Service " << serviceName << " of application " << appName
					<< " has no <Permission>: " << route << " is denied to every request";

			const auto key = std::make_pair(method, route);
			auto& slot = m_slots[key];
			if (!slot)
			{
				if (m_started)
				{
					rws::log::error() << "Service " << serviceName << " of application " << appName << ": route " << route
						<< " is new and the server is already running: skipped";
					m_slots.erase(key);
					continue;
				}

				slot = std::make_shared<RouteSlot>();
				registerHttp(method, route, [slot](const httplib::Request& req, httplib::Response& res) {
					std::shared_ptr<PluginLibrary> owner;
					ServiceFunction function = nullptr;
					{
						std::lock_guard lock(slot->mutex);
						owner = slot->owner;
						function = slot->function;
					}

					if (!owner)
					{
						rws::sdk::populateResponse(res, 404, "Not found", rws::sdk::ContentType::TEXT_PLAIN);
						return;
					}

					// Held while the service runs: unloadApplication() waits for it before closing the library.
					std::shared_lock running(owner->guard);
					if (!owner->active)
					{
						rws::sdk::populateResponse(res, 404, "Not found", rws::sdk::ContentType::TEXT_PLAIN);
						return;
					}

					RunningScope scope(owner.get());
					function(req, res);
					});
			}

			{
				std::lock_guard lock(slot->mutex);
				slot->owner = plugin;
				slot->function = reinterpret_cast<ServiceFunction>(*funcSymbol);
			}
			plugin->slots.push_back(slot);
			m_routes.add(method, route, permission, appName);
		}
	}

	m_plugins.emplace(appName, plugin);
	rws::log::info() << "Application " << appName << " loaded from " << libPath.parent_path();
	return { sdk::ExecRes::OK, "Application " + appName + " loaded" };
}

rws::ActionRes rws::RWS::unloadApplication(const std::string& appName)
{
	std::lock_guard lifecycle(m_pluginsMutex);

	const auto it = m_plugins.find(appName);
	if (it == m_plugins.end())
		return { sdk::ExecRes::DATANOTFOUND, "Application " + appName + " is not loaded" };

	const std::shared_ptr<PluginLibrary> plugin = it->second;
	if (t_runningApplication == plugin.get())
		return { sdk::ExecRes::FAILED, "Application " + appName + " cannot be unloaded from one of its own routes" };

	// 1. New requests stop reaching the application: its routes leave the table, and its slots are unbound.
	{
		std::unique_lock routes(m_routesMutex);
		m_routes.removeApplication(appName);
	}
	for (const auto& weakSlot : plugin->slots)
	{
		const auto slot = weakSlot.lock();
		if (!slot)
			continue;

		std::lock_guard lock(slot->mutex);
		if (slot->owner == plugin)
		{
			slot->owner.reset();
			slot->function = nullptr;
		}
	}

	// 2. The requests already running finish first. Then the optional onUnload() runs and the library is closed.
	{
		std::unique_lock running(plugin->guard);
		plugin->active = false;

		if (plugin->unload)
		{
			try
			{
				plugin->unload(plugin->appDir);
			}
			catch (const std::exception& e)
			{
				rws::log::error() << "onUnload of application " << appName << " failed: " << e.what();
			}
			catch (...)
			{
				rws::log::error() << "onUnload of application " << appName << " failed with an unknown exception";
			}
		}

		plugin->library = TK4CPP::DynLib::Library{};  // closes the library
	}

	m_plugins.erase(it);
	rws::log::info() << "Application " << appName << " unloaded";
	return { sdk::ExecRes::OK, "Application " + appName + " unloaded" };
}

std::vector<std::string> rws::RWS::loadedApplications() const
{
	std::lock_guard lifecycle(m_pluginsMutex);
	std::vector<std::string> names;
	for (const auto& [name, plugin] : m_plugins)
		names.push_back(name);
	return names;
}
