/**
 * @file LifecycleTest.cpp
 * @brief Run-time test of the plugin lifecycle: loading, unloading and reloading applications of a running server.
 * @details
 * Starts an rws::RWS on a temporary base folder with four applications and checks, over HTTP and through the
 * server API, that:
 *  - a plugin route answers while the application is loaded, and answers 404 once it is unloaded;
 *  - onLoad() and onUnload() run once each, in order, and the library is closed (Linux: no mapping left);
 *  - an unload waits for the request that is already running in the application;
 *  - an application cannot be unloaded from one of its own routes;
 *  - an onLoad() that throws leaves the application unloaded and the server running;
 *  - a service whose route is already served by another application is not registered;
 *  - a new route cannot be added once the server is running.
 * Authorization is not part of this test: the pre-routing handler lets every request through, so the routes are
 * reached directly. The authorization of the routes is covered by the smoke test.
 *
 * The executable takes the path of the plugin library built from tests/lifecycle/plugin.cpp.
 * It returns 0 when every check passes.
 */
#include <chrono>
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <thread>

#include "httplib.h"
#include "TK4CPP/DynLib/DynLib.h"

#include "RwsSdk/Rws.h"

namespace fs = std::filesystem;

namespace
{
	int g_failures = 0;

	void check(bool condition, const std::string& what)
	{
		if (condition)
		{
			std::cout << "  ok    " << what << '\n';
		}
		else
		{
			++g_failures;
			std::cout << "  FAIL  " << what << '\n';
		}
	}

	void writeFile(const fs::path& path, const std::string& text)
	{
		fs::create_directories(path.parent_path());
		std::ofstream(path) << text;
	}

	/// Application configuration: one application with the services ping, slow, self and x.
	/// @param name  Application name and library name.
	/// @param entry Route prefix.
	std::string appConfig(const std::string& name, const std::string& entry)
	{
		auto service = [](const std::string& serviceName, const std::string& path, const std::string& function) {
			return "<Service method=\"get\"><Name>" + serviceName + "</Name><Path>" + path + "</Path>"
				"<Permission>" + serviceName + ":read</Permission>"
				"<Execution><Function><Name>" + function + "</Name></Function></Execution></Service>";
			};
		return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Application><Info><Name>" + name + "</Name><Entry>" + entry +
			"</Entry><Library><Path>.</Path><Name>" + name + "</Name></Library></Info><Services>" +
			service("ping", "/ping", "ping") + service("slow", "/slow", "slow") + service("self", "/self", "self") +
			"</Services></Application>";
	}

	/// Copies the plugin library into an application folder, under the application name.
	void installPlugin(const fs::path& plugin, const fs::path& appFolder, const std::string& name)
	{
		fs::create_directories(appFolder);
		fs::copy_file(plugin, appFolder / (name + plugin.extension().string()), fs::copy_options::overwrite_existing);
	}

	/// @return The text of events.log of an application, or an empty string.
	std::string readEvents(const fs::path& base, const std::string& name)
	{
		std::ifstream in(base / "apps" / name / "events.log");
		return { std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>() };
	}

#if defined(__linux__)
	/// @return true when the process still maps a file under the given folder.
	bool libraryStillMapped(const fs::path& folder)
	{
		std::ifstream maps("/proc/self/maps");
		const std::string needle = folder.string();
		for (std::string line; std::getline(maps, line);)
		{
			if (line.find(needle) != std::string::npos)
				return true;
		}
		return false;
	}

	/// Checks that no library of the folder is mapped any more.
	void checkNotMapped(const fs::path& folder, const std::string& what)
	{
		check(!libraryStillMapped(folder), what);
	}
#else
	/// The mappings are read from /proc, which exists on Linux only: the check is reported as skipped elsewhere.
	void checkNotMapped(const fs::path&, const std::string& what)
	{
		std::cout << "  skip  " << what << " (checked on Linux only)\n";
	}
#endif

	/// Sets an environment variable for this process.
	void setEnv(const char* name, const char* value)
	{
#if defined(_WIN32)
		_putenv_s(name, value);
#else
		setenv(name, value, 1);
#endif
	}

	bool hasRoute(const rws::RWS& srv, const std::string& pattern)
	{
		for (const auto& route : srv.routes())
		{
			if (route.pattern == pattern)
				return true;
		}
		return false;
	}

	std::string ownerOf(const rws::RWS& srv, const std::string& pattern)
	{
		for (const auto& route : srv.routes())
		{
			if (route.pattern == pattern)
				return route.application;
		}
		return "<none>";
	}
}

int main(int argc, char** argv)
{
	if (argc < 2)
	{
		std::cerr << "Usage: " << argv[0] << " <plugin library>\n";
		return 2;
	}

	const fs::path plugin = argv[1];
	const fs::path base = fs::temp_directory_path() / ("rws_lifecycle_" + std::to_string(std::random_device{}()));
	fs::create_directories(base / "config");
	fs::create_directories(base / "data");
	fs::create_directories(base / "apps");

	const int port = 20000 + static_cast<int>(std::random_device{}() % 20000);
	writeFile(base / "config" / "server.xml",
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Server><Name>127.0.0.1</Name><Port>" + std::to_string(port) +
		"</Port><SSL><Enabled>false</Enabled></SSL></Server>\n");
	writeFile(base / "config" / "db.xml",
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<DB><Connector><Type>SQLite</Type><ConnString>data/app.db</ConnString>"
		"</Connector></DB>\n");
	setEnv("RWS_JWT_SECRET", "lifecycle-test-secret-key-that-is-longer-than-32-bytes");

	// lifecycle: loaded at start-up. zdup: same routes, sorted after lifecycle, so its routes must be refused.
	// broken: its onLoad fails. late: its library is copied after start-up, so it is loaded after start().
	for (const std::string name : { "lifecycle", "zdup", "broken" })
	{
		const std::string entry = name == "broken" ? "/broken" : "/life";
		writeFile(base / "apps" / name / "rws_app_server_config.xml", appConfig(name, entry));
		installPlugin(plugin, base / "apps" / name, name);
	}
	writeFile(base / "apps" / "broken" / "fail_on_load", "");
	writeFile(base / "apps" / "late" / "rws_app_server_config.xml", appConfig("late", "/late"));

	std::cout << "Start-up\n";
	rws::RWS srv;
	check(srv.init(base), "init loads the server configuration and the applications");
	srv.set_pre_routing_handler([](const httplib::Request&, httplib::Response&) {
		return httplib::Server::HandlerResponse::Unhandled;
		});

	check(srv.loadedApplications() == std::vector<std::string>{ "lifecycle", "zdup" },
		"lifecycle and zdup are loaded at start-up; broken is not (its onLoad throws)");
	check(ownerOf(srv, "/life/ping") == "lifecycle", "route /life/ping belongs to lifecycle");
	check(readEvents(base, "lifecycle") == "load\n", "onLoad of lifecycle ran once");

	// Late application: its library is not there yet, so start-up logs an error and skips it.
	installPlugin(plugin, base / "apps" / "late", "late");

	std::thread serving([&srv] { srv.start(); });
	httplib::Client client("127.0.0.1", port);
	client.set_read_timeout(10);
	for (int i = 0; i < 100; ++i)
	{
		if (auto r = client.Get("/life/ping"); r)
			break;
		std::this_thread::sleep_for(std::chrono::milliseconds(50));
	}

	std::cout << "Running server\n";
	{
		auto r = client.Get("/life/ping");
		check(r && r->status == 200 && r->body == "pong", "GET /life/ping answers pong while lifecycle is loaded");
	}

	check(srv.loadApplication("lifecycle").first == rws::sdk::ExecRes::DATAALREADYDEFINED,
		"loading an application twice is refused");

	check(srv.unloadApplication("lifecycle").first == rws::sdk::ExecRes::OK, "unloadApplication(lifecycle) succeeds");
	{
		auto r = client.Get("/life/ping");
		check(r && r->status == 404, "GET /life/ping answers 404 after the unload");
	}
	check(!hasRoute(srv, "/life/ping"), "the route of lifecycle left the route table");
	check(readEvents(base, "lifecycle") == "load\nunload\n", "onUnload ran after onLoad, once");
	checkNotMapped(fs::canonical(base / "apps" / "lifecycle"), "the library of lifecycle is no longer mapped");
	check(srv.unloadApplication("lifecycle").first == rws::sdk::ExecRes::DATANOTFOUND, "unloading twice reports not loaded");

	check(srv.loadApplication("lifecycle").first == rws::sdk::ExecRes::OK, "lifecycle loads again");
	{
		auto r = client.Get("/life/ping");
		check(r && r->status == 200 && r->body == "pong", "GET /life/ping answers pong after the reload");
	}
	check(readEvents(base, "lifecycle") == "load\nunload\nload\n", "onLoad ran again after the reload");

	{
		auto r = client.Get("/life/self");
		check(r && r->status == 200 && r->body == "refused", "an application cannot unload itself from its own route");
		auto ping = client.Get("/life/ping");
		check(ping && ping->status == 200, "lifecycle still answers after the refused self-unload");
	}

	std::cout << "Unload while a request runs\n";
	{
		httplib::Result slowResult;
		std::thread requester([&] { slowResult = httplib::Client("127.0.0.1", port).Get("/life/slow"); });
		std::this_thread::sleep_for(std::chrono::milliseconds(500));  // the slow service is now running

		const auto start = std::chrono::steady_clock::now();
		const auto unloaded = srv.unloadApplication("lifecycle");
		const auto waited = std::chrono::steady_clock::now() - start;
		requester.join();

		check(unloaded.first == rws::sdk::ExecRes::OK, "unload succeeds while a request of the application runs");
		check(waited >= std::chrono::milliseconds(800), "unload waits for the running request to finish");
		check(slowResult && slowResult->status == 200 && slowResult->body == "done",
			"the running request completes with its own answer");
		auto r = client.Get("/life/ping");
		check(r && r->status == 404, "new requests get 404 once the unload is done");
		check(srv.loadApplication("lifecycle").first == rws::sdk::ExecRes::OK, "lifecycle loads again after that unload");
	}

	std::cout << "Failing onLoad\n";
	{
		const auto r = srv.loadApplication("broken");
		check(r.first == rws::sdk::ExecRes::FAILED, "loading broken fails when onLoad throws");
		auto get = client.Get("/broken/ping");
		check(get && get->status == 404, "no route of broken is registered after its onLoad failed");
		checkNotMapped(fs::canonical(base / "apps" / "broken"), "the library of broken is closed after the failure");
	}

	std::cout << "Routes after start()\n";
	{
		const auto r = srv.loadApplication("late");
		check(r.first == rws::sdk::ExecRes::OK, "late loads after start()");
		check(!hasRoute(srv, "/late/ping"), "a route that did not exist before start() is not added once running");
		auto get = client.Get("/late/ping");
		check(get && get->status == 404, "GET /late/ping answers 404");
	}

	srv.stop();
	serving.join();

	std::error_code ec;
	fs::remove_all(base, ec);

	std::cout << (g_failures == 0 ? "PASS" : "FAIL") << ": " << g_failures << " failed check(s)\n";
	return g_failures == 0 ? 0 : 1;
}
