/**
 * @file plugin.cpp
 * @brief Plugin of the lifecycle test: routes that answer, a slow route, a route that unloads its own application,
 *        and an onLoad that fails when the folder has a file named fail_on_load.
 * @details Every entry point writes its calls to events.log in the folder of the library, so the test can check
 *          the order of onLoad() and onUnload().
 */
#include <chrono>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>

#include "RwsSdk/Rws.h"
#include "RwsSdk/SDK.h"

#if defined(_WIN32)
#define RWS_TEST_EXPORT __declspec(dllexport)
#else
#define RWS_TEST_EXPORT __attribute__((visibility("default")))
#endif

namespace
{
	/// Server that loaded this library. Set by onLoad(); used by the self-unload route.
	const rws::RWS* g_server = nullptr;

	/// Appends one line to events.log in the folder of the library.
	void record(const std::filesystem::path& dir, const std::string& event)
	{
		std::ofstream(dir / "events.log", std::ios::app) << event << '\n';
	}
}

extern "C"
{
	/// Throws when the folder has fail_on_load: the server must then keep the application unloaded.
	RWS_TEST_EXPORT void onLoad(const std::filesystem::path& appDir, const rws::RWS* const server)
	{
		if (std::filesystem::exists(appDir / "fail_on_load"))
			throw std::runtime_error("refused by fail_on_load");

		g_server = server;
		record(appDir, "load");
	}

	/// Called before the library is closed.
	RWS_TEST_EXPORT void onUnload(const std::filesystem::path& appDir)
	{
		record(appDir, "unload");
	}

	/// Route /life/ping: answers at once.
	RWS_TEST_EXPORT void ping(const httplib::Request&, httplib::Response& res)
	{
		res.status = 200;
		res.set_content("pong", "text/plain");
	}

	/// Route /life/slow: answers after 1.5 seconds, so that an unload can overlap it.
	RWS_TEST_EXPORT void slow(const httplib::Request&, httplib::Response& res)
	{
		std::this_thread::sleep_for(std::chrono::milliseconds(1500));
		res.status = 200;
		res.set_content("done", "text/plain");
	}

	/// Route /life/self: asks the server to unload this application from its own route, which must be refused.
	RWS_TEST_EXPORT void self(const httplib::Request&, httplib::Response& res)
	{
		// Test only: the pointer comes from onLoad() as const. unloadApplication() is not const.
		auto* server = const_cast<rws::RWS*>(g_server);
		const auto result = server->unloadApplication("lifecycle");
		res.status = 200;
		res.set_content(result.first == rws::sdk::ExecRes::FAILED ? "refused" : "unloaded", "text/plain");
	}
}
