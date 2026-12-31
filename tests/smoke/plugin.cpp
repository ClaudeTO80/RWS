/**
 * @file plugin.cpp
 * @brief Test plugin for the HTTP smoke test: two services with permissions, one without, and a login service.
 * @details Built as a module named crm (crm.so on Linux). The login reads the user name on the first line of the
 *          request body and the password on the second line, so that the password is not in the access log.
 */
#include <filesystem>
#include <string>

#include "httplib.h"
#include "RwsSdk/AuthHandler.h"

extern "C"
{
	/// Called once when the library is loaded. Nothing to register: the routes are in rws_app_server_config.xml.
	void onLoad(const std::filesystem::path&, const void*) {}

	/// Service `users-list`: answers 200 with a fixed body.
	void listUsers(const httplib::Request&, httplib::Response& res)
	{
		res.status = 200;
		res.set_content("users", "text/plain");
	}

	/// Service `users-write` (path /users/:id): answers 200 and echoes the id.
	void writeUser(const httplib::Request& req, httplib::Response& res)
	{
		res.status = 200;
		res.set_content("wrote " + req.path_params.at("id"), "text/plain");
	}

	/// Service `secret`: has no permission, so it must never be reached.
	void secret(const httplib::Request&, httplib::Response& res)
	{
		res.status = 200;
		res.set_content("secret", "text/plain");
	}

	/// Service `login`: answers 200 with the token, or 401.
	void login(const httplib::Request& req, httplib::Response& res)
	{
		const std::string body = req.body;
		const auto newline = body.find('\n');
		const std::string user = body.substr(0, newline);
		const std::string password = newline == std::string::npos ? std::string{} : body.substr(newline + 1);

		const auto r = rws::AuthHandler::authenticate(user, password);
		res.status = r.first == rws::sdk::ExecRes::OK ? 200 : 401;
		res.set_content(r.first == rws::sdk::ExecRes::OK ? r.second : std::string("denied"), "text/plain");
	}
}
