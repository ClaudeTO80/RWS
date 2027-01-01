/**
 * @file SDK.h
 * @brief Common result types, response helpers and plugin function types of the RWS SDK.
 */
#pragma once

#include <any>
#include <exception>
#include <filesystem>
#include <map>
#include <string>
#include <utility>

#include "httplib.h"

namespace rws
{
	class RWS;
	class DbHandler;

	namespace sdk
	{
		/// Result code shared by the SDK operations.
		enum class ExecRes
		{
			OK,                 ///< The operation succeeded.
			WRONGDATA,          ///< The input is missing or malformed.
			DATANOTFOUND,       ///< The requested user, role or entry does not exist.
			DATAALREADYDEFINED, ///< The entry already exists.
			FAILED              ///< Any other error, such as a database or back-end failure.
		};

		/// Content types used by populateResponse().
		enum class ContentType
		{
			TEXT_PLAIN,       ///< text/plain
			TEXT_HTML,        ///< text/html
			APPLICATION_XML,  ///< application/xml
			APPLICATION_JSON, ///< application/json
		};

		/// Sets status, reason phrase, Content-Type and body of a response.
		/// @param res    The response to fill.
		/// @param status HTTP status code (the standard reason phrase is set when known).
		/// @param body   Response body.
		/// @param type   Value for the Content-Type header.
		void populateResponse(httplib::Response& res, int status, const std::string& body, ContentType type);

		/// Serializes a map of scalar values to a JSON object and sets it as an application/json body.
		/// Supported value types: std::string, bool, int, long long, unsigned long long, size_t, float, double.
		/// Other types are ignored.
		/// @param res    The response to fill.
		/// @param status HTTP status code.
		/// @param body   Key/value pairs of the JSON object; the values are std::any.
		void populateResponse(httplib::Response& res, int status, const std::map<std::string, std::any>& body);

		/// Maps an exception to a 500 text/plain response.
		/// @param res The response to fill.
		/// @param eg  The exception; its what() text becomes the body.
		void populateResponse(httplib::Response& res, const std::exception& eg);
	}

	/// Pair of result code and message (or token, for authentication).
	typedef std::pair<sdk::ExecRes, std::string> ActionRes;

	/// Plugin entry point, called once per loaded library with the server instance.
	/// @param appDir The folder that contains the plugin library.
	/// @param server The server that loads the plugin.
	typedef void(*ServiceLoadFun)(const std::filesystem::path& appDir, const rws::RWS* const server);

	/// Optional plugin exit point, called once before the library is unloaded (see RWS::unloadApplication()).
	/// It runs after every request of the application has finished, and must not throw: an exception that
	/// leaves the library is not caught by the server.
	/// @param appDir The folder that contains the plugin library.
	typedef void(*ServiceUnloadFun)(const std::filesystem::path& appDir);

	/// Plugin service function, registered as an httplib route.
	typedef void(*ServiceFunction)(const httplib::Request&, httplib::Response&);
}
