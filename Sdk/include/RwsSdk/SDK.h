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
			OK,
			WRONGDATA,
			DATANOTFOUND,
			DATAALREADYDEFINED,
			FAILED
		};

		/// Content types used by populateResponse().
		enum class ContentType
		{
			TEXT_PLAIN,
			TEXT_HTML,
			APPLICATION_XML,
			APPLICATION_JSON,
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
		void populateResponse(httplib::Response& res, int status, const std::map<std::string, std::any>& body);

		/// Maps an exception to a 500 text/plain response.
		void populateResponse(httplib::Response& res, const std::exception& eg);
	}

	/// Pair of result code and message (or token, for authentication).
	typedef std::pair<sdk::ExecRes, std::string> ActionRes;

	/// Plugin entry point, called once per loaded library with the server instance.
	typedef void(*ServiceLoadFun)(const std::filesystem::path& appDir, const rws::RWS* const server);

	/// Plugin service function, registered as an httplib route.
	typedef void(*ServiceFunction)(const httplib::Request&, httplib::Response&);
}
