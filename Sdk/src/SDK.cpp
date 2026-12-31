/**
 * @file SDK.cpp
 * @brief Implementation of the response helpers declared in SDK.h.
 */
#include <cstdint>
#include <map>
#include <typeindex>

#include "RwsSdk/SDK.h"

#include "TK4CPP/JSON/Json.h"
#include "TK4CPP/JSON/Value.h"

namespace
{
	/// Reason phrases from the IANA registry (https://www.iana.org/assignments/http-status-codes/http-status-codes.xhtml).
	const std::map<int, std::string>& reasonPhrases()
	{
		static const std::map<int, std::string> phrases{
			{100, "Continue"}, {101, "Switching Protocols"}, {102, "Processing"}, {103, "Early Hints"},
			{200, "OK"}, {201, "Created"}, {202, "Accepted"}, {203, "Non-Authoritative Information"},
			{204, "No Content"}, {205, "Reset Content"}, {206, "Partial Content"}, {207, "Multi-Status"},
			{208, "Already Reported"}, {226, "IM Used"},
			{300, "Multiple Choices"}, {301, "Moved Permanently"}, {302, "Found"}, {303, "See Other"},
			{304, "Not Modified"}, {305, "Use Proxy"}, {307, "Temporary Redirect"}, {308, "Permanent Redirect"},
			{400, "Bad Request"}, {401, "Unauthorized"}, {402, "Payment Required"}, {403, "Forbidden"},
			{404, "Not Found"}, {405, "Method Not Allowed"}, {406, "Not Acceptable"},
			{407, "Proxy Authentication Required"}, {408, "Request Timeout"}, {409, "Conflict"}, {410, "Gone"},
			{411, "Length Required"}, {412, "Precondition Failed"}, {413, "Content Too Large"},
			{414, "URI Too Long"}, {415, "Unsupported Media Type"}, {416, "Range Not Satisfiable"},
			{417, "Expectation Failed"}, {421, "Misdirected Request"}, {422, "Unprocessable Content"},
			{423, "Locked"}, {424, "Failed Dependency"}, {425, "Too Early"}, {426, "Upgrade Required"},
			{428, "Precondition Required"}, {429, "Too Many Requests"}, {431, "Request Header Fields Too Large"},
			{451, "Unavailable For Legal Reasons"},
			{500, "Internal Server Error"}, {501, "Not Implemented"}, {502, "Bad Gateway"},
			{503, "Service Unavailable"}, {504, "Gateway Timeout"}, {505, "HTTP Version Not Supported"},
			{506, "Variant Also Negotiates"}, {507, "Insufficient Storage"}, {508, "Loop Detected"},
			{510, "Not Extended"}, {511, "Network Authentication Required"}
		};
		return phrases;
	}

	const char* contentTypeName(rws::sdk::ContentType type)
	{
		switch (type)
		{
		case rws::sdk::ContentType::TEXT_PLAIN:       return "text/plain";
		case rws::sdk::ContentType::TEXT_HTML:        return "text/html";
		case rws::sdk::ContentType::APPLICATION_XML:  return "application/xml";
		case rws::sdk::ContentType::APPLICATION_JSON: return "application/json";
		}
		return "application/octet-stream";
	}
}

void rws::sdk::populateResponse(httplib::Response& res, int status, const std::string& body, ContentType type)
{
	res.status = status;
	res.set_header("Content-Type", contentTypeName(type));

	const auto& phrases = reasonPhrases();
	if (auto it = phrases.find(status); it != phrases.end())
		res.reason = it->second;
	else
		res.reason.clear();

	res.body = body;
}

void rws::sdk::populateResponse(httplib::Response& res, int status, const std::map<std::string, std::any>& body)
{
	TK4CPP::JSON::Value::Object obj;

	for (const auto& [key, value] : body)
	{
		const std::type_index t{ value.type() };

		if (t == std::type_index{ typeid(std::string) })
			obj[key] = TK4CPP::JSON::Value(std::any_cast<std::string>(value));
		else if (t == std::type_index{ typeid(bool) })
			obj[key] = TK4CPP::JSON::Value(std::any_cast<bool>(value));
		else if (t == std::type_index{ typeid(int) })
			obj[key] = TK4CPP::JSON::Value(static_cast<std::int64_t>(std::any_cast<int>(value)));
		else if (t == std::type_index{ typeid(long long) })
			obj[key] = TK4CPP::JSON::Value(static_cast<std::int64_t>(std::any_cast<long long>(value)));
		else if (t == std::type_index{ typeid(std::size_t) })
			obj[key] = TK4CPP::JSON::Value(static_cast<std::int64_t>(std::any_cast<std::size_t>(value)));
		else if (t == std::type_index{ typeid(unsigned long long) })
			obj[key] = TK4CPP::JSON::Value(static_cast<std::int64_t>(std::any_cast<unsigned long long>(value)));
		else if (t == std::type_index{ typeid(float) })
			obj[key] = TK4CPP::JSON::Value(static_cast<double>(std::any_cast<float>(value)));
		else if (t == std::type_index{ typeid(double) })
			obj[key] = TK4CPP::JSON::Value(std::any_cast<double>(value));
	}

	TK4CPP::JSON::SerializeOptions options;
	options.pretty = true;
	populateResponse(res, status, TK4CPP::JSON::serialize(TK4CPP::JSON::Value(std::move(obj)), options),
		ContentType::APPLICATION_JSON);
}

void rws::sdk::populateResponse(httplib::Response& res, const std::exception& e)
{
	populateResponse(res, 500, e.what(), ContentType::TEXT_PLAIN);
}
