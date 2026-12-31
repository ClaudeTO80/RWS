/**
 * @file Common.h
 * @brief Basic types shared by the RWS SDK.
 */
#pragma once

#include <optional>
#include <string_view>

namespace rws
{
	/// HTTP method of a route or of an authorization rule.
	/// @note The delete method is spelled DELETE_ to avoid clashes with the DELETE macro of some platforms.
	enum class METHOD
	{
		GET,
		POST,
		DELETE_,
		PUT,
		PATCH,
		OPTIONS,
	};

	/// Subject of the requests without a bearer token. It is reserved: no user name and no role name may be "*".
	/// As a role, "*" holds the rules of the anonymous requests (for example the login route).
	inline constexpr std::string_view anonymousSubject = "*";

	/// @param m The method.
	/// @return The spelling stored in auth_role_permissions and used as the Casbin action ("GET", "DELETE", ...).
	inline std::string_view methodToString(METHOD m) noexcept
	{
		switch (m)
		{
		case METHOD::GET:     return "GET";
		case METHOD::POST:    return "POST";
		case METHOD::PUT:     return "PUT";
		case METHOD::PATCH:   return "PATCH";
		case METHOD::OPTIONS: return "OPTIONS";
		case METHOD::DELETE_: return "DELETE";
		}
		return {};
	}

	/// @param text Upper-case method name, as sent by HTTP clients or stored in the policy tables.
	/// @return The method, or std::nullopt when @p text is not one of the supported methods.
	inline std::optional<METHOD> methodFromString(std::string_view text) noexcept
	{
		if (text == "GET")     return METHOD::GET;
		if (text == "POST")    return METHOD::POST;
		if (text == "PUT")     return METHOD::PUT;
		if (text == "PATCH")   return METHOD::PATCH;
		if (text == "OPTIONS") return METHOD::OPTIONS;
		if (text == "DELETE")  return METHOD::DELETE_;
		return std::nullopt;
	}
}
