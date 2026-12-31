/**
 * @file Common.h
 * @brief Basic types shared by the RWS SDK.
 */
#pragma once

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
}
