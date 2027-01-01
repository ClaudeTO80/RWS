/**
 * @file RouteTable.h
 * @brief The routes of the server, each with the permission that authorizes it.
 * @details A route pattern is a literal path or a path with ":name" segments, which match one non-empty segment
 * ("/users/:id" matches "/users/42"). Any other httplib pattern is not matched, so the request is refused.
 */
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "RwsSdk/Common.h"

namespace rws
{
	/// One route: the method and pattern it is registered with, and the permission that authorizes it.
	struct RouteEntry
	{
		METHOD method{ METHOD::GET };  ///< HTTP method.
		std::string pattern;           ///< Route pattern, for example "/crm/v1/users/:id".
		std::string permission;        ///< Permission name. Empty when the route has none: it is always denied.
		std::string application;       ///< Application that registered the route; empty for routes added by the host.
	};

	/// @param pattern A route pattern (see the file comment).
	/// @param path    The request path, without the query string.
	/// @return true when @p path is matched by @p pattern.
	bool matchRoute(std::string_view pattern, std::string_view path) noexcept;

	/// Routes in registration order. The first entry whose method and pattern match a request is the route of the request.
	class RouteTable
	{
	public:
		/// Adds a route.
		/// @param method      HTTP method.
		/// @param pattern     Route pattern.
		/// @param permission  Permission that authorizes the route; empty denies every request.
		/// @param application Application that owns the route; empty for host routes.
		void add(METHOD method, std::string pattern, std::string permission, std::string application = {});
		/// @return true when a route with the same method and pattern is already in the table.
		bool contains(METHOD method, std::string_view pattern) const;
		/// Removes every route of @p application. The other routes keep their order.
		/// @param application The application name.
		void removeApplication(std::string_view application);
		/// @return The first route for @p method and @p path, or nullptr when none matches.
		const RouteEntry* find(METHOD method, std::string_view path) const;
		/// @return Every route, in registration order.
		const std::vector<RouteEntry>& entries() const { return m_entries; }
	private:
		std::vector<RouteEntry> m_entries;  ///< Routes in registration order.
	};
}
