/**
 * @file RouteTable.cpp
 * @brief Implementation of rws::matchRoute and rws::RouteTable.
 */
#include "RwsSdk/RouteTable.h"

namespace
{
	/// Splits @p text on '/' and keeps the empty segments, so "/a/" and "/a" differ.
	std::vector<std::string_view> segments(std::string_view text)
	{
		std::vector<std::string_view> out;
		size_t start = 0;
		while (true)
		{
			const size_t slash = text.find('/', start);
			out.push_back(text.substr(start, slash == std::string_view::npos ? std::string_view::npos : slash - start));
			if (slash == std::string_view::npos)
				return out;
			start = slash + 1;
		}
	}
}

bool rws::matchRoute(std::string_view pattern, std::string_view path) noexcept
{
	const auto want = segments(pattern);
	const auto got = segments(path);
	if (want.size() != got.size())
		return false;

	for (size_t i = 0; i < want.size(); ++i)
	{
		const bool isParam = want[i].size() > 1 && want[i].front() == ':';
		if (isParam)
		{
			if (got[i].empty())
				return false;
		}
		else if (want[i] != got[i])
		{
			return false;
		}
	}
	return true;
}

void rws::RouteTable::add(METHOD method, std::string pattern, std::string permission, std::string application)
{
	m_entries.push_back({ method, std::move(pattern), std::move(permission), std::move(application) });
}

bool rws::RouteTable::contains(METHOD method, std::string_view pattern) const
{
	for (const auto& entry : m_entries)
	{
		if (entry.method == method && entry.pattern == pattern)
			return true;
	}
	return false;
}

void rws::RouteTable::removeApplication(std::string_view application)
{
	std::erase_if(m_entries, [application](const RouteEntry& entry) {
		return !entry.application.empty() && entry.application == application;
		});
}

const rws::RouteEntry* rws::RouteTable::find(METHOD method, std::string_view path) const
{
	for (const auto& entry : m_entries)
	{
		if (entry.method == method && matchRoute(entry.pattern, path))
			return &entry;
	}
	return nullptr;
}
