/**
 * @file Policy.cpp
 * @brief Implementation of the policy file reader (rws::parsePolicyFile).
 */
#include "RwsSdk/Policy.h"

#include <fstream>
#include <sstream>

#include "RwsSdk/Common.h"

namespace
{
	/// @return @p text without the spaces at both ends.
	std::string trim(const std::string& text)
	{
		const auto first = text.find_first_not_of(" \t\r");
		if (first == std::string::npos)
			return {};
		const auto last = text.find_last_not_of(" \t\r");
		return text.substr(first, last - first + 1);
	}

	/// Splits a line on commas and trims every field.
	std::vector<std::string> fields(const std::string& line)
	{
		std::vector<std::string> out;
		std::istringstream in(line);
		std::string field;
		while (std::getline(in, field, ','))
			out.push_back(trim(field));
		return out;
	}
}

bool rws::parsePolicyFile(const std::filesystem::path& file, PolicySnapshot& out, std::string& error)
{
	std::ifstream in(file);
	if (!in)
	{
		error = "cannot open " + file.string();
		return false;
	}

	PolicySnapshot parsed;
	std::string line;
	size_t number = 0;
	while (std::getline(in, line))
	{
		++number;
		if (const auto hash = line.find('#'); hash != std::string::npos)
			line.erase(hash);

		const std::string where = file.string() + ":" + std::to_string(number) + ": ";
		const auto f = fields(line);
		if (f.empty() || (f.size() == 1 && f.front().empty()))
			continue;  // empty line or comment

		if (f[0] == "p")
		{
			if (f.size() != 4 || f[1].empty() || f[2].empty())
			{
				error = where + "expected p, subject, permission, METHOD";
				return false;
			}
			const auto method = methodFromString(f[3]);
			if (!method)
			{
				error = where + "unknown method " + f[3];
				return false;
			}
			parsed.policies.push_back({ f[1], f[2], std::string(methodToString(*method)) });
		}
		else if (f[0] == "g")
		{
			if (f.size() != 3 || f[1].empty() || f[2].empty())
			{
				error = where + "expected g, user, role";
				return false;
			}
			parsed.groupings.push_back({ f[1], f[2] });
		}
		else
		{
			error = where + "unknown rule type '" + f[0] + "'";
			return false;
		}
	}

	out.policies.insert(out.policies.end(), parsed.policies.begin(), parsed.policies.end());
	out.groupings.insert(out.groupings.end(), parsed.groupings.begin(), parsed.groupings.end());
	return true;
}
