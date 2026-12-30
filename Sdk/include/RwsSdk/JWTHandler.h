#pragma once

#include <chrono>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace rws
{
	/// Token creation and validation for the server (HS256), backed by TK4CPP::JWT.
	/// The signing key is never compiled in: it must be loaded with loadSecretKey*() before
	/// create() is used. Without a key, create() throws and validate() rejects every token.
	class JWTHandler final
	{
	public:
		/// Loads the signing key from a file that must be owned by the effective user and not readable by others (POSIX).
		/// @param path  Key file with at least 32 bytes of random data.
		/// @param error Receives the reason when the call fails.
		static bool loadSecretKeyFromFile(const std::filesystem::path& path, std::string& error);

		/// Loads the signing key from a string (for example from an environment variable).
		static bool loadSecretKey(const std::string& key, std::string& error);

		static bool hasSecretKey();

		static void setTokenDuration(std::chrono::duration<int> tokenDuration);

		static bool validate(const std::string& token);
		static bool validate(const std::string& token, const std::string& issuer);
		static bool validate(const std::string& token, const std::map<std::string, std::string>& claims);
		static bool validate(const std::string& token, const std::string& issuer, const std::map<std::string, std::string>& claims);

		/// Returns the "user" claim of a valid token, or an empty string.
		static std::string getUser(const std::string& token);

		static std::string create(const std::string& username, const std::vector<std::string>& roles);
		static std::string create(const std::string& username, const std::vector<std::string>& roles,
			const std::chrono::duration<int>& tokenDuration);
	};
}
