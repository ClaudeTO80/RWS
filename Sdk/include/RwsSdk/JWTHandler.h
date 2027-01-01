/**
 * @file JWTHandler.h
 * @brief Creation and validation of the HS256 tokens of the server, backed by TK4CPP::JWT.
 */
#pragma once

#include <chrono>
#include <filesystem>
#include <map>
#include <optional>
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
		/// @return true when the key is loaded.
		static bool loadSecretKeyFromFile(const std::filesystem::path& path, std::string& error);

		/// Loads the signing key from a string (for example from an environment variable).
		/// @param key   Key, at least 32 bytes.
		/// @param error Receives the reason when the call fails.
		/// @return true when the key is loaded.
		static bool loadSecretKey(const std::string& key, std::string& error);

		/// @return true when a signing key is loaded.
		static bool hasSecretKey();

		/// Sets the lifetime of the tokens created by create(). The value comes from JWT/TokenDurationHours in server.xml.
		/// @param tokenDuration Lifetime.
		static void setTokenDuration(std::chrono::duration<int> tokenDuration);

		/// Validates a token. The overloads with an issuer or with claims check those values in addition to the token itself.
		/// @param token The token.
		/// @return true when the token is valid.
		static bool validate(const std::string& token);
		/// Validates a token and its issuer.
		/// @param token  The token.
		/// @param issuer Expected issuer.
		/// @return true when the token is valid.
		static bool validate(const std::string& token, const std::string& issuer);
		/// Validates a token and its claims.
		/// @param token  The token.
		/// @param claims Expected claim values, by name.
		/// @return true when the token is valid.
		static bool validate(const std::string& token, const std::map<std::string, std::string>& claims);
		/// Validates a token, its issuer and its claims.
		/// @param token  The token.
		/// @param issuer Expected issuer.
		/// @param claims Expected claim values, by name.
		/// @return true when the token is valid.
		static bool validate(const std::string& token, const std::string& issuer, const std::map<std::string, std::string>& claims);

		/// Returns the "user" claim of a valid token, or an empty string.
		/// @param token The token.
		static std::string getUser(const std::string& token);

		/// Sets the issuer written to new tokens and required from every token checked by accept().
		/// The value comes from JWT/Issuer in server.xml. Call it before the server starts.
		/// @param issuer Non-empty, at most 256 characters.
		/// @return true when the issuer was set; false when it is empty or too long, and the previous one is kept.
		static bool setIssuer(const std::string& issuer);

		/// @return the issuer that new tokens carry.
		static std::string issuer();

		/// @return the `jti` of a token, or nothing when it has none. The signature is not checked: use accept() first.
		static std::optional<std::string> tokenId(const std::string& token);

		/// @return the `iat` of a token, in seconds since the epoch, or nothing when it has none. Not verified: use accept() first.
		static std::optional<std::chrono::seconds> issuedAt(const std::string& token);

		/// Revocation times by username. A token of a user is refused when it was issued at or before the user's time.
		using RevocationTable = std::map<std::string, std::chrono::seconds>;

		/// Replaces the revocation table. Thread-safe: the server calls it on SIGHUP while requests run.
		/// @param revoked The table read from the authentication database.
		static void setRevocations(const RevocationTable& revoked);

		/// Full check of a bearer token: signature, expiry, issuer, a user claim, and the revocation of that user.
		/// Use this instead of validate() and getUser() when the result decides access.
		/// @param token The token.
		/// @return true when the token is valid and its user has not revoked it.
		static bool accept(const std::string& token);

		/// Creates a token with the default lifetime.
		/// @param username The "user" claim.
		/// @param roles    The "roles" claim.
		/// @return The signed token.
		/// @throws (per TK4CPP::JWT) when no signing key is loaded.
		static std::string create(const std::string& username, const std::vector<std::string>& roles);
		/// Creates a token with a given lifetime.
		/// @param username     The "user" claim.
		/// @param roles        The "roles" claim.
		/// @param tokenDuration Lifetime of this token.
		/// @return The signed token.
		static std::string create(const std::string& username, const std::vector<std::string>& roles,
			const std::chrono::duration<int>& tokenDuration);
	};
}
