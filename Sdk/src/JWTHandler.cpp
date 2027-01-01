/**
 * @file JWTHandler.cpp
 * @brief Implementation of rws::JWTHandler, forwarding to TK4CPP::JWT and mapping its key errors to text.
 */
#include "RwsSdk/JWTHandler.h"

#include "TK4CPP/JWT/JWTHandler.h"

#include <mutex>
#include <exception>

namespace
{
	/// Guards g_revoked: the table is replaced on SIGHUP by one thread while request threads read it.
	std::mutex g_revokedMutex;
	/// The current revocation table. Replaced as a whole by rws::JWTHandler::setRevocations().
	rws::JWTHandler::RevocationTable g_revoked;

	std::string describe(TK4CPP::JWT::KeyError error)
	{
		using E = TK4CPP::JWT::KeyError;
		switch (error)
		{
		case E::Empty:            return "key is empty";
		case E::TooShort:         return "key is shorter than 32 bytes";
		case E::FileError:        return "key file cannot be read or is not a regular file";
		case E::InsecureFile:     return "key file must be owned by the server user and must not be readable by group or others";
		case E::Unsupported:      return "key file loading is not supported on this platform; use RWS_JWT_SECRET";
		case E::MemoryLockFailed: return "key memory could not be protected";
		default:                  return "key rejected";
		}
	}

	bool store(std::expected<void, TK4CPP::JWT::KeyError> result, std::string& error)
	{
		if (result)
			return true;

		error = describe(result.error());
		return false;
	}
}

bool rws::JWTHandler::loadSecretKeyFromFile(const std::filesystem::path& path, std::string& error)
{
	return store(TK4CPP::JWT::JWTHandler::setSecretKeyFromFile(path), error);
}

bool rws::JWTHandler::loadSecretKey(const std::string& key, std::string& error)
{
	return store(TK4CPP::JWT::JWTHandler::setSecretKey(key), error);
}

bool rws::JWTHandler::hasSecretKey()
{
	return TK4CPP::JWT::JWTHandler::hasSecretKey();
}

void rws::JWTHandler::setTokenDuration(std::chrono::duration<int> tokenDuration)
{
	TK4CPP::JWT::JWTHandler::setTokenDuration(tokenDuration);
}

bool rws::JWTHandler::validate(const std::string& token)
{
	return TK4CPP::JWT::JWTHandler::validate(token);
}

bool rws::JWTHandler::validate(const std::string& token, const std::string& issuer)
{
	return TK4CPP::JWT::JWTHandler::validate(token, issuer);
}

bool rws::JWTHandler::validate(const std::string& token, const std::map<std::string, std::string>& claims)
{
	return TK4CPP::JWT::JWTHandler::validate(token, claims);
}

bool rws::JWTHandler::validate(const std::string& token, const std::string& issuer, const std::map<std::string, std::string>& claims)
{
	return TK4CPP::JWT::JWTHandler::validate(token, issuer, claims);
}

std::string rws::JWTHandler::getUser(const std::string& token)
{
	return TK4CPP::JWT::JWTHandler::getUser(token);
}

bool rws::JWTHandler::setIssuer(const std::string& issuer)
{
	return TK4CPP::JWT::JWTHandler::setIssuer(issuer);
}

std::string rws::JWTHandler::issuer()
{
	return TK4CPP::JWT::JWTHandler::issuer();
}

std::optional<std::string> rws::JWTHandler::tokenId(const std::string& token)
{
	return TK4CPP::JWT::JWTHandler::tokenId(token);
}

std::optional<std::chrono::seconds> rws::JWTHandler::issuedAt(const std::string& token)
{
	return TK4CPP::JWT::JWTHandler::issuedAt(token);
}

void rws::JWTHandler::setRevocations(const RevocationTable& revoked)
{
	std::scoped_lock lock(g_revokedMutex);
	g_revoked = revoked;
}

/**
 * @brief Checks the signature, the expiry and the issuer, then the user's revocation time.
 * @details A token is refused when its `iat` is at or before the revocation time of its user. Times are whole
 * seconds, so a token issued in the same second as the revocation is refused too: the conservative choice.
 * A token without `iat`, or whose user claim cannot be read, is refused.
 */
bool rws::JWTHandler::accept(const std::string& token)
{
	if (!TK4CPP::JWT::JWTHandler::validate(token, TK4CPP::JWT::JWTHandler::issuer()))
		return false;

	const auto issued = TK4CPP::JWT::JWTHandler::issuedAt(token);
	if (!issued)
		return false;

	std::string user;
	try
	{
		user = TK4CPP::JWT::JWTHandler::getUser(token);
	}
	catch (const std::exception&)
	{
		return false;  // a valid token without a readable "user" claim
	}

	std::scoped_lock lock(g_revokedMutex);
	const auto it = g_revoked.find(user);
	return it == g_revoked.end() || *issued > it->second;
}

std::string rws::JWTHandler::create(const std::string& username, const std::vector<std::string>& roles)
{
	return TK4CPP::JWT::JWTHandler::create(username, roles);
}

std::string rws::JWTHandler::create(const std::string& username, const std::vector<std::string>& roles,
	const std::chrono::duration<int>& tokenDuration)
{
	return TK4CPP::JWT::JWTHandler::create(username, roles, tokenDuration);
}
