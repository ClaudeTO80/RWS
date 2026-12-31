/**
 * @file AuthDB.cpp
 * @brief Implementation of rws::AuthDB and rws::FactoryAuthDB over TK4CPP::DB, with PBKDF2 passwords.
 */
#include <expected>
#include <optional>
#include <stdexcept>
#include <string>
#include <variant>

#include "RwsSdk/AuthDB.h"
#include "RwsSdk/DbHandler.h"
#include "RwsSdk/Entity.h"

#include "TK4CPP/Crypto/Password.h"

namespace
{
	using Status = rws::sdk::ExecRes;
	using Res = rws::ActionRes;
	using Params = TK4CPP::DB::Params;
	using Value = TK4CPP::DB::Value;

	Res ok() { return { Status::OK, "OK" }; }
	Res failed(const std::string& msg) { return { Status::FAILED, msg }; }
	Res wrongData(const std::string& msg) { return { Status::WRONGDATA, msg }; }

	/// Maps a TK4CPP::DB error to an action result.
	Res fromDbError(const TK4CPP::DB::Error& e)
	{
		std::string text(TK4CPP::DB::toString(e.code));
		if (!e.message.empty())
			text += ": " + e.message;
		return failed(text);
	}

	/// Maps a TK4CPP::Crypto error to an action result.
	Res fromCryptoError(const TK4CPP::Crypto::Error& e)
	{
		return failed(std::string("Password hashing failed: ").append(e.message));
	}

	/// Text form of a cell; NULL and non-text cells read as empty strings.
	std::string asText(const Value& v)
	{
		if (const auto* s = std::get_if<std::string>(&v))
			return *s;
		if (const auto* i = std::get_if<std::int64_t>(&v))
			return std::to_string(*i);
		if (const auto* d = std::get_if<double>(&v))
			return std::to_string(*d);
		return {};
	}

	/// Converts an HTTP method to the string stored in auth_role_permissions.
	std::optional<std::string> methodName(rws::METHOD m)
	{
		switch (m)
		{
		case rws::METHOD::GET:     return "GET";
		case rws::METHOD::POST:    return "POST";
		case rws::METHOD::PUT:     return "PUT";
		case rws::METHOD::PATCH:   return "PATCH";
		case rws::METHOD::OPTIONS: return "OPTIONS";
		case rws::METHOD::DELETE_: return "DELETE";
		}
		return std::nullopt;
	}

	/// Deletes a user and all of its role assignments in one transaction.
	/// @details Role links go first, so no assignment can outlive its user. Rolls back on any database error.
	///          The caller must hold the AuthDB mutex.
	/// @param conn The open connection.
	/// @param uname The user to delete.
	/// @return OK when the user row was deleted; DATANOTFOUND when no such user exists; FAILED on a database error.
	Res deleteUserRows(TK4CPP::DB::IConnection& conn, const std::string& uname)
	{
		const Params params{ { "username", Value{ uname } } };
		std::int64_t removed = 0;

		auto done = TK4CPP::DB::transaction(conn, [&]() -> TK4CPP::DB::Result<void> {
			auto roles = conn.execute("DELETE FROM auth_user_roles WHERE username = :username", params);
			if (!roles)
				return std::unexpected(roles.error());

			auto user = conn.execute("DELETE FROM auth_user WHERE username = :username", params);
			if (!user)
				return std::unexpected(user.error());

			removed = *user;
			return {};
		});
		if (!done)
			return fromDbError(done.error());

		return removed == 0 ? Res{ Status::DATANOTFOUND, "User not found" } : ok();
	}

	/// Checks @p cred against the stored PHC hash of @p uname.
	/// @details Unknown users and wrong passwords both report "Wrong credentials", so the result does not reveal
	///          which usernames exist. The caller must hold the AuthDB mutex.
	/// @param conn The open connection.
	/// @param uname The username to check.
	/// @param cred The password to verify.
	/// @return OK when the password matches; FAILED otherwise, with the database or crypto error when one occurred.
	Res verifyUser(TK4CPP::DB::IConnection& conn, const std::string& uname, const std::string& cred)
	{
		auto rs = conn.query("SELECT password FROM auth_user WHERE username = :username", { { "username", Value{ uname } } });
		if (!rs)
			return fromDbError(rs.error());

		if (rs->rows.empty())
			return failed("Wrong credentials");

		const std::string storedHash = asText(rs->rows.front().front());
		if (storedHash.empty())
			return failed("Wrong credentials");

		auto matches = TK4CPP::Crypto::verifyPassword(cred, storedHash);
		if (!matches)
			return fromCryptoError(matches.error());

		return *matches ? ok() : failed("Wrong credentials");
	}
}

void rws::AuthDB::initInternal(const std::vector<std::string>& values)
{
	if (values.size() < 2)
		throw std::invalid_argument("AuthDB: connector and connection string are required");

	std::string error;
	m_conn = openConnection(values[0], values[1], error);
	if (!m_conn)
		throw std::invalid_argument("AuthDB: " + error);
}

rws::ActionRes rws::AuthDB::authenticateInternal(const std::string& uname, const std::string& cred)
{
	if (uname.empty() || cred.empty())
		return wrongData("Missing username or password");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	return verifyUser(*m_conn, uname, cred);
}

rws::ActionRes rws::AuthDB::createUser(const std::string& uname, const std::string& pwd, const std::string& /*data*/)
{
	if (uname.empty() || pwd.empty())
		return wrongData("Missing username or password");

	auto hashed = TK4CPP::Crypto::hashPassword(pwd);
	if (!hashed)
		return fromCryptoError(hashed.error());

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	// The legacy salt column stays empty: the salt is inside the PHC string.
	auto res = m_conn->execute(
		"INSERT INTO auth_user (username, password, salt) VALUES (:username, :password, :salt)",
		{ { "username", Value{ uname } }, { "password", Value{ *hashed } }, { "salt", Value{ std::string{} } } });
	return res ? ok() : fromDbError(res.error());
}

rws::ActionRes rws::AuthDB::deleteUser(const std::string& uname)
{
	if (uname.empty())
		return wrongData("Missing username");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	return deleteUserRows(*m_conn, uname);
}

rws::ActionRes rws::AuthDB::createRole(const std::string& rolename)
{
	if (rolename.empty())
		return failed("Role not defined");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	auto res = m_conn->execute("INSERT INTO auth_role (rolename) VALUES (:rolename)", { { "rolename", Value{ rolename } } });
	return res ? ok() : fromDbError(res.error());
}

rws::ActionRes rws::AuthDB::removeRole(const std::string& rolename)
{
	if (rolename.empty())
		return wrongData("Role not defined");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	auto res = m_conn->execute("DELETE FROM auth_role WHERE rolename = :rolename", { { "rolename", Value{ rolename } } });
	if (!res)
		return fromDbError(res.error());

	return *res == 0 ? Res{ Status::DATANOTFOUND, "Role not found" } : ok();
}

rws::ActionRes rws::AuthDB::setRolePermission(const std::string& rolename, const std::string& resource, METHOD action, USERROLEACTION roleAction)
{
	if (rolename.empty())
		return wrongData("Empty rolename");

	auto method = methodName(action);
	if (!method)
		return wrongData("Unsupported HTTP method");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	const Params params{
		{ "rolename", Value{ rolename } },
		{ "resource", Value{ resource } },
		{ "action", Value{ *method } } };

	auto res = roleAction == USERROLEACTION::ADD
		? m_conn->execute(
			"INSERT INTO auth_role_permissions (rolename, permission, resource, action) VALUES (:rolename, 'allow', :resource, :action)",
			params)
		: m_conn->execute(
			"DELETE FROM auth_role_permissions WHERE rolename = :rolename AND resource = :resource AND action = :action",
			params);

	return res ? ok() : fromDbError(res.error());
}

rws::ActionRes rws::AuthDB::changeUserRole(const std::string& uname, const std::string& rolename, USERROLEACTION action)
{
	return action == USERROLEACTION::ADD
		? setUserRole(uname, rolename)
		: removeUserRole(uname, rolename);
}

rws::ActionRes rws::AuthDB::setUserRole(const std::string& user, const std::string& rolename)
{
	if (user.empty() || rolename.empty())
		return wrongData("Empty username or rolename");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	auto res = m_conn->execute(
		"INSERT INTO auth_user_roles (username, rolename) VALUES (:username, :rolename)",
		{ { "username", Value{ user } }, { "rolename", Value{ rolename } } });
	return res ? ok() : fromDbError(res.error());
}

rws::ActionRes rws::AuthDB::removeUserRole(const std::string& user, const std::string& rolename)
{
	if (user.empty() || rolename.empty())
		return wrongData("Empty username or rolename");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	auto res = m_conn->execute(
		"DELETE FROM auth_user_roles WHERE username = :username AND rolename = :rolename",
		{ { "username", Value{ user } }, { "rolename", Value{ rolename } } });
	return res ? ok() : fromDbError(res.error());
}

/**
 * @brief Replaces the password of an existing user.
 * @param uname The user to update; must exist.
 * @param pwd The new password. It is stored as a PBKDF2-SHA256 PHC string, like createUser().
 * @param data Not used by this back end; it is accepted for interface compatibility.
 * @return OK on success; DATANOTFOUND when the user does not exist; WRONGDATA for empty arguments;
 *         FAILED on a database or hashing error.
 */
rws::ActionRes rws::AuthDB::update(const std::string& uname, const std::string& pwd, const std::string& /*data*/)
{
	if (uname.empty() || pwd.empty())
		return wrongData("Missing username or password");

	// Hash outside the lock: PBKDF2 is deliberately slow.
	auto hashed = TK4CPP::Crypto::hashPassword(pwd);
	if (!hashed)
		return fromCryptoError(hashed.error());

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	auto res = m_conn->execute(
		"UPDATE auth_user SET password = :password WHERE username = :username",
		{ { "password", Value{ *hashed } }, { "username", Value{ uname } } });
	if (!res)
		return fromDbError(res.error());

	return *res == 0 ? Res{ Status::DATANOTFOUND, "User not found" } : ok();
}

/**
 * @brief Removes a user and all of its role assignments.
 * @details The password must match the stored one, so that a caller who only knows the username cannot
 *          delete the account. Both deletions run in one transaction.
 * @param uname The user to remove.
 * @param pwd The current password of @p uname.
 * @param data Not used by this back end; it is accepted for interface compatibility.
 * @return OK on success; FAILED with "Wrong credentials" for an unknown user or a wrong password;
 *         WRONGDATA for empty arguments; FAILED on a database error (the transaction is rolled back).
 */
rws::ActionRes rws::AuthDB::remove(const std::string& uname, const std::string& pwd, const std::string& /*data*/)
{
	if (uname.empty() || pwd.empty())
		return wrongData("Missing username or password");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	const Res check = verifyUser(*m_conn, uname, pwd);
	if (check.first != Status::OK)
		return check;

	return deleteUserRows(*m_conn, uname);
}

rws::ActionRes rws::AuthDB::getUserRoles(const std::string& uname, std::vector<std::string>& roles)
{
	if (uname.empty())
		return wrongData("Empty username");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	roles.clear();
	auto rs = m_conn->query("SELECT rolename FROM auth_user_roles WHERE username = :username ORDER BY rolename",
		{ { "username", Value{ uname } } });
	if (!rs)
		return fromDbError(rs.error());

	for (const auto& row : rs->rows)
		roles.push_back(asText(row.front()));

	return ok();
}

rws::ActionRes rws::AuthDB::getUsers(rws::UserSet& userSet)
{
	return getUsers(userSet, "");
}

rws::ActionRes rws::AuthDB::getUsers(rws::UserSet& userSet, const std::string& usernameIn)
{
	const std::string sql =
		"SELECT r.username, r.rolename, a.description "
		"FROM auth_user_roles r JOIN auth_role a ON a.rolename = r.rolename"
		+ std::string(usernameIn.empty() ? "" : " WHERE r.username = :username")
		+ " ORDER BY r.username, r.rolename";

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	const Params params = usernameIn.empty() ? Params{} : Params{ { "username", Value{ usernameIn } } };
	auto rs = m_conn->query(sql, params);
	if (!rs)
		return fromDbError(rs.error());

	for (const auto& row : rs->rows)
	{
		const std::string userName = asText(row[0]);
		const std::string roleName = asText(row[1]);
		const std::string roleDescr = asText(row[2]);

		auto role = Entity::create<Role>(roleName, roleDescr);
		auto user = userSet.has(userName)
			? userSet.get(userName)
			: userSet.add(Entity::create<User>(userName));
		user->addRole(role);
	}

	return ok();
}

rws::ActionRes rws::AuthDB::getRoles(rws::RoleSet& roles)
{
	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	auto rs = m_conn->query("SELECT rolename, description FROM auth_role ORDER BY rolename");
	if (!rs)
		return fromDbError(rs.error());

	for (const auto& row : rs->rows)
		roles.add(Entity::create<Role>(asText(row[0]), asText(row[1])));

	return ok();
}

std::shared_ptr<rws::AuthDB> rws::FactoryAuthDB::create(const std::vector<std::string>& values, std::string& error)
{
	if (values.empty() || values[0] != "SQLite")
	{
		error = "unsupported authentication connector " + (values.empty() ? std::string("(none)") : values[0]);
		return nullptr;  // other connectors are not available in TK4CPP::DB yet
	}

	auto output = std::make_shared<AuthDB>();
	try
	{
		output->init(values);
	}
	catch (const std::exception& e)
	{
		error = e.what();
		return nullptr;
	}
	return output;
}
