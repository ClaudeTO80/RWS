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
#include "RwsSdk/Common.h"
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

	/// @return true when @p name is the reserved anonymous subject, which no user or role may take.
	bool isReserved(const std::string& name)
	{
		return name == rws::anonymousSubject;
	}

	/// @return true when @p sql returns at least one row. The caller must hold the AuthDB mutex.
	TK4CPP::DB::Result<bool> hasRow(TK4CPP::DB::IConnection& conn, const std::string& sql, const Params& params)
	{
		auto rs = conn.query(sql, params);
		if (!rs)
			return std::unexpected(rs.error());
		return !rs->rows.empty();
	}

	/// Deletes a role, its permissions and its memberships in one transaction, so that no grant can outlive its role.
	/// A grant can exist without a role row (a seed imports grants by name), so the rows are counted together.
	/// The caller must hold the AuthDB mutex.
	/// @return OK when any row was deleted; DATANOTFOUND when nothing named the role; FAILED on a database error.
	Res deleteRoleRows(TK4CPP::DB::IConnection& conn, const std::string& rolename)
	{
		const Params params{ { "rolename", Value{ rolename } } };
		std::int64_t removed = 0;

		auto done = TK4CPP::DB::transaction(conn, [&]() -> TK4CPP::DB::Result<void> {
			auto perms = conn.execute("DELETE FROM auth_role_permissions WHERE rolename = :rolename", params);
			if (!perms)
				return std::unexpected(perms.error());

			auto links = conn.execute("DELETE FROM auth_user_roles WHERE rolename = :rolename", params);
			if (!links)
				return std::unexpected(links.error());

			auto role = conn.execute("DELETE FROM auth_role WHERE rolename = :rolename", params);
			if (!role)
				return std::unexpected(role.error());

			removed = *perms + *links + *role;
			return {};
		});
		if (!done)
			return fromDbError(done.error());

		return removed == 0 ? Res{ Status::DATANOTFOUND, "Role not found" } : ok();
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

	// Created when missing, so a database made before the table existed gets it at start-up. Schema changes are
	// otherwise made by hand (see TODO.md, section 3.2).
	if (auto created = m_conn->execute(
			"CREATE TABLE IF NOT EXISTS auth_token_revocation (username TEXT PRIMARY KEY, revoked_at INTEGER NOT NULL)", Params{});
		!created)
	{
		std::string text(TK4CPP::DB::toString(created.error().code));
		if (!created.error().message.empty())
			text.append(": ").append(created.error().message);
		throw std::invalid_argument("AuthDB: cannot create auth_token_revocation: " + text);
	}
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
	if (isReserved(uname))
		return wrongData("The user name is reserved");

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
	if (isReserved(rolename))
		return wrongData("The role name is reserved");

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

	return deleteRoleRows(*m_conn, rolename);
}

rws::ActionRes rws::AuthDB::setRolePermission(const std::string& rolename, const std::string& resource, METHOD action, USERROLEACTION roleAction)
{
	if (rolename.empty())
		return wrongData("Empty rolename");

	const std::string method(rws::methodToString(action));
	if (method.empty())
		return wrongData("Unsupported HTTP method");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	const Params params{
		{ "rolename", Value{ rolename } },
		{ "resource", Value{ resource } },
		{ "action", Value{ method } } };

	if (roleAction == USERROLEACTION::REMOVE)
	{
		auto res = m_conn->execute(
			"DELETE FROM auth_role_permissions WHERE rolename = :rolename AND resource = :resource AND action = :action",
			params);
		return res ? ok() : fromDbError(res.error());
	}

	// Adding a grant twice keeps one row: the table has no unique key, so the check is done here.
	auto present = hasRow(*m_conn,
		"SELECT 1 FROM auth_role_permissions WHERE rolename = :rolename AND resource = :resource AND action = :action",
		params);
	if (!present)
		return fromDbError(present.error());
	if (*present)
		return ok();

	auto res = m_conn->execute(
		"INSERT INTO auth_role_permissions (rolename, permission, resource, action) VALUES (:rolename, 'allow', :resource, :action)",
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
	if (isReserved(user) || isReserved(rolename))
		return wrongData("The reserved name cannot be assigned");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	const Params params{ { "username", Value{ user } }, { "rolename", Value{ rolename } } };
	auto present = hasRow(*m_conn, "SELECT 1 FROM auth_user_roles WHERE username = :username AND rolename = :rolename", params);
	if (!present)
		return fromDbError(present.error());
	if (*present)
		return ok();

	auto res = m_conn->execute("INSERT INTO auth_user_roles (username, rolename) VALUES (:username, :rolename)", params);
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

/**
 * @brief Copies the grants and the memberships out of the database.
 * @param snapshot[out] Replaced on success: the rows of auth_role_permissions (permission "allow") and of auth_user_roles.
 * @return OK on success; FAILED on a database error, in which case @p snapshot is left unchanged.
 */
rws::ActionRes rws::AuthDB::readGrants(rws::PolicySnapshot& snapshot)
{
	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	auto perms = m_conn->query(
		"SELECT rolename, resource, action FROM auth_role_permissions WHERE permission = 'allow' ORDER BY rolename, resource, action");
	if (!perms)
		return fromDbError(perms.error());

	auto links = m_conn->query("SELECT username, rolename FROM auth_user_roles ORDER BY username, rolename");
	if (!links)
		return fromDbError(links.error());

	rws::PolicySnapshot out;
	for (const auto& row : perms->rows)
		out.policies.push_back({ asText(row[0]), asText(row[1]), asText(row[2]) });
	for (const auto& row : links->rows)
		out.groupings.push_back({ asText(row[0]), asText(row[1]) });

	snapshot = std::move(out);
	return ok();
}

/**
 * @brief Records the current time as the revocation time of a user.
 * @param uname The user whose tokens are refused. The user must exist.
 * @return OK on success; WRONGDATA for an empty, reserved or unknown user; FAILED on a database error.
 */
rws::ActionRes rws::AuthDB::revokeTokens(const std::string& uname)
{
	if (uname.empty())
		return wrongData("Empty username");
	if (isReserved(uname))
		return wrongData("The reserved name cannot be assigned");

	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	const Params userParams{ { "username", Value{ uname } } };
	auto exists = hasRow(*m_conn, "SELECT 1 FROM auth_user WHERE username = :username", userParams);
	if (!exists)
		return fromDbError(exists.error());
	if (!*exists)
		return wrongData("User does not exist");

	const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch());
	const Params params{
		{ "username", Value{ uname } },
		{ "revoked_at", Value{ static_cast<std::int64_t>(now.count()) } } };
	// Upsert: the syntax is the same in SQLite (3.24 and later) and in PostgreSQL.
	auto res = m_conn->execute(
		"INSERT INTO auth_token_revocation (username, revoked_at) VALUES (:username, :revoked_at) "
		"ON CONFLICT (username) DO UPDATE SET revoked_at = excluded.revoked_at", params);
	return res ? ok() : fromDbError(res.error());
}

/**
 * @brief Reads the revocation time of every user.
 * @param revoked[out] Replaced on success. A user with no row is not in the map.
 * @return OK on success; FAILED on a database error or a revocation time that is not an integer, in which case
 *         @p revoked is left unchanged.
 */
rws::ActionRes rws::AuthDB::readRevocations(std::map<std::string, std::chrono::seconds>& revoked)
{
	std::scoped_lock lock(m_mutex);
	if (!m_conn)
		return failed("Authentication database is not open");

	auto rs = m_conn->query("SELECT username, revoked_at FROM auth_token_revocation");
	if (!rs)
		return fromDbError(rs.error());

	std::map<std::string, std::chrono::seconds> out;
	for (const auto& row : rs->rows)
	{
		const auto* seconds = std::get_if<std::int64_t>(&row[1]);
		if (!seconds)
			return failed("auth_token_revocation holds a revocation time that is not an integer");
		out[asText(row[0])] = std::chrono::seconds(*seconds);
	}

	revoked = std::move(out);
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
