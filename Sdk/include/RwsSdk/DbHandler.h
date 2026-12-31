/**
 * @file DbHandler.h
 * @brief Application database access through TK4CPP::DB: opening a connection and running statements.
 */
#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

#include "RwsSdk/SDK.h"
#include "TK4CPP/DB/Connection.h"
#include "TK4CPP/DB/DB.h"
#include "TK4CPP/XML/XML.h"

namespace rws
{
	/// Opens a connection through TK4CPP::DB.
	/// @param connector  "SQLite" or "PostgreSQL" (case sensitive). PostgreSQL needs RWS_ENABLE_POSTGRESQL=ON.
	/// @param connString for SQLite, a file path (or ":memory:"); a value that already starts with "db=" is passed unchanged.
	/// @param[out] error human-readable reason when the result is nullptr.
	/// @return The connection, or nullptr on failure.
	std::shared_ptr<TK4CPP::DB::IConnection> openConnection(const std::string& connector, const std::string& connString, std::string& error);

	/// Owns the application database connection, configured from db.xml (`<DB><Connector><Type/><ConnString/>`).
	/// Statements are written with named parameters (":name") and their values go in TK4CPP::DB::Params,
	/// so user input is never concatenated into SQL text.
	/// A connection is not thread-safe: callers that share it must serialise access.
	class DbHandler
	{
	public:
		/// Reads the `<DB>` root element of a db.xml file and opens the connection.
		/// @param xmlFileName Path of db.xml.
		/// @return OK on success; FAILED with a message otherwise.
		ActionRes create(const std::filesystem::path& xmlFileName);
		/// @copydoc create(const std::filesystem::path&)
		ActionRes create(const std::string& xmlFileName);

		/// Opens a connection from a `<DB>` element. Returns nullptr (and sets @p error) when Type or ConnString is
		/// missing or the connection cannot be opened.
		/// @param dbNode The `<DB>` element.
		/// @param[out] error Human-readable reason on failure.
		std::shared_ptr<TK4CPP::DB::IConnection> create(const std::shared_ptr<TK4CPP::XML::IXmlElement>& dbNode, std::string& error);
		/// Opens a connection from a `<DB>` element, without the error text.
		/// @param dbNode The `<DB>` element.
		/// @return The connection, or nullptr on failure.
		std::shared_ptr<TK4CPP::DB::IConnection> create(const std::shared_ptr<TK4CPP::XML::IXmlElement>& dbNode);

		/// @return The open connection, or nullptr when none is open.
		std::shared_ptr<TK4CPP::DB::IConnection> getConnection() const;

		/// Runs a query. Returns the rows, or an error when there is no connection or the statement fails.
		/// @param sql    Statement with named parameters (":name").
		/// @param params Values of the parameters.
		TK4CPP::DB::Result<TK4CPP::DB::ResultSet> runQuery(const std::string& sql, const TK4CPP::DB::Params& params = {}) const;
		/// Runs a statement without rows. Returns the number of affected rows.
		/// @param sql    Statement with named parameters (":name").
		/// @param params Values of the parameters.
		TK4CPP::DB::Result<std::int64_t> runUpdateQuery(const std::string& sql, const TK4CPP::DB::Params& params = {}) const;

	private:
		std::shared_ptr<TK4CPP::DB::IConnection> m_conn{ nullptr };  ///< The open connection, or nullptr.
	};
}
