/**
 * @file DbHandler.cpp
 * @brief Implementation of openConnection() and rws::DbHandler over TK4CPP::DB.
 */
#include <optional>

#include "RwsSdk/DbHandler.h"
#include "RwsSdk/XmlUtil.h"

namespace
{
	/// Engine name understood by TK4CPP::DB for each connector name used in the configuration files.
	std::optional<std::string> driverFor(const std::string& connector)
	{
		if (connector == "SQLite")
			return "sqlite3";
		if (connector == "PostgreSQL")
			return "postgresql";   // needs RWS_ENABLE_POSTGRESQL=ON (TK4CPP_DB_POSTGRESQL), otherwise TK4CPP refuses it
		return std::nullopt;
	}

	/// Human-readable text of a TK4CPP::DB error.
	std::string describe(const TK4CPP::DB::Error& e)
	{
		std::string text(TK4CPP::DB::toString(e.code));
		if (!e.message.empty())
			text += ": " + e.message;
		return text;
	}
}

std::shared_ptr<TK4CPP::DB::IConnection> rws::openConnection(const std::string& connector, const std::string& connString, std::string& error)
{
	const auto driver = driverFor(connector);
	if (!driver)
	{
		error = "unsupported connector '" + connector + "' (supported: SQLite, PostgreSQL)";
		return nullptr;
	}

	if (connString.empty())
	{
		error = "empty connection string";
		return nullptr;
	}

	// The SOCI SQLite3 driver expects "db=<file>"; a plain file path from the configuration is wrapped here.
	const std::string parameters = connString.starts_with("db=") ? connString : "db=" + connString;

	auto conn = TK4CPP::DB::connect({ *driver, parameters });
	if (!conn)
	{
		error = describe(conn.error());
		return nullptr;
	}

	return std::shared_ptr<TK4CPP::DB::IConnection>(std::move(*conn));
}

rws::ActionRes rws::DbHandler::create(const std::string& xmlFileName)
{
	return create(std::filesystem::path(xmlFileName));
}

rws::ActionRes rws::DbHandler::create(const std::filesystem::path& xmlFileName)
{
	if (!std::filesystem::exists(xmlFileName))
		return { sdk::ExecRes::FAILED, "File " + xmlFileName.string() + " cannot be found" };

	auto doc = xml::load(xmlFileName);
	if (!doc)
		return { sdk::ExecRes::FAILED, "File " + xmlFileName.string() + " is not a valid XML document" };

	// The root element of db.xml is `<DB>`.
	std::string error;
	m_conn = create(doc->root(), error);
	if (!m_conn)
		return { sdk::ExecRes::FAILED, "Cannot create connection to DB: " + error };

	return { sdk::ExecRes::OK, "OK" };
}

std::shared_ptr<TK4CPP::DB::IConnection> rws::DbHandler::create(const std::shared_ptr<TK4CPP::XML::IXmlElement>& dbNode)
{
	std::string error;
	return create(dbNode, error);
}

std::shared_ptr<TK4CPP::DB::IConnection> rws::DbHandler::create(const std::shared_ptr<TK4CPP::XML::IXmlElement>& dbNode, std::string& error)
{
	const std::string dbType = xml::text(dbNode, "Connector/Type");
	const std::string dbConnString = xml::text(dbNode, "Connector/ConnString");

	if (dbType.empty() || dbConnString.empty())
	{
		error = "Connector/Type and Connector/ConnString are required";
		return nullptr;
	}

	return openConnection(dbType, dbConnString, error);
}

std::shared_ptr<TK4CPP::DB::IConnection> rws::DbHandler::getConnection() const
{
	return m_conn;
}

TK4CPP::DB::Result<TK4CPP::DB::ResultSet> rws::DbHandler::runQuery(const std::string& sql, const TK4CPP::DB::Params& params) const
{
	if (!m_conn)
		return std::unexpected(TK4CPP::DB::Error{ TK4CPP::DB::ErrorCode::NotConnected, "no database connection" });

	return m_conn->query(sql, params);
}

TK4CPP::DB::Result<std::int64_t> rws::DbHandler::runUpdateQuery(const std::string& sql, const TK4CPP::DB::Params& params) const
{
	if (!m_conn)
		return std::unexpected(TK4CPP::DB::Error{ TK4CPP::DB::ErrorCode::NotConnected, "no database connection" });

	return m_conn->execute(sql, params);
}
