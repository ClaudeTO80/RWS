/**
 * @file FileSystemHandler.h
 * @brief Folder layout of an RWS installation: base folder, config folder, configuration files and apps folder.
 */
#pragma once

#include <filesystem>
#include <memory>

namespace rws
{
	class RWS;

	/// Locates the files of an RWS installation. The base folder must contain config/server.xml, config/db.xml and
	/// apps/. config/auth.xml is optional at this level.
	class FileSystemHandler
	{
	public:
		/// Returns the process-wide instance. Without a base folder, returns the current instance (or an
		/// empty one).
		/// @return The instance.
		std::shared_ptr<FileSystemHandler> get();

		/// Returns the process-wide instance, created for @p base. A second call with a different base
		/// replaces the instance.
		/// @param base Base folder.
		/// @return The instance.
		std::shared_ptr<FileSystemHandler> get(const std::filesystem::path& base);

		/// Sets the base folder and resolves the layout. Returns false, and leaves the paths unset, when a
		/// required file or folder is missing.
		/// @param base Base folder.
		bool setBasePath(const std::filesystem::path& base);

		/// @return The canonical base folder.
		const std::filesystem::path&  getBasePath() const;
		/// @return The config folder (base/config).
		const std::filesystem::path&  getCfgPath() const;
		/// @return The server configuration file (config/server.xml).
		const std::filesystem::path&  getCfgXmlFile() const;
		/// @return The application database configuration (config/db.xml).
		const std::filesystem::path&  getDbXmlFile() const;
		/// @return The authentication configuration (config/auth.xml). The file may not exist.
		const std::filesystem::path&  getAuthXmlFile() const;
		/// @return The applications folder (base/apps).
		const std::filesystem::path&  getAppsPath() const;
	private:

		friend class RWS;
	public:
		/// Creates an empty handler. Call setBasePath() before use.
		FileSystemHandler();
		/// Creates a handler and calls setBasePath() with @p base.
		/// @param base Base folder.
		FileSystemHandler(const std::filesystem::path& base);
	private:
		std::filesystem::path  m_basePath;   ///< Canonical base folder.
		std::filesystem::path  m_cfgPath;    ///< Config folder.
		std::filesystem::path  m_cfgXmlFile; ///< server.xml.
		std::filesystem::path  m_dbXmlFile;  ///< db.xml.
		std::filesystem::path  m_authXmlFile;///< auth.xml.
		std::filesystem::path  m_appsPath;   ///< Applications folder.

	};
}
