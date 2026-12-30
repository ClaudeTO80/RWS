#pragma once

#include <filesystem>
#include <memory>

namespace rws
{
	class RWS;

	class FileSystemHandler 
	{
	public:

		std::shared_ptr<FileSystemHandler> get();
		std::shared_ptr<FileSystemHandler> get(const std::filesystem::path& base);
		
		bool setBasePath(const std::filesystem::path& base);
		const std::filesystem::path&  getBasePath() const;
		const std::filesystem::path&  getCfgPath() const;
		const std::filesystem::path&  getCfgXmlFile() const;
		const std::filesystem::path&  getDbXmlFile() const;
		const std::filesystem::path&  getAuthXmlFile() const;
		const std::filesystem::path&  getAppsPath() const;
	private:

		friend class RWS;
	public:
		FileSystemHandler();
		FileSystemHandler(const std::filesystem::path& base);
	private:
		std::filesystem::path  m_basePath;
		std::filesystem::path  m_cfgPath;
		std::filesystem::path  m_cfgXmlFile;
		std::filesystem::path  m_dbXmlFile;
		std::filesystem::path  m_authXmlFile;
		std::filesystem::path  m_appsPath;

	};
}
