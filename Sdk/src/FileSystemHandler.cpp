/**
 * @file FileSystemHandler.cpp
 * @brief Implementation of rws::FileSystemHandler: resolution and checking of the installation folders.
 */
#include "RwsSdk/FileSystemHandler.h"

//std::filesystem::path  rws::FileSystemHandler::m_basePath{ "" };
//std::filesystem::path  rws::FileSystemHandler::m_cfgPath{""};
//std::filesystem::path  rws::FileSystemHandler::m_cfgXmlFile{""};
//std::filesystem::path  rws::FileSystemHandler::m_dbXmlFile{""};
//std::filesystem::path  rws::FileSystemHandler::m_authXmlFile{""};
//std::filesystem::path  rws::FileSystemHandler::m_appsPath{""};

std::shared_ptr<rws::FileSystemHandler> rws::FileSystemHandler::get()
{
	return get("");
}

std::shared_ptr< rws::FileSystemHandler> rws::FileSystemHandler::get(const std::filesystem::path& base)
{
	static std::shared_ptr<FileSystemHandler> instance{ nullptr };
	if (!base.empty() || !instance.get())
		instance = std::shared_ptr<FileSystemHandler>(new FileSystemHandler(base));  // NOTE: a second call with a new base replaces the instance

	return instance;
}

rws::FileSystemHandler::FileSystemHandler() {}

rws::FileSystemHandler::FileSystemHandler(const std::filesystem::path& base)
{
	setBasePath(base);
}

bool rws::FileSystemHandler::setBasePath(const std::filesystem::path& base)
{
	if (!std::filesystem::exists(base) || !std::filesystem::is_directory(base))
		return false;

	m_basePath = std::filesystem::canonical(base);

	std::filesystem::path cfgFolder(base / "config");

	if (!std::filesystem::exists(cfgFolder) || !std::filesystem::is_directory(cfgFolder))
		return false;

	m_cfgPath = std::filesystem::canonical(cfgFolder);

	std::filesystem::path cfgXmlFile(cfgFolder / "server.xml");

	if (!std::filesystem::exists(cfgXmlFile) || !std::filesystem::is_regular_file(cfgXmlFile))
		return false;

	m_cfgXmlFile = std::filesystem::canonical(cfgXmlFile);

	std::filesystem::path dbXmlFile(cfgFolder / "db.xml");

	if (!std::filesystem::exists(dbXmlFile) || !std::filesystem::is_regular_file(dbXmlFile))
		return false;

	m_dbXmlFile = std::filesystem::canonical(dbXmlFile);

	// auth.xml is optional at this level: canonical() would throw for a missing file, so the path is only made absolute.
	m_authXmlFile = std::filesystem::absolute(cfgFolder / "auth.xml");

	std::filesystem::path appsFolder(base / "apps");

	if (!std::filesystem::exists(appsFolder) || !std::filesystem::is_directory(appsFolder))
		return false;

	m_appsPath = std::filesystem::canonical(appsFolder);

	return true;
}

const std::filesystem::path& rws::FileSystemHandler::getBasePath() const
{
	return m_basePath;
}

const std::filesystem::path& rws::FileSystemHandler::getCfgPath() const
{
	return m_cfgPath;
}

const std::filesystem::path& rws::FileSystemHandler::getCfgXmlFile() const
{
	return m_cfgXmlFile;
}

const std::filesystem::path& rws::FileSystemHandler::getDbXmlFile() const
{
	return m_dbXmlFile;
}

const std::filesystem::path& rws::FileSystemHandler::getAuthXmlFile() const
{
	return m_authXmlFile;
}

const std::filesystem::path& rws::FileSystemHandler::getAppsPath() const
{
	return m_appsPath;
}
