/**
 * @file Application.h
 * @brief Application configuration model: applications, their libraries, services and the applications folder.
 * @details Each application is a sub-folder of apps/ with an rws_app_server_config.xml file. The file names the
 * shared library that implements the services and maps each service to a route and to an exported function.
 */
#pragma once

#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <utility>

#include "RwsSdk/Common.h"
#include "RwsSdk/SDK.h"
#include "TK4CPP/XML/XML.h"

namespace rws
{
	class RWS;

	/// Shared library that contains the services of an application.
	class ExecLibrary
	{
	public:
		/// Reads the `<Path>` and `<Name>` children of a `<Library>` element.
		/// @param xmlNode The `<Library>` element.
		static std::shared_ptr<ExecLibrary> load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode);

		/// @return The folder of the library, as written in the configuration (may be relative).
		const std::filesystem::path& getPath() const;
		/// @return The library name, without the platform suffix (for example ".so").
		const std::string& getName() const;
		/// @return getPath() / getName(), without the platform suffix.
		std::filesystem::path getFullPath() const;

		/// Makes a relative path absolute by prefixing @p folder. Absolute paths are kept.
		/// @param folder The folder the configuration file lives in.
		void setBasePath(const std::filesystem::path& folder);

		/// @return true when neither the name nor the path is set.
		bool isEmpty() const;
	private:
		ExecLibrary() = default;
		std::filesystem::path m_path{ "" };  ///< Folder of the library.
		std::string m_name{ "" };            ///< Library name.
	};

	/// Function of an ExecLibrary that implements a service.
	class ExecFunction
	{
	public:
		/// Reads the `<Library>` and <Function/Name> children of an `<Execution>` element.
		/// @param xmlNode The `<Execution>` element.
		static std::shared_ptr<ExecFunction> load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode);

		/// @return The exported symbol that implements the service.
		const std::string& getFuncName() const;
	private:
		ExecFunction() = default;
		std::shared_ptr<ExecLibrary> m_lib;  ///< Library that exports the function.
		std::string m_fname{ "" };           ///< Exported symbol name.
	};

	/// One REST endpoint of an application.
	/// The route is the application entry point followed by the service path.
	class Service
	{
	public:
		/// Reads a `<Service>` element: its method attribute, `<Name>`, `<Description>`, `<Path>`, `<Permission>` and `<Execution>`.
		/// An unknown method is reported and replaced by GET.
		/// @param xmlNode The `<Service>` element.
		static std::shared_ptr<Service> load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode);

		/// @return The service name, used as the key in ServiceSet.
		const std::string& getName();
		/// @return The human-readable description.
		const std::string& getDescr();
		/// @return The service path, relative to the application entry point.
		const std::string& getPath();
		/// @return The exported function that implements the service.
		const std::string& getFuncName();
		/// @return The permission of the service, as written in `<Permission>` (for example "users:read"), or empty.
		/// The server authorizes the route as "app:<application>:<permission>"; an empty value denies every request.
		const std::string& getPermission() const;
		/// @return The HTTP method of the route.
		rws::METHOD getMethod();
		/// @copydoc getMethod()
		rws::METHOD getMethod() const;

		/// @copydoc getName()
		const std::string& getName() const;
		/// @copydoc getDescr()
		const std::string& getDescr() const;
		/// @copydoc getPath()
		const std::string& getPath() const;
		/// @copydoc getFuncName()
		const std::string& getFuncName() const;

	private:
		Service() = default;

		rws::METHOD m_method{ rws::METHOD::GET };    ///< HTTP method.
		std::string m_name{ "" };                    ///< Service name.
		std::string m_descr{ "" };                   ///< Description.
		std::string m_path{ "" };                    ///< Path relative to the entry point.
		std::string m_permission{ "" };              ///< Permission name, relative to the application (may be empty).
		std::shared_ptr<ExecFunction> m_lib;         ///< Exported function.
	};

	/// Services of an application, keyed by service name.
	class ServiceSet
	{
	public:
		/// Reads every `<Service>` child of a `<Servicies>` (or `<Services>`) element.
		/// @param xmlNode The services element.
		static std::shared_ptr<ServiceSet> load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode);

		/// Adds a service. A service with an existing name is ignored.
		/// @param service The service to add.
		void add(std::shared_ptr<Service> service);

		/// @return Iterator to the first (name, service) pair, ordered by name.
		std::map<std::string, std::shared_ptr<Service>>::iterator begin() { return m_map.begin(); }
		/// @return Iterator past the last (name, service) pair.
		std::map<std::string, std::shared_ptr<Service>>::iterator end() { return m_map.end(); }

		/// @return Const iterator to the first (name, service) pair.
		std::map<std::string, std::shared_ptr<Service>>::const_iterator cbegin() const { return m_map.cbegin(); }
		/// @return Const iterator past the last (name, service) pair.
		std::map<std::string, std::shared_ptr<Service>>::const_iterator cend() const { return m_map.cend(); }

		/// @return Const iterator to the first (name, service) pair.
		std::map<std::string, std::shared_ptr<Service>>::const_iterator begin() const { return m_map.cbegin(); }
		/// @return Const iterator past the last (name, service) pair.
		std::map<std::string, std::shared_ptr<Service>>::const_iterator end() const { return m_map.cend(); }

	private:
		ServiceSet() = default;
		std::map<std::string, std::shared_ptr<Service>> m_map{};  ///< Services by name.
	};

	/// Parsed rws_app_server_config.xml of one application.
	class Application
	{
	public:
		/// Parses an application configuration file.
		/// @param xmlFile Path of rws_app_server_config.xml.
		/// @return The application, or nullptr when the file is missing or is not well-formed.
		static std::shared_ptr<Application> load(const std::filesystem::path& xmlFile);

		/// @return The application name (`<Info><Name>`).
		const std::string& getName();
		/// @return The route prefix of the application (`<Info><Entry>`).
		const std::string& getEntry();
		/// @return The library of the application, or nullptr when it has no `<Library>`.
		std::shared_ptr<const ExecLibrary> getExecLib();
		/// @return The services of the application, or nullptr when it has none.
		std::shared_ptr<const ServiceSet> getServices();
	private:
		Application() = default;
		std::string m_name{ "" };                       ///< Application name.
		std::string m_descr{ "" };                      ///< Description.
		std::string m_entry{ "" };                      ///< Route prefix.
		std::shared_ptr<ExecLibrary> m_lib;             ///< Library with the services.
		std::shared_ptr<ServiceSet> m_services;         ///< Services.
	};

	class ApplicationsHandler;

	/// Applications found in the apps folder, keyed by application name.
	class ApplicationSet
	{
	public:
		/// Loads one configuration file and adds its application to the set.
		/// @param xmlFileName Path of rws_app_server_config.xml.
		/// @return OK on success; DATAALREADYDEFINED when the name is already in the set; FAILED otherwise,
		///         with a message.
		std::pair<sdk::ExecRes, std::string> load(const std::filesystem::path& xmlFileName);

		/// @return Iterator to the first (name, application) pair, ordered by name.
		std::map<std::string, std::shared_ptr<Application>>::iterator begin() { return m_map.begin(); }
		/// @return Iterator past the last (name, application) pair.
		std::map<std::string, std::shared_ptr<Application>>::iterator end() { return m_map.end(); }
		/// @return Const iterator to the first (name, application) pair.
		std::map<std::string, std::shared_ptr<Application>>::const_iterator cbegin() const { return m_map.cbegin(); }
		/// @return Const iterator past the last (name, application) pair.
		std::map<std::string, std::shared_ptr<Application>>::const_iterator cend() const { return m_map.cend(); }
	private:
		friend class ApplicationsHandler;
		ApplicationSet() = default;
		std::map<std::string, std::shared_ptr<Application>> m_map;  ///< Applications by name.
	};

	/// Scans the apps folder: every sub-folder with rws_app_server_config.xml is an application.
	/// Folders without the file are skipped; invalid files are reported and skipped.
	class ApplicationsHandler
	{
	public:
		/// Scans @p appsFolder again and replaces the current set.
		/// @param appsFolder The apps folder.
		void init(const std::filesystem::path& appsFolder);

		/// @return The application set (never null after init()).
		const std::shared_ptr<const ApplicationSet> getApplications() const;
		/// @copydoc getApplications() const
		std::shared_ptr<ApplicationSet> getApplications();
	private:
		friend class RWS;
		/// Scans @p appsFolder. Only RWS creates a handler.
		ApplicationsHandler(const std::filesystem::path& appsFolder);
		std::shared_ptr<ApplicationSet> m_appSet;  ///< Applications found.
	};
}
