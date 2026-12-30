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
		static std::shared_ptr<ExecLibrary> load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode);
		const std::filesystem::path& getPath() const;
		const std::string& getName() const;
		std::filesystem::path getFullPath() const;
		void setBasePath(const std::filesystem::path& folder);
		bool isEmpty() const;
	private:
		ExecLibrary() = default;
		std::filesystem::path m_path{ "" };
		std::string m_name{ "" };
	};

	/// Function of an ExecLibrary that implements a service.
	class ExecFunction
	{
	public:
		static std::shared_ptr<ExecFunction> load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode);
		const std::string& getFuncName() const;
	private:
		ExecFunction() = default;
		std::shared_ptr<ExecLibrary> m_lib;
		std::string m_fname{ "" };
	};

	/// One REST endpoint of an application.
	class Service
	{
	public:
		static std::shared_ptr<Service> load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode);

		const std::string& getName();
		const std::string& getDescr();
		const std::string& getPath();
		const std::string& getFuncName();
		rws::METHOD getMethod();
		rws::METHOD getMethod() const;

		const std::string& getName() const;
		const std::string& getDescr() const;
		const std::string& getPath() const;
		const std::string& getFuncName() const;

	private:
		Service() = default;

		rws::METHOD m_method{ rws::METHOD::GET };
		std::string m_name{ "" };
		std::string m_descr{ "" };
		std::string m_path{ "" };
		std::shared_ptr<ExecFunction> m_lib;
	};

	/// Services of an application, keyed by service name.
	class ServiceSet
	{
	public:
		static std::shared_ptr<ServiceSet> load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode);
		void add(std::shared_ptr<Service> service);

		std::map<std::string, std::shared_ptr<Service>>::iterator begin() { return m_map.begin(); }
		std::map<std::string, std::shared_ptr<Service>>::iterator end() { return m_map.end(); }

		std::map<std::string, std::shared_ptr<Service>>::const_iterator cbegin() const { return m_map.cbegin(); }
		std::map<std::string, std::shared_ptr<Service>>::const_iterator cend() const { return m_map.cend(); }

		std::map<std::string, std::shared_ptr<Service>>::const_iterator begin() const { return m_map.cbegin(); }
		std::map<std::string, std::shared_ptr<Service>>::const_iterator end() const { return m_map.cend(); }

	private:
		ServiceSet() = default;
		std::map<std::string, std::shared_ptr<Service>> m_map{};
	};

	/// Parsed rws_app_server_config.xml of one application.
	class Application
	{
	public:
		/// @return The application, or nullptr when the file is missing or is not well-formed.
		static std::shared_ptr<Application> load(const std::filesystem::path& xmlFile);

		const std::string& getName();
		const std::string& getEntry();
		std::shared_ptr<const ExecLibrary> getExecLib();
		std::shared_ptr<const ServiceSet> getServices();
	private:
		Application() = default;
		std::string m_name{ "" };
		std::string m_descr{ "" };
		std::string m_entry{ "" };
		std::shared_ptr<ExecLibrary> m_lib;
		std::shared_ptr<ServiceSet> m_services;
	};

	class ApplicationsHandler;

	/// Applications found in the apps folder, keyed by application name.
	class ApplicationSet
	{
	public:
		std::pair<sdk::ExecRes, std::string> load(const std::filesystem::path& xmlFileName);
		std::map<std::string, std::shared_ptr<Application>>::iterator begin() { return m_map.begin(); }
		std::map<std::string, std::shared_ptr<Application>>::iterator end() { return m_map.end(); }
		std::map<std::string, std::shared_ptr<Application>>::const_iterator cbegin() const { return m_map.cbegin(); }
		std::map<std::string, std::shared_ptr<Application>>::const_iterator cend() const { return m_map.cend(); }
	private:
		friend class ApplicationsHandler;
		ApplicationSet() = default;
		std::map<std::string, std::shared_ptr<Application>> m_map;
	};

	/// Scans the apps folder: every sub-folder with rws_app_server_config.xml is an application.
	class ApplicationsHandler
	{
	public:
		void init(const std::filesystem::path& appsFolder);
		const std::shared_ptr<const ApplicationSet> getApplications() const;
		std::shared_ptr<ApplicationSet> getApplications();
	private:
		friend class RWS;
		ApplicationsHandler(const std::filesystem::path& appsFolder);
		std::shared_ptr<ApplicationSet> m_appSet;
	};
}
