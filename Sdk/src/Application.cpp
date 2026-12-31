/**
 * @file Application.cpp
 * @brief Implementation of the application configuration model and of ApplicationsHandler.
 */
#include "RwsSdk/Application.h"
#include "RwsSdk/Log.h"
#include "RwsSdk/XmlUtil.h"

namespace
{
	using XmlElement = std::shared_ptr<TK4CPP::XML::IXmlElement>;

	const std::string emptyString;

	/// Direct children with the given element name.
	std::vector<XmlElement> childrenNamed(const XmlElement& parent, const std::string& name)
	{
		std::vector<XmlElement> out;
		if (!parent)
			return out;

		for (auto& child : parent->children())
			if (child && child->name() == name)
				out.push_back(child);
		return out;
	}
}

std::shared_ptr<rws::Application> rws::Application::load(const std::filesystem::path& xmlFileName)
{
	if (!std::filesystem::exists(xmlFileName))
		return nullptr;

	auto doc = xml::load(xmlFileName);
	if (!doc)
		return nullptr;

	auto root = doc->root();
	if (!root || root->name() != "Application")
		return nullptr;

	auto output = std::shared_ptr<Application>(new Application());

	if (auto info = xml::node(root, "Info"); info)
	{
		output->m_name = xml::text(info, "Name");
		output->m_entry = xml::text(info, "Entry");
		output->m_descr = xml::text(info, "Description");

		if (auto libNode = xml::node(info, "Library"); libNode)
		{
			output->m_lib = ExecLibrary::load(libNode);
			if (output->m_lib->getFullPath().is_relative())
				output->m_lib->setBasePath(xmlFileName.parent_path());
		}
	}

	// The original configuration uses `<Servicies>`; `<Services>` is accepted as well.
	if (auto servicesNode = xml::node(root, "Servicies"); servicesNode)
		output->m_services = ServiceSet::load(servicesNode);
	else if (auto servicesNode2 = xml::node(root, "Services"); servicesNode2)
		output->m_services = ServiceSet::load(servicesNode2);

	return output;
}

const std::string& rws::Application::getName()
{
	return m_name;
}

const std::string& rws::Application::getEntry()
{
	return m_entry;
}

std::shared_ptr<const rws::ExecLibrary> rws::Application::getExecLib()
{
	return m_lib;
}

std::shared_ptr<const rws::ServiceSet> rws::Application::getServices()
{
	return m_services;
}

const std::string& rws::Service::getName()
{
	return m_name;
}

const std::string& rws::Service::getName() const
{
	return m_name;
}

const std::string& rws::Service::getDescr()
{
	return m_descr;
}

const std::string& rws::Service::getDescr() const
{
	return m_descr;
}

const std::string& rws::Service::getPermission() const
{
	return m_permission;
}

const std::string& rws::Service::getFuncName()
{
	return m_lib ? m_lib->getFuncName() : emptyString;
}

const std::string& rws::Service::getFuncName() const
{
	return m_lib ? m_lib->getFuncName() : emptyString;
}

std::shared_ptr<rws::Service> rws::Service::load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode)
{
	auto output = std::shared_ptr<Service>(new Service());

	if (auto method = xmlNode->attribute("method"); method)
	{
		const std::string temp = method->value();
		if (temp == "post")         output->m_method = rws::METHOD::POST;
		else if (temp == "get")     output->m_method = rws::METHOD::GET;
		else if (temp == "put")     output->m_method = rws::METHOD::PUT;
		else if (temp == "patch")   output->m_method = rws::METHOD::PATCH;
		else if (temp == "options") output->m_method = rws::METHOD::OPTIONS;
		else if (temp == "delete")  output->m_method = rws::METHOD::DELETE_;
		else rws::log::warn() << "Unknown HTTP method '" << temp << "' in service: defaults to GET";
	}

	output->m_name = xml::text(xmlNode, "Name");
	output->m_descr = xml::text(xmlNode, "Description");
	output->m_path = xml::text(xmlNode, "Path");
	output->m_permission = xml::text(xmlNode, "Permission");

	if (auto execNode = xml::node(xmlNode, "Execution"); execNode)
		output->m_lib = ExecFunction::load(execNode);

	return output;
}

rws::METHOD rws::Service::getMethod()
{
	return m_method;
}

rws::METHOD rws::Service::getMethod() const
{
	return m_method;
}

const std::string& rws::Service::getPath()
{
	return m_path;
}

const std::string& rws::Service::getPath() const
{
	return m_path;
}

void rws::ServiceSet::add(std::shared_ptr<rws::Service> service)
{
	m_map.emplace(service->getName(), service);
}

std::shared_ptr<rws::ServiceSet> rws::ServiceSet::load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode)
{
	auto output = std::shared_ptr<ServiceSet>(new ServiceSet());

	for (auto& serviceNode : childrenNamed(xmlNode, "Service"))
		output->add(Service::load(serviceNode));

	return output;
}

std::shared_ptr<rws::ExecLibrary> rws::ExecLibrary::load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode)
{
	auto output = std::shared_ptr<ExecLibrary>(new ExecLibrary());
	output->m_path = xml::text(xmlNode, "Path");
	output->m_name = xml::text(xmlNode, "Name");
	return output;
}

const std::filesystem::path& rws::ExecLibrary::getPath() const
{
	return m_path;
}

const std::string& rws::ExecLibrary::getName() const
{
	return m_name;
}

std::filesystem::path rws::ExecLibrary::getFullPath() const
{
	return getPath() / getName();
}

void rws::ExecLibrary::setBasePath(const std::filesystem::path& folder)
{
	if (m_path.is_relative())
		m_path = folder / m_path;
}

bool rws::ExecLibrary::isEmpty() const
{
	return getName().empty() && getPath().empty();
}

std::shared_ptr<rws::ExecFunction> rws::ExecFunction::load(const std::shared_ptr<TK4CPP::XML::IXmlElement>& xmlNode)
{
	auto output = std::shared_ptr<ExecFunction>(new ExecFunction());

	if (auto libNode = xml::node(xmlNode, "Library"); libNode)
		output->m_lib = ExecLibrary::load(libNode);

	output->m_fname = xml::text(xmlNode, "Function/Name");
	return output;
}

const std::string& rws::ExecFunction::getFuncName() const
{
	return m_fname;
}

std::pair<rws::sdk::ExecRes, std::string> rws::ApplicationSet::load(const std::filesystem::path& xmlFileName)
{
	if (!std::filesystem::exists(xmlFileName))
		return { sdk::ExecRes::FAILED, "File " + xmlFileName.string() + " cannot be found" };

	if (auto app = Application::load(xmlFileName); app)
	{
		if (m_map.contains(app->getName()))
			return { sdk::ExecRes::DATAALREADYDEFINED, "Application " + app->getName() + " is already loaded" };

		rws::log::info() << "Application " << app->getName() << " loaded from " << xmlFileName.parent_path();
		m_map.emplace(app->getName(), app);
	}
	else
	{
		return { sdk::ExecRes::FAILED, "Invalid application configuration " + xmlFileName.string() };
	}

	return { sdk::ExecRes::OK, "OK" };
}

rws::ApplicationsHandler::ApplicationsHandler(const std::filesystem::path& appsFolder)
{
	rws::log::info() << "Reading applications from " << appsFolder;
	init(appsFolder);
}

void rws::ApplicationsHandler::init(const std::filesystem::path& appsFolder)
{
	m_appSet.reset(new ApplicationSet());

	if (!std::filesystem::is_directory(appsFolder))
		return;

	for (const auto& dirEntry : std::filesystem::directory_iterator{ appsFolder })
	{
		if (!dirEntry.is_directory())
			continue;

		if (auto cfgFile = dirEntry.path() / "rws_app_server_config.xml"; std::filesystem::exists(cfgFile))
		{
			if (auto [res, msg] = m_appSet->load(cfgFile); res != sdk::ExecRes::OK)
				rws::log::warn() << "Application skipped: " << msg;
		}
		else
		{
			rws::log::info() << "Skipping folder " << dirEntry.path();
		}
	}
}

const std::shared_ptr<const rws::ApplicationSet> rws::ApplicationsHandler::getApplications() const
{
	return m_appSet;
}

std::shared_ptr<rws::ApplicationSet> rws::ApplicationsHandler::getApplications()
{
	return m_appSet;
}
