/**
 * @file XmlUtil.cpp
 * @brief Implementation of the XML helpers, over the TK4CPP libxml2 backend.
 */
#include "RwsSdk/XmlUtil.h"

#include "TK4CPP/XML/XmlLibxml2.h"

std::shared_ptr<TK4CPP::XML::IXmlDocument> rws::xml::load(const std::filesystem::path& file)
{
	auto doc = TK4CPP::XML::LibXml2Document::create();
	if (!doc || !doc->loadFromFile(file.string()))
		return nullptr;

	return doc;
}

std::shared_ptr<TK4CPP::XML::IXmlElement> rws::xml::node(const std::shared_ptr<TK4CPP::XML::IXmlElement>& parent,
	const std::string& path)
{
	return parent ? parent->getChild(path) : nullptr;
}

std::string rws::xml::text(const std::shared_ptr<TK4CPP::XML::IXmlElement>& parent, const std::string& path)
{
	auto found = node(parent, path);
	return found ? found->value() : std::string{};
}
