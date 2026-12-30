#pragma once

#include <filesystem>
#include <memory>
#include <string>

#include "TK4CPP/XML/XML.h"

namespace rws::xml
{
	/// Loads an XML file with the TK4CPP libxml2 backend.
	/// @return The document, or nullptr when the file is missing or is not well-formed.
	std::shared_ptr<TK4CPP::XML::IXmlDocument> load(const std::filesystem::path& file);

	/// Returns the element at a slash-separated child path (for example "SSL/CertificateFile"), or nullptr.
	std::shared_ptr<TK4CPP::XML::IXmlElement> node(const std::shared_ptr<TK4CPP::XML::IXmlElement>& parent,
		const std::string& path);

	/// Returns the text of the element at @p path, or an empty string when it is missing.
	std::string text(const std::shared_ptr<TK4CPP::XML::IXmlElement>& parent, const std::string& path);
}
