#pragma once

#include <filesystem>
#include <string>

namespace rws
{
	/// Dynamically loaded shared library (plugin), used for application plugins.
	/// The library is unloaded when the object is destroyed, so keep it alive while any symbol taken from it is in use.
	/// Design note: this is a candidate for a TK4CPP module (TK4CPP::DynLib); the interface is kept close to
	/// the one that module would expose.
	class DynLib
	{
	public:
		/// Platform file suffix of shared libraries: ".so", ".dylib" or ".dll" (no dot-free variant).
		static std::string suffix();

		/// Loads @p path. Throws std::runtime_error with the system message when the library cannot be loaded.
		explicit DynLib(const std::filesystem::path& path);
		~DynLib();

		DynLib(const DynLib&) = delete;
		DynLib& operator=(const DynLib&) = delete;

		bool hasSymbol(const std::string& name) const;

		/// Address of an exported symbol. Throws std::runtime_error when the symbol is missing.
		void* getSymbol(const std::string& name) const;

		const std::filesystem::path& path() const noexcept { return m_path; }

	private:
		void* m_handle{ nullptr };
		std::filesystem::path m_path;
	};
}
