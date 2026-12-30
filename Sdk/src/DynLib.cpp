#include <stdexcept>
#include <string>

#include "RwsSdk/DynLib.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace
{
	std::string lastError()
	{
#ifdef _WIN32
		return "error " + std::to_string(GetLastError());
#else
		const char* msg = dlerror();
		return msg ? msg : "unknown error";
#endif
	}

	void* lookup(void* handle, const std::string& name)
	{
#ifdef _WIN32
		return reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(handle), name.c_str()));
#else
		return dlsym(handle, name.c_str());
#endif
	}
}

std::string rws::DynLib::suffix()
{
#if defined(_WIN32)
	return ".dll";
#elif defined(__APPLE__)
	return ".dylib";
#else
	return ".so";
#endif
}

rws::DynLib::DynLib(const std::filesystem::path& path)
	: m_path(path)
{
#ifdef _WIN32
	m_handle = LoadLibraryW(path.c_str());
#else
	dlerror();  // clear any stale error
	m_handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
#endif
	if (!m_handle)
		throw std::runtime_error("cannot load " + path.string() + ": " + lastError());
}

rws::DynLib::~DynLib()
{
	if (!m_handle)
		return;
#ifdef _WIN32
	FreeLibrary(static_cast<HMODULE>(m_handle));
#else
	dlclose(m_handle);
#endif
}

bool rws::DynLib::hasSymbol(const std::string& name) const
{
	return m_handle && lookup(m_handle, name) != nullptr;
}

void* rws::DynLib::getSymbol(const std::string& name) const
{
	void* symbol = m_handle ? lookup(m_handle, name) : nullptr;
	if (!symbol)
		throw std::runtime_error("symbol " + name + " not found in " + m_path.string());
	return symbol;
}
