/**
 * @file Log.h
 * @brief Stream-style logging front end of the RWS SDK, backed by TK4CPP::Logging.
 * @details
 * Each statement builds one record with `operator<<` and writes it when the temporary is destroyed:
 * @code
 * rws::log::info() << "Listening on " << port;
 * @endcode
 * The record goes to the logger named rws::log::kLoggerName, which the server configures in its main()
 * (see Server/src/Server.cpp) with a console sink and a flush level of Trace, so each line is written
 * to stdout as soon as it is produced and is not lost when the process is killed.
 */
#pragma once

#include <sstream>
#include <string_view>
#include <utility>

#include "spdlog/common.h"
#include "TK4CPP/Logging/LogManager.h"

namespace rws::log {

/// Name of the logger used by the server and the SDK.
inline constexpr std::string_view kLoggerName = "rws";

/**
 * @brief One log record. The text is collected with operator<< and logged by the destructor.
 * @details Not copyable. It is meant to be used as a temporary in a single full expression.
 */
class Record {
public:
    /**
     * @brief Starts a record at the given level.
     * @param level Severity of the record.
     */
    explicit Record(spdlog::level::level_enum level) : m_level(level) {}

    Record(const Record&) = delete;            ///< A record is written once.
    Record& operator=(const Record&) = delete; ///< A record is written once.

    /**
     * @brief Appends a value to the text of the record.
     * @tparam T Any type with an `operator<<` for std::ostream.
     * @param value The value to append.
     * @return `*this`, for chaining.
     */
    template <class T>
    Record& operator<<(const T& value) {
        m_text << value;
        return *this;
    }

    /**
     * @brief Writes the record to the rws logger. The line break is added by the logger.
     */
    ~Record() {
        TK4CPP::Logging::LogManager::instance().getLogger(kLoggerName)->log(m_level, "{}", m_text.str());
    }

private:
    spdlog::level::level_enum m_level;
    std::ostringstream m_text;
};

/**
 * @brief Starts an informational record.
 * @return A record at info level.
 */
[[nodiscard]] inline Record info() { return Record(spdlog::level::info); }

/**
 * @brief Starts a warning record.
 * @return A record at warn level.
 */
[[nodiscard]] inline Record warn() { return Record(spdlog::level::warn); }

/**
 * @brief Starts an error record.
 * @return A record at error level.
 */
[[nodiscard]] inline Record error() { return Record(spdlog::level::err); }

} // namespace rws::log
