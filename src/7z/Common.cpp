#include "Common.h"

#include <algorithm>

std::string entryName(std::string name) {
    std::replace(name.begin(), name.end(), static_cast<char>(92), '/');
    while (name.size() > 1 && name.back() == '/')
        name.pop_back();
    while (name.rfind("./", 0) == 0)
        name.erase(0, 2);
    return name;
}

bool wildcardMatch(const std::string& name, const std::string& pattern) {
    size_t n = 0, p = 0, star = std::string::npos, retry = 0;
    while (n < name.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == name[n])) {
            ++n;
            ++p;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            retry = n;
        } else if (star != std::string::npos) {
            p = star + 1;
            n = ++retry;
        } else
            return false;
    }
    while (p < pattern.size() && pattern[p] == '*')
        ++p;
    return p == pattern.size();
}

bool matchesFilter(const std::string& value, const std::string& filter) {
    std::string name = entryName(value), pattern = entryName(filter);
    if (name == pattern || (name.size() > pattern.size() && name.compare(0, pattern.size() + 1, pattern + "/") == 0))
        return true;
    if (pattern.find_first_of("*?") != std::string::npos) {
        if (wildcardMatch(name, pattern))
            return true;
        if (pattern.find('/') == std::string::npos) {
            auto slash = name.rfind('/');
            return wildcardMatch(slash == std::string::npos ? name : name.substr(slash + 1), pattern);
        }
    }
    return false;
}

bool collectAddInputs(const Options& opts, std::vector<std::filesystem::path>& files, std::vector<std::string>& names) {
    namespace fs = std::filesystem;
    const auto archivePath = fs::absolute(fs::u8path(opts.archivePath)).lexically_normal();
    auto append = [&](const fs::path& path, const fs::path& name) {
        if (fs::absolute(path).lexically_normal() == archivePath)
            return;
        files.push_back(path);
        names.push_back(entryName(name.generic_u8string()));
    };
    for (const auto& argument : opts.filters) {
        auto path = fs::u8path(argument).lexically_normal();
        auto prefix = path.is_absolute() ? path.filename() : path;
        if (prefix == ".")
            prefix.clear();
        std::error_code error;
        if (argument.find_first_of("*?") != std::string::npos) {
            auto parent = path.parent_path().empty() ? fs::path(".") : path.parent_path();
            auto pattern = path.filename().u8string();
            auto visit = [&](const fs::path& file) {
                auto relative = file.lexically_relative(parent);
                if (wildcardMatch(file.filename().u8string(), pattern))
                    append(file, parent.is_absolute() ? relative : (parent / relative).lexically_normal());
            };
            if (opts.recursive) {
                fs::recursive_directory_iterator it(parent, error), end;
                for (; !error && it != end; it.increment(error))
                    visit(it->path());
            } else {
                fs::directory_iterator it(parent, error), end;
                for (; !error && it != end; it.increment(error))
                    visit(it->path());
            }
            if (error)
                return false;
        } else if (!fs::is_directory(path, error))
            append(path, prefix);
        else {
            if (!prefix.empty())
                append(path, prefix);
            fs::recursive_directory_iterator it(path, error), end;
            for (; !error && it != end; it.increment(error))
                append(it->path(), prefix / it->path().lexically_relative(path));
            if (error)
                return false;
        }
    }
    return !files.empty();
}
