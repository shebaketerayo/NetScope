#pragma once
#include "statistics.h"
#include <string>
class Capture {
public:
    void list() const;
    void run(const std::string& source, bool offline, const std::string& filter,
             unsigned seconds, Statistics& stats) const;
};
