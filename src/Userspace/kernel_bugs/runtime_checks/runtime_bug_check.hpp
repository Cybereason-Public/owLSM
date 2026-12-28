#pragma once

#include "kernel_bugs/kernel_bugs_types.hpp"

#include <string_view>

namespace owlsm::kernel_bugs
{

class RuntimeBugCheck
{
public:
    explicit RuntimeBugCheck(std::string_view bug_id) : m_bug_id(bug_id) {}
    virtual ~RuntimeBugCheck() = default;

    virtual BugStatus isAffected() = 0;

    std::string_view bugId() const { return m_bug_id; }

private:
    std::string_view m_bug_id;
};

}
