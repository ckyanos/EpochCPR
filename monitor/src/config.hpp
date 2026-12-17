#pragma once
#include <limits.h>
#include <string_view>

struct EpochCprConfig {
    static constexpr unsigned SlotCapacity = 64, MemberCapacity = 64, FrameCapacity = 384;

    enum class Mode { Pure, Plus } mode;
    char epoch_file[PATH_MAX];
    unsigned slots, max_members, max_frame;
    bool enable_l1_noise, enable_guard;

    // Consecutive NUL-terminated prefixes followed by suffixes.
    char rules[4096];
    unsigned prefix_end, end;

    bool is_protected(std::string_view path) const {
        for (unsigned i = 0; i < end;) {
            std::string_view rule(rules + i);
            if (i < prefix_end ? path.starts_with(rule) : path.ends_with(rule))
                return true;
            i += rule.size() + 1;
        }
        return false;
    }
};

int load_config(const char *path, EpochCprConfig& config);
