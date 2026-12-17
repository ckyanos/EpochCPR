#include "config.hpp"
#include "native_engine.h"
#include <cerrno>
extern "C" {
#include "lauxlib.h"
#include "lualib.h"
}

static_assert(LUA_VERSION_RELEASE_NUM == 50406);

namespace {
using std::string_view;

string_view text(lua_State *L, int index) {
    luaL_checktype(L, index, LUA_TSTRING);
    size_t n;
    const char *s = lua_tolstring(L, index, &n);
    if (!n)
        luaL_error(L, "expected a nonempty string");
    return {s, n};
}

unsigned limit(lua_State *L, const char *field, unsigned min, unsigned max) {
    if (lua_getfield(L, 1, field) == LUA_TNIL) {
        lua_pop(L, 1);
        return max;
    }
    const auto n = lua_tointeger(L, -1);
    if (!lua_isinteger(L, -1) || n < min || n > max)
        luaL_error(L, "invalid %s", field);
    lua_pop(L, 1);
    return n;
}

bool flag(lua_State *L, const char *field, bool default_value) {
    if (lua_getfield(L, 1, field) != LUA_TNIL) {
        luaL_checktype(L, -1, LUA_TBOOLEAN);
        default_value = lua_toboolean(L, -1);
    }
    lua_pop(L, 1);
    return default_value;
}

void rules(lua_State *L, const char *field, EpochCprConfig& cfg) {
    if (lua_getfield(L, 1, field) == LUA_TNIL) {
        lua_pop(L, 1);
        return;
    }
    luaL_checktype(L, -1, LUA_TTABLE);
    const lua_Integer n = lua_rawlen(L, -1);
    for (lua_Integer i = 1; i <= n; ++i) {
        lua_rawgeti(L, -1, i);
        auto s = text(L, -1);
        if (s.size() >= sizeof(cfg.rules) - cfg.end)
            luaL_error(L, "path rules exceed capacity");
        memcpy(cfg.rules + cfg.end, s.data(), s.size() + 1);
        cfg.end += s.size() + 1;
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
}

int parse(lua_State *L) {
    auto& cfg = *static_cast<EpochCprConfig *>(lua_touserdata(L, 2));
    luaL_checktype(L, 1, LUA_TTABLE);

    lua_getfield(L, 1, "mode");
    auto mode = text(L, -1);
    if (mode != "pure_cpr" && mode != "epoch_cpr_plus")
        return luaL_error(L, "invalid mode");
    cfg.mode = mode == "pure_cpr" ? EpochCprConfig::Mode::Pure : EpochCprConfig::Mode::Plus;
    const bool plus = cfg.mode == EpochCprConfig::Mode::Plus;

    lua_getfield(L, 1, "epoch_file");
    auto path = text(L, -1);
    if (path.size() >= sizeof(cfg.epoch_file))
        return luaL_error(L, "epoch_file too long");
    memcpy(cfg.epoch_file, path.data(), path.size() + 1);

    cfg.slots = limit(L, "slots", 1, cfg.SlotCapacity);
    cfg.max_members = limit(L, "max_members", 2, cfg.MemberCapacity);
    cfg.max_frame = limit(L, "max_frame", sizeof(H), cfg.FrameCapacity);
    cfg.enable_l1_noise = flag(L, "enable_l1_noise", plus);
    cfg.enable_guard = flag(L, "enable_guard", plus);
    rules(L, "protected_prefixes", cfg);
    cfg.prefix_end = cfg.end;
    rules(L, "protected_suffixes", cfg);
    return 0;
}

int evaluate(lua_State *L) {
    const luaL_Reg libraries[] = {{"_G", luaopen_base}, {"string", luaopen_string},
        {"table", luaopen_table}, {"math", luaopen_math}, {"utf8", luaopen_utf8}};
    for (auto lib : libraries) {
        luaL_requiref(L, lib.name, lib.func, 1);
        lua_pop(L, 1);
    }
    for (auto name : {"dofile", "loadfile", "load"}) {
        lua_pushnil(L);
        lua_setglobal(L, name);
    }
    lua_pushcfunction(L, parse);
    lua_pushvalue(L, 1);
    lua_call(L, 0, 1);
    lua_pushvalue(L, 2);
    lua_call(L, 2, 0);
    return 0;
}
}

int load_config(const char *path, EpochCprConfig& config) {
    lua_State *L = luaL_newstate();
    if (!L)
        return ENOMEM;
    lua_pushcfunction(L, evaluate);
    int status = luaL_loadfilex(L, path, "t");
    if (status == LUA_OK) {
        lua_pushlightuserdata(L, &config);
        status = lua_pcall(L, 2, 0, 0);
    }
    int error = status == LUA_OK ? 0 : status == LUA_ERRMEM ? ENOMEM :
                status == LUA_ERRFILE ? (errno ? errno : EIO) : EINVAL;
    lua_close(L);
    return error;
}
