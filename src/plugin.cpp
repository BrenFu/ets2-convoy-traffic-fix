#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cwchar>

// Force the two SCS telemetry entry points into the DLL export table.
#pragma comment(linker, "/EXPORT:scs_telemetry_init")
#pragma comment(linker, "/EXPORT:scs_telemetry_shutdown")

#ifndef MOD_VERSION
#define MOD_VERSION dev
#endif
#define CTF_STR_IMPL(x) #x
#define CTF_STR(x) CTF_STR_IMPL(x)

using scs_u32_t = uint32_t;
using scs_s32_t = int32_t;
using scs_result_t = int32_t;
using scs_log_t = void (*)(scs_s32_t type, const char* message);

static constexpr scs_result_t SCS_RESULT_ok = 0;
static constexpr scs_result_t SCS_RESULT_unsupported = -1;
static constexpr scs_u32_t SCS_TELEMETRY_VERSION_1_00 = 0x00010000;
static constexpr scs_u32_t SCS_TELEMETRY_VERSION_1_01 = 0x00010001;
static constexpr scs_s32_t SCS_LOG_TYPE_message = 0;
static constexpr scs_s32_t SCS_LOG_TYPE_warning = 1;
static constexpr scs_s32_t SCS_LOG_TYPE_error = 2;

extern "C" __declspec(dllexport)
scs_result_t scs_telemetry_init(
    const scs_u32_t version,
    const scs_telemetry_init_params_v100_t* const params)
{
    if (version != SCS_TELEMETRY_VERSION_1_00 &&
        version != SCS_TELEMETRY_VERSION_1_01) {
        return SCS_RESULT_unsupported;
    }

    if (params) {
        g_scs_log = params->common.log;
    }

    open_log_file();
    g_exe_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));

    log_msg(SCS_LOG_TYPE_message,
            "ETS2 1.62.4.2 diagnostic-only; no hooks installed");

    return SCS_RESULT_ok;
}

extern "C" __declspec(dllexport)
void scs_telemetry_shutdown(void)
{
    close_log_file();
}

struct scs_sdk_init_params_v100_t {
    const char* game_id;
    const char* game_name;
    scs_u32_t game_version;
    scs_log_t log;
};
struct scs_telemetry_init_params_v100_t {
    scs_sdk_init_params_v100_t common;
};

static constexpr uint32_t kExpectedTimeDateStamp = 0x6B1FC7B1u;
