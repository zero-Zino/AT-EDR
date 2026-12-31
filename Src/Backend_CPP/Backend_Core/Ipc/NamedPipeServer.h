#pragma once

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

// 
// Named Pipe JSON-RPC-ish protocol:
// - client sends: [uint32_le length][UTF-8 json payload]
// - server replies: [uint32_le length][UTF-8 json payload]
//
// Requests:
// { "cmd": "health" }
// { "cmd": "get_recent_alerts", "count": 100 }
// { "cmd": "get_graph_snapshot" }
//
// Response:
// { "ok": true, "data": ... } or { "ok": false, "error": "..." }

// Identity of the connected client, established by the kernel (not by
// anything the client sends), so handlers can authorize sensitive commands.
struct PipeClientInfo
{
    DWORD pid{ 0 };
    bool elevatedAdmin{ false };  // elevated token, Administrators enabled, Impersonation level or above
    bool isLauncher{ false };     // client is the MyEDR.WPF.exe process that started this backend
};

class NamedPipeServer
{
public:
    using JsonHandler = std::function<std::string(const std::string& requestJson, const PipeClientInfo& client)>;

    explicit NamedPipeServer(std::wstring pipeName);
    ~NamedPipeServer();

    void setHandler(JsonHandler handler);

    bool start();
    void stop();

private:
    // Builds a protected DACL: SYSTEM + Administrators full access, and
    // read/write only for the user account that owns this backend process.
    // Authenticated Users and remote clients are NOT granted access.
    static bool buildSecurityDescriptor(PSECURITY_DESCRIPTOR& outSd);
    // Records the parent process (the UI when launched via UAC "runas") with
    // its creation time, so a later process reusing that PID is not trusted.
    void recordLauncher();
    PipeClientInfo identifyClient(HANDLE pipe) const;
    DWORD m_launcherPid{ 0 };
    FILETIME m_launcherCreation{};
    void serverThreadMain();
    PSECURITY_DESCRIPTOR m_securityDescriptor{ nullptr };
    static constexpr int MAX_CLIENTS = 16;
    std::atomic<int> m_activeClients{ 0 };
    static bool readExact(HANDLE h, void* buffer, DWORD size);
    static bool writeExact(HANDLE h, const void* buffer, DWORD size);
    void serveClient(HANDLE pipe);
    std::wstring m_pipeName;
    JsonHandler m_handler;

    std::atomic<bool> m_running{ false };
    std::thread m_thread;
};