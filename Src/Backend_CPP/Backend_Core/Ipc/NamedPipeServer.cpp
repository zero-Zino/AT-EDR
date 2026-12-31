#include "NamedPipeServer.h"
#include <sddl.h>
#include <tlhelp32.h>
#include <cstdlib>
#include <iterator>
#include <algorithm>
#include <string>
#include <vector>

#pragma comment(lib, "Advapi32.lib")

static std::string MakeError(const std::string& message)
{
    // minimal JSON string escaping for quotes/backslashes
    std::string escaped;
    escaped.reserve(message.size() + 8);
    for (char c : message) {
        if (c == '\\' || c == '"') {
            escaped.push_back('\\');
        }
        escaped.push_back(c);
    }
    return std::string("{\"ok\":false,\"error\":\"") + escaped + "\"}";
}

static std::string MakeOk(const std::string& dataJson)
{
    // dataJson is expected to already be valid JSON
    return std::string("{\"ok\":true,\"data\":") + dataJson + "}";
}

NamedPipeServer::NamedPipeServer(std::wstring pipeName)
    : m_pipeName(std::move(pipeName))
{
}

NamedPipeServer::~NamedPipeServer()
{
    stop();
    if (m_thread.joinable()) {
        m_thread.join();
    }
    if (m_securityDescriptor) {
        LocalFree(m_securityDescriptor);
        m_securityDescriptor = nullptr;
    }
}

void NamedPipeServer::setHandler(JsonHandler handler)
{
    m_handler = std::move(handler);
}

bool NamedPipeServer::buildSecurityDescriptor(PSECURITY_DESCRIPTOR& outSd)
{
    outSd = nullptr;

    // Resolve the SID of the account running this process (the interactive
    // user when launched by the frontend through UAC "runas").
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }

    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    std::vector<BYTE> buffer(needed);
    const bool gotUser = needed > 0 &&
        GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed);
    CloseHandle(token);
    if (!gotUser) {
        return false;
    }

    LPWSTR userSid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &userSid)) {
        return false;
    }

    // D:P = protected DACL (no inheritance).
    // The user gets 0x12019b = FILE_GENERIC_READ | FILE_GENERIC_WRITE minus
    // FILE_CREATE_PIPE_INSTANCE (0x4): enough to talk to the backend, but not
    // to create its own instance of this pipe and impersonate the server.
    std::wstring sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;";
    sddl += userSid;
    sddl += L")";
    LocalFree(userSid);

    return ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl.c_str(), SDDL_REVISION_1, &outSd, nullptr) != FALSE;
}

static bool GetProcessCreationTime(DWORD pid, FILETIME& out)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    FILETIME exitTime{}, kernelTime{}, userTime{};
    const bool ok = GetProcessTimes(h, &out, &exitTime, &kernelTime, &userTime) != FALSE;
    CloseHandle(h);
    return ok;
}

void NamedPipeServer::recordLauncher()
{
    m_launcherPid = 0;
    const DWORD self = GetCurrentProcessId();
    DWORD parent = 0;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{ sizeof(pe) };
    for (BOOL more = Process32FirstW(snap, &pe); more; more = Process32NextW(snap, &pe)) {
        if (pe.th32ProcessID == self) { parent = pe.th32ParentProcessID; break; }
    }
    CloseHandle(snap);
    if (parent == 0) return;

    FILETIME selfCreation{}, parentCreation{};
    if (!GetProcessCreationTime(self, selfCreation) || !GetProcessCreationTime(parent, parentCreation)) return;
    // A real parent was created before us; a newer process with that PID is a reuse.
    if (CompareFileTime(&parentCreation, &selfCreation) >= 0) return;

    // Only the MyEDR UI earns launcher rights (a terminal or script that
    // started the backend does not). Name check only for now: there is no
    // fixed install folder yet to pin the full path.
    HANDLE hParent = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, parent);
    if (!hParent) return;
    wchar_t image[MAX_PATH * 2] = {};
    DWORD imageLen = static_cast<DWORD>(std::size(image));
    const bool gotImage = QueryFullProcessImageNameW(hParent, 0, image, &imageLen) != FALSE;
    CloseHandle(hParent);
    if (!gotImage) return;
    std::wstring name(image, imageLen);
    const size_t slash = name.find_last_of(L"\\/");
    if (slash != std::wstring::npos) name = name.substr(slash + 1);
    if (_wcsicmp(name.c_str(), L"MyEDR.WPF.exe") != 0) return;

    m_launcherPid = parent;
    m_launcherCreation = parentCreation;
}

PipeClientInfo NamedPipeServer::identifyClient(HANDLE pipe) const
{
    PipeClientInfo info;
    ULONG pid = 0;
    if (GetNamedPipeClientProcessId(pipe, &pid)) {
        info.pid = pid;
        FILETIME creation{};
        info.isLauncher = m_launcherPid != 0 && pid == m_launcherPid &&
            GetProcessCreationTime(pid, creation) &&
            CompareFileTime(&creation, &m_launcherCreation) == 0;
    }

    // Inspect the client's token. Only possible after data was read from the pipe.
    if (ImpersonateNamedPipeClient(pipe)) {
        HANDLE token = nullptr;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
            // A non-elevated process can obtain its own elevated (UAC linked)
            // token at Identification level and connect while impersonating
            // it. Such a token shows Administrators enabled, so admin rights
            // are only trusted from a token at Impersonation level or above
            // that is also marked elevated. (Admin tools must therefore not
            // connect with SECURITY_IDENTIFICATION.)
            SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
            TOKEN_ELEVATION elevation{};
            DWORD ret = 0;
            const bool levelOk =
                GetTokenInformation(token, TokenImpersonationLevel, &level, sizeof(level), &ret) &&
                level >= SecurityImpersonation;
            const bool elevated =
                GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &ret) &&
                elevation.TokenIsElevated != 0;

            BYTE sidBuffer[SECURITY_MAX_SID_SIZE];
            DWORD sidSize = sizeof(sidBuffer);
            BOOL member = FALSE;
            if (levelOk && elevated &&
                CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sidBuffer, &sidSize) &&
                CheckTokenMembership(token, sidBuffer, &member)) {
                info.elevatedAdmin = member != FALSE;
            }
            CloseHandle(token);
        }
        if (!RevertToSelf()) {
            std::abort();   // never keep running under a client's identity
        }
    }
    return info;
}

bool NamedPipeServer::start()
{
    if (m_running.load()) {
        return true;
    }

    recordLauncher();

    // Fail closed: never fall back to the default DACL.
    if (!m_securityDescriptor && !buildSecurityDescriptor(m_securityDescriptor)) {
        return false;
    }

    if (m_thread.joinable()) {
        m_thread.join();   // previous server thread already exited
    }

    m_running.store(true);
    m_thread = std::thread(&NamedPipeServer::serverThreadMain, this);
    return true;
}

void NamedPipeServer::stop()
{
    if (!m_running.exchange(false)) {
        return;
    }

    // RÃ©veiller un Ã©ventuel ConnectNamedPipe bloquant
    HANDLE h = CreateFileW(
        m_pipeName.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
    }

    // Attendre que tous les clients se terminent (max 5 secondes)
    for (int i = 0; i < 50 && m_activeClients.load() > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    if (m_thread.joinable()) {
        m_thread.join();
    }

    if (m_securityDescriptor) {
        LocalFree(m_securityDescriptor);
        m_securityDescriptor = nullptr;
    }
}

bool NamedPipeServer::readExact(HANDLE h, void* buffer, DWORD size)
{
    DWORD total = 0;
    auto* out = static_cast<unsigned char*>(buffer);
    while (total < size) {
        DWORD read = 0;
        if (!ReadFile(h, out + total, size - total, &read, nullptr)) {
            return false;
        }
        if (read == 0) {
            return false;
        }
        total += read;
    }
    return true;
}

bool NamedPipeServer::writeExact(HANDLE h, const void* buffer, DWORD size)
{
    DWORD total = 0;
    const auto* in = static_cast<const unsigned char*>(buffer);
    while (total < size) {
        DWORD written = 0;
        if (!WriteFile(h, in + total, size - total, &written, nullptr)) {
            return false;
        }
        if (written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}
void NamedPipeServer::serveClient(HANDLE pipe)
{
    PipeClientInfo client;
    bool identified = false;

    // Single-client loop: read requests until disconnect.
    while (m_running.load()) {
        uint32_t len = 0;
        if (!readExact(pipe, &len, sizeof(len))) {
            break;
        }

        if (len == 0 || len > (8 * 1024 * 1024)) {
            const std::string err = MakeError("invalid message length");
            const uint32_t outLen = static_cast<uint32_t>(err.size());
            (void)writeExact(pipe, &outLen, sizeof(outLen));
            (void)writeExact(pipe, err.data(), outLen);
            break;
        }

        std::vector<char> buf(len);
        if (!readExact(pipe, buf.data(), len)) {
            break;
        }

        if (!identified) {
            client = identifyClient(pipe);   // after the first read (impersonation requirement)
            identified = true;
        }

        const std::string requestJson(buf.begin(), buf.end());
        std::string response;

        try {
            if (m_handler) {
                response = m_handler(requestJson, client);
            }
            else {
                response = R"({"ok":false,"error":"no handler configured"})";
            }
        }
        catch (...) {
            response = R"({"ok":false,"error":"handler exception"})";
        }

        const uint32_t outLen = static_cast<uint32_t>(response.size());
        if (!writeExact(pipe, &outLen, sizeof(outLen))) {
            break;
        }
        if (!writeExact(pipe, response.data(), outLen)) {
            break;
        }
        FlushFileBuffers(pipe);
    }

    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    m_activeClients.fetch_sub(1);
}
void NamedPipeServer::serverThreadMain()
{
    SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), m_securityDescriptor, FALSE };
    bool firstInstance = true;

    while (m_running.load()) {
        // FILE_FLAG_FIRST_PIPE_INSTANCE on the first instance: if another
        // process already owns this pipe name (pipe squatting), creation
        // fails and the server refuses to run instead of sharing the name.
        const DWORD openMode = PIPE_ACCESS_DUPLEX |
            (firstInstance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);

        HANDLE pipe = CreateNamedPipeW(
            m_pipeName.c_str(),
            openMode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            1024 * 1024,
            1024 * 1024,
            0,
            &sa);

        if (pipe == INVALID_HANDLE_VALUE) {
            m_running.store(false);
            return;
        }
        firstInstance = false;

        BOOL connected = ConnectNamedPipe(pipe, nullptr)
            ? TRUE
            : (GetLastError() == ERROR_PIPE_CONNECTED);

        if (!connected) {
            CloseHandle(pipe);
            continue;
        }

        // VÃ©rifier la limite de clients
        if (m_activeClients.load() >= MAX_CLIENTS) {
            // Trop de clients, refuser poliment
            const std::string busy = MakeError("server busy");
            const uint32_t outLen = static_cast<uint32_t>(busy.size());
            (void)writeExact(pipe, &outLen, sizeof(outLen));
            (void)writeExact(pipe, busy.data(), outLen);
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            continue;
        }

        // Lancer un thread dÃ©diÃ© pour ce client
        m_activeClients.fetch_add(1);
        std::thread([this, pipe]() {
            serveClient(pipe);
            }).detach();
    }
}