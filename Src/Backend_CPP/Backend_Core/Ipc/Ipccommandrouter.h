#pragma once

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <aclapi.h>
#include <sddl.h>

#pragma comment(lib, "Shell32.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "Advapi32.lib")

#include <cwctype>
#include <unordered_set>
#include <filesystem>
#include <string>
#include <vector>
#include <mutex>
#include <algorithm>
#include <chrono>
#include <memory>
#include <ctime>
#include <cstdio>
#include <optional>
#include <deque>
#include <atomic>
#include <set>
#include "correlation/CorrelationEngine.h"
#include "ProcessTracker.h"
#include "StringUtils.h"
#include "FusionEngine/FusionEngine.h"
#include "ResponseEngine/ResponseEngine.h"
#include "correlation/PersistentStore.h"
#include "NamedPipeServer.h"
#include <nlohmann/json.hpp>

using json = nlohmann::json;

class IpcCommandRouter
{
public:
    IpcCommandRouter(
        std::shared_ptr<CorrelationEngine> engine,
        ProcessTracker& tracker,
        std::deque<std::shared_ptr<const SecurityEvent>>& recentEvents,
        std::atomic<bool>* running,
        std::mutex& eventsMutex,
        std::deque<FusionAlert>& recentAlerts,
        std::mutex& alertsMutex,
        ResponseEngine* responseEngine)
        : m_engine(engine)
        , m_tracker(tracker)
        , m_recentEvents(recentEvents)
        , m_eventsMutex(eventsMutex)
        , m_recentAlerts(recentAlerts)
        , m_alertsMutex(alertsMutex)
        , m_running(running)
        , m_responseEngine(responseEngine)
    {
    }

    // Secures %ProgramData%\MyEDR, \state and \logs (owner Administrators,
    // protected DACL, link/owner checks). Call once at startup, before
    // anything is written there. Returns the state folder, or an empty path
    // on failure (then nothing should be persisted). logsDir is set only if
    // the logs folder was verified (otherwise: no file logging).
    static std::filesystem::path prepareSecureStorage(std::filesystem::path& logsDir, std::string& error)
    {
        return secureStateDirectory(error, &logsDir);
    }

    std::string handle(const std::string& requestJson, const PipeClientInfo& client)
    {
        json request;
        try {
            request = json::parse(requestJson);
        }
        catch (...) {
            return errEnvelope("invalid json");
        }

        if (!request.contains("cmd") || !request["cmd"].is_string()) {
            return errEnvelope("missing cmd");
        }

        const std::string cmd = request["cmd"].get<std::string>();

        // Deny by default. Only liveness and aggregate counters are open to any
        // client the pipe DACL admits. Everything else needs an elevated
        // administrator or the UI process that launched this backend:
        //  - state changes (stop, replace or persist the correlation graph);
        //  - telemetry (events, alerts, process tree, responses), which holds
        //    command lines of elevated/SYSTEM processes that a normal
        //    same-user program could not read by itself.
        static const std::set<std::string> openToAll = { "health", "get_graph_stats" };
        if (openToAll.count(cmd) == 0 && !client.elevatedAdmin && !client.isLauncher) {
            std::cout << "[IPC] '" << cmd << "' REFUSED for client PID " << client.pid
                      << " (not elevated admin, not the launching UI)" << std::endl;
            return errEnvelope(cmd + " denied: requires an elevated administrator or the launching UI");
        }

        try {
            if (cmd == "health")              return handleHealth();
            if (cmd == "shutdown")             return handleShutdown(client);
            if (cmd == "get_recent_alerts")   return handleGetRecentAlerts(request);
            if (cmd == "get_graph_snapshot")   return handleGetGraphSnapshot();
            if (cmd == "get_graph_stats")      return handleGetGraphStats();
            if (cmd == "get_recent_events")    return handleGetRecentEvents(request);
            if (cmd == "get_process_tree")     return handleGetProcessTree(request);
            if (cmd == "get_recent_responses") return handleGetRecentResponses(request);
            if (cmd == "save_state")           return handleSaveState(request);
            if (cmd == "load_state")           return handleLoadState(request);
            if (cmd == "incremental_backup")   return handleIncrementalBackup(request);
            if (cmd == "restore_from_backup")  return handleRestoreFromBackup(request);

            return errEnvelope("unknown cmd: " + cmd);
        }
        catch (const std::exception& ex) {
            return errEnvelope(std::string("handler error: ") + ex.what());
        }
    }

private:
    std::shared_ptr<CorrelationEngine> m_engine;
    ProcessTracker& m_tracker;
    std::deque<std::shared_ptr<const SecurityEvent>>& m_recentEvents;  // V15
    std::mutex& m_eventsMutex;
    std::mutex& m_alertsMutex;
    std::deque<FusionAlert>& m_recentAlerts;
    std::atomic<bool>* m_running;
    ResponseEngine* m_responseEngine{ nullptr };

    // ==============================================================
    // State directory confinement
    // --------------------------------------------------------------
    // The backend runs elevated. File paths received over IPC must never
    // let a caller read or write arbitrary locations, so every persistence
    // command is confined to %ProgramData%\MyEDR\state.
    // ==============================================================

    struct ScopedHandle {
        HANDLE h{ INVALID_HANDLE_VALUE };
        ScopedHandle() = default;
        ScopedHandle(const ScopedHandle&) = delete;
        ScopedHandle& operator=(const ScopedHandle&) = delete;
        ~ScopedHandle() { if (h != INVALID_HANDLE_VALUE && h != nullptr) CloseHandle(h); }
    };

    struct ScopedLocal {
        HLOCAL p{ nullptr };
        ~ScopedLocal() { if (p) LocalFree(p); }
    };

    // Security descriptor for the state directory: owner Administrators,
    // protected DACL, SYSTEM/Administrators full control, the backend's user
    // account read-only (so the non-elevated UI can browse snapshots).
    static bool buildStateDirSecurityDescriptor(ScopedLocal& outSd)
    {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
        DWORD needed = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
        std::vector<BYTE> buffer(needed);
        const bool gotUser = needed > 0 &&
            GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed);
        CloseHandle(token);
        if (!gotUser) return false;

        LPWSTR userSid = nullptr;
        if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &userSid)) {
            return false;
        }
        // 0x1200a9 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
        std::wstring sddl = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;";
        sddl += userSid;
        sddl += L")";
        LocalFree(userSid);

        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
            return false;
        }
        outSd.p = sd;
        return true;
    }

    static bool isTrustedOwner(PSID owner)
    {
        return owner != nullptr &&
            (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) ||
             IsWellKnownSid(owner, WinLocalSystemSid));
    }

    // Opens a directory WITHOUT following reparse points, refuses links and
    // directories not owned by Administrators/SYSTEM (a non-admin may have
    // pre-created them), and optionally re-applies `sd` through the SAME
    // handle, so the checked object is the one whose ACL is changed (no
    // check-then-use race on the path).
    static bool openTrustedDirectory(const std::filesystem::path& dir, PSECURITY_DESCRIPTOR sdToApply,
        ScopedHandle& out, std::string& error)
    {
        const DWORD access = READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY |
            (sdToApply ? (WRITE_DAC | WRITE_OWNER) : 0);
        // No FILE_SHARE_DELETE: the directory cannot be renamed or replaced while held.
        out.h = CreateFileW(dir.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (out.h == INVALID_HANDLE_VALUE) {
            error = "cannot open " + wstringToString(dir.wstring());
            return false;
        }

        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(out.h, &info) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            error = wstringToString(dir.wstring()) + " is not a plain directory (link or file); refusing to use it";
            return false;
        }

        PSID owner = nullptr;
        ScopedLocal ownerSd;
        if (GetSecurityInfo(out.h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                &owner, nullptr, nullptr, nullptr, reinterpret_cast<PSECURITY_DESCRIPTOR*>(&ownerSd.p)) != ERROR_SUCCESS ||
            !isTrustedOwner(owner)) {
            error = wstringToString(dir.wstring()) +
                " is not owned by Administrators or SYSTEM; refusing to use it (an administrator should delete it)";
            return false;
        }

        if (sdToApply) {
            BOOL daclPresent = FALSE, daclDefaulted = FALSE, ownerDefaulted = FALSE;
            PACL dacl = nullptr;
            PSID newOwner = nullptr;
            if (!GetSecurityDescriptorDacl(sdToApply, &daclPresent, &dacl, &daclDefaulted) || !daclPresent ||
                !GetSecurityDescriptorOwner(sdToApply, &newOwner, &ownerDefaulted) || newOwner == nullptr ||
                SetSecurityInfo(out.h, SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    newOwner, nullptr, dacl, nullptr) != ERROR_SUCCESS) {
                error = "cannot apply a secure ACL to " + wstringToString(dir.wstring());
                return false;
            }
        }
        return true;
    }

    // Every entry in the state directory must be a regular, single-link file:
    // no sub-directories, junctions, symlinks or hard links (which could point
    // the elevated backend at files outside the directory).
    static bool stateDirectoryContentsAreSafe(const std::filesystem::path& stateDir, std::string& error)
    {
        std::error_code ec;
        for (std::filesystem::directory_iterator it(stateDir, ec), end; !ec && it != end; it.increment(ec)) {
            ScopedHandle h;
            h.h = CreateFileW(it->path().c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            BY_HANDLE_FILE_INFORMATION info{};
            PSID owner = nullptr;
            ScopedLocal ownerSd;
            // A file owned by a non-admin keeps implicit WRITE_DAC for that
            // user, who could tamper with it later: only admin/SYSTEM-owned
            // entries are accepted.
            if (h.h == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(h.h, &info) ||
                (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
                info.nNumberOfLinks > 1 ||
                GetSecurityInfo(h.h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr,
                    nullptr, reinterpret_cast<PSECURITY_DESCRIPTOR*>(&ownerSd.p)) != ERROR_SUCCESS ||
                !isTrustedOwner(owner)) {
                error = "state directory contains an unexpected entry (" +
                    wstringToString(it->path().filename().wstring()) + "); remove it";
                return false;
            }
        }
        if (ec) {
            error = "cannot list the state directory";
            return false;
        }
        return true;
    }

    // Returns %ProgramData%\MyEDR\state, created with a secure descriptor or
    // verified and locked down. Empty path on any failure (fail closed).
    // If logsDirOut is given, %ProgramData%\MyEDR\logs is secured the same
    // way (while MyEDR is still held) and returned there; it stays empty if
    // the logs folder cannot be verified (then no file logging).
    static std::filesystem::path secureStateDirectory(std::string& error,
        std::filesystem::path* logsDirOut = nullptr)
    {
        PWSTR programData = nullptr;
        if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &programData))) {
            error = "cannot resolve ProgramData folder";
            return {};
        }
        const std::filesystem::path root(programData);
        CoTaskMemFree(programData);

        const std::filesystem::path edrDir = root / L"MyEDR";
        const std::filesystem::path stateDir = edrDir / L"state";

        ScopedLocal sd;
        if (!buildStateDirSecurityDescriptor(sd)) {
            error = "cannot build the state directory security descriptor";
            return {};
        }
        SECURITY_ATTRIBUTES sa{ sizeof(SECURITY_ATTRIBUTES), sd.p, FALSE };

        // MyEDR: create it secured if missing; if it exists it must be a plain,
        // Administrators/SYSTEM-owned directory, and it is re-secured through
        // the verified handle (non-admins must not be able to plant entries
        // such as a "logs" junction). The handle is held so it cannot be
        // swapped meanwhile.
        if (!CreateDirectoryW(edrDir.c_str(), &sa) && GetLastError() != ERROR_ALREADY_EXISTS) {
            error = "cannot create " + wstringToString(edrDir.wstring());
            return {};
        }
        ScopedHandle edrHandle;
        if (!openTrustedDirectory(edrDir, sd.p, edrHandle, error)) return {};

        // Sub-folders: created atomically with the secure descriptor; if one
        // already exists it is verified, locked down through the same handle,
        // and its entries checked (regular, single-link, admin/SYSTEM-owned).
        auto secureSubdirectory = [&](const std::filesystem::path& dir, std::string& err) -> bool {
            if (!CreateDirectoryW(dir.c_str(), &sa) && GetLastError() != ERROR_ALREADY_EXISTS) {
                err = "cannot create " + wstringToString(dir.wstring());
                return false;
            }
            ScopedHandle handle;
            return openTrustedDirectory(dir, sd.p, handle, err) &&
                stateDirectoryContentsAreSafe(dir, err);
        };

        if (logsDirOut) {
            logsDirOut->clear();
            const std::filesystem::path logsDir = edrDir / L"logs";
            std::string logsError;
            if (secureSubdirectory(logsDir, logsError)) {
                *logsDirOut = logsDir;
            }
            else {
                error = "logs: " + logsError;   // reported, but state may still be usable
            }
        }

        std::string stateError;
        if (!secureSubdirectory(stateDir, stateError)) {
            error = error.empty() ? stateError : error + "; state: " + stateError;
            return {};
        }
        return stateDir;
    }

    static std::wstring toLowerW(std::wstring s)
    {
        std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
        return s;
    }

    // Simple snapshot name: 1-100 chars of [A-Za-z0-9._-], not starting with
    // '.', no path separators, drive letters or alternate data streams.
    static bool isSimpleFileName(const std::wstring& name)
    {
        if (name.empty() || name.size() > 100 || name[0] == L'.') return false;
        for (wchar_t c : name) {
            const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                (c >= L'0' && c <= L'9') || c == L'_' || c == L'-' || c == L'.';
            if (!ok) return false;
        }
        return name.find(L"..") == std::wstring::npos;
    }

    // Resolves a caller-supplied path against the secured state directory.
    //  - wantDirectory == false (save/load): accepts a simple snapshot name,
    //    or an absolute path whose parent is exactly the state directory.
    //    No sub-directories.
    //  - wantDirectory == true (backups): accepts only "." or the state
    //    directory itself.
    // Nothing is followed or canonicalized through the filesystem: the
    // decision is made on the text, against a directory already verified to
    // contain no links.
    static bool resolveStatePath(const std::string& input, bool wantDirectory,
        std::string& outPath, std::string& error)
    {
        const std::filesystem::path base = secureStateDirectory(error);
        if (base.empty()) return false;

        const std::filesystem::path requested =
            std::filesystem::path(stringToWstring(input)).lexically_normal();
        const std::wstring baseKey = toLowerW(base.lexically_normal().wstring());
        const std::string rejection = "path must be a simple name inside " + wstringToString(base.wstring());

        if (wantDirectory) {
            const std::wstring reqKey = toLowerW(requested.wstring());
            std::wstring trimmed = reqKey;
            while (trimmed.size() > 1 && (trimmed.back() == L'\\' || trimmed.back() == L'/')) trimmed.pop_back();
            if (reqKey == L"." || reqKey == L".\\" || trimmed == baseKey) {
                outPath = wstringToString(base.wstring());
                return true;
            }
            error = "backup path must be " + wstringToString(base.wstring());
            return false;
        }

        const std::wstring name = requested.filename().wstring();
        if (!isSimpleFileName(name)) {
            error = rejection;
            return false;
        }
        if (requested.has_parent_path() &&
            toLowerW(requested.parent_path().wstring()) != baseKey) {
            error = rejection;
            return false;
        }

        outPath = wstringToString((base / name).wstring());
        return true;
    }
    // ==============================================================
    // health
    // ==============================================================
    std::string handleHealth()
    {
        CorrelationEngine::Stats st = m_engine->getStats();

        json data;
        data["status"] = "ok";
        data["eventsProcessed"] = st.totalEventsProcessed;
        data["alertsGenerated"] = st.totalAlertsGenerated;
        data["activeProcesses"] = st.activeProcesses;
        data["pendingEvents"] = st.pendingEvents;

        return okEnvelope(data);
    }


    // ==============================================================
    // get_recent_alerts
    // ==============================================================
    std::string handleGetRecentAlerts(const json& request)
    {

        int count = 50;
        if (request.contains("count") && request["count"].is_number_integer()) {
            count = request["count"].get<int>();
        }
        if (count < 1)    count = 1;
        if (count > 5000) count = 5000;
        //std::cout << "[IPC] m_recentAlerts size: " << m_recentAlerts.size() << std::endl;//temporary log to check if alerts are being added to m_recentAlerts
        // ========== UTILISER LES ALERTES FUSIONNÉES ==========
        std::vector<FusionAlert> snapshot;
        {
            std::lock_guard<std::mutex> lock(m_alertsMutex);
            snapshot.assign(m_recentAlerts.begin(), m_recentAlerts.end());  // deque → vector
        }

        // Trier par timestamp décroissant
        std::sort(snapshot.begin(), snapshot.end(),
            [](const FusionAlert& a, const FusionAlert& b) {
                return a.timestamp > b.timestamp;
            });

        if (static_cast<int>(snapshot.size()) > count) {
            snapshot.resize(static_cast<size_t>(count));
        }

        json arr = json::array();
        for (const auto& alert : snapshot) {
            arr.push_back(fusionAlertToJson(alert));
        }
        return okEnvelope(arr);
    }
    // Stopping the EDR disables protection, so only an elevated administrator
    // or the UI process that launched this backend may do it. Identity comes
    // from the kernel (pipe client PID, impersonated token), not the request.
    std::string handleShutdown(const PipeClientInfo& client)
    {
        if (!client.elevatedAdmin && !client.isLauncher) {   // also enforced in handle()
            return errEnvelope("shutdown denied: requires an elevated administrator or the launching UI");
        }
        std::cout << "[IPC] Shutdown demandé par PID " << client.pid
                  << (client.elevatedAdmin ? " (admin)" : " (launching UI)") << std::endl;

        if (m_running) {
            m_running->store(false);
        }

        json data;
        data["message"] = "shutdown initiated";

        return okEnvelope(data);
    }
    static json fusionAlertToJson(const FusionAlert& a)
    {

        json j;
        j["id"] = a.id;
        j["ruleId"] = a.rule_id;
        j["ruleName"] = a.rule_name;
        j["description"] = a.description;
        j["severity"] = mapSeverity(a.severity);
        j["mitreTactic"] = a.mitre_tactic;
        j["mitreTechnique"] = a.mitre_technique;
        j["finalScore"] = a.final_score;
        j["ruleScore"] = a.rule_score;
        j["patternScore"] = a.pattern_score;
        j["mlScore"] = a.ml_score;
        j["timestamp"] = timestampToIso8601(a.timestamp);
        j["processGuid"] = a.process_guid;
        j["processName"] = "";
        for (const auto& ev : a.evidence) {
            if (!ev.process_name_str.empty()) {
                j["processName"] = ev.process_name_str;
                break;
            }
        }
        j["sources"] = a.sources;
        j["metrics"] = a.metrics;
        return j;
    }

    std::string handleGetRecentResponses(const json& request)
    {
        if (m_responseEngine == nullptr) {
            return okEnvelope(json::array());
        }

        size_t count = 50;
        if (request.contains("count") && request["count"].is_number_integer()) {
            const int requested = request["count"].get<int>();
            if (requested > 0) {
                count = static_cast<size_t>(requested);
            }
        }
        count = std::min<size_t>(count, 5000);

        json arr = json::array();
        const auto responses = m_responseEngine->getRecentActions(count);
        for (const auto& action : responses) {
            arr.push_back(responseActionToJson(action));
        }
        return okEnvelope(arr);
    }

    static json responseActionToJson(const ResponseAction& action)
    {
        json j;
        j["id"] = action.id;
        j["alertId"] = action.alert_id;
        j["triggerGuid"] = action.trigger_guid;
        j["selectedRootGuid"] = action.selected_root_guid;
        j["targetGuids"] = action.target_guids;
        j["targetPids"] = action.target_pids;
        j["strategy"] = action.strategy;
        j["message"] = action.message;
        j["finalScore"] = action.final_score;
        j["killChainProgression"] = action.kill_chain_progression;
        j["timestamp"] = timestampToIso8601(action.timestamp);
        j["dryRun"] = action.dry_run;
        j["success"] = action.success;
        return j;
    }
    // ==============================================================
//  PERSISTENCE
// ==============================================================

    std::string handleSaveState(const json& request)
    {
        if (!request.contains("filepath") || !request["filepath"].is_string())
            return errEnvelope("missing 'filepath' (string) for save_state");

        const std::string requested = request["filepath"].get<std::string>();
        if (requested.empty())
            return errEnvelope("'filepath' must not be empty");

        std::string filepath, pathError;
        if (!resolveStatePath(requested, false, filepath, pathError))
            return errEnvelope("save_state rejected: " + pathError);
        std::cout << "[IPC] save_state: filepath=" << filepath << std::endl;

        // Only sub-folders inside the locked-down state directory can be created.
        std::filesystem::create_directories(std::filesystem::path(stringToWstring(filepath)).parent_path());

        const bool ok = m_engine->saveState(filepath);
        std::cout << "[IPC] save_state: result=" << (ok ? "OK" : "FAIL") << std::endl;

        if (!ok)
            return errEnvelope("CorrelationEngine::saveState returned false");

        json data;
        data["filepath"] = filepath;
        data["graph_file"] = filepath + ".graph.bin";
        data["meta_file"] = filepath + ".meta.json";
        return okEnvelope(data);
    }

    std::string handleLoadState(const json& request)
    {
        if (!request.contains("filepath") || !request["filepath"].is_string())
            return errEnvelope("missing 'filepath' (string) for load_state");

        const std::string requested = request["filepath"].get<std::string>();
        if (requested.empty())
            return errEnvelope("'filepath' must not be empty");

        std::string filepath, pathError;
        if (!resolveStatePath(requested, false, filepath, pathError))
            return errEnvelope("load_state rejected: " + pathError);

        const bool ok = m_engine->loadState(filepath);
        if (!ok)
            return errEnvelope("CorrelationEngine::loadState returned false (file missing or corrupted?)");

        json data;
        data["filepath"] = filepath;
        return okEnvelope(data);
    }

    std::string handleIncrementalBackup(const json& request)
    {
        if (!request.contains("backup_path") || !request["backup_path"].is_string())
            return errEnvelope("missing 'backup_path' (string) for incremental_backup");
        if (!request.contains("since_timestamp") || !request["since_timestamp"].is_number_unsigned())
            return errEnvelope("missing 'since_timestamp' (uint64) for incremental_backup");

        const std::string requested = request["backup_path"].get<std::string>();
        const uint64_t    sinceTs = request["since_timestamp"].get<uint64_t>();
        if (requested.empty())
            return errEnvelope("'backup_path' must not be empty");

        std::string backupPath, pathError;
        if (!resolveStatePath(requested, true, backupPath, pathError))
            return errEnvelope("incremental_backup rejected: " + pathError);

        try {
            PersistentStore store;
            store.incrementalBackup(
                sinceTs,
                backupPath,
                m_engine->getGraphStore(),
                m_engine->getNodeIndex());
        }
        catch (const std::exception& e) {
            return errEnvelope(std::string("incrementalBackup failed: ") + e.what());
        }

        json data;
        data["backup_path"] = backupPath;
        data["since_timestamp"] = sinceTs;
        return okEnvelope(data);
    }

    std::string handleRestoreFromBackup(const json& request)
    {
        if (!request.contains("backup_path") || !request["backup_path"].is_string())
            return errEnvelope("missing 'backup_path' (string) for restore_from_backup");
        if (!request.contains("timestamp") || !request["timestamp"].is_number_unsigned())
            return errEnvelope("missing 'timestamp' (uint64) for restore_from_backup");

        const std::string requested = request["backup_path"].get<std::string>();
        const uint64_t    ts = request["timestamp"].get<uint64_t>();
        if (requested.empty())
            return errEnvelope("'backup_path' must not be empty");

        std::string backupPath, pathError;
        if (!resolveStatePath(requested, true, backupPath, pathError))
            return errEnvelope("restore_from_backup rejected: " + pathError);

        try {
            PersistentStore store;
            store.restoreFromBackup(
                backupPath,
                ts,
                m_engine->getGraphStore(),
                m_engine->getNodeIndex());
        }
        catch (const std::exception& e) {
            return errEnvelope(std::string("restoreFromBackup failed: ") + e.what());
        }

        json data;
        data["backup_path"] = backupPath;
        data["timestamp"] = ts;
        return okEnvelope(data);
    }
    // ==============================================================
    // get_graph_snapshot
    // ==============================================================
    std::string handleGetGraphSnapshot()
    {
        const NodeIndex& idx = m_engine->getNodeIndex();
        const GraphStore& gs = m_engine->getGraphStore();

        static constexpr size_t MAX_NODES = 500;
        static constexpr size_t MAX_EDGES = 1000;

        std::vector<Node> allNodes = idx.getAllNodes();
        bool nodesTruncated = allNodes.size() > MAX_NODES;
        if (nodesTruncated) allNodes.resize(MAX_NODES);

        json nodesArr = json::array();
        for (const auto& n : allNodes) nodesArr.push_back(nodeToJson(n));

        std::vector<Edge> allEdges = gs.getAllEdges();
        bool edgesTruncated = allEdges.size() > MAX_EDGES;
        if (edgesTruncated) allEdges.resize(MAX_EDGES);

        json edgesArr = json::array();
        for (const auto& e : allEdges) edgesArr.push_back(edgeToJson(e));

        json data;
        data["nodes"] = nodesArr;
        data["edges"] = edgesArr;
        data["truncated"] = nodesTruncated || edgesTruncated;
        return okEnvelope(data);
    }
    // ==============================================================
    // get_graph_stats
    // ==============================================================
    std::string handleGetGraphStats()
    {
        const NodeIndex& idx = m_engine->getNodeIndex();
        const GraphStore& gs = m_engine->getGraphStore();
        CorrelationEngine::Stats est = m_engine->getStats();

     
        std::vector<FusionAlert> alerts;
        {
            std::lock_guard<std::mutex> lock(m_alertsMutex);
            alerts.assign(m_recentAlerts.begin(), m_recentAlerts.end());
        }

        /*std::vector<Node> procNodes = idx.findNodesByType(NodeType::PROCESS);
        std::vector<Node> netNodes = idx.findNodesByType(NodeType::NETWORK);
        std::vector<Node> fileNodes = idx.findNodesByType(NodeType::FILE);
        std::vector<Node> regNodes = idx.findNodesByType(NodeType::REGISTRY);*/
        int procCount = 0, netCount = 0, fileCount = 0, regCount = 0;
        int suspiciousProcesses = 0;
        std::vector<Node> procNodes, netNodes;
        procNodes.reserve(500);
        netNodes.reserve(200);

        std::vector<Node> allNodes = idx.getAllNodes();
        for (const auto& node : allNodes) {
            switch (node.type) {
            case NodeType::PROCESS:
                procCount++;
                procNodes.push_back(node);
                if (node.metrics.count("behavioral_score") &&
                    node.metrics.at("behavioral_score") >= 0.65)
                    suspiciousProcesses++;
                break;
            case NodeType::NETWORK:
                netCount++;
                netNodes.push_back(node);
                break;
            case NodeType::FILE:
                fileCount++;
                break;
            case NodeType::REGISTRY:
                regCount++;
                break;
            default: break;
            }
        }

        uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        uint64_t oneHourAgo = now - (60 * 60 * 1000);

        int alertsLastHour = 0;
        int unresolvedAlerts = 0;
        for (const auto& alert : alerts) {
            if (alert.timestamp >= oneHourAgo) {
                alertsLastHour++;
            }
            std::string sev = toUpper(alert.severity);
            if (sev == "HIGH" || sev == "CRITICAL") {
                unresolvedAlerts++;
            }
        }

        

        std::set<uint16_t> uniquePorts;
        static const std::set<uint16_t> STANDARD_PORTS = { 80, 443, 53, 22, 21, 25, 110, 143, 3389, 8080, 8443 };
        for (const auto& node : netNodes) {
            size_t colonPos = node.name.find(':');
            if (colonPos != std::string::npos) {
                try {
                    uint16_t port = static_cast<uint16_t>(std::stoi(node.name.substr(colonPos + 1)));
                    if (STANDARD_PORTS.find(port) == STANDARD_PORTS.end()) {
                        uniquePorts.insert(port);
                    }
                }
                catch (...) {}
            }
        }
        int unusualPorts = static_cast<int>(uniquePorts.size());
        int secScore = calculateSecurityScore(alerts);
        if (!alerts.empty()) {
            uint64_t latestAlertTs = 0;
            for (const auto& alert : alerts) {
                if (alert.timestamp > latestAlertTs)
                    latestAlertTs = alert.timestamp;
            }
            uint64_t ageMs = now - latestAlertTs;
            if (ageMs > 40000) {  // 40 secondes sans alerte
                int decaySteps = static_cast<int>(ageMs / 40000);
                secScore = std::max(0, secScore - (decaySteps * 5));
            }
        }
        else {
           
            secScore = std::max(0, secScore - 5);
        }
        std::string secStatus = getSecurityStatus(secScore);

        // 🔧 FIX : compter correctement par sévérité dans m_recentAlerts.
        int criticalCount = 0;     // strictement CRITICAL
        int highCount = 0;     // strictement HIGH
        for (size_t i = 0; i < alerts.size(); i++) {
            std::string sev = toUpper(alerts[i].severity);
            if (sev == "CRITICAL") {
                criticalCount++;
            }
            else if (sev == "HIGH") {
                highCount++;
            }
        }

        // "Blocked" must mean a real, successful, non-dry-run response action.
        // Alerts alone are detections, not blocks (dry-run is the default).
        int threatsBlocked = 0;
        if (m_responseEngine != nullptr) {
            const uint64_t oneDayAgo = (now > 24ULL * 3600ULL * 1000ULL) ? now - 24ULL * 3600ULL * 1000ULL : 0;
            for (const auto& action : m_responseEngine->getRecentActions(500)) {
                if (action.success && !action.dry_run && action.timestamp >= oneDayAgo) {
                    threatsBlocked++;
                }
            }
        }

        json data;
        data["totalNodes"] = static_cast<int>(idx.getNodeCount());
        data["totalEdges"] = static_cast<int>(gs.getTotalEdgeCount());
        data["processNodes"] = procCount;
        data["networkNodes"] = netCount;
        data["fileNodes"] = fileCount;
        data["registryNodes"] = regCount;
        data["eventsProcessed"] = static_cast<int>(est.totalEventsProcessed);

        //  alertsGenerated = nombre d'alertes RÉELLEMENT présentes
        //    dans m_recentAlerts (= ce que la UI affiche en bas).
        //    Avant : utilisait est.totalAlertsGenerated qui n'est jamais
        //    incrémenté (compteur du CorrelationEngine, mais nos alertes
        //    viennent du FusionEngine).
        data["alertsGenerated"] = static_cast<int>(alerts.size());

        data["securityScore"] = secScore;
        data["securityStatus"] = secStatus;
        data["threatsBlockedToday"] = threatsBlocked;
        data["lastUpdated"] = nowIso8601();

        // 🔧 FIX : activeAlerts = total des alertes actuelles, pas
        //    seulement les "menaces" (sinon doublon avec criticalThreats).
        data["activeAlerts"] = static_cast<int>(alerts.size());

        // 🔧 FIX : criticalThreats = STRICTEMENT critical + high.
        //    Avant : c'était threatsBlocked qui inclut aussi MEDIUM,
        //    ce qui ne correspond pas au sens de "menace critique".
        data["criticalThreats"] = criticalCount + highCount;

        data["unresolvedAlerts"] = unresolvedAlerts;
        data["suspiciousProcesses"] = suspiciousProcesses;
        data["unusualPorts"] = unusualPorts;
        data["alertsLastHour"] = alertsLastHour;
        std::string response = okEnvelope(data);
      //  std::cout << "[IPC] Sending: " << response.substr(0, 200) << "..." << std::endl;
        return response;
    }

    // ==============================================================
    // get_recent_events
    // ==============================================================
    std::string handleGetRecentEvents(const json& request)
    {
        int count = 200;
        if (request.contains("count") && request["count"].is_number_integer()) {
            count = request["count"].get<int>();
        }
        if (count < 1)    count = 1;
        if (count > 5000) count = 5000;

        std::deque<std::shared_ptr<const SecurityEvent>> snapshot;
        {
            std::lock_guard<std::mutex> lock(m_eventsMutex);
            snapshot = m_recentEvents;
        }

        json arr = json::array();
        int take = count;
        if (take > static_cast<int>(snapshot.size())) {
            take = static_cast<int>(snapshot.size());
        }
        for (int i = 0; i < take; i++) {
            size_t pos = snapshot.size() - 1 - static_cast<size_t>(i);
            arr.push_back(eventToJson(*snapshot[pos]));  
        }
        return okEnvelope(arr);
    }

    // ==============================================================
    // get_process_tree
    // ==============================================================
    std::string handleGetProcessTree(const json& request)
    {
        std::string rootGuid;
        if (request.contains("root_guid") && request["root_guid"].is_string()) {
            rootGuid = request["root_guid"].get<std::string>();
        }
        if (rootGuid.empty()) {
            return errEnvelope("missing root_guid");
        }

        int maxDepth = 10;
        if (request.contains("max_depth") && request["max_depth"].is_number_integer()) {
            maxDepth = request["max_depth"].get<int>();
        }
        if (maxDepth < 1)  maxDepth = 1;
        if (maxDepth > 50) maxDepth = 50;

        std::unordered_set<std::string> visited;
        size_t emitted = 0;
        json tree = buildProcessTreeJson(rootGuid, maxDepth, 0, visited, emitted);
        return okEnvelope(tree);
    }

    // ==============================================================
    // Serialisation JSON  (camelCase = C# models)
    // ==============================================================

    static json alertToJson(const Alert& a)
    {
        json j;
        j["id"] = a.id;
        j["ruleName"] = a.rule_name;
        j["description"] = a.description;
        j["severity"] = mapSeverity(a.severity);
        j["mitreTactic"] = a.mitre_tactic;
        j["mitreTechnique"] = a.mitre_technique;
        j["score"] = a.score;
        j["timestamp"] = timestampToIso8601(a.timestamp);
        j["processGuid"] = a.process_guid;
        j["tags"] = a.tags;
        return j;
    }

    static json nodeToJson(const Node& n)
    {
        std::string typeStr;
        switch (n.type) {
        case NodeType::PROCESS:  typeStr = "Process";  break;
        case NodeType::NETWORK:  typeStr = "Network";  break;
        case NodeType::FILE:     typeStr = "File";     break;
        case NodeType::REGISTRY: typeStr = "Registry"; break;
        default:                 typeStr = "Unknown";  break;
        }

        json j;
        j["id"] = n.id;
        j["type"] = typeStr;
        j["name"] = n.name;
        auto pidIt = n.metrics.find("pid");
        j["pid"] = (pidIt != n.metrics.end()) ? static_cast<int>(pidIt->second) : 0;
        j["process_guid"] = n.process_guid;
        j["metrics"] = n.metrics;
        j["firstSeen"] = timestampToIso8601(n.firstSeen);
        j["lastSeen"] = timestampToIso8601(n.lastSeen);
        if (!n.tags.empty()) {
            j["tags"] = n.tags;
        }
        return j;
    }

    static json edgeToJson(const Edge& e)
    {
        json j;
        j["from"] = e.from;
        j["to"] = e.to;
        j["action"] = e.action;
        j["timestamp"] = timestampToIso8601(e.timestamp);
        j["confidence"] = e.confidence;
        return j;
    }

    static std::string eventTypeToString(EventType type) {
        switch (type) {
        case EventType::ProcessCreate: return "ProcessCreate";
        case EventType::ProcessTerminate: return "ProcessTerminate";
        case EventType::ProcessAccess: return "ProcessAccess";
        case EventType::ModuleLoad: return "ModuleLoad";
        case EventType::NetworkConnect: return "NetworkConnect";
        case EventType::NetworkTraffic: return "NetworkTraffic";
        case EventType::FileCreate: return "FileCreate";
        case EventType::FileRead: return "FileRead";
        case EventType::FileWrite: return "FileWrite";
        case EventType::FileDelete: return "FileDelete";
        case EventType::RegistryCreate: return "RegistryCreate";
        case EventType::RegistrySetValue: return "RegistrySetValue";
        case EventType::RegistryDelete: return "RegistryDelete";
        case EventType::RegistryRename: return "RegistryRename";

        case EventType::PrivilegeChange: return "PrivilegeChange";
        case EventType::GenericObjectOperation: return "GenericObjectOperation";
        default: return "Unknown";
        }
    }

    static std::string eventSourceToString(EventSource source) {
        switch (source) {
        case EventSource::SYSMON: return "SYSMON";
        case EventSource::ETW: return "KERNEL";
        case EventSource::WMI: return "WMI";
        default: return "UNKNOWN";
        }
    }
    static json eventToJson(const SecurityEvent& ev)
    {
        json j;
        j["source"] = eventSourceToString(ev.source);
        j["type"] = eventTypeToString(ev.type);
        j["timestampMs"] = ev.timestamp_ms;
        j["pid"] = ev.pid;
        j["ppid"] = ev.ppid;
        j["processGuid"] = ev.process_guid_str;
        j["parentGuid"] = ev.parent_guid_str;
        j["processName"] = ev.process_name_str;
        j["parentProcessName"] = ev.parent_process_name_str;
        j["commandLine"] = ev.command_line_str;
        j["imagePath"] = ev.image_path_str;
        j["user"] = wstringToString(ev.user);
        j["machineName"] = wstringToString(ev.machine_name);
        j["srcIp"] = ev.src_ip;
        j["dstIp"] = ev.dst_ip;
        j["dstPort"] = ev.dst_port;
        j["details"] = ev.details_str;
        j["attributes"] = ev.attributes;
        return j;
    }

    // ==============================================================
    // Arbre de processus (recursif)
    // ==============================================================

    // Hard cap on nodes in one response: the graph may contain cycles or very
    // wide fan-out, and each node is visited at most once.
    static constexpr size_t MAX_TREE_NODES = 5000;

    json buildProcessTreeJson(
        const std::string& guid,
        int maxDepth,
        int currentDepth,
        std::unordered_set<std::string>& visited,
        size_t& emitted)
    {
        json tree;

        if (currentDepth > maxDepth || guid.empty() || emitted >= MAX_TREE_NODES) {
            return tree;
        }
        if (!visited.insert(guid).second) {
            return tree;   // already in this tree: cycle or shared descendant
        }
        ++emitted;

        const NodeIndex& idx = m_engine->getNodeIndex();
        auto nodeOpt = idx.getNode(guid);  // v13 — single lookup

        std::string processName = nodeOpt.has_value() ? nodeOpt->name : "unknown";
        int pidValue = 0;
        std::vector<std::string> tags;

        if (nodeOpt.has_value()) {
            auto pidIt = nodeOpt->metrics.find("pid");
            if (pidIt != nodeOpt->metrics.end())
                pidValue = static_cast<int>(pidIt->second);
            tags = idx.getTags(guid);
        }

        std::vector<Edge> edges = m_engine->getGraphStore().getEdgesFrom(guid);
        json children = json::array();

        for (size_t i = 0; i < edges.size(); i++) {
            // Linker emits "CREATES_PROCESS" for parent→child process edges.
            if (edges[i].action == "CREATES_PROCESS" && edges[i].to != guid) {
                json childTree = buildProcessTreeJson(
                    edges[i].to, maxDepth, currentDepth + 1, visited, emitted);
                if (!childTree.is_null() && !childTree.empty()) {
                    children.push_back(childTree);
                }
            }
        }
        tree["processGuid"] = guid;
        tree["processName"] = processName;
        tree["pid"] = pidValue;

        tree["depth"] = currentDepth;
        tree["children"] = children;

        if (!tags.empty()) {
            tree["tags"] = tags;
        }

        if (currentDepth > 0) {
            std::vector<Edge> parentEdges =
                m_engine->getGraphStore().getEdgesTo(guid);
            for (size_t i = 0; i < parentEdges.size(); i++) {
                if (parentEdges[i].action == "CREATES_PROCESS") {
                    tree["parentGuid"] = parentEdges[i].from;
                    break;
                }
            }
        }

        return tree;
    }

    // ==============================================================
    // Helpers
    // ==============================================================

    static int calculateSecurityScore(const std::vector<Alert>& alerts)
    {
        int score = 0;
        for (size_t i = 0; i < alerts.size(); i++) {
            std::string sev = toUpper(alerts[i].severity);
            if (sev == "CRITICAL")      score += 15;
            else if (sev == "HIGH")     score += 8;
            else if (sev == "MEDIUM")   score += 3;
            else if (sev == "LOW")      score += 1;
        }
        if (score > 100) score = 100;
        return score;
    }

    // 🔧 Surcharge pour FusionAlert (utilisée par handleGetGraphStats).
    static int calculateSecurityScore(const std::vector<FusionAlert>& alerts)
    {
        int score = 0;
        for (size_t i = 0; i < alerts.size(); i++) {
            std::string sev = toUpper(alerts[i].severity);
            if (sev == "CRITICAL")      score += 15;
            else if (sev == "HIGH")     score += 8;
            else if (sev == "MEDIUM")   score += 3;
            else if (sev == "LOW")      score += 1;
        }
        if (score > 100) score = 100;
        return score;
    }

    static std::string getSecurityStatus(int score)
    {
        if (score >= 80) return "Critical";
        if (score >= 50) return "High";
        if (score >= 20) return "Medium";
        return "Low";
    }

    static std::string mapSeverity(const std::string& severity)
    {
        std::string upper = toUpper(severity);
        if (upper == "CRITICAL") return "Critical";
        if (upper == "HIGH")     return "High";
        if (upper == "MEDIUM")   return "Medium";
        if (upper == "LOW")      return "Low";
        return severity;
    }

    static std::string toUpper(const std::string& s)
    {
        std::string result = s;
        for (size_t i = 0; i < result.size(); i++) {
            if (result[i] >= 'a' && result[i] <= 'z') {
                result[i] = static_cast<char>(result[i] - 'a' + 'A');
            }
        }
        return result;
    }

    static std::string timestampToIso8601(uint64_t epochMs)
    {
        if (epochMs == 0) return "";

        time_t seconds = static_cast<time_t>(epochMs / 1000);
        int millis = static_cast<int>(epochMs % 1000);

        struct tm tm_buf;
        memset(&tm_buf, 0, sizeof(tm_buf));
        gmtime_s(&tm_buf, &seconds);

        char buf[64];
        strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm_buf);

        char result[80];
        _snprintf_s(result, sizeof(result), _TRUNCATE,
            "%s.%03dZ", buf, millis);
        return std::string(result);
    }

    static std::string nowIso8601()
    {
        auto now = std::chrono::system_clock::now();
        uint64_t ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()).count());
        return timestampToIso8601(ms);
    }

    static std::string okEnvelope(const json& data)
    {
        json envelope;
        envelope["ok"] = true;
        envelope["data"] = data;
        // Replace invalid UTF-8 instead of throwing: one bad string from a
        // sensor must not make a whole response fail.
        return envelope.dump(-1, ' ', false, json::error_handler_t::replace);
    }

    static std::string errEnvelope(const std::string& error)
    {
        json envelope;
        envelope["ok"] = false;
        envelope["error"] = error;
        return envelope.dump(-1, ' ', false, json::error_handler_t::replace);
    }
};
