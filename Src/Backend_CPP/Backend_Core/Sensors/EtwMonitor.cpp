#include "EtwMonitor.h"
#include <iostream>
#include <chrono>
#include <mutex>
#include "EventBus.h"
#include <ws2tcpip.h>
#include <comdef.h>
#include <cguid.h>
#include "StringUtils.h"
#include <algorithm>
#include <cwctype>
#pragma comment(lib, "Ws2_32.lib")

using namespace krabs;


std::mutex g_consoleMutex;

namespace {
    void SafeLog(const std::string& msg) {
        std::lock_guard<std::mutex> lock(g_consoleMutex);
        std::cout << msg << std::endl;
    }
    uint64_t GetEtwTimestampInMs(const LARGE_INTEGER& timestamp) {
        const uint64_t EPOCH_DIFFERENCE = 116444736000000000ULL;
        uint64_t intervals = timestamp.QuadPart;

        if (intervals < EPOCH_DIFFERENCE) return 0;

        return (intervals - EPOCH_DIFFERENCE) / 10000;
    }

    uint64_t GetEtwTimestampInMs(const FILETIME& ft) {
        LARGE_INTEGER li;
        li.HighPart = ft.dwHighDateTime;
        li.LowPart = ft.dwLowDateTime;
        return GetEtwTimestampInMs(li);
    }
    
    static uint64_t GetCurrentTimestampMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();
    }
    static int countObfuscationIndicators(const std::wstring& cmd) {
        int score = 0;
        if (cmd.find(L"-enc") != std::wstring::npos ||
            cmd.find(L"-enco") != std::wstring::npos) score += 3;
        if (cmd.find(L"^") != std::wstring::npos) score += 1;
        if (cmd.find(L"`") != std::wstring::npos) score += 1;
        if (cmd.find(L"char(") != std::wstring::npos) score += 2;
        if (cmd.find(L"iex") != std::wstring::npos ||
            cmd.find(L"invoke-expression") != std::wstring::npos) score += 2;
        if (cmd.find(L"bxor") != std::wstring::npos) score += 2;
        if (cmd.find(L"frombase64string") != std::wstring::npos) score += 2;
        return score;
    }
}
template<typename T>
bool TryParseField(krabs::parser& parser, const wchar_t* name, T& out)
{
    try {
        out = parser.parse<T>(name);
        return true;
    }
    catch (...) {
        return false;
    }
}
std::wstring GuidToString(const GUID& guid) {
    wchar_t guidStr[40] = { 0 };
    StringFromGUID2(guid, guidStr, 40);
    return std::wstring(guidStr);
}
bool TryParseGuidField(krabs::parser& parser, const wchar_t* name, std::wstring& out)
{
    GUID guid{};
    if (!TryParseField(parser, name, guid)) {
        return false;
    }

    out = GuidToString(guid);
    return true;
}

std::wstring BaseNameFromWidePath(const std::wstring& path)
{
    if (path.empty()) {
        return L"";
    }

    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return path;
    }

    return path.substr(slash + 1);
}
static bool IsTrustedSystemSource(const SecurityEvent& ev) {
    std::string name = ev.process_name_str;
    std::string path = wstringToString(ev.image_path);

    // unsigned char: ::tolower on a negative char (UTF-8 byte >= 0x80) is undefined
    auto lower = [](unsigned char c) { return static_cast<char>(std::tolower(c)); };
    std::transform(name.begin(), name.end(), name.begin(), lower);
    std::transform(path.begin(), path.end(), path.begin(), lower);

    struct { const char* name; const char* pathContains; } trusted[] = {
        { "csrss.exe",     "\\windows\\system32\\csrss.exe"    },
        { "werfault.exe",  "\\windows\\system32\\werfault.exe" },
        { "werfaultsecure.exe", "\\windows\\system32\\"        },
        { "taskhost.exe",  "\\windows\\system32\\"             },
        { "taskhostw.exe", "\\windows\\system32\\"             },
    };

    for (const auto& t : trusted) {
        if (name == t.name && path.find(t.pathContains) != std::string::npos)
            return true;
    }
    return false;
}
static bool HasDangerousAccessMask(const SecurityEvent& ev) {
    auto it = ev.attributes.find("granted_access");
    if (it == ev.attributes.end()) return true;  // inconnu = garder

    uint32_t mask = 0;
    try { mask = std::stoul(it->second, nullptr, 16); }
    catch (...) { return true; }

    constexpr uint32_t DANGEROUS =
        0x0001 |  // PROCESS_TERMINATE                — kill process
        0x0002 |  // PROCESS_CREATE_THREAD            — injection classique
        0x0008 |  // PROCESS_VM_OPERATION             — VirtualAllocEx
        0x0010 |  // PROCESS_VM_READ                  — Mimikatz
        0x0020 |  // PROCESS_VM_WRITE                 — écriture payload
        0x0040 |  // PROCESS_DUP_HANDLE               — token theft
        0x0080 | 
        0x0200 | 
        0x0800;   

    return (mask & DANGEROUS) != 0;
}
static bool IsProtectedTarget(const SecurityEvent& ev) {
    std::string t = ev.target_process_name_str;
    std::transform(t.begin(), t.end(), t.begin(), ::tolower);

    static const char* critical[] = {
        "lsass.exe", "winlogon.exe", "csrss.exe",
        "wininit.exe", "services.exe", "lsaiso.exe"
    };
    for (const char* c : critical)
        if (t.find(c) != std::string::npos) return true;

    return false;
}

static bool ShouldDropProcessAccess(const SecurityEvent& ev) {
    if (IsProtectedTarget(ev))      return false;  // Règle 1
    if (HasDangerousAccessMask(ev)) return false;  // Règle 2
    return IsTrustedSystemSource(ev);              // Règle 3
}

bool TryParseIPv4String(krabs::parser& parser, const wchar_t* field, std::string& out)
{
    uint32_t value = 0;
    if (!TryParseField(parser, field, value)) {
        return false;
    }

    char ipStr[INET_ADDRSTRLEN] = {};
    in_addr addr{};
    addr.s_addr = value;

    if (!inet_ntop(AF_INET, &addr, ipStr, sizeof(ipStr))) {
        return false;
    }

    out = ipStr;
    return true;
}
// Returns the key path relative to its hive root, lower-cased, without a
// leading backslash: "HKU\S-1-5-21-...\Console\x" -> "console\x".
// Handles Sysmon (HKLM\, HKCU\, HKU\<sid>\, HKCR\) and kernel
// (\REGISTRY\MACHINE\, \REGISTRY\USER\<sid>\) formats.
static std::wstring RegistryPathBelowHive(const std::wstring& keyPath)
{
    std::wstring p = keyPath;
    std::transform(p.begin(), p.end(), p.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });

    auto stripPrefix = [&p](const wchar_t* prefix) {
        const std::wstring pre(prefix);
        if (p.compare(0, pre.size(), pre) == 0) { p.erase(0, pre.size()); return true; }
        return false;
    };
    auto stripComponent = [&p]() {   // drops "<sid>\" (or "<sid>_classes\")
        const size_t slash = p.find(L'\\');
        p = (slash == std::wstring::npos) ? std::wstring() : p.substr(slash + 1);
    };

    if (stripPrefix(L"\\registry\\machine\\") || stripPrefix(L"hklm\\") ||
        stripPrefix(L"hkcu\\") || stripPrefix(L"hkcr\\")) {
        return p;
    }
    if (stripPrefix(L"\\registry\\user\\") || stripPrefix(L"hku\\")) {
        stripComponent();
        return p;
    }
    return p;   // unknown format: matched as-is (prefix rules then rarely apply)
}

// True if `path` equals `prefix` or starts with `prefix` followed by '\'.
static bool HasComponentPrefix(const std::wstring& path, const std::wstring& prefix)
{
    if (path.compare(0, prefix.size(), prefix) != 0) return false;
    return path.size() == prefix.size() || path[prefix.size()] == L'\\';
}

// Keys commonly abused for persistence or defense evasion: never filtered.
static bool IsSecuritySensitiveRegistryKey(const std::wstring& below)
{
    static const std::wstring sensitive[] = {
        L"\\run", L"\\runonce", L"\\runonceex", L"\\runservices", L"\\runservicesonce",
        L"\\services\\", L"\\winlogon", L"\\image file execution options",
        L"\\silentprocessexit", L"\\appinit_dlls", L"\\shell folders",
        L"\\explorer\\shellexecutehooks", L"\\shellserviceobjectdelayload",
        L"\\policies\\", L"\\lsa", L"\\safeboot", L"\\session manager",
        L"\\environment", L"\\scheduletaskcache", L"\\taskcache", L"\\inprocserver32",
        L"\\localserver32", L"\\windows defender", L"\\amsi",
    };
    const std::wstring padded = L"\\" + below + L"\\";
    for (const auto& s : sensitive) {
        const std::wstring needle = (s.back() == L'\\') ? s : s + L"\\";
        if (padded.find(needle) != std::wstring::npos) return true;
    }
    return false;
}

static bool IsNoisyRegistryKey(const std::wstring& keyPath)
{
    // Anchored at the hive root, compared on whole path components.
    static const std::wstring noisyPrefixes[] = {
        L"console",                                   // HKCU\Console (window settings)
        L"appevents\\schemes",
        L"software\\microsoft\\windows\\dwm",
        L"software\\microsoft\\windows\\shell\\bags",
        L"software\\microsoft\\windows\\shell\\bagmru",
        L"software\\microsoft\\windows\\shellnoroam\\bags",
        L"software\\microsoft\\windows\\shellnoroam\\bagmru",
        L"software\\microsoft\\windows\\shellnoroam\\muicache",
        L"software\\classes\\local settings\\muicache",
        L"software\\classes\\local settings\\software\\microsoft\\windows\\shell\\bags",
        L"software\\classes\\local settings\\software\\microsoft\\windows\\shell\\bagmru",
        L"software\\classes\\local settings\\software\\microsoft\\windows\\shell\\muicache",
        L"local settings\\muicache",                  // HKU\<sid>_Classes
        L"local settings\\software\\microsoft\\windows\\shell\\bags",
        L"local settings\\software\\microsoft\\windows\\shell\\bagmru",
        L"local settings\\software\\microsoft\\windows\\shell\\muicache",
        L"software\\microsoft\\windows\\currentversion\\explorer\\userassist",
        L"software\\microsoft\\windows\\currentversion\\explorer\\recentdocs",
        L"software\\microsoft\\windows\\currentversion\\explorer\\comdlg32\\opensavepidlmru",
        L"software\\microsoft\\windows\\currentversion\\explorer\\comdlg32\\lastvisitedpidlmru",
        L"software\\microsoft\\windows\\currentversion\\explorer\\sessioninfo",
        L"software\\microsoft\\windows nt\\currentversion\\perflib",
    };

    const std::wstring below = RegistryPathBelowHive(keyPath);
    if (below.empty() || IsSecuritySensitiveRegistryKey(below)) {
        return false;
    }
    for (const auto& prefix : noisyPrefixes) {
        if (HasComponentPrefix(below, prefix)) return true;
    }
    return false;
}

EtwMonitor::EtwMonitor() : m_eventBus(nullptr), m_eventCount(0), m_sysmonEnabled(false) {
    m_isRunning.store(false);
}



void EtwMonitor::ConnectToEventBus(EventBus* bus) {
    m_eventBus = bus;
    SafeLog("[ETW] Connecte a l'EventBus avec succes.");
}

bool EtwMonitor::Start() {
    if (m_isRunning.load()) return true;

    try {
      

     
        m_userTrace = std::make_unique<krabs::user_trace>(L"MyEDR_UserTrace");
       

     
        m_processProvider = std::make_unique<krabs::provider<>>(L"Microsoft-Windows-Kernel-Process");
        m_processProvider->any(0x10); // Événements de création/fin de processus
        m_processProvider->add_on_event_callback([this](const EVENT_RECORD& record, const krabs::trace_context& context) {
            try {
                OnProcessEvent(record, context);
            }
            catch (...) {}
            });
        m_userTrace->enable(*m_processProvider);
 

        // Provider Sysmon
   
        try {
            m_sysmonProvider = std::make_unique<krabs::provider<>>(L"Microsoft-Windows-Sysmon");
        

            m_sysmonProvider->add_on_event_callback([this](const EVENT_RECORD& r, const krabs::trace_context& c) {
                try {
                    OnSysmonEvent(r, c);
                }
                catch (...) {}
                });
         

     
            m_userTrace->enable(*m_sysmonProvider);
           

            m_sysmonEnabled = true;
       

        

        }
        catch (const std::exception& e) {
            std::cerr << "Error: " << e.what() << std::endl;
       
            m_sysmonEnabled = false;
        }

        // 2. TRACE KERNEL (Réseau)
        m_kernelTrace = std::make_unique<krabs::kernel_trace>(L"MyEDR_KernelTrace");
        m_networkProvider = std::make_unique<krabs::kernel::network_tcpip_provider>();
        m_networkProvider->add_on_event_callback([this](const EVENT_RECORD& record, const krabs::trace_context& context) {
            try {
                OnNetworkEvent(record, context);
            }
            catch (...) {}
            });
        m_kernelTrace->enable(*m_networkProvider);
        

        m_isRunning.store(true);
        m_lastEventTime = std::chrono::steady_clock::now();

        // Lancement des threads de capture
     
        m_userThread = std::thread([this]() {
         
            try {
                m_userTrace->start();
             
            }
            catch (const std::exception& e) {
                std::cerr << "Error: " << e.what() << std::endl;
      
            }
            });


        m_kernelThread = std::thread([this]() {
           
            try {
                m_kernelTrace->start();
               
            }
            catch (const std::exception& e) {
                std::cerr << "Error: " << e.what() << std::endl;
              
            }
            });

        // Thread de monitoring (Heartbeat)
        m_monitorThread = std::thread([this]() {
            while (m_isRunning.load()) {
                std::this_thread::sleep_for(std::chrono::seconds(4));
				cleanupDedupCache();//optimisation pour éviter que le cache de déduplication ne grossisse indéfiniment
                std::cout << "\n[ETW Heartbeat] Total signaux: " << m_eventCount.load()
                    << " | Sysmon actif: " << (m_sysmonEnabled ? "OUI" : "NON") << "\n";
            }
            });


        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
     
        return false;
    }
}

void EtwMonitor::Stop() {
    //   PROTECTION CONTRE LES DOUBLES APPELS
    if (m_stopped.exchange(true)) {
        return;
    }

    m_isRunning.store(false);

    if (m_userTrace) m_userTrace->stop();
    if (m_kernelTrace) m_kernelTrace->stop();

    if (m_userThread.joinable()) m_userThread.join();
    if (m_kernelThread.joinable()) m_kernelThread.join();
    if (m_monitorThread.joinable()) m_monitorThread.join();

    SafeLog("[ETW] Arret des traces effectue.");
}

//   AJOUTER AUSSI DANS LE DESTRUCTEUR
EtwMonitor::~EtwMonitor() {
    if (!m_stopped) {
        Stop();  // Appeler Stop() si pas déjà fait
    }
}

bool TryParseGuidMulti(krabs::parser& parser, std::wstring& out, std::initializer_list<const wchar_t*> fields)
{
    for (auto& f : fields)
    {
        if (TryParseGuidField(parser, f, out))
            return true;
    }
    return false;
}
std::string EtwMonitor::GenerateDedupKey(const SecurityEvent& ev) const {
    std::string guidStr = ev.process_guid_str;  // v11 — no conversion
    std::string target;

    switch (ev.type) {
    case EventType::NetworkConnect:
    case EventType::NetworkTraffic:
        target = ev.dst_ip + ":" + std::to_string(ev.dst_port);
        break;
    case EventType::FileCreate:
    case EventType::FileRead:
    case EventType::FileWrite:
    case EventType::FileDelete:
    case EventType::ModuleLoad:
        target = ev.details_str;                // v11
        break;
    case EventType::RegistryCreate:
    case EventType::RegistrySetValue:
    case EventType::RegistryDelete:
    case EventType::RegistryRename:
        target = ev.details_str;                // v11
        break;
    case EventType::ProcessAccess: {
        auto it = ev.attributes.find("granted_access");
        std::string mask = (it != ev.attributes.end()) ? it->second : "unknown";
        target = ev.target_process_guid_str + "|" + mask;
        break;
    }
    default:
        target = "";
        break;
    }

    return std::to_string(static_cast<int>(ev.type)) + "|" + guidStr + "|" + target;
}

bool EtwMonitor::isDuplicate(const std::string& key, uint64_t now) {
    auto it = m_dedupCache.find(key);
    if (it != m_dedupCache.end()) {
     
        if (now < it->second.expiresAt) {
            return true;
        }
    }
    return false;
}

void EtwMonitor::addToCache(const std::string& key, uint64_t now) {
    addToCache(key, now, EventType::ProcessCreate); // type par défaut (fenêtre 100ms)
}

void EtwMonitor::addToCache(const std::string& key, uint64_t now, EventType type) {
    if (m_dedupCache.size() >= MAX_DEDUP_ENTRIES) {
        for (auto it = m_dedupCache.begin(); it != m_dedupCache.end(); ) {
            if (it->second.expiresAt < now)
                it = m_dedupCache.erase(it);
            else
                ++it;
        }
        if (m_dedupCache.size() >= MAX_DEDUP_ENTRIES) {
            size_t toRemove = MAX_DEDUP_ENTRIES / 5;
            auto it = m_dedupCache.begin();
            while (toRemove-- && it != m_dedupCache.end())
                it = m_dedupCache.erase(it);
        }
    }

    uint64_t window = (type == EventType::ProcessAccess)
        ? DEDUP_WINDOW_PROCESS_ACCESS_MS
        : DEDUP_WINDOW_DEFAULT_MS;

    DedupEntry entry;
    entry.timestamp = now;
    entry.expiresAt = now + window;
    m_dedupCache[key] = entry;
}

void EtwMonitor::cleanupDedupCache() {
    std::lock_guard<std::mutex> lock(m_dedupMutex);
    uint64_t now = GetCurrentTimestampMs();

    for (auto it = m_dedupCache.begin(); it != m_dedupCache.end(); ) {
        if (it->second.expiresAt < now) {
            it = m_dedupCache.erase(it);
        }
        else {
            ++it;
        }
    }
}
void EtwMonitor::OnProcessEvent(const EVENT_RECORD& record, const krabs::trace_context& context) {
    m_eventCount++;
    m_lastEventTime = std::chrono::steady_clock::now();

   
   


    if (m_sysmonEnabled) {
     
        return;
    }

    krabs::schema schema(record, context.schema_locator);
    krabs::parser parser(schema);

    uint16_t id = schema.event_id();
    if (id == 1 || id == 2) {
        SecurityEvent ev;
        ev.source = EventSource::ETW;
        ev.type = (id == 1) ? EventType::ProcessCreate : EventType::ProcessTerminate;
        ev.timestamp_ms = GetEtwTimestampInMs(record.EventHeader.TimeStamp);
        ev.pid = record.EventHeader.ProcessId;

        try {
            if (id == 1) { // Creation
                ev.ppid = parser.parse<uint32_t>(L"ParentProcessID");
                ev.process_name = parser.parse<std::wstring>(L"ImageName");
                ev.process_name_str = wstringToString(ev.process_name);//v11
                ev.command_line = parser.parse<std::wstring>(L"CommandLine");
                ev.command_line_str = wstringToString(ev.command_line);//v11


            }
        }
        catch (...) { // Champs manquants
        }
        std::string dedupKey = GenerateDedupKey(ev);
        uint64_t now = ev.timestamp_ms;

        {
            std::lock_guard<std::mutex> lock(m_dedupMutex);

            if (isDuplicate(dedupKey, now)) {
                return;  // Ignorer le doublon
            }

            addToCache(dedupKey, now, ev.type);
        }
        if (m_eventBus) m_eventBus->PushEvent(ev);
    }
}

void EtwMonitor::OnNetworkEvent(const EVENT_RECORD& record, const krabs::trace_context& context)
{
    m_eventCount++;

    if (m_sysmonEnabled) {
        return;
    }

    krabs::schema schema(record, context.schema_locator);
    krabs::parser parser(schema);

    const uint16_t opcode = schema.event_opcode();

    if (opcode != 10 && opcode != 11) {
        return;
    }

    SecurityEvent ev;
    ev.source = EventSource::ETW;
    ev.timestamp_ms = GetEtwTimestampInMs(record.EventHeader.TimeStamp);//correction de time stamp

    static const GUID TcpIpGuid = { 0x2f07e2ee, 0x15db, 0x40f1, { 0x90, 0xef, 0x9d, 0x7b, 0xa2, 0x82, 0x2a, 0x51 } };
    static const GUID UdpIpGuid = { 0xbf3a50c5, 0xa9c9, 0x4988, { 0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x73 } };

    if (record.EventHeader.ProviderId == TcpIpGuid && opcode == 10) {
        ev.type = EventType::NetworkConnect;
        ev.details = L"TCP Connect";
        ev.attributes["network_action"] = "CONNECT";
    }
    else {
        ev.type = EventType::NetworkTraffic;
        if (record.EventHeader.ProviderId == UdpIpGuid) {
            ev.details = (opcode == 10) ? L"UDP Send" : L"UDP Receive";
            ev.attributes["network_action"] = (opcode == 10) ? "SEND" : "RECEIVE";
        }
        else {
            ev.details = (opcode == 10) ? L"TCP Send" : L"TCP Accept";
            ev.attributes["network_action"] = (opcode == 10) ? "SEND" : "ACCEPT";
        }
    }

    try {
        if (!TryParseField(parser, L"PID", ev.pid)) {
            ev.pid = record.EventHeader.ProcessId;
        }

        TryParseIPv4String(parser, L"saddr", ev.src_ip);
        TryParseIPv4String(parser, L"daddr", ev.dst_ip);

        uint16_t port = 0;
        if (TryParseField(parser, L"sport", port)) {
            ev.src_port = ntohs(port);
        }

        port = 0;
        if (TryParseField(parser, L"dport", port)) {
            ev.dst_port = ntohs(port);
        }
        std::string dedupKey = GenerateDedupKey(ev);
        uint64_t now = ev.timestamp_ms;

        {
            std::lock_guard<std::mutex> lock(m_dedupMutex);

            if (isDuplicate(dedupKey, now)) {
                return;  // Ignorer le doublon
            }

            addToCache(dedupKey, now, ev.type);
        }
        if (m_eventBus) {
            m_eventBus->PushEvent(ev);
        }
    }
    catch (...) {
        // Ignore les variantes non supportees
    }
}







void EtwMonitor::OnSysmonEvent(const EVENT_RECORD& record, const krabs::trace_context& context)
{
    m_eventCount++;
    static std::atomic<int> sysmonCount{ 0 };
    sysmonCount++;

    krabs::schema schema(record, context.schema_locator);
    const uint16_t id = schema.event_id();
    krabs::parser parser(schema);

    SecurityEvent ev;
    ev.source = EventSource::SYSMON;
    ev.timestamp_ms = GetEtwTimestampInMs(record.EventHeader.TimeStamp);

    try {
        switch (id) {
        case 1: // Process Create
        {
            ev.type = EventType::ProcessCreate;

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseField(parser, L"ParentProcessId", ev.ppid);
            TryParseField(parser, L"Image", ev.image_path);
            TryParseField(parser, L"CommandLine", ev.command_line);
            ev.command_line_str = wstringToString(ev.command_line);       // v11
            TryParseField(parser, L"User", ev.user);

            ev.process_name = BaseNameFromWidePath(ev.image_path);

            ev.process_name_str = wstringToString(ev.process_name);       // v11

            std::wstring hashes;
            if (TryParseField(parser, L"Hashes", hashes)) {
                ev.details = L"Hashes: " + hashes;
            }

            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid);//v11
            TryParseGuidField(parser, L"ParentProcessGuid", ev.parent_guid);
            ev.parent_guid_str = wstringToString(ev.parent_guid);//v11
            std::wstring integrityLevel;
            if (TryParseField(parser, L"IntegrityLevel", integrityLevel)) {
             
                ev.isElevated = (integrityLevel == L"High" || integrityLevel == L"System");
                ev.integrityLevel = integrityLevel;  // Stocker la valeur brute si besoin
            }
            else {
                ev.isElevated = false;
            }

         
      
            TryParseField(parser, L"SessionId", ev.sessionId);
            if (!ev.command_line.empty()) {
                int obsLevel = countObfuscationIndicators(ev.command_line);
                if (obsLevel > 0) {
                    ev.attributes["obfuscation_level"] = std::to_string(obsLevel);
                }
            }
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        case 3: // Network Connect
        {
            ev.type = EventType::NetworkConnect;

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseField(parser, L"Image", ev.image_path);
            ev.process_name = BaseNameFromWidePath(ev.image_path);
            ev.process_name_str = wstringToString(ev.process_name);
            std::wstring ip;
            if (TryParseField(parser, L"SourceIp", ip)) {
                ev.src_ip = wstringToString(ip);
            }
            if (TryParseField(parser, L"DestinationIp", ip)) {
                ev.dst_ip = wstringToString(ip);
            }

            TryParseField(parser, L"SourcePort", ev.src_port);
            TryParseField(parser, L"DestinationPort", ev.dst_port);
            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid);
            ev.details = L"Network connection";
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        case 5: // Process Terminate
        {
            ev.type = EventType::ProcessTerminate;

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseField(parser, L"Image", ev.image_path);
            ev.process_name = BaseNameFromWidePath(ev.image_path);
            ev.process_name_str = wstringToString(ev.process_name);
            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid);
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        case 7: // Module Load
        {
            ev.type = EventType::ModuleLoad;

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseField(parser, L"Image", ev.image_path);
            ev.process_name = BaseNameFromWidePath(ev.image_path);
            ev.process_name_str = wstringToString(ev.process_name);

            std::wstring modulePath;
            if (TryParseField(parser, L"ImageLoaded", modulePath)) {
                ev.process_guid_str = wstringToString(ev.process_guid);
                ev.details = modulePath;
                ev.details_str = wstringToString(ev.details);
                ev.attributes["module_path"] = wstringToString(modulePath);
            }

            bool signedState = false;
            if (TryParseField(parser, L"Signed", signedState)) { 
                ev.attributes["module_signed"] = signedState ? "true" : "false";
            }

            std::wstring signature;
            if (TryParseField(parser, L"Signature", signature)) {
                ev.attributes["module_signature"] = wstringToString(signature);
            }

            std::wstring hashes;
            if (TryParseField(parser, L"Hashes", hashes)) {
                ev.attributes["module_hashes"] = wstringToString(hashes);
            }

            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid); 
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        case 10: // Process Access
        {
            ev.type = EventType::ProcessAccess;

            TryParseField(parser, L"SourceProcessId", ev.pid);

            std::wstring sourceImage;
            if (TryParseField(parser, L"SourceImage", sourceImage)) {
                ev.image_path = sourceImage;
                ev.process_name = BaseNameFromWidePath(sourceImage);
                ev.process_name_str = wstringToString(ev.process_name);
            }

            TryParseGuidField(parser, L"SourceProcessGUID", ev.process_guid);
            if (ev.process_guid.empty()) {
                TryParseGuidField(parser, L"SourceProcessGuid", ev.process_guid);
            }
            ev.process_guid_str = wstringToString(ev.process_guid);

            TryParseField(parser, L"TargetProcessId", ev.target_pid);

            std::wstring targetImage;
            if (TryParseField(parser, L"TargetImage", targetImage)) {
                ev.target_process_name = BaseNameFromWidePath(targetImage);
                ev.target_process_name_str = wstringToString(ev.target_process_name);
                ev.attributes["target_image_path"] = wstringToString(targetImage);
            }

            TryParseGuidField(parser, L"TargetProcessGUID", ev.target_process_guid);
            if (ev.target_process_guid.empty()) {
                TryParseGuidField(parser, L"TargetProcessGuid", ev.target_process_guid);
            }
            ev.target_process_guid_str = wstringToString(ev.target_process_guid);

            uint32_t grantedAccess = 0;
            if (TryParseField(parser, L"GrantedAccess", grantedAccess)) {
                char hexBuffer[16];
                snprintf(hexBuffer, sizeof(hexBuffer), "0x%X", grantedAccess);
                ev.attributes["granted_access"] = hexBuffer;
            }

            std::wstring callTrace;
            if (TryParseField(parser, L"CallTrace", callTrace)) {
                ev.attributes["call_trace"] = wstringToString(callTrace);
            }

            std::wstring details = L"ProcessAccess";
            if (!ev.target_process_name.empty()) {
                details += L" -> " + ev.target_process_name;
            }
            ev.details = details;

          
            if (ShouldDropProcessAccess(ev)) return;

         
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }

           
            break;
        }

        case 11: // File Create
        {
            ev.type = EventType::FileCreate;

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseField(parser, L"Image", ev.image_path);
            ev.process_name = BaseNameFromWidePath(ev.image_path);
            ev.process_name_str = wstringToString(ev.process_name);

            std::wstring targetFile;
            if (TryParseField(parser, L"TargetFilename", targetFile)) {
                ev.details = targetFile;
                ev.details_str = wstringToString(ev.details);
                ev.attributes["file_path"] = wstringToString(targetFile);
            }

            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid);
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        case 23: // File Delete
        case 26: // File Delete Detected
        {
            ev.type = EventType::FileDelete;

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseField(parser, L"Image", ev.image_path);
            ev.process_name = BaseNameFromWidePath(ev.image_path);
            ev.process_name_str = wstringToString(ev.process_name);

            std::wstring targetFile;
            if (TryParseField(parser, L"TargetFilename", targetFile)) {
                ev.details = targetFile;
                ev.details_str = wstringToString(ev.details);
                ev.attributes["file_path"] = wstringToString(targetFile);
            }

            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid); 
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        case 12: // Registry create/delete
        {
            std::wstring eventType;
            TryParseField(parser, L"EventType", eventType);

            if (eventType == L"CreateKey") {
                ev.type = EventType::RegistryCreate;
            }
            else if (eventType == L"DeleteKey") {
                ev.type = EventType::RegistryDelete;
            }
            else {
                ev.type = EventType::GenericObjectOperation;
            }

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid);
            std::wstring target;
            if (TryParseField(parser, L"TargetObject", target)) {
                ev.details = target;
                ev.details_str = wstringToString(ev.details);                 // v11
                ev.attributes["registry_key"] = wstringToString(target);
            }

            ev.attributes["registry_action"] = wstringToString(eventType);
            auto it = ev.attributes.find("registry_key");
            if (it != ev.attributes.end()) {
                // filter on the original UTF-16 key path
                if (IsNoisyRegistryKey(target))
                    return;
            }
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        case 13: // Registry value set
        {
            ev.type = EventType::RegistrySetValue;

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid);
            std::wstring target;
            if (TryParseField(parser, L"TargetObject", target)) {
                ev.details = target;
                ev.details_str = wstringToString(ev.details);                 // v11
                ev.attributes["registry_key"] = wstringToString(target);
            }

            std::wstring value;
            if (TryParseField(parser, L"Details", value)) {
                ev.attributes["registry_data"] = wstringToString(value);
            }
            auto it = ev.attributes.find("registry_key");
            if (it != ev.attributes.end()) {
                // filter on the original UTF-16 key path
                if (IsNoisyRegistryKey(target))
                    return;
            }
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        case 14: // Registry rename
        {
            ev.type = EventType::RegistryRename;

            TryParseField(parser, L"ProcessId", ev.pid);
            TryParseGuidMulti(parser, ev.process_guid,  { L"ProcessGuid", L"SourceProcessGUID", L"SourceProcessGuid" });
            ev.process_guid_str = wstringToString(ev.process_guid);
            std::wstring target;
            std::wstring newName;
            TryParseField(parser, L"TargetObject", target);
            TryParseField(parser, L"NewName", newName);

            ev.details = target + L" -> " + newName;
            ev.details_str = wstringToString(ev.details);                 // v11
            ev.attributes["registry_key"] = wstringToString(target);
            ev.attributes["registry_new_name"] = wstringToString(newName);
            std::string dedupKey = GenerateDedupKey(ev);
            uint64_t now = ev.timestamp_ms;
            {
                std::lock_guard<std::mutex> lock(m_dedupMutex);
                if (isDuplicate(dedupKey, now)) return;
                addToCache(dedupKey, now, ev.type);
            }
            break;
        }

        default:
            return;
        }
  
        if (m_eventBus) {
            m_eventBus->PushEvent(ev);
        }
    }
    catch (const std::exception& e) {
        std::cerr << "[SYSMON ERROR] EventID " << id << " - " << e.what() << std::endl;
    }
}
