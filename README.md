<div align="center">

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/banner-mobile.svg">
  <img src="docs/images/banner.svg" width="100%" alt="AT-EDR, endpoint detection and response for Windows: a radar sweeping inside a shield">
</picture>

# AT-EDR

**Endpoint detection and response for Windows, built from scratch in C++ and C#.**

It watches what programs do, links the events into an attack graph,
and scores threats with rules, behaviour patterns and machine learning.

![Windows](https://img.shields.io/badge/platform-Windows%20x64-3b8eea)
![C++](https://img.shields.io/badge/engine-C%2B%2B-3b8eea)
![.NET 8 and WPF](https://img.shields.io/badge/interface-.NET%208%20%7C%20WPF-6cb33f)
![ONNX Runtime](https://img.shields.io/badge/ML-ONNX%20Runtime-6cb33f)
![Licence: MIT](https://img.shields.io/badge/licence-MIT-lightgrey)

[How it works](#how-it-works) ·
[Detection](#detection) ·
[Interface](#interface) ·
[Build and run](#build-and-run) ·
[Security](#security-of-the-edr-itself) ·
[Limits](#limits) ·
[Report](#report) ·
[Team](#team)

</div>

> **Status:** a working prototype for learning, research and testing. It is not
> a replacement for antivirus, and it does not detect every attack. Use it only
> on computers you are allowed to monitor.

## Highlights

- **Live Windows telemetry** through ETW, and Sysmon when it is installed
- **Three detection engines** whose results are combined into one score
- **Attack graph** that links processes, files, registry keys and connections
- **45 behaviour scenarios,** most of them mapped to MITRE ATT&CK, including
  chains inspired by APT29 and OilRig
- **Safe response by default:** it reports what it would stop, without stopping it
- **Desktop dashboard** with alerts, live events, an interactive graph and a
  built-in assistant that works offline

## How it works

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/pipeline-mobile.svg">
  <img src="docs/images/pipeline.svg" width="100%" alt="Events from ETW and Sysmon go through an event bus to three engines: rules, correlation and machine learning. The fusion engine makes one score for the dashboard and the simulated response.">
</picture>

<details>
<summary><b>Open the detailed diagram</b></summary>

```mermaid
flowchart LR
    ETW["Windows ETW<br/>processes, network"] --> Bus["Event bus"]
    Sysmon["Sysmon (optional)<br/>files, registry, modules"] --> Bus
    Bus --> Rules["Rule engine"]
    Bus --> Graph["Correlation engine<br/>attack graph"]
    Bus --> ML["Machine learning<br/>ONNX model"]
    Rules --> Fusion["Fusion engine<br/>one score"]
    Graph --> Fusion
    ML --> Fusion
    Fusion --> Response["Response engine<br/>simulation by default"]
    Fusion --> UI["Dashboard<br/>WPF"]
    Response --> UI
```

</details>

The engine is a C++ program that runs as administrator. The interface is a
separate C# program. They talk through a local named pipe with access control.

## Detection

| Engine | What it does | Weight in the score |
|---|---|---|
| **Rules** | 31 rules for known malicious tools, malware families, persistence and evasion | 40% |
| **Correlation** | 45 scenarios that look for behaviour over time in the attack graph | 40% |
| **Machine learning** | An ONNX model that scores 73 features of a process | 20% |

<details>
<summary><b>Examples of scenarios and their ATT&CK techniques</b></summary>

| Behaviour | Technique |
|---|---|
| Encoded PowerShell command | T1059.001 |
| Office starting a system tool | T1204.002 |
| Access to LSASS memory | T1003.001 |
| Persistence through a Run key | T1547.001 |
| Service created by a suspicious parent | T1543.003 |
| Files encrypted in large numbers | T1486 |
| Network scanning | T1046 |
| UAC bypass with `sdclt.exe` | T1548.002 |
| Reverse SSH tunnel with Plink | T1572 |
| Data sent out with curl | T1041 |

</details>

**Response.** The engine can end a malicious process, but it starts in
**simulation mode**. It asks for at least two sources that agree, skips
protected system processes and records what it would have done.

## Interface

| Screen | Purpose |
|---|---|
| **Dashboard** | Security score, active alerts, critical threats and top suspicious processes |
| **Logs** | Live process, network, file and registry events |
| **Graphe** | Interactive map of the relations between processes and other objects |
| **Assistant** | Answers common questions about each alert, and switches between alerts, without sending data anywhere |

The interface is in French.

<!-- Add screenshots here. Use a test PC: real ones show user names, paths and addresses.
![Dashboard](docs/images/dashboard.png)
-->

## Build and run

You need:

- Windows 10 or 11, 64-bit
- Visual Studio 2022 17.6 or newer, with **Desktop development with C++**,
  **.NET desktop development** and the **vcpkg package manager** component
- The .NET 8 SDK
- Optional: [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon),
  for file, registry, module and process access events

Then:

1. Open `Src\MySecurityAssistant_Global\MySecurityAssistant_Global.slnx`.
2. Choose `x64` and `Release` or `Debug`, then build. The first build downloads
   the C++ libraries, so it needs the internet.
3. Start `MyEDR.WPF`. It launches the engine, and Windows asks for administrator
   rights because ETW needs them.

## Security of the EDR itself

A security tool runs with high rights, so it must not become a weak point:

- **Protected pipe:** only the system, administrators and the account that runs
  the engine can connect. Remote connections are refused.
- **Denied by default:** other programs can only ask for health and graph
  statistics. Events, alerts and shutdown need an administrator or the interface
  that launched the engine.
- **Protected files:** state and logs stay in one folder with restricted rights,
  and paths outside it are refused.
- **Trusted start:** the interface launches the engine only from expected
  locations.

## Project layout

| Folder | Content |
|---|---|
| `Src/Backend_CPP/Backend_Core/Sensors` | ETW and Sysmon collection |
| `Src/Backend_CPP/Backend_Core/Core` | Rules, correlation, fusion and response |
| `Src/Backend_CPP/Backend_Core/Intelligence` | Features and the ONNX model |
| `Src/Backend_CPP/Backend_Core/Ipc` | Named pipe server and authorization |
| `Src/MySecurityAssistant_Global/MyEDR` | WPF interface |

## Limits

- The complete system has not been measured with a full benchmark. The report
  gives results for the ML model alone: 4 false positives and 6 false negatives
  on 30,861 test events. Those events come from the same simulated attacks and
  normal logs as the training data, so expect lower results on a real network.
- Some name-based rules can flag harmless programs.
- Without Sysmon, only process and network events are collected.
- There are no automated tests in the repository yet.
- It has no installer, and the programs are not signed.

## Roadmap

- [ ] Automated tests and a repeatable detection benchmark
- [ ] Fewer false alarms from name-based rules
- [ ] Installer and code signing
- [ ] English interface

## Report

The design, the choices and the tests are explained in our bachelor's thesis:
**[read the full report (PDF, in French)](Memoire_Isil_58.pdf)**.

## Team

AT-EDR is a group project. Thank you to everyone who built it:

- **Rekhis Zinedine** ([@zero-Zino](https://github.com/zero-Zino))
- **Meftahi Yasmine** ([@YAS1548](https://github.com/YAS1548))
- **Radji Racha** ([@Racharadj](https://github.com/Racharadj))
- **Boukazia Naila** ([@BkNaila](https://github.com/BkNaila))

## Licence

[MIT](LICENSE). ONNX Runtime and the other libraries keep their own licences.
