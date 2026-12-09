# THREATLENS AI

### See the threat. Understand the evidence.

**A privacy-conscious cybersecurity investigation toolkit combining deterministic security analysis, digital forensics concepts, and optional local AI assistance.**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
![Platform: Windows and Linux](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-555555)
![Local AI Support](https://img.shields.io/badge/AI-Local%20AI%20Support-8A2BE2)
[![MIT License](https://img.shields.io/badge/License-MIT-2EA44F)](LICENSE)
![Completed Portfolio Project](https://img.shields.io/badge/Status-Completed%20Portfolio%20Project-2EA44F)

---

## 01. Overview

**ThreatLens AI** is an open-source, modular cybersecurity investigation toolkit developed with Python.

It brings together file integrity verification, security log analysis, IP address classification, investigation timelines, evidence-aware explanations, MITRE ATT&CK context, and structured reporting in one application.

The project follows a simple principle:

> Security analysis should be driven by evidence, not assumptions.

ThreatLens AI combines deterministic, rule-based analysis with optional local AI assistance. The deterministic engine identifies supported indicators and produces structured findings. The AI layer helps explain those findings without replacing the underlying evidence or making the final security decision.

### What makes it interesting?

- Modular Python architecture.
- Privacy-conscious local AI integration.
- Evidence-aware security explanations.
- Offline IP address classification.
- Potential MITRE ATT&CK technique mapping.
- JSON and interactive HTML reporting.
- Automated testing across core modules.

## 02. Key Features

| Module | Capabilities |
|---|---|
| File Integrity | SHA-256 hashing, validated baselines and integrity comparison |
| Directory Integrity | Recursive snapshots and added, modified and deleted file identification |
| Security Log Analysis | Failed logins, successful logins, warnings, errors and critical events |
| IP Intelligence | Offline IPv4 and IPv6 classification |
| Threat Context | Evidence-based explanations and investigation guidance |
| Severity Filtering | Validated filtering of events and findings |
| Investigation Timeline | Chronological event organization |
| Finding Explainer | Deterministic explanations and recommended investigation steps |
| MITRE ATT&CK | Potential technique mapping for supported findings |
| Local AI | Optional AI-assisted finding explanations |
| JSON Reporting | Structured machine-readable reports |
| HTML Dashboard | Interactive security investigation reports |

## 03. Architecture

ThreatLens AI uses a modular architecture that separates event analysis, investigation context, AI assistance and reporting.

```mermaid
flowchart TD
    A["ThreatLens AI CLI"] --> B["Core Security Modules"]

    B --> C["File Integrity"]
    B --> D["Directory Integrity"]
    B --> E["Security Log Analyzer"]

    E --> F["Event Detection"]
    F --> G["IP Classification"]
    F --> H["Severity Filtering"]
    F --> I["Investigation Timeline"]

    G --> J["Threat Context"]
    H --> K["Finding Integration"]
    I --> K
    J --> K

    K --> L["Finding Explainer"]
    K --> M["MITRE ATT&CK Mapping"]

    L --> N["Optional Local AI Analyzer"]
    M --> O["Reporting Engine"]
    N --> O

    C --> O
    D --> O

    O --> P["JSON Reports"]
    O --> Q["HTML Dashboard"]
```

### Design principles

- **Modularity:** Independent modules with clearly defined responsibilities.
- **Evidence-first analysis:** Findings originate from deterministic analysis.
- **Privacy awareness:** Minimize information passed to the AI layer.
- **Human verification:** Automated indicators are not treated as proof of compromise.
- **Maintainability:** Small, testable components and structured interfaces.
- **Cross-platform development:** Python-based implementation for Windows and Linux.

## 04. How Investigation Works

The security log investigation pipeline follows these stages:

1. **Input:** Read a security log file within configured resource limits.
2. **Detection:** Identify supported event patterns.
3. **Classification:** Assign initial severity and classify detected IP addresses.
4. **Investigation:** Organize events chronologically and generate threat context.
5. **Explanation:** Produce deterministic finding explanations and potential ATT&CK mappings.
6. **AI assistance:** Optionally submit minimized finding data to a compatible local AI provider.
7. **Reporting:** Generate structured JSON and HTML reports.

The AI component is an additional explanation layer. It does not independently establish that an attack occurred.

## 05. Local AI Integration

ThreatLens AI includes an optional local AI provider using an OpenAI-compatible chat-completions interface.

The current development setup uses:

- **Model:** Gemma 3 1B Instruct.
- **Runtime:** llama.cpp.
- **Provider interface:** OpenAI-compatible local HTTP endpoint.
- **Integration:** Python-based provider and AI analyzer modules.

The model is optional. Core deterministic analysis does not require an AI server.

### Privacy-conscious prompt design

Before sending findings to the AI analyzer, ThreatLens AI constructs a minimized representation containing permitted fields such as:

- Event type.
- Severity.
- Failed-login count.

The AI analyzer does not include source IP addresses, usernames, file paths or raw log messages in its generated prompt.

Additional safeguards include:

- Maximum finding count.
- Input field length restrictions.
- Count validation.
- Response size and content validation.
- Graceful handling of unavailable AI services.
- Preservation of deterministic findings when AI analysis fails.

**Important:** AI-generated explanations are advisory and are not independently verified as factual. The complete security report may still contain IP addresses, file paths and raw log messages. Review reports before sharing them.

### Local endpoint configuration

The current CLI integration expects a compatible local endpoint at:

```text
http://127.0.0.1:18080/v1/chat/completions
```

The local provider also supports optional Bearer API-key authentication through the `THREATLENS_AI_API_KEY` environment variable.

The provider restricts HTTP endpoints to literal loopback addresses, rejects redirects, disables environment-configured proxies and enforces a response-size limit.

HTTP is not encrypted. The loopback restriction is an important part of this local-only design; do not expose the endpoint to an untrusted network.

A compatible local server must be running before selecting the AI-enabled CLI option. A Kali VM, Gemma model or llama.cpp installation is not required for the core toolkit.

## 06. Security Analysis Capabilities

### File integrity verification

- Calculate SHA-256 hashes.
- Save validated JSON baselines.
- Compare current file content against saved hashes.
- Identify content changes.

### Directory integrity

- Recursively scan directories.
- Generate directory snapshots.
- Identify added, modified and deleted files.
- Save updated baselines using atomic file-writing operations.

These are baseline-based checks, not continuous real-time file monitoring.

### Security log analysis

The analyzer currently supports patterns for:

- Failed authentication attempts.
- Successful password authentication.
- Warning events.
- Error events.
- Critical events.
- Timestamp extraction.
- Repeated failed-login identification.

Configurable thresholds are used for repeated failed-login indicators.

### IP address classification

The offline IP intelligence module uses Python's standard-library `ipaddress` functionality to classify IPv4 and IPv6 addresses.

It recognizes categories including:

- Public.
- Private.
- Loopback.
- Link-local.
- Documentation.
- Reserved.
- Multicast.
- Unspecified.
- Invalid.

This is address classification, not malicious-IP reputation analysis.

### MITRE ATT&CK context

Supported repeated failed-login findings can be mapped to:

- **Technique:** T1110 — Brute Force.
- **Tactic:** Credential Access.
- **Mapping type:** Potential.

The mapping is a contextual investigation reference, not confirmation of a particular attack technique.

## 07. Reporting

ThreatLens AI provides two main report formats.

### JSON reports

Structured reports support further processing, inspection and integration with other tools.

### HTML security dashboard

The standalone HTML report provides:

- Summary cards.
- Event severity information.
- Repeated failed-login indicators.
- Finding explanations.
- Threat context.
- Investigation timeline.
- Interactive severity filtering.
- Expandable report JSON.

Untrusted report content is HTML-escaped before being inserted into the generated dashboard.

Reports may contain sensitive investigation data. Store and share them accordingly.

## 08. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.11+ | Core application |
| Pytest | Automated testing |
| SHA-256 | File integrity verification |
| JSON | Structured data and reports |
| HTML / CSS | Report dashboard |
| JavaScript | Dashboard filtering |
| llama.cpp | Optional local AI runtime |
| Gemma 3 1B Instruct | Example local language model |
| Git & GitHub | Version control |

The core implementation uses Python's standard library for its main functionality. Pytest is used for development and testing.

## 09. Installation

### Prerequisites

- Python 3.11 or newer.
- Git.
- Windows or Linux.
- Terminal or PowerShell.

### Step 1 — Clone the repository

```bash
git clone https://github.com/cybersinghabhay/threatlens-ai.git
```

### Step 2 — Navigate to the project

```bash
cd threatlens-ai
```

### Step 3 — Create a virtual environment

**Windows — PowerShell**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Step 4 — Install the project

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

### Step 5 — Install testing tools

```bash
python -m pip install pytest
```

## 10. Usage

Launch the interactive CLI:

```bash
python -m threatlens_ai.main
```

### Available CLI operations

| Option | Operation |
|---|---|
| 1 | Save file integrity baseline |
| 2 | Generate file integrity report |
| 3 | Export file integrity report to JSON |
| 4 | Exit |
| 5 | Save directory integrity baseline |
| 6 | Compare directory against baseline |
| 7 | Generate directory integrity report |
| 8 | Export directory integrity report to JSON |
| 9 | Analyze a security log |
| 10 | Export security log analysis report to JSON |
| 11 | Explain a security finding |
| 12 | Analyze a security log with Local AI |

The AI-enabled option requires a compatible local endpoint. All other core operations can be used without it.

## 11. Running Tests

ThreatLens AI uses Pytest for automated testing.

Run the complete suite:

```bash
python -m pytest -v
```

Run a specific module's tests:

```bash
python -m pytest tests/test_log_analyzer.py -v
```

The test suite covers integrity checking, directory comparison, log analysis, AI integration, provider validation, reporting, severity filtering, IP classification and other core modules.

The test count should be taken from a fresh full test run rather than a hardcoded historical number.

## 12. Project Structure

```text
threatlens-ai/
|
├── src/
│   └── threatlens_ai/
│       ├── ai/
│       │   ├── analyzer.py
│       │   ├── base.py
│       │   ├── factory.py
│       │   └── local_provider.py
│       │
│       ├── atomic_writer.py
│       ├── directory_integrity.py
│       ├── directory_monitor.py
│       ├── directory_report.py
│       ├── file_integrity.py
│       ├── file_integrity_demo.py
│       ├── finding_explainer.py
│       ├── finding_integration.py
│       ├── html_report.py
│       ├── integrity_report.py
│       ├── investigation_timeline.py
│       ├── ip_intelligence.py
│       ├── log_analyzer.py
│       ├── log_report.py
│       ├── main.py
│       ├── mitre_attack.py
│       ├── severity_filter.py
│       └── threat_context.py
│
├── tests/
│   └── test_*.py
│
├── .gitignore
├── LICENSE
├── pyproject.toml
└── README.md
```

## 13. Security Considerations and Limitations

ThreatLens AI is an investigation and analysis toolkit, not a replacement for a production SIEM, EDR, antivirus solution or intrusion detection platform.

Current limitations include:

- Log detection relies on supported text patterns and may not understand every log format.
- Repeated failed-login counts are calculated across the complete input file, not within a configurable time window.
- An indicator does not establish malicious intent or successful compromise.
- IP classification is offline and does not provide reputation, GeoIP or WHOIS intelligence.
- MITRE ATT&CK mappings are potential contextual references.
- SHA-256 baselines are not signed or tamper-proof.
- Directory scanning is snapshot-based rather than continuous.
- AI explanations can be inaccurate and require human review.
- JSON and HTML reports can contain sensitive information.

The project is designed to support investigation, learning and security analysis while keeping these boundaries explicit.

## 14. Project Completion

ThreatLens AI brings together the core capabilities developed throughout this project, combining cybersecurity analysis, digital investigation techniques, structured reporting and optional local AI assistance in a single modular application.

The project demonstrates practical implementation of file and directory integrity verification, security log analysis, IP address classification, evidence-based threat context, MITRE ATT&CK mapping, automated finding explanations and interactive security reporting. It also incorporates privacy-conscious AI integration, input validation, resource limits and automated testing to support a more reliable investigation workflow.

Built with a focus on security, maintainability and practical learning, ThreatLens AI represents the completed scope of this development journey. The repository is maintained as a finished portfolio project and is available for demonstration, technical review and learning.

**Built with curiosity. Driven by evidence. Designed with security in mind.**

## 15. Contributing

Contributions, suggestions and constructive feedback are welcome.

If you want to contribute:

1. Fork the repository.
2. Create a feature branch.
3. Make focused changes.
4. Add or update tests.
5. Run the test suite.
6. Submit a pull request describing the change.

Please avoid submitting real credentials, private logs, personal IP information or other sensitive investigation data.

## 16. License

This project is licensed under the **MIT License**.

See the [LICENSE](LICENSE) file for details.

## 17. Author

**Abhay Pratap Singh**

Cybersecurity | Digital Forensics | Python | AI-assisted Security Engineering

GitHub: [@cybersinghabhay](https://github.com/cybersinghabhay)

---

<p align="center">
  <strong>THREATLENS AI</strong><br>
  See the threat. Understand the evidence.<br><br>
  <sub>Built with curiosity. Driven by evidence. Designed with security in mind.</sub>
</p>