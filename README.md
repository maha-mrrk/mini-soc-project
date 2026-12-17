# Mini SOC — Security Operations Center

## 1. Project Overview

This project aims to design and implement a lightweight Security Operations Center (SOC) capable of collecting, analyzing, correlating, and enriching security events to detect and respond to cyber threats.

The solution combines log management, SIEM detection rules, Cyber Threat Intelligence (CTI), and Incident Response playbooks within a virtualized laboratory environment.

## 2. Objectives

- Centralize security logs from different machines and services.
- Normalize and analyze events to facilitate detection.
- Implement custom SIEM correlation rules based on MITRE ATT&CK.
- Integrate threat intelligence sources to enrich suspicious indicators.
- Develop incident response playbooks for common attack scenarios.
- Simulate attacks and evaluate the detection and response capabilities of the SOC.

## 3. Architecture

The project is organized around four main components:

| Component | Responsibilities |
|---|---|
| Log Management | Collection, parsing, and normalization of security logs |
| SIEM | Event correlation, detection rules, and dashboards |
| Threat Intelligence | IoC ingestion, enrichment, and matching |
| Incident Response | Investigation, containment, eradication, and recovery |

The laboratory will use virtual machines to separate the monitored infrastructure from the defensive infrastructure.

## 4. Technology Stack

| Area | Planned Technologies |
|---|---|
| Virtualization | VirtualBox / VMware |
| SIEM | Wazuh |
| Log Collection | Sysmon, Wazuh Agent, Auditd |
| Threat Intelligence | MISP / OpenCTI / AbuseIPDB |
| Detection Framework | MITRE ATT&CK |
| Attack Simulation | Atomic Red Team / controlled scenarios |
| Scripting | Python, Bash |

*The final technology choices may be adjusted according to hardware and resource constraints.*

## 5. Repository Structure

```text
mini-soc-project/
├── infrastructure/       # Virtual machines, network and Wazuh setup
├── log-management/       # Agents, configuration and parsers
├── siem/                 # Detection rules and dashboards
├── threat-intelligence/  # Sources, ingestion and IoC matching
├── incident-response/    # Playbooks and automation
├── attack-simulation/    # Attack scenarios
├── documentation/        # Architecture and project evidence
└── scripts/              # Utility and automation scripts
```

## 6. Project Team

- Maha marrakhi
- Malak benbrahim
- Kholoud Sandi

## 7. Project Status

**Phase 1 — Repository and project structure:** In progress.

Further phases will cover laboratory architecture, log collection, SIEM deployment, threat intelligence integration, incident response, and attack simulation.

## 8. Disclaimer

This project is developed for educational and defensive cybersecurity purposes. All attack simulations and security tests must be conducted exclusively in an isolated, authorized laboratory environment.

## Configuration de la connexion Wazuh

Le fichier `config/wazuh.json` contient les identifiants de l'Indexer. Il n'est pas versionné (ignoré par Git).

Après avoir cloné le dépôt, lancer une seule fois :

    .\setup_config.ps1

Le script demande l'utilisateur et le mot de passe de l'Indexer, puis crée `config/wazuh.json` à partir de `config/wazuh.example.json`. Si PowerShell bloque l'exécution :

    powershell -ExecutionPolicy Bypass -File .\setup_config.ps1
