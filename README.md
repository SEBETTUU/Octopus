🐙 OCTOPUS

ONE BRAIN. MULTIPLE TENTACLES.

Open Source Multi-Agent Cybersecurity Platform

[English] | "Español" (README.es.md)

"License" (https://img.shields.io/badge/License-Apache%202.0-blue.svg)
"Version" (https://img.shields.io/badge/Version-1.0.0-green.svg)
"Python" (https://img.shields.io/badge/Language-Python-blue.svg)

What is OCTOPUS?

OCTOPUS is a cybersecurity platform developed in Python and designed around a multi-agent architecture.

Its structure combines a central brain with specialized areas that organize different capabilities for reconnaissance, analysis, and security auditing.

The goal is to bring multiple security capabilities together in a modular and extensible platform.

Architecture

OCTOPUS organizes its capabilities into eight specialized areas:

Area| Specialization
RECON| Reconnaissance
EXPLORATION| Exploration
APIs| API Analysis
VULNERABILITIES| Vulnerability Analysis
AUTHENTICATION| Authentication
CONFIGURATION| Configuration
VALIDATION| Validation
INTELLIGENCE| Intelligence

All these areas are part of an architecture coordinated by a central brain.

Features

- Modular and extensible architecture.
- Task coordination through specialized agents.
- Web interface.
- Integration with external tools.
- Optional integration with artificial intelligence providers.
- Specialized modules for different security capabilities.

Interface

OCTOPUS web interface.

Requirements

- Python 3.
- Dependencies included in "requirements.txt".
- AI provider credentials when using those integrations.

Installation

Clone the repository:

git clone https://github.com/sserraseca/Octopus.git
cd Octopus

Install dependencies:

pip install -r requirements.txt

Configure environment variables using ".env.example".

Start OCTOPUS:

bash start.sh

Open the local interface:

http://127.0.0.1:5000

Responsible Use

OCTOPUS must only be used on systems you own, in controlled laboratories, or on systems for which you have explicit authorization.

Users are responsible for complying with applicable laws and the terms of use of the systems being audited.

Project Status

First public release: OCTOPUS v1.0.0

Released under the Apache License 2.0.

See "CHANGELOG" for information about the published version.

Author

Sserraseca

License

Distributed under the Apache License 2.0.

---

OCTOPUS — ONE BRAIN. MULTIPLE TENTACLES.
