
<div align="center">

<img src="static/octopus.png" width="220" alt="OCTOPUS">

# 🐙 OCTOPUS

### ONE BRAIN. MULTIPLE TENTACLES.
### ONE BRAIN. MULTIPLE TENTACLES.

**Open Source Multi-Agent Cybersecurity Platform**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.0-cyan.svg)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.x-blue.svg)](https://www.python.org/)

</div>

---

## What is OCTOPUS?

OCTOPUS is a cybersecurity platform developed in Python and designed around a multi-agent architecture.

Its structure combines a central brain with specialized areas that organize different reconnaissance, analysis, and auditing capabilities.

The goal is to bring multiple security capabilities together in a modular and extensible platform.

## Architecture

OCTOPUS organizes its capabilities into eight specialized areas:

| Area | Specialty |
|---|---|
| RECON | Reconnaissance |
| EXPLORATION | Exploration |
| APIs | API Analysis |
| VULNERABILITIES | Vulnerability Analysis |
| AUTHENTICATION | Authentication |
| CONFIGURATION | Configuration |
| VALIDATION | Validation |
| INTELLIGENCE | Intelligence |

All these areas are part of an architecture coordinated by a central brain.

## Features

- Modular and extensible architecture.
- Task coordination through specialized agents.
- Web interface.
- Integration with external tools.
- Optional integration with artificial intelligence providers.
- Organization of capabilities through specialized modules.

## Interface

![OCTOPUS Interface](static/interfaz.png)

## Requirements

- Python 3.
- Dependencies included in `requirements.txt`.
- AI provider credentials when using those integrations.

## Installation

Clone the repository:

```bash
git clone https://github.com/sserraseca/Octopus.git
cd Octopus
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

Configure the environment variables using `.env.example`.

Start OCTOPUS:

```bash
bash start.sh
```

Open the local interface:

```text
http://127.0.0.1:5000
```

## Responsible Use

OCTOPUS must only be used on systems you own, in controlled laboratories, or on systems for which explicit authorization has been granted.

The user is responsible for complying with applicable laws and the terms of use of the audited systems.

## Project Status

**First public release: OCTOPUS v1.0.0**

Project released under the Apache 2.0 license.

Check the [CHANGELOG](CHANGELOG.md) for information about the released version.

## Author

**Sserraseca**

## License

Distributed under the [Apache License 2.0](LICENSE).

---

<div align="center">

**OCTOPUS — ONE BRAIN. MULTIPLE TENTACLES.**

</div>
