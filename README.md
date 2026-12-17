<div align="center">

<img src="static/octopus.png" width="220" alt="OCTOPUS">

# 🐙 OCTOPUS

### UN CEREBRO. MÚLTIPLES TENTÁCULOS.
### ONE BRAIN. MULTIPLE TENTACLES.

**Open Source Multi-Agent Cybersecurity Platform**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.0-cyan.svg)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.x-blue.svg)](https://www.python.org/)

</div>

---

## ¿Qué es OCTOPUS?

OCTOPUS es una plataforma de ciberseguridad desarrollada en Python y diseñada alrededor de una arquitectura multiagente.

Su estructura combina un cerebro central con áreas especializadas que organizan diferentes capacidades de reconocimiento, análisis y auditoría.

El objetivo es reunir múltiples capacidades de seguridad en una plataforma modular y extensible.

## Arquitectura

OCTOPUS organiza sus capacidades en ocho áreas especializadas:

| Área | Especialidad |
|---|---|
| RECON | Reconocimiento |
| EXPLORATION | Exploración |
| APIs | Análisis de APIs |
| VULNERABILITIES | Análisis de vulnerabilidades |
| AUTHENTICATION | Autenticación |
| CONFIGURATION | Configuración |
| VALIDATION | Validación |
| INTELLIGENCE | Inteligencia |

Todas estas áreas forman parte de una arquitectura coordinada por un cerebro central.

## Características

- Arquitectura modular y extensible.
- Coordinación de tareas mediante agentes especializados.
- Interfaz web.
- Integración con herramientas externas.
- Integración opcional con proveedores de inteligencia artificial.
- Organización de capacidades mediante módulos especializados.

## Interfaz

![Interfaz de OCTOPUS](static/interfaz.png)

## Requisitos

- Python 3.
- Dependencias incluidas en `requirements.txt`.
- Credenciales de proveedores de IA cuando se utilicen esas integraciones.

## Instalación

Clona el repositorio:

```bash
git clone https://github.com/sserraseca/Octopus.git
cd Octopus
```

Instala las dependencias:

```bash
pip install -r requirements.txt
```

Configura las variables de entorno utilizando `.env.example`.

Inicia OCTOPUS:

```bash
bash start.sh
```

Abre la interfaz local:

```text
http://127.0.0.1:5000
```

## Uso responsable

OCTOPUS debe utilizarse exclusivamente en sistemas propios, laboratorios controlados o sistemas para los que se disponga de autorización expresa.

El usuario es responsable de cumplir la legislación aplicable y las condiciones de uso de los sistemas auditados.

## Estado del proyecto

**Primera versión pública: OCTOPUS v1.0.0**

Proyecto publicado bajo licencia Apache 2.0.

Consulta el [CHANGELOG](CHANGELOG.md) para conocer la versión publicada.

## Autor

**Sserraseca**

## Licencia

Distribuido bajo la licencia [Apache License 2.0](LICENSE).

---

<div align="center">

**OCTOPUS — UN CEREBRO. MÚLTIPLES TENTÁCULOS.**

</div>
