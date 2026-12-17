#!/usr/bin/env bash
set -euo pipefail

if [ -f .env ]; then
  set -a
  source .env
  set +a
fi

if [ -z "${OCTOPUS_AI_API_KEY:-}" ] || [ "${OCTOPUS_AI_API_KEY}" = "gsk_tu_api_key_aqui" ]; then
  echo "⚠️ Falta OCTOPUS_AI_API_KEY real en .env (se usará respaldo local si la IA falla)."
fi

export OCTOPUS_AI_MODEL="${OCTOPUS_AI_MODEL:-openai/gpt-oss-120b}"
export OCTOPUS_AI_BASE_URL="${OCTOPUS_AI_BASE_URL:-https://api.groq.com/openai/v1}"

echo "🐙 Iniciando OCTOPUS..."
echo "Cerebro IA configurado."
echo "Abriendo Sala de Mando en http://127.0.0.1:5000"
python3 app.py
