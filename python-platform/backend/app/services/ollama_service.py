"""Local Ollama LLM workflow for threat explanation, incident summaries, and interactive Q&A."""

import json
import os
from typing import Any, Dict, List

import httpx

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1:8b")


async def explain_threat_with_ollama(
    incident: Dict[str, Any],
    sample_logs: List[str],
) -> Dict[str, Any]:
    prompt = f"""You are a senior SOC analyst. Analyze the following cybersecurity incident and respond strictly as JSON with keys:
executive_summary, technical_explanation, risk_justification, false_positive_likelihood, mitre_attck_tactics (array of objects with id, name, description), investigation_steps (array of strings), remediation_steps (array of objects with phase, action, command).

Incident: {incident.get('incidentCode')} - {incident.get('title')}
Category: {incident.get('threatCategory')}
Severity: {incident.get('severity')} | Risk Score: {incident.get('riskScore')}/100
Source IPs: {', '.join(incident.get('sourceIps', []))}
Affected Hosts: {', '.join(incident.get('affectedHosts', []))}

Logs:
{chr(10).join(f'- {log}' for log in sample_logs[:10])}
"""

    async with httpx.AsyncClient(timeout=90.0) as client:
        response = await client.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "format": "json",
                "stream": False,
            },
        )
        response.raise_for_status()
        payload = response.json()
        return json.loads(payload.get("response", "{}"))


async def ask_incident_assistant(question: str, incident_context: str) -> str:
    prompt = (
        "You are SentinelAI's incident investigation copilot. Answer concisely using the incident telemetry below "
        "and include concrete CLI queries or defensive actions when helpful.\n\n"
        f"Incident Context:\n{incident_context}\n\n"
        f"Analyst Question: {question}"
    )

    async with httpx.AsyncClient(timeout=90.0) as client:
        response = await client.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
            },
        )
        response.raise_for_status()
        payload = response.json()
        return str(payload.get("response", "")).strip()
