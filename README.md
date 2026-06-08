# MITRE ATLAS Threat Mapper

A Python tool that maps AI security scenarios and alerts to 
MITRE ATLAS techniques — the AI-specific threat framework 
covering LLM and ML attack vectors.

## What it covers
- Prompt injection (AML.T0051)
- Data poisoning (AML.T0020)
- Model theft (AML.T0044)
- Model evasion (AML.T0015)
- LLM data extraction (AML.T0057)
- Agent RBAC backdoors (AML.T0068)
- Shadow AI (AML.T0012)

## Usage
Describe an AI security scenario and get back the relevant 
ATLAS technique, risk description, and recommended mitigation.

## Why MITRE ATLAS?
MITRE ATLAS extends ATT&CK for AI-specific threats. As organizations 
deploy LLMs and multi-agent systems, traditional security controls 
don't cover the new attack surface. This tool helps security teams 
map AI risks to a standardized framework.

## Built with
- Python
- Anthropic Claude API