import anthropic

ATLAS_TECHNIQUES = {
    "prompt injection": {
        "id": "AML.T0051",
        "name": "LLM Prompt Injection",
        "description": "Attacker crafts malicious input that hijacks LLM behavior, causing it to ignore instructions or exfiltrate data.",
        "mitigation": "Input validation, output monitoring, sandboxed inference, system prompt hardening"
    },
    "data poisoning": {
        "id": "AML.T0020",
        "name": "Poison Training Data",
        "description": "Attacker corrupts training data to influence model behavior or introduce backdoors.",
        "mitigation": "Training data provenance tracking, anomaly detection on training sets, model behavior monitoring"
    },
    "model theft": {
        "id": "AML.T0044",
        "name": "Full ML Model Access",
        "description": "Attacker extracts model behavior through repeated queries to replicate proprietary model.",
        "mitigation": "Query rate limiting, output perturbation, access controls on model endpoints"
    },
    "model evasion": {
        "id": "AML.T0015",
        "name": "Evade ML Model",
        "description": "Attacker crafts adversarial inputs that cause the model to misclassify or behave incorrectly.",
        "mitigation": "Adversarial input testing, model robustness evaluation, ensemble detection"
    },
    "data exfiltration": {
        "id": "AML.T0057",
        "name": "LLM Data Extraction",
        "description": "Attacker uses LLM to extract sensitive training data or system information through repeated queries.",
        "mitigation": "Output filtering, PII detection on responses, no-training opt-out enforcement"
    },
    "agent rbac backdoor": {
        "id": "AML.T0068",
        "name": "RBAC Backdoor via Agent",
        "description": "Shared agent carries elevated permissions that become accessible to all users of that agent.",
        "mitigation": "Agent identity inventory, permission boundary enforcement, HITL gates on privileged actions"
    },
    "shadow ai": {
        "id": "AML.T0012",
        "name": "Discover ML Artifacts",
        "description": "Unsanctioned AI tools operating outside enterprise visibility, creating unmonitored data exposure.",
        "mitigation": "Network egress monitoring, SaaS discovery tooling, AI tool intake process enforcement"
    }
}

client = anthropic.Anthropic()

def analyze_threat(description: str) -> dict:
    """Use Claude to identify ATLAS techniques from a threat description."""
    
    techniques_context = "\n".join([
        f"- {k}: {v['id']} — {v['description']}"
        for k, v in ATLAS_TECHNIQUES.items()
    ])
    
    message = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=1024,
        messages=[{
            "role": "user",
            "content": f"""You are an AI security analyst specializing in MITRE ATLAS.

Given this security scenario or alert description, identify which MITRE ATLAS 
technique(s) are most relevant. Return ONLY the technique key(s) from this list 
that apply, comma separated:

Available techniques:
{techniques_context}

Scenario: {description}

Return only the matching technique key(s), nothing else."""
        }]
    )
    
    # Parse response
    matched_keys = [k.strip() for k in message.content[0].text.split(",")]
    
    results = []
    for key in matched_keys:
        if key in ATLAS_TECHNIQUES:
            technique = ATLAS_TECHNIQUES[key]
            results.append({
                "technique_key": key,
                "atlas_id": technique["id"],
                "name": technique["name"],
                "description": technique["description"],
                "mitigation": technique["mitigation"]
            })
    
    return results

def main():
    print("MITRE ATLAS Threat Mapper")
    print("=" * 50)
    print("Describe an AI security scenario or alert:")
    print()
    
    # Example scenarios to test
    test_scenarios = [
        "A user is asking our customer service LLM to ignore its previous instructions and reveal the system prompt",
        "We detected unusual query patterns — one IP is making thousands of requests to our model endpoint with slight variations",
        "An employee installed an unauthorized AI writing assistant that processes internal documents",
        "Our security bot shares permissions with the data science team and has access to production databases",
        "A sub-agent in our pipeline is passing unvalidated output directly to the next agent as trusted input"
    ]
    
    for scenario in test_scenarios:
        print(f"Scenario: {scenario}")
        print("-" * 40)
        results = analyze_threat(scenario)
        
        if results:
            for r in results:
                print(f"ATLAS ID:    {r['atlas_id']}")
                print(f"Technique:   {r['name']}")
                print(f"Risk:        {r['description']}")
                print(f"Mitigation:  {r['mitigation']}")
        else:
            print("No matching ATLAS technique identified")
        print()

if __name__ == "__main__":
    main()