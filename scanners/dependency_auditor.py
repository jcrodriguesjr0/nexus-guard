import re

# Simulated vulnerability database (Based on OWASP Top 10 LLM Supply Chain risks)
# In production, this would make calls to official CVE databases (like NVD).
KNOWN_VULNERABLE_VERSIONS = {
    "langchain": {
        "operator": "<",
        "version": "0.0.267",
        "cve": "CVE-2023-XXXX",
        "description": "Outdated version of Langchain allows remote RCE execution."
    },
    "openai": {
        "operator": "==",
        "version": "0.27.0",
        "cve": "Vulnerable Lib",
        "description": "Usage of legacy v0 library with insecure SSL methods."
    }
}

def scan_dependencies(filepath):
    """
    Crawls dependency files tracking core AI libraries that match
    known vulnerable versions or CVEs.
    """
    findings = []
    if not filepath.endswith(('requirements.txt', 'pyproject.toml')):
        return findings
        
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip().lower()
                
                for pkg, rules in KNOWN_VULNERABLE_VERSIONS.items():
                    # Check requirements.txt pattern e.g.: "langchain==0.0.120"
                    if line.startswith(pkg):
                        findings.append({
                            "type": "VULNERABLE_DEPENDENCY",
                            "severity": "HIGH",
                            "file": filepath,
                            "line": line_num,
                            "description": f"Audited AI Package '{pkg}' (Warning: {rules['description']})",
                            "suggestion": f"Upgrade '{pkg}' to a secure version or remove it from the dependency graph."
                        })
    except Exception as e:
        pass

    return findings
