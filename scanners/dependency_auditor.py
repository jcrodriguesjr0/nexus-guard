import re

# Banco de dados simulado (Baseado no OWASP Top 10 LLM Supply Chain risks)
# Na vida real, a ferramenta faria calls na base oficial de CVEs (NVD).
KNOWN_VULNERABLE_VERSIONS = {
    "langchain": {
        "operator": "<",
        "version": "0.0.267",
        "cve": "CVE-2023-XXXX",
        "description": "Versão desatualizada do Langchain permite RCE remoto."
    },
    "openai": {
        "operator": "==",
        "version": "0.27.0",
        "cve": "Vulnerable Lib",
        "description": "Uso de library legada v0 com métodos inseguros de SSL."
    }
}

def scan_dependencies(filepath):
    """
    Rastreia arquivos de depedência em busca de bibliotecas core de IA
    que estão marcadas com vulnerabilidades conhecidas.
    """
    findings = []
    if not filepath.endswith(('requirements.txt', 'pyproject.toml')):
        return findings
        
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip().lower()
                
                for pkg, rules in KNOWN_VULNERABLE_VERSIONS.items():
                    # Check requirements.txt pattern ex: "langchain==0.0.120"
                    if line.startswith(pkg):
                        findings.append({
                            "type": "VULNERABLE_DEPENDENCY",
                            "severity": "HIGH",
                            "file": filepath,
                            "line": line_num,
                            "description": f"Encontrado pacote de IA '{pkg}' (Verifique: {rules['description']})",
                            "suggestion": f"Atualize '{pkg}' para versão segura ou remova do projeto."
                        })
    except Exception as e:
        pass

    return findings
