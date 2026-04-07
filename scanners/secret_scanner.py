import re
import os

# Padrões comuns de chaves de API relacionadas a ferramentas de IA
SECRET_PATTERNS = {
    "OpenAI API Key": r"sk-[a-zA-Z0-9]{48}",
    "Anthropic API Key": r"sk-ant-api03-[a-zA-Z0-9\-_]{93}",
    "Google Gemini API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "HuggingFace Token": r"hf_[a-zA-Z0-9]{34}",
    "Generic Bearer Token": r"(?i)bearer\s+[a-zA-Z0-9\-\._~+/]+={0,2}"
}

def scan_file_for_secrets(filepath):
    """
    Scans a given file line by line for hardcoded API keys.
    Returns a list of dictionaries with findings.
    """
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line_num, line in enumerate(f, 1):
                for key_type, pattern in SECRET_PATTERNS.items():
                    if re.search(pattern, line):
                        # Avoid leaking the actual key in the report
                        masked_line = re.sub(pattern, "******** (REDACTED)", line.strip())
                        findings.append({
                            "type": "SECRET_LEAK",
                            "severity": "CRITICAL",
                            "file": filepath,
                            "line": line_num,
                            "description": f"Encontrada possível chave: {key_type}",
                            "content_snippet": masked_line
                        })
    except UnicodeDecodeError:
        # Ignore binary files
        pass
    except Exception as e:
        print(f"Error scanning secrets in {filepath}: {e}")
        
    return findings
