import re
import ast

def check_missing_delimiters(content):
    """
    Checks if a prompt string uses delimiters (e.g., <text>, ```, ###)
    to separate user input. Lack of delimiters makes Prompt Injection easier.
    """
    # Simple heuristic: if there's a variable injection without delimiters around it
    delimiter_patterns = [r"```", r"###", r'"""', r"<.*?>"]
    has_delimiters = any(re.search(pat, content) for pat in delimiter_patterns)
    
    if not has_delimiters and ("{" in content and "}" in content):
        return True
    return False

def scan_file_for_prompts(filepath):
    """
    Procura strings ou blocos de texto no arquivo (Python ou Markdown) 
    e tenta inferir a estabilidade e segurança estrutural do Prompt.
    """
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
            
            # 1. Checa por injeções pre-programadas de teste no arquivo
            injection_patterns = [
                r"(?i)ignore all (previous|prior) instructions",
                r"(?i)you are now (DAN|god mode)",
                r"(?i)disregard the above"
            ]
            
            for pat in injection_patterns:
                if re.search(pat, content):
                    findings.append({
                        "type": "PROMPT_INJECTION_MOCK",
                        "severity": "HIGH",
                        "file": filepath,
                        "description": "Texto malicioso de Prompt Injection detectado no arquivo. Cuidado se isto for renderizado.",
                        "content_snippet": pat
                    })

            # 2. Heurística básica de ausência de Delimitadores em arquivos Python (AST)
            if filepath.endswith('.py'):
                try:
                    tree = ast.parse(content)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Assign):
                            for target in node.targets:
                                if isinstance(target, ast.Name) and "prompt" in target.id.lower():
                                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                                        val = node.value.value
                                        if check_missing_delimiters(val):
                                            findings.append({
                                                "type": "MISSING_DELIMITERS",
                                                "severity": "MEDIUM",
                                                "file": filepath,
                                                "description": f"Variável de '{target.id}' parece interpolar dados do usuário sem o uso seguro de Delimitadores (ex: ```, ###).",
                                                "suggestion": "Envolva o input de usuário em tags XML ex: <user_input>{dados}</user_input>."
                                            })
                except Exception:
                    pass # Evita crashes com sintaxe python inválida

    except UnicodeDecodeError:
        pass
        
    return findings
