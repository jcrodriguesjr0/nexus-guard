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
    Scans strings or text blocks within the file (Python or Markdown)
    and infers the structural stability and safety of the Prompt.
    """
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
            
            # 1. Check for hardcoded injection testing patterns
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
                        "description": "Malicious Prompt Injection mockup text detected. Ensure this is not rendered directly relative to LLM calls.",
                        "content_snippet": pat
                    })

            # 2. Basic AST-based heuristic for Missing Delimiters in Python source code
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
                                                "description": f"Variable '{target.id}' seems to interpolate user input without safe Delimiters.",
                                                "suggestion": "Wrap user input with XML tags, e.g., <user_input>{data}</user_input>."
                                            })
                except Exception:
                    pass # Evades crashes on invalid syntax

    except UnicodeDecodeError:
        pass
        
    return findings
