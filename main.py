import os
import argparse
import time

from scanners.secret_scanner import scan_file_for_secrets
from scanners.prompt_analyzer import scan_file_for_prompts
from scanners.dependency_auditor import scan_dependencies

# ANSI Colors
RED = '\033[91m'
YELLOW = '\033[93m'
GREEN = '\033[92m'
BLUE = '\033[94m'
RESET = '\033[0m'

def generate_markdown_report(findings, output_path="nexus-report.md"):
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("# 🛡️ Nexus-Guard: Relatório de Segurança em Múltiplos Agentes\n\n")
        f.write("Este relatório foi gerado automaticamente apontando vulnerabilidades baseadas no **OWASP Top 10 for LLM Applications 2025**.\n\n")
        
        if not findings:
            f.write("## ✅ Resultado\nNenhuma vulnerabilidade detectada! Ambiente aparentemente limpo.\n")
            return
            
        f.write("## ⚠️ Vulnerabilidades Encontradas\n\n")
        f.write("| Severidade | Tipo do Alerta | Arquivo Afetado | Descrição e Ação |\n")
        f.write("|---|---|---|---|\n")
        
        for fdn in findings:
            sev_icon = "🔴" if fdn['severity'] == "CRITICAL" else "🟠" if fdn['severity'] == "HIGH" else "🟡"
            file = os.path.basename(fdn['file'])
            desc = fdn['description']
            if 'suggestion' in fdn:
                 desc += f"<br>**Sugestão:** {fdn['suggestion']}"
                 
            f.write(f"| {sev_icon} {fdn['severity']} | {fdn['type']} | `{file}` | {desc} |\n")

def run_auditor(target_dir):
    print(f"\n{BLUE}[*] Iniciando Nexus-Guard AI Security Auditor{RESET}")
    print(f"[*] Alvo: {target_dir}")
    
    all_findings = []
    scanned_files = 0
    start_time = time.time()
    
    for root, dirs, files in os.walk(target_dir):
        # Ignore git, cache and self generated dirs
        if '.git' in root or '__pycache__' in root:
            continue
            
        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext in ['.py', '.md', '.txt', '.json', '.yaml', '.yml', '.toml']:
                filepath = os.path.join(root, file)
                scanned_files += 1
                
                # Run Scanners
                all_findings.extend(scan_file_for_secrets(filepath))
                all_findings.extend(scan_file_for_prompts(filepath))
                all_findings.extend(scan_dependencies(filepath))
                
    elapsed = time.time() - start_time
    
    print(f"\n{GREEN}[+] Auditoria finalizada em {elapsed:.2f} segundos.{RESET}")
    print(f"[*] Arquivos escaneados: {scanned_files}")
    
    if not all_findings:
        print(f"{GREEN}[✓] Nenhuma ameaça OWASP Top 10 detectada. Repositório seguro.{RESET}")
    else:
        print(f"\n{YELLOW}[!] Foram encontradas {len(all_findings)} vulnerabilidades:{RESET}")
        for i, fdn in enumerate(all_findings, 1):
            color = RED if fdn['severity'] in ["CRITICAL", "HIGH"] else YELLOW
            print(f"  {color}{i}. [{fdn['severity']}] {fdn['type']} -> {os.path.basename(fdn['file'])}{RESET}")
            print(f"     Motivo: {fdn['description']}")
            if 'suggestion' in fdn:
                print(f"     Tática Defensiva: {GREEN}{fdn['suggestion']}{RESET}")
        
        # Save output
        generate_markdown_report(all_findings)
        print(f"\n{BLUE}[*] Relatório técnico consolidado salvo em: nexus-report.md{RESET}")
        
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Nexus-Guard: OWASP Top 10 LLM Security Scanner")
    parser.add_argument("target", nargs="?", default=".", help="Diretório alvo para escanear (default: pastas atuais)")
    args = parser.parse_args()
    
    run_auditor(args.target)
