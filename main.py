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

def generate_markdown_report(findings, target_dir, output_path="nexus-report.md"):
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("# 🛡️ Nexus-Guard: Multi-Agent Security Auditor Report\n\n")
        f.write("This report was automatically generated highlighting vulnerabilities mapped directly to the **OWASP Top 10 for LLM Applications 2025**.\n\n")
        
        if not findings:
            f.write("## ✅ Result\nNo vulnerabilities detected! The environment seems clean.\n")
            return
            
        f.write("## ⚠️ Vulnerabilities Detected\n\n")
        f.write("| Severity | Alert Type | Location (File:Line) | Description & Action |\n")
        f.write("|---|---|---|---|\n")
        
        for fdn in findings:
            sev_icon = "🔴" if fdn['severity'] == "CRITICAL" else "🟠" if fdn['severity'] == "HIGH" else "🟡"
            
            # Use relative path for cleaner report
            rel_path = os.path.relpath(fdn['file'], target_dir)
            line_info = f":{fdn['line']}" if 'line' in fdn else ""
            location = f"`{rel_path}{line_info}`"
            
            desc = fdn['description']
            if 'suggestion' in fdn:
                 desc += f"<br>**Defense Suggestion:** {fdn['suggestion']}"
                 
            f.write(f"| {sev_icon} {fdn['severity']} | {fdn['type']} | {location} | {desc} |\n")

def run_auditor(target_dir):
    # Resolve absolute path for the target
    abs_target = os.path.abspath(target_dir)
    
    print(f"\n{BLUE}[*] Booting Nexus-Guard AI Security Auditor{RESET}")
    print(f"[*] Target Scope: {abs_target}")
    
    all_findings = []
    scanned_files = 0
    start_time = time.time()
    
    for root, dirs, files in os.walk(abs_target):
        # Ignore git, cache and self generated dirs
        if '.git' in root or '__pycache__' in root:
            continue
            
        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext in ['.py', '.md', '.txt', '.json', '.yaml', '.yml', '.toml']:
                filepath = os.path.join(root, file)
                scanned_files += 1
                
                # Run modular scanners
                all_findings.extend(scan_file_for_secrets(filepath))
                all_findings.extend(scan_file_for_prompts(filepath))
                all_findings.extend(scan_dependencies(filepath))
                
    elapsed = time.time() - start_time
    
    print(f"\n{GREEN}[+] Audit successfully finished in {elapsed:.2f} seconds.{RESET}")
    print(f"[*] Files scanned: {scanned_files}")
    
    if not all_findings:
        print(f"{GREEN}[✓] No OWASP Top 10 threats detected. Repository is secure.{RESET}")
    else:
        print(f"\n{YELLOW}[!] Detected {len(all_findings)} unpatched vulnerabilities:{RESET}")
        for i, fdn in enumerate(all_findings, 1):
            color = RED if fdn['severity'] in ["CRITICAL", "HIGH"] else YELLOW
            rel_path = os.path.relpath(fdn['file'], abs_target)
            line_info = f":{fdn['line']}" if 'line' in fdn else ""
            
            print(f"  {color}{i}. [{fdn['severity']}] {fdn['type']} -> {rel_path}{line_info}{RESET}")
            print(f"     Reason: {fdn['description']}")
            if 'suggestion' in fdn:
                print(f"     Defensive Tactic: {GREEN}{fdn['suggestion']}{RESET}")
        
        # Save output
        generate_markdown_report(all_findings, abs_target)
        print(f"\n{BLUE}[*] Compiled technical report dumped to: nexus-report.md{RESET}")
        
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Nexus-Guard: OWASP Top 10 LLM Security Scanner")
    parser.add_argument("target", nargs="?", default=".", help="Target directory to scan (default: current directory)")
    args = parser.parse_args()
    
    run_auditor(args.target)
