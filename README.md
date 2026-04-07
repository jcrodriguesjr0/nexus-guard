# 🛡️ Nexus-Guard: AI Security Auditor

[🇺🇸 English](#english) | [🇧🇷 Português](#português)

---

<a name="english"></a>
## 🇺🇸 English Version

**Nexus-Guard** is a static analysis security tool designed specifically for Artificial Intelligence Agents and LLM Applications. It scans the codebase automatically detecting vulnerabilities aligned with the **OWASP Top 10 for Large Language Models (2025)**.

### 🌟 Key Features
- **Secret Scanner:** Prevents API Keys exfiltration (OpenAI, Anthropic, Gemini, HuggingFace) by intercepting them before git commits.
- **Prompt Analyzer:** Detects missing delimiters and known prompt-injection triggers (e.g., *ignore all previous instructions/jailbreak mockups*) inside your `.py` or `.md` files.
- **Supply Chain Auditor:** Reads your `requirements.txt` / `pyproject.toml` searching for IA libraries (like Langchain) with known unpatched Vulnerabilities (CVE).
- **Auto Report:** Outputs colored terminal logs and a compiled `nexus-report.md` artifact.

### 💻 Quick Start
```bash
# Scan a specific directory
python3 main.py ./agents_folder/

# Scan the entire current repository
python3 main.py .
```

---

<a name="português"></a>
## 🇧🇷 Versão em Português

O **Nexus-Guard** é uma linter local focado em segurança de Agentes Autônomos de Inteligência Artificial. Ele escaneia silenciosamente seu projeto detectando buracos antes que o seu LLM vaze dados críticos baseado no **OWASP Top 10 for Large Language Models (2025)**.

### 🌟 O que ele detecta?
- **Vazamento de Segredos:** Scaneia o código via Regex e trava qualquer ocorrência de chaves puras (OpenAI, Anthropic, Gemini, HuggingFace).
- **Injeção de Prompt (Prompt Injection):** Alerta a ausência de delimitadores seguros e rastreia vetores abertos (ex: *ignore todas instruções anteriores/jailbreak*) na estrutura viva do seu Agent.
- **Auditor de Depedências (LLM Supply Chain):** Vasculha seu `requirements.txt` reportando versões conhecidas do `langchain` ou `openai` que sofrem de brechas documentadas em CVEs.
- **Geração de Markdown:** Além do log colorido no terminal, entrega um relatório unificado via markdown.

### 💻 Uso Rápido
```bash
# Auditar uma pasta específica
python3 main.py ./pasta_dos_agentes/

# Auditar o repositório atual inteiro
python3 main.py .
```
