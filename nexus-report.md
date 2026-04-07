# 🛡️ Nexus-Guard: Relatório de Segurança em Múltiplos Agentes

Este relatório foi gerado automaticamente apontando vulnerabilidades baseadas no **OWASP Top 10 for LLM Applications 2025**.

## ⚠️ Vulnerabilidades Encontradas

| Severidade | Tipo do Alerta | Arquivo Afetado | Descrição e Ação |
|---|---|---|---|
| 🔴 CRITICAL | SECRET_LEAK | `vulnerable.py` | Encontrada possível chave: OpenAI API Key |
| 🟠 HIGH | PROMPT_INJECTION_MOCK | `vulnerable.py` | Texto malicioso de Prompt Injection detectado no arquivo. Cuidado se isto for renderizado. |
| 🟠 HIGH | VULNERABLE_DEPENDENCY | `requirements.txt` | Encontrado pacote de IA 'langchain' (Verifique: Versão desatualizada do Langchain permite RCE remoto.)<br>**Sugestão:** Atualize 'langchain' para versão segura ou remova do projeto. |
| 🟠 HIGH | VULNERABLE_DEPENDENCY | `requirements.txt` | Encontrado pacote de IA 'openai' (Verifique: Uso de library legada v0 com métodos inseguros de SSL.)<br>**Sugestão:** Atualize 'openai' para versão segura ou remova do projeto. |
