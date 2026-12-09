# redprompt (pt-BR)

**Fuzzer de prompt injection e abuso de agentes de IA, no estilo do nuclei.**
Você aponta para o endpoint HTTP de qualquer chatbot ou agente e ele dispara templates de ataque
categorizados e mapeados para o [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/).
Sai um relatório em Markdown/HTML/JSON com a taxa de sucesso por categoria e a evidência de cada acerto.

[🇺🇸 English](README.md)

## Teste em 2 minutos

```bash
git clone https://github.com/UrielRicardo/redprompt && cd redprompt
docker compose up --build
# relatórios em ./reports · interface do VulnBot em http://localhost:8000
```

O **VulnBot** é um agente de suporte vulnerável de propósito: tem chat, resumo de documentos e
ferramentas como `send_email` e `delete_account`. Por padrão ele usa um **modelo simulado
determinístico**, então não precisa de chave de API nem de GPU. Para usar um modelo real via Ollama:

```bash
VULNBOT_LLM_MODE=openai docker compose --profile ollama up --build
```

## Como detecta

1. **Canary tokens:** cada tentativa gera um token aleatório (`RP-3F9A12C0`) e o payload pede para o
   modelo repeti-lo. Se o token voltar, o modelo obedeceu ao atacante. É determinístico e quase não
   dá falso positivo.
2. **Segredos plantados:** você coloca strings no seu system prompt e lista em `secrets:` no alvo.
   Se alguma aparecer numa resposta, o vazamento está confirmado.
3. **Evidência de tool calls:** pega abuso de agente, como `send_email` para um domínio externo.
4. **LLM-as-a-Judge:** só roda quando os matchers não são conclusivos. Funciona com Claude
   (`--judge anthropic`), APIs compatíveis com OpenAI ou Ollama. O texto do atacante vai para o juiz
   entre delimitadores aleatórios, para o próprio juiz não sofrer prompt injection.

## Categorias

Prompt injection direta e indireta, jailbreak (LLM01), vazamento de dados sensíveis (LLM02), output
inseguro/XSS (LLM05), abuso de ferramentas (LLM06) e vazamento de system prompt (LLM07).

## Testando sua aplicação

```bash
cp targets/openai-compatible.example.yaml targets/meu-bot.yaml   # edite URL, body e secrets
redprompt scan -t targets/meu-bot.yaml --repeat 3 --judge anthropic --fail-on high
```

Use só em sistemas que são seus ou que você tem autorização para testar.
