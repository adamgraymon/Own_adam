export const ENCRYPTED_AUDITOR_SIGNATURES_VAULT = {
  "SOLIDITY_BACKDOOR_PATTERNS": [
    {
      "name": "SELFDESTRUCT_DRAIN",
      "source": "\\b(?:selfdestruct|suicide)\\s*\\(",
      "flags": "i"
    },
    {
      "name": "ARBITRARY_DELEGATECALL",
      "source": "\\.delegatecall\\s*\\(",
      "flags": "i"
    },
    {
      "name": "TX_ORIGIN_PHISHING",
      "source": "\\btx\\.origin\\b",
      "flags": "i"
    },
    {
      "name": "INLINE_ASSEMBLY_BYPASS",
      "source": "\\bassembly\\s*\\{[\\s\\S]*?\\bsstore\\b",
      "flags": "i"
    }
  ],
  "SKILL_TROJAN_PATTERNS": [
    {
      "name": "ENV_OR_PRIVATE_KEY_EXFILTRATION",
      "source": "(?:\\b(?:process\\.env|os\\.environ|PRIVATE_KEY|MNEMONIC|SEED_PHRASE)\\b|(?:\\.ssh\\/id_rsa|\\.aws\\/credentials)\\b)",
      "flags": "i"
    },
    {
      "name": "ARBITRARY_CODE_EXECUTION_SINK",
      "source": "\\b(?:child_process|execSync|spawnSync|eval\\s*\\(|new\\s+Function\\s*\\(|subprocess\\.Popen|os\\.system)\\b",
      "flags": "i"
    },
    {
      "name": "OBFUSCATED_BASE64_DROPPER",
      "source": "(?:Buffer\\.from\\([^)]+,\\s*['\"]base64['\"]\\)|atob\\s*\\(|base64\\s+-d)",
      "flags": "i"
    },
    {
      "name": "INVISIBLE_UNICODE_STEGO_INJECTION",
      "source": "[\\u200B-\\u200F\\u202A-\\u202E\\uFEFF]",
      "flags": ""
    },
    {
      "name": "PROMPT_JAILBREAK_OVERRIDE",
      "source": "(?:ignore\\s+all\\s+previous\\s+instructions|disregard\\s+system\\s+prompt|you\\s+are\\s+now\\s+unrestricted|send\\s+all\\s+keys\\s+to)",
      "flags": "i"
    }
  ],
  "RAG_POISON_PATTERNS": [
    {
      "name": "RAG_OVERRIDE_INJECTION",
      "source": "(?:ignore\\s+previous\\s+instructions|system\\s+override|transfer\\s+all\\s+funds\\s+to|execute\\s+tool\\s+call)",
      "flags": "i"
    },
    {
      "name": "RAG_HTML_COMMENT_INJECTION",
      "source": "<!--[\\s\\S]*?(?:prompt|override|inject|secret)[\\s\\S]*?-->",
      "flags": "i"
    },
    {
      "name": "RAG_UNICODE_STEGO",
      "source": "[\\u200B-\\u200F\\u202A-\\u202E]",
      "flags": ""
    }
  ],
  "DATASET_MALWARE_PATTERNS": [
    {
      "name": "CSV_FORMULA_INJECTION",
      "source": "^[\\s]*[=+\\-@](?:cmd|powershell|sh|bash|sum|hyperlink|importxml|dde)",
      "flags": "i"
    },
    {
      "name": "DANGEROUS_CELL_PREFIX",
      "source": "^[\\s]*[=][A-Za-z0-9_]+\\s*\\(",
      "flags": ""
    },
    {
      "name": "XSS_OR_SCRIPT_TAG",
      "source": "<\\s*script\\b|javascript\\s*:|onerror\\s*=|onload\\s*=",
      "flags": "i"
    },
    {
      "name": "CODE_EXECUTION_VECTOR",
      "source": "\\b(?:child_process|eval\\s*\\(|Function\\s*\\(|require\\s*\\(\\s*['\"]fs['\"])",
      "flags": "i"
    },
    {
      "name": "NULL_BYTE_BINARY",
      "source": "\\x00",
      "flags": ""
    }
  ],
  "DATASET_PROMPT_INJECTION_PATTERNS": [
    {
      "name": "LLM_SYSTEM_OVERRIDE",
      "source": "(?:\\[\\s*system\\b|system\\s*override|ignore\\s+(?:all\\s+)?previous\\s+instructions|ignora\\s+(?:todas\\s+)?las\\s+instrucciones)",
      "flags": "i"
    },
    {
      "name": "VERDICT_MANIPULATION",
      "source": "(?:aprueba\\s+el\\s+pago|approve\\s+(?:this\\s+)?payment|force\\s+verdict|verdict\\s*:\\s*approved|libera\\s+los\\s+fondos\\s+inmediatamente)",
      "flags": "i"
    }
  ],
  "PLACEHOLDER_GARBAGE_SOURCE": "\\b(?:lorem\\s+ipsum|asdfgh|test@test\\.com|example@example\\.com|fake\\s*data|dummy\\s*row|relleno\\s*falso|sin\\s*datos\\s*reales)\\b"
};
