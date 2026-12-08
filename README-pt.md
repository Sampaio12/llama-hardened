# llama-hardened

Uma árvore parcial endurecida do [llama.cpp](https://github.com/ggml-org/llama.cpp),
construída a partir de uma auditoria do commit upstream
`7258196bf3df9cd7d78e8a00111f5412cf8c55da`.

**Crédito ao upstream:** todo o código original pertence ao
[ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp), licença MIT,
© 2023-2026 The ggml authors. Veja [LICENSE](LICENSE). Este repositório
**não** é o projeto upstream e não é afiliado a ele: é uma camada de
endurecimento — uma cópia corrigida de um arquivo Python, um conjunto de
diffs unificados para as correções em C++, pequenas bibliotecas auxiliares
independentes, documentação de cada achado da auditoria e testes.
**Apenas um arquivo upstream é copiado por inteiro**
(`patched/gguf-py/gguf/gguf_reader.py`, corrigido); todo o resto é diff,
documentação ou código novo escrito para este projeto.

English: [README.md](README.md)

## O que foi auditado

Commit upstream `7258196bf3df9cd7d78e8a00111f5412cf8c55da`, lido em modo
somente-leitura. Nenhum código upstream foi executado. Os achados cobrem:

- **Conversão / Python** — `trust_remote_code=True` (RCE), path traversal
  via weight-map, downloads sem verificação de hash, fetches sem limite,
  `std::stoi`/`std::regex` inseguros sobre strings remotas, arquivos
  parciais seguindo symlinks, checagens fracas de caminho no cache HF,
  SSRF.
- **GGUF / parsing de modelo** — leituras sem checagem em `gguf_reader.py`
  (arquivo truncado → loop de 1e9 iterações/OOM), abort por token
  duplicado, mmap sem defesa contra truncamento, `general.alignment` sem
  teto, preenchimento silencioso com zeros de leituras truncadas,
  alocações de 4 GiB a partir de comprimentos não confiáveis.
- **Servidor HTTP** — servidor sem autenticação por padrão, CORS `*` com
  credenciais, `/props` vazando o código de compartilhamento do
  llama-connect, `POST /models` do roteador disparando downloads
  arbitrários do Hugging Face, sem limites de taxa ou tamanho, IDs
  previsíveis, downgrade de TLS.
- **CLI / templates / gramática** — **F1 (CRÍTICO)**: recursão infinita
  em `build_repetition` num schema comum de array tipado sem `maxItems`;
  `range()` e repetição de string sem limite no Jinja; filas do servidor
  sem limite; sem limite de profundidade de aninhamento de JSON; overflows
  de inteiro.

Evidência completa (arquivo:linha para cada achado): [AUDIT.md](AUDIT.md).

## O que há neste repositório

| Caminho | O que é |
|---|---|
| `patched/gguf-py/gguf/gguf_reader.py` | O único arquivo upstream copiado, com verificações GGUF H1/H2 e limites de recursos H3. Substituto direto (drop-in) numa árvore `gguf-py`. |
| `python/llama_hardening/` | Auxiliares Python só-stdlib: validação de weight-map, scanner de `trust_remote_code`, downloads limitados e com verificação SHA-256, política anti-SSRF. |
| `cpp/include/llama_hardening.hpp` | Auxiliares C++ header-only: `safe_stoi`, `build_repetition` iterativo, tetos de range/repetição do Jinja, comparação de chave em tempo constante, `safe_read_string_len`. |
| `cpp/tests/test_hardening.cpp` | Programa de testes dos auxiliares C++. |
| `patches/` | 10 diffs unificados das correções C++, cada um verificado contra o código upstream auditado. Aplicar com `git apply`. |
| `tests/test_llama_hardened.py` | Suíte de testes Python (só stdlib). |
| `AUDIT.md` | Todos os achados com evidência arquivo:linha. |
| `HARDENING.md` | O que cada correção faz e como usar. |
| `PATCHES.md` | Status por patch, método de verificação e lacunas conhecidas. |
| `SECURITY.md` / `CONTRIBUTING.md` | Política de divulgação e regras de contribuição. |

## Início rápido

```bash
# Auxiliares Python (sem instalação; só stdlib)
PYTHONPATH=python python3 -m llama_hardening scan-trust path/to/conversion
PYTHONPATH=python python3 -m llama_hardening check-weight-map models/mymodel model-00001-of-00002.safetensors
PYTHONPATH=python python3 -m llama_hardening fetch https://example.com/model.gguf model.gguf sha256:<64-hex>

# Testes
python3 -m unittest discover -s tests -v  # 33 testes Python

# Testes dos auxiliares C++ (só o header novo é compilado — nunca código upstream)
g++ -std=c++17 -Wall -Wextra -I cpp/include cpp/tests/test_hardening.cpp -o /tmp/test_hardening
/tmp/test_hardening

# Aplicar os patches C++ num checkout upstream no commit auditado
cd llama.cpp   # no commit 7258196bf3df9cd7d78e8a00111f5412cf8c55da
git apply /path/to/llama-hardened/patches/*.diff
```

## O que isto NÃO faz

- Não compila o llama.cpp e não distribui modelo, servidor ou binários.
  Os patches C++ são correções em nível de fonte, para aplicar num
  checkout upstream e compilar lá.
- Não afirma que todo achado está corrigido em código. Algumas correções
  estão especificadas em [HARDENING.md](HARDENING.md) /
  [PATCHES.md](PATCHES.md) (com o contexto upstream exato que ainda precisa
  de um hunk), em vez de entregues como diff, quando o código ao redor não
  foi verificado linha por linha. Isso está marcado com honestidade.
- Não executa código de modelo, não carrega modelos e não contata nenhum
  servidor. Os auxiliares Python só validam e baixam com verificação.

## Segurança

Veja [SECURITY.md](SECURITY.md). Não abra issue pública para uma
vulnerabilidade neste trabalho de endurecimento — use o contato indicado lá.
