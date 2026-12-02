# Sistema de Comunicação Segura entre Usuários (Alice e Bob)

Trabalho Prático 2 – Segurança e Auditoria de Sistemas.

Simula a troca segura de mensagens entre Alice e Bob usando:

| Técnica | Algoritmo | Garante |
|---|---|---|
| Hash | SHA-256 | **Integridade**: a mensagem não foi alterada |
| Criptografia simétrica | AES-256 (CBC) | **Confidencialidade**: só quem tem a chave lê |
| Criptografia assimétrica | RSA-2048 (OAEP) | **Troca segura da chave AES** |
| Assinatura digital | RSA-2048 (PSS) sobre o hash | **Autenticidade**: foi a Alice quem enviou |
| Certificado digital (JSON) | assinado por uma AC simulada | **Identidade**: a chave pública é mesmo da Alice |

## Como executar

```powershell
pip install -r requirements.txt
python main.py           # menu interativo
python main.py --todos   # roda todos os cenários de uma vez
python main.py --rapido  # sem pausas entre as etapas (combina com --todos)
```

Por padrão há uma pausa de 1 segundo após cada etapa, para acompanhar a
execução passo a passo. O tempo é ajustado na constante `PAUSA` em `main.py`.

## Arquivos

- `cripto.py`: funções de hash, AES, RSA e assinatura (uma função por operação).
- `certificado.py`: Autoridade Certificadora simulada; emite e valida certificados JSON.
- `main.py`: usuários, envio, recebimento e os cenários de ataque.
- `pacote.json`: gerado ao rodar; mostra o pacote que trafega entre Alice e Bob.

## Fluxo

**Alice (envio)**
1. Calcula o `hash` SHA-256 da mensagem.
2. Assina o hash com a **sua chave privada**, gerando a `assinatura`.
3. Gera uma chave AES aleatória e cifra a mensagem (`mensagem_cifrada` + `iv`).
4. Cifra a chave AES com a **chave pública do Bob** (`chave_aes_cifrada`).
5. Envia o pacote junto com o seu `certificado`.

**Bob (recebimento)**
1. Valida o certificado com a chave pública da AC (assinatura, validade, titular).
2. Decifra a chave AES com a **sua chave privada**.
3. Decifra a mensagem com a chave AES.
4. Recalcula o hash e compara com o recebido, o que verifica a **integridade**.
5. Verifica a assinatura com a chave pública do certificado, o que verifica a **autenticidade**.

Se qualquer etapa falhar, a mensagem é **rejeitada**.

## Cenários demonstrados

| # | Ataque | Onde é detectado |
|---|---|---|
| 1 | Nenhum (comunicação normal) | Mensagem aceita |
| 2 | Bits do pacote cifrado alterados ("R$ 100" vira "R$ 900") | Etapa 4: hash |
| 3 | Mensagem inteira substituída, com hash recalculado | Etapa 5: assinatura |
| 4 | Assinatura adulterada | Etapa 5: assinatura |
| 5 | Chave pública trocada dentro do certificado | Etapa 1: certificado |
| 6 | Certificado emitido por uma AC falsa | Etapa 1: certificado |
| 7 | Modo manual: você edita o `pacote.json` | Depende da alteração |

O cenário 2 mostra que **cifrar não basta**: o atacante muda o conteúdo sem
conhecer a chave, e só o hash percebe. O cenário 3 mostra que **o hash
sozinho também não basta**: o atacante recalcula o hash, mas não consegue
assinar sem a chave privada da Alice.

## Simplificações (por ser didático)

- O certificado é um JSON simples, não um X.509 real.
- As chaves ficam só na memória e são geradas a cada execução.
- O hash vai aberto no pacote para facilitar a demonstração. Em sistemas
  reais costuma-se usar AES-GCM (cifra autenticada) e não expor o hash da
  mensagem em claro.
