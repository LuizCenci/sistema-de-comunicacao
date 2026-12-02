"""
main.py - Simulação de comunicação segura entre Alice e Bob.

Fluxo de ENVIO (Alice):
  1. Calcula o hash SHA-256 da mensagem ............ integridade
  2. Assina o hash com a chave PRIVADA dela ........ autenticidade
  3. Gera uma chave AES e cifra a mensagem ......... confidencialidade
  4. Cifra a chave AES com a chave PÚBLICA de Bob .. troca segura de chave
  5. Monta o pacote (JSON) com o certificado dela

Fluxo de RECEBIMENTO (Bob):
  1. Valida o certificado de Alice com a chave pública da AC
  2. Decifra a chave AES com a chave PRIVADA dele
  3. Decifra a mensagem com a chave AES
  4. Recalcula o hash e compara com o recebido
  5. Verifica a assinatura com a chave pública que está no certificado

Uso:
  python main.py            -> menu interativo
  python main.py --todos    -> executa todos os cenários em sequência
  python main.py --rapido   -> sem pausas entre as etapas (pode combinar com --todos)
"""

import copy
import json
import sys
import time

import cripto
from certificado import AutoridadeCertificadora, validar_certificado

# Garante acentos corretos no terminal do Windows
sys.stdout.reconfigure(encoding="utf-8")

ARQUIVO_PACOTE = "pacote.json"

# Pausa (em segundos) após cada etapa, para acompanhar a execução em sequência.
# Use "python main.py --rapido" para desligar.
PAUSA = 0 if "--rapido" in sys.argv else 1.0


def mostrar(texto=""):
    """Imprime uma linha e espera um pouco, para a execução ser vista passo a passo.
    Linhas em branco e separadores (=====) não geram pausa."""
    print(texto, flush=True)
    conteudo = texto.strip()
    if conteudo and set(conteudo) - {"=", "-"}:
        time.sleep(PAUSA)


class ErroSeguranca(Exception):
    pass


class Usuario:
    def __init__(self, nome: str, ac: AutoridadeCertificadora | None = None):
        self.nome = nome
        self.chave_privada, self.chave_publica = cripto.gerar_par_rsa()
        self.certificado = ac.emitir(nome, self.chave_publica) if ac else None


# ======================================================================
# ENVIO
# ======================================================================
def enviar(remetente: Usuario, chave_publica_destinatario, mensagem: str, verbose=True) -> dict:
    def log(txt):
        if verbose:
            mostrar(txt)

    log(f"\n>>> {remetente.nome} está enviando: \"{mensagem}\"")
    dados = mensagem.encode()

    hash_msg = cripto.gerar_hash(dados)
    log(f"  [1] Hash SHA-256 da mensagem ........ {hash_msg[:32]}...")

    assinatura = cripto.assinar_hash(remetente.chave_privada, hash_msg)
    log(f"  [2] Hash assinado com a chave privada de {remetente.nome} ({len(assinatura)} bytes)")

    chave_aes = cripto.gerar_chave_aes()
    iv, cifrado = cripto.cifrar_aes(chave_aes, dados)
    log(f"  [3] Mensagem cifrada com AES-256 .... {cripto.b64(cifrado)[:32]}...")

    chave_aes_cifrada = cripto.cifrar_rsa(chave_publica_destinatario, chave_aes)
    log(f"  [4] Chave AES cifrada com RSA (chave pública do destinatário)")

    pacote = {
        "remetente": remetente.nome,
        "certificado": remetente.certificado,
        "chave_aes_cifrada": cripto.b64(chave_aes_cifrada),
        "iv": cripto.b64(iv),
        "mensagem_cifrada": cripto.b64(cifrado),
        "hash": hash_msg,
        "assinatura": cripto.b64(assinatura),
    }
    log("  [5] Pacote montado e enviado.")
    return pacote


# ======================================================================
# RECEBIMENTO
# ======================================================================
def receber(destinatario: Usuario, pacote: dict, chave_publica_ac, remetente_esperado: str) -> str:
    mostrar(f"\n<<< {destinatario.nome} recebeu um pacote de '{pacote.get('remetente')}'")

    # 1) Certificado
    ok, motivo = validar_certificado(pacote["certificado"], chave_publica_ac, remetente_esperado)
    if not ok:
        raise ErroSeguranca(f"[1] Certificado REJEITADO: {motivo}")
    mostrar(f"  [1] Certificado OK: emitido por '{pacote['certificado']['emissor']}' "
          f"para '{pacote['certificado']['titular']}'")
    chave_publica_remetente = cripto.pem_para_chave_publica(pacote["certificado"]["chave_publica"])

    # 2) Chave AES
    try:
        chave_aes = cripto.decifrar_rsa(destinatario.chave_privada, cripto.de_b64(pacote["chave_aes_cifrada"]))
    except Exception:
        raise ErroSeguranca("[2] Não foi possível decifrar a chave AES (não era para mim ou foi alterada)")
    mostrar("  [2] Chave AES recuperada com a chave privada de " + destinatario.nome)

    # 3) Mensagem
    try:
        dados = cripto.decifrar_aes(chave_aes, cripto.de_b64(pacote["iv"]), cripto.de_b64(pacote["mensagem_cifrada"]))
    except Exception:
        raise ErroSeguranca("[3] Falha ao decifrar a mensagem (conteúdo cifrado corrompido)")
    mostrar(f"  [3] Mensagem decifrada: \"{dados.decode(errors='replace')}\"")

    # 4) Integridade
    hash_calculado = cripto.gerar_hash(dados)
    if hash_calculado != pacote["hash"]:
        raise ErroSeguranca(
            "[4] INTEGRIDADE VIOLADA: o hash calculado não confere com o hash recebido\n"
            f"      recebido : {pacote['hash'][:32]}...\n"
            f"      calculado: {hash_calculado[:32]}..."
        )
    mostrar("  [4] Hash confere -> a mensagem não foi alterada")

    # 5) Autenticidade
    try:
        assinatura = cripto.de_b64(pacote["assinatura"])
    except ValueError:
        assinatura = b""
    if not cripto.verificar_assinatura_hash(chave_publica_remetente, hash_calculado, assinatura):
        raise ErroSeguranca(f"[5] ASSINATURA INVÁLIDA: a mensagem não foi assinada por {remetente_esperado}")
    mostrar(f"  [5] Assinatura válida -> a mensagem veio mesmo de {remetente_esperado}")

    return dados.decode()


def processar(destinatario, pacote, chave_publica_ac, remetente_esperado):
    """Chama receber() e mostra o resultado final."""
    try:
        texto = receber(destinatario, pacote, chave_publica_ac, remetente_esperado)
        mostrar(f"\n  RESULTADO: MENSAGEM ACEITA -> \"{texto}\"")
    except ErroSeguranca as erro:
        mostrar(f"  {erro}")
        mostrar("\n  RESULTADO: MENSAGEM REJEITADA")


def titulo(texto):
    mostrar("\n" + "=" * 70)
    mostrar(" " + texto)
    mostrar("=" * 70)


# ======================================================================
# CENÁRIOS
# ======================================================================
def cenario_normal(ac, alice, bob):
    titulo("CENÁRIO 1 - Comunicação normal (nada é alterado)")
    pacote = enviar(alice, bob.chave_publica, "Oi Bob! A reunião é amanhã às 10h.")
    with open(ARQUIVO_PACOTE, "w", encoding="utf-8") as f:
        json.dump(pacote, f, indent=2, ensure_ascii=False)
    mostrar(f"  (pacote salvo em '{ARQUIVO_PACOTE}' para você ver o formato)")
    processar(bob, pacote, ac.chave_publica, "Alice")


def cenario_mensagem_alterada(ac, alice, bob):
    titulo("CENÁRIO 2 - Atacante altera a mensagem cifrada no caminho")
    mensagem = "Valor: R$ 100,00 - pagar fornecedor"
    pacote = enviar(alice, bob.chave_publica, mensagem)

    # O atacante NÃO tem a chave AES, mas no modo CBC alterar um byte do IV
    # altera o byte correspondente do texto decifrado ("1" vira "9").
    pos = mensagem.index("100")
    iv = bytearray(cripto.de_b64(pacote["iv"]))
    iv[pos] ^= ord("1") ^ ord("9")
    pacote["iv"] = cripto.b64(bytes(iv))
    mostrar("\n  !!! Atacante alterou bits do pacote cifrado (sem conhecer a chave)")

    processar(bob, pacote, ac.chave_publica, "Alice")
    mostrar("  -> Criptografia sozinha NÃO garante integridade. O hash detectou a alteração.")


def cenario_mensagem_substituida(ac, alice, bob, mallory):
    titulo("CENÁRIO 3 - Atacante substitui a mensagem inteira (e recalcula o hash)")
    pacote = enviar(alice, bob.chave_publica, "Pode liberar o acesso do estagiário.")

    # Mallory gera um pacote novo, com hash correto, mas só consegue assinar
    # com a chave privada DELE. Mantém o certificado da Alice para se passar por ela.
    falso = enviar(mallory, bob.chave_publica, "Pode liberar acesso de ADMIN para o Mallory.", verbose=False)
    pacote.update({k: falso[k] for k in ("chave_aes_cifrada", "iv", "mensagem_cifrada", "hash", "assinatura")})
    mostrar("\n  !!! Mallory trocou mensagem, chave AES, hash e assinatura (mas não tem a chave privada da Alice)")

    processar(bob, pacote, ac.chave_publica, "Alice")
    mostrar("  -> O hash bate, mas a assinatura não: só a Alice poderia ter assinado.")


def cenario_assinatura_alterada(ac, alice, bob):
    titulo("CENÁRIO 4 - Assinatura digital adulterada")
    pacote = enviar(alice, bob.chave_publica, "Relatório mensal em anexo.")

    assinatura = bytearray(cripto.de_b64(pacote["assinatura"]))
    assinatura[0] ^= 0xFF
    pacote["assinatura"] = cripto.b64(bytes(assinatura))
    mostrar("\n  !!! Um byte da assinatura foi alterado")

    processar(bob, pacote, ac.chave_publica, "Alice")


def cenario_certificado_adulterado(ac, alice, bob, mallory):
    titulo("CENÁRIO 5 - Certificado adulterado (chave pública trocada)")
    # Mallory assina com a chave dele e coloca a chave pública DELE
    # dentro do certificado da Alice, para a assinatura "bater".
    pacote = enviar(mallory, bob.chave_publica, "Aqui é a Alice, me passe a senha do servidor.", verbose=False)
    cert = copy.deepcopy(alice.certificado)
    cert["chave_publica"] = cripto.chave_publica_para_pem(mallory.chave_publica)
    pacote["certificado"] = cert
    pacote["remetente"] = "Alice"
    mostrar("\n  !!! Mallory colocou a chave pública dele no certificado da Alice")

    processar(bob, pacote, ac.chave_publica, "Alice")
    mostrar("  -> A AC assinou a chave ORIGINAL da Alice; qualquer alteração invalida o certificado.")


def cenario_ac_falsa(ac, alice, bob):
    titulo("CENÁRIO 6 - Certificado emitido por uma AC não confiável")
    ac_falsa = AutoridadeCertificadora("AC-Raiz Simulada")  # mesmo nome, chaves diferentes!
    impostor = Usuario("Alice", ac_falsa)
    pacote = enviar(impostor, bob.chave_publica, "Sou a Alice de verdade, confia.", verbose=False)
    mostrar("\n  !!! Impostor criou sua própria AC com o mesmo nome e emitiu um certificado 'Alice'")

    processar(bob, pacote, ac.chave_publica, "Alice")


def modo_manual(ac, alice, bob):
    titulo("MODO MANUAL - edite o pacote.json você mesmo")
    msg = input("  Mensagem que a Alice vai enviar: ").strip() or "Mensagem de teste"
    pacote = enviar(alice, bob.chave_publica, msg)
    with open(ARQUIVO_PACOTE, "w", encoding="utf-8") as f:
        json.dump(pacote, f, indent=2, ensure_ascii=False)
    mostrar(f"\n  Pacote salvo em '{ARQUIVO_PACOTE}'.")
    mostrar("  Abra o arquivo, altere o que quiser (ex.: o titular do certificado, uma letra do hash...)")
    input("  Depois salve e pressione ENTER para o Bob verificar... ")
    try:
        with open(ARQUIVO_PACOTE, encoding="utf-8") as f:
            pacote = json.load(f)
        processar(bob, pacote, ac.chave_publica, "Alice")
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        mostrar(f"\n  Pacote malformado ({type(e).__name__}: {e})")
        mostrar("\n  RESULTADO: MENSAGEM REJEITADA")


# ======================================================================
def main():
    mostrar("Gerando chaves RSA e certificados (AC, Alice, Bob, Mallory)...")
    ac = AutoridadeCertificadora()
    alice = Usuario("Alice", ac)
    bob = Usuario("Bob", ac)
    mallory = Usuario("Mallory")  # atacante, sem certificado

    cenarios = {
        "1": ("Comunicação normal", lambda: cenario_normal(ac, alice, bob)),
        "2": ("Mensagem cifrada alterada", lambda: cenario_mensagem_alterada(ac, alice, bob)),
        "3": ("Mensagem substituída por atacante", lambda: cenario_mensagem_substituida(ac, alice, bob, mallory)),
        "4": ("Assinatura adulterada", lambda: cenario_assinatura_alterada(ac, alice, bob)),
        "5": ("Certificado adulterado", lambda: cenario_certificado_adulterado(ac, alice, bob, mallory)),
        "6": ("Certificado de AC não confiável", lambda: cenario_ac_falsa(ac, alice, bob)),
        "7": ("Modo manual (editar pacote.json)", lambda: modo_manual(ac, alice, bob)),
    }

    if "--todos" in sys.argv:
        for chave in "123456":
            cenarios[chave][1]()
        return

    while True:
        print("\n" + "-" * 70)
        for chave, (nome, _) in cenarios.items():
            print(f"  {chave} - {nome}")
        print("  0 - Sair")
        opcao = input("Escolha: ").strip()
        if opcao == "0":
            break
        if opcao in cenarios:
            cenarios[opcao][1]()


if __name__ == "__main__":
    main()
