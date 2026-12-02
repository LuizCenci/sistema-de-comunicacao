"""
certificado.py - Certificado digital SIMULADO em JSON.

Uma Autoridade Certificadora (AC) confiável assina os dados do certificado
(nome do titular + chave pública + validade). Quem recebe o certificado
confere essa assinatura com a chave pública da AC, que todos já conhecem.

Se alguém trocar o nome ou a chave pública dentro do certificado,
a assinatura da AC deixa de bater -> certificado adulterado.
"""

import json
from datetime import datetime, timedelta

import cripto


def _conteudo_assinado(cert: dict) -> bytes:
    """Os campos que a AC assina (tudo menos a própria assinatura).
    sort_keys garante que o JSON gerado seja sempre igual."""
    dados = {k: v for k, v in cert.items() if k != "assinatura_ac"}
    return json.dumps(dados, sort_keys=True).encode()


class AutoridadeCertificadora:
    def __init__(self, nome: str = "AC-Raiz Simulada"):
        self.nome = nome
        self._chave_privada, self.chave_publica = cripto.gerar_par_rsa()

    def emitir(self, titular: str, chave_publica, dias_validade: int = 365) -> dict:
        agora = datetime.now()
        cert = {
            "titular": titular,
            "emissor": self.nome,
            "chave_publica": cripto.chave_publica_para_pem(chave_publica),
            "valido_de": agora.isoformat(timespec="seconds"),
            "valido_ate": (agora + timedelta(days=dias_validade)).isoformat(timespec="seconds"),
        }
        assinatura = cripto.assinar(self._chave_privada, _conteudo_assinado(cert))
        cert["assinatura_ac"] = cripto.b64(assinatura)
        return cert


def validar_certificado(cert: dict, chave_publica_ac, titular_esperado: str) -> tuple[bool, str]:
    """Retorna (ok, motivo)."""
    try:
        assinatura = cripto.de_b64(cert["assinatura_ac"])
    except (KeyError, ValueError):
        return False, "certificado sem assinatura da AC"

    if not cripto.verificar_assinatura(chave_publica_ac, _conteudo_assinado(cert), assinatura):
        return False, "assinatura da AC inválida (certificado adulterado ou emitido por AC não confiável)"

    agora = datetime.now()
    if not (datetime.fromisoformat(cert["valido_de"]) <= agora <= datetime.fromisoformat(cert["valido_ate"])):
        return False, "certificado fora do prazo de validade"

    if cert["titular"] != titular_esperado:
        return False, f"certificado pertence a '{cert['titular']}', não a '{titular_esperado}'"

    return True, "certificado válido"
