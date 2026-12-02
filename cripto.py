"""
cripto.py - Funções criptográficas básicas usadas pelo sistema.

Cada função faz UMA coisa, para ficar fácil de explicar:
  - Hash ................ SHA-256
  - Simétrica ........... AES-256 (modo CBC)
  - Assimétrica ......... RSA-2048 com OAEP (para cifrar a chave AES)
  - Assinatura digital .. RSA-2048 com PSS
"""

import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidSignature


# ----------------------------------------------------------------------
# Utilidades: converter bytes <-> texto (para caber no JSON)
# ----------------------------------------------------------------------
def b64(dados: bytes) -> str:
    return base64.b64encode(dados).decode()


def de_b64(texto: str) -> bytes:
    return base64.b64decode(texto)


# ----------------------------------------------------------------------
# 1) HASH (SHA-256) -> integridade
# ----------------------------------------------------------------------
def gerar_hash(dados: bytes) -> str:
    """Retorna o resumo SHA-256 em hexadecimal (64 caracteres)."""
    return hashlib.sha256(dados).hexdigest()


# ----------------------------------------------------------------------
# 2) CRIPTOGRAFIA SIMÉTRICA (AES-256-CBC) -> confidencialidade
# ----------------------------------------------------------------------
def gerar_chave_aes() -> bytes:
    """Chave aleatória de 256 bits (32 bytes)."""
    return os.urandom(32)


def cifrar_aes(chave: bytes, texto: bytes) -> tuple[bytes, bytes]:
    """Cifra com AES-CBC. Retorna (iv, texto_cifrado)."""
    iv = os.urandom(16)  # vetor de inicialização: diferente a cada mensagem
    preenchedor = padding.PKCS7(128).padder()  # AES trabalha em blocos de 16 bytes
    texto_preenchido = preenchedor.update(texto) + preenchedor.finalize()

    cifrador = Cipher(algorithms.AES(chave), modes.CBC(iv)).encryptor()
    return iv, cifrador.update(texto_preenchido) + cifrador.finalize()


def decifrar_aes(chave: bytes, iv: bytes, cifrado: bytes) -> bytes:
    decifrador = Cipher(algorithms.AES(chave), modes.CBC(iv)).decryptor()
    texto_preenchido = decifrador.update(cifrado) + decifrador.finalize()

    removedor = padding.PKCS7(128).unpadder()
    return removedor.update(texto_preenchido) + removedor.finalize()


# ----------------------------------------------------------------------
# 3) CRIPTOGRAFIA ASSIMÉTRICA (RSA) -> troca segura da chave AES
# ----------------------------------------------------------------------
def gerar_par_rsa():
    """Gera (chave_privada, chave_publica) RSA de 2048 bits."""
    privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return privada, privada.public_key()


def cifrar_rsa(chave_publica, dados: bytes) -> bytes:
    """Qualquer um cifra com a chave PÚBLICA do destinatário..."""
    return chave_publica.encrypt(
        dados,
        rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decifrar_rsa(chave_privada, dados: bytes) -> bytes:
    """...mas só o dono da chave PRIVADA consegue decifrar."""
    return chave_privada.decrypt(
        dados,
        rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# ----------------------------------------------------------------------
# 4) ASSINATURA DIGITAL (RSA-PSS) -> autenticidade
# ----------------------------------------------------------------------
_PSS = rsa_padding.PSS(
    mgf=rsa_padding.MGF1(hashes.SHA256()),
    salt_length=rsa_padding.PSS.MAX_LENGTH,
)


def assinar(chave_privada, dados: bytes) -> bytes:
    """O remetente assina com a SUA chave PRIVADA."""
    return chave_privada.sign(dados, _PSS, hashes.SHA256())


def verificar_assinatura(chave_publica, dados: bytes, assinatura: bytes) -> bool:
    """Qualquer um confere com a chave PÚBLICA do remetente."""
    try:
        chave_publica.verify(assinatura, dados, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# Versões que assinam DIRETAMENTE o hash SHA-256 já calculado
# (é assim que a assinatura digital funciona: assina-se o resumo, não o texto todo).
def assinar_hash(chave_privada, hash_hex: str) -> bytes:
    return chave_privada.sign(bytes.fromhex(hash_hex), _PSS, Prehashed(hashes.SHA256()))


def verificar_assinatura_hash(chave_publica, hash_hex: str, assinatura: bytes) -> bool:
    try:
        chave_publica.verify(assinatura, bytes.fromhex(hash_hex), _PSS, Prehashed(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ----------------------------------------------------------------------
# Conversão de chave pública <-> texto PEM (para colocar no certificado)
# ----------------------------------------------------------------------
def chave_publica_para_pem(chave_publica) -> str:
    return chave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def pem_para_chave_publica(pem: str):
    return serialization.load_pem_public_key(pem.encode())
