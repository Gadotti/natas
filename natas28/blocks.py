#!/usr/bin/env python3
"""
blocks.py - Decodifica base64 e exibe o conteudo em blocos hexadecimais.

Uso:
    # uma amostra direto na linha de comando
    python3 blocks.py "G+glEae6W/1XjA7v..."

    # varias amostras (com rotulo opcional "nome=base64")
    python3 blocks.py "vazia=G+gl..." "a10=G+gl..." "a16=G+gl..."

    # lendo do stdin (uma base64 por linha; "nome=base64" tambem funciona)
    cat amostras.txt | python3 blocks.py

    # mudar o tamanho do bloco (ex.: 8 bytes)
    python3 blocks.py -b 8 "G+gl..."
"""

import argparse
import base64
import binascii
import sys
from collections import Counter

# ---------------------------------------------------------------------------
# Payload hardcoded: edite esta lista com as amostras que quer analisar.
# Formato: (rotulo, base64). O padding '=' pode estar faltando, e corrigido.
# Usado por padrao quando o script roda sem argumentos de linha de comando.
# ---------------------------------------------------------------------------
# SAMPLES = [
#     ("vazia", "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPLof/YMma1yzL2UfjQXqQEop36O0aq+C10FxP/mrBQjq0eOsaH+JhosbBUGEQmz/to="),
#     ("a10",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPLAhy3ui8kLEVaROwiiI6Oec4pf+0pFACRndRda5Za71vNN8znGntzhH2ZQu87WJwI="),
#     ("a16",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPLAhy3ui8kLEVaROwiiI6OeiSUVjPxawG0iv9oLcsjxUad+jtGqvgtdBcT/5qwUI6tHjrGh/iYaLGwVBhEJs/7a"),
#     ("b16",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPJcgFy9Kftj4uxTZFMlx6iWs9rFmxcNnZYN+AhuIuR9ead+jtGqvgtdBcT/5qwUI6tHjrGh/iYaLGwVBhEJs/7a"),
#     ("a17",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPLAhy3ui8kLEVaROwiiI6OerfihrQF37R7K06x8EIKqnr36EFTsaFFc+W8qVURZGUeQT0sqvywtdoaqcqUxUclw"),
#     ("**", "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPI="),
#     ("AAAAAAAAAABBBBBBBBBBBBBBB' UNION SELECT 1,2 #", "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPJfIqcn9iVBmkZvmvU4kfmyoJC4NFttKCOsEQQsckkAU69c+ogKJV2lwOT+AuPWBo3Kgh4TRadxazSKP8/FkVrHQlejQ9qtqvLA46HXHOA90Xt7rKZV8pijIekOP3pg1Ng=")
# ]

# SAMPLES = [
#     ("AAAAAAAAAQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPL4BgT2vob2FOpzAEP0XyxgNzjDbGD3a0yZgDjV5p6SrTOTRfJIsXJzHJeBs48nZv2glSLzAc+dNqxwI/FllIxalznNkFIvp6hvlXc7Vvn4wA=="),
#     ("AAAAAAAAAAQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPJfIqcn9iVBmkZvmvU4kfmyNzjDbGD3a0yZgDjV5p6SrTc4w2xg92tMmYA41eaekq1zil/7SkUAJGd1F1rllrvW803zOcae3OEfZlC7ztYnAg=="),
# ]    

# SAMPLES = [
#     ("AAAAAAAAAAAAAAAAAAAAAAAAA",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPJfIqcn9iVBmkZvmvU4kfmy9WBUJHTJsGAxtf2jb2h6z6CVIvMBz502rHAj8WWUjFqXOc2QUi+nqG+VdztW+fjA"),
#     ("AAAAAAAAAAAAAAAAAAAAAAAAAB",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPJfIqcn9iVBmkZvmvU4kfmyLDUjMmcdN7gctKiX8dZeYHOKX/tKRQAkZ3UXWuWWu9bzTfM5xp7c4R9mULvO1icC"),
#     ("AAAAAAAAAAAAAAAAAAAAAAAAA%",   "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPJfIqcn9iVBmkZvmvU4kfmy9WBUJHTJsGAxtf2jb2h6z3OKX/tKRQAkZ3UXWuWWu9bzTfM5xp7c4R9mULvO1icC"),
# ]    

SAMPLES = [
    ("AAAAAAAAAABBBBBBBBBBBBBBB' UNION SELECT 1,2 #", "G+glEae6W/1XjA7vRm21nNyEco/c+J2TdR0Qp8dcjPJfIqcn9iVBmkZvmvU4kfmyoJC4NFttKCOsEQQsckkAU69c+ogKJV2lwOT+AuPWBo3Kgh4TRadxazSKP8/FkVrHQlejQ9qtqvLA46HXHOA90Xt7rKZV8pijIekOP3pg1Ng="),
]    


def fix_padding(s: str) -> str:
    """Re-adiciona o padding '=' que costuma ser perdido ao copiar/colar."""
    s = s.strip().replace(" ", "").replace("\n", "")
    return s + "=" * ((4 - len(s) % 4) % 4)


def decode_b64(s: str) -> bytes:
    try:
        return base64.b64decode(fix_padding(s), validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"base64 invalida: {e}") from e


def split_blocks(raw: bytes, bs: int):
    return [raw[i:i + bs] for i in range(0, len(raw), bs)]


def collect_samples(args):
    """Monta a lista (rotulo, base64).

    Prioridade: argumentos de linha de comando > stdin > SAMPLES hardcoded.
    """
    raw_items = list(args.samples)
    if not raw_items and not sys.stdin.isatty():
        raw_items = [ln for ln in sys.stdin.read().splitlines() if ln.strip()]

    # Sem argumentos e sem stdin: cai no array hardcoded.
    if not raw_items:
        return [(label, b64.strip()) for label, b64 in SAMPLES]

    samples = []
    for i, item in enumerate(raw_items):
        item = item.strip()
        # O '=' de padding fica sempre no fim; um '=' de rotulo aparece antes
        # disso. Removendo o padding final, se ainda sobrar '=' e separador.
        if "=" in item.rstrip("="):
            label, b64 = item.split("=", 1)
            samples.append((label.strip(), b64.strip()))
        else:
            samples.append((f"amostra{i}", item))
    return samples


def main():
    p = argparse.ArgumentParser(description="Decodifica base64 e mostra blocos em hex.")
    p.add_argument("samples", nargs="*",
                   help="uma ou mais strings base64; aceita 'rotulo=base64'")
    p.add_argument("-b", "--block-size", type=int, default=16,
                   help="tamanho do bloco em bytes (padrao: 16)")
    p.add_argument("--no-shared", action="store_true",
                   help="nao marcar blocos compartilhados entre amostras")
    args = p.parse_args()

    samples = collect_samples(args)
    if not samples:
        p.error("forneca pelo menos uma string base64 (argumento ou stdin).")

    bs = args.block_size

    # decodifica tudo primeiro
    decoded = []
    for label, b64 in samples:
        try:
            raw = decode_b64(b64)
        except ValueError as e:
            print(f"[{label}] ERRO: {e}", file=sys.stderr)
            continue
        decoded.append((label, raw, split_blocks(raw, bs)))

    # conta quantas amostras distintas contem cada bloco (para marcar repeticoes
    # que se repetem entre amostras diferentes, indicio de prefixo/sufixo fixo)
    block_in_samples = Counter()
    if len(decoded) > 1 and not args.no_shared:
        for _, _, blocks in decoded:
            for b in set(blocks):
                block_in_samples[b] += 1

    width = max((len(lbl) for lbl, _, _ in decoded), default=8)

    for label, raw, blocks in decoded:
        rem = len(raw) % bs
        nota = "" if rem == 0 else f"  (ultimo bloco com {rem} bytes)"
        print(f"{label:<{width}} -> {len(raw)} bytes, "
              f"{len(raw) / bs:.2f} blocos de {bs}B{nota}")

        # tambem detecta blocos repetidos DENTRO da propria amostra (sinal de ECB)
        internos = {b for b, c in Counter(blocks).items() if c > 1}

        for idx, b in enumerate(blocks):
            marcas = []
            if b in internos:
                marcas.append("rep-interno")
            if block_in_samples.get(b, 0) > 1:
                marcas.append(f"compartilhado x{block_in_samples[b]}")
            tag = f"   <-- {', '.join(marcas)}" if marcas else ""
            print(f"   bloco {idx}: {b.hex()}{tag}")
        print()


if __name__ == "__main__":
    main()