#!/usr/bin/env python3
"""
assemble.py - Remonta blocos hex em um valor base64 (e base64 + url-encode).

E o inverso do blocks.py: voce cola os blocos em hex no array BLOCKS,
o script concatena tudo e devolve:
    - o valor em base64
    - o mesmo valor em base64 + percent-encoding (pronto pro parametro query)

Uso:
    python3 assemble.py
"""

import base64
import urllib.parse

# ---------------------------------------------------------------------------
# Blocos hex hardcoded: edite esta lista. Cada item e um bloco em hex.
# Espacos, ':' e '-' sao ignorados, entao da pra colar com qualquer separador.
# A ordem da lista e a ordem em que os bytes sao concatenados.
# ---------------------------------------------------------------------------
# BLOCKS = [
#     "1be82511a7ba5bfd578c0eef466db59c",
#     "dc84728fdcf89d93751d10a7c75c8cf2",
#     "5f22a727f625419a466f9af53891f9b2",
#     "896de90884f86108b167f8b4aea5d763",
#     "917232051483e68e458fd066167b30a3"
# ]

BLOCKS = [
    "1be82511a7ba5bfd578c0eef466db59c",
    "dc84728fdcf89d93751d10a7c75c8cf2",
    "5f22a727f625419a466f9af53891f9b2",
    "af5cfa880a255da5c0e4fe02e3d6068d",
    "ca821e1345a7716b348a3fcfc5915ac7",
    "4257a343daadaaf2c0e3a1d71ce03dd1",
    "7b7baca655f298a321e90e3f7a60d4d8"
]


def clean_hex(s: str) -> str:
    """Remove separadores comuns e normaliza para uma string hex contigua."""
    for sep in (" ", ":", "-", "\n", "\t"):
        s = s.replace(sep, "")
    return s.lower()


def assemble(blocks) -> bytes:
    joined = "".join(clean_hex(b) for b in blocks)
    if len(joined) % 2 != 0:
        raise ValueError(
            f"numero impar de digitos hex ({len(joined)}); "
            "algum bloco esta incompleto?"
        )
    try:
        return bytes.fromhex(joined)
    except ValueError as e:
        raise ValueError(f"hex invalido: {e}") from e


def main():
    if not BLOCKS:
        print("BLOCKS esta vazio: edite a lista no topo do arquivo.")
        return

    raw = assemble(BLOCKS)
    b64 = base64.b64encode(raw).decode()
    b64_url = urllib.parse.quote(b64)

    print(f"bytes        : {len(raw)} "
          f"({len(raw) / 16:.2f} blocos de 16B)")
    print(f"hex          : {raw.hex()}")
    print(f"base64       : {b64}")
    print(f"base64+url   : {b64_url}")


if __name__ == "__main__":
    main()