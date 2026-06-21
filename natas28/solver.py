#!/usr/bin/env python3
"""
============================================================================
 solver.py  — FASE DE RECONHECIMENTO do Natas 28  (versao comentada p/ estudo)
============================================================================

Objetivo desta fase: descobrir o FORMATO do texto claro que o servidor cifra,
SEM ainda atacar nada. Tudo que o exploit faz depois (cortar/remontar blocos)
depende de conhecer tres numeros:

    - tamanho do bloco         (block size)
    - tamanho do PREFIXO fixo  (o SQL antes do seu input)
    - tamanho/conteudo do SUFIXO fixo (o SQL depois do seu input)

Modelo do texto claro (o que descobriremos ser verdade):

    PREFIXO_fixo  ||  escape(SEU_INPUT)  ||  SUFIXO_fixo  ||  padding_PKCS#7
    [----------------------- isto e cifrado em AES-ECB, blocos de 16B -------]

----------------------------------------------------------------------------
COMO LER ESTE ARQUIVO:
  Cada funcao tem dois comentarios:
    [CODIGO]  -> o que a linha faz.
    [MANUAL]  -> como voce chegaria na MESMA conclusao so com o navegador,
                 sem rodar este script.
----------------------------------------------------------------------------
"""

import re
import sys
import base64
import urllib.parse
import requests

BASE = "http://natas28.natas.labs.overthewire.org"
USER = "natas28"
PASS = ""   # senha de acesso do desafio natas28

BS = 16
# FILLER  -> bytes "neutros" que usamos para empurrar/alinhar o input.
# MARKER  -> bytes "neutros" diferentes, so para enxergar blocos repetidos.
# Ambos precisam ser caracteres que o mysqli_real_escape_string NAO altera
# (evite \x00 \n \r \\ ' " \x1a). 'A' e 'Q' sao seguros.
FILLER = b"A"
MARKER = b"Q"

session = requests.Session()
session.auth = (USER, PASS)   # autenticacao HTTP basica (a mesma do navegador)


# ===========================================================================
# 1) ORACLE  —  "a maquina de cifrar" do desafio
# ===========================================================================
def oracle(data: bytes) -> bytes:
    """
    [CODIGO]
    Recebe um input cru, manda para o desafio e devolve o CIPHERTEXT cru.
    Passos:
      - POST do campo `query` em /index.php (allow_redirects=False para a
        gente conseguir LER o cabecalho de redirecionamento em vez de segui-lo).
      - O servidor responde 302 com Location: /search.php/?query=<BLOB>.
      - O <BLOB> e o ciphertext em base64 e por cima url-encode.
      - Desfazemos NA ORDEM INVERSA: primeiro unquote (tira url-encode),
        depois b64decode -> bytes crus.

    [MANUAL]  -- como reproduzir no navegador:
      1. Abra http://natas28.natas.labs.overthewire.org/ (login natas28 + senha).
      2. Digite seu texto no campo de busca e clique em buscar.
      3. Olhe a BARRA DE ENDERECO. Ela vira algo como:
             .../search.php/?query=Ym9ndXM...%2B%2F%3D
         Tudo depois de "query=" e o <BLOB>.
      4. Copie esse <BLOB>. Ele ESTA url-encoded (verá %2B, %2F, %3D...).
         Para "ler" os bytes, decode no Python SO PARA ANALISE:
             import base64, urllib.parse
             raw = base64.b64decode(urllib.parse.unquote("COLE_O_BLOB"))
      5. Pronto: `raw` e exatamente o que esta funcao devolve.

      EXEMPLO entrada/saida:
        input  = b""                (busca vazia)
        saida  = 80 bytes de ciphertext (5 blocos de 16) — voce ve isso pelo
                 len(raw) apos decodificar o blob da busca vazia.
    """
    r = session.post(f"{BASE}/index.php",
                     data={"query": data},
                     allow_redirects=False)

    enc = None
    loc = r.headers.get("Location", "")
    if "query=" in loc:
        enc = loc.split("query=", 1)[1]          # pega tudo depois de query=
    else:
        # fallback: em alguns casos o link vem no corpo HTML, nao no Location
        m = re.search(r'search\.php/?\?query=([^"\'&\s<]+)', r.text)
        if m:
            enc = m.group(1)

    if enc is None:
        raise RuntimeError(
            "Nao achei o parametro 'query' na resposta. "
            "Confira a senha (basic auth) e a URL."
        )

    enc = urllib.parse.unquote(enc)              # 1o: tira o url-encode
    return base64.b64decode(enc)                 # 2o: tira o base64 -> bytes


# ===========================================================================
# 2) BLOCK SIZE  —  qual o tamanho do bloco da cifra?
# ===========================================================================
def find_block_size() -> int:
    """
    [CODIGO]
    Mede o tamanho do bloco observando QUANDO o ciphertext cresce.
      - Cifra a busca vazia e guarda o comprimento `base`.
      - Vai adicionando 1 caractere por vez. Enquanto o total nao muda, o novo
        caractere ainda "cabe" no padding atual. No instante em que o
        comprimento PULA, o salto e exatamente 1 bloco.

    [MANUAL]  -- no navegador:
      Busque "", depois "A", "AA", "AAA"... e a cada vez anote len(raw) do blob.
      Você vai ver o comprimento ficar PARADO por um tempo e de repente saltar.
      O tamanho do salto e o tamanho do bloco.

      EXEMPLO (numeros reais que voce coletou antes):
        ""                 -> 80 bytes
        "A"*10             -> 80 bytes   (ainda nao saltou)
        "A"*16             -> 96 bytes   (saltou! 96 - 80 = 16)
        Conclusao: block size = 16.
    """
    base = len(oracle(b""))
    i = 1
    while True:
        n = len(oracle(FILLER * i))
        if n != base:
            return n - base       # o tamanho do salto == tamanho do bloco
        i += 1


# ===========================================================================
# 3) É ECB?  —  a propriedade que torna o ataque possivel
# ===========================================================================
def is_ecb(bs: int) -> bool:
    """
    [CODIGO]
    Cifra 4 blocos IGUAIS de FILLER. Em ECB, bloco-igual-de-entrada produz
    bloco-igual-de-saida (cada bloco e cifrado isoladamente, sem encadeamento).
    Entao, se houver blocos cifrados repetidos, e ECB.
    O teste compara: numero de blocos != numero de blocos UNICOS (set).

    [MANUAL]  -- no navegador:
      Busque uma string longa de caracteres iguais, ex. 32 a 64 'A'.
      Decodifique e quebre o raw em pedacos de 16. Se voce ver dois pedacos
      (em hex) IDENTICOS, e ECB.

      EXEMPLO: na sua analise inicial, os blocos de cauda
          a77e8ed1aabe0b5d05c4ffe6ac1423ab
          478eb1a1fe261a2c6c15061109b3feda
      apareciam REPETIDOS em posicoes diferentes, mesmo com blocos diferentes
      ANTES deles. Em CBC isso seria impossivel. Logo: ECB.
    """
    ct = oracle(FILLER * (bs * 4))
    blocks = [ct[i:i + bs] for i in range(0, len(ct), bs)]
    return len(blocks) != len(set(blocks))


# ===========================================================================
# 4) TAMANHO DO PREFIXO  —  quantos bytes de SQL vem ANTES do seu input
# ===========================================================================
def find_prefix_len(bs: int) -> int:
    """
    [CODIGO]
    Tecnica dos "dois blocos gemeos":
      Enviamos  FILLER*f + MARKER*(2*bs).
      Quando f for tal que (prefixo + f) seja multiplo de bs, os dois blocos
      de MARKER caem PERFEITAMENTE alinhados as fronteiras -> produzem dois
      blocos cifrados IDENTICOS e adjacentes.
      Varremos f de 0 a bs-1; ao achar os gemeos no indice j:
          prefixo + f == j*bs   =>   prefixo = j*bs - f

    [MANUAL]  -- no navegador, este e o passo mais importante de medir na mao:
      Repita o loop variando o numero de 'A' na frente de 32 'Q': (32 por que queremos 2 blocos e cada bloco tem 16 bytes - vem por parâmetro)
          "QQQ...Q"            (0 A + 32 Q)
          "A" + "QQQ...Q"      (1 A + 32 Q)
          "AA" + "QQQ...Q"     (2 A + 32 Q)  ... etc.
      Para cada um: decodifique e quebre em blocos de 16. Procure DOIS blocos
      em hex iguais e adjacentes.
      No primeiro f que faz surgir os gemeos, anote:
          f = quantos 'A' voce colocou
          j = indice onde os blocos gemeos comecam
      Entao:  prefixo = j*16 - f.

      EXEMPLO de leitura:
        Suponha que com f=10 'A' os blocos 3 e 4 saiam IDENTICOS.
        prefixo = 3*16 - 10 = 48 - 10 = 38 bytes.
        (Isto bate com o texto claro "SELECT * FROM data WHERE query LIKE '%",
         que tem exatamente 38 caracteres.)
    """
    marker = MARKER * (bs * 2)
    for f in range(bs):
        ct = oracle(FILLER * f + marker)
        blocks = [ct[i:i + bs] for i in range(0, len(ct), bs)]
        for j in range(len(blocks) - 1):
            if blocks[j] == blocks[j + 1]:
                return j * bs - f
    raise RuntimeError("Prefixo nao detectado (oraculo nao parece ECB?)")


# ===========================================================================
# 5) RECUPERAR O SUFIXO  —  qual SQL vem DEPOIS do seu input
# ===========================================================================
def recover_template(bs: int, prefix_len: int) -> bytes:
    """
    [CODIGO]
    Recupera, byte a byte, o texto fixo que vem logo apos o seu input
    (o sufixo). E o ataque classico "byte-at-a-time" do ECB:

      prefix_pad = bytes de FILLER para alinhar o prefixo numa fronteira.
      start      = indice do 1o bloco que e 100% nosso (apos o prefixo alinhado).

      Primeiro descobre o COMPRIMENTO do sufixo:
        vai aumentando o input ate o ciphertext ganhar +1 bloco; a diferenca
        revela quantos bytes de sufixo existiam.

      Depois, para cada posicao k do sufixo:
        - monta uma "moldura curta" (short) que deixa o byte-alvo do sufixo
          cair como ULTIMO byte de um bloco conhecido;
        - guarda o bloco cifrado alvo;
        - testa os 256 valores possiveis (short + known + palpite) ate o bloco
          cifrado bater. O palpite que casa E o byte do sufixo.
        - "desliza" e repete para o proximo byte.

      Para naturalmente quando chega na ASPA de fechamento: como o mysqli
      escapa a aspa, nenhum byte controlado consegue reproduzir uma aspa
      literal naquela posicao -> nenhum palpite casa -> paramos.
      Isso, por si so, ja revela que o sufixo termina em aspa.

    [MANUAL]  -- no navegador (mais trabalhoso, mas instrutivo p/ 1-2 bytes):
      Digamos prefix_pad = 10 (do passo 4). Para achar o 1o byte do sufixo:
        1. Busque "A"*10 + "A"*15  (ou seja, alinhe e deixe 15 A no bloco alvo).
           Isso empurra o 1o byte do sufixo para a ULTIMA posicao desse bloco.
           Anote o bloco cifrado alvo (o de indice `start`).
        2. Agora busque "A"*10 + "A"*15 + X, variando X entre os caracteres
           imprimiveis ' ', '%', '&', ... Para cada X, compare o MESMO bloco.
           Quando o bloco bater com o do passo 1, aquele X e o 1o byte do sufixo.
        3. Resultado esperado: o 1o byte do sufixo e '%'. O 2o seria a aspa,
           que voce NUNCA consegue casar (esta sempre escapada) -> e ai que voce,
           manualmente, conclui: o sufixo e  %'  .

      EXEMPLO entrada/saida:
        prefix=38, prefix_pad=10
        saida desta funcao: b'%'  (parou na aspa) -> sufixo real = "%'".
    """
    prefix_pad = (-prefix_len) % bs
    start = (prefix_len + prefix_pad) // bs
    pre = FILLER * prefix_pad

    # ---- descobre o comprimento do sufixo pelo "salto" de bloco ----
    base_len = len(oracle(pre))
    suffix_len = 0
    for n in range(1, bs + 1):
        if len(oracle(pre + FILLER * n)) != base_len:
            suffix_len = base_len - start * bs - n
            break

    # ---- recupera byte a byte ----
    known = b""
    for k in range(suffix_len):
        block_idx = start + (k // bs)
        short = FILLER * (prefix_pad + (bs - 1 - (k % bs)))
        target = oracle(short)[block_idx * bs:(block_idx + 1) * bs]

        hit = None
        for b in range(256):
            guess = oracle(short + known + bytes([b]))
            if guess[block_idx * bs:(block_idx + 1) * bs] == target:
                hit = b
                break
        if hit is None:
            print(f"[i] parei no byte {k} (provavel aspa/char escapado no sufixo)")
            break
        known += bytes([hit])

    return known


# ===========================================================================
# 6) MAIN  —  encadeia tudo e imprime o "molde" do SQL
# ===========================================================================
def main():
    if "COLOQUE_A_SENHA" in PASS:
        sys.exit("[!] Edite a variavel PASS com a senha do natas28.")

    bs = find_block_size()
    print(f"[*] block size  = {bs}")
    print(f"[*] modo ECB?   = {is_ecb(bs)}")

    plen = find_prefix_len(bs)
    print(f"[*] prefix len  = {plen} bytes  (pad p/ alinhar = {(-plen) % bs})")

    tail = recover_template(bs, plen)
    print("\n[*] SUFIXO recuperado (o SQL depois do seu input):")
    print("    " + repr(tail))

    # CONCLUSAO do recon (o "molde" que o exploit vai atacar):
    #   PREFIXO (plen bytes) || SEU_INPUT || SUFIXO (tail + aspa) || padding
    #   ex.: "SELECT * FROM data WHERE query LIKE '%" + input + "%'"
    print("\nMolde concluido. Agora da para montar o cut-and-paste de blocos.")


if __name__ == "__main__":
    main()
