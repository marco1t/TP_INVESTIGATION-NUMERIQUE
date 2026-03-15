# forensic_narcos.py
# Script d'analyse forensique memoire - Scenario Narcos (Digital Corpora)
# On utilise mmap pour lire les dumps RAM de 4 Go sans les charger en memoire.
#
# Deux modes :
#   verify  -> affiche le contenu brut (hexdump + ASCII) a un offset precise
#   search  -> cherche toutes les occurrences d'un mot-cle dans le dump
#
# Usage :
#   python forensic_narcos.py verify <dump> <offset> [--size N]
#   python forensic_narcos.py search  <dump> <mot-cle>

import mmap
import os
import sys
import argparse

# On force UTF-8 sur la sortie standard pour eviter les erreurs cp1252 sur Windows
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Active le support des couleurs ANSI dans cmd.exe sous Windows 10+
os.system("")

# Codes couleur ANSI
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    MAGENTA = "\033[95m"
    # Surlignage : fond colore + texte
    HL_RED  = "\033[41m\033[97m"   # fond rouge, texte blanc  -> mot-cle trouve
    HL_YEL  = "\033[43m\033[30m"   # fond jaune, texte noir   -> offset

def c(color, text):
    return f"{color}{text}{C.RESET}"

# Liste des mots-cles forensiques connus, surlignés automatiquement dans les resultats
KNOWN_KEYWORDS = [
    "shipment", "ASAP", "Planning a shipment", "How much do you want",
    "dropbox.com", "shipments_dhl", "dhl_express_tracking",
    "SteganoEK", "HTML/SteganoEK",
    "image steganography", "image steganogra", "4ae0cf210f181b7d",
    "heresjohnny1", "John1234", "ilovediving", "protonmail",
    "ProtonMail", "becomingjane",
    "Wellington", "Got a new supplier", "start with 1",
    "businessinsider", "dhl.com.au",
    "secret",
]


# Ouvre un dump en lecture seule avec mmap (zero copie, ne charge pas le fichier)
def open_dump(filepath):
    f = open(filepath, "rb")
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    return f, mm


# Surligne tous les mots-cles connus dans une chaine de texte ASCII
def highlight_in_text(text, keywords):
    # On trie par longueur pour eviter que les courts ecrasent les longs
    for kw in sorted(keywords, key=len, reverse=True):
        try:
            text = text.replace(kw, c(C.HL_RED, kw))
        except Exception:
            pass
    return text


# Retourne un hexdump colore avec les offsets en cyan, les octets imprimables en vert,
# et les octets du mot-cle en rouge
def hexdump_colored(data, base_offset=0, width=16, highlight_bytes=None):
    lines = []
    hl = set(highlight_bytes) if highlight_bytes else set()

    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        abs_base = base_offset + i

        # Offset en cyan
        offset_str = c(C.CYAN, f"  {abs_base:08x}")

        # Partie hexadecimale
        hex_parts = []
        for j, b in enumerate(chunk):
            abs_pos = abs_base + j
            h = f"{b:02x}"
            if abs_pos in hl:
                hex_parts.append(c(C.HL_RED, h))
            elif 32 <= b < 127:
                hex_parts.append(c(C.GREEN, h))
            else:
                hex_parts.append(c(C.GRAY, h))
        padding = "   " * (width - len(chunk))
        hex_str = " ".join(hex_parts) + padding

        # Partie ASCII
        ascii_parts = []
        for j, b in enumerate(chunk):
            abs_pos = abs_base + j
            ch = chr(b) if 32 <= b < 127 else "."
            if abs_pos in hl:
                ascii_parts.append(c(C.HL_RED, ch))
            elif 32 <= b < 127:
                ascii_parts.append(c(C.GREEN, ch))
            else:
                ascii_parts.append(c(C.GRAY, ch))
        ascii_str = "".join(ascii_parts)

        lines.append(f"{offset_str}  {hex_str}  |{ascii_str}|")

    return "\n".join(lines)


# Retourne l'ensemble des positions absolues occupees par le mot-cle dans data
def find_keyword_positions(data, base_offset, keyword_bytes):
    positions = set()
    start = 0
    while True:
        pos = data.find(keyword_bytes, start)
        if pos == -1:
            break
        for i in range(len(keyword_bytes)):
            positions.add(base_offset + pos + i)
        start = pos + 1
    return positions


# Mode verify : affiche le contexte hexdump + ASCII a un offset precis
def verify_offset(filepath, offset, context_size=400):
    filesize = os.path.getsize(filepath)
    f, mm = open_dump(filepath)

    try:
        ctx_start = max(0, offset - 80)
        ctx_end   = min(filesize, offset + context_size)
        bloc      = mm[ctx_start:ctx_end]

        # Trouve les positions de tous les mots-cles connus dans le bloc
        hl_positions = set()
        found_keywords = []
        for kw in KNOWN_KEYWORDS:
            kw_bytes = kw.encode("utf-8", errors="ignore")
            positions = find_keyword_positions(bloc, ctx_start, kw_bytes)
            if positions:
                hl_positions |= positions
                found_keywords.append(kw)

        # En-tete
        print()
        print(c(C.CYAN, "=" * 68))
        print(c(C.BOLD + C.WHITE, f"  FICHIER  : {os.path.basename(filepath)}"))
        print(c(C.WHITE,          f"  TAILLE   : {filesize:,} octets ({filesize / (1024**3):.2f} Go)"))
        print(c(C.HL_YEL,         f"  OFFSET   : {offset:,}  (0x{offset:016X})"))
        print(c(C.WHITE,          f"  CONTEXTE : [{ctx_start:,} ... {ctx_end:,}]"))
        if found_keywords:
            kws = ", ".join(c(C.HL_RED, k) for k in found_keywords[:8])
            print(f"  {c(C.BOLD, 'MOTS-CLES TROUVES')} : {kws}")
        print(c(C.CYAN, "=" * 68))

        # Hexdump colore
        print(c(C.BOLD + C.YELLOW, "\n--- HEXDUMP (vert=imprimable, rouge=mot-cle) ---"))
        print(hexdump_colored(bloc, base_offset=ctx_start, highlight_bytes=hl_positions))

        # Texte lisible avec surlignage des mots-cles
        print(c(C.BOLD + C.YELLOW, "\n--- TEXTE LISIBLE ---"))
        text = bloc.decode("utf-8", errors="replace")
        readable = "".join(ch if ch.isprintable() or ch in "\n\t" else " " for ch in text)
        readable_hl = highlight_in_text(readable[:700], found_keywords)
        print(readable_hl)

    finally:
        mm.close()
        f.close()


# Mode search : cherche toutes les occurrences d'un mot-cle dans le dump
def search_keyword(filepath, keyword, context_before=80, context_after=200):
    pattern   = keyword.encode("utf-8")
    filesize  = os.path.getsize(filepath)
    f, mm     = open_dump(filepath)
    results   = []

    try:
        offset = 0
        while True:
            pos = mm.find(pattern, offset)
            if pos == -1:
                break
            ctx_start = max(0, pos - context_before)
            ctx_end   = min(filesize, pos + context_after)
            results.append((pos, mm[ctx_start:ctx_end], ctx_start))
            offset = pos + 1

        # En-tete
        print()
        print(c(C.CYAN, "=" * 68))
        print(c(C.BOLD + C.WHITE, f"  FICHIER  : {os.path.basename(filepath)}"))
        print(c(C.WHITE,          f"  TAILLE   : {filesize:,} octets ({filesize / (1024**3):.2f} Go)"))
        print(c(C.BOLD + C.YELLOW,f"  MOT-CLE  : \"{keyword}\""))
        nb = len(results)
        couleur_nb = C.GREEN if nb > 0 else C.RED
        print(f"  RESULTAT : {c(couleur_nb + C.BOLD, str(nb) + ' occurrence(s) trouvee(s)')}")
        print(c(C.CYAN, "=" * 68))

        if not results:
            print(c(C.RED, "\n  [-] Aucune occurrence trouvee."))
        else:
            for idx, (pos, bloc, base) in enumerate(results, 1):
                # Positions du mot-cle et des autres mots-cles connus pour le surlignage
                hl_positions = find_keyword_positions(bloc, base, pattern)
                for kw in KNOWN_KEYWORDS:
                    kw_bytes = kw.encode("utf-8", errors="ignore")
                    hl_positions |= find_keyword_positions(bloc, base, kw_bytes)

                print()
                print(c(C.BOLD + C.MAGENTA,
                    f"  [OCCURRENCE {idx}/{nb}]") +
                    c(C.BOLD + C.WHITE, "  offset = ") +
                    c(C.HL_YEL, f" {pos:,} ") +
                    c(C.GRAY, f"  (0x{pos:016X})"))
                print(c(C.GRAY, "  " + "-" * 66))

                # Hexdump
                print(c(C.YELLOW, "  Hexdump :"))
                print(hexdump_colored(bloc, base_offset=base, highlight_bytes=hl_positions))

                # Texte lisible avec surlignage
                print(c(C.YELLOW, "\n  Texte lisible :"))
                text = bloc.decode("utf-8", errors="replace")
                readable = "".join(ch if ch.isprintable() or ch in "\n\t" else " " for ch in text)
                all_kws = [keyword] + [k for k in KNOWN_KEYWORDS if k.lower() != keyword.lower()]
                readable_hl = highlight_in_text(readable[:350], all_kws)
                print("  " + readable_hl.replace("\n", "\n  "))
                print(c(C.GRAY, "  " + "-" * 66))

    finally:
        mm.close()
        f.close()

    return results


# Construction du parseur de ligne de commande
def build_parser():
    p = argparse.ArgumentParser(
        prog="forensic_narcos.py",
        description="Analyse forensique de dumps RAM - scenario Narcos"
    )
    sub = p.add_subparsers(dest="mode", required=True)

    # Sous-commande verify
    v = sub.add_parser("verify",
        help="Affiche le contenu (hexdump + ASCII) a un offset precis")
    v.add_argument("dump",   help="Chemin vers le fichier .dmp")
    v.add_argument("offset", type=int, help="Offset en octets (decimal)")
    v.add_argument("--size", type=int, default=400,
                   help="Nombre d'octets de contexte apres l'offset (defaut: 400)")

    # Sous-commande search
    s = sub.add_parser("search",
        help="Cherche toutes les occurrences d'un mot-cle dans le dump")
    s.add_argument("dump",    help="Chemin vers le fichier .dmp")
    s.add_argument("keyword", help="Mot-cle a chercher (sensible a la casse)")

    return p


def main():
    parser = build_parser()
    args   = parser.parse_args()

    # Verifie que le fichier dump existe avant de commencer
    if not os.path.isfile(args.dump):
        print(c(C.RED, f"\n  [ERREUR] Fichier introuvable : {args.dump}"))
        sys.exit(1)

    if args.mode == "verify":
        verify_offset(args.dump, args.offset, context_size=args.size)
    elif args.mode == "search":
        search_keyword(args.dump, args.keyword)


if __name__ == "__main__":
    main()
