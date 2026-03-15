# search_mem.py
# Recherche un mot-cle dans un dump RAM de 4 Go.
# On utilise mmap pour lire le fichier sans le charger en entier en memoire.
#
# Usage:
#   python search_mem.py <chemin_dump> <mot_cle>
#
# Exemple:
#   python search_mem.py dump.dmp "shipment"

import mmap, sys, os

# Active les couleurs ANSI dans le terminal Windows
os.system("")
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Codes couleur ANSI
RST  = "\033[0m"
BOLD = "\033[1m"
CYN  = "\033[96m"   # cyan
YEL  = "\033[93m"   # jaune
GRN  = "\033[92m"   # vert
GRY  = "\033[90m"   # gris
RED  = "\033[91m"   # rouge
MAG  = "\033[95m"   # magenta
WHT  = "\033[97m"   # blanc
HL   = "\033[41m\033[97m"   # fond rouge, texte blanc - pour les mots-cles trouves
HLY  = "\033[43m\033[30m"   # fond jaune, texte noir - pour les offsets

# Liste des mots-cles du dossier Narcos surlignés automatiquement dans les resultats
AUTO_KW = [
    "Planning a shipment", "need the shipment ASAP", "shipment", "ASAP",
    "How much do you want",
    "dropbox.com", "shipments_dhl", "dhl_express_tracking",
    "SteganoEK", "HTML/SteganoEK",
    "image steganography", "image steganogra", "4ae0cf210f181b7d",
    "heresjohnny1", "John1234", "ilovediving", "protonmail", "ProtonMail",
    "becomingjane", "Wellington",
    "Got a new supplier", "start with 1",
    "businessinsider", "dhl.com.au", "secret",
]

def highlight(text, keywords):
    # Remplace chaque mot-cle par sa version en rouge dans le texte
    # On trie par longueur pour eviter que les mots courts ecrasent les longs
    for kw in sorted(keywords, key=len, reverse=True):
        text = text.replace(kw, f"{HL}{kw}{RST}")
    return text

def search(filepath, keyword):
    # Ouvre le fichier en lecture seule avec mmap
    # ACCESS_READ garantit qu'on ne modifie pas le dump original
    kw_bytes = keyword.encode("utf-8")
    size = os.path.getsize(filepath)
    found = []
    with open(filepath, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            offset = 0
            while True:
                # mmap.find() cherche la prochaine occurrence a partir de l'offset
                pos = mm.find(kw_bytes, offset)
                if pos == -1:
                    break
                # On recupere le contexte autour de la position trouvee
                ctx_start = max(0, pos - 80)
                ctx_end   = min(size, pos + 180)
                found.append((pos, mm[ctx_start:ctx_end]))
                offset = pos + 1
    return found

if __name__ == "__main__":
    filepath = sys.argv[1]
    keyword  = sys.argv[2]

    # On combine le mot-cle cherche avec les mots-cles connus pour tout surligner
    all_kws = [keyword] + [k for k in AUTO_KW if k.lower() != keyword.lower()]

    print()
    print(f"{CYN}{'=' * 64}{RST}")
    print(f"{BOLD}{WHT}  FICHIER  : {os.path.basename(filepath)}{RST}")
    print(f"{BOLD}{YEL}  MOT-CLE  : \"{keyword}\"{RST}")

    results = search(filepath, keyword)
    nb = len(results)
    col = GRN if nb > 0 else RED
    print(f"  RESULTAT : {BOLD}{col}{nb} occurrence(s) trouvee(s){RST}")
    print(f"{CYN}{'=' * 64}{RST}")

    if not results:
        print(f"\n{RED}  [-] Aucune occurrence trouvee.{RST}")
    else:
        for i, (pos, ctx) in enumerate(results, 1):
            # On garde seulement les caracteres imprimables ASCII pour l'affichage
            readable = "".join(chr(b) if 32 <= b < 127 else " " for b in ctx)
            readable_hl = highlight(readable, all_kws)

            print()
            print(f"  {MAG}{BOLD}[+] OCCURRENCE {i}/{nb}{RST}"
                  f"  offset = {HLY} {pos:,} {RST}"
                  f"  {GRY}(0x{pos:016X}){RST}")
            print(f"{GRY}  {'-' * 62}{RST}")
            print(f"  {readable_hl[:500]}")
            print(f"{GRY}  {'-' * 62}{RST}")

    print(f"\n{BOLD}  Total : {nb} occurrence(s){RST}\n")
