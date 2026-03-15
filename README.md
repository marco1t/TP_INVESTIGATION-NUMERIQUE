# TP Investigation Numerique - Scenario Narcos

Travaux pratiques d'investigation numerique sur le scenario **Narcos** de Digital Corpora.
Nous avons analyse des dumps RAM de 4 Go pour retrouver des preuves d'un trafic de drogue entre trois suspects : John Fredricksen, Steve Kowhai et Jane Esteban.

**Auteurs** : Roulem Baitiche et Mathis Vincent

---

## Contexte

Le scenario couvre 4 jours (29 janvier au 2 fevrier 2019). Nous disposons de captures memoire
(fichiers `.dmp`) de chaque suspect pour certains jours. L'objectif est de retrouver des preuves
numeriques dans ces dumps sans les charger entierement en memoire.

Nous n'avons pas pu utiliser **Volatility 2.6** car il ne supporte pas Windows 10 Build 17134,
16299 et 17763 (les OS des trois suspects). Nous avons donc utilise **Python + mmap** pour
acceder directement aux octets bruts des dumps. L'option `ACCESS_READ` garantit que les
fichiers originaux ne sont jamais modifies.

---

## Scripts Python

### `search_mem.py`

Recherche un mot-cle dans un dump RAM et affiche toutes les occurrences avec leur contexte.
Les mots-cles forensiques connus sont surlignés automatiquement en rouge dans le terminal.

```
python search_mem.py <chemin_dump> <mot_cle>
```

Exemple :
```
python search_mem.py "projet final\...\JOHNFLAPTOP1-20190130-020349.dmp" "shipment"
```

---

### `forensic_narcos.py`

Script principal avec deux modes :

**Mode `verify`** : affiche le hexdump et le texte ASCII a un offset precis dans le dump.
Utile pour confirmer qu'une preuve se trouve bien a l'endroit annonce dans le rapport.

```
python forensic_narcos.py verify <chemin_dump> <offset>
python forensic_narcos.py verify <chemin_dump> <offset> --size 600
```

**Mode `search`** : cherche toutes les occurrences d'un mot-cle dans tout le dump.

```
python forensic_narcos.py search <chemin_dump> <mot_cle>
```

---

## Preuves retrouvees

| Preuve | Description | Dump | Offset |
|--------|-------------|------|--------|
| P-01 | Messages Discord planifiant l'envoi | John J2 | 691,672,332 |
| P-05 | URL Dropbox shipments_dhl | Steve J2 | 2,473,239,462 |
| P-06 | Signature HTML/SteganoEK.A3 | Steve J1 | 62,489,793 |
| P-06b | Cache Chrome requete steganographie | Steve J4 | 76,972,223 |
| P-06b | Registre Windows hash steganographie | Steve J4 | 53,149,886 |
| P-07 | Historique navigation DHL + Wellington | John J3 | (recherche) |
| P-08 | Widget meteo Wellington | Steve J2 | 15,936,127 |
| P-09 | Keylogger HTML avec identifiants ProtonMail | Jane J2 | 2,302,212,005 |
| Supp. | Username Discord becomingjane#6401 | John J4 | 243,111,988 |
| Supp. | Conversation Discord negociation 1 kg | Jane J2 | (recherche) |

---

## Notes techniques

- Les dumps font entre 2 et 4 Go chacun. `mmap` les lit sans les charger en memoire.
- Certains mots-cles sont stockes en URL-encode dans la memoire :
  - `shipments_dhl_express_tracking` -> chercher `dhl_express_tracking`
  - `image steganography` (cache Chrome) -> chercher `image+steganography`
- Les couleurs ANSI fonctionnent dans Windows Terminal et cmd.exe sous Windows 10+.
