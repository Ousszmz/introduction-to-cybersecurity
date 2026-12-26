# Introduction to Cybersecurity

Travaux pratiques du module **Introduction à la Sécurité des Systèmes** (GI2, ENSA Khouribga — Pr. Mohammed Nasri), avec les environnements de lab et mes comptes rendus.

Chaque dossier `labN/` contient :
- l'énoncé `labN.md` ;
- l'environnement du lab (Docker / code source) quand il existe ;
- un dossier `rapport/` avec mon compte rendu (PDF et/ou captures).

## Labs

| Lab | Sujet | Environnement | Compte rendu |
|---|---|---|---|
| [lab1](lab1/) | Modèles Bell-LaPadula et Biba | PHP/MySQL (Docker) | [PDF](lab1/rapport/rapport_lab1.pdf) |
| [lab2](lab2/) | Contrôle d'accès : DAC, MAC, RBAC, ABAC | PHP/MySQL (Docker) | [PDF](lab2/rapport/rapport_lab2.pdf) — exercices 1 et 3 |
| [lab3](lab3/) | Préparation Kali / Metasploitable 2 | VirtualBox (hors dépôt) | — |
| [lab4](lab4/) | Audit, exploitation et durcissement Linux | VirtualBox (hors dépôt) | captures (nmap, ifconfig) |
| [lab5](lab5/) | Stockage des mots de passe et cassage hors ligne | Kali / Hashcat (hors dépôt) | [PDF](lab5/rapport/rapport_lab5.pdf) — parties 1 et 2 |
| [lab6](lab6/) | IAM : du silo au SSO (Keycloak, OpenLDAP) | Docker Compose | [PDF](lab6/rapport/rapport_lab6.pdf) + captures |
| [lab7](lab7/) | Attaques réseau et défenses (ARP, SYN flood, IDS/IPS, VPN) | Docker Compose | [RAPPORT.md](lab7/rapport/RAPPORT.md) + captures — voir la note |
| [lab9](lab9/) | Injection — Hack & Fix (ShopLab) | Docker Compose | [PDF](lab9/rapport/rapport_lab9.pdf) + captures |
| [lab10](lab10/) | OWASP Top 10 (ShopLab) | Docker Compose | [RAPPORT.md](lab10/rapport/RAPPORT.md) + [PDF](lab10/rapport/rapport_lab10.pdf) + captures |

> Le lab 8 n'existe pas dans le programme.

## Note sur le lab 7

Le rapport [`lab7/rapport/RAPPORT.md`](lab7/rapport/RAPPORT.md) a été refait à partir d'une **exécution réelle** de l'environnement (`docker compose up`) : toutes les sorties (sniffing, MITM ARP, SYN flood, IDS/IPS Suricata, SYN cookies) et le fichier [`captures/sniffing.pcap`](lab7/captures/sniffing.pcap) sont des captures authentiques, également conservées en brut dans [`rapport/captures/`](lab7/rapport/captures/). Les étapes de durcissement 2.4 (TLS/SSH), 2.5 (WireGuard) et 2.6 (pare-feu) n'ont **pas** été rejouées (elles demandent de modifier le serveur au-delà de l'environnement fourni) ; aucune capture n'a été fabriquée pour elles. L'ancien PDF, dont les captures reproduisaient les sorties attendues de l'énoncé, a été retiré.

## Avertissement

Ces environnements sont **volontairement vulnérables** et contiennent des identifiants de démonstration faibles (ex. `root`, `adminldap`, hash MD5, « secrets » factices pour les exercices SSRF). Ils servent uniquement à l'apprentissage et ne doivent être exécutés **qu'en local**, jamais exposés sur Internet.

Les énoncés et les environnements sont l'œuvre du Pr. Mohammed Nasri : [nasri-lab/introduction-cybersecurity](https://github.com/nasri-lab/introduction-cybersecurity).
