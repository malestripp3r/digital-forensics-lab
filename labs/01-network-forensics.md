# Laboratoire 01 — Analyse forensique réseau
**Étude de cas :** Incident de sécurité Dino-Secure  
**Environnement :** Kali Linux  
**Outils :** Wireshark, TShark, Python  
**Preuve analysée :** `merged.pcap`

---

## 1. Contexte.

La société Dino-Secure suspecte une attaque informatique au sein de son infrastructure. Une employée a signalé des ralentissements inhabituels sur son poste de travail, tandis que des activités réseau anormales et des modifications suspectes de l'annuaire ont été observées.

Pour mener l'investigation, une capture du trafic réseau de l'entreprise a été fournie.


## 2. Reconnaissance initiale du trafic réseau

La première étape consiste à examiner le trafic dans son ensemble afin d'identifier les principales machines, les protocoles utilisés et les communications les plus importantes.

Les fonctionnalités suivantes de Wireshark ont été utilisées :

- **Statistiques → Points de terminaison**
- **Statistiques → Conversations**
- **Statistiques → Hiérarchie des protocoles**

### 2.1 Identification des machines

L'analyse des points de terminaison IPv4 a révélé 752 adresses.

Parmi les principales machines :

| Adresse IP | Nombre de paquets |
|---|---:|
| 10.1.73.78 | 2 271 585 |
| 10.121.3.3 | 1 060 582 |
| 10.121.3.2 | 314 108 |
| 10.121.3.4 | 307 154 |

La machine `10.1.73.78` apparaît dans une grande partie des communications réseau.

<img width="741" height="870" alt="image" src="https://github.com/user-attachments/assets/cd96eb53-eb65-4c30-929b-90a08092bf0a" />


### 2.2 Analyse des protocoles

La hiérarchie des protocoles a révélé la présence de nombreuses communications TCP, notamment :

- SSH
- TLS
- HTTP
- DNS
- QUIC

Plusieurs connexions SSH volumineuses ont été identifiées entre `10.1.73.78` et les machines `10.121.3.2`, `10.121.3.3` et `10.121.3.4`.

Des téléchargements HTTP provenant de dépôts Debian ont également été observés.

Ces communications ont été examinées, mais aucun comportement malveillant n'a pu être confirmé à ce stade.

## 3. Découverte d'une activité DNS suspecte

### 3.1 Analyse des requêtes DNS

Le protocole DNS a été examiné afin d'identifier les domaines contactés et de rechercher d'éventuelles anomalies.

**Filtre Wireshark :**

```text
dns.flags.response == 0
```

Ce filtre affiche uniquement les requêtes DNS, indépendamment de leur machine d'origine.

Lors de l'examen des noms de domaine, de nombreuses requêtes inhabituelles ont été observées vers :

```text
ilovekan.guru
```

Ces requêtes présentent plusieurs caractéristiques suspectes :

- Sous-domaines anormalement longs.
- Chaînes alphanumériques ressemblant à des données encodées.
- Nombreuses requêtes rapprochées.
- Multiplication de sous-domaines différents.

Ces observations ont conduit à formuler une première hypothèse : **une possible utilisation du DNS pour transporter des données (DNS tunneling).**

<img width="1915" height="846" alt="image" src="https://github.com/user-attachments/assets/e3d51c49-417d-4af4-8aac-14c42d6666c3" />

### 3.2 Isolation du domaine

Pour examiner spécifiquement ces communications, le filtre suivant a été appliqué :

```text
dns.qry.name contains "ilovekan.guru"
```

**Résultats :**

| Élément | Résultat |
|---|---|
| Requêtes DNS | 1 908 |
| Réponses DNS | 1 908 |
| Total | 3 816 paquets |
| Adresse source | 10.1.73.78 |
| Résolveurs DNS | 86.54.11.200 et 10.1.100.100 |
| Types de requêtes | A et AAAA |

### 3.3 Analyse des réponses DNS

L'examen d'une réponse DNS a révélé :

```text
Reply code: No such name (3)
```

Le code `3`, appelé **NXDOMAIN**, indique que le nom de domaine demandé n'a pas été résolu.

Pour rechercher toutes les réponses de ce type, le filtre suivant a été utilisé :

```text
dns.qry.name contains "ilovekan.guru" && dns.flags.response == 1 && dns.flags.rcode == 3
```

**Résultat : 1 908 paquets.**

Toutes les réponses DNS observées pour ce domaine retournent donc NXDOMAIN.

Ce comportement, associé aux longs sous-domaines, renforce l'hypothèse d'un transfert de données via DNS.

<img width="1920" height="848" alt="image" src="https://github.com/user-attachments/assets/13dff075-2829-4561-ad6a-410b3db16b51" />


## 4. Décodage des données DNS

### 4.1 Décodage Base64 dans Wireshark

Afin de déterminer si les noms de domaine contiennent réellement des données, une requête DNS suspecte a été examinée.

**Exemple : paquet 1268009.**

Dans Wireshark :

1. Sélection du paquet DNS.
2. Ouverture des détails du nom de domaine.
3. Utilisation de **Show Packet Bytes**.
4. Sélection du premier label DNS.
5. Décodage en Base64.

Le résultat obtenu contient notamment :

```xml
c: <property name="commands" type="empty">
```

Cette découverte confirme que certaines requêtes DNS contiennent du texte structuré encodé en Base64.

Deux préfixes ont été identifiés :

| Préfixe | Signification probable |
|---|---|
| `f:` | Référence à un fichier ou chemin |
| `c:` | Fragment de contenu d'un fichier |

Ces éléments suggèrent qu'un programme transmet des informations relatives à des fichiers à travers les requêtes DNS.

<img width="1281" height="702" alt="image" src="https://github.com/user-attachments/assets/df9defa6-06e6-4778-8588-2c1002ee1782" />


### 4.2 Extraction automatisée

Le nombre important de requêtes rend la reconstruction manuelle peu pratique.

TShark et Python ont donc été utilisés pour automatiser l'analyse.

**Extraction des communications DNS :**

```bash
tshark -n -r merged.pcap \
-Y 'dns.qry.name contains "ilovekan.guru"' \
-T fields \
-e frame.number \
-e frame.time_epoch \
-e ip.src \
-e ip.dst \
-e dns.id \
-e dns.flags.response \
-e dns.flags.rcode \
-e dns.qry.type \
-e dns.qry.name \
-E header=y \
> dns_ilovekan.tsv
```

Cette commande permet d'extraire les requêtes et réponses DNS ainsi que leurs métadonnées, sans modifier la capture.

Un script Python a ensuite été utilisé pour :

1. Extraire les sous-domaines encodés.
2. Corriger le remplissage Base64.
3. Décoder les données.
4. Identifier les références `f:` et les fragments `c:`.
5. Analyser les répétitions A et AAAA.
6. Regrouper les fragments.
7. Reconstruire les fichiers récupérables.

**Résultats de l'extraction :**

| Catégorie | Nombre de requêtes |
|---|---:|
| Fragments de contenu (`c:`) | 1 878 |
| Références de fichiers (`f:`) | 30 |
| Total | 1 908 |

L'analyse a permis de distinguer 954 événements DNS logiques correspondant aux requêtes A/AAAA appariées.

Les données contiennent 349 contenus encodés distincts, avec des répétitions de fragments.

## 5. Identification des fichiers transmis

Le décodage a révélé des références à différents fichiers présents sur le système.

Parmi les plus intéressants :

```text
/home/webadmin/.ssh/authorized_keys
/home/webadmin/.ssh/id_ed25519
```

Des fichiers de configuration XFCE ont également été identifiés, notamment :

```text
xfce4-keyboard-shortcuts.xml
```

### 5.1 Reconstruction de la clé privée SSH

L'analyse des fragments associés à `id_ed25519` a permis de reconstruire une séquence de 419 octets composée de 12 fragments.

Les données contenaient les délimiteurs habituels d'une clé privée OpenSSH :

```text
-----BEGIN OPENSSH PRIVATE KEY-----
...
-----END OPENSSH PRIVATE KEY-----
```

Une vérification a ensuite été réalisée avec la bibliothèque Python `cryptography`.

**Résultats :**

| Vérification | Résultat |
|---|---|
| Structure OpenSSH | Valide |
| Encodage Base64 interne | Valide |
| En-tête binaire OpenSSH | Valide |
| Algorithme | Ed25519 |
| Chargement cryptographique | Réussi |

La clé privée reconstruite est donc reconnue comme une véritable clé SSH Ed25519.

Le fichier `authorized_keys` a également été reconstruit.

La clé publique récupérée correspond à celle dérivée de la clé privée.

**Empreinte de la clé publique :**

```text
SHA256:G8a+O7yJO+qu4yQZkSac9m6zwtIacDMlhatI6+mZWwQ
```

Cette correspondance constitue une preuve particulièrement solide du transport d'une clé privée SSH au sein des requêtes DNS.

<img width="884" height="485" alt="image" src="https://github.com/user-attachments/assets/a8d4e20f-44ca-4221-97af-8c6d230f3b8d" />

Pour des raisons de sécurité, le contenu de la clé privée n'est pas publié dans le dépôt GitHub.

### 5.2 Autres fichiers

Plusieurs fragments XML associés à des fichiers de configuration XFCE ont également été récupérés.

Toutefois, leur reconstruction complète n'a pas pu être confirmée en raison de fragments manquants, répétés ou altérés.

Ces données renforcent l'hypothèse d'un mécanisme de transfert de fichiers, sans permettre d'affirmer que chaque fichier a été entièrement récupéré.

## 6. Analyse des autres communications réseau

Afin d'identifier d'éventuelles activités liées à l'incident, plusieurs connexions internes ont été examinées.

### 6.1 Communications SSH et SFTP

Une connexion importante a été identifiée entre :

```text
10.121.3.3 → 10.1.73.78:22
```

**Flux TCP :** `2860`

L'analyse des premières communications SSH a révélé :

| Élément | Valeur |
|---|---|
| Client | 10.121.3.3 |
| Logiciel client | FileZilla 3.58.0 |
| Serveur | 10.1.73.78 |
| Logiciel serveur | OpenSSH 9.2p1 |
| Port | 22 |

L'utilisation de FileZilla est compatible avec des transferts de fichiers via SFTP.

Cependant, les échanges étant chiffrés, il n'a pas été possible de déterminer précisément les fichiers transférés.

Aucun lien direct avec l'activité DNS suspecte n'a été démontré.

### 6.2 Analyse du protocole RDP

Une autre connexion a été observée entre :

```text
10.121.3.4 → 10.1.73.78:33893
```

**Flux TCP :** `2682`

Le port `33893` n'étant pas le port RDP habituel, la fonctionnalité **Decode As** de Wireshark a été utilisée pour identifier le protocole.

Wireshark a reconnu :

```text
RDP Negotiate Request
RDP Negotiate Response
```

La négociation utilisait CredSSP.

| Élément | Résultat |
|---|---|
| Client | 10.121.3.4 |
| Serveur | 10.1.73.78 |
| Port | 33893 |
| Protocole | RDP |
| Sécurité négociée | CredSSP |

Des échanges chiffrés ont ensuite été observés.

L'analyse de la fermeture TCP a révélé un paquet `FIN, ACK` du client, suivi d'un `RST, ACK` du serveur.

Cette séquence ne constitue pas, à elle seule, une preuve d'activité malveillante.

L'analyse n'a pas permis de confirmer l'identité de l'utilisateur, la réussite de son authentification ou les actions réalisées pendant la session.

<img width="1920" height="927" alt="image" src="https://github.com/user-attachments/assets/5d9c53f6-16f2-4d95-be7a-ade1acc5973c" />


### 6.3 SSH sur un port personnalisé

Une connexion SSH supplémentaire a été identifiée :

```text
10.121.3.2 → 10.1.73.78:2221
```

**Flux TCP :** `2305`

Les bannières SSH ont permis d'identifier :

- Client : OpenSSH 10.6p2 Debian-1
- Serveur : OpenSSH 10.0p2 Debian-7+deb13u4

Cette connexion confirme l'utilisation de SSH sur un port personnalisé.

Toutefois, les données étant chiffrées, les commandes exécutées et les éventuels transferts n'ont pas pu être déterminés.

<img width="1920" height="823" alt="image" src="https://github.com/user-attachments/assets/ae8be4cc-2ccc-4ab4-8625-a47487fdab5e" />


## 7. Chronologie de l'activité DNS suspecte

L'analyse des horodatages a révélé cinq périodes d'activité liées au domaine `ilovekan.guru`.

**Heures exprimées en UTC.**

| Période | Date et heure | Requêtes logiques |
|---|---|---:|
| 1 | 11 novembre, 22:42 | 26 |
| 2 | 11 novembre, 23:01 | 29 |
| 3 | 11 novembre, 23:07 | 164 |
| 4 | 11 novembre, 23:58 | 287 |
| 5 | 12 novembre, 14:39 | 448 |
| **Total** | | **954** |

La dernière activité DNS suspecte identifiée dans l'export se situe le **12 novembre 2026 vers 14:39:31 UTC**.

L'analyse du trafic après ce dernier échange a montré que d'autres communications réseau étaient encore présentes dans la capture.

Cependant, aucune nouvelle requête vers le domaine étudié n'a été identifiée après cette période.

Il est donc possible de constater l'arrêt de l'activité observée vers ce domaine, mais pas de confirmer la fin de la compromission du système.

## 8. Indicateurs de compromission (IOC)

Les principaux indicateurs relevés pendant l'investigation sont les suivants :

| Type | Indicateur | Description |
|---|---|---|
| Adresse IP | 10.1.73.78 | Source des requêtes DNS suspectes |
| Domaine | ilovekan.guru | Domaine utilisé pour transporter les données encodées |
| Adresse IP | 86.54.11.200 | Résolveur ayant reçu des requêtes suspectes |
| Adresse IP | 10.1.100.100 | Autre résolveur observé |
| Fichier | id_ed25519 | Clé privée SSH reconstruite |
| Fichier | authorized_keys | Clé publique SSH correspondante |


## 9. Conclusions de l'investigation

L'analyse du trafic réseau a permis d'identifier un mécanisme de transfert de données utilisant des requêtes DNS contenant des informations encodées en Base64.

La découverte principale est la reconstruction d'une **clé privée SSH Ed25519 valide**, accompagnée de sa clé publique correspondante.

### Éléments confirmés

- La machine `10.1.73.78` a émis des requêtes DNS contenant des données encodées.
- Le domaine `ilovekan.guru` a été utilisé pour transporter des références et des fragments de fichiers.
- Une clé privée SSH valide a été reconstruite à partir de ces fragments.
- Les données ont été transmises aux résolveurs DNS observés.
- D'autres connexions SSH, SFTP et RDP ont été identifiées dans la capture.

