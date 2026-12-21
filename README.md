# ⏱️🔒 IAM JIT PAM

![PowerShell](https://img.shields.io/badge/PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)
[![Tests](https://img.shields.io/github/actions/workflow/status/Anne-LaureS/IAM-JIT-PAM/tests.yml?branch=main&style=for-the-badge&label=Tests%205.1%20%C2%B7%207&logo=githubactions&logoColor=white)](https://github.com/Anne-LaureS/IAM-JIT-PAM/actions/workflows/tests.yml)
![ActiveDirectory](https://img.shields.io/badge/Active%20Directory-0078D4?style=for-the-badge&logo=windows&logoColor=white)
![PAM](https://img.shields.io/badge/PAM-Just--In--Time%20Access-0d1117?style=for-the-badge)
![Vault](https://img.shields.io/badge/PAM-Secrets%20Vault-0d1117?style=for-the-badge)
[![Licence MIT](https://img.shields.io/badge/Licence-MIT-0d1117?style=for-the-badge)](LICENSE)
![PAM](https://img.shields.io/badge/PAM-Bastion%20Guacamole-0d1117?style=for-the-badge)
![Okta](https://img.shields.io/badge/Okta-SAML%20%C2%B7%20MFA-007DC1?style=for-the-badge&logo=okta&logoColor=white)

Trois volets PAM (Privileged Access Management) du portfolio, construits ici eux-mêmes alors que des
outils du marché les industrialisent (CyberArk, HashiCorp Vault, BeyondTrust) : l'accès
**juste-à-temps** (JIT : une appartenance à un groupe à privilège accordée pour une durée limitée,
révoquée automatiquement à l'expiration), le **coffre-fort de secrets** (stockage chiffré d'un mot de
passe de compte de service, retrait tracé, rotation réelle côté AD après usage) et le **bastion
d'administration** (sessions à privilèges ouvertes par un point de passage unique, avec
authentification forte, mot de passe injecté depuis le coffre et enregistrement). Une **revue des comptes à privilèges** complète l'ensemble : qui détient déjà un rôle
d'administration et avec quel type de compte.

Active Directory n'a pas de mécanisme natif d'appartenance à groupe à durée limitée simple
d'accès : la vraie fonctionnalité PAM de Microsoft (Privileged Access Management dans
Microsoft Identity Manager) nécessite une forêt d'administration séparée (« forêt bastion »), hors de
portée d'un lab mono-domaine ; le bastion d'administration du volet 3 est un autre mécanisme, au niveau
des sessions.

Testé contre le même lab Active Directory (Windows Server 2022, `DC1.society.local`) que le
reste du portfolio : géré au quotidien par
[IAM-JML-Lifecycle](https://github.com/Anne-LaureS/IAM-JML-Lifecycle) pour l'appartenance
standard, ce repo pour l'accès à privilège (temporaire ou secret partagé). Phase 4 (PAM) de
[IAM-Governance-Roadmap](https://github.com/Anne-LaureS/IAM-Governance-Roadmap).

## 🗺️ En un coup d'œil

Le risque traité (en rouge), ce que fait le dépôt, ce qu'il apporte. Une couleur par dépôt, la même dans tout le portfolio.

```mermaid
%%{init: {"flowchart":{"wrappingWidth":220}}}%%
flowchart LR
  R["❓ Privilèges permanents,<br/>mots de passe partagés,<br/>sessions d'administration sans trace"]:::risk
  J["⏱️ Juste-à-temps<br/>demande justifiée, approbateur,<br/>durée, retrait automatique"]:::pam
  C["⏱️ Coffre<br/>secret chiffré, retrait motivé<br/>et consigné, rotation réelle"]:::pam
  B["⏱️ Bastion<br/>Okta + MFA, mot de passe injecté<br/>du coffre, session enregistrée"]:::pam
  AD[("Active Directory<br/>DC1")]:::ad
  K["☸️ Wazuh<br/>alerte si contourné :<br/>RDP hors bastion, privilège hors JIT"]:::k8s
  REC["🔁 Revue des identités<br/>non humaines"]:::rec
  V["✅ Un privilège a une durée,<br/>un secret n'est connu que du coffre,<br/>une session passe par un seul point tracé"]:::value
  R --> J & C & B
  C --> B
  J --> AD
  B --> AD
  C --> REC
  AD --> K
  K --> V
  REC --> V
  classDef risk fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d
  classDef value fill:#ffffff,stroke:#1f2328,stroke-width:2px,color:#1f2328
  classDef ad fill:#ffffff,stroke:#8c959f,stroke-dasharray:4 3,color:#1f2328
  classDef aud fill:#ccfbf1,stroke:#0d9488,stroke-width:2px,color:#1f2328
  classDef rec fill:#dcfce7,stroke:#16a34a,stroke-width:2px,color:#1f2328
  classDef jml fill:#fef9c3,stroke:#ca8a04,stroke-width:2px,color:#1f2328
  classDef pam fill:#ffedd5,stroke:#ea580c,stroke-width:2px,color:#1f2328
  classDef okta fill:#dbeafe,stroke:#2563eb,stroke-width:2px,color:#1f2328
  classDef bind fill:#fce7f3,stroke:#db2777,stroke-width:2px,color:#1f2328
  classDef k8s fill:#ede9fe,stroke:#7c3aed,stroke-width:2px,color:#1f2328
  classDef gov fill:#e2e8f0,stroke:#475569,stroke-width:2px,color:#1f2328
```

## 🗂️ Structure du repo

```text
IAM-JIT-PAM/
├── .github/                               # CI GitHub Actions (tests 5.1 et 7) (1 fichier)
├── bastion-lab/                           # volet 3 : bastion d'administration (Guacamole)
│   ├── Bastion_Session_Audit.csv          # audit des sessions
│   ├── Bastion_Session_Ledger.csv         # registre des sessions
│   ├── bastion-policy.json                # politique du bastion
│   ├── BastionLab.ps1                     # fonctions communes du bastion
│   ├── docker-compose.okta.yml            # bastion avec SSO Okta
│   ├── docker-compose.yml                 # bastion de base
│   ├── Grant-BastionSession.ps1           # ouvre une session de bastion pour une durée limitée
│   ├── Invoke-BastionLab.ps1              # lance le lab du bastion
│   ├── README.md                          # guide du bastion
│   ├── Revoke-ExpiredBastionSessions.ps1  # ferme les sessions expirées
│   ├── Set-BastionOktaSso.ps1             # connexion du bastion à Okta (SSO)
│   └── Test-BastionSessions.ps1           # contrôle les sessions (conformes, hors JIT)
├── screenshots/                           # captures des trois volets (18 fichiers)
├── tests/                                 # tests Pester
│   ├── Bastion.Tests.ps1                  # sessions du bastion
│   ├── Jit.Tests.ps1                      # attribution et révocation JIT
│   ├── Quality.Tests.ps1                  # analyse statique de tous les scripts (PSScriptAnalyzer)
│   ├── Regression.Tests.ps1               # résultats publiés rejoués
│   ├── Revocations.Tests.ps1              # passage et tâche planifiés
│   ├── TestHelpers.ps1                    # doublures communes aux tests
│   └── Vault.Tests.ps1                    # stockage, retrait et rotation des secrets
├── .gitignore                             # fichiers exclus du dépôt
├── Add-VaultSecret.ps1                    # volet 2 : range un secret dans le coffre
├── Export-VaultInventory.ps1              # inventaire du coffre, sans aucun secret
├── Get-PrivilegedAccountReview.ps1        # volet 4 : revue des comptes à privilèges
├── Get-VaultSecret.ps1                    # retrait d'un secret (justification obligatoire)
├── Grant-JitAccess.ps1                    # volet 1 : accorde un accès juste-à-temps, approuvé par une autre personne
├── Invoke-PamRevocations.ps1              # passage planifié : accès JIT échus et sessions de bastion à fermer
├── JIT_Access_Ledger.csv                  # registre des accès JIT accordés et révoqués
├── jit-policy.json                        # politique d'attribution (durées, comptes, approbation)
├── LICENSE                                # Licence MIT
├── Privileged_Account_Review.csv          # résultat de la revue des comptes à privilèges
├── PSScriptAnalyzerSettings.psd1          # réglages de l'analyse statique
├── README.md                              # ce document
├── Register-PamRevocationTask.ps1         # crée la tâche planifiée de révocation
├── Revoke-ExpiredJitAccess.ps1            # retire les accès JIT arrivés à expiration
├── Rotate-VaultSecret.ps1                 # fait tourner un secret après usage (change le mot de passe AD)
└── Vault_Inventory.csv                    # inventaire du coffre
```

## 1️⃣ Volet 1 : Accès juste-à-temps (Just-In-Time access)

Un registre des accords + une révocation planifiée toutes les 5 minutes : une pratique
réelle et courante en entreprise avant l'adoption d'un outil PAM du marché.

### ⚙️ Les scripts

| Script | Rôle |
|---|---|
| [`Grant-JitAccess.ps1`](Grant-JitAccess.ps1) | Ajoute une personne à un groupe à privilège pour une durée donnée, avec justification obligatoire, après contrôle de la politique ([`jit-policy.json`](jit-policy.json)) et l'enregistre dans le registre |
| [`Revoke-ExpiredJitAccess.ps1`](Revoke-ExpiredJitAccess.ps1) | Retire l'accès de toutes les lignes du registre dont l'expiration est dépassée |
| [`Invoke-PamRevocations.ps1`](Invoke-PamRevocations.ps1) | Passage planifié : révoque les accès JIT échus et ferme les sessions de bastion échues, avec des identifiants retirés du coffre, seulement s'il y a quelque chose à faire |
| [`Register-PamRevocationTask.ps1`](Register-PamRevocationTask.ps1) | Crée la tâche planifiée qui lance ce passage toutes les 5 minutes |

### ⏰ Révocation planifiée

La révocation ne dépend de personne : la tâche planifiée « IAM-JIT-PAM - révocations »
(`Register-PamRevocationTask.ps1`, à lancer une fois dans un PowerShell administrateur) exécute
`Invoke-PamRevocations.ps1` toutes les 5 minutes.

| Choix | Pourquoi |
|---|---|
| Ouverture de session S4U, sans mot de passe stocké | la tâche tourne session fermée, sans que le mot de passe Windows de la personne soit confié au Planificateur ; elle s'authentifie dans l'annuaire avec les comptes retirés du coffre |
| Accès JIT : compte `svc-jit-pam` | il n'a que le droit nécessaire, modifier les membres des groupes gérés par le JIT |
| Sessions de bastion : compte `adm-bastion-dc` lui-même | la fermeture change son mot de passe. Membre des Admins du domaine, ce compte est protégé : AdminSDHolder réécrit sa liste d'accès toutes les 60 minutes, aucun droit de réinitialisation ne peut donc être délégué à un compte de service. En administrateur du domaine, il peut réinitialiser son propre mot de passe : aucun autre compte d'administration n'est stocké pour la tâche |
| Lecture des registres d'abord | un secret n'est retiré du coffre que s'il y a quelque chose à révoquer : pas 288 retraits par jour dans le registre du coffre |
| Code de sortie et journal | `1` si une révocation échoue, visible dans « Résultat de la dernière exécution » ; chaque passage qui agit ou échoue est noté dans `logs\pam-revocations.log` (non versionné) |

Test réel : accès JIT de 2 minutes accordé à `adm-mfabre` à 17:37:20. La tâche passe à 17:40,
retire `svc-jit-pam` du coffre (motif « Révocation planifiée : 1 accès JIT échu(s) »), révoque
l'accès, termine avec le code `0` et le groupe est vide :

```text
2026-11-29 17:40:03  JIT : 1 accès échu(s) traité(s) (adm-mfabre -> PAM-Privileged-Test)
```

![Tâche planifiée « IAM-JIT-PAM - révocations » : toutes les 5 minutes, dernière exécution réussie (0x0)](screenshots/revocation-planifiee-tache.png)

### ▶️ Utilisation

```powershell
# Identifiants du compte de service du JIT, retirés du coffre (retrait motivé et consigné)
$s   = .\Get-VaultSecret.ps1 -SecretName "svc-jit-pam" -Reason "Accès JIT adm-mfabre"
$jit = New-Object System.Management.Automation.PSCredential("SOCIETY\svc-jit-pam", $s.Secret)

# Accorder un accès de 2 minutes (court exprès, pour observer l'expiration sans attendre),
# à un compte d'administration dédié, approuvé par une autre personne
.\Grant-JitAccess.ps1 -SamAccountName "adm-mfabre" -GroupName "PAM-Privileged-Test" -DurationMinutes 2 -Reason "Test JIT" -ApprovedBy "kdupuis" -Credential $jit

# Attendre l'expiration, puis :
.\Revoke-ExpiredJitAccess.ps1 -Credential $jit
```

Sans `-Credential`, chaque script demande les identifiants du bind AD (`Get-Credential`).

### 🔄 Remplacer un privilège permanent

Démonstration sur le lab (16/12/2026), à partir d'un risque relevé par
[AccessRisk](https://anne-laures.github.io/IAM-Governance-Roadmap/) : `adm-cbonnin` était membre permanent de
`G-ROLE-COREBANKING-ADMIN`, qui donne `CoreBanking-Admin`.

| Étape | Action | Preuve |
|---|---|---|
| 1. Déléguer | `svc-jit-pam` reçoit le droit de modifier les membres de ce seul groupe de rôle (`dsacls`) | liste d'accès du groupe |
| 2. Retirer | le privilège permanent est supprimé (`REM-2026-022`) ; l'identité passe de Modéré à Faible | relevé `2026-12-16-7` |
| 3. Accorder | 15 minutes, motif, approbateur `obourgeois` (propriétaire de `CoreBanking`), 11:00:28 | [`JIT_Access_Ledger.csv`](JIT_Access_Ledger.csv) |
| 4. Retirer seul | la tâche planifiée révoque l'accès échu à 11:20:03, sans intervention ; groupe vide | registre : `Expired` |

```text
2026-12-16 11:20:03  JIT : 1 accès échu(s) traité(s) (adm-cbonnin -> G-ROLE-COREBANKING-ADMIN)
```

La délégation porte sur le groupe de rôle : sur `CoreBanking-Admin` lui-même, le compte de service reste refusé.
L'accès expiré à 11:15 est retiré au passage suivant de la tâche (toutes les 5 minutes).

### 🛡️ Politique d'attribution

[`jit-policy.json`](jit-policy.json) fixe, par groupe (ou par défaut), trois règles vérifiées **avant
toute écriture dans l'annuaire** :

| Règle | Pourquoi |
|---|---|
| Durée maximale (`MaxDurationMinutes`, 30 min pour `PAM-Privileged-Test`, 60 par défaut) | un accès juste-à-temps reste court |
| Approbateur obligatoire (`-ApprovedBy`), distinct du bénéficiaire, du compte qui écrit dans l'annuaire et de la personne qui lance le script | principe des 4 yeux : personne ne s'accorde seul un privilège |
| Compte d'administration dédié (`^adm-`) | un privilège ne se pose pas sur le compte qui sert aussi à la messagerie et à la navigation |

Une demande non conforme est refusée (`Status = Refused`) avec tous ses motifs, sans rien modifier.
Le registre gagne une colonne `ApprovedBy` ; les lignes antérieures sont conservées. Cas testés
(sous Windows PowerShell 5.1 et PowerShell 7) :

| Demande | Résultat |
|---|---|
| `jdupont`, sans approbateur | refusée : compte nominatif ; approbateur requis |
| `adm-mfabre`, 120 min, approuvée par `kdupuis` | refusée : durée 120 min > maximum 30 min |
| `adm-mfabre`, approuvée par `mfabre` | refusée : le bénéficiaire ne peut pas approuver sa propre demande |
| `adm-mfabre`, approuvée par `kdupuis`, accordée avec le compte de `kdupuis` | refusée : l'approbateur ne peut pas être celui qui accorde l'accès |
| `adm-mfabre`, 2 min, approuvée par `kdupuis` | conforme : passe la politique, puis l'attribution AD |

![Demandes non conformes refusées par la politique](screenshots/jit-politique-refus.png)

Rejoué contre le lab : la demande conforme est accordée, tracée avec son approbateur, puis révoquée à
l'expiration.

```powershell
.\Grant-JitAccess.ps1 -SamAccountName adm-mfabre -GroupName PAM-Privileged-Test -DurationMinutes 2 -Reason "Démonstration JIT" -ApprovedBy kdupuis
.\Revoke-ExpiredJitAccess.ps1   # 2 minutes plus tard
```

![Attribution conforme : registre avec approbateur](screenshots/jit-attribution-conforme.png)

![Révocation à l'expiration](screenshots/jit-revocation.png)

Ce test a mis au jour un défaut, corrigé : sous Windows PowerShell 5.1, un registre d'une seule ligne
était lu comme un objet seul et l'ajout d'une ligne échouait **après** l'ajout au groupe. Le privilège
restait alors en place sans ligne au registre, donc sans révocation possible. Désormais la lecture
renvoie toujours une liste et si l'écriture du registre échoue, le script retire l'accès qu'il
vient d'accorder.

L'exemple de bout en bout ci-dessous (`jdupont`, avant la politique) serait aujourd'hui refusé : c'est
précisément le cas que la règle du compte dédié écarte.

**`PAM-Privileged-Test`** est un groupe dédié à ce lab, créé manuellement au préalable dans
`OU=Applications` ou équivalent : ce script ne crée jamais le groupe cible : un groupe à
privilège doit déjà exister avec ses délégations réelles, seule l'appartenance temporaire est
gérée ici.

### 🤖 Compte de service du JIT et détection des attributions hors JIT

Le JIT écrit dans l'annuaire avec son propre compte, **`svc-jit-pam`** et non avec un compte
d'administration du domaine :

| Mesure | Mise en œuvre sur le lab |
|---|---|
| Moindre privilège | un seul droit : modifier l'attribut `member` des groupes gérés par le JIT (`dsacls <groupe> /G "SOCIETY\svc-jit-pam:WP;member"`). Testé : sur `CoreBanking-Admin`, l'annuaire refuse (« Droits d'accès insuffisants ») |
| Secret sous coffre | mot de passe aléatoire de 20 caractères posé par `Rotate-VaultSecret.ps1`, connu du seul coffre ; chaque utilisation passe par un retrait motivé et consigné |
| Compte non délégable | « Le compte est sensible et ne peut pas être délégué » |
| Traçabilité de la personne | le registre garde, en plus du compte qui écrit (`GrantedBy`), la personne qui lance le script (`Operator`) ; l'approbateur ne peut être ni l'un ni l'autre |

Ce compte dédié rend aussi l'attribution **hors JIT** visible. Le SIEM Wazuh du
[lab Kubernetes](https://github.com/Anne-LaureS/Kubernetes-Kind-HA-Lab) reçoit le journal Sécurité
de DC1 et ses règles distinguent les ajouts aux groupes à privilège (`PAM-*`, rôles `*-Admin`,
groupes de niveau 0 reconnus par leur SID) selon le compte qui les fait :

| Règle | Niveau | Évènement |
|---|---|---|
| 100210 | 3 | ajout par `svc-jit-pam` : accès JIT, tracé |
| 100211 | **12** | ajout par tout autre compte : privilège accordé hors JIT (MITRE T1098) |
| 100212 | **14** | ajout dans un groupe de niveau 0 (Admins du domaine, Administrateurs, Admins du schéma, Admins de l'entreprise), par qui que ce soit : aucun accès JIT n'y est prévu |

Résultat sur le lab, à la même seconde : un accès JIT normal (`adm-mfabre`, par `svc-jit-pam`)
produit la trace de niveau 3, un ajout manuel au même groupe par `Administrateur` l'alerte de
niveau 12 :

```text
4728 | règle 100211 niveau 12 | Privilège accordé hors JIT : CN=Christophe Bonnin (adm-cbonnin),OU=Admins,DC=society,DC=local ajouté à SOCIETY\PAM-Privileged-Test par SOCIETY\Administrateur
4728 | règle 100210 niveau 3  | Accès JIT : CN=Mathieu Fabre (adm-mfabre),OU=Admins,DC=society,DC=local ajouté à PAM-Privileged-Test par svc-jit-pam
```

![Alertes Wazuh de DC1 : ajout par Administrateur (hors JIT) et par svc-jit-pam (JIT)](screenshots/wazuh-alerte-hors-jit.png)

### 📊 Exemple de bout en bout

Testé pour de vrai contre le lab (`jdupont` → `PAM-Privileged-Test`, 2 minutes) :

```powershell
.\Grant-JitAccess.ps1 -SamAccountName "jdupont" -GroupName "PAM-Privileged-Test" -DurationMinutes 2 -Reason "Test JIT"
```

![Accès JIT accordé](screenshots/grant-success.png)

Un `Revoke-ExpiredJitAccess.ps1` lancé avant l'expiration confirme correctement qu'il n'y a
rien à faire (`Toujours actifs : 1`, `Accès révoqués : 0`), il ne révoque jamais un accès en
avance. Une fois l'expiration passée :

```powershell
.\Revoke-ExpiredJitAccess.ps1
```

![Accès JIT révoqué à l'expiration](screenshots/revoke-success.png)

`jdupont` a bien perdu l'appartenance à `PAM-Privileged-Test` et le registre
([`JIT_Access_Ledger.csv`](JIT_Access_Ledger.csv)) marque la ligne `Expired`.

### 🔐 Sécurité (volet JIT)

- Groupe cible jamais créé automatiquement : seule l'appartenance temporaire est gérée, pas la
  création de périmètres à privilège.
- `-DurationMinutes` et `-Reason` sont obligatoires, sans valeur par défaut : un accès à
  privilège sans limite de temps ni justification n'est pas un JIT et n'est pas auditable.
- Le registre (`JIT_Access_Ledger.csv`) trace qui a demandé quoi, jusqu'à quand, pourquoi et
  qui a autorisé : c'est la piste d'audit du dispositif, pas un simple journal technique.
- `Revoke-ExpiredJitAccess.ps1` ne casse jamais sur une ligne : un accès déjà retiré
  manuellement entre-temps est signalé (`ExpiredManually`) plutôt que de faire échouer le
  traitement des autres lignes du lot. Il ne conclut à un retrait manuel qu'après avoir vérifié
  dans l'annuaire que le compte n'est plus membre du groupe : si le retrait échoue alors que le
  compte l'est encore, ou si l'annuaire ne répond pas, la ligne reste `Active` pour être retentée
  au passage suivant et le script se termine avec le code 1 pour que la tâche planifiée le
  signale. Un privilège ne peut pas sortir du registre en restant en place.

## 2️⃣ Volet 2 : Coffre-fort de secrets

Stockage chiffré (AES-256, natif PowerShell) d'un mot de passe de compte de service, retrait
("checkout") tracé avec justification et rotation qui change réellement le mot de passe côté
AD : pas seulement côté coffre-fort.

### ⚙️ Les scripts

| Script | Rôle |
|---|---|
| [`Add-VaultSecret.ps1`](Add-VaultSecret.ps1) | Stocke (ou remplace) un secret chiffré, génère la clé de coffre-fort au premier usage |
| [`Get-VaultSecret.ps1`](Get-VaultSecret.ps1) | Retire un secret avec justification obligatoire, journalisé dans un registre d'audit |
| [`Rotate-VaultSecret.ps1`](Rotate-VaultSecret.ps1) | Génère un nouveau mot de passe, le pose sur le compte AD réel, met à jour le coffre-fort |
| [`Export-VaultInventory.ps1`](Export-VaultInventory.ps1) | Inventaire publiable du coffre, sans aucun secret : comptes, date de rotation, nombre de retraits ([`Vault_Inventory.csv`](Vault_Inventory.csv)). Lu par la [revue des identités non humaines](https://github.com/Anne-LaureS/IAM-Access-Recertification#-identités-non-humaines) d'IAM-Access-Recertification |

### ▶️ Utilisation

D'abord créer un compte de service de test dédié (jamais un compte réel) :

```powershell
New-ADUser -Name "svc-vault-test" -SamAccountName "svc-vault-test" -Path "OU=Utilisateurs-Test,DC=society,DC=local" -Server DC1.society.local -Credential (Get-Credential) -Enabled $true -AccountPassword (Read-Host -AsSecureString -Prompt "Mot de passe initial")
```

Puis le cycle de vie complet du secret :

```powershell
# Stocker le secret initial
.\Add-VaultSecret.ps1 -SecretName "svc-vault-test" -SamAccountName "svc-vault-test" -Password (Read-Host -AsSecureString)

# Le retirer pour un usage ponctuel (justification obligatoire)
.\Get-VaultSecret.ps1 -SecretName "svc-vault-test" -Reason "Maintenance planifiée"

# Le faire tourner après usage : change réellement le mot de passe AD
.\Rotate-VaultSecret.ps1 -SecretName "svc-vault-test"
```

### 📊 Exemple de bout en bout

Testé pour de vrai contre le lab (`svc-vault-test`) :

```powershell
.\Add-VaultSecret.ps1 -SecretName "svc-vault-test" -SamAccountName "svc-vault-test" -Password (Read-Host -AsSecureString -Prompt "Mot de passe")
```

![Secret stocké avec succès](screenshots/vault-add-success.png)

Retrait avec justification obligatoire : le secret est rendu en `SecureString`, jamais affiché
en clair sur la console :

```powershell
.\Get-VaultSecret.ps1 -SecretName "svc-vault-test" -Reason "Test coffre-fort"
```

![Secret retiré avec justification](screenshots/vault-get-success.png)

Le retrait est journalisé dans [`Vault_Checkout_Ledger.csv`](Vault_Checkout_Ledger.csv). Rotation
ensuite : change réellement le mot de passe côté AD, pas seulement côté coffre-fort :

```powershell
.\Rotate-VaultSecret.ps1 -SecretName "svc-vault-test"
```

![Secret tourné, mot de passe AD changé](screenshots/vault-rotate-success.png)

### 🔐 Sécurité (volet coffre-fort)

- **Clé de chiffrement en fichier (`vault.key`), pas un HSM** : limite assumée d'un lab, pas ce
  qu'utiliserait un vrai produit PAM en production (CyberArk/HashiCorp Vault reposent sur un
  HSM ou un service de gestion de clés dédié). La clé n'est jamais régénérée automatiquement :
  une régénération rendrait tous les secrets déjà stockés illisibles.
- `Get-VaultSecret.ps1` ne montre jamais le secret en clair sur la console : il est retourné en
  `SecureString` dans l'objet résultat, à l'appelant de le manipuler s'il en a besoin.
- Chaque retrait est obligatoirement justifié et journalisé (`Vault_Checkout_Ledger.csv`) :
  même discipline que le registre JIT.
- `Rotate-VaultSecret.ps1` change le mot de passe réellement côté AD avant de mettre à jour le
  coffre-fort : un ancien secret retiré avant rotation cesse de fonctionner, ce n'est pas
  cosmétique. Le nouveau mot de passe (20 caractères, les 4 catégories) est tiré par le
  générateur cryptographique du système, jamais par `Get-Random`, prévisible ; il est construit
  directement en `SecureString` et chiffré avant le changement dans l'AD : si l'AD refuse, le
  coffre garde l'ancien secret et un échec du chiffrement ne laisse pas un compte dont le
  nouveau mot de passe ne serait stocké nulle part.
- Avec une autre clé, `Get-VaultSecret.ps1` échoue : rien n'est restitué ni consigné comme retrait.

## 3️⃣ Volet 3 : Bastion d'administration

<p align="center"><img src="screenshots/logo-apache-guacamole.png" alt="Apache Guacamole" width="260"><br><sub>Logo : marque de The Apache Software Foundation</sub></p>

L'administration du contrôleur de domaine passe par un bastion **Apache Guacamole** ([`bastion-lab/`](bastion-lab/README.md)) :
connexion par Okta avec deux facteurs, session accordée juste à temps avec motif et approbateur, mot de
passe du compte d'administration **injecté depuis le coffre** sans être montré puis changé en fin de
session, session **enregistrée**. Sur DC1, aucun compte d'administration humain ne peut ouvrir de session
à distance : seul le compte réservé au bastion le peut.

![Session RDP sur DC1 à travers le bastion](screenshots/bastion-session-dc1.png)

| Script | Rôle |
|---|---|
| [`Grant-BastionSession.ps1`](bastion-lab/Grant-BastionSession.ps1) | accorde une session : politique (durée, approbateur), secret retiré du coffre, connexion visible de la seule personne autorisée |
| [`Revoke-ExpiredBastionSessions.ps1`](bastion-lab/Revoke-ExpiredBastionSessions.ps1) | à l'échéance : coupe la session, supprime la connexion, fait tourner le mot de passe |
| [`Test-BastionSessions.ps1`](bastion-lab/Test-BastionSessions.ps1) | contrôle : ticket valide et enregistrement pour chaque session, aucun RDP au DC hors bastion |

Sur le lab : 4 sessions sur 4 conformes et toutes les ouvertures de session RDP de DC1 sont celles du
compte du bastion. Entre deux contrôles, le SIEM Wazuh du
[lab Kubernetes](https://github.com/Anne-LaureS/Kubernetes-Kind-HA-Lab) surveille DC1 en continu : une
session RDP ouverte par un autre compte, même un accès de secours, déclenche une alerte de niveau 12
dans les secondes qui suivent ([détail](bastion-lab/README.md#-détection-en-temps-réel-wazuh)).

## 4️⃣ Revue des comptes à privilèges

Le JIT encadre l'accès qu'on accorde. Encore faut-il savoir **qui détient déjà** un privilège et
avec quel compte. [`Get-PrivilegedAccountReview.ps1`](Get-PrivilegedAccountReview.ps1) croise, sans accès
à l'annuaire, l'audit des rôles, l'inventaire des comptes et le registre des comptes techniques
(catalogue des comptes `Admin`, `Service`, `Builtin`, `Test`, avec leur propriétaire). Par défaut, il
porte sur l'état actuel de l'annuaire : les rôles viennent du **dernier relevé** d'[IAM-Access-Recertification](https://github.com/Anne-LaureS/IAM-Access-Recertification)
et les comptes désactivés de l'inventaire de ce relevé ; l'inventaire complet des comptes reste celui des données
d'exemple, la dormance est donc mesurée à sa date (23/09/2026). `-SampleOnly` rejoue l'audit d'origine.

```powershell
.\Get-PrivilegedAccountReview.ps1               # dernier relevé
.\Get-PrivilegedAccountReview.ps1 -SampleOnly   # audit d'origine
```

Contrôles : privilège porté par un compte nominatif, compte privilégié absent du catalogue, compte
d'administration ou de service sans propriétaire, compte dormant (`-DormantDays`, 90 jours),
compte désactivé qui garde des rôles, compte de test actif.

Sur le dernier relevé (19/12/2026, [`Privileged_Account_Review.csv`](Privileged_Account_Review.csv)) : **28 comptes
examinés, 16 conformes, 12 à traiter**.

| Constat | Comptes | Exemples |
|---|---|---|
| Compte nominatif avec un rôle Admin | 12 | `fguillot` (Monetique-Admin, Risques-Admin), `naubert` et `mkaci` (IT-Admin), `eriou` (Dev-Admin), `jdupont` (Comptabilite-Admin) |
| Conformes | 16 | les 7 comptes `adm-*` dédiés, les 4 comptes de service, les 3 comptes intégrés, les 2 comptes de test désactivés |

Sur l'audit d'origine (`-SampleOnly`), la même revue donnait 32 comptes, 14 conformes et 18 à traiter : 15 comptes
nominatifs avec un rôle Admin, `legacy-admin` absent du catalogue et 2 comptes de test actifs. Les corrections du
16/12/2026 et la campagne 2 ont retiré ces rôles à `bhenry`, `cdurand` et `hlemoine` ; elles ont désactivé
`legacy-admin`, `btest` et `svc-vault-test` et passé le privilège permanent d'`adm-cbonnin` en juste-à-temps.

![Revue des comptes à privilèges sur l'audit d'origine (-SampleOnly) : 32 comptes, 14 conformes](screenshots/revue-comptes-privileges.png)

Capture ci-dessus : la revue sur l'audit d'origine.

Sur 18 comptes qui détiennent encore un rôle Admin, 6 sont des comptes `adm-*` dédiés et catalogués. La
remédiation est double : créer un compte `adm-` pour chacun des 12 comptes nominatifs, puis n'accorder les rôles
Admin que par JIT, sous la politique ci-dessus. Elle est prévue à la campagne de janvier 2027.

Limite : l'annuaire du lab n'enregistre presque aucune date de connexion. Le contrôle « jamais
connecté » est donc désactivé par défaut (`-FlagNeverLoggedOn` pour l'activer) : il signalerait presque
tous les comptes, sans rien apprendre.

## ✅ Tests

Chaque push et chaque pull request lancent les tests ([`tests/`](tests/), Pester) sous **Windows
PowerShell 5.1 et sous PowerShell 7**. L'annuaire et l'API du bastion ne sont pas joignables depuis
GitHub Actions : les tests les remplacent par des doublures qui consignent chaque appel. On vérifie
ainsi ce que chaque script aurait fait dans l'AD et dans le bastion et surtout ce qu'il fait quand
ils refusent ou ne répondent pas.

| Fichier | Ce qu'il vérifie |
|---|---|
| [`Jit.Tests.ps1`](tests/Jit.Tests.ps1) | Chaque règle de `jit-policy.json` (durée maximale par groupe et par défaut, compte d'administration dédié, approbateur obligatoire, ni le bénéficiaire, ni le compte qui écrit, ni la personne qui lance le script ne s'approuvent) refuse sans rien écrire dans l'annuaire ; registre complet, avec la personne qui lance le script quand le JIT écrit avec son compte de service, y compris à partir d'un registre d'une seule ligne à l'ancien format ; attribution annulée si le registre ne peut pas être écrit ; à l'expiration, retrait des seuls accès échus, `ExpiredManually` seulement si le compte n'est vraiment plus membre, sinon ligne gardée `Active` et retentée |
| [`Vault.Tests.ps1`](tests/Vault.Tests.ps1) | Clé AES-256, aucun secret en clair dans `Vault.json`, restitution exacte, motif consigné à chaque retrait, remplacement d'un secret sans toucher aux autres, refus d'un secret inconnu ou d'une autre clé sans rien consigner ; rotation : même mot de passe dans l'AD et dans le coffre, 20 caractères et 4 catégories, jamais deux fois le même sur 15 rotations, coffre intact si l'AD refuse |
| [`Bastion.Tests.ps1`](tests/Bastion.Tests.ps1) | Chaque règle de `bastion-policy.json` refuse sans appeler le bastion ni le coffre ; une session accordée injecte le compte et le mot de passe du coffre, est enregistrée (vidéo et frappes), visible de la seule personne autorisée, consignée avec son échéance ; la connexion est retirée si le droit ou le registre ne peuvent pas être écrits ; à l'échéance, session coupée, connexion supprimée, mot de passe changé et rotation retentée (`RotationPending`) tant que l'AD la refuse ; le contrôle classe chaque session (conforme, sans enregistrement, hors ticket, accès de secours) et chaque RDP sur le DC |
| [`Revocations.Tests.ps1`](tests/Revocations.Tests.ps1) | Passage planifié : aucun retrait du coffre ni appel quand rien n'est échu ; un accès JIT échu est révoqué avec `svc-jit-pam`, une session de bastion échue ou en attente de rotation avec `adm-bastion-dc`, un seul retrait motivé par passage ; l'échec d'une révocation donne le code 1 et une ligne de journal sans bloquer l'autre ; secret absent du coffre. Tâche : toutes les 5 minutes, Windows PowerShell sans interaction, S4U sans privilège élevé, une instance à la fois |
| [`Regression.Tests.ps1`](tests/Regression.Tests.ps1) | La revue des comptes à privilèges, rejouée sur le dernier relevé d'IAM-Access-Recertification, reproduit exactement [`Privileged_Account_Review.csv`](Privileged_Account_Review.csv), qui alimente le dashboard ; avec `-SampleOnly`, elle retrouve l'audit d'origine (32 comptes, 14 conformes, 15 nominatifs) |
| [`Quality.Tests.ps1`](tests/Quality.Tests.ps1) | Analyse statique (PSScriptAnalyzer) de tous les scripts, zéro avertissement avec les réglages de [`PSScriptAnalyzerSettings.psd1`](PSScriptAnalyzerSettings.psd1) et encodage UTF-8 avec BOM |

```powershell
Install-Module Pester -RequiredVersion 6.2.0 -Scope CurrentUser -SkipPublisherCheck
Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser
Invoke-Pester .\tests   # IAM-Access-Recertification cloné à côté pour la revue des comptes
```

## 🔐 Précautions communes

- **Fichiers `.ps1`/`.csv`/`.json` en UTF-8 avec BOM** dès leur création, comme le reste du
  portfolio : Windows PowerShell 5.1 lit mal les accents sans ce marqueur en tête de fichier.
- **Ne jamais utiliser ces scripts (JIT ou coffre-fort) sur Domain Admins ou un compte/groupe
  sensible réel** en dehors d'un périmètre de test dédié.

---

## 📜 Licence

Publié sous licence [MIT](LICENSE) © 2026 Anne-LaureS : réutilisation libre, à condition de conserver la
mention de copyright. Fourni « tel quel », sans garantie.
