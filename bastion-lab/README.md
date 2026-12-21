# 🏰 Bastion d'administration : sessions à privilèges contrôlées et enregistrées

![Apache Guacamole](https://img.shields.io/badge/Apache%20Guacamole-1.5.5-578B34?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![Okta](https://img.shields.io/badge/Okta-SAML%20%C2%B7%20MFA-007DC1?style=for-the-badge&logo=okta&logoColor=white)
![PAM](https://img.shields.io/badge/PAM-Sessions%20enregistr%C3%A9es-0d1117?style=for-the-badge)

<p align="center"><img src="../screenshots/logo-apache-guacamole.png" alt="Apache Guacamole" width="320"><br><sub>Logo : marque de The Apache Software Foundation</sub></p>

Le bastion est le point de passage obligé de l'administration du contrôleur de domaine. Apache
Guacamole, open source, ouvre la session RDP dans le navigateur. Sur DC1, aucun compte
d'administration humain ne peut ouvrir de session à distance : seul le compte réservé au bastion le
peut et son mot de passe ne sort jamais du coffre.

| Exigence PAM | Comment le lab y répond |
|---|---|
| Point d'accès unique | RDP sur DC1 autorisé seulement depuis l'adresse du bastion (pare-feu Windows) et pour le seul groupe Administrateurs (droit « ouverture de session par les services Bureau à distance ») |
| Authentification forte | connexion au bastion par Okta (SAML), politique « Lab - MFA obligatoire » : deux facteurs |
| Moindre privilège dans le temps | une session s'accorde juste à temps, pour une cible et une durée limitées, avec motif et approbateur ([`bastion-policy.json`](bastion-policy.json)) |
| Secret jamais exposé | le mot de passe du compte `adm-bastion-dc` est injecté dans la session depuis le coffre d'IAM-JIT-PAM : la personne ne le voit pas et il change à la fin de la session |
| Traçabilité | chaque session est enregistrée (vidéo et frappes clavier), rejouable depuis l'historique du bastion ; retraits du coffre et sessions accordées sont consignés |
| Contrôle | `Test-BastionSessions.ps1` vérifie que chaque session a un ticket valide et un enregistrement et qu'aucune connexion RDP au DC ne contourne le bastion |
| Détection en temps réel | un agent Wazuh sur DC1 envoie le journal Sécurité au SIEM du lab : toute session RDP ouverte par un autre compte qu'`adm-bastion-dc` déclenche une alerte de niveau 12 dans les secondes qui suivent |

## 🏗️ Architecture

```mermaid
flowchart LR
    P["Administratrice<br/>(navigateur)"]:::ad -->|SAML, deux facteurs| O["🔑 Okta"]:::okta
    P -->|HTTP 8085| G["⏱️ Guacamole<br/>+ guacd"]:::pam
    G -->|mot de passe injecté<br/>depuis le coffre| DC[("DC1<br/>RDP 3389")]:::ad
    G --- R[("⏱️ Enregistrements<br/>des sessions")]:::pam
    V["⏱️ Coffre IAM-JIT-PAM<br/>adm-bastion-dc"]:::pam -.->|Grant-BastionSession| G
    X["Compte d'administration<br/>humain (adm-*)"]:::risk -.-x|RDP direct refusé| DC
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

## 🧭 Parcours d'une session

1. **Demande et accord.** Une personne habilitée accorde la session :
   ```powershell
   .\Grant-BastionSession.ps1 -User admin-iam -Target DC1 -DurationMinutes 45 `
       -Reason "Vérification des GPO du contrôleur de domaine" -ApprovedBy kdupuis
   ```
   La politique refuse une durée hors limite, un approbateur absent ou identique au demandeur, une
   cible ou une personne inconnue. Le secret est retiré du coffre (motif et ticket consignés), une
   connexion « DC1 - BAST-<date-heure> » est créée avec le mot de passe injecté et elle n'est
   visible que de la personne autorisée.

2. **Connexion au bastion par Okta**, deux facteurs :
   `http://localhost:8085/guacamole/api/ext/saml/login`

   <img src="../screenshots/bastion-connexion-okta.png" alt="Page de connexion Okta pour Lab - Bastion" width="340">

3. **Session sur le DC**, ouverte en `adm-bastion-dc` sans saisie de mot de passe et enregistrée :

   ![Session RDP sur DC1 à travers le bastion](../screenshots/bastion-session-dc1.png)

   La personne est connue du bastion sous le nom `admin-iam` :

   <img src="../screenshots/bastion-menu-admin-iam.png" alt="Menu du bastion : utilisatrice admin-iam, connexion DC1 - BAST" width="420">

4. **Fin de la session.** À l'échéance, `Revoke-ExpiredBastionSessions.ps1`, lancé toutes les 5 minutes
   par la [révocation planifiée](../README.md#-révocation-planifiée) avec le compte du bastion retiré du coffre, coupe la
   session en cours, supprime la connexion et fait tourner le mot de passe d'`adm-bastion-dc` dans
   l'AD et dans le coffre : le mot de passe injecté ne vaut plus rien. `-Ticket` ferme une session
   avant l'échéance. Si l'AD refuse la rotation, la session passe à `RotationPending` : le mot de
   passe injecté reste valable, la rotation est donc retentée à chaque passage jusqu'à réussir et
   le script se termine avec le code 1 pour que la tâche planifiée le signale.

**Le contournement est refusé.** Un compte d'administration humain, avec son mot de passe correct, ne
peut pas ouvrir de session RDP sur le DC :

<img src="../screenshots/bastion-rdp-direct-refuse.png" alt="Connexion Bureau à distance refusée pour adm-mfabre" width="480">

Droits relevés sur DC1 :

| Droit | Titulaires |
|---|---|
| Ouverture de session par les services Bureau à distance | `BUILTIN\Administrateurs` |
| Membres effectifs d'Administrateurs | `adm-bastion-dc` (sous coffre, via le bastion) ; `Administrateur`, `compte-perso` (compte d'administration personnel) : accès de secours |
| Comptes d'administration humains (`adm-*`) | aucun n'est administrateur : RDP refusé |

## 🔍 Contrôle des sessions

```powershell
.\Test-BastionSessions.ps1 -CheckDirectRdp -Credential (Import-Clixml $env:USERPROFILE\.lab-ad-cred.xml)
```

Croise l'historique du bastion, les enregistrements, le registre des sessions accordées et, avec
`-CheckDirectRdp`, les ouvertures de session RDP du journal Sécurité de DC1 (évènement 4624, type 10).
Résultat sur le lab ([`Bastion_Session_Audit.csv`](Bastion_Session_Audit.csv)) :

| Source | Constat | Nombre |
|---|---|---|
| Bastion | sessions sous ticket valide, enregistrées | 4 sur 4 conformes |
| DC1, journal Sécurité | ouvertures de session RDP | toutes avec `adm-bastion-dc`, aux minutes des sessions du bastion : aucun RDP hors bastion |

Statuts possibles : Conforme, Hors ticket (pas de ticket, ou session hors de sa période), Sans
enregistrement, Accès de secours (compte local `guacadmin`) et pour le DC : RDP hors bastion.

### 🚨 Détection en temps réel (Wazuh)

Le contrôle ci-dessus se lance à la demande. Entre deux contrôles, le SIEM Wazuh du
[lab Kubernetes](https://github.com/Anne-LaureS/Kubernetes-Kind-HA-Lab#-agent-windows-sur-le-contrôleur-de-domaine--alerte--rdp-hors-bastion-)
prend le relais : un agent sur DC1 lui envoie le journal Sécurité et trois règles classent chaque
ouverture de session RDP.

| Règle | Niveau | Évènement |
|---|---|---|
| 100200 | 3 | session RDP ouverte par `adm-bastion-dc` : attendue, tracée |
| 100201 | **12** | session RDP ouverte par tout autre compte : contournement du bastion |
| 100202 | 10 | ouverture de session RDP refusée : tentative de contournement |

Test sur le lab : session RDP directe avec le compte de secours `SOCIETY\Administrateur`. L'alerte
100201 arrive dans le dashboard Wazuh quelques secondes après l'ouverture de session :

![Alerte Wazuh : RDP hors bastion sur DC1, compte Administrateur](../screenshots/wazuh-alerte-rdp-hors-bastion.png)

<img src="../screenshots/wazuh-alerte-rdp-regle.png" alt="Détail de l'alerte : règle 100201, niveau 12, MITRE T1021.001" width="720">

Les règles, leur test automatisé (une session du bastion en Kerberos et en NTLM, un contournement,
un refus, une ouverture de session réseau) et le raccordement de l'agent sont décrits dans le lab
Kubernetes.

## 🛠️ Mise en place

| Étape | Commande |
|---|---|
| Démarrer le bastion (Docker, `127.0.0.1:8085`) : secrets générés dans `.env`, mot de passe par défaut de `guacadmin` remplacé | `.\Invoke-BastionLab.ps1 -Action Up` |
| Connexion par Okta (SAML), utilisateur du bastion | `.\Set-BastionOktaSso.ps1 -OktaDomain <organisation>.okta.com` |
| Compte cible : `adm-bastion-dc`, administrateur du domaine, mot de passe aléatoire mis au coffre (`Add-VaultSecret.ps1`, puis `Rotate-VaultSecret.ps1`) | une fois, sur le domaine |
| Pare-feu de DC1 : règle « RDP - bastion uniquement », port 3389 depuis l'adresse du bastion | une fois, sur DC1 |

**Points de configuration.**

- **SAML plutôt qu'OpenID Connect.** L'extension OpenID de Guacamole (1.5 comme 1.6) n'envoie pas le
  paramètre `state`, qu'Okta exige ; l'extension SAML n'a pas cette limite.
- **Identité transmise par Okta.** L'identifiant SAML (NameID) est le nom d'utilisateur de
  l'application, saisi par l'administrateur pour chaque affectation (`admin-iam`) : le bastion ne reçoit
  pas l'adresse de la personne.
- **Enregistrements.** guacd écrit chaque session dans `recordings/` (chemin
  `${HISTORY_PATH}/${HISTORY_UUID}`), que Guacamole relit pour la lecture depuis l'historique.
  Ce dossier, comme `.env` et `okta-idp-metadata.xml`, n'est jamais versionné.

## ⚠️ Limites

- Le bastion tourne sur le poste d'administration : pour le DC, les deux ont la même adresse. Le
  verrouillage repose donc sur les droits (seul le compte du bastion peut ouvrir une session à
  distance), pas sur l'adresse. En production, le bastion a sa propre machine et son propre réseau.
- `Administrateur` et le compte d'administration personnel (`compte-perso`) gardent leur droit RDP : ce sont les accès de secours du lab.
  Chaque usage en RDP déclenche une alerte Wazuh de niveau 12. En production, ils seraient en plus
  sous coffre, avec un mot de passe changé après chaque usage.
- Le compte local `guacadmin` reste utilisable en secours ; ses sessions sont signalées « Accès de
  secours » par le contrôle.
- Les enregistrements restent sur le poste ; en production, ils iraient vers un stockage protégé en
  écriture, avec durée de conservation.
