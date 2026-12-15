# Projet IDS — SOC de laboratoire (TP1 NIDS + TP2 HIDS)

Filière SSIR, TEK-UP University — module *Détection d'intrusions et gestion d'alertes*.

Plateforme SOC complète construite sous VMware Workstation :
- **TP1** : NIDS (Suricata + Zeek) → SIEM Splunk Enterprise → Grafana.
- **TP2** : HIDS (Wazuh) ajouté, corrélation hybride NIDS+HIDS dans Splunk, vue SOC unifiée dans Grafana.

Les machines virtuelles elles-mêmes (disques, ISO) ne sont **pas** versionnées ici (volumes trop
importants) ; seuls les livrables, configurations et scripts d'automatisation le sont.

## Contenu

| Dossier / fichier | Contenu |
|---|---|
| `L1_Compte_rendu_TP1.pdf` | Compte-rendu technique TP1 (architecture NIDS, Suricata, Zeek, Splunk, Grafana, scénarios S1-S3) |
| `L1_Compte_rendu_TP2_consolide.pdf` | Compte-rendu consolidé TP1+TP2 (HIDS Wazuh, corrélation SOC, scénarios S1-S4) |
| `L2_configurations_TP1.zip` | Configs déployées : suricata.yaml, local.rules, scripts Zeek, forwarder Splunk, provisioning Grafana |
| `L2_configurations_TP2.zip` | Configs Wazuh (local_rules.xml, ossec.conf), 2e forwarder, index Splunk, savedsearches |
| `L3/` | Exports JSON des 3 tableaux de bord Grafana + captures d'écran |
| `preuves/` | Registres de tests réels (commandes + sorties des campagnes d'attaque Kali) et scripts de scénario |
| `scripts/` | Scripts d'automatisation utilisés pour construire et exploiter le labo (voir ci-dessous) |
| `rendu_final/` | Compte-rendu final consolidé TP1+TP2 et support de présentation (PPTX) |
| `sujets/` | Énoncés originaux des TP1 et TP2 |

## Scripts (`scripts/`)

Scripts Python/Bash utilisés pour : générer les tableaux de bord Grafana par API, créer les
recherches/alertes Splunk par API REST, et générer les rapports PDF. Les mots de passe de
laboratoire y ont été remplacés par des espaces réservés avant publication.

## Comptes et mots de passe

Tous les identifiants apparaissant dans les comptes-rendus et les journaux de test sont des
**comptes de laboratoire jetables**, propres à cet environnement isolé (segments réseau NAT/LAN
privés, sans accès Internet entrant). Ils ne doivent pas être réutilisés ailleurs.

## Architecture réseau

- Réseau surveillé : `192.168.10.0/24` (Kali, serveur cible)
- Réseau de gestion SOC : `192.168.20.0/24` (sonde NIDS, Splunk, Grafana + Wazuh Manager co-hébergé)

Voir le compte-rendu consolidé pour le détail complet (adressage, justification des écarts par
rapport aux ressources conseillées, ajustements techniques documentés).
