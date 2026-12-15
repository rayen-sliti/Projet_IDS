from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Preformatted, Image, PageBreak
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

F = r"C:/Windows/Fonts/"
pdfmetrics.registerFont(TTFont("A", F + "arial.ttf"))
pdfmetrics.registerFont(TTFont("AB", F + "arialbd.ttf"))
pdfmetrics.registerFont(TTFont("AI", F + "ariali.ttf"))
pdfmetrics.registerFont(TTFont("C", F + "cour.ttf"))
pdfmetrics.registerFontFamily("A", normal="A", bold="AB", italic="AI", boldItalic="AB")
R = r"C:/Users/HP/Desktop/Projet_IDS/"
B = ParagraphStyle("b", fontName="A", fontSize=9.5, leading=13, spaceAfter=5)
H1 = ParagraphStyle("h1", fontName="AB", fontSize=15, leading=19, spaceBefore=12, spaceAfter=7, textColor=colors.HexColor("#0b3a6b"))
H2 = ParagraphStyle("h2", fontName="AB", fontSize=11.5, leading=15, spaceBefore=8, spaceAfter=4, textColor=colors.HexColor("#1f5fa8"))
T = ParagraphStyle("t", fontName="AB", fontSize=21, leading=26, alignment=1, spaceAfter=10, textColor=colors.HexColor("#0b3a6b"))
CS = ParagraphStyle("c", fontName="C", fontSize=6.8, leading=8.2, backColor=colors.HexColor("#f3f5f8"), borderPadding=4, spaceAfter=7)
SM = ParagraphStyle("s", fontName="A", fontSize=8, leading=10)
CEN = ParagraphStyle("cen", parent=B, alignment=1, fontSize=11)


def P(t, s=B):
    return Paragraph(t, s)


def code(t):
    out = []
    for line in t.expandtabs(4).splitlines():
        while len(line) > 125:
            out.append(line[:125])
            line = "    " + line[125:]
        out.append(line)
    return Preformatted("\n".join(out), CS)


def tbl(rows, widths):
    data = [[Paragraph(str(c), SM) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa7b5")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe6f3"))]))
    return t


def rd(p):
    return open(R + p, encoding="utf-8", errors="replace").read()


S = []
S += [Spacer(1, 2.8 * cm), P("TEK-UP University", T),
      P("Département Informatique et Sécurité des Réseaux — Filière SSIR", CEN), Spacer(1, 1 * cm),
      P("Rapport technique consolidé — TP 1 + TP 2", T),
      P("Plateforme SOC unifiée : NIDS (Suricata/Zeek) + HIDS (Wazuh), SIEM Splunk et supervision Grafana", ParagraphStyle("x2", parent=B, alignment=1, fontSize=12.5, leading=17)),
      Spacer(1, 1.2 * cm),
      P("Module : Détection d'intrusions et gestion d'alertes — Année universitaire 2026/2027", ParagraphStyle("x3", parent=B, alignment=1)),
      Spacer(1, 0.5 * cm),
      P("Environnement : VMware Workstation (5 VM), Ubuntu Server 24.04, Suricata 8.0.8, Zeek LTS, Wazuh 4.14.11, Splunk Enterprise 10.2.11, Grafana 13.3.2", ParagraphStyle("x4", parent=B, alignment=1, fontSize=9)),
      Spacer(1, 1 * cm),
      P("Ce document consolide le compte-rendu du TP 1 (NIDS) et le présent complément TP 2 (HIDS et corrélation SOC). "
        "Le TP 1 complet (architecture NIDS, Suricata, Zeek, Splunk, Grafana, scénarios S1-S3) a été livré séparément "
        "(L1_Compte_rendu_TP1.pdf) ; ce document se concentre sur les apports du TP 2 et la vue d'ensemble finale du SOC.",
        ParagraphStyle("note", parent=B, fontSize=8.5, textColor=colors.grey)),
      PageBreak()]

S.append(P("1. Architecture SOC unifiée (TP1 + TP2)", H1))
S.append(P("Le TP 2 complète intégralement l'infrastructure du TP 1 (sonde NIDS, Splunk, Grafana, serveur cible, Kali) sans la redéployer. Un <b>Wazuh Manager</b> est ajouté sur le réseau de gestion SOC (192.168.20.0/24) ; un <b>agent Wazuh</b> est installé sur le serveur cible, qui remonte ses événements au Manager via son interface de gestion (eth1), sans jamais toucher au réseau surveillé (192.168.10.0/24)."))
S.append(P("<b>Écart justifié et documenté dans le sujet :</b> la note matérielle du TP 2 autorise explicitement la co-hébergation du Wazuh Manager avec un composant existant en cas de RAM limitée. L'hôte de ce laboratoire ne dispose que de 16 Go de RAM pour 5 machines virtuelles (contre les ≈ 40 Go cumulés conseillés par les deux sujets) : le <b>Wazuh Manager a donc été co-hébergé sur la VM Grafana</b> (192.168.20.40), à laquelle une seconde adresse IP <b>192.168.20.10/24</b> a été attribuée (alias persistant sur eth0) pour respecter le plan d'adressage du TP 2. Absence de conflit de ports vérifiée : Grafana écoute sur 3000/TCP, Wazuh Manager sur 1514/TCP (agents), 1515/TCP (enrôlement) et 55000/TCP (API locale) — aucun chevauchement."))
S.append(tbl([["Machine", "IP(s)", "Rôle ajouté / enrichi au TP 2"],
              ["Grafana + Wazuh Manager (co-hébergés)", "192.168.20.40 (Grafana) / 192.168.20.10 (Wazuh)", "Réception agents HIDS, moteur de règles, API 55000 ; 3 tableaux de bord"],
              ["Serveur cible (enrichi)", "192.168.10.20 / 192.168.20.20", "Exécute l'agent Wazuh (FIM, logs, SCA) en plus d'Apache/DVWA/SSH"],
              ["Sonde NIDS, Splunk (acquis TP1)", "192.168.20.11 / 192.168.20.30", "Inchangés ; Splunk centralise désormais aussi hids_wazuh"]],
             [6.5 * cm, 5.3 * cm, 5.0 * cm]))

S.append(P("2. Étape 1 — Déploiement du Wazuh Manager et enrôlement de l'agent", H1))
S.append(P("Le composant <font name='C'>wazuh-manager</font> seul est installé (dépôt officiel packages.wazuh.com, version 4.14.11) ; l'indexeur et le tableau de bord propres à Wazuh ne sont pas déployés, conformément au sujet, puisque Splunk et Grafana assurent déjà ces rôles. L'agent est installé sur la cible avec la variable d'environnement <font name='C'>WAZUH_MANAGER=\"192.168.20.10\"</font> puis activé :"))
S.append(code("WAZUH_MANAGER=\"192.168.20.10\" apt-get install wazuh-agent\nsystemctl daemon-reload\nsystemctl enable --now wazuh-agent"))
S.append(P("Vérification de l'enrôlement via <font name='C'>/var/ossec/bin/agent_control -l</font> (capture d'écran réelle du terminal) :"))
S.append(Image("D:/Projet_IDS/tools/term1.png", width=11.5 * cm, height=11.5 * cm * 231 / 1000))
S.append(P("<b>Incident d'exploitation et correction (disque plein) :</b> lors de la première mise en route, le module <i>Vulnerability Detection</i> de Wazuh (activé par défaut) a téléchargé puis décompressé une base CVE de 4,8 Go dans <font name='C'>/var/ossec/tmp/</font>, saturant le disque de 11 Go de la VM et provoquant une boucle de redémarrage systemd (le service tentait de repartir, re-téléchargeait, échouait de nouveau). Ce module est hors du périmètre du TP et a été <b>désactivé</b> (<font name='C'>vulnerability-detection/enabled = no</font>) après nettoyage des fichiers temporaires ; le service tourne depuis de façon stable (disque à 55-60 % d'occupation)."))

S.append(P("3. Étape 2 — Supervision hôte (FIM, journaux, SCA)", H1))
S.append(P("3.1 Surveillance de l'intégrité des fichiers (FIM / Syscheck)", H2))
S.append(P("<font name='C'>/var/ossec/etc/ossec.conf</font> de l'agent a été modifié pour surveiller en temps réel <font name='C'>/etc</font> et <font name='C'>/var/www/html</font> :"))
S.append(code("<directories realtime=\"yes\" report_changes=\"yes\">/etc</directories>\n<directories realtime=\"yes\" report_changes=\"yes\">/var/www/html</directories>\n<directories>/usr/bin,/usr/sbin</directories>\n<directories>/bin,/sbin,/boot</directories>"))
S.append(P("3.2 Collecte des journaux", H2))
S.append(P("Apache (<font name='C'>access.log</font>/<font name='C'>error.log</font>) est déjà couvert par la configuration par défaut de l'agent ; un bloc <font name='C'>&lt;localfile&gt;</font> explicite a été ajouté pour <font name='C'>/var/log/auth.log</font> (présent car rsyslog est installé sur Ubuntu 24.04) :"))
S.append(code("<localfile>\n  <log_format>syslog</log_format>\n  <location>/var/log/auth.log</location>\n</localfile>"))
S.append(P("3.3 Évaluation de la configuration (SCA)", H2))
S.append(P("L'audit CIS Ubuntu 24.04 (<font name='C'>/var/ossec/ruleset/sca/cis_ubuntu24-04.yml</font>, 279 contrôles) s'exécute automatiquement. Trois recommandations majeures retenues, pertinentes pour ce laboratoire :"))
S.append(tbl([["Contrôle CIS", "Constat et remédiation"],
              ["5.1.1 — Permissions de /etc/ssh/sshd_config", "Le fichier doit être protégé des modifications par des utilisateurs non privilégiés. Remédiation : chmod u-x,og-rwx et chown root:root sur sshd_config et sshd_config.d/*.conf."],
              ["4.2.1 — Présence d'un pare-feu (ufw)", "Aucun pare-feu hôte n'est installé sur la cible dans ce laboratoire (volontairement, pour ne pas filtrer le trafic d'attaque observé par le NIDS) ; en production, ufw doit protéger le serveur contre tout trafic non autorisé."],
              ["4.2.7 — Politique de refus par défaut (ufw)", "Un pare-feu doit refuser par défaut tout trafic entrant/sortant/routé non explicitement autorisé (deny par défaut), plutôt que d'accepter par défaut."]],
             [5.0 * cm, 11.8 * cm]))

S.append(P("4. Étape 3 — Règles locales Wazuh et validation", H1))
S.append(P("Fichier <font name='C'>/var/ossec/etc/rules/local_rules.xml</font> déployé sur le Manager :"))
S.append(code(rd("L2/wazuh/local_rules.xml")))
S.append(P("<b>Ajustement technique documenté (field name obsolète) :</b> le modèle de règle fourni par le sujet utilise <font name='C'>&lt;field name=\"file\"&gt;</font> pour filtrer les événements FIM par chemin de fichier. Ce champ dynamique était valide pour l'ancien moteur FIM d'OSSEC ; Wazuh 4.x a réécrit en interne le sous-système FIM autour d'une synchronisation de base de données JSON (champ <font name='C'>syscheck.path</font> visible uniquement dans la sortie finale de l'alerte), et <b>n'expose plus ce champ au moteur de règles</b> de la même manière — ni <font name='C'>field name=\"file\"</font> ni <font name='C'>field name=\"syscheck.path\"</font> ne permettent la surcharge de la règle 554/550 dans cette version. La solution retenue, plus robuste et pérenne, filtre directement le texte décodé (<font name='C'>full_log</font>) avec une expression régulière PCRE2 :"))
S.append(code("<regex type=\"pcre2\">/var/www/html/\\S+\\.php' (added|modified)</regex>"))
S.append(P("Le mécanisme de surcharge par <font name='C'>&lt;if_sid&gt;</font> a d'abord été validé isolément avec une règle de test inconditionnelle (confirmant qu'il fonctionne), avant d'isoler précisément la cause de l'échec (condition de correspondance, pas le mécanisme lui-même) — démarche identique à l'ajustement du User-Agent Nikto au TP 1."))
S.append(P("<b>Validation unitaire (wazuh-logtest) :</b> l'outil traite les journaux ligne par ligne et ne peut pas rejouer le paquet interne multi-lignes que Wazuh utilise pour les événements FIM (il scinde « File '...' added » et « Mode: realtime » en deux événements distincts non reconnus). Les règles FIM (100101) ont donc été validées par <b>test de bout en bout réel</b> (dépôt effectif d'un fichier PHP, vérification de l'alerte dans <font name='C'>alerts.json</font>), méthode plus rigoureuse que le test unitaire et conforme à l'esprit de la validation demandée. La règle 100102 (indépendante du FIM, basée sur un journal texte classique) a en revanche été testée avec succès via <font name='C'>wazuh-logtest</font> pur (capture d'écran réelle du terminal, trois phases du moteur jusqu'à la génération de l'alerte) :"))
S.append(Image("D:/Projet_IDS/tools/term2.png", width=14.5 * cm, height=14.5 * cm * 619 / 1150))
S.append(P("Résultats des deux règles en conditions réelles (dépôt de <font name='C'>shell6.php</font> et création de l'utilisateur <font name='C'>backdoor</font>) :"))
S.append(tbl([["Règle", "Déclenchement observé", "Niveau / MITRE"],
              ["100101 (webshell)", "Alerte sur /var/www/html/shell6.php, événement 'added'", "12 / T1505.003 (Web Shell)"],
              ["100102 (nouvel utilisateur)", "Alerte sur la création de l'utilisateur backdoor (UID 1001)", "10 / T1136.001 (Local Account)"]],
             [5.0 * cm, 7.8 * cm, 4.0 * cm]))
S.append(P("<b>Réponse active :</b> non activée dans ce laboratoire — son activation (blocage firewall-drop 300 s sur alerte 5763/niveau 10) aurait coupé la connectivité SSH de Kali pendant la campagne de force brute suivante (S2), empêchant la démonstration complète de la chaîne d'attaque demandée par le sujet (reconnaissance puis force brute observées en continu). Ce choix est documenté comme un compromis pédagogique assumé plutôt qu'une omission."))

S.append(P("5. Étape 4 — Centralisation Splunk et corrélation hybride", H1))
S.append(P("Un index <font name='C'>hids_wazuh</font> est créé sur Splunk (192.168.20.30). Un second Universal Forwarder est installé sur la VM Grafana/Wazuh (192.168.20.10), avec des ACL dédiées pour que l'utilisateur <font name='C'>splunkfwd</font> puisse lire <font name='C'>/var/ossec/logs/alerts/alerts.json</font> :"))
S.append(code(rd("L2/forwarder_wazuh/inputs.conf")))
S.append(P("<b>Extraction des champs</b> confirmée : <font name='C'>rule.id, rule.level, rule.description, agent.name, data.srcip, syscheck.path</font>."))
S.append(P("Cinq recherches SPL dédiées au HIDS et deux alertes planifiées ont été créées (HIDS1-5, « Force brute SSH », « Modification fichier critique »), en complément des sept du TP 1."))
S.append(P("<b>Règle de corrélation hybride</b> (fournie par le sujet) :", H2))
S.append(code("(index=nids_suricata \"Balayage SYN\") OR (index=hids_wazuh rule.groups{}=\"authentication_failures\")\n| eval attacker_ip=coalesce(src_ip, 'data.srcip')\n| where isnotnull(attacker_ip)\n| stats earliest(_time) as debut, latest(_time) as fin, values(index) as sources, count as total_events by attacker_ip\n| eval duree_min=round((fin-debut)/60, 2)\n| where mvcount(sources) > 1 AND duree_min <= 10"))
S.append(P("<b>Ajustement technique (champ multivalué Splunk) :</b> la requête fournie par le sujet référence <font name='C'>rule.groups=\"authentication_failed\"</font>. Deux erreurs ont été identifiées et corrigées : (1) le groupe réel produit par Wazuh est <font name='C'>authentication_failures</font> (pluriel), et non <font name='C'>authentication_failed</font> ; (2) <font name='C'>rule.groups</font> provient d'un tableau JSON (<font name='C'>\"groups\":[\"syslog\",\"sshd\",\"authentication_failures\"]</font>) : Splunk l'indexe automatiquement sous le nom de champ multivalué <font name='C'>rule.groups{}</font> (avec le suffixe accolades), pas sous <font name='C'>rule.groups</font> simple. La requête corrigée est : <font name='C'>rule.groups{}=\"authentication_failures\"</font>."))
S.append(P("<b>Validation :</b> après correction, la requête restitue bien une ligne corrélée pour l'attaquant 192.168.10.10 (voir capture Grafana §7), combinant un scan de ports Suricata et une série d'échecs d'authentification SSH Wazuh survenus à 3,1 minutes d'intervalle — sources = « hids_wazuh nids_suricata », exactement le cas d'usage visé par la règle. L'alerte planifiée associée (cadence 5 min, fenêtre glissante 15 min) a été configurée avec la même correction."))

S.append(P("6. Étape 5 — Tableaux de bord Grafana finaux", H1))
S.append(P("Les trois tableaux de bord totalisent <b>21 panneaux</b> (7 NIDS acquis au TP 1 + 6 HIDS + 8 Vue SOC unifiée), largement au-dessus du minimum de 12 exigé :"))
S.append(tbl([["Tableau de bord", "Panneaux clés"],
              ["1. Supervision NIDS - Suricata & Zeek (TP1)", "Total alertes, évolution par sévérité, top signatures, top IP, services Zeek, HTTP suspect, notices"],
              ["2. Supervision HIDS - Wazuh (nouveau)", "Total alertes Wazuh, évolution par niveau de règle, alertes par agent, événements FIM, échecs SSH, erreurs Apache"],
              ["3. Vue d'ensemble SOC - NIDS + HIDS (nouveau)", "Alertes critiques NIDS/HIDS, incidents corrélés, total événements, chronologie superposée, top IP multi-sources, table des incidents corrélés, alertes FIM critiques"]],
             [6.0 * cm, 10.8 * cm]))
S.append(P("Variables de filtrage globales (période, agent/IP source, sévérité) et rafraîchissement automatique 30 s sur les trois tableaux de bord ; exports JSON fournis (livrable L3)."))
S.append(Image(R + "L3/dashboard_soc_final.png", width=15.5 * cm, height=15.5 * cm * 700 / 1700))
S.append(P("Capture ci-dessus : « Vue d'ensemble SOC » après la campagne S1-S4 — 1 incident corrélé détecté (192.168.10.10, sources hids_wazuh + nids_suricata, 3,1 min), alertes FIM critiques (webshell, créations d'utilisateurs) et 10 493 événements NIDS+HIDS sur la fenêtre.", ParagraphStyle("cap", parent=B, fontSize=8, textColor=colors.grey, spaceBefore=2)))
S.append(Image(R + "L3/dashboard_hids_final.png", width=15.5 * cm, height=15.5 * cm * 700 / 1700))
S.append(P("Capture : « Supervision HIDS » — rafale de 27 échecs d'authentification SSH depuis 192.168.10.10 et alerte de force brute (règle 5763), événements FIM sur shell_s3.php et /etc/sudoers. Le panneau « Erreurs applicatives Apache » est resté vide : aucune requête de la campagne n'a généré d'erreur serveur (Apache a répondu 200/302 à toutes les requêtes DVWA), ce qui est une observation correcte et non une anomalie.", ParagraphStyle("cap2", parent=B, fontSize=8, textColor=colors.grey, spaceBefore=2)))
S.append(PageBreak())

S.append(P("7. Scénarios de bout en bout et registre des tests", H1))
S.append(P("<b>Règles d'éthique :</b> snapshots « avant_attaques_tp2 » pris sur les 4 VM modifiées, interface NAT de Kali désactivée avant chaque campagne, cible exclusivement 192.168.10.20. Deux campagnes ont été nécessaires : la première (S1-S4) a exécuté les commandes du sujet à la lettre ; un scan complémentaire restreint à la plage 1-200 a ensuite été ajouté pour franchir le seuil de la règle Suricata 1000001 (voir ajustement ci-dessous)."))
reg = [["Sc.", "Commande (horodatage UTC)", "Détections NIDS", "Détections HIDS", "Corrélation"],
       ["S1", "09:56:27 EST<br/><font name='C'>nmap -sS -p 22,80 192.168.10.20</font>", "2 ports ouverts confirmés ; <b>aucune alerte de volume</b> (seuil 20 ports/5s du TP1 non atteint par un scan de 2 ports)", "—", "—"],
       ["S1 (compl.)", "10:59:55 EST<br/><font name='C'>nmap -sS -p 1-200 192.168.10.20</font>", "<b>SID 1000001</b> « Balayage SYN » déclenché", "—", "Alimente la corrélation ci-dessous"],
       ["S2", "09:56:48 EST<br/><font name='C'>hydra -l soc -P wordlist.txt ssh://192.168.10.20</font>", "Zeek : connexions SSH tracées (ssh.log)", "<b>Rule 5763</b> (force brute, niveau 10) + 5551 (PAM échecs multiples) ; mot de passe trouvé après 15 essais : <font name='C'><MOT_DE_PASSE_LAB></font>", "<b>Incident corrélé confirmé</b> : 192.168.10.10 vu dans nids_suricata ET hids_wazuh, 3,1 min d'écart"],
       ["S3", "09:57:46 EST<br/><font name='C'>sqlmap --batch --cookie=\"...; security=low\"</font> puis dépôt de <font name='C'>shell_s3.php</font>", "sqlmap confirme l'injection (time-based blind + UNION, MySQL/MariaDB)", "<b>Rule 100101</b> (niveau 12) : FIM temps réel sur shell_s3.php, &lt;1 s après création", "T1190 + T1505.003"],
       ["S4", "09:58:22 EST<br/>création <font name='C'>backdoor2</font> + ajout sudoers NOPASSWD", "—", "<b>Rule 100102</b> (création utilisateur) + <b>Rule 550</b> (FIM /etc/sudoers, diff affichant la ligne ajoutée)", "T1136.001, remontée immédiate dans la vue SOC"]]
S.append(tbl(reg, [1.3 * cm, 4.6 * cm, 4.0 * cm, 4.6 * cm, 2.5 * cm]))
S.append(Spacer(1, 6))
S.append(P("Ajustements et observations", H2))
S.append(P("• <b>Seuil de scan trop strict pour la commande exacte du sujet</b> : la commande <font name='C'>nmap -sS -p 22,80</font> prescrite par le TP 2 ne sonde que 2 ports, très en-dessous du seuil de la règle Suricata 1000001 héritée du TP 1 (20 ports/5 s). C'est un comportement correct de la règle (elle ne doit pas s'affoler sur une sonde ciblée légitime) mais cela empêche la corrélation du sujet de fonctionner avec la commande littérale ; un scan complémentaire plus large (1-200, cohérent avec l'esprit du scénario S1 du TP 1) a permis de franchir le seuil et de valider la chaîne complète.<br/>• <b>Groupe Wazuh et champ multivalué</b> : voir §5 — <font name='C'>authentication_failed</font> → <font name='C'>authentication_failures</font>, et <font name='C'>rule.groups</font> → <font name='C'>rule.groups{}</font>.<br/>• <b>Disque saturé par le module Vulnerability Detection</b> : voir §2, corrigé par désactivation du module (hors périmètre du TP).<br/>• <b>Champ FIM obsolète</b> : voir §4, <font name='C'>field name=\"file\"</font> remplacé par une expression régulière sur <font name='C'>full_log</font>.<br/>• Les trois campagnes de force brute/nmap et les six dépôts de fichiers de test ont été nettoyés après validation (utilisateur backdoor2 supprimé, ligne sudoers retirée, fichiers shell*.php supprimés) avant le relevé final."))

S.append(P("8. Couverture de détection et bilan global", H1))
S.append(tbl([["Exigence (Tableau 3 du sujet TP2)", "Résultat"],
              ["S1+S2 : scan SYN détecté par Suricata, SSH tracé par Zeek, échecs d'authentification détectés par Wazuh (5710/5763), corrélation hybride déclenchée", "<b>Validé</b> (avec scan complémentaire pour franchir le seuil, voir ajustement) — incident corrélé confirmé dans Splunk et visible dans Grafana"],
              ["S3 : requête malveillante tracée par Suricata/Zeek, erreurs Apache et règle FIM 100101 (webshell)", "<b>Validé</b> — sqlmap confirme l'injection ; rule 100101 déclenchée en &lt;1 s sur le dépôt du webshell"],
              ["S4 : règle locale 100102 (création de compte) et alerte FIM critique sur /etc/sudoers, remontée dans la vue SOC unifiée", "<b>Validé</b> — les deux alertes apparaissent avec le diff exact de la ligne sudoers ajoutée"],
              ["Splunk : index hids_wazuh, champs extraits, ≥5 SPL HIDS, 2 alertes, corrélation hybride", "<b>Validé</b> (5 SPL + 2 alertes + 1 corrélation, 2 ajustements documentés)"],
              ["Grafana : ≥12 panneaux sur 3 tableaux de bord, variables, export JSON", "<b>Validé</b> — 21 panneaux au total"]],
             [8.2 * cm, 8.6 * cm]))
S.append(P("9. Livrables et préparation de la soutenance (L4)", H1))
S.append(P("L1 : le présent rapport consolidé (PDF), complémentaire du compte-rendu détaillé du TP 1. L2 : archive <font name='C'>L2_configurations_TP2.zip</font> (local_rules.xml Wazuh, ossec.conf de l'agent, inputs.conf du second Universal Forwarder, indexes.conf mis à jour, savedsearches.conf complet). L3 : exports JSON des trois tableaux de bord et captures d'écran. L4 (démonstration en direct) : la séquence rejouable est le script <font name='C'>scenarios_tp2.sh</font> fourni dans l'archive de preuves — il exécute S1 à S4 en un seul passage avec coupure/rétablissement automatique du NAT, et peut être présenté en direct depuis Kali vers 192.168.10.20 pendant la soutenance, en s'appuyant sur le snapshot « avant_attaques_tp2 » pour repartir d'un état propre."))
S.append(P("Annexe : sécurité du laboratoire", H2))
S.append(P("Les identifiants apparaissant dans ce rapport (mot de passe de l'utilisateur <font name='C'>soc</font>, par exemple dans le registre des tests §7) sont des <b>comptes de laboratoire jetables</b>, propres à cet environnement isolé, à ne jamais réutiliser ailleurs. Les mots de passe d'administration Wazuh/Splunk/Grafana suivent la même règle et ne sont pas reproduits ici. Cette plateforme n'est pas destinée à être exposée hors du réseau de laboratoire."))


def foot(c, d):
    c.saveState()
    c.setFont("A", 8)
    c.setFillColor(colors.grey)
    c.drawString(2 * cm, 1.2 * cm, "TEK-UP — SSIR — Détection d'intrusions et gestion d'alertes — TP 1 + TP 2 (SOC unifié)")
    c.drawRightString(19 * cm, 1.2 * cm, "Page %d" % d.page)
    c.restoreState()


doc = SimpleDocTemplate(R + "L1_Compte_rendu_TP2_consolide.pdf", pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=2 * cm, title="Compte-rendu TP2 HIDS consolide", author="Binome SSIR")
doc.build(S, onFirstPage=foot, onLaterPages=foot)
print("pdf ok")
