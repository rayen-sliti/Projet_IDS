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
    # coupe les lignes trop longues pour tenir dans la page
    out = []
    for line in t.splitlines():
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
S += [Spacer(1, 3 * cm), P("TEK-UP University", T),
      P("Département Informatique et Sécurité des Réseaux — Filière SSIR", CEN), Spacer(1, 1.2 * cm),
      P("Compte-rendu technique — TP 1", T),
      P("Détection d'intrusions réseau (NIDS) avec Suricata et Zeek,<br/>centralisation SIEM dans Splunk et tableaux de bord Grafana", ParagraphStyle("x2", parent=B, alignment=1, fontSize=12.5, leading=17)),
      Spacer(1, 1.5 * cm),
      P("Module : Détection d'intrusions et gestion d'alertes — Année universitaire 2026/2027", ParagraphStyle("x3", parent=B, alignment=1)),
      Spacer(1, 0.6 * cm),
      P("Environnement : VMware Workstation (5 machines virtuelles), Ubuntu Server 24.04, Suricata 8.0.8, Zeek LTS, Splunk Enterprise 10.2.11, Grafana 13.3.2", ParagraphStyle("x4", parent=B, alignment=1, fontSize=9)),
      PageBreak()]

S.append(P("1. Architecture mise en œuvre", H1))
S.append(P("Le laboratoire reproduit le SOC de laboratoire du sujet : un <b>réseau surveillé</b> 192.168.10.0/24 (Kali Linux et serveur cible) et un <b>réseau de gestion SOC</b> 192.168.20.0/24 (sonde, Splunk, Grafana). La sonde reçoit une copie du trafic du réseau surveillé sur <b>eth0</b> (mode promiscuous, sans adresse IP) ; Suricata et Zeek analysent ce flux en parallèle ; le Universal Forwarder envoie leurs journaux JSON à Splunk (9997/TCP) ; Grafana interroge l'API REST de Splunk (8089/TCP)."))
S.append(tbl([["Machine", "Interface", "Adresse IP", "Réseau virtuel", "Ressources (profil allégé)"],
              ["Kali Linux (attaquant)", "eth1", "192.168.10.10/24", "Segment LAN A — surveillé", "2 vCPU, 1,5 Go"],
              ["Serveur cible (Apache2, DVWA, MariaDB, SSH)", "eth0 / eth1", "192.168.10.20/24 / 192.168.20.20/24", "LAN A / LAN B (préparation TP2)", "1 vCPU, 1 Go, 12 Go"],
              ["Sonde NIDS (Suricata, Zeek, UF)", "eth0 / eth1", "aucune IP (promiscuous) / 192.168.20.11/24", "LAN A (copie du trafic) / LAN B", "2 vCPU, 2,5 Go, 20 Go"],
              ["Splunk Enterprise", "eth0", "192.168.20.30/24", "LAN B — gestion SOC", "2 vCPU, 4 Go, 25 Go"],
              ["Grafana OSS", "eth0", "192.168.20.40/24", "LAN B — gestion SOC", "1 vCPU, 1 Go, 12 Go"]],
             [3.6 * cm, 1.9 * cm, 4.2 * cm, 3.8 * cm, 3.3 * cm]))
S.append(Spacer(1, 5))
S.append(P("<b>Écarts justifiés par rapport au sujet.</b> (1) Les ressources conseillées (≈ 20 Go de RAM au total) dépassent les 16 Go de l'hôte : le profil a été allégé (≈ 10 Go) en conservant les cinq machines. (2) Les réseaux sont des <b>segments LAN VMware</b> (commutateurs virtuels privés, sans droits administrateur) au lieu de VMnet2/VMnet3 ; ils sont isolés de l'hôte et le mode promiscuous de la sonde y capte tout le trafic du segment surveillé. (3) Une carte NAT temporaire (nat0) sert uniquement à l'installation des paquets et à l'administration à distance ; elle est <b>coupée pendant toutes les campagnes d'attaque</b> (voir §6). (4) Dans le tableau 2 du sujet, l'affectation des interfaces de la sonde est ambiguë ; nous avons retenu eth0 = capture (cohérent avec les commandes <font name='C'>ip link set eth0 promisc on</font> du sujet) et eth1 = gestion 192.168.20.11."))

S.append(P("2. Étape 1 — Infrastructure et validation de la capture", H1))
S.append(P("Les VM sont dérivées d'une image Ubuntu Server 24.04 unique (initialisée par cloud-init) ; chaque VM reçoit une configuration réseau statique associée à son adresse MAC (netplan) et le service <b>chrony</b> est actif partout (synchronisation indispensable à la corrélation dans Splunk). Sur la sonde, un service systemd <font name='C'>nids-capture</font> rend persistants le mode promiscuous et la désactivation de l'offloading :"))
S.append(code(rd("L2/probe/nids-capture.service")))
S.append(P("<b>Validation :</b> depuis Kali, ping (ICMP) et requête HTTP vers 192.168.10.20 ; sur la sonde, <font name='C'>tcpdump -i eth0 -nn</font> affiche les échos ICMP, la poignée de main TCP et la requête <font name='C'>GET /dvwa/login.php</font> entre 192.168.10.10 et 192.168.10.20 (12 paquets capturés, 0 perdu) : la copie passive du trafic fonctionne. Un snapshot « etape1_capture_ok » a été pris pour cible, sonde et Kali, puis « avant_attaques » pour les cinq machines."))

S.append(P("3. Étape 2 — Déploiement du NIDS", H1))
S.append(P("3.1 Suricata (détection par signatures)", H2))
S.append(P("Suricata 8.0.8 est installé depuis le PPA officiel OISF ; <font name='C'>suricata-update</font> charge Emerging Threats Open (≈ 53 600 règles activées). Extraits commentés de <font name='C'>/etc/suricata/suricata.yaml</font> :"))
S.append(code("""vars:
  address-groups:
    HOME_NET: "[192.168.10.0/24]"        # réseau surveillé uniquement
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules                       # ET Open (suricata-update)
  - /etc/suricata/rules/local.rules      # règles locales du TP
af-packet:
  - interface: eth0                      # interface de capture (promiscuous)
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json                 # /var/log/suricata/eve.json"""))
S.append(P("Fichier <font name='C'>/etc/suricata/rules/local.rules</font> (règles 1 à 3 du sujet, reprises à l'identique ; règles 4 et 5 ajoutées après la campagne 1 et règle 2 passée en rev:2 — voir §6) :"))
S.append(code(rd("L2/suricata/local.rules")))
S.append(P("La configuration est validée par <font name='C'>suricata -T -c /etc/suricata/suricata.yaml</font> (« Configuration provided was successfully loaded ») puis le service est redémarré."))
S.append(P("3.2 Zeek (métadonnées protocolaires)", H2))
S.append(P("Zeek (LTS, <font name='C'>/opt/zeek</font>) est configuré en mode standalone sur eth0 (<font name='C'>node.cfg</font>). Les journaux JSON sont activés par <font name='C'>@load policy/tuning/json-logs.zeek</font> ; le script personnalisé est chargé à la fin de <font name='C'>local.zeek</font>, puis <font name='C'>zeekctl deploy</font> (statut : running). Journaux produits dans <font name='C'>/opt/zeek/logs/current/</font> : <b>conn.log</b> (une ligne par connexion : états S0/REJ/SF, volumétrie), <b>dns.log</b>, <b>http.log</b> (méthode, URI, User-Agent, code de réponse), <b>ssh.log</b> (sessions et version SSH) et <b>notice.log</b> (alertes de haut niveau)."))
S.append(code(rd("L2/zeek/local-failed-conn.zeek")))
S.append(P("<b>Apport de Zeek par rapport à Suricata.</b> Suricata répond à la question « ce flux correspond-il à une signature connue ? » : il excelle sur les attaques connues mais n'alerte que lorsqu'une règle existe. Zeek décrit <i>ce qui s'est passé</i> : il journalise chaque connexion et chaque transaction applicative (même bénigne) dans un schéma riche et normalisé, et permet d'écrire de la <b>détection comportementale</b> sans signature (ici : plus de 15 connexions échouées S0/REJ en 30 s). Dans nos tests, Zeek a couvert ce que les signatures ne voyaient pas : la rafale de connexions refusées du balayage (998 connexions REJ), l'inventaire complet des requêtes HTTP et User-Agents (sqlmap, Nmap NSE, Nikto aléatoire) et ses notices intégrées <i>HTTP::SQL_Injection_Attacker/Victim</i>. Les deux outils sont complémentaires : signatures pour la détection, métadonnées pour l'investigation."))

S.append(P("4. Étape 3 — Centralisation dans Splunk", H1))
S.append(P("Splunk Enterprise 10.2.11 est installé sur 192.168.20.30 (réception <b>9997/TCP</b>, deux index dédiés <font name='C'>nids_suricata</font> et <font name='C'>nids_zeek</font>, limités à 4 Go chacun). Le Universal Forwarder 10.2.11 de la sonde (192.168.20.11) se connecte à 192.168.20.30:9997 ; l'utilisateur <font name='C'>splunkfwd</font> reçoit des ACL de lecture sur <font name='C'>/var/log/suricata</font> et <font name='C'>/opt/zeek/logs</font>. Fichiers <font name='C'>inputs.conf</font> et <font name='C'>outputs.conf</font> du forwarder :"))
S.append(code(rd("L2/forwarder/inputs.conf") + "\n# outputs.conf\n" + rd("L2/forwarder/outputs.conf")))
S.append(P("<b>Extraction JSON :</b> avec <font name='C'>sourcetype = _json</font>, les champs sont extraits automatiquement (vérifié par recherche) : <font name='C'>src_ip, dest_ip, dest_port, proto, alert.signature, alert.severity</font> (Suricata) et <font name='C'>id.orig_h, id.resp_h, id.resp_p, proto, service, conn_state, uri, user_agent, note</font> (Zeek). À l'issue des tests : 59 488 événements dans nids_suricata et 50 856 dans nids_zeek."))
S.append(P("Recherches SPL analytiques (enregistrées dans l'application Search) :", H2))
spl = [["N°", "Objectif", "Requête SPL"],
       ["SPL1", "Alertes par sévérité", "index=nids_suricata event_type=alert | stats count by alert.severity | sort alert.severity"],
       ["SPL2", "Top IP sources malveillantes", "index=nids_suricata event_type=alert | stats count by src_ip | sort -count | head 10"],
       ["SPL3", "Top 10 signatures", "index=nids_suricata event_type=alert | stats count by alert.signature, alert.signature_id | sort -count | head 10"],
       ["SPL4", "Services vus par Zeek", "index=nids_zeek id.orig_h=* | stats count by service | sort -count"],
       ["SPL5", "Connexions échouées par source", "index=nids_zeek conn_state IN (\"S0\",\"REJ\") | stats count by id.orig_h | sort -count"],
       ["SPL6", "Requêtes HTTP suspectes", "index=nids_zeek uri=* | search uri=\"*UNION*\" OR uri=\"*SELECT*\" OR user_agent=\"*Nikto*\" OR user_agent=\"*sqlmap*\" | table _time id.orig_h id.resp_h method uri user_agent"],
       ["SPL7", "Notices Zeek", "index=nids_zeek note=* | table _time note src msg"]]
S.append(tbl(spl, [1.3 * cm, 3.9 * cm, 11.6 * cm]))
S.append(Spacer(1, 4))
S.append(P("<b>Alertes planifiées</b> (toutes les 5 minutes, déclenchement si résultats &gt; 0) : « ALERTE - Balayage de ports detecte » (SID 1000001) et « ALERTE - Attaque web detectee » (SID 1000002 ou 1000003). Après les campagnes, Splunk a enregistré <b>4 déclenchements</b> pour chacune."))

S.append(P("5. Étape 4 — Tableau de bord Grafana", H1))
S.append(P("Grafana 13.3.2 (192.168.20.40) interroge Splunk via la source de données <b>Infinity</b> (plugin open source <i>yesoreyeram-infinity-datasource</i>) qui envoie des requêtes POST vers l'API REST de Splunk <font name='C'>https://192.168.20.30:8089/services/search/jobs/export</font> (authentification basique, sortie CSV, bornes temporelles transmises par les macros de Grafana). <b>Justification du connecteur :</b> le plugin Splunk officiel de Grafana est réservé à Grafana Enterprise (licence payante) alors que le sujet impose Grafana OSS ; Infinity est gratuit, maintenu, et exploite directement l'API REST 8089 demandée par le sujet avec le même langage SPL que dans Splunk. Source et tableau de bord sont déployés par <i>provisioning</i> (reproductible)."))
S.append(P("Tableau de bord <b>« Supervision NIDS - Suricata &amp; Zeek »</b> : 7 panneaux (Stat du total d'alertes, série temporelle par sévérité, top 10 signatures, top IP sources, répartition des connexions Zeek par service, journal HTTP suspect, notifications notice.log) ; variables <b>IP source</b> et <b>Sévérité</b> (+ sélecteur de plage temporelle natif) ; rafraîchissement automatique 30 s ; export JSON fourni (livrable L3)."))
S.append(Image(R + "L3/dashboard_complet.png", width=15.5 * cm, height=15.5 * cm * 1350 / 1700))
S.append(PageBreak())

S.append(P("6. Scénarios d'attaque et registre des tests", H1))
S.append(P("<b>Règles d'éthique appliquées :</b> les snapshots « avant_attaques » avaient été pris et l'interface NAT (nat0 / eth0 de Kali) de <b>toutes</b> les VM a été désactivée avant chaque campagne ; les outils n'ont ciblé que 192.168.10.20. Les attaques sont lancées par script depuis Kali (horodatage dans <font name='C'>registre_tests*.log</font>, dossier preuves). Horaires en UTC (Kali est en EST = UTC−5). <b>sqlmap</b> nécessite une session DVWA authentifiée (sécurité « low ») : un cookie PHPSESSID obtenu par connexion admin est fourni via <font name='C'>--cookie</font>, sinon DVWA redirige vers la page de login."))
reg = [["Sc.", "Début (UTC) / commande exacte", "Détections Suricata", "Détections Zeek", "Délai Splunk", "ATT&amp;CK"],
       ["S1", "00:48:46<br/><font name='C'>sudo nmap -sS -sV -p 1-1000 192.168.10.20</font>", "<b>SID 1000001</b> (balayage SYN) ; ET SCAN Possible Nmap User-Agent (2024364) x4 (sondes -sV)", "conn.log : 998 connexions REJ depuis 192.168.10.10 ; <b>notice.log : LabFailedConn::Failed_Connection_Burst</b> (16 échecs/30 s) à 00:48:52", "Alertes : moy. 23 s (max 62 s) ; notice Zeek : 0 s", "T1046, T1595.002"],
       ["S2 (camp. 1)", "00:49:41<br/><font name='C'>nikto -h http://192.168.10.20/dvwa/</font>", "<b>SID 1000002 NON déclenché</b> (voir ajustements) ; SID 1000003 x5 (chaînes UNION/SELECT des tests Nikto) ; ET WEB_SERVER ColdFusion, ET EXPLOIT D-Link/Citrix/Cisco/Fortinet (sondes de répertoires), SURICATA HTTP excessive header", "http.log : 8 169 requêtes avec User-Agent navigateur aléatoire ; User-Agent shellshock (61)", "≈ 15–60 s", "T1190, T1595.002"],
       ["S2b", "00:56:38<br/><font name='C'>nikto -h http://192.168.10.20/dvwa/ -useragent 'Mozilla/5.00 (Nikto/2.6.1) (Evasions:None) (Test:000000)'</font>", "<b>SID 1000002</b> : 8 170 alertes avant limitation, puis 1 alerte/60 s après correction (40 requêtes de test = 1 alerte)", "http.log complet", "0–44 s", "T1190"],
       ["S2c", "00:57:55<br/><font name='C'>nikto -h http://192.168.10.20/dvwa/</font> (UA aléatoire)", "<b>SID 1000004</b> (volume de requêtes HTTP) déclenché malgré l'évasion par User-Agent", "http.log", "≈ 40 s", "T1595.002"],
       ["S3", "00:51:13<br/><font name='C'>sqlmap -u \"http://192.168.10.20/dvwa/vulnerabilities/sqli/?id=1&amp;Submit=Submit\" --batch --cookie=\"PHPSESSID=…; security=low\"</font>", "<b>SID 1000003</b> x9 (sévérité 1 = critique) ; 24 au total sur les campagnes", "http.log : 77 requêtes <i>sqlmap/1.10.8</i> ; <b>notice.log : HTTP::SQL_Injection_Attacker / Victim</b> (00:51:31)", "SID 1000003 : moy. 15 s (max 60 s)", "T1190"],
       ["S3b", "00:59:14 (même commande sqlmap, résultats en cache)", "<b>SID 1000005</b> (User-Agent sqlmap) x1", "http.log", "22 s", "T1190"]]
S.append(tbl(reg, [1.2 * cm, 4.2 * cm, 4.3 * cm, 3.6 * cm, 2.0 * cm, 1.5 * cm]))
S.append(Spacer(1, 6))
S.append(P("Ajustements et faux positifs", H2))
S.append(P("• <b>SID 1000002 muet face à Nikto 2.6.1</b> : cette version choisit un User-Agent <i>aléatoire</i> dans une base à chaque requête (option <font name='C'>-useragent</font> ; Zeek montre 8 169 requêtes avec un UA de navigateur) ; la règle du sujet, fondée sur la chaîne « Nikto », ne voit donc que les versions/réglages qui s'identifient. Elle est conservée (validée en S2b avec l'UA historique de Nikto) et complétée par la <b>règle 1000004</b> (détection comportementale : plus de 100 requêtes HTTP en 10 s par source) qui détecte Nikto malgré l'évasion (S2c).<br/>• <b>Bruit</b> : en S2b la règle 1000002 générait une alerte par requête (8 170) ; ajout de <font name='C'>threshold:type limit, track by_src, count 1, seconds 60</font> (rev:2), vérifié (40 requêtes = 1 alerte).<br/>• <b>Règle 1000005</b> ajoutée : le message de la règle 2 évoque sqlmap mais seule la chaîne « Nikto » était recherchée.<br/>• <b>SID 1000003 pendant Nikto</b> (5 alertes) : les chaînes de test de Nikto contiennent UNION et SELECT ; ce sont des tentatives réelles d'injection côté signature mais pas une exploitation SQL.<br/>• <b>Zeek CaptureLoss::Too_Little_Traffic</b> : notices bénignes dues aux périodes sans trafic du laboratoire (ignorées).<br/>• Délais : les alertes Suricata apparaissent dans Splunk en 0 à 67 s (moyenne ≈ 20 s : tamponnage de eve.json et de l'UF) ; les notices Zeek en moins d'une seconde."))
S.append(P("7. Points de contrôle du sujet (Tableau 4) et bilan", H1))
S.append(tbl([["Exigence du sujet", "Résultat"],
              ["S1 : SID 1000001 + signatures ET Scan ; Zeek S0/REJ + notice.log", "<b>Validé</b> (1000001, ET SCAN 2024364, 998 REJ, notice Failed_Connection_Burst)"],
              ["S2 : SID 1000002 + sondes de répertoires ; http.log complet", "<b>Validé avec ajustement</b> (1000002 en UA forcé, 1000004 en évasion, sondes ET ; http.log complet)"],
              ["S3 : alerte critique SID 1000003 ; remontée Splunk/Grafana", "<b>Validé</b> (sévérité 1, indexée en ≈ 15 s, visible dans les panneaux Grafana)"],
              ["Splunk : 2 index, champs JSON, ≥ 5 SPL, 2 alertes planifiées", "<b>Validé</b> (7 SPL, 2 alertes déclenchées 4 fois chacune)"],
              ["Grafana : ≥ 6 panneaux, variables, rafraîchissement, export JSON", "<b>Validé</b> (7 panneaux, 2 variables + plage temporelle, 30 s, JSON exporté)"],
              ["Snapshots et socle pour le TP2", "Snapshots « avant_attaques » pris ; snapshot final « TP1_OK » (voir §8)"]],
             [7.2 * cm, 9.6 * cm]))
S.append(P("8. Livrables et continuité vers le TP2", H1))
S.append(P("L1 : ce compte-rendu (PDF) ; L2 : archive <font name='C'>L2_configurations_TP1.zip</font> (suricata.yaml, local.rules, scripts Zeek, node.cfg, inputs/outputs.conf du forwarder, indexes/inputs/savedsearches Splunk, provisioning Grafana, service de capture) ; L3 : <font name='C'>dashboard_supervision_nids_export.json</font> et captures PNG. La cible possède déjà son interface eth1 (192.168.20.20) sur le réseau de gestion, prête pour l'agent Wazuh du TP2."))
S.append(P("Annexe : sécurité du laboratoire", H2))
S.append(P("Les comptes de laboratoire (machines Linux, Splunk, Grafana) utilisent des mots de passe propres au lab, à ne pas réutiliser. L'accès anonyme activé temporairement sur Grafana pour les captures d'écran a été désactivé ensuite."))


def foot(c, d):
    c.saveState()
    c.setFont("A", 8)
    c.setFillColor(colors.grey)
    c.drawString(2 * cm, 1.2 * cm, "TEK-UP — SSIR — Détection d'intrusions et gestion d'alertes — TP 1 (NIDS)")
    c.drawRightString(19 * cm, 1.2 * cm, "Page %d" % d.page)
    c.restoreState()


doc = SimpleDocTemplate(R + "L1_Compte_rendu_TP1.pdf", pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=2 * cm, title="Compte-rendu TP1 NIDS", author="Binôme SSIR")
doc.build(S, onFirstPage=foot, onLaterPages=foot)
print("pdf ok")
