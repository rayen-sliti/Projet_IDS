import json

DS = {"type": "yesoreyeram-infinity-datasource", "uid": "splunk-rest"}
URL = "https://192.168.20.30:8089/services/search/jobs/export"


def q(spl, cols, ref="A"):
    return {"datasource": DS, "refId": ref, "type": "csv", "source": "url", "format": "table", "parser": "backend",
            "url": URL, "url_options": {"method": "POST", "body_type": "x-www-form-urlencoded", "body_content_type": "application/x-www-form-urlencoded",
                                         "body_form": [{"key": "search", "value": spl}, {"key": "output_mode", "value": "csv"},
                                                       {"key": "earliest_time", "value": "${__from:date:seconds}"}, {"key": "latest_time", "value": "${__to:date:seconds}"}]},
            "columns": [{"selector": c, "text": c, "type": t} for c, t in cols]}


def panel(i, title, typ, x, y, w, h, target, opts=None, fc=None, desc=""):
    return {"id": i, "title": title, "type": typ, "description": desc, "datasource": DS, "gridPos": {"x": x, "y": y, "w": w, "h": h},
            "targets": [target], "options": opts or {}, "fieldConfig": fc or {"defaults": {}, "overrides": []}}


def var(name, label, opts):
    return {"name": name, "label": label, "type": "custom", "query": ",".join(opts), "includeAll": True, "allValue": "*", "multi": False,
            "current": {"text": "All", "value": "$__all"}, "options": []}


FLT_H = 'agent.name="$agent" rule.level="$severity"'

# --- Dashboard 2 : Supervision HIDS (Wazuh) ---
P2 = []
P2.append(panel(1, "Total des alertes Wazuh", "stat", 0, 0, 6, 5,
                 q(f'search index=hids_wazuh {FLT_H} | stats count', [("count", "number")]),
                 {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "background", "graphMode": "none"},
                 {"defaults": {"color": {"mode": "thresholds"}, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "orange", "value": 50}, {"color": "red", "value": 500}]}}, "overrides": []},
                 "Nombre total d'alertes HIDS Wazuh sur la periode"))
P2.append(panel(2, "Evolution des alertes par niveau de regle", "timeseries", 6, 0, 18, 9,
                 q("search index=hids_wazuh | bin _time span=1m | stats count(eval('rule.level'>=10)) as Critique count(eval('rule.level'>=5 AND 'rule.level'<10)) as Moyenne count(eval('rule.level'<5)) as Basse by _time | eval time=_time*1000 | sort time | fields time Critique Moyenne Basse",
                   [("time", "timestamp_epoch"), ("Critique", "number"), ("Moyenne", "number"), ("Basse", "number")]),
                 {"legend": {"displayMode": "list", "placement": "bottom"}},
                 {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 60, "stacking": {"mode": "normal"}}}, "overrides": [
                     {"matcher": {"id": "byName", "options": "Critique"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}]},
                     {"matcher": {"id": "byName", "options": "Moyenne"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "orange"}}]},
                     {"matcher": {"id": "byName", "options": "Basse"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "blue"}}]}]}))
P2.append(panel(3, "Alertes par agent", "barchart", 0, 9, 8, 9,
                 q("search index=hids_wazuh | stats count by agent.name | rename agent.name as agent", [("agent", "string"), ("count", "number")]),
                 {"orientation": "horizontal", "legend": {"displayMode": "hidden"}, "xField": "agent"}))
P2.append(panel(4, "Evenements d'integrite des fichiers (FIM)", "table", 8, 9, 16, 9,
                 q('search index=hids_wazuh syscheck.path=* | eval heure=strftime(_time,"%Y-%m-%d %H:%M:%S") | sort -_time | head 100 | table heure agent.name syscheck.path syscheck.event rule.description rule.level',
                   [(c, "string") for c in ("heure", "agent.name", "syscheck.path", "syscheck.event", "rule.description", "rule.level")]),
                 {"showHeader": True, "cellHeight": "sm"}))
P2.append(panel(5, "Top des alertes d'authentification SSH", "table", 0, 18, 12, 9,
                 q('search index=hids_wazuh rule.groups{}="sshd" | stats count by data.srcip, rule.description | sort -count | head 15',
                   [("data.srcip", "string"), ("rule.description", "string"), ("count", "number")]),
                 {"showHeader": True, "cellHeight": "sm"}, {"defaults": {"custom": {"cellOptions": {"type": "color-background"}}}, "overrides": []}))
P2.append(panel(6, "Erreurs applicatives Apache", "table", 12, 18, 12, 9,
                 q('search index=hids_wazuh decoder.name="apache-errorlog" OR rule.groups{}="web" | eval heure=strftime(_time,"%Y-%m-%d %H:%M:%S") | sort -_time | head 100 | table heure agent.name full_log',
                   [(c, "string") for c in ("heure", "agent.name", "full_log")]),
                 {"showHeader": True, "cellHeight": "sm"}))
dash2 = {"uid": "hids-wazuh", "title": "Supervision HIDS - Wazuh", "tags": ["hids", "wazuh", "tp2"],
         "timezone": "browser", "schemaVersion": 39, "version": 1, "editable": True, "refresh": "30s",
         "time": {"from": "now-6h", "to": "now"}, "timepicker": {"refresh_intervals": ["10s", "30s", "1m", "5m"]},
         "templating": {"list": [var("agent", "Agent", ["grafana", "serveur-cible"]), var("severity", "Niveau de regle", ["3", "5", "7", "10", "12"])]},
         "panels": P2}

# --- Dashboard 3 : Vue d'ensemble SOC unifiee ---
P3 = []
P3.append(panel(1, "Alertes critiques NIDS (Suricata)", "stat", 0, 0, 6, 5,
                 q("search index=nids_suricata event_type=alert 'alert.severity'<=1 | stats count", [("count", "number")]),
                 {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "background", "graphMode": "none"},
                 {"defaults": {"color": {"mode": "thresholds"}, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}}, "overrides": []}))
P3.append(panel(2, "Alertes critiques HIDS (Wazuh)", "stat", 6, 0, 6, 5,
                 q("search index=hids_wazuh 'rule.level'>=10 | stats count", [("count", "number")]),
                 {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "background", "graphMode": "none"},
                 {"defaults": {"color": {"mode": "thresholds"}, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}}, "overrides": []}))
P3.append(panel(3, "Incidents correles (NIDS+HIDS multi-sources)", "stat", 12, 0, 6, 5,
                 q("search (index=nids_suricata \"Balayage SYN\") OR (index=hids_wazuh rule.groups{}=\"authentication_failures\") | eval attacker_ip=coalesce(src_ip, 'data.srcip') | where isnotnull(attacker_ip) | stats values(index) as sources by attacker_ip | where mvcount(sources) > 1 | stats count", [("count", "number")]),
                 {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "background", "graphMode": "none"},
                 {"defaults": {"color": {"mode": "thresholds"}, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}}, "overrides": []}))
P3.append(panel(4, "Total evenements NIDS + HIDS", "stat", 18, 0, 6, 5,
                 q("| tstats count where index=nids_suricata OR index=nids_zeek OR index=hids_wazuh | stats sum(count) as total", [("total", "number")]),
                 {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "value", "graphMode": "none"}))
P3.append(panel(5, "Chronologie superposee des alertes (NIDS vs HIDS)", "timeseries", 0, 5, 24, 9,
                 q('search (index=nids_suricata event_type=alert) OR (index=hids_wazuh) | eval source=if(index="nids_suricata","NIDS (Suricata)","HIDS (Wazuh)") | bin _time span=2m | stats count by _time, source | eval time=_time*1000 | fields time source count',
                   [("time", "timestamp_epoch"), ("source", "string"), ("count", "number")]),
                 {"legend": {"displayMode": "list", "placement": "bottom"}},
                 {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 50, "stacking": {"mode": "normal"}}}, "overrides": [
                     {"matcher": {"id": "byName", "options": "NIDS (Suricata)"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "blue"}}]},
                     {"matcher": {"id": "byName", "options": "HIDS (Wazuh)"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "purple"}}]}]}))
P3.append(panel(6, "Top des IP attaquantes multi-sources", "table", 0, 14, 12, 9,
                 q("search (index=nids_suricata event_type=alert) OR (index=hids_wazuh) | eval attacker_ip=coalesce(src_ip, 'data.srcip') | where isnotnull(attacker_ip) | stats dc(index) as nb_sources, values(index) as sources, count as total_events by attacker_ip | sort -nb_sources -total_events | head 15",
                   [("attacker_ip", "string"), ("nb_sources", "number"), ("sources", "string"), ("total_events", "number")]),
                 {"showHeader": True, "cellHeight": "sm"}, {"defaults": {"custom": {"cellOptions": {"type": "color-background"}}}, "overrides": []}))
P3.append(panel(7, "Table des incidents correles (SOC)", "table", 12, 14, 12, 9,
                 q('search (index=nids_suricata "Balayage SYN") OR (index=hids_wazuh rule.groups{}="authentication_failures") | eval attacker_ip=coalesce(src_ip, \'data.srcip\') | where isnotnull(attacker_ip) | stats earliest(_time) as debut, latest(_time) as fin, values(index) as sources, count as total_events by attacker_ip | eval duree_min=round((fin-debut)/60,2) | eval debut=strftime(debut,"%Y-%m-%d %H:%M:%S") | where mvcount(sources) > 1 AND duree_min <= 10 | table attacker_ip debut duree_min sources total_events',
                   [("attacker_ip", "string"), ("debut", "string"), ("duree_min", "number"), ("sources", "string"), ("total_events", "number")]),
                 {"showHeader": True, "cellHeight": "sm"}))
P3.append(panel(8, "Alertes FIM critiques (webshell / persistance)", "table", 0, 23, 24, 8,
                 q('search index=hids_wazuh rule.id IN (100101,100102) | eval heure=strftime(_time,"%Y-%m-%d %H:%M:%S") | sort -_time | table heure agent.name rule.description syscheck.path',
                   [(c, "string") for c in ("heure", "agent.name", "rule.description", "syscheck.path")]),
                 {"showHeader": True, "cellHeight": "sm"}))
dash3 = {"uid": "soc-vue-unifiee", "title": "Vue d'ensemble SOC - NIDS + HIDS", "tags": ["soc", "nids", "hids", "tp2"],
         "timezone": "browser", "schemaVersion": 39, "version": 1, "editable": True, "refresh": "30s",
         "time": {"from": "now-6h", "to": "now"}, "timepicker": {"refresh_intervals": ["10s", "30s", "1m", "5m"]},
         "templating": {"list": [var("src_ip", "IP source", ["192.168.10.10", "192.168.10.20", "192.168.20.11"]), var("severity", "Severite", ["1", "2", "3", "critique"])]},
         "panels": P3}

json.dump(dash2, open(r"C:/Users/HP/Desktop/Projet_IDS/L3/dashboard_hids_wazuh.json", "w"), indent=2, ensure_ascii=False)
json.dump(dash3, open(r"C:/Users/HP/Desktop/Projet_IDS/L3/dashboard_vue_soc_unifiee.json", "w"), indent=2, ensure_ascii=False)
print("ok", len(P2), len(P3))
