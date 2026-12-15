import json
DS={"type":"yesoreyeram-infinity-datasource","uid":"splunk-rest"}
URL="https://192.168.20.30:8089/services/search/jobs/export"
FLT='src_ip="$src_ip" alert.severity="$severity"'
def q(spl, cols, ref="A"):
    return {"datasource":DS,"refId":ref,"type":"csv","source":"url","format":"table","parser":"backend",
      "url":URL,"url_options":{"method":"POST","body_type":"x-www-form-urlencoded","body_content_type":"application/x-www-form-urlencoded",
        "body_form":[{"key":"search","value":spl},{"key":"output_mode","value":"csv"},
                     {"key":"earliest_time","value":"${__from:date:seconds}"},{"key":"latest_time","value":"${__to:date:seconds}"}]},
      "columns":[{"selector":c,"text":c,"type":t} for c,t in cols]}
def panel(i,title,typ,x,y,w,h,target,opts=None,fc=None,desc=""):
    return {"id":i,"title":title,"type":typ,"description":desc,"datasource":DS,"gridPos":{"x":x,"y":y,"w":w,"h":h},
            "targets":[target],"options":opts or {},"fieldConfig":fc or {"defaults":{},"overrides":[]}}
P=[]
P.append(panel(1,"Total des alertes Suricata","stat",0,0,6,5,
  q(f'search index=nids_suricata event_type=alert {FLT} | stats count',[("count","number")]),
  {"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"background","graphMode":"none"},
  {"defaults":{"color":{"mode":"thresholds"},"thresholds":{"mode":"absolute","steps":[{"color":"green","value":None},{"color":"orange","value":10},{"color":"red","value":100}]}},"overrides":[]},
  "Nombre total d'alertes Suricata sur la periode selectionnee"))
P.append(panel(2,"Alertes Suricata par severite (evolution)","timeseries",6,0,18,9,
  q(f'search index=nids_suricata event_type=alert {FLT} | bin _time span=1m | stats count(eval(\'alert.severity\'=1)) as Haute count(eval(\'alert.severity\'=2)) as Moyenne count(eval(\'alert.severity\'=3)) as Basse by _time | eval time=_time*1000 | sort time | fields time Haute Moyenne Basse',
    [("time","timestamp_epoch"),("Haute","number"),("Moyenne","number"),("Basse","number")]),
  {"legend":{"displayMode":"list","placement":"bottom"}},
  {"defaults":{"custom":{"drawStyle":"bars","fillOpacity":60,"stacking":{"mode":"normal"}}},"overrides":[
    {"matcher":{"id":"byName","options":"Haute"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"red"}}]},
    {"matcher":{"id":"byName","options":"Moyenne"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"orange"}}]},
    {"matcher":{"id":"byName","options":"Basse"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"blue"}}]}]}))
P.append(panel(3,"Top 10 des signatures Suricata","barchart",0,9,12,9,
  q(f'search index=nids_suricata event_type=alert {FLT} | stats count by alert.signature | sort -count | head 10 | rename alert.signature as signature',[("signature","string"),("count","number")]),
  {"orientation":"horizontal","legend":{"displayMode":"hidden"},"xField":"signature"}))
P.append(panel(4,"Top des adresses IP sources","table",12,9,12,9,
  q(f'search index=nids_suricata event_type=alert {FLT} | stats count by src_ip | sort -count | head 10',[("src_ip","string"),("count","number")]),
  {"showHeader":True,"cellHeight":"sm"},{"defaults":{"custom":{"cellOptions":{"type":"color-background"}}},"overrides":[]}))
P.append(panel(5,"Repartition des connexions Zeek par service","piechart",0,18,8,9,
  q('search index=nids_zeek id.orig_h=* | eval service=coalesce(service,"inconnu") | stats count by service | sort -count',[("service","string"),("count","number")]),
  {"pieType":"donut","legend":{"displayMode":"table","placement":"right","values":["value"]},"reduceOptions":{"calcs":["lastNotNull"],"values":True,"fields":"/^count$/"}}))
P.append(panel(6,"Journal HTTP suspect (http.log)","table",8,18,16,9,
  q('search index=nids_zeek uri=* | search uri="*UNION*" OR uri="*SELECT*" OR uri="*\'*" OR uri="*../*" OR user_agent="*Nikto*" OR user_agent="*sqlmap*" OR user_agent="*Nmap*" | eval heure=strftime(_time,"%Y-%m-%d %H:%M:%S") | sort -_time | head 100 | table heure id.orig_h id.resp_h method uri user_agent status_code',
    [(c,"string") for c in ("heure","id.orig_h","id.resp_h","method","uri","user_agent","status_code")]),
  {"showHeader":True,"cellHeight":"sm"}))
P.append(panel(7,"Notifications Zeek (notice.log)","table",0,27,24,7,
  q('search index=nids_zeek note=* | eval heure=strftime(_time,"%Y-%m-%d %H:%M:%S") | sort -_time | head 100 | table heure note src msg',
    [(c,"string") for c in ("heure","note","src","msg")]),
  {"showHeader":True,"cellHeight":"sm"}))
def var(name,label,opts):
    return {"name":name,"label":label,"type":"custom","query":",".join(opts),"includeAll":True,"allValue":"*","multi":False,
            "current":{"text":"All","value":"$__all"},"options":[]}
dash={"uid":"nids-suricata-zeek","title":"Supervision NIDS - Suricata & Zeek","tags":["nids","suricata","zeek","tp1"],
 "timezone":"browser","schemaVersion":39,"version":1,"editable":True,"refresh":"30s",
 "time":{"from":"now-6h","to":"now"},"timepicker":{"refresh_intervals":["10s","30s","1m","5m"]},
 "templating":{"list":[var("src_ip","IP source",["192.168.10.10","192.168.10.20","192.168.20.11"]),var("severity","Severite (1=haute)",["1","2","3"])]},
 "panels":P}
json.dump(dash,open(r"C:/Users/HP/Desktop/Projet_IDS/L3/dashboard_supervision_nids.json","w"),indent=2,ensure_ascii=False)
open("ds.yaml","w").write('''apiVersion: 1
datasources:
  - name: Splunk REST (Infinity)
    uid: splunk-rest
    type: yesoreyeram-infinity-datasource
    access: proxy
    isDefault: true
    basicAuth: true
    basicAuthUser: admin
    jsonData:
      auth_method: basicAuth
      allowedHosts:
        - https://192.168.20.30:8089
      tlsSkipVerify: true
      timeoutInSeconds: 60
    secureJsonData:
      basicAuthPassword: "<MOT_DE_PASSE_SPLUNK>"
''')
open("dash.yaml","w").write('''apiVersion: 1
providers:
  - name: nids
    folder: SOC
    type: file
    allowUiUpdates: true
    options:
      path: /var/lib/grafana/dashboards
''')
print("ok")
