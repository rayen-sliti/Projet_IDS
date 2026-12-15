B=https://192.168.3.145:8089/servicesNS/admin/search/saved/searches
A="-sk -u admin:<MOT_DE_PASSE_SPLUNK>"
mk(){ curl $A -o /dev/null -w "%{http_code} $1\n" $B --data-urlencode "name=$1" --data-urlencode "search=$2" -d dispatch.earliest_time=-24h -d dispatch.latest_time=now "${@:3}"; }
mk "SPL1 - Alertes Suricata par severite" 'index=nids_suricata event_type=alert | stats count by alert.severity | sort alert.severity'
mk "SPL2 - Top IP sources malveillantes" 'index=nids_suricata event_type=alert | stats count by src_ip | sort -count | head 10'
mk "SPL3 - Top 10 signatures declenchees" 'index=nids_suricata event_type=alert | stats count by alert.signature, alert.signature_id | sort -count | head 10'
mk "SPL4 - Repartition services Zeek" 'index=nids_zeek id.orig_h=* | stats count by service | sort -count'
mk "SPL5 - Connexions echouees Zeek par source" 'index=nids_zeek conn_state IN ("S0","REJ") | stats count by id.orig_h | sort -count'
mk "SPL6 - Requetes HTTP suspectes (http.log)" 'index=nids_zeek uri=* | search uri="*UNION*" OR uri="*SELECT*" OR user_agent="*Nikto*" OR user_agent="*sqlmap*" | table _time id.orig_h id.resp_h method uri user_agent'
mk "SPL7 - Notices Zeek (notice.log)" 'index=nids_zeek note=* | table _time note src msg'
mk "ALERTE - Balayage de ports detecte" 'index=nids_suricata event_type=alert alert.signature_id=1000001 | stats count by src_ip' -d is_scheduled=1 -d cron_schedule="*/5 * * * *" -d dispatch.earliest_time=-5m -d alert_type="number of events" -d alert_comparator="greater than" -d alert_threshold=0 -d alert.track=1 -d alert.severity=4 -d actions=
mk "ALERTE - Attaque web detectee" 'index=nids_suricata event_type=alert (alert.signature_id=1000002 OR alert.signature_id=1000003) | stats count by src_ip, alert.signature' -d is_scheduled=1 -d cron_schedule="*/5 * * * *" -d dispatch.earliest_time=-5m -d alert_type="number of events" -d alert_comparator="greater than" -d alert_threshold=0 -d alert.track=1 -d alert.severity=5 -d actions=
