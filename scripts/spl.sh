#!/bin/bash
# usage: spl.sh "<SPL>" [earliest]  -> CSV
q="$1"; case "$q" in "|"*) ;; *) q="search $q";; esac
curl -sk -u admin:'<MOT_DE_PASSE_SPLUNK>' https://192.168.3.145:8089/services/search/jobs/export --data-urlencode "search=$q" -d output_mode=csv -d earliest_time="${2:--24h}"
