set -e
URL="https://download.splunk.com/products/universalforwarder/releases/10.2.11/linux/splunkforwarder-10.2.11-3888ceec1c1c-linux-amd64.deb"
wget -q -O /tmp/uf.deb "$URL"
sudo dpkg -i /tmp/uf.deb >/dev/null
rm -f /tmp/uf.deb
sudo apt-get install -y -qq acl >/dev/null
sudo mkdir -p /opt/splunkforwarder/etc/system/local
sudo tee /opt/splunkforwarder/etc/system/local/user-seed.conf >/dev/null <<'U'
[user_info]
USERNAME = admin
PASSWORD = <MOT_DE_PASSE_FORWARDER>
U
sudo tee /opt/splunkforwarder/etc/system/local/inputs.conf >/dev/null < /tmp/wazuh_inputs.conf
sudo tee /opt/splunkforwarder/etc/system/local/outputs.conf >/dev/null < /tmp/wazuh_outputs.conf
sudo setfacl -R -m u:splunkfwd:rX /var/ossec/logs
sudo setfacl -R -d -m u:splunkfwd:rX /var/ossec/logs
sudo setfacl -m u:splunkfwd:x /var/ossec /var/ossec/logs/alerts 2>/dev/null || true
sudo chown -R splunkfwd:splunkfwd /opt/splunkforwarder
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk start --accept-license --answer-yes --no-prompt 2>&1 | tail -3
sudo /opt/splunkforwarder/bin/splunk enable boot-start -systemd-managed 1 -user splunkfwd --accept-license --answer-yes --no-prompt 2>&1 | tail -1 || true
echo UF_WAZUH_OK
