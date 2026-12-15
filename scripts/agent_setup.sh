set -e
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring /usr/share/keyrings/wazuh.gpg --import
sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update -qq
sudo WAZUH_MANAGER="192.168.20.10" WAZUH_AGENT_NAME="serveur-cible" apt-get install -y -qq wazuh-agent
sudo sed -i 's/<address>.*<\/address>/<address>192.168.20.10<\/address>/' /var/ossec/etc/ossec.conf
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
sleep 15
systemctl is-active wazuh-agent
echo AGENT_OK
