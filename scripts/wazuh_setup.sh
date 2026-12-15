set -e
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring /usr/share/keyrings/wazuh.gpg --import
sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update -qq
sudo apt-get install -y -qq wazuh-manager
sleep 5
sudo systemctl enable --now wazuh-manager
sleep 20
sudo systemctl is-active wazuh-manager
sudo /var/ossec/bin/wazuh-control status | head -10
echo WAZUH_MGR_OK
