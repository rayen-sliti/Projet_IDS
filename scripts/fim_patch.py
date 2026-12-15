import paramiko
c=paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect('192.168.3.143',username='soc',password='<MOT_DE_PASSE_LAB>',allow_agent=False,look_for_keys=False)
cmd = r'''
sudo cp --update=none /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.orig
sudo python3 - <<"PYEOF"
p = "/var/ossec/etc/ossec.conf"
t = open(p).read()
old = "<directories>/etc,/usr/bin,/usr/sbin</directories>\n    <directories>/bin,/sbin,/boot</directories>"
new = ("<directories realtime=\"yes\" report_changes=\"yes\">/etc</directories>\n"
       "    <directories realtime=\"yes\" report_changes=\"yes\">/var/www/html</directories>\n"
       "    <directories>/usr/bin,/usr/sbin</directories>\n"
       "    <directories>/bin,/sbin,/boot</directories>")
assert old in t, "FIM marker not found"
t = t.replace(old, new, 1)
marker = "  <localfile>\n    <log_format>apache</log_format>\n    <location>/var/log/apache2/error.log</location>"
assert marker in t, "apache marker not found"
addition = "  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n\n" + marker
t = t.replace(marker, addition, 1)
open(p, "w").write(t)
print("patched ok")
PYEOF
sudo grep -c "realtime" /var/ossec/etc/ossec.conf
sudo grep -c "auth.log" /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-agent
sleep 10
systemctl is-active wazuh-agent
'''
i,o,e = c.exec_command(cmd, timeout=90)
print(o.read().decode(), e.read().decode())
