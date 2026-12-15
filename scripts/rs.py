import sys, io, paramiko
sys.stdout=io.TextIOWrapper(sys.stdout.buffer,encoding="utf-8",errors="replace"); sys.stderr=io.TextIOWrapper(sys.stderr.buffer,encoding="utf-8",errors="replace")
host, cmd = sys.argv[1], sys.argv[2]
c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect(host, username=__import__('os').environ.get('U','soc'), password=__import__('os').environ.get('P','<MOT_DE_PASSE_LAB>'), timeout=15, banner_timeout=60, auth_timeout=90, allow_agent=False, look_for_keys=False)
i, o, e = c.exec_command(cmd, get_pty=False, timeout=int(sys.argv[3]) if len(sys.argv)>3 else 600)
sys.stdout.write(o.read().decode(errors='replace')); sys.stderr.write(e.read().decode(errors='replace'))
sys.exit(o.channel.recv_exit_status())
