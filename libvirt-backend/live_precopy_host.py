# Embedded metadata-only host probe. stdout contains only bounded public facts.
# Called locally or through the existing pinned SSH configuration, never for VM
# lifecycle, journal writes or a fallback migration. Parameters arrive as JSON.
from pathlib import Path
import os,json,hashlib,stat,subprocess,time,pwd,ssl,socket
h=lambda b:hashlib.sha256(b).hexdigest()
host=Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()
assert host==parameters['host_uuid']
manifest=Path(parameters['manifest']);st=manifest.lstat()
assert stat.S_ISREG(st.st_mode)and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600
raw=manifest.read_bytes();assert h(raw)==parameters['manifest_sha256']
ready=json.loads(raw);assert ready['host_uuid']==host
config=Path('/etc/libvirt/qemu.conf');assert h(config.read_bytes())==parameters['qemu_config_sha256']
# This bounded profile uses the verified libvirt defaults. A changed TLS config
# or service-specific directory needs its own reviewed qualification.
for line in config.read_text().splitlines():
 line=line.split('#',1)[0].strip()
 assert not any(line.startswith(key)for key in ['default_tls_','migrate_tls_','nbd_tls'])
for name in ['libvirt-default','libvirt-migrate','libvirt-nbd']:
 assert not Path('/etc/pki',name).exists()
root=Path('/etc/pki/qemu');rs=root.lstat();assert stat.S_ISDIR(rs.st_mode)and rs.st_uid==0 and not(rs.st_mode&0o022)
for name,digest in ready['public_hashes'].items():
 path=root/Path(name).name;st=path.lstat();assert stat.S_ISREG(st.st_mode)and st.st_uid==0 and not(st.st_mode&0o022)and h(path.read_bytes())==digest
for name in ['server-key.pem','client-key.pem']:
 st=(root/name).lstat();assert stat.S_ISREG(st.st_mode)and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o640
for path,digest in ready['binaries'].items():assert h(Path(path).read_bytes())==digest
for cert,purpose in [('server-cert.pem','sslserver'),('client-cert.pem','sslclient')]:
 p=subprocess.run(['/usr/bin/openssl','x509','-in',str(root/cert),'-checkend','7200','-noout'],capture_output=True,timeout=3);assert p.returncode==0
 p=subprocess.run(['/usr/bin/openssl','verify','-purpose',purpose,'-CAfile',str(root/'ca-cert.pem'),str(root/cert)],capture_output=True,timeout=3);assert p.returncode==0
if parameters['server_ip']:
 cert=ssl._ssl._test_decode_cert(str(root/'server-cert.pem'))
 assert ('IP Address',parameters['server_ip'])in cert.get('subjectAltName',())
user=pwd.getpwnam('libvirt-qemu');assert user.pw_uid==ready['qemu_user']['uid']and user.pw_gid==ready['qemu_user']['gid']
for role in ['server','client']:
 p=subprocess.run(['/usr/bin/qemu-img','info','--object','tls-creds-x509,id=m04-readiness,dir=/etc/pki/qemu,endpoint='+role+',verify-peer=yes','--output=json','-f','raw','/dev/null'],user=user.pw_uid,group=user.pw_gid,extra_groups=[],capture_output=True,timeout=3)
 assert p.returncode==0
processes=[]
for path in Path('/proc').iterdir():
 if not path.name.isdigit():continue
 try:
  exe=os.readlink(path/'exe')
  if not Path(exe).name.startswith('qemu-system-'):continue
  argv=[x.decode()for x in(path/'cmdline').read_bytes().split(b'\0')if x]
  if '-uuid'not in argv:raise AssertionError('unbound QEMU process')
  uuid=argv[argv.index('-uuid')+1]
  if uuid!=parameters['vm_uuid']:
   assert not parameters['peer_only_guest']
   continue
  label=(path/'attr/current').read_text().strip()
  assert label=='libvirt-'+uuid+' (enforce)'
  processes.append({'pid':int(path.name),'starttime':(path/'stat').read_text().rsplit(')',1)[1].split()[19],'elf_sha256':h((path/'exe').read_bytes())})
 except(FileNotFoundError,ProcessLookupError):pass
assert len(processes)==int(parameters['running'])
emulator=h(Path('/usr/bin/qemu-system-x86_64').read_bytes())
if processes:assert processes[0]['elf_sha256']==emulator
if parameters['free_ports']:
 for name in ['/proc/net/tcp','/proc/net/tcp6']:
  for line in Path(name).read_text().splitlines()[1:]:
   fields=line.split();assert not(int(fields[1].split(':')[1],16)in parameters['free_ports']and fields[3]=='0A')
assert Path('/sys/module/apparmor/parameters/enabled').read_text().strip()=='Y'
abstraction=Path('/etc/apparmor.d/abstractions/libvirt-qemu').read_text()
assert '/etc/pki/qemu/'in abstraction
print(json.dumps({'schema':1,'nonce':parameters['nonce'],'host_uuid':host,'emulator_sha256':emulator,'processes':processes,'ca_sha256':h((root/'ca-cert.pem').read_bytes()),'metadata_only':True}))
