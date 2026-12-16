#!/usr/bin/env python3
"""Read-only Kali tool/dependency inventory. No sudo, install, scanning or target activity.

A command being installed does NOT prove it can run a technique. This checker
runs --version only for a small set of known local compilers and utilities.
Other tools receive installed / runtime-unverified, never "exam compatible".
"""
import argparse,json,os,platform,re,shutil,subprocess,sys
from pathlib import Path
TOOLS={
 'build': {'gcc':['--version'],'g++':['--version'],'clang':['--version'],'make':['--version'],'cmake':['--version'],'pkg-config':['--version'],'ld':['--version'],'file':['--version'],'readelf':['--version'],'objdump':['--version'],'x86_64-w64-mingw32-gcc':['--version'],'i686-w64-mingw32-gcc':['--version']},
 'languages': {'python3':['--version'],'pipx':['--version'],'go':['version'],'rustc':['--version'],'cargo':['--version'],'java':['-version'],'javac':['-version'],'dotnet':['--version'],'mcs':['--version'],'shellcheck':['--version']},
 'network': {'nmap':['--version'],'curl':['--version'],'openssl':['version'],'ssh':['-V'],'tcpdump':['--version'],'dig':['-v'],'openvpn':['--version'],'socat':['-V'],'rlwrap':['--version']},
 'ad': {'impacket-getTGT':None,'impacket-getST':None,'impacket-GetUserSPNs':None,'impacket-secretsdump':None,'impacket-psexec':None,'impacket-smbclient':None,'netexec':None,'nxc':None,'bloodyAD':None,'certipy-ad':None,'evil-winrm':None},
 'host': {'winPEAS':None,'linpeas':None,'feroxbuster':None,'ffuf':None,'gobuster':None,'john':None,'hashcat':None,'autorecon':None,'penelope':None},
}
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--json',action='store_true',help='Machine-readable output')
 parser.add_argument('--category',choices=['all',*TOOLS],default='all')
 args=parser.parse_args();cats=TOOLS if args.category=='all' else {args.category:TOOLS[args.category]}
 items=[]
 for category,commands in cats.items():
  for command,probe in commands.items():
   resolved=shutil.which(command)
   row={'category':category,'tool':command,'path':resolved,'status':'missing' if not resolved else 'installed; runtime unverified'}
   if resolved and probe:
    try:
     run=subprocess.run([resolved,*probe],capture_output=True,text=True,errors='replace',timeout=4,check=False,
         env={**os.environ,'LC_ALL':'C'})
     result=(run.stdout+'\n'+run.stderr).strip().splitlines()
     if run.returncode==0 or (command in ['java','javac','ssh','dig','rlwrap'] and result):
      row['status']='version response observed; behavior unverified'
     row['version']=(result[0][:180] if result else 'no version text')
    except (subprocess.TimeoutExpired,PermissionError,OSError) as e:
     row['status']='installed; probe failed';row['detail']=type(e).__name__
   items.append(row)
 report={'schema':1,'scope':'local read-only tool inventory','os':platform.platform(),
         'disclaimer':'Not a live target test or OffSec tool approval; inspect installed help, permissions and feature-level exam restrictions.',
         'items':items}
 if args.json:print(json.dumps(report,indent=2))
 else:
  for a in items:
   print(f"{a['category']:<10} {a['tool']:<30} {a['status']:<42} {a['version'] if 'version' in a else ''}")
  print('No installs, network scans or exploitation performed; verify actual version-specific syntax manually.')
 return 0
if __name__=='__main__':sys.exit(main())
