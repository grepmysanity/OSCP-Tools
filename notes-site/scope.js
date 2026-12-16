/* Keep a partial asset failure usable without touching unread saved data. */
(() => {
  if (typeof window.OSCPStore?.get === 'function') return;
  const values = new Map(), recovery = new Map();
  const banner = document.createElement('aside');
  banner.className = 'storage-warning'; banner.dataset.layoutUi = '';
  banner.setAttribute('role', 'status'); banner.setAttribute('aria-live', 'polite');
  const message = document.createElement('span');
  message.textContent = 'Saving support did not load. Changes stay only in this page; existing saved browser data has not been read or changed. Reload the complete release to restore saving, or export this page’s edits before leaving.';
  const download = () => {
    const snapshot = {version:1, values:Object.fromEntries(values), recovery:Object.fromEntries(recovery)};
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot,null,2)], {type:'application/json'}));
    link.href=url; link.download='oscp-browser-state-backup.json'; link.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  };
  const button = document.createElement('button'); button.type='button'; button.className='btn';
  button.textContent='Export recovery backup (includes credentials)';
  button.addEventListener('click',download); banner.append(message,button); document.body.prepend(banner);
  document.body.classList.add('saving-attention');
  const get = (key,fallback=null) => values.has(key) && values.get(key)!==null ? values.get(key) : fallback;
  const report = (key,value) => {if(value!==null && value!==undefined)recovery.set(key,String(value));};
  window.OSCPStore = {
    get,
    set:(key,value) => {values.set(key,String(value));return false;},
    remove:key => {values.set(key,null);return false;},
    json:(key,fallback,valid=()=>true) => {
      const raw=get(key); if(raw===null)return fallback;
      try {const value=JSON.parse(raw);if(valid(value))return value;} catch {}
      report(key,raw);return fallback;
    },
    report, download, subscribe:() => () => {}
  };
})();
/* Keep native reading and manual copying available after a partial load. */
document.addEventListener('DOMContentLoaded',()=>{
  if(window.__recoverReference){window.__recoverReference();return;}
  const navigationReady=window.__referenceNavigationReady || (typeof window.__navAnnounce==='function' && document.querySelector('.search-dialog'));
  if(!navigationReady){
    document.body.classList.add('static-fallback');
    document.querySelectorAll('[data-open-search],.jump-toolbar').forEach(node=>{node.hidden=true;node.style.display='none';});
    document.querySelectorAll('#q,#ph,#st,#topic-filter,#transferOs,#transferDirection,#transferChannel,#transferAccess,#moduleProtocol,#moduleLane').forEach(control=>{
      if(control.matches('select'))control.selectedIndex=0;else control.value='';
      control.dispatchEvent(new Event(control.matches('select')?'change':'input',{bubbles:true}));control.disabled=true;
    });
    const back=document.querySelector('.back-top');
    if(back)Object.assign(back.style,{position:'static',display:'block',width:'max-content',margin:'1rem'});
    if(window.__setExamMode)window.__setExamMode(false,false);
    else{
      document.body.classList.remove('exam-mode');
      window.dispatchEvent(new CustomEvent('exam-mode-sync',{detail:{on:false}}));
    }
    window.__expandAllReading?.();
    document.querySelectorAll('[data-global-exam],[data-cc="exam"]').forEach(mode=>{mode.disabled=true;mode.textContent='OSCP mode unavailable';mode.setAttribute('aria-pressed','false');});
    const notice=document.createElement('aside');notice.className='script-fallback wrap';notice.dataset.layoutUi='';notice.setAttribute('role','status');
    notice.textContent='Navigation enhancements did not load. All notes remain readable through All pages, native topic links and browser Find. Search and page filters are unavailable; the saved OSCP preference is unchanged. Reload the complete release to restore these controls.';
    document.querySelector('.site-header')?.after(notice);
  }
    if(document.querySelector('#list .loading-fallback')){
      const loading=document.querySelector('#list .loading-fallback');
      if(loading.firstChild?.nodeType===Node.TEXT_NODE)loading.firstChild.textContent='Checklist unavailable. ';
      document.querySelectorAll('#q,#ph,#st,#clr,#undo-clr').forEach(control=>control.disabled=true);
      const tally=document.querySelector('#tal');if(tally)tally.textContent='Checklist unavailable · open the complete static checklist.';
    }
  let controlsReady=Boolean(window.__referenceControlsReady);
  try{controlsReady ||= typeof modeButtons!=='undefined' && Array.isArray(modeButtons);}catch{}
  if(!controlsReady){
    const picker=document.querySelector('.transfer-picker');
    if(picker){
      picker.querySelectorAll('input,select,button').forEach(control=>control.disabled=true);
      const notice=document.createElement('p');notice.className='loading-fallback controls-fallback';notice.dataset.layoutUi='';
      notice.textContent='Transfer filters did not load. Use the complete methods below, topic links and browser Find; reload the complete release to restore filtering.';picker.prepend(notice);
    }
    const switches=[...document.querySelectorAll('[data-mode-target]')];
    if(switches.length){
      switches.forEach(button=>button.disabled=true);document.querySelectorAll('.mode-panel').forEach(panel=>panel.hidden=false);
      const notice=document.createElement('p');notice.className='loading-fallback controls-fallback';notice.dataset.layoutUi='';
      notice.textContent='View controls did not load. Both content panels remain readable below; reload the complete release to restore switching.';
      switches[0].closest('.mode-switch')?.before(notice);
    }
  }
},{once:true});
/* Behavior classification shared by full pages, recognition cards and search records. */
window.REFERENCE_WORKFLOWS = Object.freeze({
  'esc4-default': Object.freeze({scope:'beyond-exam',label:'Training/review',reason:'Combined template and ACL reconfiguration; review the exact changes and prefer a bounded configuration delta.'}),
  'bludit-spoof': Object.freeze({scope:'beyond-exam',label:'Training/review',reason:'Displayed route rotates a spoofed source header and guesses credentials; outside default exam focus.'}),
  'cacti-spoof': Object.freeze({scope:'beyond-exam',label:'Training/review',reason:'Displayed route impersonates an authorized poller source through X-Forwarded-For. Review this exact behavior against current policy.'}),
  'cmsms-auto': Object.freeze({scope:'beyond-exam',label:'Training/review',reason:'Displayed script automates SQL exploitation/extraction. Manual SQL study remains in the reference.'}),
  'shadow-auto': Object.freeze({
    scope:'beyond-exam', label:'Training/review',
    reason:'Combined key addition, authentication and cleanup. Review exact enabled behavior; the tool name is not a blanket ban.'
  }),
  'targeted-roast': Object.freeze({
    scope:'beyond-exam', label:'Training/review',
    reason:'Combined SPN mutation, ticket request and cleanup. The bounded manual sequence remains in the core reference.'
  })
});
/* Reading priority is separate from tool restrictions. Study topics remain
   available; these labels never declare a technique forbidden by OffSec. */
window.REFERENCE_READING = Object.freeze({
  supportPages:Object.freeze(['browser-security.html','identity-workflows.html','source-ci.html','references.html','oscp-crosswalk.html']),
  studyPages:Object.freeze(['recognition-static.html','checklist-static.html','foundations.html','study.html','advanced.html','htb.html','assessment.html','cloud-containers.html','platforms.html','binary-forensics.html']),
  studySections:Object.freeze({
    'index.html':['encyclopedia-map'],
    'source-ci.html':['pipeline-case','dependencies'],
    'browser-security.html':['prototype-pollution','message-channels','cache-poisoning','cache-deception','http-desync'],
    'identity-workflows.html':['enterprise-management','gpo-case','deployment-management','exchange-case','federation-case','adcs-taxonomy','certificate-template-case','certificate-mapping-case','certificate-endpoint-case','pki-control-case'],
    'cheatsheet.html':[]
  }),
  tier(file,anchor='') {
    if(file==='study.html'&&['nav-client','nav-av','nav-exploit-repair'].includes(anchor))return 'support';
    if(file==='cloud-containers.html'&&anchor==='aws')return 'support';
    if(file==='advanced.html'&&(['nav-local-debug-service','nav-debug-prerequisites','nav-debug-impact'].includes(anchor)||anchor.startsWith('jdwp-')))return 'support';
    if(file==='cheatsheet.html'&&(anchor.startsWith('checklist-encyclopedia-')||anchor==='checklist-phase-encyclopedia'))return 'study';
    if(this.studyPages.includes(file)||this.studySections[file]?.includes(anchor))return 'study';
    return this.supportPages.includes(file)?'support':'primary';
  },
  examShortcuts:Object.freeze([
    {file:'credential-workflows.html',anchor:'access-matrix',label:'Credential works: compare useful access'},
    {file:'script-workflows.html',anchor:'run-enumerator',label:'Run one reviewed enumerator'},
    {file:'privesc.html',anchor:'linux-privilege-escalation-manual-fallback',label:'Linux shell: check privileges'},
    {file:'privesc.html',anchor:'windows-privilege-escalation-manual-fallback',label:'Windows shell: check privileges'},
    {file:'enumeration.html',anchor:'credential',label:'New credential: check access'},
    {file:'penelope.html',anchor:'pen-need',label:'Shell landed: run privesc modules'},
    {file:'credential-workflows.html',anchor:'source-choice',label:'New rights: choose a useful source'},
    {file:'evil-winrm.html',anchor:'ewr-need',label:'WinRM works: open a shell'},
    {file:'output.html',anchor:'netexec-results',label:'SMB login works, execution fails'},
    {file:'output.html',anchor:'ticket-certificate-results',label:'Ticket or cache troubleshooting'},
    {file:'output.html',anchor:'tunnel-results',label:'Tunnel connects, target unreachable'},
    {file:'transfers.html',anchor:'main-content',label:'Move a file'},
    {file:'web-manual.html',anchor:'nav-build-one-baseline-per-operation',label:'Compare a web request'},
    {file:'reporting.html',anchor:'nav-capture',label:'Capture proof and evidence'},
    {file:'enumeration.html',anchor:'stuck',label:'Stuck: choose the next check'}
  ]),
  searchRoutes:Object.freeze({
    'oscp completeness':'exam.html#coverage-check',
    'exam readiness':'exam.html#coverage-check',
    'exam submission':'reporting.html#exam-submission-handoff',
    'client side prerequisites':'study.html#nav-client',
    'exploit repair context':'study.html#nav-exploit-repair',
    'credential source chooser':'credential-workflows.html#source-choice',
    'windows.old':'credential-workflows.html#historical-stores',
    'historical hives':'credential-workflows.html#historical-stores',
    'sam or ntds':'credential-workflows.html#historical-stores',
    'saved packet capture':'credential-workflows.html#artifact-inspection',
    'credential lockout':'credential-workflows.html#reuse-hypothesis',
    'remote caller context':'credential-workflows.html#live-session-context',
    'remaining objective':'credential-workflows.html#objective-recheck',
    'selective spn request':'ad.html#selective-spn-request',
    'windows laps encryption':'ad.html#modern-managed-secrets',
    'snmp extension context':'services.html#snmp-extension-context',
    'jdwp':'advanced.html#nav-local-debug-service',
    'jdb':'advanced.html#nav-local-debug-service',
    'extrasid':'ad.html#nav-child-parent-extra-sid',
    'extra sid':'ad.html#nav-child-parent-extra-sid',
    'searchor':'web.html#searchor-eval-workflow',
    'cve-2023-43364':'web.html#searchor-eval-workflow',
    'puttygen':'credential-workflows.html#reader-putty-key',
    'ppk':'credential-workflows.html#reader-putty-key',

    'box first pass':'enumeration.html#first-pass',
    'web application':'web-card.html#first',
    'supplied ad credentials':'ad-creds-card.html#start',
    'recovered credential':'host-creds-card.html#context',
    'internal service':'pivot-card.html#pick',
    'database session':'database-card.html#context',
    'ad credential workflow':'credential-workflows.html#ad-credential-flow',
    'standalone credential workflow':'credential-workflows.html#standalone-credential-flow',
    'credential source':'credential-workflows.html#source-to-identity',
    'access matrix':'credential-workflows.html#access-matrix',
    'readable secrets':'credential-workflows.html#readable-secrets',
    'cracking session':'credential-workflows.html#cracking-session',
    'new identity handoff':'credential-workflows.html#identity-handoff',
    'run enumeration script':'script-workflows.html#run-enumerator',
    'script failed':'script-workflows.html#script-failure',
    'adapt script':'script-workflows.html#adapt-script',

    'only an ip':'enumeration.html#external',
    'linux shell':'privesc.html#linux-privilege-escalation-manual-fallback',
    'linux privilege':'privesc.html#linux-privilege-escalation-manual-fallback',
    'windows shell':'privesc.html#windows-privilege-escalation-manual-fallback',
    'windows privilege':'privesc.html#windows-privilege-escalation-manual-fallback',
    'smb login':'output.html#netexec-results',
    'smb login no shell':'output.html#netexec-results',
    'ticket cache':'output.html#ticket-certificate-results',
    'getst':'ad.html#nav-s4u-getst',
    'tunnel':'output.html#tunnel-results',
    'tunnel connects but no access':'output.html#tunnel-results',
    'file transfer':'transfers.html#picker-title',
    'move a file':'transfers.html#picker-title',
    'netntlmv2':'credentials.html#credential-attacks-identify-first',
    'sudo':'privesc.html#linux-privilege-escalation-sudo-abuse-beyond-gtfobins',
    'proof':'exam.html#proof',
    // 2026-11-05: shortcuts for queries whose best page ranked below a narrower or riskier one.
    'ai':'exam.html#redlines',
    'llm':'exam.html#redlines',
    'chatgpt':'exam.html#redlines',
    'pth':'ad.html#nav-pass-the-hash',
    'pass the hash':'ad.html#nav-pass-the-hash',
    'kerberoast':'kerberos-workflows.html#roast',
    'kerberoasting':'kerberos-workflows.html#roast',
    'asrep':'creds-card.html#cc-roast',
    'as-rep':'creds-card.html#cc-roast',
    'asreproast':'creds-card.html#cc-roast',
    'sudo autorecon':'exam.html#recon',
    'cite':'field-reporting.html#custom-tools-and-citations',
    'citations':'field-reporting.html#custom-tools-and-citations',
    'custom code':'field-reporting.html#custom-tools-and-citations',
    'runascs':'runascs-reference.html#main-content',
    'ftp':'services.html#nav-21-ftp',
    'report checklist':'field-reporting-checklist.html#main-content',
    'reporting checklist':'field-reporting-checklist.html#main-content',
    'modified exploit':'field-reporting-checklist.html#per-host-as-you-go',
    'proof screenshot':'exam.html#proof',
    'empty output':'workflows.html#empty-output',
    'tool missing':'workflows.html#missing-tool',
    'javascript disabled':'workflows.html#offline',
    'connection failure':'workflows.html#connection',
    'interactive shell':'workflows.html#interactive',
    'report':'reporting.html#nav-qa',
    'screenshot':'reporting.html#nav-during-exam',
    'screenshots':'reporting.html#nav-during-exam',
    'during the exam':'reporting.html#nav-during-exam',
    'capture as you go':'reporting.html#nav-during-exam',
    'assumed breach':'ad.html#ad-assumed-breach',
    'given credentials':'ad.html#ad-assumed-breach',
    'fullpowers':'privesc.html#windows-privilege-escalation-token-privileges',
    'privileged groups':'privesc.html#windows-privilege-escalation-privileged-groups',
    'backup operators':'privesc.html#windows-privilege-escalation-privileged-groups',
    'server operators':'privesc.html#windows-privilege-escalation-privileged-groups',
    'dnsadmins':'privesc.html#windows-privilege-escalation-privileged-groups',
    'readgmsapassword':'ad.html#active-directory-acl-edge-to-command',
    'readlapspassword':'ad.html#active-directory-acl-edge-to-command',
    'conptyshell':'tools.html#shells-and-transfer-windows-interactive',
    'chwoot':'privesc.html#linux-privilege-escalation-recent-cves',
    'looney tunables':'privesc.html#linux-privilege-escalation-recent-cves',
    'gameoverlay':'privesc.html#linux-privilege-escalation-recent-cves',
    'exploit sources':'privesc.html#linux-privilege-escalation-exploit-sources',
    'download exploit':'privesc.html#linux-privilege-escalation-exploit-sources',
    'build exploit':'privesc.html#linux-privilege-escalation-exploit-sources',
    'authorized_keys':'privesc.html#lin-authorized-keys-overwrite',
    'authorized keys':'privesc.html#lin-authorized-keys-overwrite',
    'write primitive':'command-primitives.html#crosswalk',
    'gitlab-runner':'chains.html#source-supply-chain',
    'actions-runner':'chains.html#source-supply-chain',
    'self-hosted runner':'chains.html#source-supply-chain',
    'jenkins agent':'chains.html#source-supply-chain',
    'ci runner':'chains.html#source-supply-chain',
    'wlbsctrl.dll':'privesc.html#windows-privilege-escalation-dll-hijacking',
    'tsmsisrv.dll':'privesc.html#windows-privilege-escalation-dll-hijacking',
    'ualapi.dll':'privesc.html#windows-privilege-escalation-dll-hijacking',
    'wptsextensions.dll':'privesc.html#windows-privilege-escalation-dll-hijacking',
    'phantom dll':'privesc.html#windows-privilege-escalation-dll-hijacking',
    'dll hijacking':'privesc.html#windows-privilege-escalation-dll-hijacking',
    'dll search order':'privesc.html#windows-privilege-escalation-dll-hijacking',
    'ikeext':'privesc.html#windows-privilege-escalation-dll-hijacking',
    'unquoted service path':'privesc.html#windows-privilege-escalation-service-and-installer-abuse',
    'writable service binary':'privesc.html#windows-privilege-escalation-service-and-installer-abuse',
    'alwaysinstallelevated':'privesc.html#windows-privilege-escalation-service-and-installer-abuse',
    'bloodyad':'ad.html#nav-dacl-bloodyad',
    'dacl abuse':'ad.html#nav-dacl-bloodyad',
    'genericall':'ad.html#nav-dacl-bloodyad',
    'genericwrite':'ad.html#nav-dacl-bloodyad',
    'writedacl':'ad.html#nav-dacl-bloodyad',
    'writeowner':'ad.html#nav-dacl-bloodyad',
    'constrained delegation':'ad.html#nav-delegation-and-tickets',
    'delegation':'ad.html#nav-delegation-and-tickets',
    's4u2proxy':'ad.html#nav-delegation-and-tickets',
    's4u2self':'ad.html#nav-delegation-and-tickets',
    'rbcd':'ad.html#nav-rbcd-prerequisite',
    'resource-based constrained delegation':'ad.html#nav-rbcd-prerequisite',
    'certipy shadow':'ad.html#nav-shadow-credentials',
    'pywhisker':'ad.html#nav-shadow-credentials',
    'shadow credential':'ad.html#nav-shadow-credentials',
    'shadow credentials':'ad.html#nav-shadow-credentials',
    'whisker':'ad.html#nav-shadow-credentials',
    'writekeycredentiallink':'ad.html#nav-shadow-credentials',
    'unconstrained delegation':'ad.html#nav-unconstrained-coercion',
    'gpo abuse':'gpo-control-workflow.html#main-content',
    'pygpoabuse':'gpo-control-workflow.html#main-content',
    'sharpgpoabuse':'gpo-control-workflow.html#main-content',
    'coerce':'nxc-modules.html#nav-coerce-plus-dfscoerce-petitpotam-shadowcoerce',
    'dfscoerce':'nxc-modules.html#nav-coerce-plus-dfscoerce-petitpotam-shadowcoerce',
    'petitpotam':'nxc-modules.html#nav-coerce-plus-dfscoerce-petitpotam-shadowcoerce',
    'printerbug':'nxc-modules.html#nav-coerce-plus-dfscoerce-petitpotam-shadowcoerce',
    'shadowcoerce':'nxc-modules.html#nav-coerce-plus-dfscoerce-petitpotam-shadowcoerce',
    'spoolsample':'nxc-modules.html#nav-coerce-plus-dfscoerce-petitpotam-shadowcoerce',
    'cc':'privesc.html#linux-privilege-escalation-recent-cves',
    'g++':'privesc.html#linux-privilege-escalation-recent-cves',
    'gcc':'privesc.html#linux-privilege-escalation-recent-cves',
    'make':'privesc.html#linux-privilege-escalation-recent-cves',
    'musl-gcc':'privesc.html#linux-privilege-escalation-recent-cves',
    'at':'privesc.html#nav-2-privileged-consumers-and-recurring-execution',
    'cron':'privesc.html#nav-2-privileged-consumers-and-recurring-execution',
    'crontab':'privesc.html#nav-2-privileged-consumers-and-recurring-execution',
    'service':'privesc.html#nav-2-privileged-consumers-and-recurring-execution',
    'systemctl':'privesc.html#nav-2-privileged-consumers-and-recurring-execution',
    'systemd':'privesc.html#nav-2-privileged-consumers-and-recurring-execution',
    'sc':'privesc.html#windows-privilege-escalation-service-and-installer-abuse',
    'sc.exe':'privesc.html#windows-privilege-escalation-service-and-installer-abuse',
    'schtasks':'privesc.html#windows-privilege-escalation-service-and-installer-abuse',
    'cscript':'tools.html#shells-and-transfer-payload-generation',
    'installutil':'tools.html#shells-and-transfer-payload-generation',
    'mshta':'tools.html#shells-and-transfer-payload-generation',
    'msiexec':'tools.html#shells-and-transfer-payload-generation',
    'regsvr32':'tools.html#shells-and-transfer-payload-generation',
    'rundll32':'tools.html#shells-and-transfer-payload-generation',
    'wmic':'tools.html#shells-and-transfer-payload-generation',
    'wscript':'tools.html#shells-and-transfer-payload-generation',
    'awk':'tools.html#shells-and-transfer-reverse-shells',
    'expect':'tools.html#shells-and-transfer-reverse-shells',
    'gawk':'tools.html#shells-and-transfer-reverse-shells',
    'lua':'tools.html#shells-and-transfer-reverse-shells',
    'node':'tools.html#shells-and-transfer-reverse-shells',
    'nodejs':'tools.html#shells-and-transfer-reverse-shells',
    'perl':'tools.html#shells-and-transfer-reverse-shells',
    'php':'tools.html#shells-and-transfer-reverse-shells',
    'powershell':'tools.html#shells-and-transfer-reverse-shells',
    'pwsh':'tools.html#shells-and-transfer-reverse-shells',
    'python':'tools.html#shells-and-transfer-reverse-shells',
    'python2':'tools.html#shells-and-transfer-reverse-shells',
    'python3':'tools.html#shells-and-transfer-reverse-shells',
    'ruby':'tools.html#shells-and-transfer-reverse-shells',
    'tclsh':'tools.html#shells-and-transfer-reverse-shells',
    'bitsadmin':'transfers.html#nav-certutil-fallback',
    'certutil':'transfers.html#nav-certutil-fallback',
    'azure pipelines':'chains.html#source-supply-chain',
    'buildkite-agent':'chains.html#source-supply-chain',
    'circleci runner':'chains.html#source-supply-chain',
    'drone runner':'chains.html#source-supply-chain',
    'github actions':'chains.html#source-supply-chain',
    'github runner':'chains.html#source-supply-chain',
    'gitlab ci':'chains.html#source-supply-chain',
    'teamcity-agent':'chains.html#source-supply-chain',
    'bloodhound':'field-bloodhound.html#3-choose-the-smallest-useful-collection',
    'bloodhound-python':'field-bloodhound.html#3-choose-the-smallest-useful-collection',
    'sharphound':'field-bloodhound.html#3-choose-the-smallest-useful-collection',
    'certipy':'identity-workflows.html#adcs-taxonomy',
    'getnpusers.py':'impacket-reference.html#kerberos',
    'getst.py':'impacket-reference.html#kerberos',
    'gettgt.py':'impacket-reference.html#kerberos',
    'getuserspns.py':'impacket-reference.html#kerberos',
    'raisechild.py':'impacket-reference.html#kerberos',
    'ticketer.py':'impacket-reference.html#kerberos',
    'atexec.py':'impacket-reference.html#protocols',
    'dcomexec.py':'impacket-reference.html#protocols',
    'getarch.py':'impacket-reference.html#protocols',
    'lookupsid.py':'impacket-reference.html#protocols',
    'mssqlclient.py':'impacket-reference.html#protocols',
    'psexec.py':'impacket-reference.html#protocols',
    'reg.py':'impacket-reference.html#protocols',
    'rpc.py':'impacket-reference.html#protocols',
    'rpcdump.py':'impacket-reference.html#protocols',
    'rpcmap.py':'impacket-reference.html#protocols',
    'samrdump.py':'impacket-reference.html#protocols',
    'secretsdump.py':'impacket-reference.html#protocols',
    'services.py':'impacket-reference.html#protocols',
    'smbclient.py':'impacket-reference.html#protocols',
    'smbexec.py':'impacket-reference.html#protocols',
    'wmiexec.py':'impacket-reference.html#protocols',
    'cme':'nxc-modules.html#nav-what-do-you-need',
    'crackmapexec':'nxc-modules.html#nav-what-do-you-need',
    'dnscat2':'pivoting.html#pivoting-dnscat2',
    'ligolo-ng':'pivoting.html#pivoting-ligolo-ng-preferred-for-ad',
    'plink':'pivoting.html#pivoting-plink',
    'socat':'pivoting.html#pivoting-socat',
    'sshuttle':'pivoting.html#pivoting-ssh-and-native',
    'nfs':'services.html#nav-111-2049-rpc-nfs',
    'rpcbind':'services.html#nav-111-2049-rpc-nfs',
    'showmount':'services.html#nav-111-2049-rpc-nfs',
    'memcached':'services.html#nav-11211-memcached',
    'ident':'services.html#nav-113-ident',
    'rpcclient':'services.html#nav-135-139-445-smb-rpc',
    'snmp':'services.html#nav-161-snmp',
    'docker api':'services.html#nav-2375-2376-docker-api',
    'mongodb':'services.html#nav-27017-mongodb',
    'rdp':'services.html#nav-3389-rdp',
    'docker registry':'services.html#nav-5000-docker-registry',
    'sip':'services.html#nav-5060-sip',
    'amqp':'services.html#nav-5672-15672-rabbitmq-amqp',
    'rabbitmq':'services.html#nav-5672-15672-rabbitmq-amqp',
    'vnc':'services.html#nav-5900-vnc',
    'couchdb':'services.html#nav-5984-couchdb',
    'redis':'services.html#nav-6379-redis',
    'kubelet':'services.html#nav-6443-10250-kubernetes-api-kubelet',
    'kubernetes':'services.html#nav-6443-10250-kubernetes-api-kubelet',
    'tftp':'services.html#nav-69-tftp',
    'rsync':'services.html#nav-873-rsync',
    'elasticsearch':'services.html#nav-9200-elasticsearch',
    'oracle':'services.html#oracle-case',
    'godpotato':'privesc.html#windows-privilege-escalation-tool-sources',
    'printspoofer':'privesc.html#windows-privilege-escalation-tool-sources',
    'efspotato':'privesc.html#windows-privilege-escalation-tool-sources',
    'juicypotato':'privesc.html#windows-privilege-escalation-tool-sources',
    'sweetpotato':'privesc.html#windows-privilege-escalation-tool-sources',
    'tool sources':'tool-sources.html#on-kali',
    'where to get':'tool-sources.html#on-kali',
    'how to build':'tool-sources.html#build-envs',
    'build tools':'tool-sources.html#build-envs',
    'cross-compile':'tool-sources.html#build-envs',
    'mingw':'tool-sources.html#port',
    'cross-compile exploit':'tool-sources.html#port',
    'port exploit':'tool-sources.html#port',
    'buffer overflow':'tool-sources.html#port',
    'msfvenom':'tool-sources.html#payloads',
    'payload':'tool-sources.html#payloads',
    'malicious dll':'tool-sources.html#payloads',
    'web shell':'tool-sources.html#payloads',
    'shellcode':'tool-sources.html#payloads',
    'offline toolkit':'tool-sources.html#stage',
    'kerbrute':'tool-sources.html#creds',
    'ligolo':'pivot-card.html#ligolo',
    'ligolo download':'tool-sources.html#pivoting',
    'autoroute':'pivot-card.html#ligolo',
    'adpeas':'ad.html#adpeas',
    'ad enumeration tool':'ad.html#adpeas',
    'autorecon':'tool-sources.html#enum',
    'report builder':'report-builder.html#builder',
    'example report':'reports.html#examples',
    'ad report':'reporting.html#nav-ad-set',
    'active directory report':'reporting.html#nav-ad-set',
    'submit report':'reporting.html#nav-submit',
    'package report':'reporting.html#nav-submit',
    '7z':'reporting.html#nav-submit',
    'pandoc':'reporting.html#nav-submit',
    'markdown to pdf':'reporting.html#nav-submit',
    'banned tools':'exam-tool-rules.html#oscp',
    'tool rules':'exam-tool-rules.html#oscp',
    'antivirus':'tools.html#exploit-adaptation-av',
    'av evasion':'tools.html#exploit-adaptation-av',
    'defender':'tools.html#exploit-adaptation-av',
    'client-side':'tools.html#shells-and-transfer-client-side-lnk-library-ms',
    'library-ms':'tools.html#shells-and-transfer-client-side-lnk-library-ms',
    'macro':'tools.html#shells-and-transfer-word-macro',
    'when stuck':'cheatsheet.html#stuck-index',
    'stuck notes':'stuck-notes.html#any-phase',
    'quick cards':'web-card.html#first',
    'quick card':'web-card.html#first',
    'web card':'web-card.html#first',
    'web foothold':'web-card.html#first',
    'login bypass':'web-card.html#login',
    'shell card':'shell-card.html#catch',
    'reverse shell':'shell-card.html#rev',
    'shell upgrade':'shell-card.html#tty',
    'tty':'shell-card.html#tty',
    'no callback':'shell-card.html#no-callback',
    'pivot card':'pivot-card.html#pick',
    'chisel':'pivot-card.html#chisel',
    'hashcat mode':'creds-card.html#hashes',
    'hash mode':'creds-card.html#hashes',
    'hashcat':'creds-card.html#hashes',
    'lpe':'lpe-card.html#linux',
    'credential dump':'creds-card.html#win-live',
    'dump creds':'creds-card.html#win-live',
    'creds card':'creds-card.html#win-live',
    'where creds hide':'creds-card.html#win-live',
    'lsass':'creds-card.html#cc-lsass',
    'cached credentials':'creds-card.html#cc-sam',
    'dcc2':'creds-card.html#cc-sam',
    'penelope':'penelope.html#pen-need',
    'penelope modules':'penelope.html#pen-need',
    'privesc scripts':'penelope.html#pen-need',
    'potato':'penelope.html#pen-windows-potato',
    'dump hashes':'nxc-modules.html#dump-ladder',
    'dump credentials':'nxc-modules.html#dump-ladder',
    'sam lsa':'nxc-modules.html#dump-ladder',
    'lsassy':'nxc-modules.html#nav-lsassy',
    'evil-winrm':'evil-winrm.html#ewr-need',
    'evil winrm':'evil-winrm.html#ewr-need',
    'evilwinrm':'evil-winrm.html#ewr-need',
    'winrm':'evil-winrm.html#ewr-need',
    'winrm shell':'evil-winrm.html#ewr-need',
    'bypass-4msi':'evil-winrm.html#ewr-amsi',
    'amsi':'evil-winrm.html#ewr-amsi',
    'invoke-binary':'evil-winrm.html#ewr-exes-invoke',
    'netexec':'nxc-modules.html#protocols',
    'nxc':'nxc-modules.html#protocols',
    'nxc modules':'nxc-modules.html#nav-every-module',
    'command primitives':'command-primitives.html#crosswalk',
    'cite tool':'citation-quick-guide.html#citation-quick-guide',
    'tool citation':'citation-quick-guide.html#citation-quick-guide',
    'custom tool citation':'citation-quick-guide.html#citation-quick-guide',
    'tool primitive':'command-primitives.html#crosswalk',
    'netexec modules':'nxc-modules.html#nav-every-module',
    'penelope menu':'penelope.html#pen-menu',
    'penelope ssh':'penelope.html#pen-usecase-ssh'
  })
});
(() => {
  document.querySelectorAll('[data-workflow]').forEach(el => {
    const record=window.REFERENCE_WORKFLOWS[el.dataset.workflow];
    if(record) el.dataset.scope=record.scope;
  });
  document.body.classList.toggle('exam-mode',window.OSCPStore.get('examMode')==='1');
  let previewBanner;
  const visibilityChanged=()=>window.dispatchEvent(new CustomEvent('exam-preview-sync'));
  window.__closeExamPreview=()=>{
    let linkedPreview=false;
    try{const target=document.getElementById(decodeURIComponent(location.hash.slice(1)));linkedPreview=!!target?.closest('[data-exam-preview]')}catch{}
    document.querySelectorAll('[data-exam-preview]').forEach(el=>el.removeAttribute('data-exam-preview'));
    if(previewBanner)previewBanner.hidden=true;
    if(linkedPreview)history.replaceState(null,'',location.pathname+location.search);
    window.dispatchEvent(new CustomEvent('exam-preview-close'));
    visibilityChanged();
  };
  window.__previewExamTopic=target=>{
    if(window.OSCPStore.get('examMode')!=='1')return false;
    const root=target?.closest('[data-scope="beyond-exam"]');
    if(!root)return false;
    document.querySelectorAll('[data-exam-preview]').forEach(el=>{if(el!==root)el.removeAttribute('data-exam-preview')});
    root.dataset.examPreview='';
    if(!previewBanner){
      previewBanner=document.createElement('div');
      previewBanner.className='training-preview';previewBanner.setAttribute('data-layout-ui','');
      previewBanner.setAttribute('role','status');
      const message=document.createElement('span');message.className='preview-message';
      const close=document.createElement('button');close.type='button';close.className='btn';close.textContent='Close training preview';
      close.addEventListener('click',()=>{
        window.__closeExamPreview();
        const main=document.querySelector('main');
        if(main){
          if(!main.hasAttribute('tabindex'))main.setAttribute('tabindex','-1');
          main.scrollIntoView({block:'start'});main.focus({preventScroll:true});
        }
      });
      previewBanner.append(message,close);
    }
    const message=previewBanner.querySelector('.preview-message');
    const topic=target.id||root.querySelector('h2[id]')?.id;
    message.textContent=topic==='nessus-study'?'Nessus is banned on the OSCP exam. This is a training preview; OSCP mode is still on.':
      topic==='course-sqlmap'?'SQLmap is banned on the OSCP exam. This is a training preview; OSCP mode is still on.':
      'Training topic opened from a link. OSCP mode is still on; check this topic’s restrictions.';
    const heading=target.matches('h1,h2,h3,h4,summary')?target:root.querySelector(':scope > h2,:scope > h3,:scope > h4,:scope > summary');
    if(heading)heading.insertAdjacentElement('afterend',previewBanner);else root.prepend(previewBanner);
    previewBanner.hidden=false;visibilityChanged();return true;
  };
  window.addEventListener('exam-mode-sync',()=>window.__closeExamPreview());
})();
