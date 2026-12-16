/* Global reading and navigation controls. No tracking or remote requests.
   Only static page names are stored in the current tab's sessionStorage. */
(() => {
  'use strict';
  const body=document.body;
  const allPages=window.REFERENCE_SITE?.groups?.flatMap(group=>group.pages)||[];
  const extraPages=(Array.isArray(window.REFERENCE_EXTRA_PAGES)?window.REFERENCE_EXTRA_PAGES:[])
    .filter(item=>item && /^[a-z0-9.-]+\.html$/i.test(item.file)
      && typeof item.label==='string' && typeof item.group==='string');
  const labels=new Map([['index.html',window.REFERENCE_SITE?.home?.title||'Home'],
    ...allPages.map(item=>[item.file,item.label]),
    ...extraPages.map(item=>[item.file,item.label])]);
  const current=location.pathname.split('/').pop()||'index.html';
  const RECENT_KEY='reference.recent.pages.v1';
  const PREF_KEY='reference.display.v1';
  const safeRead=(storage,key,fallback)=>{try {return JSON.parse(storage.getItem(key))??fallback;} catch{return fallback;}};
  const safeWrite=(storage,key,value)=>{try{storage.setItem(key,JSON.stringify(value));}catch{}};
  const validPage=file=>typeof file==='string'&&labels.has(file)&&/^[a-z0-9.-]+\.html$/i.test(file);
  let recent=safeRead(sessionStorage,RECENT_KEY,[]);
  if(!Array.isArray(recent))recent=[];
  recent=recent.filter(validPage);
  if(validPage(current))recent=[current,...recent.filter(x=>x!==current)].slice(0,6);
  safeWrite(sessionStorage,RECENT_KEY,recent);
  const directory=document.querySelector('.directory-grid');
  function renderRecent(){
    if(!directory || directory.querySelector('.directory-recent'))return;
    const entries=recent.filter(file=>file!==current).slice(0,5);
    if(!entries.length)return;
    const block=document.createElement('nav');
    block.className='directory-recent';
    block.setAttribute('aria-label','Recently visited reference pages');
    const title=document.createElement('b');
    title.textContent='Recently viewed (this tab)';
    block.append(title);
    for(const file of entries){
      const link=document.createElement('a');
      link.href=file;
      link.textContent=labels.get(file);
      block.append(link);
    }
    directory.prepend(block);
  }
  renderRecent();
  // The primary directory intentionally has just 56 short, high-use links.
  // Supplementary pages are available in a separate, collapsed library.
  if(directory && extraPages.length && !directory.querySelector('.directory-extras')){
    const shell=document.createElement('details');
    shell.className='directory-extras';
    const summary=document.createElement('summary');
    summary.textContent=`Extended library · ${extraPages.length} additional pages`;
    const groupsWrap=document.createElement('div');
    groupsWrap.className='directory-extra-groups';
    for(const category of [...new Set(extraPages.map(page=>page.group))]){
      const groupNav=document.createElement('nav');
      groupNav.setAttribute('aria-label',category);
      const title=document.createElement('b');title.textContent=category;
      groupNav.append(title);
      for(const page of extraPages.filter(p=>p.group===category)){
        const link=document.createElement('a');
        link.href=page.file;
        link.textContent=page.label;
        if(page.file===current)link.setAttribute('aria-current','page');
        groupNav.append(link);
      }
      groupsWrap.append(groupNav);
    }
    shell.append(summary,groupsWrap);
    directory.append(shell);
  }
  if(directory && 'MutationObserver' in window){
    new MutationObserver(renderRecent).observe(directory,{childList:true});
  }
  let prefs=safeRead(localStorage,PREF_KEY,{});
  if(!prefs||typeof prefs!=='object'||Array.isArray(prefs))prefs={};
  const allowedWidth=new Set(['focus','standard','wide']);
  const allowedText=new Set(['normal','large','larger']);
  let width=allowedWidth.has(prefs.width)?prefs.width:'standard';
  let size=allowedText.has(prefs.text)?prefs.text:'normal';
  const masthead=document.querySelector('.masthead');
  if(masthead){
    const menu=document.createElement('details');
    menu.className='display-controls';
    menu.innerHTML=`<summary>Display</summary>
      <div class="display-panel">
        <p id="reading-width-label">Reading width</p>
        <div role="group" aria-labelledby="reading-width-label" class="display-buttons">
          <button type="button" data-read-width="focus">Focus</button>
          <button type="button" data-read-width="standard">Default</button>
          <button type="button" data-read-width="wide">Wide</button>
        </div>
        <p id="reading-text-label">Text size</p>
        <div role="group" aria-labelledby="reading-text-label" class="display-buttons">
          <button type="button" data-read-text="normal">100%</button>
          <button type="button" data-read-text="large">112%</button>
          <button type="button" data-read-text="larger">125%</button>
        </div>
        <p class="display-footnote">Applies across reference pages. Preferences stay in this browser.</p>
      </div>`;
    const directoryShell=masthead.querySelector('.site-directory');
    if(directoryShell)directoryShell.before(menu);
    else masthead.append(menu);
    const sync=()=>{
      body.dataset.readWidth=width;
      body.dataset.readText=size;
      menu.querySelectorAll('[data-read-width]').forEach(btn=>btn.setAttribute('aria-pressed',String(btn.dataset.readWidth===width)));
      menu.querySelectorAll('[data-read-text]').forEach(btn=>btn.setAttribute('aria-pressed',String(btn.dataset.readText===size)));
    };
    menu.addEventListener('click',event=>{
      const button=event.target.closest('button');
      if(!button||!menu.contains(button))return;
      if(button.dataset.readWidth&&allowedWidth.has(button.dataset.readWidth))width=button.dataset.readWidth;
      if(button.dataset.readText&&allowedText.has(button.dataset.readText))size=button.dataset.readText;
      safeWrite(localStorage,PREF_KEY,{width,text:size});
      sync();
    });
    document.addEventListener('click',event=>{if(!menu.contains(event.target))menu.open=false});
    document.addEventListener('keydown',event=>{if(event.key==='Escape'&&menu.open){menu.open=false;menu.querySelector('summary').focus()}});
    sync();
  }

  // Contextual orientation is sourced from the existing sitemap, never duplicated
  // as another permanent global navigation bar. Skip the home dashboard.
  const mainPage=document.querySelector('main#main-content');
  const groups=window.REFERENCE_SITE?.groups||[];
  const group=groups.find(section=>section.pages?.some(item=>item.file===current));
  const groupPages=group?.pages||[];
  const pageIndex=groupPages.findIndex(item=>item.file===current);
  const fallback=current.startsWith('workflow-')?{label:'Study workflows',home:'study-paths.html'}
    :current.startsWith('study-')?{label:'Study',home:'study-hub.html'}
    :current.startsWith('report-')?{label:'Example reports',home:'reports.html'}
    :{label:'Reference',home:'index.html'};
  if(mainPage && current!=='index.html'){
    const pageInfo=pageIndex>=0?groupPages[pageIndex]:{label:mainPage.querySelector('h1')?.textContent.trim()||document.title};
    const categoryLabel=group?.label||fallback.label;
    const categoryHome=groupPages[0]?.file||fallback.home;
    const context=document.createElement('nav');
    context.className='reference-context';
    context.setAttribute('aria-label','Breadcrumb and nearby reference pages');
    context.dataset.layoutUi='';
    const trail=document.createElement('ol');
    trail.className='reference-crumbs';
    const item=(label,href)=>{
      const li=document.createElement('li');
      if(href){const a=document.createElement('a');a.href=href;a.textContent=label;li.append(a);}
      else{const span=document.createElement('span');span.textContent=label;span.setAttribute('aria-current','page');li.append(span);}
      return li;
    };
    trail.append(item('Home','index.html'));
    trail.append(item(categoryLabel,categoryHome!==current?categoryHome:null));
    if(categoryHome!==current)trail.append(item(pageInfo.label));
    context.append(trail);
    const nearby=document.createElement('div');
    nearby.className='reference-nearby';
    if(pageIndex>0){
      const link=document.createElement('a');link.href=groupPages[pageIndex-1].file;
      link.setAttribute('aria-label','Previous in '+categoryLabel+': '+groupPages[pageIndex-1].label);
      link.textContent='← '+groupPages[pageIndex-1].label;link.className='reference-neighbor';
      nearby.append(link);
    }
    if(pageIndex>=0 && pageIndex+1<groupPages.length){
      const link=document.createElement('a');link.href=groupPages[pageIndex+1].file;
      link.setAttribute('aria-label','Next in '+categoryLabel+': '+groupPages[pageIndex+1].label);
      link.textContent=groupPages[pageIndex+1].label+' →';link.className='reference-neighbor';
      nearby.append(link);
    }
    if(nearby.children.length)context.append(nearby);
    mainPage.prepend(context);
  }

  // Most core pages already have a comprehensive topic directory. A compact
  // collapsible outline is provided only to pages without that navigation.
  if(mainPage && !mainPage.querySelector('.topic-list,.jump-toolbar,nav.toc,.page-outline')){
    const headings=[...mainPage.querySelectorAll('h2[id]')].filter(h=>{
      if(!h.id||!h.textContent.trim())return false;
      return !h.closest('[hidden],[aria-hidden="true"],template,.mode-panel');
    });
    if(headings.length>=4 && headings.length<=40){
      const outline=document.createElement('details');
      outline.className='page-outline';
      outline.dataset.layoutUi='';
      const summary=document.createElement('summary');
      summary.textContent=`On this page · ${headings.length} sections`;
      const nav=document.createElement('nav');
      nav.setAttribute('aria-label','Sections on this page');
      const list=document.createElement('ol');
      for(const h of headings){
        const li=document.createElement('li');
        const link=document.createElement('a');
        link.href='#'+encodeURIComponent(h.id);
        link.textContent=h.textContent.trim().replace(/\s+/g,' ').slice(0,110);
        li.append(link);list.append(li);
      }
      nav.append(list);outline.append(summary,nav);
      // Keep the H1 and lede together; the outline appears after the intro.
      const intro=mainPage.querySelector(':scope > h1');
      const lede=intro?.nextElementSibling;
      const afterIntro=lede?.matches('p.lede,p.note')?lede:intro;
      if(afterIntro)afterIntro.after(outline);
      else mainPage.prepend(outline);
      const updateCurrent=()=>{
        const hash=location.hash;
        for(const a of nav.querySelectorAll('a')){
          if(a.getAttribute('href')===hash)a.setAttribute('aria-current','location');
          else a.removeAttribute('aria-current');
        }
      };
      window.addEventListener('hashchange',updateCurrent);
      // The site router navigates same-page anchors with history.pushState, which
      // fires no hashchange; refresh the highlight after it runs on an outline click.
      nav.addEventListener('click',()=>requestAnimationFrame(updateCurrent));
      updateCurrent();
    }
  }

  // Make only genuinely overflowing code blocks keyboard-scrollable.
  // Avoid adding hundreds of unnecessary tab stops to short examples.
  const codeBlocks=[...document.querySelectorAll('pre')];
  let pendingCodeCheck=false;
  const checkCodeOverflow=()=>{
    pendingCodeCheck=false;
    for(const pre of codeBlocks){
      const overflowing=pre.scrollWidth>pre.clientWidth+3
        && ['auto','scroll'].includes(getComputedStyle(pre).overflowX);
      pre.classList.toggle('scrollable-code',overflowing);
      if(overflowing){
        if(!pre.hasAttribute('tabindex')){pre.tabIndex=0;pre.dataset.codeFocusAdded='';}
        if(!pre.hasAttribute('role')){pre.setAttribute('role','group');pre.dataset.codeRoleAdded='';}
        if(!pre.hasAttribute('aria-label')){
          const description=pre.hasAttribute('data-recorded-fixture-output')
            ? 'Scrollable recorded fixture output'
            : pre.hasAttribute('data-reference-output')
              ? 'Scrollable illustrative output' : 'Scrollable code example';
          pre.setAttribute('aria-label',description);pre.dataset.codeLabelAdded='';
        }
      }else{
        if(pre.dataset.codeFocusAdded!==undefined){pre.removeAttribute('tabindex');delete pre.dataset.codeFocusAdded;}
        if(pre.dataset.codeLabelAdded!==undefined){pre.removeAttribute('aria-label');delete pre.dataset.codeLabelAdded;}
        if(pre.dataset.codeRoleAdded!==undefined){pre.removeAttribute('role');delete pre.dataset.codeRoleAdded;}
      }
    }
  };
  const requestCodeCheck=()=>{
    if(!pendingCodeCheck){pendingCodeCheck=true;requestAnimationFrame(checkCodeOverflow);}
  };
  requestCodeCheck();
  addEventListener('resize',requestCodeCheck,{passive:true});
  // Text size controls change overflow even when the viewport width stays fixed.
  document.querySelector('.display-controls')?.addEventListener('click',requestCodeCheck);
  if(document.fonts?.ready)document.fonts.ready.then(requestCodeCheck).catch(()=>{});
  // collapse.js reveals sections by toggling classes without firing an event, so
  // re-check overflow on class mutations: code shown later becomes scrollable too.
  if('MutationObserver' in window)
    new MutationObserver(requestCodeCheck).observe(document.body,{attributes:true,attributeFilter:['class'],subtree:true});

  // Chromium 151 stopped scrolling a focused overflow container on Arrow keys;
  // drive horizontal scrolling explicitly so keyboard users can read wide code.
  document.addEventListener('keydown',event=>{
    const pre=event.target instanceof HTMLElement?event.target.closest('pre.scrollable-code'):null;
    if(!pre||pre.scrollWidth<=pre.clientWidth+3)return;
    const step=Math.max(48,Math.round(pre.clientWidth*0.25));
    if(event.key==='ArrowRight')pre.scrollLeft+=step;
    else if(event.key==='ArrowLeft')pre.scrollLeft-=step;
    else if(event.key==='Home'&&!event.ctrlKey)pre.scrollLeft=0;
    else if(event.key==='End'&&!event.ctrlKey)pre.scrollLeft=pre.scrollWidth;
    else return;
    event.preventDefault();
  });

  const main=document.querySelector('main');
  if(main && !window.matchMedia('print').matches){
    const track=document.createElement('div');
    track.className='reading-progress';
    track.setAttribute('aria-hidden','true');
    const bar=document.createElement('div');
    bar.className='reading-progress-fill';
    track.append(bar);body.append(track);
    let queued=false;
    const update=()=>{
      queued=false;
      const top=main.getBoundingClientRect().top+scrollY;
      const scrollable=Math.max(1,main.offsetHeight-innerHeight);
      const position=Math.max(0,Math.min(1,(scrollY-top)/scrollable));
      bar.style.transform=`scaleX(${position})`;
      track.hidden=main.offsetHeight<=innerHeight+50;
    };
    const request=()=>{if(!queued){queued=true;requestAnimationFrame(update)}};
    addEventListener('scroll',request,{passive:true});
    addEventListener('resize',request,{passive:true});
    if('ResizeObserver' in window)new ResizeObserver(request).observe(main);
    request();
  }
})();
