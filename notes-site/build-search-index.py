#!/usr/bin/env python3
"""Deterministic source index. Run after content edits; --check fails on drift.

Text and scope are derived from HTML, including inherited restrictions. UI,
scripts and hidden child techniques never become a parent section's snippet.
Dynamic checklist/recognition routes are sourced from their checked mirrors.
No browser, network, third-party Python package or old search text is required.
"""
from html.parser import HTMLParser
from pathlib import Path
import hashlib, json, re, sys

ROOT=Path(__file__).resolve().parent
VOID={'area','base','br','col','embed','hr','img','input','link','meta','param','source','track','wbr'}
SKIP={'script','style','button','nav','select','textarea'}
class Node:
    def __init__(self,tag='',attrs=None,parent=None,pos=0):
        self.tag=tag;self.attrs=dict(attrs or []);self.parent=parent;self.children=[];self.pos=pos;self.end=None
    def inherited(self,key):
        n=self
        while n:
            if key in n.attrs:return n.attrs[key]
            n=n.parent
        return ''
    def inside(self,tags):
        n=self
        while n:
            if n.tag in tags or 'data-layout-ui' in n.attrs:return True
            n=n.parent
        return False
    def label(self):
        return clean(' '.join(c.label() if isinstance(c,Node) else c for c in self.children if not isinstance(c,Node) or c.tag not in SKIP))
class Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True);self.root=Node();self.stack=[self.root];self.nodes=[];self.tokens=[];self.pos=0
    def handle_starttag(self,tag,attrs):
        self.pos+=1;n=Node(tag,attrs,self.stack[-1],self.pos);self.stack[-1].children.append(n);self.nodes.append(n)
        if tag not in VOID:self.stack.append(n)
    def handle_startendtag(self,tag,attrs):
        self.handle_starttag(tag,attrs)
        if tag not in VOID:self.handle_endtag(tag)
    def handle_endtag(self,tag):
        for i in range(len(self.stack)-1,0,-1):
            if self.stack[i].tag==tag:
                for node in self.stack[i:]:node.end=self.pos+1
                del self.stack[i:];break
    def handle_data(self,data):
        self.pos+=1;self.stack[-1].children.append(data);self.tokens.append((self.pos,self.stack[-1],data))
def clean(s):return re.sub(r'\s+',' ',s).strip()
def restriction(n):return n.inherited('data-exam-restriction')
def scope(n):return n.inherited('data-scope')
def content_status(n):return n.inherited('data-content-status')
def boundary(n,default):
    """Headings cannot consume text beyond the section/disclosure that owns them."""
    owner=n.parent
    while owner and owner.tag not in {'section','article','details','main'}:owner=owner.parent
    return owner.end or default if owner else default
def main_for(n):
    while n and n.tag!='main':n=n.parent
    return n
def build():
    config=json.loads((ROOT/'search-page-metadata.json').read_text())
    records=[];seen=set();digest=hashlib.sha256()
    scripts=[p for p in sorted(ROOT.glob('*.js')) if p.name not in {'search-index.js','search-fast-index.js','study-index.js'}]
    sources=[*sorted(ROOT.glob('*.html')),*scripts,ROOT/'search-page-metadata.json',Path(__file__)]
    for p in sources:digest.update(p.name.encode()+b'\0'+p.read_bytes()+b'\0')
    # Pages kept in the repo but never surfaced in search.
    SEARCH_EXCLUDE=set()
    for p in sorted(ROOT.glob('*.html')):
        if p.name in SEARCH_EXCLUDE:continue
        parser=Parser();parser.feed(p.read_text());nodes=parser.nodes
        main=next((n for n in nodes if n.tag=='main'),None)
        if not main:continue
        title=next((n.label() for n in nodes if n.tag=='h1' and main_for(n) is main),p.stem)
        group=config['groups'].get(p.name,'Reference')
        targets=[main]+[n for n in nodes if main_for(n) is main and n.attrs.get('id') and
            (n.tag in {'h1','h2','h3','h4','summary','article','section','details'} or restriction(n) or scope(n) or content_status(n))]
        headings=[n for n in nodes if main_for(n) is main and n.tag in {'h1','h2','h3','h4'}]
        spans={}
        for candidate in targets:
            stop=parser.pos+1
            if candidate.tag in {'h1','h2','h3','h4'}:
                stop=min(next((h.pos for h in headings if h.pos>candidate.pos and h.tag<=candidate.tag),stop),boundary(candidate,stop))
            elif candidate is not main:
                owner=candidate.parent if candidate.tag=='summary' and candidate.parent.tag=='details' else candidate
                stop=owner.end or stop
            spans[candidate]=(candidate.pos,stop)
        for n in targets:
            anchor=n.attrs.get('id','main-content');key=(p.name,anchor)
            if key in seen:continue
            seen.add(key);start=n.pos
            end=parser.pos+1
            if n.tag in {'h1','h2','h3','h4'}:
                end=next((h.pos for h in headings if h.pos>start and h.tag<=n.tag),end)
                end=min(end,boundary(n,parser.pos+1))
            elif n is not main:
                container=n.parent if n.tag=='summary' and n.parent.tag=='details' else n
                end=container.end or end
            r=restriction(n);sc=scope(n);status=content_status(n)
            # A parent result must not repeat separately indexed child topics.
            child_spans=[span for other,span in spans.items() if other is not n and start<span[0]<end and span[1]<=end]
            parts=[t for pos,parent,t in parser.tokens if start<=pos<end and main_for(parent) is main
                   and not parent.inside(SKIP) and restriction(parent)==r and scope(parent)==sc
                   and content_status(parent)==status
                   and not any(a<=pos<b for a,b in child_spans)]
            text=clean(' '.join(parts))
            label=n.label() if n.tag in {'h1','h2','h3','h4','summary'} else next((h.label() for h in headings if h.pos>=start and h.pos<end),title)
            if n.tag=='details':label=next((c.label() for c in n.children if isinstance(c,Node) and c.tag=='summary'),label)
            if n is main:label=title
            aliases=n.attrs.get('data-topic-aliases','')
            item=dict(file=p.name,anchor=anchor,page=title,group=group,title=label,section=label,text=text,aliases=aliases)
            if sc:item['scope']=sc
            if r:item['restriction']=r;item['policy']='oscp-tool-safety.html#matrix'
            if status:
                item['contentStatus']=status
                item['correction']=n.inherited('data-correction')
                item['currentRoute']=n.inherited('data-current-route')
            records.append(item)
    for source,target in [('checklist-static.html','cheatsheet.html'),('recognition-static.html','recognize.html')]:
        for rec in list(records):
            if rec['file']==source and rec['anchor']!='main-content' and not rec['anchor'].startswith('static-'):
                key=(target,rec['anchor'])
                if key not in seen:records.append({**rec,'file':target});seen.add(key)
    # Static mirrors remain navigable, but must not duplicate dynamic search routes.
    records=[rec for rec in records if not (rec['file'] in {'checklist-static.html','recognition-static.html'} and rec['anchor']!='main-content')]
    unique=[];content_seen=set()
    for rec in records:
        key=(rec['file'],rec['text'].casefold(),rec.get('scope',''),rec.get('restriction',''),rec.get('contentStatus',''))
        if key in content_seen:continue
        content_seen.add(key);unique.append(rec)
    records=unique
    meta=dict(schema=1,source_sha256=digest.hexdigest(),policy_reviewed='2026-10-10',record_count=len(records))
    dump=lambda v:json.dumps(v,ensure_ascii=False,separators=(',',':'))
    reference='/* Generated by build-search-index.py; edit source pages, never this array. */\nwindow.REFERENCE_SEARCH='+dump(records)+';\nwindow.REFERENCE_SEARCH_META='+dump(meta)+';\n'
    study='''/* Source-generated compatibility catalog; text is shared with the canonical index. */
(() => {
const data='''+dump(dict(pages=config['study_pages'],entries=[]))+''';
window.STUDY_BASE_INDEX_READY=Array.isArray(window.REFERENCE_SEARCH)&&window.REFERENCE_SEARCH.length>0;
window.STUDY_SEARCH_READY=window.STUDY_BASE_INDEX_READY;
const group=window.REFERENCE_SITE?.groups?.find(g=>g.id==='study');
if(group)group.pages.push(...data.pages.filter(p=>!group.pages.some(old=>old.file===p.file)));
})();
'''
    fast_records=[{**{k:rec[k] for k in ('file','anchor','page','group','title','section')},
                   'text':rec['text'][:125],
                   **{k:rec[k] for k in ('aliases','scope','restriction','contentStatus') if k in rec}}
                  for rec in records]
    fast='/* Generated light search preview; full text is loaded only when requested. */\nwindow.REFERENCE_FAST_SEARCH='+dump(fast_records)+';\n'
    return {'search-index.js':reference,'search-fast-index.js':fast,'study-index.js':study},meta
def ancestor(n,target):
    n=n.parent
    while n:
        if n is target:return True
        n=n.parent
    return False
def main():
    files,meta=build();stale=[]
    for name,value in files.items():
        p=ROOT/name
        if '--check' in sys.argv:
            if not p.exists() or p.read_text()!=value:stale.append(name)
        else:p.write_text(value)
    if stale:print('STALE source index: '+', '.join(stale)+'; run python3 build-search-index.py');return 1
    print(f"Source index {'checked' if '--check' in sys.argv else 'built'}: {meta['record_count']} records; {meta['source_sha256']}");return 0
if __name__=='__main__':sys.exit(main())
