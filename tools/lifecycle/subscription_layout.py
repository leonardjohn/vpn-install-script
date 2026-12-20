"""Conservative Nginx token-location discovery and scoped include planning."""
from dataclasses import dataclass
from pathlib import Path
import glob
import hashlib
import os
import re

PROFILES=('mihomo.yaml','shadowrocket.txt','v2rayng.txt')
LOCATION=re.compile(r'/([A-Za-z0-9_-]{16,128})/(mihomo\.yaml|shadowrocket\.txt|v2rayng\.txt)\Z')
DNS=re.compile(r'(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')
MARKER=re.compile(r'^# configuration file (/[^\r\n]+):\n',re.M)
USAGE='subscription-userinfo'
class Gate(ValueError):pass

def require(ok,message):
    if not ok:raise Gate(message)

def sha(x):return hashlib.sha256(x).hexdigest()

@dataclass
class Node:
    words:tuple
    source:str
    start:int
    end:int
    close:int|None
    children:list|None
    @property
    def name(self):return self.words[0]

def lex(text):
    i=0;n=len(text)
    while i<n:
        c=text[i]
        if c.isspace():i+=1;continue
        if c=='#':
            j=text.find('\n',i)
            i=n if j<0 else j+1;continue
        if c in '{};':
            yield c,i,i+1,True;i+=1;continue
        start=i;q=None
        while i<n:
            c=text[i]
            if c=='\\':
                require(i+1<n,'unterminated escape');i+=2;continue
            if q:
                if c==q:q=None
                i+=1;continue
            if c in ('"',"'"):q=c;i+=1;continue
            # Braced Nginx variable must not be mistaken for a block.
            if text.startswith('${',i):
                j=text.find('}',i+2)
                require(j>=0 and re.fullmatch(r'[A-Za-z0-9_]+',text[i+2:j]),'unsupported variable syntax')
                i=j+1;continue
            if c.isspace() or c in '{};':break
            i+=1
        require(not q and i>start,'unbalanced token')
        yield text[start:i],start,i,False

def literal(raw):
    if len(raw)>=2 and raw[0] in ('"',"'") and raw[-1]==raw[0]:raw=raw[1:-1]
    require(raw and not re.search(r'[\s\\\x00"\'\$]',raw),'nonliteral parameter')
    return raw

def parse(text,source):
    tokens=list(lex(text));i=0
    require(len(tokens)<=250000,'configuration token limit')
    def block(depth,closing=False):
        nonlocal i
        require(depth<=32,'configuration nesting limit')
        out=[]
        while i<len(tokens):
            w,st,en,p=tokens[i]
            if p and w=='}':
                require(closing,'unexpected closing brace');i+=1;return out,st,en
            require(not p,'expected directive')
            words=[];start=st
            while i<len(tokens) and not tokens[i][3]:
                words.append(tokens[i][0]);i+=1
            require(i<len(tokens),'unterminated directive')
            w,st,en,p=tokens[i];i+=1
            if w==';':out.append(Node(tuple(words),source,start,en,None,None))
            elif w=='{':
                children,close,end=block(depth+1,True)
                out.append(Node(tuple(words),source,start,end,close,children))
            else:raise Gate('unexpected block close')
        require(not closing,'unterminated block')
        return out,None,None
    return block(0)[0]

def split_dump(raw,reader):
    text=raw.decode('utf-8')
    markers=list(MARKER.finditer(text))
    require(markers and markers[0].start()==0 and len(markers)<=512,'unexpected nginx dump')
    files={}
    for i,m in enumerate(markers):
        name=m.group(1)
        require(name not in files and str(Path(name))==name,'duplicate or noncanonical config dump path')
        dumped=text[m.end():markers[i+1].start() if i+1<len(markers) else len(text)]
        actual=reader(name).decode('utf-8')
        require(actual.rstrip('\n')==dumped.rstrip('\n'),'nginx dump differs from file bytes')
        files[name]=actual
    return markers[0].group(1),files

def expanded(root,files,match=glob.glob):
    parsed={k:parse(v,k) for k,v in files.items()}
    used={root}
    # Relative include names are resolved against the main config directory.
    prefix=str(Path(root).parent)
    def expand(nodes,stack):
        out=[]
        for n in nodes:
            if n.name=='include':
                require(len(n.words)==2 and n.children is None,'invalid include')
                value=literal(n.words[1]);pat=value if value.startswith('/') else os.path.join(prefix,value)
                matches=sorted(match(pat))
                if not matches and not any(c in pat for c in '*?['):raise Gate('include not resolved')
                for x in matches:
                    name=str(Path(x))
                    require(name in parsed and name not in stack,'unverified or recursive include')
                    used.add(name);out.extend(expand(parsed[name],stack+(name,)))
            elif n.children is not None:
                out.append(Node(n.words,n.source,n.start,n.end,n.close,expand(n.children,stack)))
            else:out.append(n)
        return out
    result=expand(parsed[root],(root,))
    require(used==set(files),'unexpanded nginx dump file')
    return result

def headers(nodes):
    selected=[]
    for n in nodes:
        if n.name in ('add_header_inherit','add_trailer_inherit','more_set_headers','more_clear_headers','headers_more'):
            raise Gate('unsupported header inheritance or third-party header directive')
        if n.name=='add_header':
            require(n.children is None and len(n.words) in (3,4) and (len(n.words)==3 or n.words[3]=='always'),'unsupported add_header syntax')
            selected.append(n)
    return selected

def is_usage(n):return literal(n.words[1]).lower()==USAGE

def port_matches(n,port):
    if n.name!='listen' or len(n.words)<2:return False
    try:v=literal(n.words[1])
    except Gate:return False
    return (v==str(port) or v.endswith(':'+str(port))) and 'ssl' in n.words[2:]

def leaf_plan(root,files,port,include_path,match=glob.glob):
    tree=expanded(root,files,match)
    require(root.startswith('/etc/nginx/'),'unsupported nginx configuration root')
    require(re.fullmatch(r'/var/lib/vpn-deploy-traffic/subscription-publisher/usage-header\.conf',include_path),'invalid snippet path')
    candidates=[]
    for http in [x for x in tree if x.name=='http' and x.children is not None]:
        for srv in [x for x in http.children if x.name=='server' and x.children is not None]:
            for loc in [x for x in srv.children if x.name=='location' and x.children is not None]:
                if len(loc.words)!=3 or loc.words[1]!='=':continue
                try:path=literal(loc.words[2])
                except Gate:continue
                match_path=LOCATION.fullmatch(path)
                if match_path:candidates.append((http,srv,loc,match_path.group(1),match_path.group(2)))
    require(len(candidates)==3 and {x[4] for x in candidates}==set(PROFILES) and len({x[3] for x in candidates})==1,'expected three exact token-protected profiles')
    http,srv,loc,token,_=candidates[0]
    require(all(x[0] is http and x[1] is srv and x[2].source==loc.source for x in candidates),'profiles not in one TLS server/config file')
    require(any(port_matches(n,port) for n in srv.children),'subscription TLS listen port not verified')
    # Names must be explicitly configured, not inferred from certificate SANs
    # or obtained by sending credentials to an arbitrary DNS destination.
    names=[]
    for n in srv.children:
        if n.name=='server_name':
            for w in n.words[1:]:
                try:host=literal(w)
                except Gate:continue
                if DNS.fullmatch(host):names.append(host.lower())
    names=sorted(set(names))
    require(1<=len(names)<=8,'no bounded explicit subscription hostname')
    hh,sh=headers(http.children),headers(srv.children)
    require(not any(is_usage(n) for n in hh+sh),'usage header at broad configuration scope')
    inherited=sh or hh
    edits=[];copies=0;replaced=0
    for _,_,loc,_,name in candidates:
        require(loc.close is not None and loc.source.startswith('/etc/nginx/'),'unsafe location source')
        require(not any(n.children is not None for n in loc.children),'nested subscription location directives unsupported')
        require(not any(n.name in ('proxy_pass','fastcgi_pass','uwsgi_pass','scgi_pass','grpc_pass','return','rewrite','try_files','error_page','auth_request') for n in loc.children),'nonstatic subscription response')
        local=headers(loc.children)
        prior=[n for n in local if is_usage(n)]
        require(len(prior)<=1,'duplicate existing usage header')
        # Preserve direct headers. If the location had none, copy exactly
        # the parent's effective standard add_header directives; adding any
        # local add_header would otherwise suppress that inheritance.
        if local:
            copied=''
        else:
            copied=''.join('\n        '+files[n.source][n.start:n.end] for n in inherited)
            copies+=len(inherited)
        include='include '+include_path+';'
        if prior:
            n=prior[0]
            require(n.source==loc.source and loc.start<n.start<n.end<loc.end,'usage header in shared include')
            require(re.fullmatch(r'["\']?upload=[0-9]+;\s*download=[0-9]+;\s*total=[0-9]+(?:;\s*expire=[0-9]+)?["\']?',n.words[2]),'existing usage value not a static recognized format')
            require(len(n.words)==3,'existing always usage header requires review')
            edits.append((n.start,n.end,include));replaced+=1
        else:
            edits.append((loc.close,loc.close,copied+'\n        '+include+'\n    '))
    source=candidates[0][2].source
    raw=files[source]
    require(include_path not in raw,'existing publisher include')
    new=raw
    for start,end,value in sorted(edits,reverse=True):
        new=new[:start]+value+new[end:]
    require(new.count(include_path)==3,'include count mismatch')
    return {'source':source,'token':token,'hosts':names,'original':raw.encode(),'replacement':new.encode(),
            'inherited_headers_copied':copies,'existing_usage_headers_replaced':replaced}
