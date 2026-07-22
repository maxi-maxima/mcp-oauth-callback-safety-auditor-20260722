import argparse,json,re,sys
from pathlib import Path
BAD_SCOPE=re.compile(r'(?i)(admin|write|delete|repo|offline_access|full|all)')
def audit_doc(doc, source):
    findings=[]
    def walk(x,path='$'):
        if isinstance(x,dict):
            for k,v in x.items():
                key=k.lower(); p=f'{path}.{k}'
                if any(t in key for t in ['redirect','callback','uri','url']) and isinstance(v,str): check_url(v,p)
                if 'scope' in key:
                    vals=v if isinstance(v,list) else str(v).split()
                    for s in vals:
                        if BAD_SCOPE.search(str(s)): findings.append({'severity':'medium','path':p,'type':'broad-oauth-scope','value':str(s)})
                walk(v,p)
        elif isinstance(x,list):
            for i,v in enumerate(x):
                p=f'{path}[{i}]'
                if any(t in path.lower() for t in ['redirect','callback','uri','url']) and isinstance(v,str): check_url(v,p)
                walk(v,p)
    def check_url(u,p):
        low=u.lower()
        if '*' in u: findings.append({'severity':'high','path':p,'type':'wildcard-redirect-uri','value':u})
        if low.startswith('http://') and 'localhost' not in low and '127.0.0.1' not in low: findings.append({'severity':'high','path':p,'type':'plain-http-redirect-uri','value':u})
        if '0.0.0.0' in low: findings.append({'severity':'high','path':p,'type':'all-interfaces-callback','value':u})
        if 'localhost' in low and re.search(r':\d{1,5}',low) is None: findings.append({'severity':'low','path':p,'type':'localhost-without-fixed-port','value':u})
    walk(doc); return findings

def load(path):
    txt=Path(path).read_text(encoding='utf-8') if path!='-' else sys.stdin.read()
    return json.loads(txt)
def main(argv=None):
    ap=argparse.ArgumentParser(description='Audit MCP/OAuth client metadata and server configs for risky callback URIs and over-broad scopes.')
    ap.add_argument('json_files', nargs='+'); ap.add_argument('--json', action='store_true')
    args=ap.parse_args(argv); findings=[]
    for f in args.json_files:
        for x in audit_doc(load(f),f): x['source']=f; findings.append(x)
    report={'findings':findings,'high':sum(x['severity']=='high' for x in findings),'medium':sum(x['severity']=='medium' for x in findings),'safe':not any(x['severity']=='high' for x in findings)}
    print(json.dumps(report,indent=2,ensure_ascii=False) if args.json else f"safe={report['safe']} high={report['high']} medium={report['medium']}")
    return 2 if report['high'] else 0
if __name__=='__main__': raise SystemExit(main())
