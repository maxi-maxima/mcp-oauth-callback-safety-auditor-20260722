import subprocess, sys, tempfile, pathlib, json
p=pathlib.Path(tempfile.mkdtemp())/'client.json'
p.write_text(json.dumps({'redirect_uris':['http://0.0.0.0/cb','https://*.example.com/cb'],'scope':'read repo offline_access'}),encoding='utf-8')
r=subprocess.run([sys.executable,'mcp_oauth_callback_safety_auditor.py','--json',str(p)],text=True,capture_output=True)
assert r.returncode==2
j=json.loads(r.stdout); assert j['high']>=2 and j['medium']>=2
print('ok mcp-oauth-callback-safety-auditor flagged risky OAuth settings')
