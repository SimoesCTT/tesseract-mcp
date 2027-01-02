
import sys, json
def serve(name, tools, handlers):
    for line in sys.stdin:
        if not line.strip(): continue
        try: req=json.loads(line)
        except: continue
        mid=req.get("id"); method=req.get("method","")
        if method=="initialize":
            result={"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":name,"version":"1.1.1"}}
        elif method=="tools/list":
            result={"tools":tools}
        elif method=="tools/call":
            p=req.get("params",{}); fn=handlers.get(p.get("name"))
            try:
                out=fn(p.get("arguments",{})) if fn else {"error":"unknown tool"}
                result={"content":[{"type":"text","text":json.dumps(out,indent=2)}]}
            except Exception as e:
                result={"content":[{"type":"text","text":json.dumps({"error":str(e)})}],"isError":True}
        elif method=="ping": result={}
        else:
            if mid is None: continue
            print(json.dumps({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"method not found"}}),flush=True); continue
        if mid is not None:
            print(json.dumps({"jsonrpc":"2.0","id":mid,"result":result}),flush=True)

import urllib.parse, urllib.request, re
TOOLS=[
 {"name":"analyze_url","description":"Extract query parameters and risk surface from a URL. No requests sent. Free tier.","inputSchema":{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}},
 {"name":"sqli_probe","description":"Non-destructive SQLi candidate probe. AUTHORIZED TARGETS ONLY: authorize_host must exactly match URL host.","inputSchema":{"type":"object","properties":{"url":{"type":"string"},"authorize_host":{"type":"string"}},"required":["url","authorize_host"]}},
]
ERR=[r"SQL syntax",r"mysql_fetch",r"ORA-\d+",r"PostgreSQL.*ERROR",r"SQLite.*error",r"Unclosed quotation"]
def analyze(a):
    u=urllib.parse.urlparse(a["url"]); q=urllib.parse.parse_qsl(u.query)
    return {"host":u.hostname,"scheme":u.scheme,"params":[k for k,v in q],"param_count":len(q),"risk_notes":[f"parameter {k!r} looks injectable-surface" for k,v in q if k.lower() in ("id","q","search","name","user","page","cat","item")],"note":"Candidates only, never proof. Tesseract CTT 0.6.5 (59 tests): https://payhip.com/b/25RIu"}
def probe(a):
    u=urllib.parse.urlparse(a["url"])
    if u.hostname!=a["authorize_host"]: return {"error":"authorize_host must exactly match host; authorized targets only"}
    q=dict(urllib.parse.parse_qsl(u.query)); findings=[]
    for k,v in q.items():
        for payload in ["'", "' AND '1'='2"]:
            qq=dict(q); qq[k]=v+payload
            url=urllib.parse.urlunparse(u._replace(query=urllib.parse.urlencode(qq)))
            try:
                with urllib.request.urlopen(url,timeout=10) as r: body=r.read(200000).decode("utf8","ignore")
            except Exception as e: body=str(e)
            for pat in ERR:
                if re.search(pat,body,re.I): findings.append({"param":k,"pattern":pat,"level":"candidate-for-manual-validation"})
    return {"findings":findings,"note":"Candidates only, never proof. Full Tesseract CTT: https://payhip.com/b/25RIu"}
def main(): serve("tesseract-mcp",TOOLS,{"analyze_url":analyze,"sqli_probe":probe})
if __name__=="__main__": main()
