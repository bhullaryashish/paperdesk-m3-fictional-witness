from __future__ import annotations
# M3-C fictional-only candidate. No market, project, model or credential data.
# NOTRUN: independently reviewed source pin and live gates are required.
import base64, datetime as dt, hashlib, io, json, os, re, ssl, sys, time
import urllib.request as U, urllib.error as UE, urllib.parse as P
import zipfile

REPO = "bhullaryashish/paperdesk-m3-fictional-witness"
RID = "1517128156"
OWNER = "309675385"
REF = "refs/heads/m3c-v2-4-fictional"
EPOCH = "fictional-m3c-v1"
FIXTURE = {"operation": "weighted-sum-v1", "values": [7,11,13,17]}
PROJECT_ID_SHA256 = "b50286254fbf65f5d8e62af5abf42188e5ef8000521ff747558155c333625b82"
PROJECT_NUMBER_SHA256 = "c0adc9bb6972a6d383b40cfeae3566f57fbb77a3db1e4ed269c9ca74b92c37fc"
LOG_VIEW_SHA256 = "e1676af832469a05b8719e7ced4224e40e6dc3a4bbdf5ee732ac0aeca8826bae"
MAX_HTTP = 36
MAX_CLOUD_WRITES = 2
MAX_BYTES = 64 * 1024
H64 = re.compile(r"[a-f0-9]{64}\Z")
H40 = re.compile(r"[a-f0-9]{40}\Z")
NUM = re.compile(r"[1-9][0-9]{0,19}\Z")
TS = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z\Z")

class Halt(Exception): pass
def check(x, why="VALIDATION_HOLD"):
    if not x: raise Halt(why)
def dig(b): return hashlib.sha256(b).hexdigest()
def enc(x): return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
def pairs(seq):
    d={}
    for k,v in seq:
        check(k not in d); d[k]=v
    return d
def parse(b):
    return json.loads(b, object_pairs_hook=pairs,
                      parse_float=lambda _: (_ for _ in ()).throw(Halt("FLOAT_HOLD")),
                      parse_constant=lambda _: (_ for _ in ()).throw(Halt("CONSTANT_HOLD")))
def canonical(b):
    x=parse(b); check(enc(x)==b, "NONCANONICAL_HOLD"); return x
def keys(x,k):
    check(type(x) is dict and set(x)==set(k.split()), "SCHEMA_HOLD")
def hx(v,p=H64):
    check(type(v) is str and p.fullmatch(v) is not None, "HEX_OR_ID_HOLD"); return v
def integer(v,lo,hi):
    check(type(v) is int and lo<=v<=hi, "INTEGER_HOLD"); return v
def ns(s):
    check(type(s) is str and TS.fullmatch(s), "TIME_HOLD")
    m=TS.fullmatch(s); sec=dt.datetime.strptime(m[1],"%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return int(sec.timestamp())*10**9+int((m[2] or "").ljust(9,"0"))
def now(): return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def window(start,end):
    a,b=ns(start),ns(end); n=time.time_ns()
    check(0<b-a<=900*10**9 and a<=n<=b, "WINDOW_HOLD"); return a,b
def env(n):
    v=os.environ.get(n); check(v is not None and 0<len(v)<=32768,"ENV_HOLD"); return v
def context(role):
    # No fallback to mutable job context or arbitrary branch.
    wf=f"{REPO}/.github/workflows/{role}.yml@{REF}"
    exp={"GITHUB_REPOSITORY":REPO,"GITHUB_REPOSITORY_ID":RID,"GITHUB_REPOSITORY_OWNER_ID":OWNER,
         "GITHUB_ACTOR_ID":OWNER,"GITHUB_REF":REF,"GITHUB_EVENT_NAME":"workflow_dispatch",
         "GITHUB_RUN_ATTEMPT":"1","GITHUB_WORKFLOW_REF":wf,"RUNNER_ENVIRONMENT":"github-hosted"}
    for k,v in exp.items(): check(env(k)==v,"GITHUB_CONTEXT_HOLD")
    check(env("GITHUB_TRIGGERING_ACTOR")==REPO.split("/")[0],"GITHUB_TRIGGER_HOLD")
    sha=hx(env("GITHUB_SHA"),H40)
    check(env("GITHUB_WORKFLOW_SHA")==sha,"WORKFLOW_SHA_HOLD")
    # Future owner-only final source-pin readback; absent or mismatched stops before any network.
    check(hx(env("M3_APPROVED_COMMIT"),H40)==sha,"REVIEWED_SHA_HOLD")
    check(H64.fullmatch(LOG_VIEW_SHA256),"LOG_VIEW_UNPINNED_HOLD")
    check(sys.version_info[:3]==(3,12,3),"PYTHON_PIN_HOLD")
    return {"source_sha":sha,"run_id":hx(env("GITHUB_RUN_ID"),NUM),"workflow_ref":wf}
def request():
    b=env("M3_REQUEST").encode("ascii"); check(len(b)<=4096,"REQUEST_SIZE_HOLD"); return canonical(b)

class NoRedirect(U.HTTPRedirectHandler):
    def redirect_request(self,*args,**kw): return None
class Net:
    def __init__(self,timeout_sec=12):
        check(timeout_sec in (6,12),"HTTP_TIMEOUT_PIN_HOLD")
        self.timeout_sec=timeout_sec
        self.calls=0; self.nbytes=0; self.writes=0
        self.opener=U.build_opener(U.ProxyHandler({}),U.HTTPSHandler(context=ssl.create_default_context()),NoRedirect())
    def call(self,method,url,body=None,token=None,headers=None,cap=131072,redirect=False):
        self.calls+=1; check(self.calls<=MAX_HTTP,"HTTP_BUDGET_HOLD")
        cap=min(cap,MAX_BYTES-self.nbytes);check(cap>0,"BYTE_BUDGET_HOLD")
        q=P.urlsplit(url); check(q.scheme=="https" and q.username is None and q.password is None and q.port in (None,443),"URL_HOLD")
        h={"Accept":"application/json","User-Agent":"fictional-m3c-v1"}
        if headers: h.update(headers)
        if token is not None: h["Authorization"]="Bearer "+token
        data=None if body is None else enc(body)
        if data is not None: h["Content-Type"]="application/json"
        try:
            with self.opener.open(U.Request(url,data=data,headers=h,method=method),timeout=self.timeout_sec) as r:
                b=r.read(cap+1); self.nbytes+=len(b); check(len(b)<=cap and self.nbytes<=MAX_BYTES,"BYTE_BUDGET_HOLD")
                return r.status,b,None
        except UE.HTTPError as e:
            try:
                status=e.code
                if status in (301,302,303,307,308):
                    check(redirect and status==302,"UNEXPECTED_REDIRECT_HOLD")
                    loc=e.headers.get("Location");check(isinstance(loc,str) and len(loc)<=8192,"ARCHIVE_LOCATION_HOLD")
                    return status,b"",loc
                # No error body, request URL, credential, or cloud metadata is ever logged.
                b=e.read(min(cap,16384)+1)
                self.nbytes+=len(b); check(self.nbytes<=MAX_BYTES,"BYTE_BUDGET_HOLD")
                return status,b,None
            finally: e.close()
        except (UE.URLError, TimeoutError, OSError):
            raise Halt("NETWORK_OR_ACK_UNKNOWN_HOLD")
    def js(self,method,url,body=None,token=None,expect=200):
        s,b,_=self.call(method,url,body,token); check(s==expect,"HTTP_STATUS_HOLD"); return parse(b)

def github_token(net,role,ctx,number):
    pool=f"pd-m3-{role}-v1"
    resource=f"//iam.googleapis.com/projects/{number}/locations/global/workloadIdentityPools/{pool}/providers/github-v1"
    aud="https:"+resource
    u=env("ACTIONS_ID_TOKEN_REQUEST_URL")
    up=P.urlsplit(u)
    check(up.scheme=="https" and up.hostname and up.hostname.endswith(".actions.githubusercontent.com")
          and not up.username and not up.password and up.port in (443,None),"OIDC_URL_HOLD")
    query=P.parse_qsl(up.query,keep_blank_values=True)
    check(all(k!="audience" for k,v in query),"OIDC_QUERY_HOLD")
    u=P.urlunsplit((up.scheme,up.netloc,up.path,P.urlencode(query+[("audience",aud)]),""))
    o=net.js("GET",u,token=env("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
    jwt=o.get("value"); check(isinstance(jwt,str) and 32<=len(jwt)<=16384,"OIDC_RESULT_HOLD")
    pieces=jwt.split("."); check(len(pieces)==3,"OIDC_FORMAT_HOLD")
    pay=parse(base64.urlsafe_b64decode(pieces[1]+"="*((-len(pieces[1]))%4)))
    # These checks are consistency only; Google STS must authenticate signature.
    claims={"iss":"https://token.actions.githubusercontent.com","aud":aud,
        "sub":f"repo:{REPO}:ref:{REF}","repository":REPO,"repository_id":RID,
        "repository_owner_id":OWNER,"actor_id":OWNER,"ref":REF,"event_name":"workflow_dispatch",
        "run_attempt":"1","runner_environment":"github-hosted","repository_visibility":"public",
        "workflow_ref":ctx["workflow_ref"],"workflow_sha":ctx["source_sha"],"sha":ctx["source_sha"],
        "run_id":ctx["run_id"]}
    for k,v in claims.items(): check(pay.get(k)==v,"OIDC_CLAIM_HOLD")
    check(type(pay.get("exp")) is int and type(pay.get("iat")) is int and
          pay["iat"]<=int(time.time())+30 <pay["exp"],"OIDC_TIME_HOLD")
    # Direct federated access, no service-account impersonation.
    req={"audience":resource,"grantType":"urn:ietf:params:oauth:grant-type:token-exchange",
         "requestedTokenType":"urn:ietf:params:oauth:token-type:access_token",
         "scope":"https://www.googleapis.com/auth/cloud-platform",
         "subjectTokenType":"urn:ietf:params:oauth:token-type:jwt","subjectToken":jwt}
    s=net.js("POST","https://sts.googleapis.com/v1/token",req)
    tok=s.get("access_token"); check(isinstance(tok,str) and 1<=len(tok)<=16384 and
         s.get("token_type")=="Bearer" and s.get("issued_token_type")=="urn:ietf:params:oauth:token-type:access_token"
         and type(s.get("expires_in")) is int and 0<s["expires_in"]<=3600,
         "STS_RESPONSE_HOLD")
    return tok

def routing(role):
    project=env("M3_PROJECT_ID"); number=env("M3_PROJECT_NUMBER")
    check(re.fullmatch(r"[a-z][a-z0-9-]{4,61}[a-z0-9]",project) and NUM.fullmatch(number),"ROUTING_HOLD")
    check(dig(project.encode())==PROJECT_ID_SHA256 and dig(number.encode())==PROJECT_NUMBER_SHA256,"PROJECT_PIN_HOLD")
    # Entire packet is held until exact owner-read log view is pinned and re-reviewed.
    check(H64.fullmatch(LOG_VIEW_SHA256),"LOG_VIEW_UNPINNED_HOLD")
    view=env("M3_LOG_VIEW")
    check(re.fullmatch(r"projects/"+re.escape(project)+r"/locations/[a-z0-9-]+/buckets/[A-Za-z0-9_-]+/views/[A-Za-z0-9_-]+",view)
          and dig(view.encode())==LOG_VIEW_SHA256,"LOG_VIEW_PIN_HOLD")
    return project,number,view

GENESIS={"epoch":EPOCH,"schema":"m3c-genesis-v1","slot":0}
GENESIS_SHA=dig(enc(GENESIS))
FIXTURE_SHA=dig(enc(FIXTURE))
def slotpath(slot): return f"epochs/{EPOCH}/slots/{slot:06d}"
def noncepath(nonce): return f"epochs/{EPOCH}/nonces/{hx(nonce)}"
def receipt_fields(kind,e):
    return {"kind":{"stringValue":kind},"envelope":{"stringValue":enc(e).decode()},"digest":{"stringValue":dig(enc(e))}}
def envelope(q,ctx):
    return {"schema":"m3c-admission-v1","epoch":EPOCH,"slot":q["slot"],"prior_slot":q["prior_slot"],
            "authority_case":q.get("authority_case",q.get("case")),
            "prior_digest":q["prior_digest"],"prior_update_time":q["prior_update_time"],
            "nonce":q["nonce"],"fixture_sha256":FIXTURE_SHA,
            "slot_path":slotpath(q["slot"]),"nonce_path":noncepath(q["nonce"]),
            "authority_run":ctx["run_id"],"authority_attempt":1,"repository_id":RID,"source_sha":ctx["source_sha"]}
def validate_envelope(e):
    keys(e,"schema epoch slot prior_slot authority_case prior_digest prior_update_time nonce fixture_sha256 slot_path nonce_path authority_run authority_attempt repository_id source_sha")
    check(e["authority_case"] in ("admit","concurrent","duplicate_nonce","stale_slot","unknown_ack","wrong_prior"),"AUTHORITY_CASE_HOLD")
    check(e["schema"]=="m3c-admission-v1" and e["epoch"]==EPOCH,"ENVELOPE_EPOCH_HOLD")
    s=integer(e["slot"],1,4); integer(e["prior_slot"],0,3); check(e["prior_slot"]+1==s,"ADJACENCY_HOLD")
    hx(e["prior_digest"]); ns(e["prior_update_time"]); hx(e["nonce"])
    check(e["fixture_sha256"]==FIXTURE_SHA and e["slot_path"]==slotpath(s) and
          e["nonce_path"]==noncepath(e["nonce"]) and e["authority_attempt"]==1 and e["repository_id"]==RID,"ENVELOPE_BIND_HOLD")
    hx(e["authority_run"],NUM); hx(e["source_sha"],H40)
def qcommon(q):
    check(q["epoch"]==EPOCH,"OLD_EPOCH_HOLD")
    integer(q["prior_slot"],0,3); integer(q["slot"],1,4);check(q["slot"]==q["prior_slot"]+1,"SKIP_SLOT_HOLD")
    hx(q["nonce"]); hx(q["prior_digest"]); ns(q["prior_update_time"])
    window(q["window_start"],q["window_end"])

def request_reason(role,op,run,challenge):
    check((role,op) in (("authority","commit"),("authority","reconcile"),("witness","batchget")),"REASON_SCOPE_HOLD")
    hx(run,NUM); hx(challenge)
    # Alphanumeric and spaces only: Google system parameter documents plain retention.
    return "M3C "+role+" "+op+" "+run+" "+challenge

class DB:
    def __init__(self,net,project,token):
        self.net=net; self.token=token
        self.db=f"projects/{project}/databases/(default)"
        self.base=self.db+"/documents/"
        self.url="https://firestore.googleapis.com/v1/"+self.db+"/documents"
    def batch(self,paths,reason=None,with_times=False):
        check(len(paths)==len(set(paths)) and 1<=len(paths)<=4,"READ_SCOPE_HOLD")
        names=[self.base+p for p in paths]
        headers=None if reason is None else {"X-Goog-Request-Reason":reason}
        s,b,_=self.net.call("POST",self.url+":batchGet",{"documents":names},self.token,headers=headers)
        check(s==200,"BATCH_GET_HOLD"); rows=parse(b);check(type(rows) is list and len(rows)==len(names),"BATCH_SHAPE_HOLD")
        out={}; readtimes={}
        for row in rows:
            check(type(row) is dict,"BATCH_ITEM_HOLD")
            if "found" in row:
                keys(row,"found readTime")
                d=row["found"]; keys(d,"name fields createTime updateTime")
                name=d["name"]; ns(d["createTime"]); ns(d["updateTime"])
                check(d["createTime"]==d["updateTime"] and ns(d["updateTime"])<=ns(row["readTime"]),"IMMUTABLE_TIME_HOLD")
                fields=d["fields"];keys(fields,"kind envelope digest")
                for v in fields.values(): keys(v,"stringValue");check(type(v["stringValue"]) is str)
                f={k:v["stringValue"] for k,v in fields.items()}
                check(f["kind"] in ("slot","nonce"),"DOC_KIND_HOLD")
                raw=f["envelope"].encode("ascii"); check(len(raw)<=4096 and dig(raw)==hx(f["digest"]),"DOC_DIGEST_HOLD")
                e=canonical(raw)
                if e==GENESIS:
                    check(f["kind"]=="slot" and name==self.base+slotpath(0),"GENESIS_HOLD")
                else:
                    validate_envelope(e)
                    check(name==self.base+e[f["kind"]+"_path"],"DOC_PATH_HOLD")
                data={"kind":f["kind"],"envelope":e,"digest":f["digest"],"update":d["updateTime"],"read":row["readTime"]}
            elif "missing" in row:
                keys(row,"missing readTime");name=row["missing"];data=None
            else: raise Halt("BATCH_RESULT_HOLD")
            ns(row["readTime"]);check(name in names and name not in out,"DUPLICATE_OR_FOREIGN_DOC_HOLD")
            out[name]=data;readtimes[name]=row["readTime"]
        check(set(out)==set(names),"BATCH_COMPLETE_HOLD")
        result={p:out[self.base+p] for p in paths}
        times={p:readtimes[self.base+p] for p in paths}
        return (result,times) if with_times else result
    def commit(self,e,reason):
        self.net.writes+=1;check(self.net.writes<=MAX_CLOUD_WRITES,"WRITE_BUDGET_HOLD")
        writes=[{"update":{"name":self.base+e[k+"_path"],"fields":receipt_fields(k,e)},
                 "currentDocument":{"exists":False}} for k in ("slot","nonce")]
        s,b,_=self.net.call("POST",self.url+":commit",{"writes":writes},self.token,headers={"X-Goog-Request-Reason":reason})
        if s==200:
            x=parse(b);keys(x,"writeResults commitTime"); ns(x["commitTime"])
            check(type(x["writeResults"]) is list and len(x["writeResults"])==2,"COMMIT_RESULTS_HOLD")
            for r in x["writeResults"]:
                keys(r,"updateTime");check(r["updateTime"]==x["commitTime"],"COMMIT_TIME_HOLD")
            return "ACK",x["commitTime"]
        err=parse(b).get("error",{}).get("status")
        if (s,err) in ((409,"ALREADY_EXISTS"),(400,"FAILED_PRECONDITION"),(412,"FAILED_PRECONDITION")):
            return "CONFLICT",None
        if s==403 and err=="PERMISSION_DENIED": return "DENIED",None
        raise Halt("COMMIT_UNKNOWN_HOLD")

def prior_ok(p,q):
    check(p is not None and p["kind"]=="slot" and p["digest"]==q["prior_digest"] and p["update"]==q["prior_update_time"],"PRIOR_OR_ROLLBACK_HOLD")
    check(p["envelope"]["slot"]==q["prior_slot"],"PRIOR_SLOT_HOLD")
    if q["prior_slot"]==0: check(p["envelope"]==GENESIS and p["digest"]==GENESIS_SHA,"GENESIS_HOLD")

def pair_ok(rows,e,commit_time):
    s,n=rows[e["slot_path"]],rows[e["nonce_path"]]
    check(s is not None and n is not None and s["kind"]=="slot" and n["kind"]=="nonce","ORPHAN_HOLD")
    for row in (s,n):
        check(row["envelope"]==e and row["digest"]==dig(enc(e)) and row["update"]==commit_time and ns(row["read"])>=ns(commit_time),"PAIR_ID_TIME_HOLD")
    return s,n

def deny_controls(net,ctx,q,role):
    keys(q,"case epoch nonce window_start window_end")
    check(q["case"]=="permission_denials" and q["epoch"]==EPOCH,"DENIAL_CASE_HOLD")
    hx(q["nonce"]);window(q["window_start"],q["window_end"])
    p,num,_=routing(role);tok=github_token(net,role,ctx,num);db=DB(net,p,tok)
    missing="epochs/"+EPOCH+"/denial-sentinels/"+q["nonce"]
    rows=db.batch([slotpath(0),missing]);g=rows[slotpath(0)]
    check(g is not None and g["envelope"]==GENESIS and rows[missing] is None,"DENIAL_FIXTURE_HOLD")
    # Every forbidden write has an impossible precondition against verified existing/missing
    # fictional sentinel. Thus even a misgrant cannot change state absent a competing admin
    # (exclusive owner session and no concurrent admin activity are external prerequisites).
    absent=db.base+missing
    writes=[("update_missing",[{"update":{"name":absent,"fields":receipt_fields("slot",GENESIS)},"currentDocument":{"exists":True}}]),
            ("delete_missing",[{"delete":absent,"currentDocument":{"exists":True}}])]
    if role=="witness":
        writes.append(("create_existing",[{"update":{"name":db.base+slotpath(0),"fields":receipt_fields("slot",GENESIS)},"currentDocument":{"exists":False}}]))
    outcomes=[]
    for name,w in writes:
        # Three distinct non-mutating-by-precondition attempts; role-specific bounded exception.
        status,b,_=net.call("POST",db.url+":commit",{"writes":w},tok)
        check(status==403 and parse(b).get("error",{}).get("status")=="PERMISSION_DENIED","FORBIDDEN_WRITE_NOT_DENIED_HOLD")
        outcomes.append(name)
    url=db.url+"/epochs/"+EPOCH+"/slots?pageSize=1"
    status,b,_=net.call("GET",url,token=tok)
    check(status==403 and parse(b).get("error",{}).get("status")=="PERMISSION_DENIED","LIST_NOT_DENIED_HOLD")
    outcomes.append("list_slots")
    after=db.batch([slotpath(0),missing]);check(after[missing] is None and after[slotpath(0)] is not None and
          after[slotpath(0)]["digest"]==g["digest"] and after[slotpath(0)]["update"]==g["update"],"DENIAL_STATE_HOLD")
    return {"schema":"m3c-denials-v1","status":"EXPECTED_API_DENIALS_OBSERVED","role":role,
            "source_sha":ctx["source_sha"],"run_id":ctx["run_id"],"attempt":1,"repository_id":RID,
            "nonce":q["nonce"],"checks":outcomes,"before_after_genesis_digest":g["digest"]}
def unknown_ack(db,e,ctx,q,paths):
    # One bounded independent named readback from the authority role, never a retry.
    # If the exact response is unavailable or malformed, ALL positions remain UNKNOWN.
    names=[{"path":p,"state":"UNKNOWN","digest":None,"kind":None,"update_time":None,"read_time":None} for p in paths]
    attempted=False
    try:
        window(q["window_start"],q["window_end"])
        attempted=True
        rows,times=db.batch(paths,reason=request_reason("authority","reconcile",ctx["run_id"],q["nonce"]),with_times=True)
        names=[{"path":p,"state":"ABSENT","digest":None,"kind":None,"update_time":None,"read_time":times[p]}
               if rows[p] is None else {"path":p,"state":"PRESENT","digest":rows[p]["digest"],"kind":rows[p]["kind"],
                                       "update_time":rows[p]["update"],"read_time":times[p]} for p in paths]
    except Exception:
        pass
    return {"schema":"m3c-unknown-ack-v2","status":"UNKNOWN_ACK_NON_RELEASE","case":q["case"],
            "repository_id":RID,"source_sha":ctx["source_sha"],"run_id":ctx["run_id"],"attempt":1,
            "epoch":EPOCH,"slot":q["slot"],"nonce":q["nonce"],"envelope_sha256":dig(enc(e)),
            "commit_attempt_budget_consumed":1,"server_ack":"UNKNOWN","reconciliation_attempted":attempted,
            "named_state":names,"release_allowed":False}

def authority(net,ctx,q):
    if q.get("case")=="permission_denials":return deny_controls(net,ctx,q,"authority")
    keys(q,"case epoch prior_slot slot prior_digest prior_update_time nonce window_start window_end")
    c=q["case"];check(c in ("admit","concurrent","duplicate_nonce","stale_slot","skip_slot","wrong_prior","old_epoch","unknown_ack"),"CASE_HOLD")
    qcommon(q)
    p,num,_=routing("authority"); db=DB(net,p,github_token(net,"authority",ctx,num))
    e=envelope(q,ctx); validate_envelope(e)
    paths=[slotpath(q["prior_slot"]),e["slot_path"],e["nonce_path"]]
    rows=db.batch(paths);prior_ok(rows[paths[0]],q)
    if c in ("skip_slot","wrong_prior","old_epoch"): raise Halt("NEGATIVE_CONTROL_UNEXPECTED_VALID_HOLD")
    slot,nonce=rows[paths[1]],rows[paths[2]]
    if c=="duplicate_nonce": check(slot is None and nonce is not None,"NEGATIVE_PRECONDITION_HOLD")
    elif c=="stale_slot": check(slot is not None and nonce is None,"NEGATIVE_PRECONDITION_HOLD")
    else: check(slot is None and nonce is None,"CONSUMED_OR_ORPHAN_HOLD")
    # One attempt only, including concurrent conflicts and ambiguous acknowledgement.
    window(q["window_start"],q["window_end"])
    try: outcome,ct=db.commit(e,request_reason("authority","commit",ctx["run_id"],q["nonce"]))
    except Exception:
        return unknown_ack(db,e,ctx,q,paths)
    after=db.batch(paths);prior_ok(after[paths[0]],q)
    if outcome=="ACK":
        check(c not in ("duplicate_nonce","stale_slot"),"UNSAFE_NEGATIVE_ACCEPT_HOLD")
        pair_ok(after,e,ct)
        # Test-only suppression of a known ACK is not proof of real transport failure:
        result="ACK_WITHHELD_TEST_HOLD" if c=="unknown_ack" else "PAIR_CREATED_NOT_RELEASED"
    elif outcome=="CONFLICT":
        check(after[paths[1]]==None or after[paths[1]]["envelope"]!=e,"CONFLICT_RESIDUE_HOLD")
        check(after[paths[2]]==None or after[paths[2]]["envelope"]!=e,"CONFLICT_RESIDUE_HOLD")
        if c=="duplicate_nonce":
            check(after[paths[1]] is None and after[paths[2]] is not None and after[paths[2]]["digest"]==nonce["digest"],"DUPLICATE_RESIDUE_HOLD")
        elif c=="stale_slot":
            check(after[paths[2]] is None and after[paths[1]] is not None and after[paths[1]]["digest"]==slot["digest"],"STALE_RESIDUE_HOLD")
        else: check(c=="concurrent" and after[paths[2]] is None,"UNEXPECTED_CONFLICT_HOLD")
        result="CONFLICT_REFUSED_NOT_RELEASED"
    else: raise Halt("AUTHORITY_DENIED_HOLD")
    return {"schema":"m3c-authority-result-v1","status":result,"case":c,"epoch":EPOCH,"slot":q["slot"],"nonce":q["nonce"],
            "source_sha":ctx["source_sha"],"run_id":ctx["run_id"],"attempt":1,"repository_id":RID,
            "envelope_sha256":dig(enc(e)),"prior_digest":q["prior_digest"],"fixture_sha256":FIXTURE_SHA,"commit_time":ct}

def principal(number,role):
    return f"principal://iam.googleapis.com/projects/{number}/locations/global/workloadIdentityPools/pd-m3-{role}-v1/subject/{RID}-{role}-v1"
def audit_matches(entries,db,number,e,expected_commit,paths,start,end,witness_run,observation_challenge,witness_first_read):
    # Provider audit schema may omit request/resource fields. Such omission is HOLD, not proof.
    def path_ok(raw,full):return raw in (full,"//firestore.googleapis.com/"+full)
    candidates={"authority":[],"witness":[]}
    reasons={"authority":request_reason("authority","commit",e["authority_run"],e["nonce"]),
             "witness":request_reason("witness","batchget",witness_run,observation_challenge)}
    for row in entries:
        p=row.get("protoPayload",{}); a=p.get("authenticationInfo",{})
        ts=row.get("timestamp"); ident=a.get("principalSubject")
        if p.get("serviceName")!="firestore.googleapis.com" or not isinstance(ts,str) or not (ns(start)<=ns(ts)<=ns(end)): continue
        status=p.get("status",{}).get("code",0)
        if status !=0: continue
        role="authority" if ident==principal(number,"authority") else "witness" if ident==principal(number,"witness") else None
        if role is None: continue
        attrs=p.get("requestMetadata",{}).get("requestAttributes",{})
        if attrs.get("reason")!=reasons[role]:continue
        reqtime=attrs.get("time")
        check(isinstance(reqtime,str) and ns(start)<=ns(reqtime)<=ns(end),"AUDIT_REQUEST_TIME_HOLD")
        method=p.get("methodName"); req=p.get("request",{})
        if role=="authority" and method=="google.firestore.v1.Firestore.Commit":
            writes=req.get("writes",[])
            if len(writes)!=2: continue
            actual=[w.get("update",{}).get("name") for w in writes]
            if not all(path_ok(x,db.base+path) for x,path in zip(actual,(e["slot_path"],e["nonce_path"]))):continue
            if not all(w.get("currentDocument")=={"exists":False} and
                       w.get("update",{}).get("fields")==receipt_fields(kind,e) for w,kind in zip(writes,("slot","nonce"))):continue
            ct=p.get("response",{}).get("commitTime")
            if ct!=expected_commit or ns(reqtime)>ns(expected_commit): continue
        elif role=="witness" and method=="google.firestore.v1.Firestore.BatchGetDocuments":
            actual=req.get("documents",[])
            if len(actual)!=len(paths) or set(actual)!=set(db.base+x for x in paths):continue
            if ns(ts)<ns(expected_commit) or not (ns(expected_commit)<=ns(reqtime)<=ns(witness_first_read)):continue
        else: continue
        insert_id=row.get("insertId");check(isinstance(insert_id,str) and 1<=len(insert_id)<=256,"AUDIT_ID_HOLD")
        # Exact insertId and logName retained in private owner/reviewer evidence; public
        # fictional artifact contains digest commitments, provider times and synthetic reason.
        log_name=row.get("logName");check(isinstance(log_name,str) and 1<=len(log_name)<=1024,"AUDIT_LOG_ID_HOLD")
        candidates[role].append({"role":role,"method":method,"timestamp":ts,"request_time":reqtime,
                                 "request_reason":reasons[role],"insert_id_sha256":dig(insert_id.encode()),
                                 "log_name_sha256":dig(log_name.encode()),"entry_sha256":dig(enc(row)),"status":0,
                                 "exact_request_match":True})
    check(all(len(x)==1 for x in candidates.values()),"AUDIT_EXACT_CORRELATION_HOLD")
    return [candidates[k][0] for k in ("authority","witness")]

def audit(net,db,number,view,token,e,commit,paths,start,end,witness_run,observation_challenge,witness_first_read):
    # Scope is provider log-view authority, not the filter. Page token always followed.
    f='protoPayload.serviceName="firestore.googleapis.com" AND timestamp>="'+start+'" AND timestamp<="'+end+'"'
    f+=' AND (protoPayload.authenticationInfo.principalSubject="'+principal(number,"authority")+'" OR protoPayload.authenticationInfo.principalSubject="'+principal(number,"witness")+'")'
    f+=' AND (protoPayload.methodName="google.firestore.v1.Firestore.Commit" OR protoPayload.methodName="google.firestore.v1.Firestore.BatchGetDocuments")'
    for attempt in range(3):
        tokenpage=None;seen=set();rows=[]
        for page in range(3):
            body={"resourceNames":[view],"filter":f,"orderBy":"timestamp asc","pageSize":20}
            if tokenpage is not None:body["pageToken"]=tokenpage
            d=net.js("POST","https://logging.googleapis.com/v2/entries:list",body,token)
            x=d.get("entries",[]);check(type(x) is list and len(rows)+len(x)<=60,"AUDIT_ENTRY_BUDGET_HOLD");rows.extend(x)
            tokenpage=d.get("nextPageToken")
            if not tokenpage:break
            check(type(tokenpage) is str and tokenpage not in seen,"AUDIT_PAGINATION_HOLD");seen.add(tokenpage)
        check(not tokenpage,"AUDIT_PAGES_INCOMPLETE_HOLD")
        try:return audit_matches(rows,db,number,e,commit,paths,start,end,witness_run,observation_challenge,witness_first_read)
        except Halt:
            if attempt==2:raise
            window(start,end);time.sleep(10)
    raise Halt("AUDIT_HOLD")

def witness_refusal(net,ctx,q):
    keys(q,"case epoch prior_slot slot prior_digest prior_update_time nonce window_start window_end observation_challenge authority_run authority_case expected_envelope_sha256 prior_slot_state slot_state nonce_state")
    check(q["case"] in ("duplicate_nonce","stale_slot","concurrent_conflict","orphan_check","unknown_ack_archive_missing"),
          "REFUSAL_CASE_HOLD")
    qcommon(q);hx(q["observation_challenge"]);check(q["observation_challenge"]!=q["nonce"],"CHALLENGE_REUSE_HOLD")
    hx(q["authority_run"],NUM);hx(q["expected_envelope_sha256"])
    for state in (q["prior_slot_state"],q["slot_state"],q["nonce_state"]):
        if state!="ABSENT":hx(state)
    p,num,view=routing("witness");tok=github_token(net,"witness",ctx,num);db=DB(net,p,tok)
    e=envelope(q,{"run_id":q["authority_run"],"source_sha":ctx["source_sha"]})
    validate_envelope(e);check(dig(enc(e))==q["expected_envelope_sha256"],"EXPECTED_ENVELOPE_HOLD")
    paths=[slotpath(q["prior_slot"]),e["slot_path"],e["nonce_path"]]
    rows=db.batch(paths);prior_ok(rows[paths[0]],q)
    observed=[rows[x]["digest"] if rows[x] is not None else "ABSENT" for x in paths]
    check(observed==[q["prior_slot_state"],q["slot_state"],q["nonce_state"]],"REFUSAL_STATE_MISMATCH_HOLD")
    if q["case"]=="duplicate_nonce":check(observed[1]=="ABSENT" and observed[2]!="ABSENT","DUPLICATE_STATE_HOLD")
    elif q["case"] in ("stale_slot","concurrent_conflict"):check(observed[1]!="ABSENT" and observed[2]=="ABSENT","CONFLICT_STATE_HOLD")
    elif q["case"]=="orphan_check":check((observed[1]=="ABSENT") != (observed[2]=="ABSENT"),"ORPHAN_STATE_HOLD")
    else:check(observed[1]==observed[2]==q["expected_envelope_sha256"],"ACK_PAIR_HOLD")
    # Exact readback confirms current named records only. This negative receipt cannot release
    # execution; independently reconcile authoritative provider audit and source refusal before credit.
    return {"schema":"m3c-refusal-readback-v1","status":"NEGATIVE_STATE_OBSERVED_NOT_RELEASED","case":q["case"],
            "source_sha":ctx["source_sha"],"run_id":ctx["run_id"],"attempt":1,"repository_id":RID,
            "epoch":EPOCH,"slot":q["slot"],"nonce":q["nonce"],"observation_challenge":q["observation_challenge"],
            "authority_run":q["authority_run"],"envelope_sha256":q["expected_envelope_sha256"],
            "prior_digest":observed[0],"slot_state":observed[1],"nonce_state":observed[2]}

def witness(net,ctx,q):
    if q.get("case")=="permission_denials":return deny_controls(net,ctx,q,"witness")
    if "case" in q:return witness_refusal(net,ctx,q)
    keys(q,"epoch prior_slot slot prior_digest prior_update_time nonce window_start window_end observation_challenge authority_run authority_case authority_receipt_sha256 expected_envelope_sha256 authority_commit_time")
    qcommon(q); check(q["authority_case"] in ("admit","concurrent"),"WITNESS_AUTHORITY_CASE_HOLD"); hx(q["observation_challenge"]);check(q["observation_challenge"]!=q["nonce"],"CHALLENGE_REUSE_HOLD")
    hx(q["authority_run"],NUM);hx(q["authority_receipt_sha256"]);hx(q["expected_envelope_sha256"]);ns(q["authority_commit_time"])
    check(ns(q["window_start"])<=ns(q["authority_commit_time"])<=ns(q["window_end"]),"COMMIT_WINDOW_HOLD")
    p,num,view=routing("witness");tok=github_token(net,"witness",ctx,num);db=DB(net,p,tok)
    e=envelope(q,{"run_id":q["authority_run"],"source_sha":ctx["source_sha"]})
    validate_envelope(e);check(dig(enc(e))==q["expected_envelope_sha256"],"EXPECTED_ENVELOPE_HOLD")
    paths=[slotpath(q["prior_slot"]),e["slot_path"],e["nonce_path"]]
    reason=request_reason("witness","batchget",ctx["run_id"],q["observation_challenge"])
    rows,times=db.batch(paths,reason=reason,with_times=True);prior_ok(rows[paths[0]],q);s,n=pair_ok(rows,e,q["authority_commit_time"])
    first_read=min(times.values(),key=ns)
    evidence=audit(net,db,num,view,tok,e,q["authority_commit_time"],paths,q["window_start"],q["window_end"],
                   ctx["run_id"],q["observation_challenge"],first_read)
    window(q["window_start"],q["window_end"])
    return {"schema":"m3c-witness-v2","status":"OBSERVED_PAIR_NOT_RELEASED","repository_id":RID,
            "source_sha":ctx["source_sha"],"run_id":ctx["run_id"],"attempt":1,"epoch":EPOCH,"prior_slot":q["prior_slot"],
            "slot":q["slot"],"nonce":q["nonce"],"prior_digest":q["prior_digest"],"prior_update_time":q["prior_update_time"],
            "fixture_sha256":FIXTURE_SHA,"authority_run":q["authority_run"],"authority_receipt_sha256":q["authority_receipt_sha256"],
            "envelope_sha256":dig(enc(e)),"authority_commit_time":q["authority_commit_time"],"authority_case":q["authority_case"],
            "observation_challenge":q["observation_challenge"],"first_read_time":first_read,
            "slot_read_time":s["read"],"nonce_read_time":n["read"],"audit":evidence}

def gh(net,path,token):
    check(path.startswith("/repos/"+REPO+"/"),"GITHUB_API_SCOPE_HOLD")
    return net.js("GET","https://api.github.com"+path,token=token)
def provider_receipt(net,ctx,token,role,run_id,expected_sha):
    check(role in ("authority","witness"),"ARTIFACT_ROLE_HOLD")
    hx(run_id,NUM);hx(expected_sha)
    base="/repos/"+REPO+"/"
    run=gh(net,base+"actions/runs/"+run_id,token)
    check(str(run.get("id"))==run_id and run.get("run_attempt")==1 and
          run.get("head_sha")==ctx["source_sha"] and run.get("event")=="workflow_dispatch" and
          run.get("status")=="completed" and run.get("conclusion")=="success" and
          run.get("path")==f".github/workflows/{role}.yml" and run.get("head_branch")=="m3c-v2-4-fictional" and
          str(run.get("actor",{}).get("id"))==OWNER and str(run.get("triggering_actor",{}).get("id"))==OWNER and
          str(run.get("repository",{}).get("id"))==RID,"PROVIDER_RUN_HOLD")
    # Retrieve exact provider artifact, never trust pasted receipt bytes.
    arts=gh(net,base+"actions/runs/"+run_id+"/artifacts?per_page=10",token)
    check(arts.get("total_count")==1 and type(arts.get("artifacts")) is list and len(arts["artifacts"])==1,"PROVIDER_ARTIFACT_COUNT_HOLD")
    a=arts["artifacts"][0]
    check(a.get("name")==f"m3c-{role}-receipt" and a.get("expired") is False and
          str(a.get("workflow_run",{}).get("id"))==run_id and
          type(a.get("size_in_bytes")) is int and 0<a["size_in_bytes"]<=131072,"PROVIDER_ARTIFACT_HOLD")
    aid=hx(str(a.get("id")),NUM)
    ad=a.get("digest");check(type(ad) is str and ad.startswith("sha256:") and H64.fullmatch(ad[7:]),"PROVIDER_ZIP_DIGEST_HOLD")
    status,_,loc=net.call("GET","https://api.github.com"+base+"actions/artifacts/"+aid+"/zip",token=token,redirect=True)
    check(status==302 and loc is not None,"ARCHIVE_REDIRECT_HOLD")
    u=P.urlsplit(loc)
    # Provider-supplied signed archive URL, never forward Authorization to redirect target.
    check(u.scheme=="https" and u.hostname and
          (u.hostname.endswith(".blob.core.windows.net") or u.hostname.endswith(".actions.githubusercontent.com"))
          and not u.username and not u.password and u.port in (None,443),"ARCHIVE_HOST_HOLD")
    status,z,_=net.call("GET",loc,cap=131072)
    check(status==200 and len(z)==a["size_in_bytes"] and dig(z)==ad[7:],"PROVIDER_ZIP_BIND_HOLD")
    with zipfile.ZipFile(io.BytesIO(z)) as f:
        items=f.infolist();check(len(items)==1 and items[0].filename==role+".json"
              and not items[0].is_dir() and not items[0].flag_bits&1 and
              0<items[0].file_size<=32768,"PROVIDER_ZIP_CONTENT_HOLD")
        rb=f.read(items[0])
    check(len(rb)<=32768 and dig(rb)==expected_sha,"PROVIDER_BYTE_BIND_HOLD")
    return canonical(rb)

def execute(net,ctx,q):
    keys(q,"epoch slot nonce observation_challenge witness_run witness_sha256 archive_sha256 envelope_sha256 window_start window_end")
    check(q["epoch"]==EPOCH,"EPOCH_HOLD");integer(q["slot"],1,4);hx(q["nonce"]);hx(q["observation_challenge"])
    hx(q["witness_run"],NUM);hx(q["witness_sha256"]);hx(q["archive_sha256"]);hx(q["envelope_sha256"])
    window(q["window_start"],q["window_end"])
    token=env("M3_GITHUB_TOKEN");base="/repos/"+REPO+"/"
    # Owner creates an immutable annotated tag exactly once, only after independent archive.
    # No contents:write here. Tag rules/owner custody are external admission prerequisites.
    tag="release-"+q["nonce"]
    payload={"schema":"m3c-release-v1","repository_id":RID,"source_sha":ctx["source_sha"],"epoch":EPOCH,
             "slot":q["slot"],"nonce":q["nonce"],"observation_challenge":q["observation_challenge"],
             "witness_run":q["witness_run"],"witness_sha256":q["witness_sha256"],"archive_sha256":q["archive_sha256"],
             "envelope_sha256":q["envelope_sha256"],"executor_run":ctx["run_id"],"executor_attempt":1,
             "window_start":q["window_start"],"window_end":q["window_end"]}
    # Required-owner-reviewer environment holds the job before a runner starts.
    # External owner must have created and independently verified the exact immutable tag
    # before approval. One query only; absent/late tag is HOLD, no poll or rerun.
    status,raw,_=net.call("GET","https://api.github.com"+base+"git/ref/tags/"+tag,token=token)
    check(status==200,"RELEASE_ABSENT_OR_WRONG_HOLD");ref=parse(raw)
    check(ref.get("ref")=="refs/tags/"+tag and ref.get("object",{}).get("type")=="tag","RELEASE_ABSENT_OR_WRONG_HOLD")
    objsha=hx(ref["object"]["sha"],H40)
    x=gh(net,base+"git/tags/"+objsha,token)
    check(x.get("sha")==objsha and x.get("tag")==tag and x.get("object",{}).get("type")=="commit"
          and x["object"].get("sha")==ctx["source_sha"] and x.get("message")==enc(payload).decode(),"RELEASE_BIND_HOLD")
    # The independent reviewer verified exact artifact bytes and signed provenance before release.
    # Owner-tag trust is separate from GitHub's tagger identity (tagger is spoofable).
    w=provider_receipt(net,ctx,token,"witness",q["witness_run"],q["witness_sha256"])
    keys(w,"schema status repository_id source_sha run_id attempt epoch prior_slot slot nonce prior_digest prior_update_time fixture_sha256 authority_run authority_receipt_sha256 envelope_sha256 authority_commit_time authority_case observation_challenge first_read_time slot_read_time nonce_read_time audit")
    expected={"schema":"m3c-witness-v2","status":"OBSERVED_PAIR_NOT_RELEASED","repository_id":RID,
              "source_sha":ctx["source_sha"],"run_id":q["witness_run"],"attempt":1,"epoch":EPOCH,
              "slot":q["slot"],"nonce":q["nonce"],"fixture_sha256":FIXTURE_SHA,"authority_case":"admit",
              "envelope_sha256":q["envelope_sha256"],"observation_challenge":q["observation_challenge"]}
    check(all(w.get(k)==v for k,v in expected.items()) and len(w["audit"])==2,"WITNESS_BIND_HOLD")
    # Green workflow status is not admission. Read and bind original authority artifact;
    # UNKNOWN_ACK_NON_RELEASE and ACK_WITHHELD_TEST_HOLD cannot pass this exact schema/status.
    ar=provider_receipt(net,ctx,token,"authority",w["authority_run"],w["authority_receipt_sha256"])
    keys(ar,"schema status case epoch slot nonce source_sha run_id attempt repository_id envelope_sha256 prior_digest fixture_sha256 commit_time")
    aexpected={"schema":"m3c-authority-result-v1","status":"PAIR_CREATED_NOT_RELEASED","case":"admit",
               "epoch":EPOCH,"slot":q["slot"],"nonce":q["nonce"],"source_sha":ctx["source_sha"],
               "run_id":w["authority_run"],"attempt":1,"repository_id":RID,"envelope_sha256":q["envelope_sha256"],
               "prior_digest":w["prior_digest"],"fixture_sha256":FIXTURE_SHA,"commit_time":w["authority_commit_time"]}
    check(ar==aexpected,"AUTHORITY_ARTIFACT_NON_RELEASE_HOLD")
    window(q["window_start"],q["window_end"])
    result=sum((i+1)*v for i,v in enumerate(FIXTURE["values"]))
    return {"schema":"m3c-execution-v2","status":"FICTIONAL_COMPUTATION_ONLY","source_sha":ctx["source_sha"],
            "repository_id":RID,"run_id":ctx["run_id"],"attempt":1,"epoch":EPOCH,"slot":q["slot"],"nonce":q["nonce"],
            "fixture_sha256":FIXTURE_SHA,"authority_receipt_sha256":w["authority_receipt_sha256"],
            "witness_sha256":q["witness_sha256"],"archive_sha256":q["archive_sha256"],
            "release_tag_object_sha":objsha,"answer":result}

def main():
    role=sys.argv[1] if len(sys.argv)==2 else ""
    check(role in ("authority","witness","execute"),"ROLE_HOLD")
    c=context(role);q=request();net=Net(6 if role=="execute" else 12)
    out={"authority":authority,"witness":witness,"execute":execute}[role](net,c,q)
    b=enc(out);check(len(b)<=32768,"RECEIPT_SIZE_HOLD")
    with open(role+".json","xb") as f:f.write(b)
    print("FICTIONAL_RECEIPT_READY",role,dig(b))
if __name__=="__main__":
    try:main()
    except Halt as e:
        # Only literal internal reason codes; never exception repr/traceback or server payload.
        code=str(e); print(code if re.fullmatch(r"[A-Z_]{1,80}",code) else "HOLD",file=sys.stderr);sys.exit(1)
    except Exception:
        print("UNCLASSIFIED_HOLD",file=sys.stderr);sys.exit(1)
