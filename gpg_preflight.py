# M3-C target-run GnuPG preflight, REVIEW ONLY / NOTRUN.
# No integration with V2.5, no project credential/API or cloud token exchange.
# Existing pinned GitHub attestation action alone requires its own id-token.
import hashlib, json, os, pathlib, re, selectors, signal, stat, subprocess, sys, tempfile, time

REPO="bhullaryashish/paperdesk-m3-fictional-witness"
RID="1517128156"
OWNER="309675385"
REF="refs/heads/m3c-gpg-preflight-aead-fictional"
WORKFLOW=".github/workflows/authority.yml"
GPG="/usr/bin/gpg"
# Published inventory candidate, not actual selected runner qualification.
GPG_VERSION_LINE="gpg (GnuPG) 2.4.4"
RUNNER_IMAGE_VERSION="20261129.29.1"
GPG_PACKAGE_VERSION="2.4.4-2ubuntu17.6"
RECIPIENT_PUBLIC_KEY_PATH="gpg-preflight-recipient.asc"
RECIPIENT_PUBLIC_KEY_SHA256="356cda3ced0b0fbfab4855c9828503eee551667782f271bd7571378999a5acb2"
RECIPIENT_PRIMARY_FPR="2E1865EF4B1CFE082C139AD79CF711E16BCBFA1F"
RECIPIENT_ENCRYPTION_SUBKEY_FPR="ACE460B9CC6ECF11350686020226611FC381F3F6"
H64=re.compile(r"[a-f0-9]{64}\Z")
H40=re.compile(r"[A-F0-9]{40}\Z")
ID=re.compile(r"[1-9][0-9]{0,19}\Z")
MAX_OUTPUT=65536
MAX_CIPHERTEXT=16384
MAX_INPUT=16384

class Halt(Exception):pass
def check(v,code):
    if not v:raise Halt(code)
def dig(b):return hashlib.sha256(b).hexdigest()
def enc(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def env(n):
    v=os.environ.get(n);check(type(v) is str and 0<len(v)<=32768,"PREFLIGHT_ENV_HOLD");return v
def unique_pairs(items):
    d={}
    for k,v in items:
        check(k not in d,"PREFLIGHT_REQUEST_DUPLICATE_HOLD");d[k]=v
    return d
def request():
    raw=env("M3_GPG_PREFLIGHT_REQUEST").encode("ascii")
    check(len(raw)<=1024,"PREFLIGHT_REQUEST_SIZE_HOLD")
    q=json.loads(raw,object_pairs_hook=unique_pairs)
    check(type(q) is dict and set(q)=={"schema","case","role","challenge"} and enc(q)==raw,"PREFLIGHT_REQUEST_SHAPE_HOLD")
    check(q["schema"]=="m3c-gpg-preflight-request-v1" and q["case"]=="fictional-original" and q["role"]=="preflight" and type(q["challenge"]) is str and H64.fullmatch(q["challenge"]),"PREFLIGHT_REQUEST_SCOPE_HOLD")
    return q

def context():
    expected={"GITHUB_REPOSITORY":REPO,"GITHUB_REPOSITORY_ID":RID,"GITHUB_REPOSITORY_OWNER_ID":OWNER,"GITHUB_ACTOR_ID":OWNER,"GITHUB_TRIGGERING_ACTOR":REPO.split("/")[0],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":REF,"GITHUB_RUN_ATTEMPT":"1","GITHUB_WORKFLOW_REF":REPO+"/"+WORKFLOW+"@"+REF,"GITHUB_JOB":"gpg-preflight","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux","RUNNER_ARCH":"X64","ImageOS":"ubuntu24"}
    for k,v in expected.items():check(env(k)==v,"PREFLIGHT_CONTEXT_HOLD")
    sha=env("GITHUB_SHA")
    check(re.fullmatch(r"[a-f0-9]{40}",sha) and sha not in ("6fdf46de6e98097388804f85181e42357f888972","559af557124de9f60d73dcc39e28f85f42acfa6d") and env("GITHUB_WORKFLOW_SHA")==sha and env("M3_GPG_PREFLIGHT_APPROVED_COMMIT")==sha,"PREFLIGHT_SOURCE_HOLD")
    run=env("GITHUB_RUN_ID");check(ID.fullmatch(run),"PREFLIGHT_RUN_HOLD")
    check(type(RUNNER_IMAGE_VERSION) is str and env("ImageVersion")==RUNNER_IMAGE_VERSION,"PREFLIGHT_RUNNER_PIN_UNBOUND_HOLD")
    return {"source_sha":sha,"run_id":run}

def measured_gpg():
    p=pathlib.Path(GPG)
    check(str(p.resolve(strict=True))==GPG,"PREFLIGHT_GPG_PATH_HOLD")
    for a in (p,*p.parents):
        st=a.lstat();check(not stat.S_ISLNK(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,"PREFLIGHT_GPG_ANCESTOR_HOLD")
    st=p.stat();check(stat.S_ISREG(st.st_mode) and 0<st.st_size<=64*1024*1024,"PREFLIGHT_GPG_FILE_HOLD")
    with p.open("rb") as f:
        h=hashlib.sha256()
        while True:
            b=f.read(65536)
            if not b:break
            h.update(b)
    # Measurement on the approved pinned image; not a preexisting binary qualification.
    return h.hexdigest()

def verified_package(deadline):
    # Published inventory pins gnupg2; require gpg binary package version
    # agreement too. Query existing root-managed metadata only; no install.
    path="/usr/bin/dpkg-query";p=pathlib.Path(path)
    check(str(p.resolve(strict=True))==path,"PREFLIGHT_PACKAGE_QUERY_PATH_HOLD")
    for a in (p,*p.parents):
        st=a.lstat();check(not stat.S_ISLNK(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,"PREFLIGHT_PACKAGE_QUERY_ANCESTOR_HOLD")
    check(stat.S_ISREG(p.stat().st_mode) and time.monotonic()+3<=deadline,"PREFLIGHT_PACKAGE_TIME_HOLD")
    # Two exact named packages and fixed format. No arbitrary data or network.
    result=subprocess.run([path,"-W","-f=${Package}\t${Version}\n","gnupg2","gpg"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3,check=False,env={"PATH":"/usr/bin:/bin","LC_ALL":"C","LANG":"C"})
    wanted=[("gnupg2\t"+GPG_PACKAGE_VERSION).replace("\t","	").encode("ascii"),("gpg\t"+GPG_PACKAGE_VERSION).replace("\t","	").encode("ascii")]
    check(result.returncode==0 and not result.stderr and len(result.stdout)<=256 and sorted(result.stdout.splitlines())==sorted(wanted),"PREFLIGHT_PACKAGE_VERSION_HOLD")
    check(time.monotonic()<deadline,"PREFLIGHT_PACKAGE_TIME_HOLD")


def public_key():
    check(type(RECIPIENT_PUBLIC_KEY_SHA256) is str and H64.fullmatch(RECIPIENT_PUBLIC_KEY_SHA256) and type(RECIPIENT_PRIMARY_FPR) is str and H40.fullmatch(RECIPIENT_PRIMARY_FPR) and type(RECIPIENT_ENCRYPTION_SUBKEY_FPR) is str and H40.fullmatch(RECIPIENT_ENCRYPTION_SUBKEY_FPR) and RECIPIENT_PRIMARY_FPR!=RECIPIENT_ENCRYPTION_SUBKEY_FPR,"PREFLIGHT_RECIPIENT_PIN_UNBOUND_HOLD")
    p=pathlib.Path(RECIPIENT_PUBLIC_KEY_PATH)
    check(p.is_file() and not p.is_symlink(),"PREFLIGHT_PUBLIC_KEY_FILE_HOLD")
    with p.open("rb") as f:b=f.read(MAX_INPUT+1)
    check(0<len(b)<=MAX_INPUT and dig(b)==RECIPIENT_PUBLIC_KEY_SHA256 and b.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n") and b.endswith(b"-----END PGP PUBLIC KEY BLOCK-----\n") and b"PRIVATE KEY" not in b,"PREFLIGHT_PUBLIC_KEY_HOLD")
    return b

def bounded_gpg(args,inp,home,deadline,budget,stdout_cap=16384):
    # POSIX hosted runner only. Separate status pipe; no diagnostics printed.
    # Every stream capped and all child output shares the 64KiB ceiling.
    check(type(inp) is bytes and len(inp)<=MAX_INPUT and 0<stdout_cap<=MAX_OUTPUT,"PREFLIGHT_PIPE_INPUT_HOLD")
    check(time.monotonic()+6<=deadline,"PREFLIGHT_TIME_HOLD")
    end=min(deadline,time.monotonic()+6)
    sr,sw=os.pipe();p=None;sel=selectors.DefaultSelector()
    data={"out":bytearray(),"err":bytearray(),"status":bytearray()};caps={"out":stdout_cap,"err":16384,"status":8192}
    pos=0
    try:
        cmd=[GPG,"--no-options","--homedir",home,"--no-autostart","--batch","--no-tty","--status-fd",str(sw)]+args
        p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(sw,),close_fds=True,start_new_session=True,env={"PATH":"/usr/bin:/bin","HOME":home,"GNUPGHOME":home,"LC_ALL":"C","LANG":"C"})
        os.close(sw);sw=-1
        for stream,label in ((p.stdout,"out"),(p.stderr,"err"),(sr,"status")):
            fd=stream if type(stream) is int else stream.fileno()
            os.set_blocking(fd,False);sel.register(fd,selectors.EVENT_READ,label)
        if inp:
            fd=p.stdin.fileno();os.set_blocking(fd,False);sel.register(fd,selectors.EVENT_WRITE,"in")
        else:p.stdin.close()
        while sel.get_map():
            left=end-time.monotonic();check(left>0,"PREFLIGHT_SUBPROCESS_TIMEOUT_HOLD")
            for key,mask in sel.select(min(left,0.1)):
                fd=key.fd;label=key.data
                if label=="in":
                    try:n=os.write(fd,inp[pos:pos+4096])
                    except BlockingIOError:continue
                    pos+=n
                    if pos==len(inp):sel.unregister(fd);p.stdin.close()
                else:
                    cap=min(caps[label]-len(data[label]),MAX_OUTPUT-budget[0])
                    check(cap>=0,"PREFLIGHT_OUTPUT_CAP_HOLD")
                    try:chunk=os.read(fd,min(4096,cap+1))
                    except BlockingIOError:continue
                    if not chunk:sel.unregister(fd);continue
                    budget[0]+=len(chunk);data[label].extend(chunk)
                    check(len(data[label])<=caps[label] and budget[0]<=MAX_OUTPUT,"PREFLIGHT_OUTPUT_CAP_HOLD")
        left=end-time.monotonic();check(left>0,"PREFLIGHT_SUBPROCESS_TIMEOUT_HOLD")
        rc=p.wait(timeout=left);check(rc==0 and pos==len(inp),"PREFLIGHT_GPG_EXIT_HOLD")
        return bytes(data["out"]),bytes(data["status"])
    finally:
        sel.close()
        if sw>=0:os.close(sw)
        os.close(sr)
        if p is not None:
            if p.poll() is None:
                try:os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                p.wait(timeout=1)
            for f in (p.stdin,p.stdout,p.stderr):
                if f is not None:f.close()

def key_listing(raw):
    # Exact one primary and one encryption subkey. Unexpected records or ADSK
    # capability remain HOLD; selected runtime colon shape must be qualified.
    rows=[line.split(":") for line in raw.decode("utf-8","strict").splitlines()]
    check(rows and all(row[0] in ("tru","pub","uid","sub","fpr","grp") for row in rows),"PREFLIGHT_KEY_RECORD_HOLD")
    pubs=[j for j,r in enumerate(rows) if r[0]=="pub"];subs=[j for j,r in enumerate(rows) if r[0]=="sub"]
    check(len(pubs)==len(subs)==1 and pubs[0]<subs[0],"PREFLIGHT_KEY_COUNT_HOLD")
    for j,fpr,usage in ((pubs[0],RECIPIENT_PRIMARY_FPR,"primary"),(subs[0],RECIPIENT_ENCRYPTION_SUBKEY_FPR,"encryption")):
        r=rows[j];check(len(r)>11 and j+1<len(rows) and rows[j+1][0]=="fpr" and len(rows[j+1])>9 and rows[j+1][9]==fpr,"PREFLIGHT_KEY_FPR_HOLD")
        check(r[1] not in ("r","e","d","i") and r[5].isdigit() and 0<int(r[5])<=int(time.time()),"PREFLIGHT_KEY_VALIDITY_HOLD")
        check(r[6]=="" or (r[6].isdigit() and int(r[6])>int(time.time())),"PREFLIGHT_KEY_EXPIRY_HOLD")
        caps=r[11];check(caps and set(caps)<=set("sceSCE") and ("e" not in caps if usage=="primary" else caps=="e"),"PREFLIGHT_KEY_USAGE_HOLD")
    check(len([r for r in rows if r[0]=="fpr"])==2,"PREFLIGHT_KEY_FPR_COUNT_HOLD")

# Strict complete outer packet framing; bounded to the existing ciphertext cap.
# Support only definite lengths and bounded new-format partial lengths on tag20.
# No indeterminate old-format lengths, truncated bodies, extra or trailing packets.
def outer_profile(cipher, keyid):
    check(type(cipher) is bytes and 0<len(cipher)<=MAX_CIPHERTEXT,"PREFLIGHT_OUTER_PACKET_HOLD")
    def length(i):
        check(i<len(cipher),"PREFLIGHT_OUTER_PACKET_HOLD")
        v=cipher[i];i+=1
        if v<192:return v,i,False
        if v<224:
            check(i<len(cipher),"PREFLIGHT_OUTER_PACKET_HOLD")
            return ((v-192)<<8)+cipher[i]+192,i+1,False
        if v==255:
            check(i+4<=len(cipher),"PREFLIGHT_OUTER_PACKET_HOLD")
            return int.from_bytes(cipher[i:i+4],"big"),i+4,False
        return 1<<(v&31),i,True
    def packet(i,wanted):
        check(i<len(cipher),"PREFLIGHT_OUTER_PACKET_HOLD")
        h=cipher[i];i+=1
        check(h&128,"PREFLIGHT_OUTER_PACKET_HOLD")
        if h&64:
            tag=h&63;n,i,partial=length(i)
        else:
            tag=(h>>2)&15;kind=h&3
            check(kind!=3,"PREFLIGHT_OUTER_PACKET_HOLD")
            k=1<<kind
            check(i+k<=len(cipher),"PREFLIGHT_OUTER_PACKET_HOLD")
            n=int.from_bytes(cipher[i:i+k],"big");i+=k;partial=False
        check(tag==wanted and (not partial or (tag==20 and n>=512)),"PREFLIGHT_OUTER_PACKET_HOLD")
        body=bytearray();chunks=0
        while True:
            chunks+=1
            check(chunks<=32 and n<=MAX_CIPHERTEXT-len(body) and i+n<=len(cipher),"PREFLIGHT_OUTER_PACKET_HOLD")
            body.extend(cipher[i:i+n]);i+=n
            if not partial:break
            n,i,partial=length(i)
        return bytes(body),i
    recipient,j=packet(0,1)
    check(len(recipient)>10 and recipient[0]==3 and recipient[1:9]==bytes.fromhex(keyid) and recipient[9]==18,"PREFLIGHT_RECIPIENT_PACKET_HOLD")
    encrypted,j=packet(j,20)
    # LibrePGP tag20 v1, AES256 (9), OCB (2), bounded chunk exponent;
    # at least header, 15-byte OCB nonce, nonempty data and final tags.
    check(j==len(cipher) and len(encrypted)>51 and encrypted[:3]==b"\x01\x09\x02" and encrypted[3]<=16,"PREFLIGHT_AEAD_PACKET_HOLD")

def encrypt_original(ctx,q,key,home,deadline):
    budget=[0]
    version,_=bounded_gpg(["--version"],b"",home,deadline,budget)
    check(version.decode("ascii","strict").splitlines()[0]==GPG_VERSION_LINE,"PREFLIGHT_GPG_VERSION_HOLD")
    common=["--no-auto-key-retrieve","--auto-key-locate","local","--no-encrypt-to","--no-groups"]
    shown,_=bounded_gpg(common+["--with-colons","--with-fingerprint","--with-subkey-fingerprint","--import-options","show-only","--dry-run","--import"],key,home,deadline,budget)
    key_listing(shown)
    bounded_gpg(common+["--import"],key,home,deadline,budget,1024)
    listed,_=bounded_gpg(common+["--with-colons","--with-fingerprint","--with-subkey-fingerprint","--list-keys"],b"",home,deadline,budget)
    key_listing(listed)
    secrets,_=bounded_gpg(common+["--with-colons","--list-secret-keys"],b"",home,deadline,budget)
    check(all(line.split(b":",1)[0] in (b"",b"tru") for line in secrets.splitlines()),"PREFLIGHT_SECRET_KEY_PRESENT_OR_UNKNOWN_HOLD")
    # Fixed binary fictional original, never an artifact/file/log/digest field.
    original=b"M3C-GPG-PREFLIGHT-V1\x00"+bytes.fromhex(q["challenge"])+b"\x00\xff\x0a\x0d"
    cipher,status=bounded_gpg(common+["--trust-model","always","--no-armor","--no-textmode","--cipher-algo","AES256","--compress-algo","none","--recipient",RECIPIENT_ENCRYPTION_SUBKEY_FPR+"!","--output","-","--encrypt"],original,home,deadline,budget,MAX_CIPHERTEXT)
    check(0<len(cipher)<=MAX_CIPHERTEXT,"PREFLIGHT_CIPHERTEXT_SIZE_HOLD")
    events=status.decode("ascii","strict").splitlines()
    check(events.count("[GNUPG:] BEGIN_ENCRYPTION 0 9 2")==1 and events.count("[GNUPG:] END_ENCRYPTION")==1 and events.index("[GNUPG:] BEGIN_ENCRYPTION 0 9 2")<events.index("[GNUPG:] END_ENCRYPTION"),"PREFLIGHT_ENCRYPTION_PROFILE_HOLD")
    for e in events:
        check(e in ("[GNUPG:] BEGIN_ENCRYPTION 0 9 2","[GNUPG:] END_ENCRYPTION") or re.fullmatch(r"\[GNUPG:\] KEY_CONSIDERED "+RECIPIENT_PRIMARY_FPR+r" [0-9]+",e),"PREFLIGHT_ENCRYPTION_STATUS_HOLD")
    outer_profile(cipher,RECIPIENT_ENCRYPTION_SUBKEY_FPR[-16:])
    packets,_=bounded_gpg(common+["--list-only","--list-packets"],cipher,home,deadline,budget)
    lines=packets.decode("utf-8","strict").splitlines()
    recipients=[x for x in lines if x.startswith(":pubkey enc packet:")]
    check(len(recipients)==1 and re.search(r" keyid "+RECIPIENT_ENCRYPTION_SUBKEY_FPR[-16:]+r"(?: |$)",recipients[0]) and not any(x.startswith(":symkey enc packet:") for x in lines),"PREFLIGHT_RECIPIENT_PACKET_HOLD")
    # Packet key ID is not full identity; receiver must independently bind both
    # complete DECRYPTION_KEY fingerprints and actual integrity status.
    check(time.monotonic()+1<=deadline,"PREFLIGHT_TIME_HOLD")
    return cipher

def main():
    # Independent approved-commit configuration is deliberately absent now.
    # No command, even a package query, is reachable until exact context()
    # matches immutable source SHA, role, owner, ref, attempt and image.
    # Python-local ceiling only; not a provider/job remaining-time guarantee.
    deadline=time.monotonic()+45
    ctx=context();q=request();verified_package(deadline);gpg_exe_sha=measured_gpg();key=public_key()
    with tempfile.TemporaryDirectory(prefix="m3c-gpg-preflight-") as home:
        st=os.stat(home);check(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700,"PREFLIGHT_PUBLIC_HOME_HOLD")
        cipher=encrypt_original(ctx,q,key,home,deadline)
    pin={"public_key_sha256":RECIPIENT_PUBLIC_KEY_SHA256,"primary_fpr":RECIPIENT_PRIMARY_FPR,"subkey_fpr":RECIPIENT_ENCRYPTION_SUBKEY_FPR}
    manifest={"schema":"m3c-gpg-preflight-manifest-v2","encryption_profile":{"packet_tag":20,"packet_version":1,"cipher":9,"aead":2},"status":"FICTIONAL_CIPHERTEXT_ONLY_NOT_QUALIFIED","repository_id":RID,"source_sha":ctx["source_sha"],"source_ref":REF,"workflow_ref":REPO+"/"+WORKFLOW+"@"+REF,"run_id":ctx["run_id"],"attempt":1,"case":q["case"],"role":q["role"],"challenge":q["challenge"],"gpg_version":GPG_VERSION_LINE,"gpg_exe_sha256":gpg_exe_sha,"runner_image_version":RUNNER_IMAGE_VERSION,"recipient_pin_sha256":dig(enc(pin)),"ciphertext_bytes":len(cipher),"ciphertext_sha256":dig(cipher)}
    raw=enc(manifest);check(len(raw)<=4096,"PREFLIGHT_MANIFEST_SIZE_HOLD")
    with open("ciphertext.gpg","xb") as f:f.write(cipher)
    with open("manifest.json","xb") as f:f.write(raw)
    print("FICTIONAL_CIPHERTEXT_MANIFEST_READY",dig(raw))

if __name__=="__main__":
    try:main()
    except Halt as e:
        code=str(e);print(code if re.fullmatch(r"[A-Z_]{1,80}",code) else "PREFLIGHT_HOLD",file=sys.stderr);sys.exit(1)
    except Exception:
        print("PREFLIGHT_UNCLASSIFIED_HOLD",file=sys.stderr);sys.exit(1)
