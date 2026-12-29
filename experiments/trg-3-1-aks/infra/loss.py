import datetime,email.utils,json,hashlib,time,os,signal,http.client,sys,urllib.parse
signal.alarm(1320)
def utc(t):
    return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def auth():
    c=http.client.HTTPConnection("169.254.169.254",timeout=8)
    q=urllib.parse.urlencode({"api-version":"2018-02-01","client_id":os.environ["AZURE_CLIENT_ID"],"resource":"https://storage.azure.com/"})
    c.request("GET","/metadata/identity/oauth2/token?"+q,headers={"Metadata":"true"})
    r=c.getresponse()
    if r.status!=200:raise ValueError("identity")
    return "Bearer "+json.loads(r.read())["access_token"]
name=os.environ["TRG_PRIMARY"]+".blob.core.windows.net"
path="/state/"+os.environ["RUN"]+".json"
start=int(time.time())
deadline=os.environ["HARD_STOP"]
h={"Authorization":auth(),"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
initial=dict(campaign=os.environ["TRG_CAMPAIGN"],utcLimit=deadline,progressUTC=utc(start),
             progress=1,stop=False,leaseUTC=deadline,phase="lost-heartbeat-test")
body=json.dumps(initial,sort_keys=True).encode()
c=http.client.HTTPSConnection(name,timeout=10)
c.request("PUT",path,body,{**h,"x-ms-blob-type":"BlockBlob","If-None-Match":"*","Content-Type":"application/octet-stream"})
r=c.getresponse();r.read()
if r.status!=201:sys.exit(2)
c.request("GET",path,headers=h)
r=c.getresponse()
if r.status!=200 or r.read()!=body:sys.exit(3)
print("LEASE",initial["progressUTC"],hashlib.sha256(body).hexdigest(),flush=True)
# Deliberately abandon the orchestration heartbeat. Keep measuring the test process liveness.
for i in range(22):
    print("SAMPLE",i,time.monotonic_ns(),utc(time.time()),flush=True)
    time.sleep(60)
sys.exit(75)
