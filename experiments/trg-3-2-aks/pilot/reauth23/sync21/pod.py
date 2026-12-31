"""Render the two-container test Pod. No cluster credentials or host mounts."""
import json,re,sys
node,image,name=sys.argv[1:]
if not (re.fullmatch(r'[a-z0-9.-]+/trg/sync21@sha256:[0-9a-f]{64}',image)
        and re.fullmatch(r'trg32-sync21-[a-z0-9-]+',name)):
    raise ValueError('scope')

def container(writer):
    cmd=['/opt/trg31/validate'] if writer else ['python3','-IBS','/opt/trg31/reader.py']
    caps=dict(drop=['ALL'])
    if writer:
        caps['add']=['BPF']
    return dict(name=('writer' if writer else 'reader'),image=image,imagePullPolicy='IfNotPresent',
        command=cmd,env=[dict(name='IMAGE',value=image)]+[
            dict(name=key,valueFrom=dict(fieldRef=dict(fieldPath=path)))
            for key,path in [('POD','metadata.uid'),('NODE','spec.nodeName')]],
        securityContext=dict(runAsUser=(0 if writer else 10001),runAsNonRoot=not writer,
            allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,capabilities=caps),
        resources=dict(limits=dict(cpu='250m',memory='96Mi'),requests=dict(cpu='20m',memory='24Mi')),
        volumeMounts=[dict(name='auth',mountPath='/app-auth',readOnly=not writer)])

print(json.dumps(dict(apiVersion='v1',kind='Pod',
    metadata=dict(name=name,namespace='trg31-system',labels={'trg32.io/sync21':name}),
    spec=dict(nodeName=node,serviceAccountName='default',automountServiceAccountToken=False,
        restartPolicy='Never',activeDeadlineSeconds=225,terminationGracePeriodSeconds=2,
        enableServiceLinks=False,securityContext=dict(seccompProfile=dict(type='RuntimeDefault')),
        containers=[container(True),container(False)],
        volumes=[dict(name='auth',emptyDir=dict(sizeLimit='4Mi'))]))))
