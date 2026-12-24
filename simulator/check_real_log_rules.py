"""Sends 7 attacks and 11 harmless situations through a running backend and checks what is raised.

Use a test database, because it stores incidents:  python simulator/check_real_log_rules.py 8080
"""
import sys,time,datetime as dt
from caid_client import client
A=f'http://127.0.0.1:{sys.argv[1]}'; c=client('')
for _ in range(120):
    try:
        if c.get(A+'/api/metrics',timeout=2).status_code==200: break
    except Exception: pass
    time.sleep(.5)
day=[0]; T0=dt.datetime(2026,6,1,9)
def at(m): return (T0+dt.timedelta(days=day[0],minutes=m)).strftime('%Y-%m-%dT%H:%M:%SZ')
def sec(i,m,host='HR-PC1',**k): return dict(EventID=i,Channel='Security',Hostname=host+'.corp.local',**{'@timestamp':at(m)},**k)
def logon(ok,m,u,ip,host='FILE01',t=3): return sec(4624 if ok else 4625,m,host,TargetUserName=u,IpAddress=ip,LogonType=t)
def proc(m,u,img,cmd,parent='C:\\Windows\\explorer.exe',host='HR-PC1'): return dict(EventID=1,Channel='Microsoft-Windows-Sysmon/Operational',Hostname=host+'.corp.local',**{'@timestamp':at(m)},User='CORP\\'+u,Image=img,CommandLine=cmd,ParentImage=parent)
n=[0]
def aws(m,u,ev,src='iam.amazonaws.com',ip='198.51.100.7',params=None,**k):
    n[0]+=1; return dict(eventID=f'aws-{n[0]}',eventTime=at(m),eventSource=src,eventName=ev,sourceIPAddress=ip,userIdentity=dict(type='IAMUser',userName=u,arn='arn:aws:iam::1:user/'+u),requestParameters=params,**k)
S32='C:\\Windows\\System32\\'
atk=dict(
 brute_force_then_encoded_ps=lambda:[logon(0,i,'li.wei','203.0.113.9') for i in range(7)]+[logon(1,8,'li.wei','203.0.113.9'),proc(12,'li.wei',S32+'WindowsPowerShell\\v1.0\\powershell.exe','powershell.exe -nop -w hidden -enc '+'QWJjRGVm'*8,host='FILE01')],
 password_spray=lambda:[logon(0,i,f'user{i}','203.0.113.44') for i in range(8)]+[logon(1,9,'user3','203.0.113.44'),sec(4732,14,'FILE01',SubjectUserName='user3',TargetUserName='Administrators')],
 office_macro=lambda:[proc(0,'omar.s',S32+'cmd.exe','cmd /c whoami','C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE'),proc(6,'omar.s',S32+'reg.exe','reg save HKLM\\SAM C:\\x.hiv')],
 ransomware_prep=lambda:[proc(0,'eva.k','C:\\Users\\eva.k\\Downloads\\invoice.exe','invoice.exe'),proc(5,'eva.k',S32+'vssadmin.exe','vssadmin delete shadows /all /quiet'),sec(1102,7,SubjectUserName='eva.k')],
 host_hopping=lambda:[logon(1,i*4,'svc.audit','10.2.0.8',f'SRV{i}') for i in range(6)]+[proc(30,'svc.audit',S32+'cmd.exe','cmd /c rundll32 comsvcs.dll, MiniDump 612 l.dmp full',host='SRV5')],
 aws_takeover=lambda:[aws(0,'dev.ana','ConsoleLogin','signin.amazonaws.com',additionalEventData={'MFAUsed':'No'},responseElements={'ConsoleLogin':'Success'}),aws(5,'dev.ana','AttachUserPolicy',params={'userName':'dev.ana','policyArn':'arn:aws:iam::aws:policy/AdministratorAccess'}),aws(9,'dev.ana','StopLogging','cloudtrail.amazonaws.com'),aws(20,'dev.ana','ModifySnapshotAttribute','ec2.amazonaws.com',params={'createVolumePermission':{'add':{'items':[{'userId':'999'}]}}})],
 aws_quiet_backdoor=lambda:[aws(0,'ops.raj','CreateAccessKey',params={'userName':'ceo'}),aws(4,'ops.raj','UpdateAssumeRolePolicy',params={'roleName':'Admin'}),aws(9,'ops.raj','DeleteTrail','cloudtrail.amazonaws.com')],
)
ben=dict(
 forgot_password_usual_pc=lambda:[logon(1,-2000,'nina.p','10.1.1.5')]+[logon(0,i,'nina.p','10.1.1.5') for i in range(6)]+[logon(1,8,'nina.p','10.1.1.5')],
 forgot_password_first_seen_pc=lambda:[logon(0,i,'tom.b','10.1.1.6') for i in range(6)]+[logon(1,8,'tom.b','10.1.1.6')],
 two_typos=lambda:[logon(0,0,'sam.t','10.1.1.7'),logon(0,1,'sam.t','10.1.1.7'),logon(1,2,'sam.t','10.1.1.7')],
 app_installer=lambda:[proc(0,'jo.m','C:\\Users\\jo.m\\Downloads\\ZoomInstaller.exe','ZoomInstaller.exe')],
 admin_scripts=lambda:[proc(i,'it.admin',S32+'WindowsPowerShell\\v1.0\\powershell.exe','powershell.exe -ExecutionPolicy Bypass -File C:\\IT\\patch.ps1') for i in range(5)],
 admin_two_servers=lambda:[logon(1,i*5,'it.admin','10.1.0.2',f'APP{i}') for i in range(2)],
 service_logons=lambda:[logon(1,i,'SYSTEM','-','APP1',5) for i in range(30)],
 aws_onboarding=lambda:[aws(0,'it.cloud','CreateUser',params={'userName':'newhire'}),aws(1,'it.cloud','AddUserToGroup',params={'userName':'newhire','groupName':'dev'}),aws(2,'it.cloud','CreateLoginProfile',params={'userName':'newhire'})],
 aws_own_key_rotation=lambda:[aws(0,'dev.kim','CreateAccessKey',params={'userName':'dev.kim'}),aws(3,'dev.kim','DeleteAccessKey',params={'userName':'dev.kim'})],
 aws_cleanup=lambda:[aws(i,'it.cloud','DeletePolicy',params={'policyArn':'x'}) for i in range(2)],
 aws_reads=lambda:[aws(i,'dev.kim','ListUsers') for i in range(40)],
)
bad=0
for kind,cases in (('ATTACK',atk),('HARMLESS',ben)):
    for name,f in cases.items():
        L=[]
        for one in (True,False):  # one log at a time, then all together
            day[0]+=3; logs=f(); seen={i['incident_id'] for i in c.get(A+'/api/incidents').json()}
            for b in ([[l] for l in logs] if one else [logs]):
                r=c.post(A+'/api/ingest/batch',json={'logs':b}); assert r.status_code==200,r.text
            L.append([(i['primary_entity_id'],i['risk_score'],i['severity'],i['event_count']) for i in c.get(A+'/api/incidents').json() if i['incident_id'] not in seen])
        ok=all(len(x)==(1 if kind=='ATTACK' else 0) for x in L); bad+=not ok; print('ok  ' if ok else 'MISS',kind,name,L[0],'' if L[0]==L[1] else f'| together: {L[1]}')
print('problems',bad)
