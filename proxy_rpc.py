"""Bounded one-request management interface, only through authenticated SSH.
Not an HTTP listener. No shell, sudo, arbitrary paths or raw config mutation.
"""
import argparse
import ipaddress
import json
import os
import re
import signal
import sys
from pathlib import Path
import managed_proxy as mp
import public_proxy as public
import proxy
import software_inventory

MAX_REQUEST=32*1024
MAX_RESPONSE=256*1024
MAX_PROFILES=64
need=proxy.need
Invalid=proxy.Invalid

def unique_pairs(pairs):
    obj={}
    for k,v in pairs:
        need(k not in obj,'DUPLICATE_JSON_FIELD');obj[k]=v
    return obj

def decode_request(data):
    need(0<len(data)<=MAX_REQUEST,'REQUEST_SIZE_LIMIT')
    try:return json.loads(data.decode('utf-8'),object_pairs_hook=unique_pairs,parse_constant=lambda _:(_ for _ in ()).throw(Invalid('INVALID_JSON_NUMBER')))
    except (UnicodeError,ValueError,RecursionError):raise Invalid('INVALID_JSON') from None

def public_exposure(record):
    return bool(record and not ipaddress.ip_address(record['spec']['bind']).is_loopback)

def list_profiles(m):
    rows=[];pending=False
    if m.root.exists():
        mp.trusted_directory(m.root,True)
        pending=mp.read_file(m.journal,private=True) is not None
        # During recovery metadata and the owned file may intentionally differ.
        # Expose recovery state, not potentially inconsistent profile records.
        if not pending:
            for path in sorted(m.root.glob('*.profile.json')):
                need(len(rows)<MAX_PROFILES,'PROFILE_LIMIT');name=path.name[:-13]
                row=m.owned(name);need(row is not None,'PROFILE_NOT_FOUND');rows.append(row)
    return {'profiles':rows,'recoveryRequired':pending}

def handle(req,m=None):
    public.keys(req,('op',),('action','name','profile','token','confirm','ackFullReload','ackPublicListener'))
    op=req['op'];need(op in ('inventory','list','plan','apply','recover','software-inventory','software-check-updates','software-journal','software-apt-plan','software-service-plan','software-service-apply','software-service-reconcile','software-update-plan','software-update-start','software-update-status','software-package-plan','software-package-start','software-package-status','software-package-reconcile','software-apt-catalog'),'UNSUPPORTED_RPC_OPERATION')
    if op=='inventory':
        public.keys(req,('op',));return {'inventory':proxy.inventory()}
    need(os.name=='posix' and os.geteuid()==0,'ROOT_LINUX_REQUIRED')
    if op=='software-apt-catalog':
        public.keys(req,('op','action'),('name',))
        page=req['action'];query=req.get('name','')
        need(isinstance(page,str) and re.fullmatch(r'0|[1-9][0-9]{0,3}',page),'APT_CATALOG_REQUEST_INVALID')
        try:return {'aptCatalog':software_inventory.apt_catalog(query,int(page))}
        except software_inventory.SoftwareError as e:raise Invalid(str(e)) from None
    if op in ('software-inventory','software-check-updates'):
        public.keys(req,('op',));return {'inventory':software_inventory.scan(online=op=='software-check-updates')}
    if op in ('software-journal','software-apt-plan','software-service-plan','software-service-apply','software-service-reconcile'):
        try:
            if op=='software-journal':
                public.keys(req,('op','name'));return {'journal':software_inventory.journal(public.text(req['name'],120))}
            if op=='software-apt-plan':
                public.keys(req,('op','name'));return {'aptPlan':software_inventory.apt_plan(public.text(req['name'],120))}
            if op=='software-service-plan':
                public.keys(req,('op','name','action'));return {'servicePlan':software_inventory.service_plan(public.text(req['name'],120),public.text(req['action'],12))}
            if op=='software-service-apply':
                public.keys(req,('op','name','action','token','confirm'));need(req['confirm'] is True,'SOFTWARE_CONFIRMATION_REQUIRED')
                software_inventory.package_allowed()
                return {'operation':software_inventory.service_apply(public.text(req['name'],120),public.text(req['action'],12),public.text(req['token'],64),m)}
            software_inventory.package_allowed()
            public.keys(req,('op','name','confirm'));return {'operation':software_inventory.service_reconcile(public.text(req['name'],120),req['confirm'],m)}
        except software_inventory.SoftwareError as e:raise Invalid(str(e)) from None
    if op in ('software-update-plan','software-update-start','software-update-status'):
        try:
            if op=='software-update-status':
                public.keys(req,('op',));return {'update':software_inventory.update_status()}
            if op=='software-update-plan':
                public.keys(req,('op',));software_inventory.update_allowed();return {'updatePlan':software_inventory.update_plan_public(software_inventory.update_plan())}
            public.keys(req,('op','token','confirm'));need(req['confirm'] is True,'UPDATE_CONFIRMATION_REQUIRED')
            return {'update':software_inventory.update_start(public.text(req['token'],64),req['confirm'])}
        except software_inventory.SoftwareError as e:raise Invalid(str(e)) from None
    if op in ('software-package-plan','software-package-start','software-package-status','software-package-reconcile'):
        try:
            if op=='software-package-status':
                public.keys(req,('op',));return {'packageJob':software_inventory.package_status()}
            if op=='software-package-plan':
                public.keys(req,('op','name'));software_inventory.update_allowed();return {'packagePlan':software_inventory.package_plan(public.text(req['name'],120))}
            if op=='software-package-reconcile':
                public.keys(req,('op','confirm'));return {'packageJob':software_inventory.package_reconcile(req['confirm'])}
            public.keys(req,('op','name','token','confirm'));need(req['confirm'] is True,'PACKAGE_CONFIRMATION_REQUIRED')
            return {'packageJob':software_inventory.package_start(public.text(req['name'],120),public.text(req['token'],64),req['confirm'])}
        except software_inventory.SoftwareError as e:raise Invalid(str(e)) from None
    m=m or mp.Manager()
    if op=='list':public.keys(req,('op',));return list_profiles(m)
    if op=='recover':
        public.keys(req,('op','confirm','ackFullReload','ackPublicListener'))
        need(req['confirm'] is True and req['ackFullReload'] is True and req['ackPublicListener'] is True,'EXPLICIT_CONFIRMATION_REQUIRED')
        m.recover();return {'state':'recovered'}
    required=['op','action','name'];optional=['profile']
    if op=='apply':required+=['token','confirm','ackFullReload','ackPublicListener']
    public.keys(req,required,optional)
    action=req['action'];need(action in ('upsert','disable','remove'),'INVALID_ACTION');name=mp.profile_name(public.text(req['name'],40))
    new=None
    if action=='upsert':
        need('profile' in req,'PROFILE_REQUIRED');new=public.model(req['profile']);need(new['spec']['name']==name,'PROFILE_NAME_MISMATCH')
        # Enforce cap at plan, and again while holding the existing transaction lock.
        if m.root.exists():mp.trusted_directory(m.root,True)
        need(m.owned(name) is not None or len(list(m.root.glob('*.profile.json')))<MAX_PROFILES,'PROFILE_LIMIT')
    else:need('profile' not in req,'UNEXPECTED_PROFILE')
    if op=='plan':
        if m.root.exists():mp.trusted_directory(m.root,True)
        j=m.plan(action,name,new)
        return {'token':j['token'],'diff':j['diff'],'old':j['old'],'new':j['new'],'publicListener':public_exposure(j['new'] or j['old']),'fullReload':True,'applied':False}
    need(req['confirm'] is True and req['ackFullReload'] is True,'EXPLICIT_CONFIRMATION_REQUIRED')
    need(type(req['token']) is str and bool(re.fullmatch(r'[0-9a-f]{64}',req['token'])),'INVALID_PLAN_TOKEN')
    # The plan is rechecked in Manager.apply, under lock, before any mutation.
    old=m.owned(name)
    need(not public_exposure(new or old) or req['ackPublicListener'] is True,'PUBLIC_LISTENER_ACK_REQUIRED')
    m.apply(action,name,new,req['token']);return {'state':'applied','name':name,'action':action}

def response(req):
    try:
        r={'schemaVersion':1,'ok':True,'data':handle(req)}
    except (Invalid,OSError,ValueError,KeyError,TypeError,KeyboardInterrupt,EOFError,RecursionError) as e:
        r={'schemaVersion':1,'ok':False,'error':str(e) if isinstance(e,Invalid) else 'RFS_PROXY_OPERATION_FAILED'}
    out=json.dumps(r,ensure_ascii=True,separators=(',',':')).encode()
    if len(out)>MAX_RESPONSE:out=b'{"schemaVersion":1,"ok":false,"error":"RESPONSE_SIZE_LIMIT"}'
    return out

def main(argv):
    p=argparse.ArgumentParser(description='RFS structured proxy management over trusted SSH or local stdin')
    p.parse_args(argv)
    def interrupted(*a):raise KeyboardInterrupt()
    old=signal.signal(signal.SIGTERM,interrupted)
    try:
        try:out=response(decode_request(sys.stdin.buffer.read(MAX_REQUEST+1)))
        except (Invalid,KeyboardInterrupt):out=b'{"schemaVersion":1,"ok":false,"error":"INVALID_REQUEST_OR_INTERRUPTED"}'
        sys.stdout.buffer.write(out+b'\n');sys.stdout.buffer.flush();return 0
    finally:signal.signal(signal.SIGTERM,old)
