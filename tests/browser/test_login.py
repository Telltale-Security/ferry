"""Exercise browser cookie handoff against an isolated local SSO fixture."""
import contextlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import shutil
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from detection_tooling.browser_auth import BrowserOptions, close_browser_sessions
from detection_tooling.client import KibanaClient
from detection_tooling.connection import AuthenticationFailed, ElasticConnection
from detection_tooling.config import Config, BrowserConfig
from detection_tooling.fleet_client import fleet_client
from detection_tooling.workspace import Workspace

CHROMIUM=os.environ.get('CHROMIUM_EXECUTABLE') or shutil.which('chromium') or shutil.which('google-chrome')

state={'logins':0,'token':None,'launches':0,'requests':[],'writes':0,'key_mode':False}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def send(self,status,body=b'',headers=None):
        self.send_response(status)
        for name,value in (headers or {}).items(): self.send_header(name,value)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def authenticated(self):
        cookies=SimpleCookie(self.headers.get('Cookie',''))
        proxy=cookies.get('_oauth2_proxy')
        sid=cookies.get('sid')
        if state['token'] is None or proxy is None or sid is None: return False
        token=proxy.value.removeprefix('proxy-')
        return token.isdigit() and 0<int(token)<=state['logins'] and sid.value=='kibana-'+token
    def record(self):
        state['requests'].append({'method':self.command,'path':self.path,
                                  'has_key':bool(self.headers.get('Authorization')),
                                  'authenticated':self.authenticated()})
    def do_GET(self):
        self.record()
        path=urlsplit(self.path).path
        if path=='/realms/demo/protocol/openid-connect/auth':
            page=b'<form method="post" action="/realms/demo/login"><label>Username<input name="username"></label><label>Password<input name="password" type="password"></label><button>Sign in</button></form>'
            return self.send(200,page,{'Content-Type':'text/html'})
        if state['key_mode'] and path.endswith('/api/detection_engine/rules/_find'):
            if self.headers.get('Authorization')!='ApiKey fixture-key':
                return self.send(401,b'{"error":"invalid key"}',{'Content-Type':'application/json'})
        elif not self.authenticated():
            return self.send(302,headers={'Location':'/realms/demo/protocol/openid-connect/auth'})
        if path.endswith('/app/home'):
            return self.send(200,b'<h1>Kibana fixture</h1>',{'Content-Type':'text/html'})
        if path.endswith('/api/detection_engine/rules/_find'):
            data={'data':[{'id':'object-1','rule_id':'rule-1','name':'Fixture','enabled':True,'immutable':False}],
                  'total':1,'page':1,'perPage':1000}
        elif path.endswith('/api/fleet/agent_policies'):
            data={'items':[],'total':0,'page':1,'perPage':1}
        else:
            return self.send(404,b'not found')
        self.send(200,json.dumps(data).encode(),{'Content-Type':'application/json'})
    def do_POST(self):
        self.record()
        body=self.rfile.read(int(self.headers.get('Content-Length','0')))
        if self.path=='/realms/demo/login':
            data=parse_qs(body.decode())
            assert data['username']==['fixture-user'] and data['password']==['fixture-password']
            state['logins']+=1; state['token']=str(state['logins'])
            self.send_response(302)
            self.send_header('Set-Cookie',f'_oauth2_proxy=proxy-{state["token"]}; Path=/base; HttpOnly; SameSite=Lax')
            self.send_header('Set-Cookie',f'sid=kibana-{state["token"]}; Path=/base; HttpOnly; SameSite=Lax')
            self.send_header('Set-Cookie','KEYCLOAK_SESSION=idp-only; Path=/realms; HttpOnly')
            self.send_header('Location','/base/s/blue/app/home')
            self.send_header('Content-Length','0'); self.end_headers(); return
        if not self.authenticated():
            return self.send(302,headers={'Location':'/realms/demo/protocol/openid-connect/auth'})
        if self.path.endswith('/api/detection_engine/rules/_bulk_action'):
            assert json.loads(body)['action']=='export'
            data='\n'+json.dumps({'rule_id':'custom-1','name':'Fixture','enabled':True})+'\n'+json.dumps({'exported_count':1,'exported_rules_count':1})+'\n'
            return self.send(200,data.encode(),{'Content-Type':'application/ndjson'})
        self.send(404)
    def do_PUT(self):
        self.record()
        self.rfile.read(int(self.headers.get('Content-Length','0')))
        if not self.authenticated():
            return self.send(302,headers={'Location':'/realms/demo/protocol/openid-connect/auth'})
        state['writes']+=1
        self.send(200,b'{}',{'Content-Type':'application/json'})

class Page:
    def __init__(self,page): self.page=page
    def __getattr__(self,name): return getattr(self.page,name)
    def goto(self,*args,**kwargs):
        result=self.page.goto(*args,**kwargs)
        if '/realms/' in self.page.url:
            self.page.get_by_label('Username').fill('fixture-user')
            self.page.get_by_label('Password').fill('fixture-password')
            self.page.get_by_role('button',name='Sign in').click()
            self.page.wait_for_url('**/base/s/blue/app/home')
        return result

class Context:
    def __init__(self,context): self.context=context
    @property
    def pages(self): return [Page(page) for page in self.context.pages]
    def __getattr__(self,name): return getattr(self.context,name)
    def new_page(self): return Page(self.context.new_page())

@contextlib.contextmanager
def playwright_fixture():
    with real_playwright() as playwright:
        def launch(profile,**kwargs):
            state['launches']+=1
            kwargs['headless']=True
            kwargs['executable_path']=CHROMIUM
            context=playwright.chromium.launch_persistent_context(profile,**kwargs)
            context.route('**/*',lambda route: route.continue_() if urlsplit(route.request.url).hostname=='127.0.0.1' else route.abort())
            return Context(context)
        yield SimpleNamespace(chromium=SimpleNamespace(launch_persistent_context=launch))

def main():
    global real_playwright
    from playwright.sync_api import sync_playwright as real_playwright
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix='detection-browser-live-') as temporary, \
                patch('playwright.sync_api.sync_playwright',playwright_fixture), \
                patch.dict(os.environ,{'DISPLAY':':fixture'}):
            root=Path(temporary); endpoint=f'http://127.0.0.1:{server.server_port}/base'
            options=BrowserOptions(root/'.cache/browser-auth',executable=Path(CHROMIUM),timeout=30)
            conn=ElasticConnection(kibana_url=endpoint,kibana_space='blue',browser_auth=options)
            assert list(KibanaClient(conn).fetch_rules())==['rule-1']
            assert state['logins']==1 and state['launches']==1
            close_browser_sessions()
            assert list(KibanaClient(conn).fetch_rules())==['rule-1']
            assert state['logins']==1 and state['launches']==1
            config=Config(workspace=Workspace(root),kibana_url=endpoint,kibana_space='blue',
                          browser=BrowserConfig(executable=Path(CHROMIUM),timeout=30))
            with patch.dict(os.environ,{'ELASTIC_API_KEY':''}):
                assert fleet_client(config).agent_policies()=={}
            # Keyed requests through this proxy require the same browser login.
            other=replace_directory(conn,root/'keyed/.cache/browser-auth')
            keyed=ElasticConnection(kibana_url=endpoint,kibana_space='blue',api_key='fixture-key',browser_auth=other.browser_auth)
            assert list(KibanaClient(keyed).fetch_rules())==['rule-1']
            assert state['logins']==2 and state['launches']==2
            assert any(r['has_key'] for r in state['requests'])
            # An authenticated SDK uses the same cookie transport for exports.
            from detection_tooling import use_elastic_library
            checkouts=sorted((ROOT/'external/elastic').glob('detection-rules-*'))
            checkout=next(p for p in checkouts if (p/'detection_rules').is_dir())
            use_elastic_library(checkout)
            from detection_tooling.elastic import kibana_client, export_custom_rules
            with patch.dict(os.environ,{'ELASTIC_API_KEY':''}):
                sdk=kibana_client(config)
                assert export_custom_rules(sdk)[0]['rule_id']=='custom-1'
            from detection_tooling.browser_auth import browser_session
            session=browser_session(conn)
            session._ready=True
            state['token']=None
            before=sum(r['method']=='PUT' for r in state['requests'])
            try:
                session.request('PUT',endpoint+'/s/blue/api/fleet/agent_policies/test',json={'name':'test'})
            except AuthenticationFailed:
                pass
            else: raise AssertionError('expired write must stop')
            assert state['writes']==0
            assert sum(r['method']=='PUT' for r in state['requests'])==before+1
            assert state['logins']==2
            assert list(KibanaClient(conn).fetch_rules())==['rule-1']
            assert state['logins']==3
            for cookie_file in root.rglob('cookies.json'):
                assert 'idp-only' not in cookie_file.read_text()
                assert cookie_file.stat().st_mode & 0o777==0o600
            # Direct API-key access and invalid-key errors remain noninteractive.
            close_browser_sessions()
            state['key_mode']=True
            assert list(KibanaClient(keyed).fetch_rules())==['rule-1']
            bad=ElasticConnection(kibana_url=endpoint,kibana_space='blue',api_key='wrong-key',browser_auth=options)
            try: KibanaClient(bad).fetch_rules()
            except AuthenticationFailed: pass
            else: raise AssertionError('invalid API key must be rejected')
            assert state['logins']==3
            close_browser_sessions()
            print(json.dumps({'cookie_login':True,'cross_command_reuse':True,'fleet':True,'sdk_export':True,
                              'api_key_proxy_fallback':True,'write_expiry_no_replay':True,
                              'read_expiry_relogin':True,'invalid_key_no_browser':True,
                              'browser_launches':state['launches'],'requests':len(state['requests'])},indent=2))
    finally:
        close_browser_sessions(); server.shutdown(); server.server_close(); thread.join(timeout=5)

def replace_directory(conn,directory):
    return ElasticConnection(kibana_url=conn.kibana_url,kibana_space=conn.kibana_space,
        browser_auth=BrowserOptions(directory,executable=Path(CHROMIUM),timeout=30))

class BrowserLoginTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("RUN_BROWSER_TESTS") == "1", "set RUN_BROWSER_TESTS=1 to launch a local test browser")
    def test_cookie_login_proxy_fallback_and_expiry(self):
        if not CHROMIUM:
            self.skipTest("Chromium/Chrome is required; set CHROMIUM_EXECUTABLE")
        main()

if __name__ == "__main__":
    unittest.main()

