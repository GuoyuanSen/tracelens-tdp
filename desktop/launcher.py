"""Desktop entry point for the Local edition. No external listener or background service."""
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
import tkinter as tk
from tkinter import messagebox, ttk
from urllib.request import build_opener, ProxyHandler, Request
import webbrowser

from tracelens import __version__
from tracelens.server import Application, FILES, Handler, STATIC, ThreadingHTTPServer
from tracelens.storage import Storage


def check_package(server, url):
    """Exercise the installed application over loopback with an isolated synthetic case."""
    opener = build_opener(ProxyHandler({}))
    for route in FILES:
        with opener.open(url + route, timeout=10) as response:
            if not response.read():
                raise RuntimeError('Empty UI resource: ' + route)

    def request(path, data=None):
        payload = None if data is None else json.dumps(data).encode()
        headers = {'Content-Type': 'application/json', 'Origin': url, 'X-TraceLens-Token': server.app.token}
        with opener.open(Request(url + path, data=payload, headers=headers), timeout=10) as response:
            return json.load(response)

    if request('/api/bootstrap')['version'] != __version__:
        raise RuntimeError('Version mismatch')
    if request('/api/mode', {'mode': 'demo'})['mode'] != 'demo':
        raise RuntimeError('Demo mode unavailable')
    now = int(time.time())
    case = request('/api/investigate', {'ip': '192.0.2.10', 'time_from': now - 86400, 'time_to': now})
    base = '/api/cases/' + case['id']
    snap = case['snapshots'][0]['id']
    request(base + '/agent', {'snapshot_id': snap, 'budget': 2, 'max_depth': 2})
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = request(base + '/agent/' + snap)['runs'][-1]
        if result['status'] == 'finished' and result['used'] == 2:
            if '自主调查' in request(base + '/export')['markdown']:
                task = request('/api/watch/demo', {})
                history = request('/api/watch/history/' + task['id'])
                sample = request('/api/intel/example', {})
                lookup = request('/api/intel/query', {'scope':request('/api/intel')['scope'], **sample})
                if lookup['verdict']!='conflict' or lookup['duplicates']!=1:
                    raise RuntimeError('Packaged intelligence fusion failed')
                request('/api/telemetry/example', {})
                target = request('/api/telemetry/example', {})
                timeline = request('/api/telemetry/query', {'scope':lookup['scope'], **target,
                                   'time_from':now-86400, 'time_to':int(time.time())})
                if (timeline['counts'].get('onedns')!=3 or len(timeline['hosts'])!=2
                        or not any(e.get('parent') for e in timeline['events'])):
                    raise RuntimeError('Packaged DNS and endpoint correlation failed')
                graph = request('/api/graph', {'scope':lookup['scope'], **target,
                                'time_from':now-86400, 'time_to':int(time.time())})
                if not graph['risk_edges'] or not any(a['confirmed'] for a in graph['assets']):
                    raise RuntimeError('Packaged graph has no supported path')
                params = {'scope':lookup['scope'],'values':[target['target'],'203.0.113.40'],'relations':True}
                preview = request('/api/exchange/export',params)
                bundle = request('/api/exchange/export',dict(params,confirm=True,preview=preview['preview']))
                imported = request('/api/exchange/import',{'scope':lookup['scope'],'text':json.dumps(bundle)})
                if imported['added']<3 or not imported['preview']:
                    raise RuntimeError('Packaged STIX exchange failed')
                run = request('/api/collab/start', {'case_id':case['id'],'snapshot_id':snap,'mode':'standard'})
                until = time.monotonic()+20
                while run['status']=='running' and time.monotonic()<until:
                    time.sleep(.1)
                    run = request('/api/collab/'+run['id'])
                if (run['status']!='finished' or len(run['tasks'])!=6 or run['used']>4
                        or not any(f['code']=='before_block' for f in run['findings'])):
                    raise RuntimeError('Packaged collaboration failed')
                review_args={'scope':lookup['scope'],'run_id':run['id']}
                review=request('/api/evaluation/review',review_args)
                if len(review['quality']['checks'])!=6 or review['timeline']['legacy']:
                    raise RuntimeError('Packaged assessment failed')
                frame=request('/api/evaluation/step',dict(review_args,seq=len(review['timeline']['items'])))
                if frame['phase']!='final' or not frame['evidence']:
                    raise RuntimeError('Packaged replay failed')
                test=request('/api/evaluation/compare',dict(scope=lookup['scope'],kind='team',
                             variants=['standard','triage'],cases=['timing']))
                if not test['complete'] or test['revealed']:
                    raise RuntimeError('Packaged blind comparison failed')
                management=request('/api/management')
                profile=request('/api/management/roles',{'base':'endpoint','name':'Offline test','model':'local'})
                team=request('/api/management/teams',{'name':'Private test','groups':[['network'],[profile['id']]],
                                                      'policy':'local'})
                debug=request('/api/management/debug',{'id':profile['id']})
                if not debug['current']['findings'] or 'standard' not in management['teams']:
                    raise RuntimeError('Packaged profile preview failed')
                run=request('/api/collab/start',{'case_id':case['id'],'snapshot_id':snap,
                            'team':team['id'],'mode':'quick'})
                until=time.monotonic()+15
                while run['status']=='running' and time.monotonic()<until:
                    time.sleep(.1)
                    run=request('/api/collab/'+run['id'])
                if run['status']!='finished' or run['tasks'][profile['id']]['depends']!=['network']:
                    raise RuntimeError('Packaged team plan failed')
                catalog=request('/api/playbooks')
                if len(catalog['books'])!=20:
                    raise RuntimeError('Missing playbook templates')
                params={'scope':catalog['scope'],'id':'outbound','sample':'timing'}
                flow=request('/api/playbooks/start',params)
                deadline=time.monotonic()+15
                while flow['status']=='running' and time.monotonic()<deadline:
                    time.sleep(.05)
                    flow=request('/api/playbooks/run',dict(scope=catalog['scope'],run_id=flow['id']))
                if flow['status']!='finished' or not any(step['branch']=='yes' for step in flow['outputs'].values()):
                    raise RuntimeError('Packaged playbook execution failed')
                scope=catalog['scope']
                book=request('/api/desk/example',dict(scope=scope))
                flow=request('/api/playbooks/debug',dict(scope=scope,book=book,sample='timing',interactive=True))
                for action in ('submit','approve',None):
                    deadline=time.monotonic()+10
                    while flow['status']=='running' and time.monotonic()<deadline:
                        time.sleep(.05)
                        flow=request('/api/playbooks/run',dict(scope=scope,run_id=flow['id']))
                    if action is None:
                        if flow['status']!='finished':
                            raise RuntimeError('Human review did not resume')
                        break
                    task=next(j for j in request('/api/desk')['jobs'] if action in j['actions'])
                    request('/api/desk/act',dict(scope=scope,id=task['id'],revision=task['rev'],action=action,
                                                 note='Offline fixture',refs=['D001']))
                    flow=request('/api/playbooks/run',dict(scope=scope,run_id=flow['id']))
                market=request('/api/market')
                template=next(x for x in market['items'] if x['id']=='weekly')
                draft=request('/api/market/install',dict(scope=scope,id='weekly',version=1,digest=template['digest']))
                ops=request('/api/ops/query',dict(scope=scope,trial=True))
                if draft['enabled'] or not ops['nodes'] or ops['summary']['finished']<2:
                    raise RuntimeError('Packaged templates or operational metrics failed')
                work=request('/api/workspace')
                health=request('/api/workspace/health')
                library=request('/api/workspace/library')
                saved=request(base+'/export/'+snap)['markdown']
                if (work['active'] or not library['cases'] or health['stats']['waiting'] or
                        '威胁透镜' not in saved or snap not in saved or len(work['desk']['jobs'])<2):
                    raise RuntimeError('Packaged 1.0 workspace check failed')
                if request('/api/memory/overview', {})['cases'] < 2:
                    raise RuntimeError('Packaged memory index failed')
                if not history or not history[0]['after_action']:
                    raise RuntimeError('Packaged watch exercise failed')
                return
        time.sleep(.1)
    raise RuntimeError('Packaged demo did not complete')


def controller(root, server, url):
    root.title('TraceLens · 威胁透镜')
    root.resizable(False, False)
    root.configure(bg='#0c1727')
    frame = tk.Frame(root, bg='#0c1727', padx=28, pady=24)
    frame.pack(fill='both', expand=True)
    brand = tk.Frame(frame, bg='#0c1727')
    brand.pack(anchor='w')
    brand.logo = tk.PhotoImage(file=str(STATIC/'mark.png'))
    tk.Label(brand, image=brand.logo, bg='#0c1727').pack(side='left')
    tk.Label(brand, text='TraceLens  威胁透镜', fg='#eaf3fc', bg='#0c1727',
             font=('TkDefaultFont', 17, 'bold')).pack(side='left', padx=10)
    tk.Label(brand, text='v'+__version__, fg='#54ead4', bg='#0c1727').pack(side='left')
    tk.Label(frame, text='本地工作台正在运行', fg='#eaf3fc', bg='#0c1727').pack(anchor='w', pady=(15, 5))
    address = tk.Entry(frame, justify='center', width=35, readonlybackground='#14263a', fg='#adf6e7',
                       relief='flat', font=('TkFixedFont', 13))
    address.insert(0, url)
    address.configure(state='readonly')
    address.pack(fill='x', ipady=7)
    tk.Label(frame, text='使用期间请保留此窗口。退出后本地服务将停止。', fg='#abc2d6',
             bg='#0c1727').pack(anchor='w', pady=(9, 19))

    def close():
        with server.app.storage.connect() as db:
            running=db.execute('SELECT 1 FROM investigation_lease WHERE expires>?',(int(time.time()),)).fetchone()
        if running and not messagebox.askyesno(
                '结束调查？', '工作区有正在执行的调查。退出会中断后续步骤，确定退出吗？', parent=root):
            return
        root.quit()

    def open_browser():
        if not webbrowser.open(url):
            messagebox.showinfo('打开工作台', '请复制窗口中的地址到浏览器打开。', parent=root)

    ttk.Button(frame, text='打开工作台', command=open_browser).pack(side='left')
    ttk.Button(frame, text='退出', command=close).pack(side='right')
    root.protocol('WM_DELETE_WINDOW', close)
    if sys.platform == 'darwin':
        root.createcommand('tk::mac::Quit', close)
    return open_browser


def launch(root, directory, testing):
    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.app = Application(Storage(directory))
        url = 'http://127.0.0.1:%d' % server.server_port
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            open_browser = controller(root, server, url)
            if testing:
                root.update_idletasks()
                check_package(server, url)
            else:
                server.app.watch.start()
                root.after(200, open_browser)
                root.mainloop()
        finally:
            server.app.watch.stop()
            server.shutdown()


def main():
    os.umask(0o077)
    if getattr(sys, 'frozen', False):
        import certifi
        os.environ.setdefault('SSL_CERT_FILE', certifi.where())
    if '--mcp' in sys.argv:
        from tracelens.server import main as serve
        return serve()
    testing = '--self-test' in sys.argv
    root = tk.Tk()
    try:
        if testing:
            root.withdraw()
            for key in list(os.environ):
                if key.startswith('TRACELENS_'):
                    del os.environ[key]
            with TemporaryDirectory() as directory:
                launch(root, directory, True)
        else:
            directory = os.environ.get('TRACELENS_DATA_DIR') or Path.home() / '.local/share/tracelens-tdp'
            launch(root, directory, False)
    except Exception:
        if testing:
            raise
        messagebox.showerror('TraceLens', '本地工作台启动失败。请检查用户目录权限和本机回环网络。', parent=root)
        return 1
    finally:
        root.destroy()
    return 0


if __name__ == '__main__':
    if '--self-test' in sys.argv and os.getenv('GITHUB_ACTIONS') == 'true':
        # Never let the windowed bootloader leave an error dialog waiting for a CI operator.
        import traceback
        report = Path(os.environ['RUNNER_TEMP']) / 'TraceLens-check.txt'
        report.write_text('Launcher loaded', encoding='utf-8')
        try:
            status = main()
        except Exception:
            report.write_text(traceback.format_exc(), encoding='utf-8')
            sys.exit(1)
        report.write_text('Desktop smoke test finished', encoding='utf-8')
        sys.exit(status)
    sys.exit(main())
