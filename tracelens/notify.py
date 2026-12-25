"""Opt-in notification destinations. Never include logs, case notes or URLs in messages."""
import json
import os
import ssl
import urllib.parse
import urllib.request

from .tdp import AppError, NoRedirect

CHANNELS = ('wecom', 'feishu', 'webhook')


def checked_url(channel, value):
    if channel not in CHANNELS or not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise AppError('请选择通知渠道并提供 HTTPS 地址。')
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError:
        raise AppError('通知地址格式无效。') from None
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None or
            parts.password is not None or parts.fragment or any(c.isspace() for c in value)):
        raise AppError('请使用不含用户名、密码或片段的 HTTPS 通知地址。')
    if channel == 'wecom' and not (parts.hostname == 'qyapi.weixin.qq.com' and port in (None, 443)
            and parts.path == '/cgi-bin/webhook/send' and urllib.parse.parse_qs(parts.query).get('key')):
        raise AppError('请使用企业微信群机器人的完整 Webhook 地址。')
    if channel == 'feishu' and not (parts.hostname == 'open.feishu.cn' and port in (None, 443)
            and parts.path.startswith('/open-apis/bot/v2/hook/') and parts.path.rstrip('/').split('/')[-1] != 'hook'):
        raise AppError('请使用飞书自定义机器人的完整 Webhook 地址。')
    return value


def deliver(channel, url, stats):
    """One bounded attempt. Failed delivery never replays the originating investigation."""
    try:
        checked_url(channel, url)
        if stats.get('desk'):
            message = '协作任务状态已更新，请登录协作中心查看。'
        elif stats['failed']:
            message = '值守复查失败，请在值守中心检查数据源和查询权限。'
        else:
            message = ('新增行为 %d 条，同类再现 %d 条，对端或指标变化 %d 条。' %
                       (stats['new'], stats['repeat'], stats['changed']))
            if stats['partial']:
                message += ' 本次存在数据覆盖缺口。'
            if stats.get('intelligence_updates'):
                message += ' 关联指标出现 %d 项情报变化。' % stats['intelligence_updates']
            if stats['after_action']:
                message += ' 处置后仍有同类记录，请复核。'
        text = 'TraceLens · %s · %s' % (stats.get('task','协作中心'), message)
        if channel == 'webhook':
            payload = {'event': 'tracelens.review' if stats.get('desk') else 'tracelens.watch', 'text': text, 'summary': stats}
        elif channel == 'wecom':
            payload = {'msgtype': 'text', 'text': {'content': text}}
        else:
            payload = {'msg_type': 'text', 'content': {'text': text}}
        context = ssl.create_default_context(cafile=os.environ.get('TRACELENS_CA_FILE') or None)
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
        req = urllib.request.Request(url, json.dumps(payload, ensure_ascii=False).encode(),
                                     {'Content-Type': 'application/json'}, method='POST')
        with opener.open(req, timeout=10) as response:
            if not 200 <= response.status < 300:
                return False
            if channel == 'webhook':
                return True
            result = json.loads(response.read(65536))
            code = result.get('errcode') if channel == 'wecom' else result.get('code', result.get('StatusCode'))
            return type(code) is int and code == 0
    except Exception:
        # Never surface request URLs (bot tokens), remote response bodies or transport details.
        return False


class Notifications:
    def __init__(self, storage, managed=None):
        self.storage = storage
        self.managed = managed

    def _load(self):
        with self.storage.connect() as db:
            row = db.execute('SELECT settings FROM watch_channel WHERE id=1').fetchone()
        return json.loads(row[0]) if row else {}

    def _url(self, item):
        if self.managed is None:
            return item.get('url', '')
        return self.managed.get(item.get('channel'), '')

    def public(self):
        item = self._load()
        url = self._url(item)
        return {'managed': self.managed is not None, 'channel': item.get('channel', ''),
                'configured': bool(url), 'host': urllib.parse.urlsplit(url).hostname if url else '',
                'options': list(self.managed) if self.managed is not None else list(CHANNELS)}

    def configure(self, body):
        if body.get('disable') is True:
            item = {}
        else:
            channel = body.get('channel')
            if channel not in CHANNELS or body.get('consent') is not True:
                raise AppError('请确认允许向这个渠道发送统计摘要。')
            item = {'channel': channel}
            if self.managed is None:
                item['url'] = checked_url(channel, body.get('url'))
            else:
                if body.get('url'):
                    raise AppError('部署版通知目标由管理员指定。')
                checked_url(channel, self._url(item))
        with self.storage.connect() as db:
            db.execute('INSERT OR REPLACE INTO watch_channel VALUES (1, ?)', (json.dumps(item),))
        return self.public()

    def send(self, run):
        item = self._load()
        url = self._url(item)
        if not url:
            return 'disabled'
        stats = {k: run[k] for k in ('new', 'repeat', 'changed', 'partial', 'failed', 'after_action')}
        stats['task'] = run['task_id'][:8]
        stats['intelligence_updates'] = len(run.get('intel_changes', []))
        return 'sent' if deliver(item['channel'], url, stats) else 'failed'
