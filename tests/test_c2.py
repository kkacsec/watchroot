"""Network inspection and update regressions with no network or private key."""
import copy
import datetime
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import watchroot as w
from watchroot_lib import c2, c2_schema as schema, contacts, verify as feed

DAY=datetime.date(2026,1,7)
CONFIG={'repository':'sample/watchroot'}
IP='2001:4860:4860::8888'  # Offline synthetic record only. Nothing is queried.
HOST='fixture.example'


def sample(revision=1):
    return {'revision':revision, 'repository':CONFIG['repository'],'as_of':'2026-01-05',
            'expires':'2026-01-15','indicators':[
                dict(type=kind,value=value,family='Fixture',observed='2026-01-02',
                     expires='2026-01-14',confidence='medium',source='https://example.org/report')
                for kind,value in [('ip',IP),('domain',HOST)]]}


def envelope(payload):
    checksum=feed.digest(feed.canonical(payload))
    return dict(format=schema.C2_FORMAT,payload=payload,sha256=checksum,ed25519='fixture')


class Format(unittest.TestCase):
    def setUp(self):
        self.p=sample()
        self.env=envelope(self.p)

    def test_domain_separation(self):
        with patch.object(feed,'verify') as crypto:
            self.assertEqual(c2.checked(feed.pretty(self.env),CONFIG),self.env)
        crypto.assert_called_once_with(CONFIG,self.env['sha256'],'fixture',schema.C2_FORMAT)
        self.assertNotEqual(schema.C2_FORMAT,feed.FORMAT)
        with self.assertRaises(ValueError):
            feed.checked(feed.pretty(self.env),CONFIG)
        with self.assertRaises(ValueError):
            c2.checked(feed.read(feed.PUBLIC),CONFIG)

    def test_wrong_signature(self):
        with self.assertRaisesRegex(ValueError,'signature encoding'):
            c2.checked(feed.pretty(self.env),CONFIG)

    def test_digest_repository_and_duplicate_keys(self):
        self.p['revision']=2
        for raw in [feed.pretty(self.env),b'{"format":"a","format":"b"}',
                    feed.pretty(envelope(dict(self.p,repository='evil/watchroot')))]:
            with self.assertRaises(ValueError):
                c2.checked(raw,CONFIG)

    def test_strict_data(self):
        for k,bad in [('type','prefix'),('value','::1'),('value','10.1.1.1'),('value',123),
                      ('value','8.8.8.8/8'),('confidence','certain'),('family','<unsafe>'),
                      ('extra','value'),('source','https://user@example.com/'),
                      ('source','http://example.org/r'),('source','https://bad host/report'),
                      ('expires','2027-01-01'),('observed','2026-01-08')]:
            p=sample()
            p['indicators'][0][k]=bad
            with self.subTest(field=k,value=bad),self.assertRaises(ValueError):
                schema.payload_check(p,CONFIG['repository'])
        self.p['indicators']*=2
        with self.assertRaises(ValueError):
            schema.payload_check(self.p,CONFIG['repository'])

    def test_dates(self):
        self.assertEqual(c2.describe(self.env,DAY)['active'],2)
        for day in (1,15,20):
            self.assertEqual(c2.describe(self.env,DAY.replace(day=day))['status'],'stale')
        self.assertEqual(c2.describe(self.env,DAY.replace(day=14))['status'],'empty')

    def test_history(self):
        self.assertFalse(schema.forward(self.env,self.env))
        for bad in (dict(self.p,indicators=[]),dict(self.p,revision=2,as_of='2026-01-04')):
            with self.assertRaises(ValueError):
                schema.forward(self.env,envelope(bad))
        new=envelope(dict(sample(2),indicators=[]))
        self.assertTrue(schema.forward(self.env,new))
        with self.assertRaises(ValueError):
            schema.forward(new,self.env)
        other=sample(2)
        other['indicators'][0]['expires']='2026-01-18'
        with self.assertRaisesRegex(ValueError,'evidence'):
            schema.forward(self.env,envelope(other))

    def test_newest_withdrawal_wins_in_both_orders(self):
        with tempfile.TemporaryDirectory() as d,patch.object(feed,'ROOT',Path(d)), \
             patch.object(feed,'STATE',Path(d)/'updates'),patch.object(feed,'verify'):
            feed.STATE.mkdir()
            empty=envelope(dict(sample(2),indicators=[]))
            for a,b in [(empty,self.env),(self.env,empty)]:
                (feed.ROOT/'c2.json').write_bytes(feed.pretty(a))
                (feed.STATE/'c2.json').write_bytes(feed.pretty(b))
                self.assertEqual(c2.describe(c2.current(CONFIG),DAY)['status'],'empty')

    def test_interrupted_refresh_and_cached_fallback(self):
        with tempfile.TemporaryDirectory() as d,patch.object(feed,'ROOT',Path(d)), \
             patch.object(feed,'STATE',Path(d)/'updates'),patch.object(feed,'verify'), \
             patch.object(schema,'utcday',return_value=DAY),patch.object(feed,'pin',return_value=CONFIG):
            feed.STATE.mkdir()
            file=feed.STATE/'c2.json'
            file.write_bytes(feed.pretty(self.env))
            with patch.object(feed,'download',return_value=feed.pretty(envelope(sample(2)))), \
                 patch('os.replace',side_effect=OSError("interrupted")), self.assertRaises(OSError):
                c2.refresh(CONFIG)
            self.assertEqual(file.read_bytes(),feed.pretty(self.env))
            self.assertEqual(c2.load()[0]["revision"],1)

    def test_official_verification_and_bad_core_stops(self):
        self.assertEqual(feed.load_database()[1],'verified Ed25519')
        with tempfile.TemporaryDirectory() as d,patch.object(feed,'STATE',Path(d)), \
             patch.object(feed,'INSTALLED',Path(d)/'current.json'), \
             patch.object(feed,'download',return_value=b'{}'),patch.object(c2,'refresh') as refresh:
            with self.assertRaises(ValueError):
                feed.update()
            refresh.assert_not_called()

    def test_missing_or_invalid_does_not_authorize_cache(self):
        with tempfile.TemporaryDirectory() as d,patch.object(feed,'ROOT',Path(d)), \
             patch.object(feed,'STATE',Path(d)/'updates'),patch.object(feed,'pin',return_value=CONFIG):
            self.assertEqual(c2.load()[0]['status'],'missing')
            (feed.ROOT/'c2.json').write_text('{}')
            self.assertEqual(c2.load()[0]['status'],'invalid')

    def test_auto_update_keeps_cache_when_network_refresh_fails(self):
        with tempfile.TemporaryDirectory() as d,patch.object(feed,'STATE',Path(d)), \
             patch.object(feed,'INSTALLED',Path(d)/'current.json'), \
             patch.object(feed,'download',side_effect=[feed.PUBLIC.read_bytes(),OSError('offline')]) as mock, \
             patch.object(c2,'load',return_value=({'status':'ready','revision':7},{})):
            r=feed.update()
            self.assertEqual(r['status'],'current')
            self.assertEqual(r['c2']['update'],'failed')
            self.assertEqual(r['c2']['revision'],7)
            self.assertEqual(mock.call_args.args[1],'c2.json')

    def test_key_substitution(self):
        pin=feed.decode(feed.PIN.read_bytes())
        for field in ('repository','public_key'):
            bad=dict(pin)
            if field=='repository':
                bad[field]='other/watchroot'
            else:
                key=bad[field].splitlines()
                key[1]=key[1][:20]+('X' if key[1][20]!='X' else 'Y')+key[1][21:]
                bad[field]='\n'.join(key)+'\n'
            with patch.object(feed,'read',return_value=feed.pretty(bad)),self.assertRaises(ValueError):
                feed.pin()


class Matching(unittest.TestCase):
    def setUp(self):
        self.s=w.Scan(deep=True)
        self.index={r['value']:r for r in sample()['indicators']}
        self.info={'status':'ready','ips':1,'domains':1}
        context=patch.object(c2,'load',return_value=(self.info,self.index))
        context.start()
        self.addCleanup(context.stop)
        self.table={'one':dict(peer={'ip':IP,'port':443},protocol='tcp6',state='established')}

    def test_connection_and_owner_with_no_lookup(self):
        with patch('socket.getaddrinfo',side_effect=AssertionError),patch.object(feed,'download',side_effect=AssertionError):
            contacts.inspect(self.s,self.table,{'one':[dict(pid=3,start=1,executable='/usr/bin/fixture',confirmed_file_match=True,files=['family_hash'])]})
        item=self.s.alerts[0]
        self.assertEqual(item['level'],'high')
        self.assertEqual(item['direction'],'unknown')
        self.assertEqual(item['process']['pid'],3)

    def test_name_alone_cannot_confirm_binary(self):
        contacts.inspect(self.s,self.table,{'one':[dict(pid=3,start=1,executable='/usr/bin/fixture',files=['family_hash'])]})
        self.assertEqual(self.s.alerts[0]['level'],'medium')

    def test_shared_or_unknown_owner(self):
        self.index[IP]['confidence']='shared'
        contacts.inspect(self.s,self.table,{})
        self.assertEqual(self.s.alerts[0]['level'],'info')
        self.assertEqual(self.s.alerts[0]['process'],{})

    def test_listener_or_unconnected_never_matches(self):
        self.table['one']['state']='listen'
        contacts.inspect(self.s,self.table,{})
        self.table['one'].update(state='udp',peer={'ip':IP,'port':0})
        contacts.inspect(self.s,self.table,{})
        self.assertFalse(self.s.alerts)

    def test_one_open_socket(self):
        self.table['two']=self.table['one']
        owner=[dict(pid=42,start=99,executable='/fixture')]
        contacts.inspect(self.s,self.table,dict(one=owner,two=owner))
        self.assertEqual(len(self.s.alerts),1)
        self.assertNotIn('distinct_times',self.s.alerts[0])

    def history(self,rows):
        with tempfile.TemporaryDirectory() as d,patch.object(contacts,'utcday',return_value=DAY):
            self.s.events=Path(d)/'events'
            self.s.events.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            contacts.inspect(self.s,{},{})

    def test_dns_query_and_inbound(self):
        a=dict(event="dns",host=HOST.upper()+'.',time="2026-01-05T00:00:00Z")
        self.history([a,dict(a,event='connect',direction='inbound'),dict(a,host="nested."+HOST)])
        self.assertEqual([x['level'] for x in self.s.alerts],['info','info'])
        self.assertIn("lookup",self.s.alerts[-1]['reason'])

    def test_callback_requires_distinct_times(self):
        a=dict(event="connect",host=HOST,process='fixture',direction='outbound')
        self.history([dict(a,time=f"2026-01-05T00:00:0{v}Z") for v in (1,2,2,3)])
        self.assertEqual(self.s.alerts[0]['distinct_times'],3)
        self.assertIn('Repeated',self.s.alerts[0]['reason'])

    def test_invalid_history_redacted(self):
        self.history([{'secret':'never echoed'}])
        self.assertTrue(self.s.gaps)
        self.assertNotIn('never echoed',str(self.s.gaps))

    def test_unavailable_explicit(self):
        with patch.object(c2,'load',return_value=({'status':'missing','active':0},{})):
            contacts.inspect(self.s,{}, {})
        self.assertTrue(self.s.gaps)
        self.assertEqual(self.s.limits["c2_peer"]["status"],"UNAVAILABLE")

class BadSignature(unittest.TestCase):
    def test_wrong_signature_with_correct_checksum(self):
        import base64
        p=sample()
        config=feed.pin()
        p['repository']=config['repository']
        env=envelope(p)
        env['ed25519']=base64.b64encode(bytes(64)).decode()
        with self.assertRaises(ValueError):
            c2.checked(feed.pretty(env),config)
