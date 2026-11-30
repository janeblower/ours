#!/usr/bin/env python3
"""Checks demo data against the actual compiled routing engine, not hand-written traces."""
import hashlib
import json
from pathlib import Path
import unittest
from demo import BINARY, Demo, HERE, graph

class DemoContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.demo=Demo(BINARY,HERE/'example.yaml')
    @classmethod
    def tearDownClass(cls):cls.demo.temp.cleanup()

    def test_graph_only_has_configured_network_objects(self):
        state=self.demo.state();ids={n['id'] for n in state['graph']}
        self.assertNotIn('log',state['config']['sections']);self.assertNotIn('log',ids)
        self.assertEqual(state['config']['sections']['dns']['final'],'remote')
        self.assertLessEqual({'dns','dns-server[local]','dns-server[fakeip]','dns-server[remote]'},ids)
        self.assertIn('inbound[transparent]',ids)
        dns=self.demo.explain({'inbound':'transparent','destination':'1.1.1.1:53','network':'udp','protocol':'dns'})
        self.assertIn('hijack-dns',dns['decision'])
        self.assertEqual(sum(n['kind']=='rule-set' for n in state['graph']),5)
        self.assertTrue(all(not n['unresolved'] for n in state['graph']))

    def test_diagram_dns_references_and_real_routing(self):
        demo = Demo(BINARY, HERE/'diagram.yaml')
        try:
            nodes = {n['id']: n for n in demo.state()['graph']}
            self.assertIn('dns-server[fakeip]', nodes['dns']['dependencies'])
            self.assertIn('dns-server[real-dns]', nodes['dns']['dependencies'])
            self.assertTrue(all(not n['unresolved'] for n in nodes.values()))
            self.assertTrue(all(c['inbound'] == 'transparent' and c['trace'] for c in demo.connections))
            result = demo.explain({'inbound':'transparent','destination':'youtube.com:443','network':'tcp','protocol':'tls'})
            self.assertIn('vless-1', result['decision'])
            dns = demo.explain({'inbound':'transparent','destination':'192.168.1.1:53','network':'udp','protocol':'dns'})
            self.assertIn('hijack-dns', dns['decision'])
        finally:
            demo.temp.cleanup()

    def test_examples_include_real_local_and_remote_sets(self):
        sets=self.demo.config['route']['rule_set']
        self.assertEqual(sum(s['type']=='local' for s in sets),3)
        self.assertEqual(sum(s['type']=='remote' for s in sets),2)
        for s in sets:
            if s['type']=='remote':self.assertTrue(s['url'].startswith('https://rules.example.com/'))
        offline=self.demo.runtime.read_text()
        self.assertNotIn('remote: https://',offline);self.assertEqual(offline.count('    file: '),5)

    def test_ten_synthetic_samples_have_real_trace_results(self):
        c=self.demo.state()['connections'];self.assertEqual(len(c),10)
        self.assertTrue(all(x['synthetic'] and x['trace'] for x in c))
        self.assertEqual(c[0]['chain'],['ai','america']);self.assertEqual(c[0]['trace'][-1]['index'],5)
        self.assertEqual(c[1]['chain'],['ai','america'])
        self.assertEqual(c[2]['chain'],['direct']);self.assertEqual(c[2]['trace'][-1]['index'],4)
        self.assertEqual(c[4]['chain'],['media','main','europe'])
        self.assertEqual(c[6]['chain'],['direct'])
        self.assertTrue(c[7]['closed']);self.assertEqual(c[7]['chain'],['reject'])
        self.assertEqual(c[9]['chain'],['main','europe'])

    def test_transparent_domains_arrive_through_fakeip(self):
        c={x['id']:x for x in self.demo.state()['connections']}
        self.assertEqual(c['demo-02']['fake'],'198.18.0.4:443');self.assertEqual(c['demo-02']['original'],c['demo-02']['fake'])
        self.assertEqual(c['demo-02']['destination'],'claude.ai:443')
        self.assertIsNone(c['demo-01']['fake']);self.assertIsNone(c['demo-06']['fake'])

    def test_snapshots_match_their_hashes(self):
        data=json.loads((HERE/'rule-sets/snapshots.json').read_text())
        for record in data['files']:
            path=HERE/'rule-sets'/record['file']
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),record['sha256'],path.name)

    def test_simulator_uses_rules_and_reports_bad_inputs(self):
        result=self.demo.explain({'inbound':'local','destination':'ads.example.org:443','network':'tcp','protocol':'tls'})
        self.assertTrue(result['decision'].startswith('reject'));self.assertEqual(len(result['trace']),2)
        with self.assertRaisesRegex(ValueError,'inbound not found'):
            self.demo.explain({'inbound':'not-configured','destination':'example.org:443'})

if __name__=='__main__':unittest.main()
