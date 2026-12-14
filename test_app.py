import os,tempfile,unittest,threading,urllib.request,urllib.error,urllib.parse,base64
import app
class Test(unittest.TestCase):
 def test_http(self):
  with tempfile.TemporaryDirectory() as d:
   app.DB=d+'/test.db'; app.PASSWORD='test-password-long'; app.init()
   srv=app.ThreadingHTTPServer(('127.0.0.1',0),app.Handler); t=threading.Thread(target=srv.serve_forever,daemon=True); t.start(); base=f'http://127.0.0.1:{srv.server_port}'
   auth={'Authorization':'Basic '+base64.b64encode(f'{app.USER}:{app.PASSWORD}'.encode()).decode()}
   def get(path,headers={}): return urllib.request.urlopen(urllib.request.Request(base+path,headers=headers)).read().decode()
   def post(path,**data): return urllib.request.urlopen(urllib.request.Request(base+path,urllib.parse.urlencode(dict(data,csrf=app.csrf()),doseq=True).encode(),auth)).read().decode()
   try:
    for s in ('block-1','block-2'): post('/list',slug=s,title=s)
    post('/entry',value='192.0.2.0/24',lists=['block-1']); post('/entry',value='192.0.2.128/25',lists=['block-1','block-2']); post('/entry',value='2001:db8::1',lists=['block-2']); post('/publish',slug='block-1'); post('/publish',slug='block-2')
    self.assertEqual(get('/feeds/block-1/ipv4.txt'),'192.0.2.0/24\n'); self.assertEqual(get('/feeds/block-2/ipv4.txt'),'192.0.2.128/25\n'); self.assertEqual(get('/feeds/block-2/ipv6.txt'),'2001:db8::1/128\n')
    post('/import',format='TXT',data='198.51.100.1-198.51.100.3 # test',lists=['block-1']); self.assertEqual(get('/feeds/block-1/ipv4.txt'),'192.0.2.0/24\n'); post('/publish',slug='block-1'); self.assertIn('198.51.100.2/31',get('/feeds/block-1/ipv4.txt')); post('/rollback',slug='block-1',version=1); self.assertEqual(get('/feeds/block-1/ipv4.txt'),'192.0.2.0/24\n')
    with self.assertRaises(urllib.error.HTTPError) as e: get('/')
    self.assertEqual(e.exception.code,401)
    page=post('/import',format='TXT',data='203.0.113.1\n185,12,10,0/24\n192.0.2.О\ninvalid\n2001:dbg::1',lists=['block-1','block-2'])
    self.assertIn('192.0.2.О',page); self.assertNotIn('185,12,10,0/24',page)
    app.init()
    with app.db() as c:
     rows=c.execute('SELECT * FROM pending ORDER BY id').fetchall()
     self.assertEqual(len(rows),3)
     self.assertEqual(rows[0]['suggestion'],'192.0.2.0/32')
     self.assertEqual(rows[2]['suggestion'],'')
     self.assertEqual(c.execute("SELECT count(*) FROM membership m JOIN entries e ON e.id=m.entry WHERE e.value='185.12.10.0/24'").fetchone()[0],2)
    with self.assertRaises(urllib.error.HTTPError) as e: post('/publish',slug='block-1')
    self.assertEqual(e.exception.code,400)
    post('/resolve',id=rows[0]['id'],value='bad')
    self.assertIn('192.0.2.О',get('/pending',auth))
    post('/resolve',id=rows[0]['id'],value='192.0.2.0')
    post('/skip',id=rows[1]['id']); post('/skip',id=rows[2]['id'])
    self.assertIn('Требуют внимания: 0',get('/pending',auth))
    self.assertEqual(get('/feeds/block-1/ipv4.txt'),'192.0.2.0/24\n')
    post('/publish',slug='block-1'); self.assertIn('185.12.10.0/24',get('/feeds/block-1/ipv4.txt'))
   finally: srv.shutdown(); srv.server_close(); t.join()
if __name__=='__main__': unittest.main()
