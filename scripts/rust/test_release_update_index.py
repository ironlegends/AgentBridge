from pathlib import Path
import hashlib,json,subprocess,sys,tempfile,unittest,zipfile

SCRIPT=Path(__file__).with_name('release-update-index.py')
SOURCE={'commit':'a'*40,'tree':'b'*40}
VERSION='2.12.0'
TARGETS=('x86_64-pc-windows-msvc','aarch64-apple-darwin','x86_64-unknown-linux-gnu')
NAMES=('agent-bridge-2.12.0-windows-x64-aaaaaaaaaaaa.zip',
       'agent-bridge-desktop-2.12.0-aarch64-apple-darwin-aaaaaaaaaaaa.zip',
       'agent-bridge-desktop-2.12.0-x86_64-unknown-linux-gnu-aaaaaaaaaaaa.deb')

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

class UpdateIndex(unittest.TestCase):
    def test_only_exact_stable_desktop_packages_form_the_index(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); archives=[root/name for name in NAMES]
            def metadata(target):
                return {'schema':1,'source':SOURCE,'version':VERSION,'core_schema_version':8,
                        'build':{'target':target,'release_channel':'stable','profile':'release','locked':True,'offline':True}}
            with zipfile.ZipFile(archives[0],'w') as archive:
                archive.writestr('release-manifest.json',json.dumps({**metadata(TARGETS[0]),'application':'agent-bridge-desktop-app'}))
            receipts=[]
            for i in (1,2):
                archives[i].write_bytes(f'exact {TARGETS[i]} fixture'.encode())
                receipt=root/(str(i)+'-receipt.json'); receipts.append(receipt)
                receipt.write_text(json.dumps({**metadata(TARGETS[i]),'status':'packaged','release_status':'candidate',
                    'archive':NAMES[i],'sha256':digest(archives[i]),'smoke':{'result':'pass','companion':{'result':'pass','exit_code':0,'stdout':'agent-bridge 2.12.0\n'}}}),encoding='utf-8')
            out=root/'update-v1.json'
            args=[sys.executable,'-B',str(SCRIPT),'--windows',str(archives[0]),'--macos',str(archives[1]),'--macos-receipt',str(receipts[0]),'--linux',str(archives[2]),'--linux-receipt',str(receipts[1]),'--output',str(out)]
            def run(): return subprocess.run(args,capture_output=True,text=True,timeout=15)
            result=run()
            self.assertEqual(result.returncode,0,result.stderr)
            index=json.loads(out.read_bytes())
            self.assertEqual(index,{'schema':1,'version':VERSION,'channel':'stable','source':SOURCE,'core_schema_version':8,
                'packages':[{'target':target,'name':name,'bytes':p.stat().st_size,'sha256':digest(p)} for target,name,p in zip(TARGETS,NAMES,archives)]})
            original=out.read_bytes(); self.assertNotEqual(run().returncode,0); self.assertEqual(out.read_bytes(),original)
            out.unlink()
            good=receipts[0].read_bytes(); data=json.loads(good)
            for key,value in [('source',{'commit':'c'*40,'tree':'b'*40}),('build',{**data['build'],'release_channel':'development'}),('sha256','0'*64),('smoke',{'result':'failed'})]:
                with self.subTest(key=key):
                    receipts[0].write_text(json.dumps({**data,key:value}),encoding='utf-8')
                    self.assertNotEqual(run().returncode,0)
                    self.assertFalse(out.exists())
            receipts[0].write_bytes(good)
            archives[1].write_bytes(b'changed archive')
            self.assertNotEqual(run().returncode,0); self.assertFalse(out.exists())

if __name__=='__main__':unittest.main()
