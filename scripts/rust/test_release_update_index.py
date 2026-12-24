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
            windows_manifest=json.dumps({**metadata(TARGETS[0]),'application':'agent-bridge-desktop-app',
                'binary':{'path':'agent-bridge-desktop-app.exe','sha256':hashlib.sha256(b'GUI').hexdigest()},
                'core_inspector':{'path':'agent-bridge.exe','sha256':hashlib.sha256(b'CLI').hexdigest()}}).encode()
            def write_windows(gui=b'GUI'):
                prefix=archives[0].stem+'/'
                with zipfile.ZipFile(archives[0],'w') as archive:
                    archive.writestr(prefix+'release-manifest.json',windows_manifest)
                    archive.writestr(prefix+'agent-bridge-desktop-app.exe',gui)
                    archive.writestr(prefix+'agent-bridge.exe',b'CLI')
            write_windows()
            windows_build=root/'windows-build.json'
            desktop={'archive':str(archives[0]),'sha256':digest(archives[0]),'manifest_sha256':hashlib.sha256(windows_manifest).hexdigest()}
            windows_build.write_text(json.dumps({'status':'packaged','source':SOURCE,**desktop}),encoding='utf-8')
            windows_qualification=root/'windows-package-receipt.json'
            windows_qualification.write_text(json.dumps({'state':'packages-and-preflight-passed-not-promoted','head':SOURCE['commit'],
                'tree':SOURCE['tree'],'channel':'stable','exit_code':0,'desktop':{**desktop,'build_receipt_sha256':digest(windows_build),
                'gui_sha256':hashlib.sha256(b'GUI').hexdigest(),'cli_sha256':hashlib.sha256(b'CLI').hexdigest()}}),encoding='utf-8')
            receipts=[]
            for i in (1,2):
                archives[i].write_bytes(f'exact {TARGETS[i]} fixture'.encode())
                receipt=root/(str(i)+'-receipt.json'); receipts.append(receipt)
                receipt.write_text(json.dumps({**metadata(TARGETS[i]),'status':'packaged','release_status':'candidate',
                    'archive':NAMES[i],'sha256':digest(archives[i]),'smoke':{'result':'pass','companion':{'result':'pass','exit_code':0,'stdout':'agent-bridge 2.12.0\n'}}}),encoding='utf-8')
            promotion=root/'staged-assets.json'
            promotion.write_text(json.dumps({'candidate':SOURCE['commit'],'tree':SOURCE['tree'],
                'status':'eight-archives-staged-and-rehashed-not-promoted','missing_windows':[],
                'assets':[{'file':p.name,'sha256':digest(p),'size':p.stat().st_size} for p in archives]}),encoding='utf-8')
            out=root/'update-v1.json'
            args=[sys.executable,'-B',str(SCRIPT),'--windows',str(archives[0]),'--windows-receipt',str(windows_build),
                '--windows-qualification',str(windows_qualification),'--promotion',str(promotion),
                '--macos',str(archives[1]),'--macos-receipt',str(receipts[0]),'--linux',str(archives[2]),'--linux-receipt',str(receipts[1]),'--output',str(out)]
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
            good=promotion.read_bytes(); pending=json.loads(good); pending['missing_windows']=['missing proof']
            promotion.write_text(json.dumps(pending),encoding='utf-8')
            result=run(); self.assertIn('promotion qualification is incomplete',result.stderr)
            self.assertNotEqual(result.returncode,0); self.assertFalse(out.exists())
            promotion.write_bytes(good)
            original_windows=archives[0].read_bytes(); write_windows(b'swapped GUI')
            changed=json.loads(good); changed['assets'][0].update(sha256=digest(archives[0]),size=archives[0].stat().st_size)
            promotion.write_text(json.dumps(changed),encoding='utf-8')
            result=run(); self.assertIn('Windows archive differs from its exact build and qualification receipts',result.stderr)
            self.assertNotEqual(result.returncode,0); self.assertFalse(out.exists())
            archives[0].write_bytes(original_windows); promotion.write_bytes(good)
            with zipfile.ZipFile(archives[0],'a') as archive: archive.writestr('release-manifest.json',windows_manifest)
            result=run(); self.assertIn('Windows release manifest missing or ambiguous',result.stderr)
            self.assertNotEqual(result.returncode,0); self.assertFalse(out.exists())
            archives[0].write_bytes(original_windows)
            good=windows_build.read_bytes(); wrong=json.loads(good); wrong['manifest_sha256']='0'*64
            windows_build.write_text(json.dumps(wrong),encoding='utf-8')
            qualification_before=windows_qualification.read_bytes(); qualification=json.loads(qualification_before)
            qualification['desktop'].update(manifest_sha256='0'*64,build_receipt_sha256=digest(windows_build))
            windows_qualification.write_text(json.dumps(qualification),encoding='utf-8')
            result=run(); self.assertIn('Windows archive differs from its exact build and qualification receipts',result.stderr)
            self.assertNotEqual(result.returncode,0); self.assertFalse(out.exists())
            windows_build.write_bytes(good); windows_qualification.write_bytes(qualification_before)
            archives[1].write_bytes(b'changed archive')
            self.assertNotEqual(run().returncode,0); self.assertFalse(out.exists())

if __name__=='__main__':unittest.main()
