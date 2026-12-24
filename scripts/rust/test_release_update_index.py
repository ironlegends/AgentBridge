from pathlib import Path
import hashlib,json,subprocess,sys,tempfile,unittest,zipfile
import test_qualification_inventory as existing

SCRIPT=Path(__file__).with_name('release-update-index.py')
VERSION='2.12.0'
TARGETS=('x86_64-pc-windows-msvc','x86_64-unknown-linux-gnu','aarch64-apple-darwin')


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


class UpdateIndex(unittest.TestCase):
    def test_index_requires_exact_native_promotion_and_archives(self):
        source=tempfile.TemporaryDirectory(); self.addCleanup(source.cleanup)
        repo=Path(source.name).resolve()
        def git(*args): return subprocess.check_output(['git','-C',str(repo),*args],text=True).strip()
        git('init','-q'); (repo/'README').write_text('fixture',encoding='utf-8'); git('add','README')
        git('-c','user.name=fixture','-c','user.email=fixture@example.invalid','-c','commit.gpgsign=false','commit','-qm','fixture')
        candidate,tree=git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}')
        previous=existing.CANDIDATE; existing.CANDIDATE=candidate
        fixture=existing.QualificationGateTests(); fixture.setUp(); self.addCleanup(fixture.doCleanups)
        try: promotion=fixture.promotion_fixture(tree)
        finally: existing.CANDIDATE=previous
        root=fixture.root.resolve(); promotion_path=root/'promotion.json'; out=root/'update-v1.json'
        names=(f'agent-bridge-{VERSION}-windows-x64-{candidate[:12]}.zip',
               f'agent-bridge-desktop-{VERSION}-{TARGETS[1]}-{candidate[:12]}.deb',
               f'agent-bridge-desktop-{VERSION}-{TARGETS[2]}-{candidate[:12]}.zip')
        manifest=None; records=[]
        def save_promotion(): promotion_path.write_text(json.dumps(promotion),encoding='utf-8')
        def rebind(i,native,report):
            native['build_receipt']=fixture.proof(native['build_receipt']['file'],report)
            promotion['platforms'][i]=fixture.proof(promotion['platforms'][i]['file'],native)
            save_promotion()
        for i,ref in enumerate(promotion['platforms']):
            native=json.loads((root/ref['file']).read_bytes()); report=json.loads((root/native['build_receipt']['file']).read_bytes())
            archive=root/names[i]; metadata={'schema':1,'version':VERSION,'core_schema_version':8}
            if i==0:
                manifest=json.dumps({**metadata,'source':report['source'],'build':{'target':TARGETS[i],'release_channel':'stable','profile':'release','locked':True,'offline':True},'application':'agent-bridge-desktop-app'}).encode()
                with zipfile.ZipFile(archive,'w') as z:
                    z.writestr(archive.stem+'/release-manifest.json',manifest); z.writestr(archive.stem+'/agent-bridge-desktop-app.exe',b'GUI')
                report.update(archive=str(archive),sha256=digest(archive),manifest_sha256=hashlib.sha256(manifest).hexdigest())
            else:
                archive.write_bytes(f'exact {TARGETS[i]} fixture'.encode())
                report.update(**metadata,archive=archive.name,sha256=digest(archive),release_status='candidate',
                              smoke={'result':'pass','companion':{'result':'pass','exit_code':0,'stdout':'agent-bridge 2.12.0\n'}})
            native['archive']={'file':archive.name,'sha256':digest(archive)}; rebind(i,native,report)
            records.append((native,report,archive))
        args=[sys.executable,'-B',str(SCRIPT),'--repo',str(repo),'--promotion',str(promotion_path),'--output',str(out)]
        def run(): return subprocess.run(args,capture_output=True,text=True,timeout=15)
        def reject(message):
            result=run(); self.assertNotEqual(result.returncode,0); self.assertIn(message,result.stderr); self.assertFalse(out.exists())
        result=run(); self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(out.read_bytes()),{'schema':1,'version':VERSION,'channel':'stable','source':{'commit':candidate,'tree':tree},'core_schema_version':8,
            'packages':[{'target':target,'name':p.name,'bytes':p.stat().st_size,'sha256':digest(p)} for target,(_,_,p) in zip(TARGETS,records)]})
        before=out.read_bytes(); self.assertNotEqual(run().returncode,0); self.assertEqual(out.read_bytes(),before); out.unlink()
        # A mutable staging checklist is not a native qualification.
        promotion_path.write_text(json.dumps({'candidate':candidate,'tree':tree,'missing_windows':[],'assets':[]}),encoding='utf-8')
        reject('Invalid promotion fields'); save_promotion()
        native,report,archive=records[0]; native['status']='cross-compiled'; rebind(0,native,report)
        reject('not native-tested'); native['status']='native-tested'; rebind(0,native,report)
        assert manifest is not None
        original=archive.read_bytes()
        with zipfile.ZipFile(archive,'w') as z:
            z.writestr(archive.stem+'/release-manifest.json',manifest); z.writestr(archive.stem+'/agent-bridge-desktop-app.exe',b'swapped GUI')
        reject('Archive differs from official packaging receipt'); archive.write_bytes(original)
        # Even if a new report and native receipt bind the ZIP, a root-level manifest alias is invalid.
        with zipfile.ZipFile(archive,'a') as z: z.writestr('release-manifest.json',manifest)
        archive_hash=digest(archive); native['archive']['sha256']=archive_hash; report['sha256']=archive_hash; rebind(0,native,report)
        reject('Windows release manifest missing or ambiguous')
        archive.write_bytes(original); native['archive']['sha256']=digest(archive); report['sha256']=digest(archive); rebind(0,native,report)
        native,report,_=records[1]; report['core_schema_version']=9; rebind(1,native,report)
        reject('desktop packages disagree on release identity')
        report['core_schema_version']=8; rebind(1,native,report)
        (repo/'README').write_text('changed',encoding='utf-8'); reject('Promotion requires the clean exact candidate checkout')


if __name__=='__main__':unittest.main()
