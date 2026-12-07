/**
 * The 1Q Windows installer's register_on_server, taken from the real install-v2-agent-windows.py (a Python process)
 * and booted as printed on a fleet-policy staging service: the device entry carries no kinds (a fleet policy owns
 * them, FLEET_POLICY_OWNS_DEVICE_KINDS otherwise), and the fleet entry gives 1Q exactly the installer's kinds.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {StagingSqlite} from './staging-sqlite.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {stagingConfigFromEnv,createStagingService} from './staging-server.mjs';

// Windows has no real `python3` (only a Store alias stub); honour PYTHON for CI matrices.
const PYTHON_EXE=process.env.PYTHON||(process.platform==='win32'?'python':'python3');
const INSTALLER=fileURLToPath(new URL('./install-v2-agent-windows.py',import.meta.url));
const Q='DESKTOP-1QGT8D6',MAC='Oui-MacStudio.local',EEM='DESKTOP-EEMFO3L';
const PLACEHOLDER='<same tenantId as the Mac>';
const sha=b=>createHash('sha256').update(b).digest('hex');
const token=()=>randomBytes(32).toString('base64url');

// Loads the installer as a module (its main() does not run) and prints registration() with the kinds prepare() uses.
const PRINT_REGISTRATION=[
  'import importlib.util,json,sys',
  "s=importlib.util.spec_from_file_location('rian_install',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
  "k=m.BASE_KINDS+([m.FLEET_INVENTORY] if sys.argv[4]=='1' else [])",
  'print(json.dumps({"kinds":k,"reg":m.registration(sys.argv[2],sys.argv[3],k)}))'].join('\n');

function installerRegistration(digest,withFleetInventory){
  const r=spawnSync(PYTHON_EXE,['-I','-c',PRINT_REGISTRATION,INSTALLER,Q,digest,withFleetInventory?'1':'0'],{encoding:'utf8'});
  assert.equal(r.status,0,'python failed: '+(r.stderr||r.error));
  return JSON.parse(r.stdout);
}

// The one value the owner fills in: the Mac's tenant. Everything else stays as printed.
const asOwnerFillsIn=reg=>JSON.parse(JSON.stringify(reg).replaceAll(JSON.stringify(PLACEHOLDER),'"A"'));

function stageEnv(reg,{ownerToken,deny=[EEM]}){
  const macFleet={id:MAC,hostname:MAC,status:'ACTIVE',maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']};
  return {RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_ALLOW_FLEET:'1',RIAN_STAGE_STORAGE_INVENTORY:'1',RIAN_STAGE_ALLOW_DIAGNOSTICS:'1',
    RIAN_STAGE_STORAGE_INVENTORY_DEVICE:MAC,RIAN_STAGE_PUBLIC_URL:'https://rian-1q.example.test',RIAN_STAGE_FORM_SECRET:randomBytes(32).toString('hex'),
    RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify([{id:'oa',tenantId:'A',kind:'owner',tokenSha256:sha(ownerToken)},
      {id:'ob',tenantId:'B',kind:'owner',tokenSha256:sha(token())},reg.principal]),
    RIAN_STAGE_DEVICES_JSON:JSON.stringify([{id:MAC,tenantId:'A'},{id:'pcB',tenantId:'B'},reg.device]),
    RIAN_STAGE_APPROVERS_JSON:JSON.stringify([{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-1q')}]),
    RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify({version:1,denylist:{deviceIds:deny},devices:[macFleet,reg.fleet_device]})};
}

for(const withFleetInventory of [false,true]){
  test('1Q installer registration boots a fleet-policy stage as printed'+(withFleetInventory?' (with --fleet-denylist)':''),async t=>{
    const {kinds,reg:printed}=installerRegistration(sha(token()),withFleetInventory);
    assert.deepEqual(kinds,withFleetInventory?['storage.inventory','diag.wait','fleet.inventory']:['storage.inventory','diag.wait']);
    assert.deepEqual(printed.device,{id:Q,tenantId:PLACEHOLDER},'the device entry carries no kinds');
    assert.deepEqual(printed.fleet_device.allowedKinds,kinds,'the fleet entry carries exactly the agent\'s kinds');
    const reg=asOwnerFillsIn(printed);
    const dir=mkdtempSync(join(tmpdir(),'rian-1q-boot-'));
    const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
    t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
    const boot=(r,opts)=>createStagingService({store,config:stagingConfigFromEnv(stageEnv(r,opts))});

    // What the installer printed before this fix: kinds on the device entry too. The stage refused to start.
    assert.throws(()=>boot({...reg,device:{...reg.device,allowedKinds:kinds}},{ownerToken:token()}),/FLEET_POLICY_OWNS_DEVICE_KINDS/);
    // 1Q on that stage's denylist: the owner decides first (WINDOWS-AGENT-INSTALL.md step 4).
    assert.throws(()=>boot(reg,{ownerToken:token(),deny:[EEM,Q]}),/FLEET_POLICY_DENIED_DEVICE_LISTED|FLEET_DENIED_DEVICE_REGISTERED/);

    const ownerToken=token();
    const {server}=boot(reg,{ownerToken});
    await new Promise(r=>server.listen(0,'127.0.0.1',r));
    t.after(()=>server.close());
    const url='http://127.0.0.1:'+server.address().port+'/v2/mcp';
    const tool=async(name,args)=>{
      const res=await fetch(url,{method:'POST',headers:{authorization:'Bearer '+ownerToken,'content-type':'application/json'},
        body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})});
      const r=(await res.json()).result;
      return r.isError?{error:r.content[0].text}:JSON.parse(r.content[0].text);
    };
    const {devices}=await tool('rian_v2_devices',{});
    assert.deepEqual([...devices.find(d=>d.device===Q).allowed_kinds].sort(),[...kinds].sort());
    // diag.wait declares no data class (private by default), so on a fleet stage it is sent as synthetic,
    // as WINDOWS-AGENT-INSTALL.md step 6 says; 1Q takes no private work.
    assert.equal((await tool('rian_v2_start_job',{device:Q,kind:'diag.wait',params:{seconds:5}})).error,'DATA_CLASS_NOT_ALLOWED');
    for(const args of [{kind:'storage.inventory',params:{}},{kind:'diag.wait',params:{seconds:5},fleet:{dataClass:'synthetic'}}]){
      const job=await tool('rian_v2_start_job',{device:Q,...args});
      assert.equal(job.state,'AWAITING_APPROVAL',args.kind+': '+JSON.stringify(job));
      assert.ok(job.approval_url,'every 1Q job waits for the owner');
    }
    assert.equal((await tool('rian_v2_start_job',{device:Q,kind:'mail.search',params:{query:'x',limit:1}})).error,'KIND_NOT_ALLOWED_FOR_DEVICE');
  });
}
