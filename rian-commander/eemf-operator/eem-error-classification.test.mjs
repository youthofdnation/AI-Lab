import test from 'node:test';
import assert from 'node:assert/strict';
// The gateway's explicit test mode never starts its Bun server or loads secrets.
globalThis.Bun={env:{RIAN_TEST_MODE:'1'}};
const {classifyEemfFailure:classify,eemfFailureGuidance:guide}=await import('./gateway.ts');

test('classify device switch, shell policy and PowerShell execution policy separately',()=>{
 for(const [error,expected] of [
  ['Shell execution disabled','AGENT_SHELL_DISABLED'],
  ['PowerShell is not allowed by agent policy','AGENT_SHELL_DISABLED'],
  ['cmd.exe blocked','AGENT_SHELL_DISABLED'],
  ['running scripts is disabled on this system','POWERSHELL_EXECUTION_POLICY_DENIED'],
  ['PSSecurityException','POWERSHELL_EXECUTION_POLICY_DENIED'],
  ['Executable not permitted','AGENT_COMMAND_DENIED'],
  ['can_exec is not enabled','AGENT_EXECUTION_DISABLED'],
  ['can_exec=false','AGENT_EXECUTION_DISABLED'],
  ['Execution disabled','AGENT_EXECUTION_DISABLED'],
  ['feature disabled','AGENT_FEATURE_DISABLED_UNCONFIRMED'],
  ['untrusted private details','AGENT_REJECTED_UNCLASSIFIED'],
 ])assert.equal(classify({ok:false,error}),expected,error);
});
test('explicit reason takes precedence, process errors stay process results and no exception text leaks',()=>{
 assert.equal(classify({ok:false,reason_code:'AGENT_SHELL_DISABLED',error:'private details'}),'AGENT_SHELL_DISABLED');
 assert.equal(classify({ok:true,result:{exit_code:1}}),'NONE');
 assert.equal(classify({ok:false,error:'Job pending 123'}),'RELAY_JOB_PENDING_UNCONFIRMED');
 assert.equal(classify({ok:false,error:'socket hang up'}),'TRANSPORT_FAILURE');
 assert.match(guide('AGENT_SHELL_DISABLED'),/우회하지 말고/);
 assert.match(guide('AGENT_FEATURE_DISABLED_UNCONFIRMED'),/반복 승인/);
});
