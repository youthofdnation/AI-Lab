// A shared /mobile URL is an invitation, never evidence of the current device.
// Hints affect only the picker. The server verifies every credential and scope.
function onIPad(nav){
  return /iPad/i.test(nav.userAgent)||(/Macintosh/i.test(nav.userAgent)&&nav.maxTouchPoints>1);
}
function onHandset(nav){
  const platform=nav.userAgentData?.platform||'';
  if(/Windows|Chrome OS/i.test(platform)||/Windows NT|CrOS/i.test(nav.userAgent))return false;
  if(/Android|iOS/i.test(platform)||/Android|iPhone|iPad|iPod/i.test(nav.userAgent))return true;
  return nav.userAgentData?.mobile===true||onIPad(nav);
}
const ipadMode=typeof navigator!=='undefined'&&onIPad(navigator);
const phoneMode=typeof navigator!=='undefined'&&onHandset(navigator);
const picker=document.getElementById('memory-auth-device');
const routeInfo=document.getElementById('memory-auth-info');
const shareButton=document.getElementById('memory-share');
const preferenceKey='rian-owner-picker-v2';
const routes={
  key:{mode:'desktop-key',hint:'security-key',attachment:'cross-platform',label:'보안키',
    describe:'승인할 때 PC에 연결한 보안키를 터치하세요. 키에 따라 PIN을 요청할 수 있어요.'},
  local:{mode:'desktop-local',hint:'client-device',attachment:'platform',label:'이 PC',
    describe:'Windows Hello 또는 Touch ID로 본인을 확인하세요.'},
  phone:{mode:'phone',hint:'client-device',attachment:'platform',label:ipadMode?'iPad Face ID · Touch ID':'지문·기기 인증',
    describe:ipadMode?'인증 창이 뜨면 iPad의 Face ID 또는 Touch ID로 본인을 확인하세요.':'인증 창이 뜨면 휴대폰의 지문 센서에 손가락을 대세요. 기기 설정에 따라 얼굴이나 화면 잠금으로 확인할 수 있어요.'},
  hybrid:{mode:'desktop-hybrid',hint:'hybrid',label:'연결된 휴대전화',
    describe:'현재 PC에서 열렸습니다. 연결된 휴대전화로 확인하거나 휴대폰에서 권한센터를 여세요.'},
  auto:{mode:'desktop',label:'패스키',describe:'브라우저에서 사용할 패스키를 선택하세요.'}
};
function selectedMethod(){
  if(phoneMode)return routes.phone;
  const value=picker?.value;
  return ['key','local','hybrid','auto'].includes(value)?routes[value]:routes.key;
}
function selectedRoute(){return selectedMethod().mode;}
function initOwnerDevice(loginButton,notify,shareUrl){
  function describeRoute(){
    const method=selectedMethod();
    if(routeInfo)routeInfo.textContent=method.describe;
    if(loginButton&&picker)loginButton.textContent=method===routes.hybrid?'연결된 휴대전화로 PC 로그인':
      method===routes.phone?'지문·기기 인증으로 로그인':method===routes.key?'보안키로 로그인':
      method===routes.local?'이 PC에서 인증':'패스키로 로그인';
    document.querySelectorAll?.('[data-method-label]').forEach(n=>{n.textContent=method.label;});
  }
  if(picker){
    const desktop=document.getElementById('memory-desktop');
    if(desktop)desktop.hidden=phoneMode;
    const address=document.getElementById('memory-address');
    if(address)address.textContent=shareUrl;
    if(!phoneMode){
      let preference='';
      try{preference=localStorage.getItem(preferenceKey)||'';}catch{}
      if(!preference)try{preference=sessionStorage.getItem('rian-memory-picker')||'';}catch{}
      picker.value=['key','local','hybrid','auto'].includes(preference)?preference:shareUrl&&location.hash==='#phone'?'hybrid':'key';
      picker.addEventListener('change',()=>{
        if(!['key','local','hybrid','auto'].includes(picker.value))picker.value='key';
        try{localStorage.setItem(preferenceKey,picker.value);}catch{}
        try{sessionStorage.setItem('rian-memory-picker',picker.value);}catch{}
        describeRoute();
      });
      if(shareButton&&shareUrl&&typeof navigator!=='undefined'&&typeof navigator.share==='function'){
        shareButton.hidden=false;
        shareButton.addEventListener('click',async()=>{
          try{await navigator.share({title:'리안 권한센터',url:shareUrl});}
          catch(error){if(error.name!=='AbortError')notify('아래 주소를 휴대전화 브라우저에서 열 수 있습니다.',true);}
        });
      }
    }
    describeRoute();
  }
}
// Hints are a browser preference only. Do not mint, filter or substitute credential IDs.
function deviceOptions(options,{register=false,phoneOnly=false,method=selectedMethod()}={}){
  if(phoneOnly)method=routes.phone;
  const request={...options,timeout:180000};
  if(method.hint)request.hints=[method.hint];
  if(register){
    request.authenticatorSelection={...request.authenticatorSelection,residentKey:'required',userVerification:'required'};
    if(method.attachment)request.authenticatorSelection.authenticatorAttachment=method.attachment;
  }else{
    request.userVerification='required';
    if(method.hint&&request.allowCredentials){
      // Transport metadata can be stale on another device or for a synced passkey.
      request.allowCredentials=request.allowCredentials.map(({id,type})=>({id,type}));
    }
  }
  return request;
}
function waitingFor(method){
  return method===routes.phone?(ipadMode?'iPad에서 Face ID 또는 Touch ID로 확인하세요.':'휴대폰에서 지문이나 기기 잠금으로 확인하세요.'):
    method===routes.key?'보안키에 불이 들어오면 터치하세요.':method===routes.local?'이 PC에서 본인 인증을 완료하세요.':
    method===routes.hybrid?'연결된 휴대전화에서 확인하세요.':'브라우저에서 패스키를 선택하세요.';
}
function interrupted(error){
  return ['NotAllowedError','AbortError'].includes(error.name)||error.code==='ERROR_CEREMONY_ABORTED'||error.code==='ERROR_USER_CANCELLED';
}
function retryAdvice(){
  return phoneMode?'휴대폰에 등록한 패스키와 화면 잠금을 확인한 뒤 다시 눌러 주세요.':
    '보안키가 없으면 인증 방법에서 이 PC 또는 다른 패스키를 선택하세요.';
}
