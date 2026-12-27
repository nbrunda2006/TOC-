// URL Verification Using Finite Automata - interactive state trace

const $ = id => document.getElementById(id);
let analysis = null;
let stepIndex = 0;
let timer = null;

const stateInfo = {
  START:"Initial state. The validator receives the complete URL.",
  H:"The first character h of the protocol has been read.",
  HT:"The protocol prefix ht has been recognized.",
  HTT:"The protocol prefix htt has been recognized.",
  HTTP:"The HTTP protocol has been recognized.",
  HTTPS:"The HTTPS protocol has been recognized.",
  COLON:"The colon after the protocol has been recognized.",
  SLASH1:"The first slash in :// has been read.",
  SLASH2:"The second slash in :// has been read.",
  HOST_START:"Host checking begins. The host may be a domain, IPv4 or IPv6 address.",
  DOMAIN_START:"The host is classified for domain-name validation.",
  DOMAIN_BODY:"The domain labels and characters are checked.",
  DOMAIN_VALID:"The domain name passes the implemented checks.",
  IPV4_START:"The host is checked as an IPv4 address.",
  IPV4_VALID:"The IPv4 address has four valid octets in the range 0–255.",
  IPV6_START:"The bracketed host is checked as an IPv6 address.",
  IPV6_VALID:"The IPv6 address passes the implemented checks.",
  PORT:"The optional port is checked and must be between 1 and 65535.",
  PATH_QUERY_FRAGMENT:"The optional path, query or fragment is checked.",
  ACCEPT:"All implemented checks passed. The URL is accepted.",
  DEAD:"A validation check failed. The URL is rejected."
};

function validIPv4(ip){
  const parts=ip.split(".");
  return parts.length===4 && parts.every(p=>/^\d{1,3}$/.test(p) &&
    !(p.length>1 && p.startsWith("0")) && Number(p)>=0 && Number(p)<=255);
}
function validIPv6(ip){
  if(!ip || ip.includes(":::") || (ip.match(/::/g)||[]).length>1) return false;
  const compressed=ip.includes("::"), groups=ip.split(":");
  if(!compressed && groups.length!==8) return false;
  if(compressed && groups.length>8) return false;
  if(!groups.every(g=>g==="" || /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  return compressed ? groups.filter(Boolean).length<8 : groups.every(Boolean);
}
function validDomain(domain){
  if(domain.length>253) return false;
  const labels=domain.split(".");
  return labels.length>=2 && labels.every(label=>label.length>=1 && label.length<=63 &&
    /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label)) &&
    /^[a-zA-Z]{2,}$/.test(labels[labels.length-1]);
}
function validPort(port){return /^\d+$/.test(port) && Number(port)>=1 && Number(port)<=65535;}
function validSuffix(suffix){
  return !/\s/.test(suffix) && !/[<>"\\{}|^`]/.test(suffix) && !/%(?![0-9a-fA-F]{2})/.test(suffix);
}

function analyseURL(raw){
  const input=raw.trim(), history=[];
  const add=s=>history.push(s);
  const fail=message=>{add("DEAD");return {valid:false,message,history};};
  if(!input) return {valid:false,message:"Please enter a URL.",history:[]};

  add("START");
  const protocolMatch=input.match(/^(https?):\/\//i);
  if(!protocolMatch) return fail("URL must start with http:// or https://");
  const protocol=protocolMatch[1].toLowerCase();
  add("H");add("HT");add("HTT");add("HTTP");
  if(protocol==="https") add("HTTPS");
  add("COLON");add("SLASH1");add("SLASH2");add("HOST_START");

  const rest=input.substring(protocolMatch[0].length);
  const splitAt=rest.search(/[/?#]/);
  const authority=splitAt<0?rest:rest.substring(0,splitAt);
  const suffix=splitAt<0?"":rest.substring(splitAt);
  if(!authority) return fail("Host name or IP address is missing.");
  if(!validSuffix(suffix)) return fail("Invalid characters or percent encoding in path, query or fragment.");

  let host="",port="";
  if(authority.startsWith("[")){
    const close=authority.indexOf("]");
    if(close<0) return fail("IPv6 address must end with ].");
    host=authority.slice(1,close);
    const tail=authority.slice(close+1);
    if(tail){
      if(!tail.startsWith(":")) return fail("Invalid text after IPv6 address.");
      port=tail.slice(1);
      if(!validPort(port)) return fail("Invalid port number. Use 1–65535.");
    }
    add("IPV6_START");
    if(!validIPv6(host)) return fail("Invalid IPv6 address.");
    add("IPV6_VALID");
  }else{
    if(authority.includes("@")) return fail("User information is not supported.");
    if((authority.match(/:/g)||[]).length>1) return fail("IPv6 addresses must be enclosed in square brackets.");
    const colon=authority.lastIndexOf(":");
    if(colon>=0){host=authority.slice(0,colon);port=authority.slice(colon+1);if(!validPort(port))return fail("Invalid port number. Use 1–65535.");}
    else host=authority;
    if(validIPv4(host)){add("IPV4_START");add("IPV4_VALID");}
    else if(validDomain(host)){add("DOMAIN_START");add("DOMAIN_BODY");add("DOMAIN_VALID");}
    else return fail("Invalid domain name or IPv4 address.");
  }
  if(port) add("PORT");
  if(suffix) add("PATH_QUERY_FRAGMENT");
  add("ACCEPT");
  return {valid:true,message:"All implemented URL checks passed.",history};
}

// Diagram layout: each directed connection is a real state transition.
const nodeLayout={
  START:[65,105],H:[180,105],HT:[295,105],HTT:[410,105],HTTP:[525,105],
  HTTPS:[525,215],COLON:[665,105],SLASH1:[790,105],SLASH2:[915,105],HOST_START:[915,225],
  DOMAIN_START:[650,370],IPV4_START:[915,370],IPV6_START:[1180,370],
  DOMAIN_BODY:[650,485],DOMAIN_VALID:[650,600],IPV4_VALID:[915,485],IPV6_VALID:[1180,485],
  PORT:[915,610],PATH_QUERY_FRAGMENT:[915,715],ACCEPT:[915,805],DEAD:[1180,715]
};
const edges=[
  ["START","H"],["H","HT"],["HT","HTT"],["HTT","HTTP"],
  ["HTTP","COLON"],["HTTP","HTTPS"],["HTTPS","COLON"],
  ["COLON","SLASH1"],["SLASH1","SLASH2"],["SLASH2","HOST_START"],
  ["HOST_START","DOMAIN_START"],["HOST_START","IPV4_START"],["HOST_START","IPV6_START"],
  ["DOMAIN_START","DOMAIN_BODY"],["DOMAIN_BODY","DOMAIN_VALID"],
  ["IPV4_START","IPV4_VALID"],["IPV6_START","IPV6_VALID"],
  ["DOMAIN_VALID","PORT"],["IPV4_VALID","PORT"],["IPV6_VALID","PORT"],
  ["DOMAIN_VALID","PATH_QUERY_FRAGMENT"],["IPV4_VALID","PATH_QUERY_FRAGMENT"],["IPV6_VALID","PATH_QUERY_FRAGMENT"],
  ["DOMAIN_VALID","ACCEPT"],["IPV4_VALID","ACCEPT"],["IPV6_VALID","ACCEPT"],
  ["PORT","PATH_QUERY_FRAGMENT"],["PORT","ACCEPT"],["PATH_QUERY_FRAGMENT","ACCEPT"],
  ["HOST_START","DEAD"],["DOMAIN_START","DEAD"],["DOMAIN_BODY","DEAD"],
  ["IPV4_START","DEAD"],["IPV6_START","DEAD"],["PORT","DEAD"],["PATH_QUERY_FRAGMENT","DEAD"]
];

function edgePath(a,b){
  const [x1,y1]=nodeLayout[a], [x2,y2]=nodeLayout[b];
  if(a==="HOST_START" && b==="DEAD") return `M ${x1+18} ${y1+8} Q 1080 260 ${x2} ${y2-23}`;
  if(a==="DOMAIN_VALID"||a==="IPV4_VALID"||a==="IPV6_VALID"){
    const midX=(x1+x2)/2;
    return `M ${x1} ${y1+22} Q ${midX} ${y1+58} ${x2} ${y2-24}`;
  }
  if(a===b) return "";
  if(Math.abs(x2-x1)<10) return `M ${x1} ${y1+24} L ${x2} ${y2-24}`;
  if(Math.abs(y2-y1)<10) return `M ${x1+28} ${y1} L ${x2-28} ${y2}`;
  const mx=(x1+x2)/2;
  return `M ${x1} ${y1+22} Q ${mx} ${(y1+y2)/2} ${x2} ${y2-24}`;
}
function drawDiagram(){
  const edgeLayer=$("diagramEdges"), nodeLayer=$("diagramNodes");
  edgeLayer.innerHTML=""; nodeLayer.innerHTML="";
  edges.forEach(([from,to])=>{
    const path=document.createElementNS("http://www.w3.org/2000/svg","path");
    path.setAttribute("d",edgePath(from,to));path.setAttribute("class","edge");
    path.dataset.from=from;path.dataset.to=to;edgeLayer.appendChild(path);
  });
  Object.entries(nodeLayout).forEach(([name,[x,y]])=>{
    const g=document.createElementNS("http://www.w3.org/2000/svg","g");
    g.setAttribute("class","node");g.dataset.state=name;
    const c=document.createElementNS("http://www.w3.org/2000/svg","circle");
    c.setAttribute("cx",x);c.setAttribute("cy",y);c.setAttribute("r",name==="ACCEPT"||name==="DEAD"?29:24);
    const t=document.createElementNS("http://www.w3.org/2000/svg","text");
    t.setAttribute("x",x);t.setAttribute("y",y);t.textContent=name;
    g.append(c,t);
    if(name==="ACCEPT") g.classList.add("accept");
    if(name==="DEAD") g.classList.add("reject");
    nodeLayer.appendChild(g);
  });
}
function paintDiagram(){
  const path=analysis?.history||[];
  const visited=new Set(path.slice(0,stepIndex+1));
  document.querySelectorAll(".node").forEach(n=>{
    const s=n.dataset.state;
    n.classList.toggle("visited",visited.has(s));
    n.classList.toggle("active",path[stepIndex]===s);
  });
  const used=new Set();
  for(let i=1;i<=stepIndex;i++) used.add(path[i-1]+"->"+path[i]);
  document.querySelectorAll(".edge").forEach(e=>{
    e.classList.toggle("visited",used.has(e.dataset.from+"->"+e.dataset.to));
  });
}
function stopPlay(){if(timer)clearInterval(timer);timer=null;$("playBtn").textContent="▶ Play";}
function renderStep(){
  if(!analysis||!analysis.history.length)return;
  const h=analysis.history, state=h[stepIndex];
  $("counter").textContent=`${stepIndex+1} / ${h.length}`;
  $("currentState").textContent=state;
  $("currentExplanation").textContent=stateInfo[state]||"";
  $("stateDescription").textContent=stateInfo[state]||"";
  $("progressBar").style.width=((stepIndex+1)/h.length*100)+"%";
  $("stateSequence").innerHTML=h.map((s,i)=>`<span class="chip ${i===stepIndex?(s==="DEAD"?"dead":"current"):i<stepIndex?"past":""}">${s}</span>${i<h.length-1?'<span class="arr">→</span>':""}`).join("");
  $("nextBtn").disabled=stepIndex>=h.length-1;
  paintDiagram();
  if(stepIndex===h.length-1)stopPlay();
}
function verify(){
  stopPlay();analysis=analyseURL($("urlInput").value);stepIndex=0;
  const result=$("result");
  if(!analysis.history.length){result.className="result";result.textContent=analysis.message;$("stateSequence").textContent="Your states will appear here.";$("counter").textContent="0 / 0";$("currentState").textContent="—";$("currentExplanation").textContent=analysis.message;$("stateDescription").textContent=analysis.message;$("progressBar").style.width="0";$("playBtn").disabled=$("nextBtn").disabled=$("resetBtn").disabled=true;paintDiagram();return;}
  result.className="result "+(analysis.valid?"valid":"invalid");
  result.textContent=(analysis.valid?"✓ VALID URL — ":"✕ INVALID URL — ")+analysis.message;
  $("playBtn").disabled=false;$("nextBtn").disabled=false;$("resetBtn").disabled=false;
  renderStep();
}
function nextStep(){if(analysis&&stepIndex<analysis.history.length-1){stepIndex++;renderStep();}}
function togglePlay(){
  if(!analysis||!analysis.history.length)return;
  if(timer){stopPlay();return;}
  if(stepIndex>=analysis.history.length-1)stepIndex=0;
  renderStep();$("playBtn").textContent="Ⅱ Pause";
  timer=setInterval(()=>{if(stepIndex<analysis.history.length-1){stepIndex++;renderStep();}else stopPlay();},750);
}
function resetSteps(){stopPlay();if(!analysis)return;stepIndex=0;renderStep();}
function clearAll(){
  stopPlay();analysis=null;stepIndex=0;$("urlInput").value="";
  $("result").className="result";$("result").textContent="Enter a URL and click Verify URL.";
  $("stateSequence").textContent="Your states will appear here.";$("stateDescription").textContent="The current state explanation will appear here.";
  $("counter").textContent="0 / 0";$("currentState").textContent="—";$("currentExplanation").textContent="Run a URL to highlight its path in the transition diagram.";
  $("progressBar").style.width="0";$("playBtn").disabled=$("nextBtn").disabled=$("resetBtn").disabled=true;paintDiagram();
}
const tests=[
  ["https://www.google.com",true],["http://example.com",true],["https://192.168.1.1",true],
  ["http://256.168.1.1",false],["ftp://example.com",false],["http://example",false],
  ["https://example.com:8080",true],["https://example.com:70000",false],
  ["http://[2001:db8::1]",true],["http://1.1.1",false]
];
function runTests(){
  let passed=0;
  $("testBody").innerHTML=tests.map(([url,expected],i)=>{
    const actual=analyseURL(url).valid,ok=actual===expected;if(ok)passed++;
    return `<tr><td>${i+1}</td><td>${url}</td><td>${expected?"Valid":"Invalid"}</td><td>${actual?"Valid":"Invalid"}</td><td class="${ok?"pass":"fail"}">${ok?"✓ PASS":"✕ FAIL"}</td></tr>`;
  }).join("");
  $("testSummary").textContent=`${passed} of ${tests.length} test cases passed.`;
}
$("verifyBtn").addEventListener("click",verify);
$("urlInput").addEventListener("keydown",e=>{if(e.key==="Enter")verify();});
$("playBtn").addEventListener("click",togglePlay);
$("nextBtn").addEventListener("click",nextStep);
$("resetBtn").addEventListener("click",resetSteps);
$("clearBtn").addEventListener("click",clearAll);
$("runTestsBtn").addEventListener("click",runTests);
document.querySelectorAll(".examples button").forEach(b=>b.addEventListener("click",()=>{$("urlInput").value=b.dataset.url;verify();}));
drawDiagram();paintDiagram();
