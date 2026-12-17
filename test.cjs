"use strict";
const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"), os=require("node:os"), path=require("node:path");
const {Readable}=require("node:stream");
const {spawnSync}=require("node:child_process");
const {main,nonPublic,robots}=require("./mc0de-redirect-trace.cjs");
const pkg=require("./package.json");
const start="https://a.invalid/a", other="https://b.invalid/b";
const good={address:"8.8.8.8",family:4};
const reply=(statusCode=200,location,body="",headers={})=>Object.assign(Readable.from([Buffer.from(body)]),
  {statusCode,headers:{...headers,location}});
function temp(t) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"rt-"));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  return dir;
}
async function run(page,opts={}) {
  let clock=0,active=0;
  const calls=[],stdout=[],stderr=[],times=[],pins=[];
  const args=opts.args || [opts.url||start,"--json",...(opts.flags||[])];
  const code=await main(args,{
    out:x=>stdout.push(x),err:x=>stderr.push(x),now:()=>clock,sleep:async n=>{clock+=n;},
    lookup:async host=>{clock+=opts.dnsMs||0;return opts.lookup?opts.lookup(host):[good];},
    get:async(url,addr)=>{
      if(active) throw Error("concurrent");
      active++;
      pins.push(addr);calls.push(url.href);times.push(clock);
      clock+=opts.ms||0;
      const res=await (url.pathname.startsWith("/robot") ? (opts.policy||(()=>reply(404))) : page)(url);
      res.once("end",()=>active--);
      return res;
    }
  });
  const data=stdout.length && args.includes("--json") ? JSON.parse(stdout[0]) : null;
  if(data){
    assert.equal(stdout.length,1);
    assert.equal(stderr.length,0);
    assert(!stdout[0].includes("\x1b"));
    assert(!/Healthy|"score"/i.test(stdout[0]));
    assert.equal(data.counts.hops,data.results.length);
    assert.equal(data.counts.findings,data.findings.length);
    assert.equal(data.counts.requests,calls.length);
    assert.equal(data.product,pkg.name);
    assert.equal(data.version,pkg.version);
  }
  return {data,code,stdout,stderr,calls,times,pins};
}
const ok=()=>reply();
const rule=(r,id,n=1)=>{
  assert.equal(r.code,2);
  assert.deepEqual(r.data.findings,[{ruleId:id,location:n}]);
};
const stopped=(r,why)=>{
  assert.equal(r.code,2);assert.equal(r.data.complete,false);
  assert.equal(r.data.reason,why);
};
test("canonical block, metadata and four npm files",()=>{
  const src=fs.readFileSync(path.join(__dirname,pkg.main),"utf8");
  const block=src.match(/\/\/ ===== mC0de net-safety v1\.0\.1 START =====[\s\S]*?\/\/ ===== mC0de net-safety v1\.0\.1 END =====/)[0];
  assert.equal(require("node:crypto").createHash("sha256").update(block).digest("hex"),"364038ac570d343f955b98bec13df8f6b102a82d44c4b7f318ee25f6f5e387b9");
  assert(src.startsWith("#!/usr/bin/env node\n"));
  assert.equal(pkg.name,"mc0de-redirect-trace");assert.equal(pkg.main,pkg.name+".cjs");
  assert.equal(pkg.version,"1.0.0");assert.equal(pkg.bin[pkg.name],"./"+pkg.main);
  assert.equal(pkg.type,"commonjs");assert.equal(pkg.license,"MIT");assert.equal(pkg.engines.node,">=18");
  assert.equal(pkg.author,"mC0de");assert.equal(pkg.homepage,"https://mc0de.com/");
  assert.deepEqual(pkg.dependencies||{},{});assert.equal(pkg.scripts.test,"node --test test.cjs");
  const args=["pack","--dry-run","--json","--ignore-scripts","--offline"];
  const result=spawnSync(process.env.npm_execpath?process.execPath:"npm",
    process.env.npm_execpath?[process.env.npm_execpath,...args]:args,
    {cwd:__dirname,encoding:"utf8",shell:!process.env.npm_execpath && process.platform==="win32"});
  assert.equal(result.status,0,result.stderr||String(result.error));
  assert.deepEqual(JSON.parse(result.stdout)[0].files.map(f=>f.path).sort(),
    ["LICENSE.txt","README.md",pkg.main,"package.json"]);
});
test("help and version, no work",async()=>{
  for(const flag of ["--help","--version"]){
    const r=await run(ok,{args:[flag]});
    assert.equal(r.code,0);assert.deepEqual(r.calls,[]);
    if(flag==="--version")assert.deepEqual(r.stdout,["1.0.0"]);else assert.match(r.stdout[0],/Usage:/);
  }
});
test("malformed args fail before DNS or export",async t=>{
  const file=path.join(temp(t),"out");
  for(const args of [[],["--json"],["ftp://example.com"],["relative"],[start,start],[start,"--bad"],
    [start,"--overwrite"],[start,"--help"],[start,"--version"],[start,"--json","--json"],
    [start,"--output"],[start,"--output","--quiet"],[start,"--max-hops"],
    ...["-1","21","2.5","1e1","", "NaN"].map(x=>[start,"--max-hops",x]),
    [start,"--output",file,"--bad"]]){
    let n=0;
    const r=await run(ok,{args,lookup:()=>{n++;return [good]}});
    assert.equal(r.code,1);assert.equal(n,0);assert.deepEqual(r.calls,[]);assert(!fs.existsSync(file));
  }
});
for(const status of [301,302,303,307,308])test(status+" relative redirect and clean terminal",async()=>{
  const r=await run(u=>u.pathname==="/a"?reply(status,"b"):reply(200));
  assert.equal(r.code,0);assert.equal(r.data.complete,true);
  assert.deepEqual(r.calls,["https://a.invalid/robots.txt",start,"https://a.invalid/b"]);
  assert.deepEqual(r.times,[0,250,500]);
  assert.deepEqual(r.data.counts,{requests:3,robots:1,hops:2,findings:0});
  assert.deepEqual(r.data.results.map(x=>[x.hop,x.status,x.pathId,x.originId,x.originChange,x.downgrade]),
    [[1,status,1,1,false,false],[2,200,2,1,false,false]]);
});
test("308 new origin gets its own policy first",async()=>{
  const r=await run(u=>u.href===start?reply(308,other):ok());
  assert.equal(r.code,0);assert.equal(r.data.results[0].originChange,true);
  assert.deepEqual(r.data.results.map(x=>x.originId),[1,2]);
  assert.deepEqual(r.calls,["https://a.invalid/robots.txt",start,"https://b.invalid/robots.txt",other]);
});
test("RT-001 stop before downgrade even before robots",async()=>{
  const r=await run(()=>reply(301,"http://b.invalid/"));
  rule(r,"RT-001");assert.equal(r.data.results[0].downgrade,true);assert.equal(r.calls.length,2);
});
test("RT-002 missing or invalid Location",async()=>{
  for(const loc of [undefined,"","http://[","%xx"]){const r=await run(()=>reply(302,loc));rule(r,"RT-002");assert.equal(r.calls.length,2);}
});
test("RT-003 normalized fragment loop",async()=>{
  const r=await run(u=>reply(301,u.href===start?"/b":"/a#frag"));
  rule(r,"RT-003",2);assert.equal(r.calls.length,3);
});
test("RT-004 zero, default, maximum and exact terminal",async()=>{
  for(const cap of [0,10,20]){
    const flags=cap===10?[]:["--max-hops",String(cap)];
    let n=0;
    const r=await run(()=>reply(302,"/"+(++n)),{flags});
    rule(r,"RT-004",cap+1);stopped(r,"HOP_LIMIT");assert.equal(n,cap+1);
    n=0;const end=await run(()=>n===cap?ok():reply(302,"/"+(++n)),{flags});
    assert.equal(end.code,0);assert.equal(end.data.counts.hops,cap+1);
  }
});
test("RT-005 terminal errors vs inconclusive and unhandled statuses",async()=>{
  for(const code of [400,403,404,429,500,599]){
    const r=await run(()=>reply(code));rule(r,"RT-005");assert.equal(r.data.complete,true);
  }
  for(const code of [300,304,305,306,399,403]){
    const r=await run(()=>reply(code,"/unused","",{"cf-ray":"dummy"}));
    stopped(r,code===403?"INCONCLUSIVE":"UNHANDLED_STATUS");assert.deepEqual(r.data.findings,[]);assert.equal(r.calls.length,2);
  }
  assert.equal((await run(()=>reply(204))).code,0);
});
test("unsafe literals, mixed DNS and credentials make no requests",async()=>{
  for(const ip of ["127.0.0.1","::1","10.0.0.1","192.168.1.1","169.254.169.254","::7f00:1","::ffff:127.0.0.1","100.64.0.1","fc00::1","fe80::1","198.18.0.1","192.0.2.1","198.51.100.7","203.0.113.5","224.0.0.1","240.0.0.1","255.255.255.255","0.0.0.0","2001:db8::1","ff02::1","64:ff9b::7f00:1"]){
    assert(nonPublic(ip));
    const r=await run(ok,{url:"http://"+(ip.includes(":")?"["+ip+"]":ip)+"/"});
    assert.equal(r.code,1);assert.equal(r.calls.length,0);
  }
  for(const ip of ["8.8.8.8","1.1.1.1","142.250.72.14","2606:4700::1111"])assert(!nonPublic(ip));
  for(const url of ["https://user:pass@a.invalid",start+"?token=fake",start+"?v=ghp_dummy",start]){
    const r=await run(ok,{url,lookup:()=>[good,{address:"10.0.0.1"}]});
    assert.equal(r.code,1);assert.deepEqual(r.calls,[]);
  }
});
test("unsafe redirects stop with zero destination requests",async()=>{
  for(const loc of ["http://127.0.0.1/","https://user@b.invalid",other+"?API_KEY=fake","file:///tmp/x",other]){
    const r=await run(()=>reply(302,loc),{lookup:h=>h==="a.invalid"?[good]:[good,{address:"::1"}]});
    stopped(r,"UNSAFE_REDIRECT");assert.equal(r.calls.length,2);
  }
});
test("robots policy matching, percent normalization, merging, specific and wildcard",()=>{
  const check=robots("User-agent: *\nDisallow: /\nUser-agent: mc0de\nDisallow: /cat*\nDisallow: /a%62\nDisallow: /caf%C3%A9\nDisallow: /a%2Fb\nUser-agent: MC0DE\nAllow: /cat/public\nAllow: /cat/x$\nDisallow: /cat/x\nDisallow: /foo*end$");
  for(const p of ["/","/cat/public/ok","/cat/x","/fooend?q","/a/b"])assert(check(new URL(p,start)));
  for(const p of ["/cat","/cat/xmore","/ab","/café","/a%2Fb","/foo-end"])assert(!check(new URL(p,start)));
  assert(!robots("User-agent: *\nDisallow: /")(new URL(start)));
});
for(const code of [200,204,400,401,403,404,410,499,429,500,503])test("robots "+code,async()=>{
  const r=await run(ok,{policy:()=>reply(code,undefined,code===200?"User-agent: *\nAllow: /":"")});
  const bad=code===429||code>=500;
  assert.equal(r.code,bad?2:0);assert.equal(r.data.complete,!bad);assert.equal(r.calls.length,bad?1:2);
});
test("robots disallows seed and redirected page",async()=>{
  const policy=()=>reply(200,undefined,"User-agent: *\nDisallow: /b");
  const denied=await run(ok,{url:other,policy});stopped(denied,"ROBOTS_DISALLOWED");assert.equal(denied.calls.length,1);
  const r=await run(()=>reply(301,other),{policy});stopped(r,"ROBOTS_DISALLOWED");assert.equal(r.calls.length,3);
});
test("five robots redirects apply rules to original origin without recursion",async()=>{
  let i=0;
  const r=await run(ok,{policy:()=>i++<5?reply(302,"https://b.invalid/robot"+i):reply(200,undefined,"User-agent: *\nDisallow: /a")});
  stopped(r,"ROBOTS_DISALLOWED");assert.equal(r.data.counts.robots,6);assert.equal(r.data.counts.hops,0);
  for(const loc of ["/robots.txt",undefined,"https://127.0.0.1/"]){
    const x=await run(ok,{policy:()=>reply(301,loc)});stopped(x,"ROBOTS_REDIRECT");assert.equal(x.calls.length,1);
  }
});
test("network and TLS errors, DNS deadline, per-request and overall caps",async()=>{
  const fail=()=>{throw Object.assign(Error("sensitive"),{code:"CERT_HAS_EXPIRED"})};
  for(const opts of [{policy:fail},{lookup:fail},{}]){
    const r=await run(fail,opts);stopped(r,"NETWORK_ERROR");assert.equal(r.data.counts.hops,0);
    assert.equal(r.calls.length,opts.lookup?0:opts.policy?1:2);
  }
  for(const n of [10000,10001]){
    const x=await run(ok,{dnsMs:n});stopped(x,"TIMEOUT");assert.equal(x.calls.length,0);
    const y=await run(ok,{ms:n});stopped(y,"TIMEOUT");assert.equal(y.calls.length,1);
  }
  assert.equal((await run(ok,{ms:9999})).code,0);
  let i=0;const r=await run(()=>reply(302,"/"+ ++i),{ms:7500});
  stopped(r,"OVERALL_TIMEOUT");assert.equal(r.calls.length,8);
});
test("100 request budget includes robots",async()=>{
  let i=0;
  const r=await run(()=>reply(302,"https://h"+ ++i+".invalid/a"),{flags:["--max-hops","20"],policy:u=>{
    const n=u.pathname==="/robots.txt"?0:Number(u.pathname.slice(6));
    return n===5?reply(404):reply(302,"/robot"+(n+1));
  }});
  stopped(r,"REQUEST_LIMIT");assert.equal(r.calls.length,100);assert.equal(r.data.counts.robots,86);
});
test("identity, gzip, deflate and Brotli decoded caps exactly and one over",async()=>{
  const z=require("node:zlib");
  for(const [enc,compress] of [["identity",x=>x],["gzip",z.gzipSync],["deflate",z.deflateSync],["br",z.brotliCompressSync]]){
    for(const policy of [false,true])for(const extra of [0,1]){
      const body=compress(Buffer.alloc((policy?524288:2097152)+extra,32));
      const big=()=>reply(200,undefined,body,{"content-encoding":enc});
      const r=await run(policy?ok:big,policy?{policy:big}:{});
      assert.equal(r.code,extra?2:0);if(extra)stopped(r,"BODY_LIMIT");
      assert.equal(r.calls.length,policy&&extra?1:2);
    }
  }
});

test("quiet, exclusive exports, bytes preserved, no implicit file",async t=>{
  const dir=temp(t), file=path.join(dir,"test.json");
  const old=process.cwd();
  try {
    process.chdir(dir);
    const q=await run(ok,{args:[start,"--quiet"]});
    assert.equal(q.code,0);assert.match(q.stdout[0],/Hop 1/);assert.deepEqual(fs.readdirSync(dir),[]);
  } finally { process.chdir(old); }
  const flags=["--output",file,"--quiet"];
  const r=await run(ok,{flags});
  assert.equal(r.code,0);assert.deepEqual(JSON.parse(fs.readFileSync(file)),r.data);
  for(const bytes of [fs.readFileSync(file),Buffer.from([0,255,4,0])]){
    fs.writeFileSync(file,bytes);
    const refused=await run(()=>reply(404),{flags});
    assert.equal(refused.code,1);assert.deepEqual(fs.readFileSync(file),bytes);
  }
  const missing=await run(ok,{flags:["--output",path.join(dir,"missing","report")]});
  assert.equal(missing.code,1);assert(!fs.existsSync(path.join(dir,"missing")));
});
test("symlink destination leaves link and target intact",async t=>{
  const dir=temp(t),file=path.join(dir,"file"),link=path.join(dir,"link");
  fs.writeFileSync(file,"keep");
  try { fs.symlinkSync(file,link); }
  catch(e) { if(e.code==="EPERM")return t.skip("No symlink privilege");throw e; }
  assert.equal((await run(ok,{flags:["--output",link]})).code,1);
  assert.equal(fs.readlinkSync(link),file);assert.equal(fs.readFileSync(file,"utf8"),"keep");
});
test("failed write closes descriptor and returns 1",async t=>{
  const file=path.join(temp(t),"report");
  let fd;
  const write=fs.writeFileSync;
  try{
    fs.writeFileSync=n=>{fd=n;throw Error("fixture")};
    assert.equal((await run(()=>reply(404),{flags:["--output",file]})).code,1);
  }finally{fs.writeFileSync=write}
  assert.throws(()=>fs.fstatSync(fd),{code:"EBADF"});
});
test("no raw targets, marker fragments, exceptions, labels, headers or bodies",async t=>{
  const mark="QA-MARKER-7f3k9x2p", file=path.join(temp(t),mark);
  const url=start+mark+"?v="+mark+"#"+mark;
  const redir=()=>reply(302,other+"?token="+mark,mark,{"x-secret":mark});
  const r=await run(redir,{url,flags:["--output",file]});
  stopped(r,"UNSAFE_REDIRECT");
  const outputs=[fs.readFileSync(file,"utf8")];
  for(const x of [r,await run(redir,{args:[url]}),await run(ok,{url:"https://u:"+mark+"@a.invalid/"}),
    await run(()=>{throw Error(mark)}),await run(ok,{args:[start,"--"+mark]})]){
    outputs.push(...x.stdout,...x.stderr);
  }
  for(const blob of outputs){
    assert(!/\.invalid|https?:\/\/|token=/.test(blob));
    for(let i=0;i<=mark.length-8;i++)assert(!blob.includes(mark.slice(i,i+8)));
  }
});
test("production request pins the validated IP, uses GET and sends no credentials",async()=>{
  const https=require("node:https"), dns=require("node:dns").promises;
  const original=https.request, lookup=dns.lookup;
  const seen=[];
  try{
    dns.lookup=async()=>[good];
    https.request=(opts,cb)=>{
      seen.push(opts);
      const req=new (require("node:events").EventEmitter)();
      req.end=()=>cb(reply(opts.path==="/robots.txt"?404:200));
      return req;
    };
    const code=await main([start,"--quiet"],{out:()=>{},sleep:async()=>{},now:(()=>{let n=0;return ()=>n+=50})()});
    assert.equal(code,0);assert.equal(seen.length,2);
    for(const opts of seen){
      assert.equal(opts.hostname,good.address);assert.equal(opts.servername,"a.invalid");
      assert.equal(opts.rejectUnauthorized,true);assert.equal(opts.agent,false);assert.equal(opts.method,"GET");
      assert.deepEqual(opts.headers,{Host:"a.invalid","User-Agent":"mC0de/mc0de-redirect-trace","Accept-Encoding":"gzip, deflate, br",Connection:"close"});
    }
  }finally{https.request=original;dns.lookup=lookup}
});


test("exclusive-open collision never removes a file or retries",async t=>{
  const file=path.join(temp(t),"existing"),bytes=Buffer.from([1,0,255]);
  fs.writeFileSync(file,bytes);
  const original=fs.openSync;
  const attempts=[];
  try{
    fs.openSync=(name,flags,mode)=>{
      attempts.push([name,flags,mode]);
      throw Object.assign(Error("private diagnostic"),{code:"EEXIST"});
    };
    const r=await run(ok,{flags:["--output",file]});
    assert.equal(r.code,1);
    assert.deepEqual(r.stderr,["File exists: choose another filename or delete it yourself."]);
    assert.deepEqual(attempts,[[file,"wx",0o600]]);
  }finally{fs.openSync=original}
  assert.deepEqual(fs.readFileSync(file),bytes);
});
test("specific empty group overrides wildcard, exact ties allow",()=>{
  const url=new URL(start);
  assert(robots("User-agent: *\nDisallow: /\nUser-agent: mc0de\nDisallow:")(url));
  assert(robots("User-agent: *\nAllow: /a\nDisallow: /a")(url));
  assert(!robots("User-agent: *\nAllow: /\nDisallow: /a")(url));
});
test("robots sixth redirect, downgrade and malformed encoding never reach a page",async()=>{
  let n=0;
  const r=await run(ok,{policy:()=>reply(301,"/robot"+ ++n)});
  stopped(r,"ROBOTS_REDIRECT");assert.equal(r.calls.length,6);
  const x=await run(ok,{policy:()=>reply(302,"http://a.invalid/robots.txt")});
  stopped(x,"ROBOTS_REDIRECT");assert.equal(x.calls.length,1);
  const y=await run(ok,{policy:()=>reply(200,undefined,"not gzip",{"content-encoding":"gzip"})});
  stopped(y,"NETWORK_ERROR");assert.equal(y.calls.length,1);
});
test("ordinary query retained for requests but fragment removed",async()=>{
  const r=await run(ok,{url:start+"?v=123#abc"});
  assert.equal(r.calls[1],start+"?v=123");
  assert.equal(r.code,0);assert(!r.stdout[0].includes("v=123"));
});
test("reserved DNS, literal addresses and sensitive values stop before transport",async()=>{
  for(const url of [start+"?clientSecret=dummy",start+"?v=glpat-dummy",start+"?x-amz-signature=abc",start+"?access%5Ftoken=dummy",start]){
    let dnsCalls=0;
    const r=await run(ok,{url,lookup:()=>{dnsCalls++;return [{address:"192.0.2.1"}]}});
    assert.equal(r.code,1);assert.equal(dnsCalls,url===start?1:0);assert.equal(r.calls.length,0);
  }
});
test("Injected HTTP transport uses the pinned address after delayed DNS",async()=>{
  const r=await run(ok,{dnsMs:190,url:"http://a.invalid/"});
  assert.deepEqual(r.times,[190,440]);
  assert.deepEqual(r.pins,[good.address,good.address]);
  assert.equal(r.data.results[0].scheme,"http");
});
test("initial DNS timeout does not start a late socket",async()=>{
  let calls=0;
  let code;
  const output=[];
  const real=setTimeout;
  try{
    global.setTimeout=(fn,ms)=>real(fn,ms>9000?5:ms);
    code=await main([start,"--json"],{out:s=>output.push(s),lookup:async()=>{
      await new Promise(r=>real(r,30));return [good];
    },get:()=>{calls++;return ok()}});
  }finally{global.setTimeout=real}
  assert.equal(code,2);assert.equal(JSON.parse(output[0]).reason,"TIMEOUT");
  await new Promise(r=>real(r,45));assert.equal(calls,0);
});
