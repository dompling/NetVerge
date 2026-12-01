'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {once} = require('node:events');
const {installBodyRewrite} = require('./body-rewrite.cjs');
const {createResponseScripts} = require('./request-script.cjs');

async function exercise(t,opts={}) {
  const calls=[];
  const bridge={async call(message){
    calls.push(message.op);
    if(message.op==='prepare_response') return opts.denied?null:{
      ticket:1,phase:'http-response',requiresBody:true,maxBodyBytes:1024,timeoutMs:1000,source:'$done()'
    };
    if(message.op==='accept') {
      if(opts.revoke) throw Error('revoked');
      return {body:message.body};
    }
    return {};
  }};
  const run=async input=>{
    assert.equal(input.phase,'http-response');
    assert.equal(input.request.url,'https://api.example.test/demo');
    assert.deepEqual(input.request.headers,{});
    assert.equal(input.response.status,200);
    return opts.fail?{ok:false,error:'timeout'}:{ok:true,result:{body:input.response.body+'!'}};
  };
  const execution={busy:false};
  const apply=createResponseScripts({bridge,run,execution});
  const original=opts.body||Buffer.from('hello 世界');
  const server=http.createServer((req,res)=>{
    installBodyRewrite(req,res,opts.rules||[],()=>{},response=>apply(req,res,'api.example.test:443','/demo',()=>true,null,response));
    res.writeHead(200,{'Content-Type':opts.type||'text/plain; charset=utf-8','Content-Length':original.length,ETag:'"old"'});
    res.write(original.subarray(0,2));
    res.end(original.subarray(2));
  });
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  t.after(()=>server.close());
  const observed=await new Promise((resolve,reject)=>{
    const req=http.get({host:'127.0.0.1',port:server.address().port,path:'/demo?secret=x'},res=>{
      const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({headers:res.headers,body:Buffer.concat(chunks)}));res.on('error',reject);
    });
    req.on('error',reject);
  });
  return {calls,observed,original};
}
test('response script mutates once and clears stale ETag after native accept',async t=>{
  const {calls,observed,original}=await exercise(t);
  assert.deepEqual(calls,['prepare_response','accept']);
  assert.equal(observed.body.toString(),original.toString()+'!');
  assert.equal(observed.headers['content-length'],String(original.length+1));
  assert.equal(observed.headers.etag,undefined);
});
test('response denial, timeout, revoked commit and binary preserve original bytes',async t=>{
  for(const opts of [{denied:true},{fail:true},{revoke:true},{type:'application/octet-stream'},{body:Buffer.from([255,254])}]){
    const {observed,original}=await exercise(t,opts);
    assert.deepEqual(observed.body,original);
    assert.equal(observed.headers.etag,'"old"');
    assert.equal(observed.headers['content-length'],String(original.length));
  }
});
test('existing literal rewrite runs after script',async t=>{
  const {observed}=await exercise(t,{rules:[{search:'!',value:'?'}]});
  assert.equal(observed.body.toString(),'hello 世界?');
});
