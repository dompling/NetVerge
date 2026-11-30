'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { once } = require('node:events');
const { createRequestScripts } = require('./request-script.cjs');

async function exercise(t, options={}) {
  const calls=[];
  const bridge={async call(message){
    calls.push(message.op);
    if (message.op==='prepare_matched') return options.denied?null:{
      ticket:1,source:'$done()',requiresBody:true,maxBodyBytes:1024,timeoutMs:1000,
    };
    if (message.op==='accept') {
      if (options.revoke) throw new Error('denied');
      return {body:message.body};
    }
    return {};
  }};
  const strip=(req,name)=>{
    delete req.headers[name];
    for(let i=req.rawHeaders.length-2;i>=0;i-=2) if(req.rawHeaders[i].toLowerCase()===name)req.rawHeaders.splice(i,2);
  };
  const run=async input=>{
    assert.equal(input.request.headers.Authorization,undefined);
    assert.equal(input.request.url,'https://api.example.test/demo');
    if(options.fail)return {ok:false,error:'timeout'};
    return {ok:true,result:{body:input.request.body+'!'}};
  };
  const apply=createRequestScripts({bridge,run,strip});
  const server=http.createServer(async(req,res)=>{
    await apply(req,res,'api.example.test:443','/demo',()=>true);
    const chunks=[];
    for await(const chunk of req)chunks.push(chunk);
    res.end(JSON.stringify({body:Buffer.concat(chunks).toString('base64'),length:req.headers['content-length']}));
  });
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  t.after(()=>server.close());
  const body=options.body||Buffer.from('hello 世界');
  const value=await new Promise((resolve,reject)=>{
    const req=http.request({host:'127.0.0.1',port:server.address().port,path:'/demo',method:'POST',
      headers:{'Content-Type':options.type||'text/plain; charset=utf-8','Content-Length':String(body.length),Authorization:'secret'}},res=>{
      const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve(JSON.parse(Buffer.concat(chunks))));
    });
    req.on('error',reject);req.end(body);
  });
  return {calls,value,body};
}
test('preserves IncomingMessage and rewrites UTF-8 byte length after native accept',async t=>{
  const {calls,value,body}=await exercise(t);
  assert.deepEqual(calls,['prepare_matched','accept']);
  assert.equal(Buffer.from(value.body,'base64').toString(),body.toString()+'!');
  assert.equal(value.length,String(body.length+1));
});
test('denial, timeout and revoked commit forward byte-identical original',async t=>{
  for(const options of [{denied:true},{fail:true},{revoke:true}]){
    const {calls,value,body}=await exercise(t,options);
    assert.deepEqual(Buffer.from(value.body,'base64'),body);
    assert.equal(value.length,String(body.length));
    assert.equal(calls.includes('cancel'),!options.denied);
  }
});
test('binary and invalid UTF-8 never enter bridge',async t=>{
  for(const options of [{type:'application/octet-stream'},{body:Buffer.from([255,254])}]){
    const {calls,value,body}=await exercise(t,options);
    assert.deepEqual(calls,[]);
    assert.deepEqual(Buffer.from(value.body,'base64'),body);
  }
});
