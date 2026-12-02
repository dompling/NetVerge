'use strict';

const { getCompiledRegex } = require('./url-regex.cjs');
const { randomUUID } = require('node:crypto');
// Per admitted IncomingMessage, not a user header or global identifier.
// The weak key shares the opaque ID across both phases without retaining requests.
const requestIds = new WeakMap();
function scriptRequestId(req) {
  let id = requestIds.get(req);
  if (!id) { id = randomUUID(); requestIds.set(req,id); }
  return id;
}
const MAX_BODY = 256 * 1024;
const METHODS = new Set(['POST', 'PUT', 'PATCH']);

// Deliberately narrow initial support. Never decompress, reinterpret a
// signed body, buffer chunked/streaming requests or access unrelated headers.
function bodyLength(req) {
  if (!METHODS.has(req.method)) return 0;
  const h = req.headers;
  if (['transfer-encoding','trailer','expect','upgrade','content-md5','digest','content-digest',
    'repr-digest','signature','signature-input','x-amz-content-sha256'].some(name => h[name] !== undefined)) return 0;
  if (h['content-encoding'] != null && String(h['content-encoding']).toLowerCase() !== 'identity') return 0;
  if (!/^(?:application\/(?:json|[a-z0-9.+-]+\+json)|text\/plain)(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i.test(h['content-type'] || '')) return 0;
  const raw = h['content-length'];
  if (typeof raw !== 'string' || !/^[1-9]\d{0,5}$/.test(raw)) return 0;
  const length = Number(raw);
  if (length > MAX_BODY) return 0;
  if (!Array.isArray(req.rawHeaders) || req.rawHeaders.filter((v,i) => i%2===0 && v.toLowerCase()==='content-length').length !== 1) return 0;
  return length;
}

// Read exactly the known length, immediately put it back in the SAME
// IncomingMessage before any async work. read(n) raises the high-water mark
// for bounded bodies. No data/end listener, no replacement request object.
// If incomplete or too slow, leave every byte for the original consumer.
function peekBody(req, length, signal, timeoutMs = 2000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => finish(null), timeoutMs);
    function finish(value, error) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      req.off('readable', attempt);
      req.off('end', ended);
      req.off('error', failed);
      signal.removeEventListener('abort', ended);
      if (error) reject(error); else resolve(value);
    }
    const ended = () => finish(null);
    const failed = () => finish(null);
    function attempt() {
      if (signal.aborted || req.destroyed || req.readableEnded) return finish(null);
      try {
        const bytes = req.read(length);
        if (bytes === null) return;
        // unshift must occur synchronously, before end emission.
        req.unshift(bytes);
        finish(bytes.length === length ? Buffer.from(bytes) : null);
      } catch (err) {
        // A corrupted stream must not forward truncated content.
        req.destroy();
        finish(null, err);
      }
    }
    req.on('readable', attempt);
    req.once('end', ended);
    req.once('error', failed);
    signal.addEventListener('abort', ended, {once:true});
    attempt();
  });
}

function replaceBufferedBody(req, original, replacement, strip) {
  if (req.destroyed || req.readableEnded || req.readableLength !== original.length) return false;
  const bytes = req.read(original.length);
  if (!Buffer.isBuffer(bytes)) return false;
  if (!bytes.equals(original)) {
    req.unshift(bytes);
    return false;
  }
  // Still synchronous; Whistle receives the original IncomingMessage and
  // all original route bindings. Only the unread body and length change.
  if (replacement.length) req.unshift(replacement);
  strip(req, 'content-length');
  req.headers['content-length'] = String(replacement.length);
  req.rawHeaders.push('Content-Length', String(replacement.length));
  return true;
}

// Same original URL representation as declarative rewrite planning; never
// expose the raw query to the guest. Capture before request rewrites.
function scriptMatchUrl(authority, rawTarget, pathname) {
  try {
    const origin = 'https://' + authority.slice(0,-4);
    const target = new URL(rawTarget,origin);
    if (target.origin !== origin || target.username || target.password || target.hash || target.pathname !== pathname) return null;
    const query = rawTarget.indexOf('?');
    return origin + pathname + (query < 0 ? '' : rawTarget.slice(query));
  } catch { return null; }
}

async function prepareForUrl(bridge, message, url, live) {
  if (!url || !live()) return null;
  const answer = await bridge.call(message);
  if (!Array.isArray(answer?.candidates)) return answer;
  const ticket = answer.ticket;
  if (!Number.isInteger(ticket)) return null;
  let consumed = false;
  try {
    if (!live() || !answer.candidates.length || answer.candidates.length > 128) return null;
    const index = answer.candidates.findIndex(pattern =>
      pattern === null || (typeof pattern === 'string' && getCompiledRegex(pattern)?.(url)));
    if (index < 0) return null;
    const selected = await bridge.call({op:'select_matched',ticket,index});
    consumed = true;
    return selected;
  } finally {
    if (!consumed) { try { await bridge.call({op:'cancel',ticket}); } catch {} }
  }
}

function createRequestScripts({ bridge, run, strip, execution = {busy:false} }) {
  return async function apply(req, res, authority, pathname, isLive, routeSocket, matchUrl = scriptMatchUrl(authority,req.url,pathname)) {
    const length = bodyLength(req);
    if (!bridge || execution.busy || !length || !isLive()) return false;
    execution.busy = true;
    let ticket;
    const controller = new AbortController();
    const signal = controller.signal;
    const abort = () => controller.abort();
    req.once('aborted', abort);
    req.once('error', abort);
    res.once('close', abort);
    routeSocket?.once('close', abort);
    const live = () => !signal.aborted && !req.destroyed && !res.destroyed && isLive();
    try {
      const original = await peekBody(req,length,signal);
      if (!original || !live()) return false;
      const body = original.toString('utf8');
      if (!Buffer.from(body,'utf8').equals(original)) return false;
      const prepared = await prepareForUrl(bridge,{op:'prepare_matched',scope:{
        host:authority.slice(0,-4),path:pathname,method:req.method,bodyLen:original.length,
      }},matchUrl,live);
      if (prepared == null) return false;
      ticket = prepared.ticket;
      if (!live() || !Number.isInteger(ticket) || !prepared.requiresBody ||
          original.length > prepared.maxBodyBytes || typeof prepared.source !== 'string' || typeof prepared.scriptName !== 'string') return false;
      // No cookies, credentials, internal route headers or query strings
      // enter the first live script API. Header writes and URL writes remain
      // unsupported by the isolated runner.
      const request = {id:scriptRequestId(req),url:'https://' + authority.slice(0,-4) + pathname, method:req.method,
        headers:{'Content-Type':req.headers['content-type'],'Content-Length':String(length)},body};
      const result = await run({source:prepared.source,scriptName:prepared.scriptName,phase:'http-request',request,
        timeoutMs:prepared.timeoutMs,...(prepared.argument == null ? {} : {argument:prepared.argument})},{signal});
      if (!live() || !result?.ok || typeof result.result?.body !== 'string') return false;
      const changed = result.result.body;
      const replacement = Buffer.from(changed,'utf8');
      if (replacement.toString('utf8') !== changed || replacement.length > prepared.maxBodyBytes) return false;
      const accepted = await bridge.call({op:'accept',ticket,body:changed});
      ticket = undefined;
      // Native accept is the consent linearization point. A subsequent
      // revoke cannot recall a result already committed by the native gate.
      if (!live() || accepted?.body !== changed) return false;
      try { return replaceBufferedBody(req,original,replacement,strip); }
      catch { req.destroy(); return false; }
    } catch {
      // Policy refusal, invalid data, runner error and bridge timeout all
      // preserve the buffered original; no retry or alternate route.
      return false;
    } finally {
      if (ticket !== undefined) {
        try { await bridge.call({op:'cancel',ticket}); } catch {}
      }
      req.off('aborted',abort); req.off('error',abort);
      res.off('close',abort); routeSocket?.off('close',abort);
      execution.busy = false;
    }
  };
}
// Shares the single worker execution slot with request scripts; never
// overlap native prepare/accept ticket sequences or start a second runner.
function createResponseScripts({bridge,run,execution}) {
  return async function apply(req,res,authority,pathname,isLive,routeSocket,response,matchUrl = scriptMatchUrl(authority,req.url,pathname)) {
    if (!bridge || execution.busy || !isLive() || res.destroyed) return null;
    const size = Buffer.byteLength(response.body);
    if (!size || size > MAX_BODY) return null;
    execution.busy = true;
    let ticket;
    const controller = new AbortController();
    const {signal} = controller;
    const abort = () => controller.abort();
    res.once('close',abort);
    routeSocket?.once('close',abort);
    const live = () => !signal.aborted && !res.destroyed && !res.writableEnded && isLive();
    try {
      const prepared = await prepareForUrl(bridge,{op:'prepare_response',status:response.status,scope:{
        host:authority.slice(0,-4),path:pathname,method:req.method,bodyLen:size,
      }},matchUrl,live);
      if (prepared == null) return null;
      ticket = prepared.ticket;
      if (!live() || !Number.isInteger(ticket) || prepared.phase !== 'http-response' ||
          !prepared.requiresBody || size > prepared.maxBodyBytes || typeof prepared.source !== 'string' || typeof prepared.scriptName !== 'string') return null;
      const input = {source:prepared.source,scriptName:prepared.scriptName,phase:'http-response',timeoutMs:prepared.timeoutMs,
        request:{id:scriptRequestId(req),url:'https://'+authority.slice(0,-4)+pathname,method:req.method,headers:{}},
        response:{status:response.status,headers:{'Content-Type':response.contentType,'Content-Length':String(size)},body:response.body},
        ...(prepared.argument == null ? {} : {argument:prepared.argument})};
      const result = await run(input,{signal});
      if (!live() || !result?.ok || typeof result.result?.body !== 'string') return null;
      const changed = result.result.body;
      const bytes = Buffer.from(changed,'utf8');
      if (bytes.toString('utf8') !== changed || bytes.length > prepared.maxBodyBytes) return null;
      const accepted = await bridge.call({op:'accept',ticket,body:changed});
      ticket = undefined;
      return live() && accepted?.body === changed ? changed : null;
    } catch {
      return null;
    } finally {
      if (ticket !== undefined) { try { await bridge.call({op:'cancel',ticket}); } catch {} }
      res.off('close',abort);
      routeSocket?.off('close',abort);
      execution.busy = false;
    }
  };
}
module.exports = { createRequestScripts, createResponseScripts, bodyLength, scriptMatchUrl, prepareForUrl };
