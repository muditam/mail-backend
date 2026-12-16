import {test} from 'node:test';
import assert from 'node:assert/strict';
import {setTimeout as delay} from 'node:timers/promises';
import {startLifecycle} from '../src/lifecycle.js';
import {configFrom} from '../src/config.js';

function deferred<T>() {
 let resolve!: (value:T) => void;
 const promise = new Promise<T>(done => {resolve=done;});
 return {promise,resolve};
}
function fixture(overrides:Partial<Parameters<typeof startLifecycle>[0]>={}) {
 const events:string[]=[];
 const options={workerEnabled:true,retryPollMs:10,shutdownTimeoutMs:1000,
  retryOne:async()=>false,prune:async()=>{},
  closeHttp:async()=>{events.push('http_closed');},
  closeStore:async()=>{events.push('store_closed');},
  log:{info:(fields:Record<string,unknown>)=>{events.push(String(fields.event));},error:(fields:Record<string,unknown>)=>{events.push(String(fields.event));}},
  ...overrides};
 return {events,options};
}

test('disabled worker never starts on startup or polling while shutdown still closes resources',async()=>{
 let calls=0;
 const f=fixture({workerEnabled:false,retryOne:async()=>{calls++;return false;}});
 const lifecycle=startLifecycle(f.options);
 await delay(35);
 assert.equal(calls,0);
 assert.equal(await lifecycle.stop('SIGTERM'),true);
 assert.ok(f.events.includes('store_closed'));
});

test('shutdown waits for HTTP and the active retry before closing MongoDB and prevents further claims',async()=>{
 const retry=deferred<boolean>(),http=deferred<void>();let calls=0,storeClosed=false;
 const f=fixture({retryOne:async()=>{calls++;return retry.promise;},closeHttp:()=>http.promise,closeStore:async()=>{storeClosed=true;}});
 const lifecycle=startLifecycle(f.options);
 const stopped=lifecycle.stop('SIGTERM');
 assert.equal(lifecycle.stop('SIGINT'),stopped);
 await delay(25);
 assert.equal(calls,1);
 assert.equal(storeClosed,false);
 retry.resolve(true);
 await delay(5);
 assert.equal(storeClosed,false);
 http.resolve();
 assert.equal(await stopped,true);
 assert.equal(storeClosed,true);
 assert.equal(calls,1);
});

test('polling never overlaps an active retry and resumes when it finishes',async()=>{
 const retry=deferred<boolean>();let calls=0;
 const f=fixture({retryOne:async()=>{calls++;return calls===1?retry.promise:false;}});
 const lifecycle=startLifecycle(f.options);
 try {
  await delay(35);assert.equal(calls,1);
  retry.resolve(false);
  await delay(35);assert.ok(calls>1);
 } finally {retry.resolve(false);await lifecycle.stop('SIGTERM');}
});

test('stuck HTTP or retry work reaches a bounded deadline without closing MongoDB underneath it',async()=>{
 const retry=deferred<boolean>();let storeClosed=false;
 const f=fixture({shutdownTimeoutMs:20,retryOne:()=>retry.promise,closeStore:async()=>{storeClosed=true;}});
 const lifecycle=startLifecycle(f.options);
 assert.equal(await lifecycle.stop('SIGTERM'),false);
 assert.equal(storeClosed,false);
 assert.ok(f.events.includes('shutdown_timeout'));
 retry.resolve(false);
 await delay(5);
});

test('resource-close failures produce a failed shutdown result',async()=>{
 const f=fixture({workerEnabled:false,closeHttp:async()=>{throw Error('close failed');}});
 const lifecycle=startLifecycle(f.options);
 assert.equal(await lifecycle.stop('SIGTERM'),false);
 assert.ok(f.events.includes('shutdown_failed'));
 assert.ok(!f.events.includes('store_closed'));
});

test('worker switch parses literal false safely and rejects malformed controls',()=>{
 const env={APP_ORIGIN:'https://webmail.example.test',STALWART_URL:'https://mail.example.test',STALWART_AUTH_URL:'https://mail.example.test/api/auth',STALWART_TOKEN_URL:'https://mail.example.test/auth/token',STALWART_JMAP_SESSION_URL:'https://mail.example.test/.well-known/jmap',OAUTH_CLIENT_ID:'test',OAUTH_REDIRECT_URI:'https://webmail.example.test/auth/callback',SESSION_ENCRYPTION_KEY:Buffer.alloc(32).toString('base64'),MONGODB_URI:'mongodb://127.0.0.1/test'};
 assert.equal(configFrom({...env,SEND_RETRY_WORKER_ENABLED:'false'}).SEND_RETRY_WORKER_ENABLED,false);
 assert.equal(configFrom({...env,SEND_RETRY_WORKER_ENABLED:'true'}).SEND_RETRY_WORKER_ENABLED,true);
 assert.equal(configFrom(env).SEND_RETRY_WORKER_ENABLED,undefined);
 assert.equal(configFrom(env).SESSION_ABSOLUTE_HOURS,720);
 assert.equal(configFrom(env).SESSION_IDLE_MINUTES,0);
 for(const value of ['0','yes',''])assert.throws(()=>configFrom({...env,SEND_RETRY_WORKER_ENABLED:value}));
 for(const value of ['0','301','abc'])assert.throws(()=>configFrom({...env,SHUTDOWN_TIMEOUT_SECONDS:value}));
});
