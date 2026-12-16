import {config as loadEnv} from 'dotenv';
import {fileURLToPath} from 'node:url';
import {configFrom} from './config.js';
import {Store} from './store.js';
import {Stalwart} from './stalwart.js';
import {buildApp} from './app.js';
import {startLifecycle} from './lifecycle.js';
loadEnv({path:fileURLToPath(new URL('../.env',import.meta.url)),quiet:true});
const config=configFrom(process.env),store=await Store.connect(config),stalwart=new Stalwart(config,store),app=buildApp(config,store,stalwart);
try {
 await app.listen({host:config.HOST,port:config.PORT});
} catch {
 await store.close();
 throw new Error('Backend failed to listen. Check host and port configuration.');
}
const lifecycle=startLifecycle({
 workerEnabled:config.SEND_RETRY_WORKER_ENABLED??true,
 retryPollMs:(config.SEND_RETRY_POLL_SECONDS??30)*1000,
 shutdownTimeoutMs:(config.SHUTDOWN_TIMEOUT_SECONDS??90)*1000,
 retryOne:()=>stalwart.retryOne(),
 prune:()=>store.prune(),
 closeHttp:()=>app.close(),
 closeStore:()=>store.close(),
 log:app.log,
});
// stop() is shared across signals so cleanup cannot execute twice.
for(const signal of ['SIGINT','SIGTERM'] as const){
 process.on(signal,()=>{void lifecycle.stop(signal).then(clean=>process.exit(clean?0:1));});
}
