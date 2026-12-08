import {test} from 'node:test';
import assert from 'node:assert/strict';
import {explain,parseDeliveryStatus,parseOriginalHeaders} from '../src/deliveryReport.js';
import {Stalwart} from '../src/stalwart.js';
import type {Config} from '../src/config.js';
import type {Session,Store} from '../src/store.js';

const DSN=`Reporting-MTA: dns;mail.company.test
Arrival-Date: Tue, 8 Dec 2026 10:00:00 +0000

Final-Recipient: rfc822;good@partner.test
Action: delivered
Status: 2.0.0

Final-Recipient: rfc822; wrong.name@partner.test
Action: failed
Status: 5.1.1
Remote-MTA: dns; mx.partner.test
Diagnostic-Code: smtp; 550 5.1.1 <wrong.name@partner.test>:
  Recipient address rejected: User unknown

Original-Recipient: rfc822;typo@gmial.test
Final-Recipient: rfc822;typo@gmial.test
Action: failed
Status: 5.0.0
Diagnostic-Code: smtp; 550 5.1.2 Domain not found

Final-Recipient: rfc822;slow@other.test
Action: delayed (will retry)
Status: 4.4.1
`;

test('parses each failed or delayed recipient and ignores delivered ones',()=>{
 const r=parseDeliveryStatus(DSN.replace(/\n/g,'\r\n'));
 assert.deepEqual(r.map(x=>[x.email,x.action]),[['wrong.name@partner.test','failed'],['typo@gmial.test','failed'],['slow@other.test','delayed']]);
 assert.equal(r[0].status,'5.1.1');
 assert.equal(r[0].serverReply,'550 5.1.1 <wrong.name@partner.test>: Recipient address rejected: User unknown');
 assert.equal(r[0].remoteServer,'mx.partner.test');
 assert.match(r[0].reason,/address doesn’t exist/);
 assert.match(r[1].reason,/domain doesn’t exist/,'generic 5.0.0 falls back to the code in the server reply');
 assert.match(r[2].reason,/Temporary/);
});

test('explains common failure codes in plain language',()=>{
 assert.match(explain('5.2.2',undefined,'failed').reason,/mailbox is full/);
 assert.match(explain('5.3.4',undefined,'failed').reason,/larger/);
 assert.match(explain('5.7.1',undefined,'failed').reason,/security or spam policy/);
 assert.match(explain(undefined,'550 no such user here','failed').reason,/doesn’t exist/);
 assert.match(explain('5.9.9',undefined,'failed').reason,/rejected the message/);
});

test('reads and decodes the original subject',()=>{
 assert.deepEqual(parseOriginalHeaders('Subject: =?UTF-8?B?UXVhcnRlcmx5IHLDqXN1bcOp?=\r\nDate: Tue, 8 Dec 2026 09:59:00 +0000\r\n\r\nbody'),{originalSubject:'Quarterly résumé',originalDate:'Tue, 8 Dec 2026 09:59:00 +0000'});
});

test('message detail attaches a delivery report and hides the raw status part',async()=>{
 const owner={id:'session',accountId:'A'} as Session;
 const blobs:Record<string,string>={status:DSN,headers:'Subject: Project update\nTo: wrong.name@partner.test\n\n'};
 const adapter=new Stalwart({STALWART_URL:'https://mail.test'} as Config,{addUpload:async(_:string,blobId:string,name:string,type:string,size:number)=>({id:`up-${blobId}`,name,type,size})} as unknown as Store,
  (async(url:string)=>{const id=decodeURIComponent(new URL(url).pathname.split('/')[3]);return new Response(blobs[id]??'',{status:blobs[id]?200:404});}) as typeof fetch);
 (adapter as any).context=async()=>({access:'t',session:{downloadUrl:'https://mail.test/download/{accountId}/{blobId}/{name}?type={type}'}});
 let parts:any[]=[{blobId:'status',type:'message/delivery-status',size:400},{blobId:'headers',type:'text/rfc822-headers',name:'headers.txt',size:50}];
 (adapter as any).call=async()=>[{list:[{id:'B1',mailboxIds:{inbox:true},subject:'Undelivered mail',textBody:[{partId:'t'}],htmlBody:[],bodyValues:{t:{value:'Delivery failed.'}},attachments:parts}]}];
 let m:any=await adapter.message(owner,'B1');
 assert.equal(m.deliveryReport.originalSubject,'Project update');
 assert.deepEqual(m.deliveryReport.recipients.map((x:any)=>x.email),['wrong.name@partner.test','typo@gmial.test','slow@other.test']);
 assert.deepEqual(m.attachments.map((a:any)=>a.id),['up-headers']);

 parts=[{blobId:'missing',type:'message/delivery-status',name:'status',size:10}];
 m=await adapter.message(owner,'B1');
 assert.equal(m.deliveryReport,undefined,'an unreadable report still opens the message');
 assert.equal(m.attachments.length,1);
});
