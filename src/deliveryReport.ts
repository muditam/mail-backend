// Parses bounce / delivery status notifications (RFC 3464, RFC 6533) so the
// reader can say exactly which recipient failed and why.

export const DELIVERY_STATUS_TYPES=['message/delivery-status','message/global-delivery-status'];
export const ORIGINAL_HEADER_TYPES=['text/rfc822-headers','message/rfc822','message/global','message/global-headers'];

export type DeliveryFailure={
  email:string;
  action:'failed'|'delayed';
  status?:string;        // enhanced status code, e.g. 5.1.1
  serverReply?:string;   // what the receiving server said, e.g. "550 5.1.1 User unknown"
  remoteServer?:string;
  reason:string;         // plain-language explanation
  hint?:string;          // what the sender can do about it
};
export type DeliveryReport={recipients:DeliveryFailure[];originalSubject?:string;originalDate?:string};

const MAX_FIELD=500;
const clip=(value:string)=>value.length>MAX_FIELD?value.slice(0,MAX_FIELD)+'…':value;

/** Splits a header-style block into fields, unfolding continuation lines. */
function fields(block:string):Map<string,string>{
  const out=new Map<string,string>();let last='';
  for(const line of block.split(/\r?\n/)){
    if(/^[ \t]/.test(line)&&last){out.set(last,`${out.get(last)} ${line.trim()}`);continue;}
    const i=line.indexOf(':');if(i<=0)continue;
    last=line.slice(0,i).trim().toLowerCase();
    if(!out.has(last))out.set(last,line.slice(i+1).trim());
  }
  return out;
}

/** Strips the address-type prefix, e.g. "rfc822; a@b.com" -> "a@b.com". */
const typed=(value?:string)=>value?value.replace(/^[a-z0-9-]+\s*;\s*/i,'').replace(/^<|>$/g,'').trim():undefined;

const ENHANCED=/\b([245])\.(\d{1,3})\.(\d{1,3})\b/;

export function explain(status:string|undefined,reply:string|undefined,action:'failed'|'delayed'):{reason:string;hint?:string}{
  const code=(status&&!/^\d\.0\.0$/.test(status)?status:reply?.match(ENHANCED)?.[0])||status||'';
  const text=(reply||'').toLowerCase();
  if(action==='delayed'||code.startsWith('4'))return {reason:'Temporary problem at the recipient’s mail server. Delivery is still being retried.',hint:'No action needed yet. You will get another notice if it finally fails.'};
  const [,subject,detail]=code.match(/^5\.(\d+)\.(\d+)$/)||[];
  if(subject==='1'&&detail==='1'||/user unknown|no such user|does not exist|mailbox not found|recipient not found|address rejected|unknown recipient/.test(text))
    return {reason:'The address doesn’t exist. The recipient’s mail server has no mailbox with this name.',hint:'Check the spelling of the part before the @, or confirm the address with the recipient.'};
  if(subject==='1'&&(detail==='2'||detail==='10')||/domain not found|host not found|no mx|nxdomain|name or service not known/.test(text))
    return {reason:'The domain doesn’t exist or doesn’t accept email.',hint:'Check the spelling after the @ (for example gmial.com instead of gmail.com).'};
  if(subject==='2'&&detail==='2'||/mailbox full|over quota|quota exceeded|insufficient storage/.test(text))
    return {reason:'The recipient’s mailbox is full.',hint:'Try again later or contact the recipient another way.'};
  if(subject==='2'&&detail==='1'||/disabled|inactive|suspended/.test(text))
    return {reason:'The recipient’s mailbox is disabled or no longer active.',hint:'Confirm the recipient still uses this address.'};
  if(subject==='3'&&detail==='4'||subject==='2'&&detail==='3'||/too large|size limit|message size/.test(text))
    return {reason:'The message is larger than the recipient’s server accepts.',hint:'Remove or shrink attachments, or share a link instead.'};
  if(subject==='7'||/spam|blocked|blacklist|policy|not authorized|denied|rejected for policy/.test(text))
    return {reason:'The recipient’s mail server refused the message because of its security or spam policy.',hint:'Contact your mail administrator if this keeps happening.'};
  if(subject==='4')
    return {reason:'Your mail server couldn’t reach the recipient’s mail server.',hint:'Check the domain after the @. If it’s correct, their server may be down.'};
  return {reason:'The recipient’s mail server rejected the message.',hint:'See the server response below for details.'};
}

/** Parses a message/delivery-status body into the recipients that failed or are delayed. */
export function parseDeliveryStatus(raw:string):DeliveryFailure[]{
  const groups=raw.replace(/\r\n/g,'\n').split(/\n[ \t]*\n/).map(fields).filter(g=>g.size);
  const out:DeliveryFailure[]=[];
  for(const g of groups){
    const email=typed(g.get('final-recipient'))||typed(g.get('original-recipient'));
    const action=g.get('action')?.toLowerCase().split(/[\s(;]/)[0];
    if(!email||(action!=='failed'&&action!=='delayed'))continue;
    const status=g.get('status')?.match(/\d\.\d{1,3}\.\d{1,3}/)?.[0];
    const serverReply=typed(g.get('diagnostic-code'));
    const remoteServer=typed(g.get('remote-mta'));
    out.push({email:clip(email),action,...(status?{status}:{}),...(serverReply?{serverReply:clip(serverReply)}:{}),...(remoteServer?{remoteServer:clip(remoteServer)}:{}),...explain(status,serverReply,action)});
  }
  return out;
}

/** Reads Subject and Date from the returned original headers, when included. */
export function parseOriginalHeaders(raw:string){
  const head=raw.replace(/\r\n/g,'\n').split(/\n\n/)[0]||'';
  const f=fields(head);
  const subject=f.get('subject')?.replace(/\?=\s+=\?/g,'?==?').replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi,(whole,charset,enc,data)=>{
    try{
      const bytes=enc.toLowerCase()==='b'?Buffer.from(data,'base64'):Buffer.from(data.replace(/_/g,' ').replace(/=([0-9a-f]{2})/gi,(_:string,h:string)=>String.fromCharCode(parseInt(h,16))),'latin1');
      return new TextDecoder(charset).decode(bytes);
    }catch{return whole;}
  }),date=f.get('date');
  return {...(subject?{originalSubject:clip(subject)}:{}),...(date?{originalDate:clip(date)}:{})};
}
