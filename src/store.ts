import {HrProvisioning} from './hr/provisioning.js';
import {timed} from './timings.js';
import type {OAuthTokens} from './oauthTokens.js';
import {Onboarding} from './onboarding.js';
import {RetryQueue} from './retries.js';
import { createCipheriv, createDecipheriv, randomBytes, createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { MongoClient, MongoServerError, type Collection, type Db } from 'mongodb';
import type { Config } from './config.js';

export type Token = { credentialId?:string; access_token: string; refresh_token?: string; expires_at: number };
export type Session = { id: string; email: string; accountId: string; csrf: string; token: Token; createdAt: number; touchedAt: number; absoluteExpiresAt: number; passwordChangeRequired?:boolean; authVersion?:string };
export type SessionDiagnostic = {reason:string;sessionRef?:string;accountId?:string;email?:string};
export type Upload = { id: string; sessionHash: string; blobId: string; name: string; type: string; size: number; expiresAt: number };
type SessionRow = { authVersion?:string; _id: string; email: string; accountId: string; csrfHash: string; tokenCipher: string; createdAt: number; touchedAt: number; absoluteExpiresAt: number; expireAt: Date };
type UploadRow = { _id: string; sessionHash: string; blobId: string; name: string; type: string; size: number; expiresAt: number; expireAt: Date };
type SendRow = { _id: string; sessionHash: string; payloadHash: string; createdAt: number; submissionId?: string; expireAt: Date };
const hash = (s: string) => createHash('sha256').update(s).digest('hex');

export class Store {
  readonly hr?:HrProvisioning;
  readonly retries: RetryQueue;
  readonly oauth:OAuthTokens;
  readonly onboarding: Onboarding;
  private key: Buffer;
  private sessions: Collection<SessionRow>;
  private uploads: Collection<UploadRow>;
  private sends: Collection<SendRow>;
  private revocations: Collection<any>;

  private constructor(private config: Config, private client: MongoClient, db: Db) {
    if(config.HR_ENABLED)this.hr=new HrProvisioning(db,config);
    this.retries = new RetryQueue(db, config);
    this.oauth = this.retries.oauth;
    this.onboarding = new Onboarding(db);
    this.key = Buffer.from(config.SESSION_ENCRYPTION_KEY, 'base64');
    this.sessions = db.collection<SessionRow>('sessions');
    this.uploads = db.collection<UploadRow>('uploads');
    this.sends = db.collection<SendRow>('send_attempts');
    this.revocations = db.collection('session_revocations');
  }

  static async connect(config: Config): Promise<Store> {
    const client = new MongoClient(config.MONGODB_URI, { serverSelectionTimeoutMS: 5000 });
    try {
      await client.connect();
      const store = new Store(config, client, client.db(config.MONGODB_DB_NAME));
      await Promise.all([
        store.retries.init(),
        ...(store.hr?[store.hr.init()]:[]),
        store.revocations.createIndex({expireAt:1},{expireAfterSeconds:0}),
        store.sessions.createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 }),
        store.uploads.createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 }),
        store.uploads.createIndex({ sessionHash: 1 }),
        store.sends.createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 }),
        store.sends.createIndex({ sessionHash: 1 }),
      ]);
      return store;
    } catch (error) {
      await client.close();
      throw error;
    }
  }

  async close() { await this.client.close(); }
  async ready() { await this.client.db(this.config.MONGODB_DB_NAME).command({ ping: 1 }); }

  private seal(value: Token) {
    const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', this.key, iv);
    const body = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
  }
  private open(value: string): Token {
    const b = Buffer.from(value, 'base64'), decipher = createDecipheriv('aes-256-gcm', this.key, b.subarray(0, 12));
    decipher.setAuthTag(b.subarray(12, 28));
    return JSON.parse(Buffer.concat([decipher.update(b.subarray(28)), decipher.final()]).toString());
  }

  async create(email: string, accountId: string, token: Token): Promise<Session> {
    const now = Date.now(), id = randomBytes(32).toString('base64url'), csrf = this.csrfToken(id);
    const policy=await this.onboarding.get(accountId);
    const end = now + this.config.SESSION_ABSOLUTE_HOURS * 3600000;
    token=await this.oauth.register(accountId,token,end);
    await this.sessions.insertOne({ _id: hash(id), email, accountId, authVersion:policy?.version, csrfHash: hash(csrf), tokenCipher: this.seal(token), createdAt: now, touchedAt: now, absoluteExpiresAt: end, expireAt: new Date(end) });
    return { id, email, accountId, csrf, token, createdAt: now, touchedAt: now, absoluteExpiresAt: end, authVersion:policy?.version, passwordChangeRequired:!!policy&&policy.state!=='complete' };
  }
  sessionRef(id:string){return createHmac('sha256',this.key).update('webmail:audit:v1\0').update(hash(id)).digest('hex').slice(0,32);}
  async get(id: string, rejected?:(detail:SessionDiagnostic)=>void): Promise<Session | undefined> {
    const now = Date.now();
    const filter={_id:hash(id),absoluteExpiresAt:{$gt:now},...(this.config.SESSION_IDLE_MINUTES>0?{touchedAt:{$gt:now-this.config.SESSION_IDLE_MINUTES*60000}}:{})};
    // Fixed-lifetime sessions need an authoritative read, not a write on every lookup.
    const row=await timed('session_db',()=>this.config.SESSION_IDLE_MINUTES>0
      ?this.sessions.findOneAndUpdate(filter,{$set:{touchedAt:now}},{returnDocument:'after'})
      :this.sessions.findOne(filter));
    if (!row) {
      const previous=await this.sessions.findOne({_id:hash(id)});
      const revoked=await this.revocations.findOne({_id:hash(id),expireAt:{$gt:new Date(now)}});
      rejected?.({sessionRef:this.sessionRef(id),reason:revoked?.reason||(previous?(previous.absoluteExpiresAt<=now?'absolute_timeout':'idle_timeout'):'unknown_session'),accountId:revoked?.accountId||previous?.accountId,email:revoked?.email||previous?.email});
      return undefined;
    }
    const policy=await timed('policy_db',()=>this.onboarding.get(row.accountId));
    if(policy&&policy.version!==row.authVersion){rejected?.({reason:policy.state==='complete'?'password_changed':'auth_policy_changed',sessionRef:this.sessionRef(id),accountId:row.accountId,email:row.email});return undefined;}
    return { authVersion:row.authVersion,passwordChangeRequired:!!policy&&policy.state!=='complete', id, email: row.email, accountId: row.accountId, csrf: '', token: this.open(row.tokenCipher), createdAt: row.createdAt, touchedAt: row.touchedAt, absoluteExpiresAt: row.absoluteExpiresAt };
  }
  csrfToken(id: string): string {
    // Session-bound and stable across tabs, restores and backend instances.
    // Domain separation keeps this derivation distinct from token encryption.
    return createHmac('sha256', this.key).update('webmail:csrf:v1\0').update(id).digest('base64url');
  }
  async checkCsrf(id: string, csrf: string): Promise<boolean> {
    const now = Date.now();
    const row = await this.sessions.findOne({ _id: hash(id), absoluteExpiresAt: { $gt: now }, ...(this.config.SESSION_IDLE_MINUTES>0?{touchedAt:{$gt:now-this.config.SESSION_IDLE_MINUTES*60000}}:{}) });
    if (!row) return false;
    const candidate = Buffer.from(hash(csrf), 'hex');
    const stable = Buffer.from(hash(this.csrfToken(id)), 'hex');
    // Keep an existing session's last legacy token valid during rollout. Restores
    // never replace it; new sessions use only their stable token.
    return timingSafeEqual(candidate, stable) || timingSafeEqual(candidate, Buffer.from(row.csrfHash, 'hex'));
  }
  async updateToken(id: string, token: Token) {
    await this.sessions.updateOne({ _id: hash(id) }, { $set: { tokenCipher: this.seal(token) } });
  }
  async delete(id: string, reason="logout") {
    const sessionHash = hash(id);
    const row=await this.sessions.findOne({_id:sessionHash});
    if(row)await this.revocations.replaceOne({_id:sessionHash},{_id:sessionHash,accountId:row.accountId,email:row.email,reason,expireAt:new Date(Date.now()+7*86400000)},{upsert:true});
    await this.sessions.deleteOne({ _id: sessionHash });
    await Promise.all([this.uploads.deleteMany({ sessionHash }), this.sends.deleteMany({ sessionHash })]);
  }
  async revokeAccount(accountId:string,reason='password_changed'){
    const rows=await this.sessions.find({accountId},{projection:{_id:1,email:1}}).toArray();
    if(rows.length)await this.revocations.bulkWrite(rows.map(row=>({replaceOne:{filter:{_id:row._id},replacement:{_id:row._id,accountId,email:row.email,reason,expireAt:new Date(Date.now()+7*86400000)},upsert:true}})));
    await this.sessions.deleteMany({accountId});
  }
  async addUpload(sessionId: string, blobId: string, name: string, type: string, size: number): Promise<Upload> {
    const upload = { id: randomBytes(24).toString('base64url'), sessionHash: hash(sessionId), blobId, name, type, size, expiresAt: Date.now() + 3600000 };
    await this.uploads.insertOne({ _id: upload.id, sessionHash: upload.sessionHash, blobId, name, type, size, expiresAt: upload.expiresAt, expireAt: new Date(upload.expiresAt) });
    return upload;
  }
  async getUpload(sessionId: string, id: string): Promise<Upload | undefined> {
    const row = await this.uploads.findOne({ _id: id, sessionHash: hash(sessionId), expiresAt: { $gt: Date.now() } });
    return row ? { id: row._id, sessionHash: row.sessionHash, blobId: row.blobId, name: row.name, type: row.type, size: row.size, expiresAt: row.expiresAt } : undefined;
  }
  async reserveSend(sessionId: string, payloadHash: string): Promise<boolean> {
    const sessionHash = hash(sessionId), _id = `${sessionHash}:${payloadHash}`, now = Date.now();
    await this.sends.deleteOne({ _id, expireAt: { $lte: new Date(now) } });
    try {
      await this.sends.insertOne({ _id, sessionHash, payloadHash, createdAt: now, expireAt: new Date(now + 24 * 3600000) });
      return true;
    } catch (error) {
      if (error instanceof MongoServerError && error.code === 11000) return false;
      throw error;
    }
  }
  async acceptSend(sessionId: string, payloadHash: string, submissionId: string) {
    await this.sends.updateOne({ _id: `${hash(sessionId)}:${payloadHash}` }, { $set: { submissionId } });
  }
  async releaseSend(sessionId: string, payloadHash: string) {
    await this.sends.deleteOne({ _id: `${hash(sessionId)}:${payloadHash}` });
  }
  async prune() {
    const now = Date.now();
    await Promise.all([
      this.sends.deleteMany({ expireAt: { $lte: new Date(now) } }),
      this.uploads.deleteMany({ expiresAt: { $lte: now } }),
      this.sessions.deleteMany({ expireAt: { $lte: new Date(now) } }),
    ]);
  }
}
