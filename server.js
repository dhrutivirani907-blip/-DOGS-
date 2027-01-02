require('dotenv').config();
const express=require('express'),pg=require('pg'),crypto=require('crypto'),helmet=require('helmet'),rateLimit=require('express-rate-limit'),jwt=require('jsonwebtoken'),multer=require('multer');
const app=express(),{Pool}=pg;
const PORT=process.env.PORT||10000;
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==='production'?{rejectUnauthorized:false}:false});
const BOT_TOKEN=process.env.TELEGRAM_BOT_TOKEN, BOT_USERNAME=(process.env.BOT_USERNAME||'DogsEarnRewardBot').replace(/^@/,'');
const WEBAPP_URL=process.env.WEBAPP_URL||'https://dogs-e5hm.onrender.com';
const ADMIN_PASSWORD=process.env.ADMIN_PASSWORD, JWT_SECRET=process.env.JWT_SECRET;
const AD_REWARD=5,REFERRAL_REWARD=200,MIN_WITHDRAWAL=1000;
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:5*1024*1024}});
app.use(helmet({contentSecurityPolicy:false}));app.use(express.json({limit:'1mb'}));app.use('/api',(_req,res,next)=>{res.set('Cache-Control','no-store');next()});
const authLimiter=rateLimit({windowMs:15*60*1000,max:50,standardHeaders:true,legacyHeaders:false});
const adminLimiter=rateLimit({windowMs:15*60*1000,max:8,standardHeaders:true,legacyHeaders:false});
function needEnv(){for(const k of ['DATABASE_URL','TELEGRAM_BOT_TOKEN','ADMIN_PASSWORD','JWT_SECRET'])if(!process.env[k])throw new Error('Missing environment variable: '+k)}
function safeEqual(a,b){const aa=Buffer.from(String(a)),bb=Buffer.from(String(b));return aa.length===bb.length&&crypto.timingSafeEqual(aa,bb)}
function verifyTelegram(initData){if(!BOT_TOKEN||!initData)throw new Error('Open this app from the Telegram bot.');const p=new URLSearchParams(initData),hash=p.get('hash');if(!hash)throw new Error('Invalid Telegram session.');p.delete('hash');const check=[...p.entries()].sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>`${k}=${v}`).join('\n');const secret=crypto.createHmac('sha256','WebAppData').update(BOT_TOKEN).digest();const expected=crypto.createHmac('sha256',secret).update(check).digest('hex');if(!safeEqual(hash,expected))throw new Error('Telegram authentication failed.');const authDate=Number(p.get('auth_date')||0);if(!authDate||Date.now()/1000-authDate>86400)throw new Error('Telegram session expired. Reopen the app.');const u=JSON.parse(p.get('user')||'{}');if(!u.id)throw new Error('Telegram user not found.');return {user:u,startParam:p.get('start_param')||''}}
function requireUser(req,res,next){try{const a=verifyTelegram(req.get('X-Telegram-Init-Data'));req.tg=a.user;req.startParam=a.startParam;next()}catch(e){res.status(401).json({error:e.message})}}
function requireAdmin(req,res,next){try{const token=(req.headers.authorization||'').replace(/^Bearer /,'');const data=jwt.verify(token,JWT_SECRET);if(data.role!=='admin')throw new Error();next()}catch{res.status(401).json({error:'Admin login required.'})}}
function userCode(){return crypto.randomBytes(6).toString('hex').slice(0,10).toUpperCase()}
async function botCall(method,body){const r=await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const d=await r.json();if(!d.ok)throw new Error(d.description||'Telegram API error');return d.result}
async function initDb(){await pool.query(`
CREATE TABLE IF NOT EXISTS users(
 id BIGSERIAL PRIMARY KEY, telegram_id BIGINT UNIQUE NOT NULL, user_code TEXT UNIQUE NOT NULL,
 first_name TEXT, username TEXT, balance BIGINT NOT NULL DEFAULT 0, ads_watched BIGINT NOT NULL DEFAULT 0,
 referral_count BIGINT NOT NULL DEFAULT 0, referred_by BIGINT REFERENCES users(telegram_id),
 is_banned BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 video_active_session_id UUID, video_active_started_at TIMESTAMPTZ, last_video_claim_at TIMESTAMPTZ,
 adsgram_active_session_id UUID, adsgram_active_started_at TIMESTAMPTZ,
 adsgram_day DATE, adsgram_daily_count INTEGER NOT NULL DEFAULT 0, adsgram_last_claim_at TIMESTAMPTZ,
 withdrawal_ads_count INTEGER NOT NULL DEFAULT 0, withdrawal_unlocked_until TIMESTAMPTZ, withdrawal_ads_last_claim_at TIMESTAMPTZ, withdrawal_ads_active_session_id UUID, withdrawal_ads_active_started_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS ad_sessions(
 id UUID PRIMARY KEY, telegram_id BIGINT NOT NULL REFERENCES users(telegram_id), started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 claimed BOOLEAN NOT NULL DEFAULT FALSE, claimed_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS tasks(
 id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,url TEXT NOT NULL,reward BIGINT NOT NULL CHECK(reward>0),
 active BOOLEAN NOT NULL DEFAULT TRUE,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS task_claims(
 id BIGSERIAL PRIMARY KEY,task_id BIGINT NOT NULL REFERENCES tasks(id),telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
 reward BIGINT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(task_id,telegram_id)
);
CREATE TABLE IF NOT EXISTS custom_tasks(
 id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,url TEXT NOT NULL,instructions TEXT NOT NULL,
 reward BIGINT NOT NULL CHECK(reward>0),active BOOLEAN NOT NULL DEFAULT TRUE,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS custom_task_submissions(
 id BIGSERIAL PRIMARY KEY,task_id BIGINT NOT NULL REFERENCES custom_tasks(id),
 telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),refer_link TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','rejected')),
 admin_reason TEXT,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),reviewed_at TIMESTAMPTZ,
 UNIQUE(task_id,telegram_id)
);
CREATE INDEX IF NOT EXISTS idx_custom_task_submissions_status ON custom_task_submissions(status);


CREATE TABLE IF NOT EXISTS weekly_contest_entries(
 week_start DATE NOT NULL,telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
 points BIGINT NOT NULL DEFAULT 0,ads_count INTEGER NOT NULL DEFAULT 0,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(week_start,telegram_id)
);
CREATE INDEX IF NOT EXISTS idx_weekly_contest_rank ON weekly_contest_entries(week_start,points DESC,ads_count DESC);
CREATE TABLE IF NOT EXISTS weekly_contest_sessions(
 id UUID PRIMARY KEY,telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
 week_start DATE NOT NULL,started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 claimed BOOLEAN NOT NULL DEFAULT FALSE,claimed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_weekly_contest_sessions_user ON weekly_contest_sessions(telegram_id,week_start);
UPDATE tasks SET reward=50 WHERE url LIKE 'https://t.me/%' AND reward=100;
CREATE TABLE IF NOT EXISTS referrals(
 id BIGSERIAL PRIMARY KEY,referrer_id BIGINT NOT NULL REFERENCES users(telegram_id),referred_id BIGINT UNIQUE NOT NULL REFERENCES users(telegram_id),
 reward BIGINT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS withdrawals(
 id BIGSERIAL PRIMARY KEY,telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),user_code TEXT NOT NULL,
 wallet TEXT NOT NULL,amount BIGINT NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','completed','rejected')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),admin_note TEXT
);
CREATE TABLE IF NOT EXISTS admin_logs(id BIGSERIAL PRIMARY KEY,action TEXT NOT NULL,details JSONB,created_at TIMESTAMPTZ DEFAULT NOW());
CREATE INDEX IF NOT EXISTS idx_withdrawals_status ON withdrawals(status);
CREATE INDEX IF NOT EXISTS idx_ad_sessions_user ON ad_sessions(telegram_id);
CREATE TABLE IF NOT EXISTS ad_cooldowns(
 telegram_id BIGINT PRIMARY KEY REFERENCES users(telegram_id), last_video_claim_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS adsgram_sessions(
 id UUID PRIMARY KEY, telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
 started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), claimed BOOLEAN NOT NULL DEFAULT FALSE,
 claimed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_adsgram_sessions_user ON adsgram_sessions(telegram_id,started_at);
CREATE TABLE IF NOT EXISTS mining_progress(
 telegram_id BIGINT PRIMARY KEY REFERENCES users(telegram_id), ads_progress INTEGER NOT NULL DEFAULT 0,
 last_ad_claim_at TIMESTAMPTZ, active_session_id UUID, active_started_at TIMESTAMPTZ,
 mining_balance NUMERIC(20,6) NOT NULL DEFAULT 0, mining_ads_watched BIGINT NOT NULL DEFAULT 0,
 miners_created_day DATE, miners_created_today INTEGER NOT NULL DEFAULT 0
);
ALTER TABLE mining_progress ADD COLUMN IF NOT EXISTS mining_ads_watched BIGINT NOT NULL DEFAULT 0;
ALTER TABLE mining_progress ADD COLUMN IF NOT EXISTS miners_created_day DATE;
ALTER TABLE mining_progress ADD COLUMN IF NOT EXISTS miners_created_today INTEGER NOT NULL DEFAULT 0;
-- Create the miners table before applying any migrations to it. This avoids
-- PostgreSQL 42P01 on a fresh database while remaining safe on existing DBs.
CREATE TABLE IF NOT EXISTS mining_miners(
 id BIGSERIAL PRIMARY KEY, telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
 rate NUMERIC(10,4) NOT NULL DEFAULT 0.3, started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 expires_at TIMESTAMPTZ NOT NULL, accrued_until TIMESTAMPTZ
);
ALTER TABLE mining_miners ADD COLUMN IF NOT EXISTS accrued_until TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_mining_miners_user ON mining_miners(telegram_id,expires_at);
CREATE TABLE IF NOT EXISTS milestone_progress(
 telegram_id BIGINT PRIMARY KEY REFERENCES users(telegram_id),
 ads_progress INTEGER NOT NULL DEFAULT 0,
 total_ads BIGINT NOT NULL DEFAULT 0,
 last_ad_claim_at TIMESTAMPTZ,
 active_session_id UUID,
 active_started_at TIMESTAMPTZ
);
ALTER TABLE milestone_progress ADD COLUMN IF NOT EXISTS total_ads BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_milestone_progress_total ON milestone_progress(total_ads);

-- Idempotent additive migration: existing rows and legacy session tables are retained.
ALTER TABLE users ADD COLUMN IF NOT EXISTS video_active_session_id UUID;
ALTER TABLE users ADD COLUMN IF NOT EXISTS video_active_started_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_video_claim_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS adsgram_active_session_id UUID;
ALTER TABLE users ADD COLUMN IF NOT EXISTS adsgram_active_started_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS adsgram_day DATE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS adsgram_daily_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS adsgram_last_claim_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS withdrawal_ads_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS withdrawal_unlocked_until TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS withdrawal_ads_last_claim_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS withdrawal_ads_active_session_id UUID;
ALTER TABLE users ADD COLUMN IF NOT EXISTS withdrawal_ads_active_started_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS withdrawal_ads_sessions(id UUID PRIMARY KEY,telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),claimed BOOLEAN NOT NULL DEFAULT FALSE,claimed_at TIMESTAMPTZ);

-- AdsGram native Task block rewards: daily India-time quota and one-time sessions.
CREATE TABLE IF NOT EXISTS adsgram_task_daily(telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),task_day DATE NOT NULL,completed_count INTEGER NOT NULL DEFAULT 0 CHECK(completed_count BETWEEN 0 AND 30),PRIMARY KEY(telegram_id,task_day));
-- Existing installations may already have these tables from an earlier task-system version.
-- CREATE TABLE IF NOT EXISTS does not add columns to an existing table, so migrate them explicitly.
ALTER TABLE adsgram_task_daily ADD COLUMN IF NOT EXISTS task_day DATE;
ALTER TABLE adsgram_task_daily ADD COLUMN IF NOT EXISTS completed_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE adsgram_task_daily DROP CONSTRAINT IF EXISTS adsgram_task_daily_completed_count_check;
ALTER TABLE adsgram_task_daily ADD CONSTRAINT adsgram_task_daily_completed_count_check CHECK(completed_count BETWEEN 0 AND 30);
CREATE TABLE IF NOT EXISTS premium_task_daily(telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),task_day DATE NOT NULL,completed_count INTEGER NOT NULL DEFAULT 0 CHECK(completed_count BETWEEN 0 AND 30),PRIMARY KEY(telegram_id,task_day));
CREATE TABLE IF NOT EXISTS premium_task_sessions(id UUID PRIMARY KEY,telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),task_day DATE NOT NULL,started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),claimed_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS adsgram_task_sessions(id UUID PRIMARY KEY,telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),task_day DATE NOT NULL,started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),claimed_at TIMESTAMPTZ);
ALTER TABLE adsgram_task_sessions ADD COLUMN IF NOT EXISTS task_day DATE;
ALTER TABLE adsgram_task_sessions ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE adsgram_task_sessions ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_adsgram_task_sessions_user_day ON adsgram_task_sessions(telegram_id,task_day);


-- Keep compact receipts for newly approved withdrawals; old withdrawal rows are not migrated/deleted.
CREATE TABLE IF NOT EXISTS withdrawal_receipts(
 id BIGSERIAL PRIMARY KEY,
 telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
 user_code TEXT NOT NULL,
 amount BIGINT NOT NULL,
 paid_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 status TEXT NOT NULL DEFAULT 'completed' CHECK(status='completed')
);
CREATE INDEX IF NOT EXISTS idx_withdrawal_receipts_user ON withdrawal_receipts(telegram_id,paid_at DESC);

-- Backfill today's Adsgram counter once per user from the legacy session history.
UPDATE users u SET
 adsgram_day=CURRENT_DATE,
 adsgram_daily_count=(SELECT COUNT(*)::int FROM adsgram_sessions s WHERE s.telegram_id=u.telegram_id AND s.claimed=TRUE AND s.claimed_at>=date_trunc('day',NOW())),
 adsgram_last_claim_at=(SELECT MAX(s.claimed_at) FROM adsgram_sessions s WHERE s.telegram_id=u.telegram_id AND s.claimed=TRUE AND s.claimed_at>=date_trunc('day',NOW()))
WHERE u.adsgram_day IS NULL;
UPDATE users u SET last_video_claim_at=c.last_video_claim_at FROM ad_cooldowns c WHERE u.telegram_id=c.telegram_id AND u.last_video_claim_at IS NULL;

`)}
async function ensureUser(tg,startParam){const client=await pool.connect();try{await client.query('BEGIN');let q=await client.query('SELECT * FROM users WHERE telegram_id=$1 FOR UPDATE',[String(tg.id)]);let isNew=false;if(!q.rowCount){isNew=true;const refMatch=/^ref_(\d+)$/.exec(startParam||'');let ref=refMatch?refMatch[1]:null;if(ref===String(tg.id))ref=null;if(ref){const refExists=await client.query('SELECT 1 FROM users WHERE telegram_id=$1',[ref]);if(!refExists.rowCount)ref=null;}const ins=await client.query('INSERT INTO users(telegram_id,user_code,first_name,username,referred_by) VALUES($1,$2,$3,$4,$5) RETURNING *',[String(tg.id),userCode(),tg.first_name||'',tg.username||null,ref]);q=ins;if(ref){const rq=await client.query('SELECT telegram_id FROM users WHERE telegram_id=$1 FOR UPDATE',[ref]);if(rq.rowCount){await client.query('INSERT INTO referrals(referrer_id,referred_id,reward) VALUES($1,$2,$3) ON CONFLICT(referred_id) DO NOTHING',[ref,String(tg.id),REFERRAL_REWARD]);const added=await client.query('UPDATE users SET balance=balance+$2,referral_count=referral_count+1 WHERE telegram_id=$1 RETURNING telegram_id',[ref,REFERRAL_REWARD]);/* Referral is already represented by users.referred_by and referrals; avoid duplicate future log rows. */}}}else{await client.query('UPDATE users SET first_name=$2,username=$3 WHERE telegram_id=$1',[String(tg.id),tg.first_name||'',tg.username||null]);}
if(q.rows[0].is_banned)throw new Error('This account is restricted. Contact support.');await client.query('COMMIT');return {isNew,user:q.rows[0]}}catch(e){await client.query('ROLLBACK');throw e}finally{client.release()}}
function publicUser(u){return {user_code:u.user_code,balance:Number(u.balance),ads_watched:Number(u.ads_watched),referral_count:Number(u.referral_count),referral_link:`https://t.me/${BOT_USERNAME}?startapp=ref_${u.telegram_id}`}}
app.post('/api/auth',authLimiter,requireUser,async(req,res)=>{try{const {user}=await ensureUser(req.tg,req.startParam);const q=await pool.query('SELECT telegram_id,user_code,balance,ads_watched,referral_count,is_banned FROM users WHERE telegram_id=$1',[String(req.tg.id)]);res.json(publicUser(q.rows[0]))}catch(e){res.status(403).json({error:e.message})}});
app.get('/api/me',requireUser,async(req,res)=>{try{const q=await pool.query('SELECT telegram_id,user_code,balance,ads_watched,referral_count,is_banned FROM users WHERE telegram_id=$1',[String(req.tg.id)]);if(!q.rowCount)return res.status(404).json({error:'User not registered.'});if(q.rows[0].is_banned)return res.status(403).json({error:'Account restricted.'});res.json(publicUser(q.rows[0]))}catch(e){res.status(500).json({error:'Could not load profile.'})}});
app.post('/api/ads/start',requireUser,async(req,res)=>{try{const uid=String(req.tg.id),id=crypto.randomUUID();const c=await pool.connect();try{await c.query('BEGIN');const u=await c.query('SELECT is_banned,video_active_session_id,video_active_started_at,last_video_claim_at FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');const active=u.rows[0],cd=active.last_video_claim_at;if(cd){const left=60000-(Date.now()-new Date(cd).getTime());if(left>0)throw new Error(`Please wait ${Math.ceil(left/1000)} seconds before the next ad.`)}await c.query('UPDATE users SET video_active_session_id=$2,video_active_started_at=NOW() WHERE telegram_id=$1',[uid,id]);await c.query('COMMIT');res.json({session_id:id})}catch(e){await c.query('ROLLBACK');throw e}finally{c.release()}}catch(e){res.status(400).json({error:e.message||'Could not start ad session.'})}});
app.post('/api/ads/claim',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const u=await c.query('SELECT video_active_session_id,video_active_started_at,is_banned FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');let startedAt=null;const active=u.rows[0];if(active.video_active_session_id&&active.video_active_session_id===req.body.session_id){startedAt=active.video_active_started_at}else{const legacy=await c.query('SELECT id,started_at,claimed FROM ad_sessions WHERE id=$1 AND telegram_id=$2 FOR UPDATE',[req.body.session_id,uid]);if(!legacy.rowCount||legacy.rows[0].claimed)throw new Error('Ad session not found or already claimed.');startedAt=legacy.rows[0].started_at}const seconds=(Date.now()-new Date(startedAt).getTime())/1000;if(req.body.done!==true)throw new Error('Monetag video ad completion was not confirmed.');if(seconds<12)throw new Error('Watch the Monetag video for at least 12 seconds before claiming the reward.');await c.query('UPDATE users SET balance=balance+$2,ads_watched=ads_watched+1,video_active_session_id=CASE WHEN video_active_session_id=$3 THEN NULL ELSE video_active_session_id END,video_active_started_at=CASE WHEN video_active_session_id=$3 THEN NULL ELSE video_active_started_at END WHERE telegram_id=$1',[uid,AD_REWARD,req.body.session_id]);await c.query('UPDATE users SET last_video_claim_at=NOW() WHERE telegram_id=$1',[uid]);if(!(active.video_active_session_id&&active.video_active_session_id===req.body.session_id))await c.query('UPDATE ad_sessions SET claimed=TRUE,claimed_at=NOW() WHERE id=$1',[req.body.session_id]);await c.query('COMMIT');res.json({success:true,reward:AD_REWARD,cooldown_seconds:60})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.get('/api/adsgram/status',requireUser,async(req,res)=>{try{const uid=String(req.tg.id);const q=await pool.query('SELECT CASE WHEN adsgram_day=CURRENT_DATE THEN adsgram_daily_count ELSE 0 END AS daily_count,adsgram_last_claim_at FROM users WHERE telegram_id=$1',[uid]);if(!q.rowCount)return res.status(404).json({error:'User not registered.'});const u=q.rows[0],count=Number(u.daily_count||0);const last=u.adsgram_last_claim_at;res.json({daily_count:count,daily_limit:20,reward:15,cooldown_until:count&&last&&Date.now()-new Date(last).getTime()<60000?new Date(new Date(last).getTime()+60000).toISOString():null})}catch(e){res.status(500).json({error:'Could not load Adsgram status.'})}});
app.post('/api/adsgram/start',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id),id=crypto.randomUUID();const q=await c.query('SELECT is_banned,adsgram_day,CASE WHEN adsgram_day=CURRENT_DATE THEN adsgram_daily_count ELSE 0 END AS adsgram_daily_count,adsgram_last_claim_at,adsgram_active_session_id,adsgram_active_started_at FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!q.rowCount||q.rows[0].is_banned)throw new Error('Account unavailable.');let u=q.rows[0];if(!u.adsgram_day||new Date(u.adsgram_day).toISOString().slice(0,10)!==new Date().toISOString().slice(0,10)){await c.query('UPDATE users SET adsgram_day=CURRENT_DATE,adsgram_daily_count=0 WHERE telegram_id=$1',[uid]);u.adsgram_daily_count=0;u.adsgram_last_claim_at=null}if(Number(u.adsgram_daily_count||0)>=20)throw new Error('Daily AdsGram limit reached (20 ads).');if(u.adsgram_last_claim_at&&Date.now()-new Date(u.adsgram_last_claim_at).getTime()<60000)throw new Error(`Please wait ${Math.ceil((60000-(Date.now()-new Date(u.adsgram_last_claim_at).getTime()))/1000)} seconds before the next Adsgram ad.`);await c.query('UPDATE users SET adsgram_active_session_id=$2,adsgram_active_started_at=NOW() WHERE telegram_id=$1',[uid,id]);await c.query('COMMIT');res.json({session_id:id})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Could not start Adsgram session.'})}finally{c.release()}});
app.post('/api/adsgram/claim',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const q=await c.query('SELECT is_banned,adsgram_day,CASE WHEN adsgram_day=CURRENT_DATE THEN adsgram_daily_count ELSE 0 END AS adsgram_daily_count,adsgram_last_claim_at,adsgram_active_session_id,adsgram_active_started_at FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!q.rowCount||q.rows[0].is_banned)throw new Error('Account unavailable.');const u=q.rows[0];if(req.body.done!==true)throw new Error('Adsgram ad completion was not confirmed.');let startedAt=null,isLegacy=false;if(u.adsgram_active_session_id&&u.adsgram_active_session_id===req.body.session_id){startedAt=u.adsgram_active_started_at}else{const legacy=await c.query('SELECT id,started_at,claimed FROM adsgram_sessions WHERE id=$1 AND telegram_id=$2 FOR UPDATE',[req.body.session_id,uid]);if(!legacy.rowCount||legacy.rows[0].claimed)throw new Error('Adsgram session not found or already claimed.');startedAt=legacy.rows[0].started_at;isLegacy=true}if(req.body.done!==true||(Date.now()-new Date(startedAt).getTime())/1000<1)throw new Error('Please complete the Adsgram interstitial ad first.');let count=Number(u.adsgram_daily_count||0);if(count>=20)throw new Error('Daily AdsGram limit reached (20 ads).');if(u.adsgram_last_claim_at&&Date.now()-new Date(u.adsgram_last_claim_at).getTime()<60000)throw new Error('Please wait 1 minute between Adsgram ads.');await c.query('UPDATE users SET balance=balance+15,ads_watched=ads_watched+1,adsgram_day=CURRENT_DATE,adsgram_daily_count=$2,adsgram_last_claim_at=NOW(),adsgram_active_session_id=CASE WHEN adsgram_active_session_id=$3 THEN NULL ELSE adsgram_active_session_id END,adsgram_active_started_at=CASE WHEN adsgram_active_session_id=$3 THEN NULL ELSE adsgram_active_started_at END WHERE telegram_id=$1',[uid,count+1,req.body.session_id]);if(isLegacy)await c.query('UPDATE adsgram_sessions SET claimed=TRUE,claimed_at=NOW() WHERE id=$1',[req.body.session_id]);await c.query('COMMIT');res.json({success:true,reward:15,daily_count:count+1,daily_limit:20})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.get('/api/withdrawal-ads/status',requireUser,async(req,res)=>{try{const uid=String(req.tg.id);await pool.query(`UPDATE users SET withdrawal_ads_count=0,withdrawal_unlocked_until=NULL WHERE telegram_id=$1 AND withdrawal_unlocked_until IS NOT NULL AND withdrawal_unlocked_until<=NOW()`,[uid]);const q=await pool.query('SELECT withdrawal_ads_count,withdrawal_unlocked_until,withdrawal_ads_last_claim_at FROM users WHERE telegram_id=$1',[uid]);if(!q.rowCount)return res.status(404).json({error:'User not registered.'});const u=q.rows[0],last=u.withdrawal_ads_last_claim_at;res.json({progress:Number(u.withdrawal_ads_count||0),unlocked_until:u.withdrawal_unlocked_until,cooldown_until:last&&Date.now()-new Date(last).getTime()<60000?new Date(new Date(last).getTime()+60000).toISOString():null})}catch(e){res.status(500).json({error:'Could not load withdrawal unlock status.'})}});
app.post('/api/withdrawal-ads/start',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id),id=crypto.randomUUID();const q=await c.query('SELECT is_banned,withdrawal_ads_count,withdrawal_unlocked_until,withdrawal_ads_last_claim_at FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!q.rowCount||q.rows[0].is_banned)throw new Error('Account unavailable.');const u=q.rows[0];if(u.withdrawal_unlocked_until&&new Date(u.withdrawal_unlocked_until)>new Date())throw new Error('Withdrawal is already unlocked.');if(u.withdrawal_unlocked_until&&new Date(u.withdrawal_unlocked_until)<=new Date()){await c.query('UPDATE users SET withdrawal_ads_count=0,withdrawal_unlocked_until=NULL WHERE telegram_id=$1',[uid]);u.withdrawal_ads_count=0}if(Number(u.withdrawal_ads_count)>=20)throw new Error('All 20 Monetag ads completed. Refresh withdrawal status.');if(u.withdrawal_ads_last_claim_at&&Date.now()-new Date(u.withdrawal_ads_last_claim_at).getTime()<60000)throw new Error(`Please wait ${Math.ceil((60000-(Date.now()-new Date(u.withdrawal_ads_last_claim_at).getTime()))/1000)} seconds before the next ad.`);await c.query('UPDATE users SET withdrawal_ads_active_session_id=$2,withdrawal_ads_active_started_at=NOW() WHERE telegram_id=$1',[uid,id]);await c.query('COMMIT');res.json({session_id:id})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Could not start unlock ad.'})}finally{c.release()}});
app.post('/api/withdrawal-ads/claim',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const q=await c.query('SELECT is_banned,withdrawal_ads_count,withdrawal_unlocked_until,withdrawal_ads_last_claim_at,withdrawal_ads_active_session_id,withdrawal_ads_active_started_at FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!q.rowCount||q.rows[0].is_banned)throw new Error('Account unavailable.');const u=q.rows[0];if(req.body.done!==true||!u.withdrawal_ads_active_session_id||u.withdrawal_ads_active_session_id!==req.body.session_id)throw new Error('Ad completion was not confirmed.');if((Date.now()-new Date(u.withdrawal_ads_active_started_at).getTime())<12000)throw new Error('Watch the Monetag video for at least 12 seconds before unlocking withdrawals.');if(u.withdrawal_unlocked_until&&new Date(u.withdrawal_unlocked_until)>new Date())throw new Error('Withdrawal is already unlocked.');if(u.withdrawal_ads_last_claim_at&&Date.now()-new Date(u.withdrawal_ads_last_claim_at).getTime()<60000)throw new Error('Please wait 1 minute between Monetag ads.');const count=Number(u.withdrawal_ads_count||0)+1;const unlock=count>=20;await c.query(`UPDATE users SET withdrawal_ads_count=$2,withdrawal_ads_last_claim_at=NOW(),withdrawal_unlocked_until=CASE WHEN $3 THEN NOW()+INTERVAL '2 hours' ELSE NULL END,withdrawal_ads_active_session_id=NULL,withdrawal_ads_active_started_at=NULL WHERE telegram_id=$1`,[uid,count,unlock]);await c.query('INSERT INTO withdrawal_ads_sessions(id,telegram_id,claimed,claimed_at) VALUES($1,$2,TRUE,NOW())',[req.body.session_id,uid]);await c.query('COMMIT');res.json({success:true,progress:count,required_ads:20,unlocked:unlock,unlocked_until:unlock?new Date(Date.now()+7200000).toISOString():null,cooldown_seconds:60})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
// AdsGram native Task block: client receives AdsGram's official `reward` event.
// The backend enforces a per-user, India-calendar-day cap and single-use reward sessions.
app.get('/api/super-tasks/status',requireUser,async(req,res)=>{
 try{
  const uid=String(req.tg.id);
  const q=await pool.query(`SELECT completed_count FROM adsgram_task_daily WHERE telegram_id=$1 AND task_day=(NOW() AT TIME ZONE 'Asia/Kolkata')::date`,[uid]);
  const completed=Number(q.rows[0]?.completed_count||0);
  res.json({completed_today:completed,daily_limit:30,reward:20,remaining:Math.max(0,30-completed)});
 }catch(e){res.status(500).json({error:'Could not load Super Tasks status.'})}
});
app.post('/api/super-tasks/session',requireUser,async(req,res)=>{
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const uid=String(req.tg.id);
  const u=await c.query('SELECT is_banned FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);
  if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');
  const day=await c.query("SELECT (NOW() AT TIME ZONE 'Asia/Kolkata')::date AS task_day");
  const taskDay=day.rows[0].task_day;
  await c.query('INSERT INTO adsgram_task_daily(telegram_id,task_day,completed_count) VALUES($1,$2,0) ON CONFLICT(telegram_id,task_day) DO NOTHING',[uid,taskDay]);
  const q=await c.query('SELECT completed_count FROM adsgram_task_daily WHERE telegram_id=$1 AND task_day=$2 FOR UPDATE',[uid,taskDay]);
  if(Number(q.rows[0].completed_count)>=30)throw new Error('Daily Super Tasks limit reached (30 tasks). Come back tomorrow.');
  // Reuse an existing unclaimed session instead of creating another active row.
  // This is compatible with the database's one-active-session-per-user index.
  let active=await c.query(
   'SELECT id FROM adsgram_task_sessions WHERE telegram_id=$1 AND claimed_at IS NULL ORDER BY started_at DESC LIMIT 1 FOR UPDATE',
   [uid]
  );
  let id;
  if(active.rowCount){
   id=active.rows[0].id;
   await c.query(
    'UPDATE adsgram_task_sessions SET task_day=$2,started_at=NOW() WHERE id=$1',
    [id,taskDay]
   );
  }else{
   id=crypto.randomUUID();
   // ON CONFLICT protects against a concurrent/retried request. If the unique
   // index wins the race, return the already-active session below.
   const inserted=await c.query(
    'INSERT INTO adsgram_task_sessions(id,telegram_id,task_day) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING id',
    [id,uid,taskDay]
   );
   if(!inserted.rowCount){
    active=await c.query(
     'SELECT id FROM adsgram_task_sessions WHERE telegram_id=$1 AND claimed_at IS NULL ORDER BY started_at DESC LIMIT 1',
     [uid]
    );
    if(!active.rowCount)throw new Error('A task session is already active. Please retry in a moment.');
    id=active.rows[0].id;
    await c.query('UPDATE adsgram_task_sessions SET task_day=$2,started_at=NOW() WHERE id=$1',[id,taskDay]);
   }
  }
  await c.query('COMMIT');
  res.json({session_id:id,completed_today:Number(q.rows[0].completed_count),daily_limit:30});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Could not prepare the next task.'})}
 finally{c.release()}
});
app.post('/api/super-tasks/claim',requireUser,async(req,res)=>{
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const uid=String(req.tg.id),sessionId=String(req.body.session_id||'');
  if(!/^[0-9a-f-]{36}$/i.test(sessionId))throw new Error('Invalid task session. Reload the task and try again.');
  const u=await c.query('SELECT is_banned FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);
  if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');
  const session=await c.query('SELECT * FROM adsgram_task_sessions WHERE id=$1 AND telegram_id=$2 FOR UPDATE',[sessionId,uid]);
  if(!session.rowCount||session.rows[0].claimed_at)throw new Error('This task reward was already claimed or the task session expired.');
  const today=await c.query("SELECT (NOW() AT TIME ZONE 'Asia/Kolkata')::date AS task_day");
  const taskDay=today.rows[0].task_day;
  if(String(session.rows[0].task_day)!==String(taskDay))throw new Error('This task belongs to a previous day. Load today\'s task again.');
  await c.query('INSERT INTO adsgram_task_daily(telegram_id,task_day,completed_count) VALUES($1,$2,0) ON CONFLICT(telegram_id,task_day) DO NOTHING',[uid,taskDay]);
  const daily=await c.query('SELECT completed_count FROM adsgram_task_daily WHERE telegram_id=$1 AND task_day=$2 FOR UPDATE',[uid,taskDay]);
  const count=Number(daily.rows[0].completed_count||0);
  if(count>=30)throw new Error('Daily Super Tasks limit reached (30 tasks).');
  const updated=await c.query('UPDATE adsgram_task_sessions SET claimed_at=NOW() WHERE id=$1 AND claimed_at IS NULL RETURNING id',[sessionId]);
  if(!updated.rowCount)throw new Error('This task reward was already claimed.');
  await c.query('UPDATE adsgram_task_daily SET completed_count=completed_count+1 WHERE telegram_id=$1 AND task_day=$2',[uid,taskDay]);
  const user=await c.query('UPDATE users SET balance=balance+20 WHERE telegram_id=$1 RETURNING balance',[uid]);
  const final=await c.query('SELECT completed_count FROM adsgram_task_daily WHERE telegram_id=$1 AND task_day=$2',[uid,taskDay]);
  await c.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',['adsgram_task_reward',JSON.stringify({telegram_id:uid,session_id:sessionId,reward:20,completed_today:Number(final.rows[0].completed_count)})]);
  await c.query('COMMIT');
  res.json({success:true,reward:20,balance:Number(user.rows[0].balance),completed_today:Number(final.rows[0].completed_count),daily_limit:30,remaining:Math.max(0,30-Number(final.rows[0].completed_count))});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Could not credit Super Task reward.'})}
 finally{c.release()}
});

// Premium website tasks: server-side 45-second minimum and India-time daily limit.
app.get('/api/premium-tasks/status',requireUser,async(req,res)=>{
 try{
  const uid=String(req.tg.id);
  const q=await pool.query("SELECT completed_count FROM premium_task_daily WHERE telegram_id=$1 AND task_day=(NOW() AT TIME ZONE 'Asia/Kolkata')::date",[uid]);
  const completed=Number(q.rows[0]?.completed_count||0);
  res.json({completed_today:completed,daily_limit:30,reward:15,remaining:Math.max(0,30-completed)});
 }catch(e){res.status(500).json({error:'Could not load Premium Task status.'})}
});
app.post('/api/premium-tasks/start',requireUser,async(req,res)=>{
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const uid=String(req.tg.id);
  const u=await c.query('SELECT is_banned FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);
  if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');
  const day=await c.query("SELECT (NOW() AT TIME ZONE 'Asia/Kolkata')::date AS task_day");
  const taskDay=day.rows[0].task_day;
  await c.query('INSERT INTO premium_task_daily(telegram_id,task_day,completed_count) VALUES($1,$2,0) ON CONFLICT(telegram_id,task_day) DO NOTHING',[uid,taskDay]);
  const q=await c.query('SELECT completed_count FROM premium_task_daily WHERE telegram_id=$1 AND task_day=$2 FOR UPDATE',[uid,taskDay]);
  if(Number(q.rows[0].completed_count)>=30)throw new Error('Daily Premium Task limit reached (30 tasks). Come back tomorrow.');
  const id=crypto.randomUUID();
  await c.query('INSERT INTO premium_task_sessions(id,telegram_id,task_day) VALUES($1,$2,$3)',[id,uid,taskDay]);
  await c.query('COMMIT');
  res.json({session_id:id,started_at:Date.now(),minimum_seconds:45});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Could not start Premium Task.'})}
 finally{c.release()}
});
// Cancel a Premium Task session when the user returns before the 45-second minimum.
// Marking claimed_at makes the session permanently unusable by the claim endpoint.
app.post('/api/premium-tasks/cancel',requireUser,async(req,res)=>{
 try{
  const uid=String(req.tg.id),sessionId=String(req.body.session_id||'');
  if(!/^[0-9a-f-]{36}$/i.test(sessionId))throw new Error('Invalid task session.');
  const result=await pool.query(
   'UPDATE premium_task_sessions SET claimed_at=NOW() WHERE id=$1 AND telegram_id=$2 AND claimed_at IS NULL RETURNING id',
   [sessionId,uid]
  );
  res.json({success:true,cancelled:result.rowCount===1});
 }catch(e){res.status(400).json({error:e.message||'Could not cancel Premium Task.'})}
});

app.post('/api/premium-tasks/claim',requireUser,async(req,res)=>{
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const uid=String(req.tg.id),sessionId=String(req.body.session_id||'');
  if(!/^[0-9a-f-]{36}$/i.test(sessionId))throw new Error('Invalid task session. Please start again.');
  const u=await c.query('SELECT is_banned FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);
  if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');
  const q=await c.query('SELECT * FROM premium_task_sessions WHERE id=$1 AND telegram_id=$2 FOR UPDATE',[sessionId,uid]);
  if(!q.rowCount||q.rows[0].claimed_at)throw new Error('This Premium Task was already claimed or expired.');
  const session=q.rows[0];
  const elapsed=(Date.now()-new Date(session.started_at).getTime())/1000;
  if(elapsed<45)throw new Error('Stay on the task website for at least 45 seconds before claiming.');
  const today=await c.query("SELECT (NOW() AT TIME ZONE 'Asia/Kolkata')::date AS task_day");
  const taskDay=today.rows[0].task_day;
  if(String(session.task_day)!==String(taskDay))throw new Error('This task belongs to a previous day. Start a new task.');
  await c.query('INSERT INTO premium_task_daily(telegram_id,task_day,completed_count) VALUES($1,$2,0) ON CONFLICT(telegram_id,task_day) DO NOTHING',[uid,taskDay]);
  const daily=await c.query('SELECT completed_count FROM premium_task_daily WHERE telegram_id=$1 AND task_day=$2 FOR UPDATE',[uid,taskDay]);
  const count=Number(daily.rows[0].completed_count||0);
  if(count>=30)throw new Error('Daily Premium Task limit reached (30 tasks).');
  const updated=await c.query('UPDATE premium_task_sessions SET claimed_at=NOW() WHERE id=$1 AND claimed_at IS NULL RETURNING id',[sessionId]);
  if(!updated.rowCount)throw new Error('This Premium Task was already claimed.');
  await c.query('UPDATE premium_task_daily SET completed_count=completed_count+1 WHERE telegram_id=$1 AND task_day=$2',[uid,taskDay]);
  const user=await c.query('UPDATE users SET balance=balance+15 WHERE telegram_id=$1 RETURNING balance',[uid]);
  const final=await c.query('SELECT completed_count FROM premium_task_daily WHERE telegram_id=$1 AND task_day=$2',[uid,taskDay]);
  await c.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',['premium_website_task_reward',JSON.stringify({telegram_id:uid,session_id:sessionId,reward:15,completed_today:Number(final.rows[0].completed_count)})]);
  await c.query('COMMIT');
  res.json({success:true,reward:15,balance:Number(user.rows[0].balance),completed_today:Number(final.rows[0].completed_count),daily_limit:30});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Could not claim Premium Task reward.'})}
 finally{c.release()}
});

// Telegram task claims; Adsgram interstitial rewards are handled by the ad endpoints.
app.get('/api/tasks',requireUser,async(req,res)=>{try{const q=await pool.query(`SELECT t.id,t.title,t.url,CASE WHEN t.url LIKE 'https://t.me/%' THEN 50 ELSE t.reward END AS reward,EXISTS(SELECT 1 FROM task_claims c WHERE c.task_id=t.id AND c.telegram_id=$1) claimed FROM tasks t WHERE t.active=TRUE AND (t.url LIKE 'https://t.me/%' OR t.url LIKE 'https://telegram.me/%') ORDER BY t.id DESC`,[String(req.tg.id)]);res.json({tasks:q.rows.map(x=>({...x,reward:Number(x.reward)}))})}catch(e){res.status(500).json({error:'Could not load tasks.'})}});
app.post('/api/tasks/:id/claim',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const t=await c.query(`SELECT * FROM tasks WHERE id=$1 AND active=TRUE AND (url LIKE 'https://t.me/%' OR url LIKE 'https://telegram.me/%') FOR UPDATE`,[req.params.id]);if(!t.rowCount)throw new Error('Task is no longer available.');const taskReward=String(t.rows[0].url).startsWith('https://t.me/')?50:Number(t.rows[0].reward);if(String(t.rows[0].url).startsWith('https://t.me/'))await c.query('UPDATE tasks SET reward=50 WHERE id=$1',[t.rows[0].id]);await c.query('INSERT INTO task_claims(task_id,telegram_id,reward) VALUES($1,$2,$3)',[t.rows[0].id,String(req.tg.id),taskReward]);await c.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1',[String(req.tg.id),taskReward]);await c.query('COMMIT');res.json({success:true,reward:taskReward})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.code==='23505'?'This task was already claimed.':e.message})}finally{c.release()}});


app.get('/api/custom-tasks',requireUser,async(req,res)=>{
 try{
  const uid=String(req.tg.id);
  const q=await pool.query(`SELECT t.id,t.title,t.url,t.instructions,t.reward,
   s.id AS submission_id,s.status,s.admin_reason
   FROM custom_tasks t LEFT JOIN custom_task_submissions s ON s.task_id=t.id AND s.telegram_id=$1
   WHERE t.active=TRUE ORDER BY t.id DESC`,[uid]);
  res.json({tasks:q.rows.map(x=>({...x,reward:Number(x.reward)}))});
 }catch(e){res.status(500).json({error:'Could not load custom tasks.'})}
});
app.post('/api/custom-tasks/:id/submit',requireUser,async(req,res)=>{
 const referLink=String(req.body.refer_link||'').trim();
 if(referLink.length<8||referLink.length>2000||!/^https?:\/\//i.test(referLink))return res.status(400).json({error:'Please enter a valid referral link.'});
 try{
  const t=await pool.query('SELECT id FROM custom_tasks WHERE id=$1 AND active=TRUE',[req.params.id]);
  if(!t.rowCount)return res.status(404).json({error:'Task is no longer available.'});
  const q=await pool.query(`INSERT INTO custom_task_submissions(task_id,telegram_id,refer_link)
   VALUES($1,$2,$3) RETURNING id,status`,[req.params.id,String(req.tg.id),referLink]);
  res.json({success:true,submission:q.rows[0]});
 }catch(e){res.status(400).json({error:e.code==='23505'?'You have already submitted this task.':e.message})}
});
app.get('/api/custom-tasks/submissions',requireUser,async(req,res)=>{
 try{const q=await pool.query(`SELECT s.id,s.status,s.admin_reason,t.title,t.reward FROM custom_task_submissions s JOIN custom_tasks t ON t.id=s.task_id WHERE s.telegram_id=$1 ORDER BY s.id DESC`,[String(req.tg.id)]);res.json({submissions:q.rows.map(x=>({...x,reward:Number(x.reward)}))})}
 catch(e){res.status(500).json({error:'Could not load submissions.'})}
});

function weeklyWeekSql(){return "date_trunc('week',NOW())::date"}
app.get('/api/weekly-contest/status',requireUser,async(req,res)=>{
 try{
  const q=await pool.query(`SELECT COALESCE(e.points,0)::bigint AS points,COALESCE(e.ads_count,0)::int AS ads_count,${weeklyWeekSql()} AS week_start FROM (SELECT 1) x LEFT JOIN weekly_contest_entries e ON e.telegram_id=$1 AND e.week_start=${weeklyWeekSql()}`,[String(req.tg.id)]);
  res.json({points:Number(q.rows[0].points),ads_count:Number(q.rows[0].ads_count),week_start:q.rows[0].week_start,qualified:Number(q.rows[0].ads_count)>=1000,qualification_ads:1000,prize_pool:7000});
 }catch(e){res.status(500).json({error:'Could not load weekly contest status.'})}
});
app.post('/api/weekly-contest/start',requireUser,async(req,res)=>{
 try{
  const uid=String(req.tg.id),id=crypto.randomUUID();
  const user=await pool.query('SELECT is_banned FROM users WHERE telegram_id=$1',[uid]);
  if(!user.rowCount||user.rows[0].is_banned)throw new Error('Account unavailable.');
  await pool.query(`INSERT INTO weekly_contest_sessions(id,telegram_id,week_start,started_at) VALUES($1,$2,${weeklyWeekSql()},NOW())`,[id,uid]);
  res.json({session_id:id});
 }catch(e){res.status(400).json({error:e.message||'Could not start weekly contest ad.'})}
});
app.post('/api/weekly-contest/claim',requireUser,async(req,res)=>{
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const uid=String(req.tg.id);
  const sess=await c.query('SELECT id,week_start,started_at,claimed FROM weekly_contest_sessions WHERE id=$1 AND telegram_id=$2 FOR UPDATE',[req.body.session_id,uid]);
  if(!sess.rowCount||sess.rows[0].claimed)throw new Error('Ad session not found or already claimed.');
  if(req.body.done!==true||(Date.now()-new Date(sess.rows[0].started_at).getTime())/1000<1)throw new Error('Please complete the Adsgram interstitial ad. No point was added.');
  const user=await c.query('SELECT is_banned FROM users WHERE telegram_id=$1 FOR UPDATE',[uid]);
  if(!user.rowCount||user.rows[0].is_banned)throw new Error('Account unavailable.');
  await c.query(`INSERT INTO weekly_contest_entries(week_start,telegram_id,points,ads_count,updated_at) VALUES($1,$2,1,1,NOW()) ON CONFLICT(week_start,telegram_id) DO UPDATE SET points=weekly_contest_entries.points+1,ads_count=weekly_contest_entries.ads_count+1,updated_at=NOW()`,[sess.rows[0].week_start,uid]);
  await c.query('UPDATE weekly_contest_sessions SET claimed=TRUE,claimed_at=NOW() WHERE id=$1',[req.body.session_id]);
  const entry=await c.query('SELECT points,ads_count FROM weekly_contest_entries WHERE week_start=$1 AND telegram_id=$2',[sess.rows[0].week_start,uid]);
  await c.query('COMMIT');
  res.json({success:true,points:Number(entry.rows[0].points),ads_count:Number(entry.rows[0].ads_count)});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Could not claim weekly contest point.'})}
 finally{c.release()}
});
app.get('/api/weekly-contest/leaderboard',requireUser,async(req,res)=>{
 try{
  const q=await pool.query(`SELECT ROW_NUMBER() OVER(ORDER BY e.points DESC,e.ads_count DESC,e.updated_at ASC) AS rank,u.user_code AS user_id,e.points,e.ads_count,(e.ads_count>=1000) AS qualified,CASE WHEN ROW_NUMBER() OVER(ORDER BY e.points DESC,e.ads_count DESC,e.updated_at ASC)=1 AND e.ads_count>=1000 THEN 7000 ELSE 0 END AS reward FROM weekly_contest_entries e JOIN users u ON u.telegram_id=e.telegram_id WHERE e.week_start=${weeklyWeekSql()} ORDER BY e.points DESC,e.ads_count DESC,e.updated_at ASC LIMIT 100`);
  res.json({prize_pool:7000,qualification_ads:1000,leaderboard:q.rows.map(x=>({...x,rank:Number(x.rank),points:Number(x.points),ads_count:Number(x.ads_count),reward:Number(x.reward),qualified:!!x.qualified}))});
 }catch(e){res.status(500).json({error:'Could not load weekly leaderboard.'})}
});

function validTonAddress(a){return /^(EQ|UQ)[A-Za-z0-9_-]{46}$/.test(a)||/^0:[a-fA-F0-9]{64}$/.test(a)}
app.post('/api/withdrawals',requireUser,async(req,res)=>{const amount=Number(req.body.amount),wallet=String(req.body.wallet||'').trim();if(!Number.isSafeInteger(amount)||amount<MIN_WITHDRAWAL)return res.status(400).json({error:`Minimum withdrawal is ${MIN_WITHDRAWAL} DOGS.`});if(!validTonAddress(wallet))return res.status(400).json({error:'Enter a valid TON wallet address.'});const c=await pool.connect();try{await c.query('BEGIN');const u=await c.query('SELECT * FROM users WHERE telegram_id=$1 FOR UPDATE',[String(req.tg.id)]);if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');if(!u.rows[0].withdrawal_unlocked_until||new Date(u.rows[0].withdrawal_unlocked_until)<=new Date())throw new Error('Withdrawal locked. Watch 20 Monetag ads to unlock withdrawals for 2 hours.');if(Number(u.rows[0].balance)<amount)throw new Error('Insufficient DOGS balance.');await c.query('UPDATE users SET balance=balance-$2 WHERE telegram_id=$1',[String(req.tg.id),amount]);const w=await c.query('INSERT INTO withdrawals(telegram_id,user_code,wallet,amount) VALUES($1,$2,$3,$4) RETURNING id,status,created_at',[String(req.tg.id),u.rows[0].user_code,wallet,amount]);await c.query('COMMIT');res.json({success:true,withdrawal:w.rows[0]})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.get('/api/withdrawals',requireUser,async(req,res)=>{try{const q=await pool.query(`(SELECT id,wallet,amount,status,created_at FROM withdrawals WHERE telegram_id=$1) UNION ALL (SELECT -id AS id,NULL AS wallet,amount,status,paid_at AS created_at FROM withdrawal_receipts WHERE telegram_id=$1) ORDER BY created_at DESC LIMIT 50`,[String(req.tg.id)]);res.json({withdrawals:q.rows.map(w=>({...w,amount:Number(w.amount)}))})}catch(e){res.status(500).json({error:'Could not load withdrawal history.'})}});
app.get('/admin',(_,res)=>res.type('html').send(Buffer.from('PCFkb2N0eXBlIGh0bWw+PGh0bWw+PGhlYWQ+PG1ldGEgY2hhcnNldD0idXRmLTgiPjxtZXRhIG5hbWU9InZpZXdwb3J0IiBjb250ZW50PSJ3aWR0aD1kZXZpY2Utd2lkdGgsaW5pdGlhbC1zY2FsZT0xIj48dGl0bGU+RE9HUyBBZG1pbjwvdGl0bGU+PHN0eWxlPgoqe2JveC1zaXppbmc6Ym9yZGVyLWJveH1ib2R5e21hcmdpbjowO2JhY2tncm91bmQ6I2YzZjNmMTtjb2xvcjojMTExO2ZvbnQtZmFtaWx5OkFyaWFsLHNhbnMtc2VyaWZ9LndyYXB7bWF4LXdpZHRoOjExMDBweDttYXJnaW46YXV0bztwYWRkaW5nOjI0cHh9LnRvcHtkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47YWxpZ24taXRlbXM6Y2VudGVyO21hcmdpbi1ib3R0b206MjJweH1oMXtmb250LXNpemU6MjJweH0uY2FyZHtiYWNrZ3JvdW5kOiNmZmY7Ym9yZGVyOjFweCBzb2xpZCAjZTZlNmUyO2JvcmRlci1yYWRpdXM6MThweDtwYWRkaW5nOjE4cHg7bWFyZ2luOjE0cHggMH0uZ3JpZHtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOnJlcGVhdChhdXRvLWZpdCxtaW5tYXgoMTUwcHgsMWZyKSk7Z2FwOjEycHh9LnN0YXR7YmFja2dyb3VuZDojZjdmN2Y1O2JvcmRlci1yYWRpdXM6MTRweDtwYWRkaW5nOjE1cHh9LnN0YXQgc21hbGx7Y29sb3I6Izc3N30uc3RhdCBie2Rpc3BsYXk6YmxvY2s7Zm9udC1zaXplOjI0cHg7bWFyZ2luLXRvcDo4cHh9aW5wdXQsdGV4dGFyZWEsYnV0dG9ue2ZvbnQ6aW5oZXJpdH1pbnB1dCx0ZXh0YXJlYXt3aWR0aDoxMDAlO3BhZGRpbmc6MTJweDtib3JkZXI6MXB4IHNvbGlkICNkZGQ7Ym9yZGVyLXJhZGl1czoxMHB4O21hcmdpbjo3cHggMH1idXR0b257Ym9yZGVyOjA7Ym9yZGVyLXJhZGl1czoxMHB4O3BhZGRpbmc6MTFweCAxNHB4O2JhY2tncm91bmQ6IzExMTtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjcwMDtjdXJzb3I6cG9pbnRlcjttYXJnaW46NHB4fWJ1dHRvbi5saWdodHtiYWNrZ3JvdW5kOiNlZWU7Y29sb3I6IzExMX1idXR0b24ucmVke2JhY2tncm91bmQ6IzlkMjYyNn10YWJsZXt3aWR0aDoxMDAlO2JvcmRlci1jb2xsYXBzZTpjb2xsYXBzZTtmb250LXNpemU6MTJweH10aCx0ZHt0ZXh0LWFsaWduOmxlZnQ7cGFkZGluZzoxMHB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICNlZWU7dmVydGljYWwtYWxpZ246dG9wO3dvcmQtYnJlYWs6YnJlYWstd29yZH0udGFibGV3cmFwe292ZXJmbG93OmF1dG99LmhpZGRlbntkaXNwbGF5Om5vbmV9Lm1zZ3tmb250LXNpemU6MTJweDtjb2xvcjojNjY2O3doaXRlLXNwYWNlOnByZS13cmFwfS5hY3Rpb25ze21pbi13aWR0aDoxNzBweH0uc2VjdGlvbntmb250LXdlaWdodDo4MDA7Zm9udC1zaXplOjE3cHg7bWFyZ2luLWJvdHRvbToxMnB4fUBtZWRpYShtYXgtd2lkdGg6NjAwcHgpey53cmFwe3BhZGRpbmc6MTRweH10aCx0ZHtwYWRkaW5nOjhweH19Cjwvc3R5bGU+PC9oZWFkPjxib2R5PjxkaXYgY2xhc3M9IndyYXAiPjxkaXYgY2xhc3M9InRvcCI+PGgxPiRET0dTJCDCtyBBRE1JTiBQQU5FTDwvaDE+PGJ1dHRvbiBjbGFzcz0ibGlnaHQiIG9uY2xpY2s9ImxvZ291dCgpIj5Mb2cgb3V0PC9idXR0b24+PC9kaXY+CjxkaXYgaWQ9ImxvZ2luIiBjbGFzcz0iY2FyZCI+PGRpdiBjbGFzcz0ic2VjdGlvbiI+QWRtaW4gbG9naW48L2Rpdj48aW5wdXQgaWQ9InBhc3N3b3JkIiB0eXBlPSJwYXNzd29yZCIgcGxhY2Vob2xkZXI9IkFkbWluIHBhc3N3b3JkIj48YnV0dG9uIG9uY2xpY2s9ImxvZ2luKCkiPkxvZ2luPC9idXR0b24+PGRpdiBpZD0ibG9naW5Nc2ciIGNsYXNzPSJtc2ciPjwvZGl2PjwvZGl2Pgo8ZGl2IGlkPSJkYXNoIiBjbGFzcz0iaGlkZGVuIj4KPGRpdiBjbGFzcz0iZ3JpZCIgaWQ9InN0YXRzIj48L2Rpdj4KPGRpdiBjbGFzcz0iY2FyZCI+PGRpdiBjbGFzcz0ic2VjdGlvbiI+V2l0aGRyYXdhbCByZXF1ZXN0czwvZGl2PjxkaXYgY2xhc3M9InRhYmxld3JhcCI+PHRhYmxlPjx0aGVhZD48dHI+PHRoPklEIC8gVXNlcjwvdGg+PHRoPlRPTiBhZGRyZXNzPC90aD48dGg+QW1vdW50PC90aD48dGg+VG90YWwgYWRzIHdhdGNoZWQ8L3RoPjx0aD5Ub3RhbCByZWZlcnJhbHM8L3RoPjx0aD5TdGF0dXM8L3RoPjx0aD5DcmVhdGVkPC90aD48dGg+QWN0aW9uczwvdGg+PC90cj48L3RoZWFkPjx0Ym9keSBpZD0id2l0aGRyYXdhbHMiPjwvdGJvZHk+PC90YWJsZT48L2Rpdj48L2Rpdj4KPGRpdiBjbGFzcz0iY2FyZCI+PGRpdiBjbGFzcz0ic2VjdGlvbiI+Q3JlYXRlIFRlbGVncmFtIHRhc2s8L2Rpdj48aW5wdXQgaWQ9InRhc2tUaXRsZSIgcGxhY2Vob2xkZXI9IlRhc2sgbmFtZSI+PGlucHV0IGlkPSJ0YXNrVXJsIiBwbGFjZWhvbGRlcj0iaHR0cHM6Ly90Lm1lL2NoYW5uZWwiPjxpbnB1dCBpZD0idGFza1Jld2FyZCIgdHlwZT0ibnVtYmVyIiBwbGFjZWhvbGRlcj0iUmV3YXJkIGluIERPR1MiPjxidXR0b24gb25jbGljaz0iY3JlYXRlVGFzaygpIj5DcmVhdGUgdGFzazwvYnV0dG9uPjxkaXYgaWQ9InRhc2tNc2ciIGNsYXNzPSJtc2ciPjwvZGl2PjwvZGl2Pgo8ZGl2IGNsYXNzPSJjYXJkIj48ZGl2IGNsYXNzPSJzZWN0aW9uIj5DcmVhdGUgV2Vic2l0ZSBUYXNrPC9kaXY+CjxpbnB1dCBpZD0iY3VzdG9tVGFza1RpdGxlIiBwbGFjZWhvbGRlcj0iVGFzayBuYW1lIj4KPGlucHV0IGlkPSJjdXN0b21UYXNrVXJsIiBwbGFjZWhvbGRlcj0iV2Vic2l0ZSBVUkwgKGh0dHBzOi8vLi4uKSI+Cjx0ZXh0YXJlYSBpZD0iY3VzdG9tVGFza0luc3RydWN0aW9ucyIgcm93cz0iMyIgcGxhY2Vob2xkZXI9IlRhc2sgcmVxdWlyZW1lbnRzIC8gaW5zdHJ1Y3Rpb25zIj48L3RleHRhcmVhPgo8aW5wdXQgaWQ9ImN1c3RvbVRhc2tSZXdhcmQiIHR5cGU9Im51bWJlciIgbWluPSIxIiBzdGVwPSIxIiBwbGFjZWhvbGRlcj0iUmV3YXJkIGluIERPR1MiPgo8YnV0dG9uIG9uY2xpY2s9ImNyZWF0ZUN1c3RvbVRhc2soKSI+Q3JlYXRlIHdlYnNpdGUgdGFzazwvYnV0dG9uPjxkaXYgaWQ9ImN1c3RvbVRhc2tNc2ciIGNsYXNzPSJtc2ciPjwvZGl2PjwvZGl2Pgo8ZGl2IGNsYXNzPSJjYXJkIj48ZGl2IGNsYXNzPSJzZWN0aW9uIj5XZWJzaXRlIHRhc2sgc3VibWlzc2lvbnM8L2Rpdj48YnV0dG9uIGNsYXNzPSJsaWdodCIgb25jbGljaz0ibG9hZEN1c3RvbVN1Ym1pc3Npb25zKCkiPlJlZnJlc2ggc3VibWlzc2lvbnM8L2J1dHRvbj4KPGRpdiBjbGFzcz0idGFibGV3cmFwIj48dGFibGU+PHRoZWFkPjx0cj48dGg+U3VibWlzc2lvbiAvIFVzZXI8L3RoPjx0aD5UYXNrPC90aD48dGg+UmVmZXJyYWwgbGluazwvdGg+PHRoPlN0YXR1czwvdGg+PHRoPlJldmlldzwvdGg+PC90cj48L3RoZWFkPjx0Ym9keSBpZD0iY3VzdG9tU3VibWlzc2lvbnMiPjwvdGJvZHk+PC90YWJsZT48L2Rpdj48ZGl2IGlkPSJjdXN0b21TdWJtaXNzaW9uTXNnIiBjbGFzcz0ibXNnIj48L2Rpdj48L2Rpdj4KPGRpdiBjbGFzcz0iY2FyZCI+PGRpdiBjbGFzcz0ic2VjdGlvbiI+QmFuIC8gVW5iYW4gdXNlcjwvZGl2PjxpbnB1dCBpZD0idXNlckNvZGUiIHBsYWNlaG9sZGVyPSJVc2VyIElEIGUuZy4gQTFCMkMzRDRFNSI+PGJ1dHRvbiBvbmNsaWNrPSJiYW5Vc2VyKHRydWUpIj5CYW48L2J1dHRvbj48YnV0dG9uIGNsYXNzPSJsaWdodCIgb25jbGljaz0iYmFuVXNlcihmYWxzZSkiPlVuYmFuPC9idXR0b24+PGRpdiBpZD0idXNlck1zZyIgY2xhc3M9Im1zZyI+PC9kaXY+PC9kaXY+CjxkaXYgY2xhc3M9ImNhcmQiPjxkaXYgY2xhc3M9InNlY3Rpb24iPldlZWtseSBjb250ZXN0IGNvbnRyb2xzPC9kaXY+PHAgY2xhc3M9Im1zZyI+UmVzZXQgdGhlIGN1cnJlbnQgd2VlaydzIGxlYWRlcmJvYXJkIGFuZCBjb250ZXN0IGFkIHByb2dyZXNzIGZvciBhbGwgdXNlcnMuIFRoaXMgY2Fubm90IGJlIHVuZG9uZS48L3A+PGJ1dHRvbiBjbGFzcz0icmVkIiBvbmNsaWNrPSJyZXNldFdlZWtseSgpIj5SZXNldCB3ZWVrbHkgbGVhZGVyYm9hcmQ8L2J1dHRvbj48ZGl2IGlkPSJ3ZWVrbHlSZXNldE1zZyIgY2xhc3M9Im1zZyI+PC9kaXY+PC9kaXY+CjxkaXYgY2xhc3M9ImNhcmQiPjxkaXYgY2xhc3M9InNlY3Rpb24iPkNyZWRpdCBET0dTIHRvIGEgdXNlcjwvZGl2PjxpbnB1dCBpZD0iY3JlZGl0VGVsZWdyYW1JZCIgaW5wdXRtb2RlPSJudW1lcmljIiBwbGFjZWhvbGRlcj0iVGVsZWdyYW0gSUQgb3IgYXBwIFVzZXIgSUQiPjxpbnB1dCBpZD0iY3JlZGl0QW1vdW50IiB0eXBlPSJudW1iZXIiIG1pbj0iMSIgc3RlcD0iMSIgcGxhY2Vob2xkZXI9IkRPR1MgYW1vdW50IHRvIGFkZCI+PGJ1dHRvbiBvbmNsaWNrPSJjcmVkaXREb2dzKCkiPkFkZCBET0dTIHRvIHVzZXIgYmFsYW5jZTwvYnV0dG9uPjxkaXYgaWQ9ImNyZWRpdE1zZyIgY2xhc3M9Im1zZyI+PC9kaXY+PC9kaXY+CjxkaXYgY2xhc3M9ImNhcmQiPjxkaXYgY2xhc3M9InNlY3Rpb24iPkJyb2FkY2FzdCB0byBib3QgdXNlcnM8L2Rpdj48dGV4dGFyZWEgaWQ9ImJyb2FkY2FzdFRleHQiIHJvd3M9IjQiIHBsYWNlaG9sZGVyPSJXcml0ZSB5b3VyIGJyb2FkY2FzdCBtZXNzYWdlIj48L3RleHRhcmVhPjxpbnB1dCBpZD0iYnJvYWRjYXN0UGhvdG8iIHR5cGU9ImZpbGUiIGFjY2VwdD0iaW1hZ2UvKiI+PGJ1dHRvbiBvbmNsaWNrPSJicm9hZGNhc3QoKSI+U2VuZCBicm9hZGNhc3Q8L2J1dHRvbj48ZGl2IGlkPSJicm9hZGNhc3RNc2ciIGNsYXNzPSJtc2ciPjwvZGl2PjxwIGNsYXNzPSJtc2ciPlJlY2lwaWVudHMgbXVzdCBoYXZlIHN0YXJ0ZWQgeW91ciBUZWxlZ3JhbSBib3QuIEltYWdlIHNpemUgbGltaXQ6IDUgTUIuPC9wPjwvZGl2Pgo8L2Rpdj48L2Rpdj48c2NyaXB0PgpsZXQgdG9rZW49Jyc7ZnVuY3Rpb24gYXV0aEhlYWRlcnMoKXtyZXR1cm4geydBdXRob3JpemF0aW9uJzonQmVhcmVyICcrdG9rZW59fWFzeW5jIGZ1bmN0aW9uIHJlcShwYXRoLG9wdHM9e30pe2NvbnN0IHI9YXdhaXQgZmV0Y2goJy9hcGkvYWRtaW4nK3BhdGgsey4uLm9wdHMsaGVhZGVyczp7Li4uYXV0aEhlYWRlcnMoKSwuLi4ob3B0cy5oZWFkZXJzfHx7fSl9fSk7Y29uc3QgZD1hd2FpdCByLmpzb24oKTtpZighci5vayl0aHJvdyBFcnJvcihkLmVycm9yfHwnUmVxdWVzdCBmYWlsZWQnKTtyZXR1cm4gZH0KYXN5bmMgZnVuY3Rpb24gbG9naW4oKXt0cnl7Y29uc3Qgcj1hd2FpdCBmZXRjaCgnL2FwaS9hZG1pbi9sb2dpbicse21ldGhvZDonUE9TVCcsaGVhZGVyczp7J0NvbnRlbnQtVHlwZSc6J2FwcGxpY2F0aW9uL2pzb24nfSxib2R5OkpTT04uc3RyaW5naWZ5KHtwYXNzd29yZDpkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncGFzc3dvcmQnKS52YWx1ZX0pfSk7Y29uc3QgZD1hd2FpdCByLmpzb24oKTtpZighci5vayl0aHJvdyBFcnJvcihkLmVycm9yKTt0b2tlbj1kLnRva2VuO2RvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdsb2dpbicpLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpO2RvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkYXNoJykuY2xhc3NMaXN0LnJlbW92ZSgnaGlkZGVuJyk7YXdhaXQgbG9hZCgpO2F3YWl0IGxvYWRDdXN0b21TdWJtaXNzaW9ucygpfWNhdGNoKGUpe2RvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdsb2dpbk1zZycpLnRleHRDb250ZW50PWUubWVzc2FnZX19CmZ1bmN0aW9uIGxvZ291dCgpe3Rva2VuPScnO2RvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkYXNoJykuY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2xvZ2luJykuY2xhc3NMaXN0LnJlbW92ZSgnaGlkZGVuJyl9CmFzeW5jIGZ1bmN0aW9uIGxvYWQoKXtjb25zdCBbcyx3XT1hd2FpdCBQcm9taXNlLmFsbChbcmVxKCcvc3RhdHMnKSxyZXEoJy93aXRoZHJhd2FscycpXSk7ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3N0YXRzJykuaW5uZXJIVE1MPVtbJ1RvdGFsIHVzZXJzJyxzLnRvdGFsX3VzZXJzXSxbJ0FkcyB3YXRjaGVkJyxzLnRvdGFsX2Fkc10sWydUYXNrcyBjb21wbGV0ZWQnLHMudG90YWxfdGFza3NdLFsnUHJlbWl1bSB0YXNrcyBjb21wbGV0ZWQnLHMudG90YWxfcHJlbWl1bV90YXNrc10sWydET0dTIHBhaWQnLHMudG90YWxfcGFpZF0sWydQZW5kaW5nIHJlcXVlc3RzJyxzLnBlbmRpbmdfcmVxdWVzdHNdLFsnTWluaW5nIGFkcyB3YXRjaGVkJyxzLm1pbmluZ19hZHNfd2F0Y2hlZF0sWydNaWxlc3RvbmUgYWRzIHdhdGNoZWQnLHMubWlsZXN0b25lX2Fkc193YXRjaGVkXSxbJ0FjdGl2ZSBtaW5lcnMnLHMuYWN0aXZlX21pbmVyc11dLm1hcCh4PT5gPGRpdiBjbGFzcz0ic3RhdCI+PHNtYWxsPiR7eFswXX08L3NtYWxsPjxiPiR7TnVtYmVyKHhbMV0pLnRvTG9jYWxlU3RyaW5nKCl9PC9iPjwvZGl2PmApLmpvaW4oJycpO2RvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd3aXRoZHJhd2FscycpLmlubmVySFRNTD13LndpdGhkcmF3YWxzLm1hcCh4PT5gPHRyPjx0ZD4jJHt4LmlkfTxicj4ke3gudXNlcl9jb2RlfTxicj48c21hbGw+JHt4LnRlbGVncmFtX2lkfTwvc21hbGw+PC90ZD48dGQ+JHt4LndhbGxldH08L3RkPjx0ZD4ke3guYW1vdW50fSBET0dTPC90ZD48dGQ+JHtOdW1iZXIoeC50b3RhbF9hZHN8fDApLnRvTG9jYWxlU3RyaW5nKCl9PC90ZD48dGQ+JHtOdW1iZXIoeC50b3RhbF9yZWZlcnJhbHN8fDApLnRvTG9jYWxlU3RyaW5nKCl9PC90ZD48dGQ+JHt4LnN0YXR1c308L3RkPjx0ZD4ke25ldyBEYXRlKHguY3JlYXRlZF9hdCkudG9Mb2NhbGVTdHJpbmcoKX08L3RkPjx0ZCBjbGFzcz0iYWN0aW9ucyI+PGJ1dHRvbiBvbmNsaWNrPSJzZXRTdGF0dXMoJHt4LmlkfSwnY29tcGxldGVkJykiPkNvbXBsZXRlPC9idXR0b24+PGJ1dHRvbiBjbGFzcz0icmVkIiBvbmNsaWNrPSJzZXRTdGF0dXMoJHt4LmlkfSwncmVqZWN0ZWQnKSI+UmVqZWN0PC9idXR0b24+PGJ1dHRvbiBjbGFzcz0ibGlnaHQiIG9uY2xpY2s9InNldFN0YXR1cygke3guaWR9LCdwZW5kaW5nJykiPlBlbmRpbmc8L2J1dHRvbj48L3RkPjwvdHI+YCkuam9pbignJyl9CmFzeW5jIGZ1bmN0aW9uIHNldFN0YXR1cyhpZCxzdGF0dXMpe3RyeXthd2FpdCByZXEoJy93aXRoZHJhd2Fscy8nK2lkKycvc3RhdHVzJyx7bWV0aG9kOidQT1NUJyxoZWFkZXJzOnsnQ29udGVudC1UeXBlJzonYXBwbGljYXRpb24vanNvbid9LGJvZHk6SlNPTi5zdHJpbmdpZnkoe3N0YXR1c30pfSk7YXdhaXQgbG9hZCgpfWNhdGNoKGUpe2FsZXJ0KGUubWVzc2FnZSl9fQphc3luYyBmdW5jdGlvbiBjcmVhdGVUYXNrKCl7dHJ5e2NvbnN0IGQ9YXdhaXQgcmVxKCcvdGFza3MnLHttZXRob2Q6J1BPU1QnLGhlYWRlcnM6eydDb250ZW50LVR5cGUnOidhcHBsaWNhdGlvbi9qc29uJ30sYm9keTpKU09OLnN0cmluZ2lmeSh7dGl0bGU6dGFza1RpdGxlLnZhbHVlLHVybDp0YXNrVXJsLnZhbHVlLHJld2FyZDpOdW1iZXIodGFza1Jld2FyZC52YWx1ZSl9KX0pO3Rhc2tNc2cudGV4dENvbnRlbnQ9J1Rhc2sgY3JlYXRlZDogJytkLnRhc2sudGl0bGU7dGFza1RpdGxlLnZhbHVlPXRhc2tVcmwudmFsdWU9dGFza1Jld2FyZC52YWx1ZT0nJ31jYXRjaChlKXt0YXNrTXNnLnRleHRDb250ZW50PWUubWVzc2FnZX19CmFzeW5jIGZ1bmN0aW9uIGNyZWF0ZUN1c3RvbVRhc2soKXt0cnl7Y29uc3QgZD1hd2FpdCByZXEoJy9jdXN0b20tdGFza3MnLHttZXRob2Q6J1BPU1QnLGhlYWRlcnM6eydDb250ZW50LVR5cGUnOidhcHBsaWNhdGlvbi9qc29uJ30sYm9keTpKU09OLnN0cmluZ2lmeSh7dGl0bGU6Y3VzdG9tVGFza1RpdGxlLnZhbHVlLHVybDpjdXN0b21UYXNrVXJsLnZhbHVlLGluc3RydWN0aW9uczpjdXN0b21UYXNrSW5zdHJ1Y3Rpb25zLnZhbHVlLHJld2FyZDpOdW1iZXIoY3VzdG9tVGFza1Jld2FyZC52YWx1ZSl9KX0pO2N1c3RvbVRhc2tNc2cudGV4dENvbnRlbnQ9J1dlYnNpdGUgdGFzayBjcmVhdGVkOiAnK2QudGFzay50aXRsZTtjdXN0b21UYXNrVGl0bGUudmFsdWU9Y3VzdG9tVGFza1VybC52YWx1ZT1jdXN0b21UYXNrSW5zdHJ1Y3Rpb25zLnZhbHVlPWN1c3RvbVRhc2tSZXdhcmQudmFsdWU9Jyc7fWNhdGNoKGUpe2N1c3RvbVRhc2tNc2cudGV4dENvbnRlbnQ9ZS5tZXNzYWdlfX0KYXN5bmMgZnVuY3Rpb24gbG9hZEN1c3RvbVN1Ym1pc3Npb25zKCl7dHJ5e2NvbnN0IGQ9YXdhaXQgcmVxKCcvY3VzdG9tLXRhc2stc3VibWlzc2lvbnMnKTtjb25zdCByb290PWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjdXN0b21TdWJtaXNzaW9ucycpO3Jvb3QuaW5uZXJIVE1MPScnO2Quc3VibWlzc2lvbnMuZm9yRWFjaCh4PT57Y29uc3QgdHI9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgndHInKTtjb25zdCB1c2VyPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3RkJyk7dXNlci50ZXh0Q29udGVudD0nIycreC5pZCsnIMK3ICcreC51c2VyX2NvZGUrJyDCtyBUZWxlZ3JhbSAnK3gudGVsZWdyYW1faWQ7Y29uc3QgdGFzaz1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCd0ZCcpO3Rhc2sudGV4dENvbnRlbnQ9eC50aXRsZSsnIMK3ICcreC5yZXdhcmQrJyBET0dTJztjb25zdCBsaW5rPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3RkJyk7Y29uc3QgYT1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCdhJyk7YS5ocmVmPXgucmVmZXJfbGluazthLnRhcmdldD0nX2JsYW5rJzthLnJlbD0nbm9vcGVuZXInO2EudGV4dENvbnRlbnQ9eC5yZWZlcl9saW5rO2xpbmsuYXBwZW5kKGEpO2NvbnN0IHN0YXR1cz1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCd0ZCcpO3N0YXR1cy50ZXh0Q29udGVudD14LnN0YXR1cysoeC5hZG1pbl9yZWFzb24/JyDCtyAnK3guYWRtaW5fcmVhc29uOicnKTtjb25zdCBhY3Rpb25zPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3RkJyk7aWYoeC5zdGF0dXM9PT0ncGVuZGluZycpe2NvbnN0IGFwcHJvdmU9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnYnV0dG9uJyk7YXBwcm92ZS50ZXh0Q29udGVudD0nQXBwcm92ZSc7YXBwcm92ZS5vbmNsaWNrPSgpPT5yZXZpZXdDdXN0b21TdWJtaXNzaW9uKHguaWQsJ2FwcHJvdmVkJyk7Y29uc3QgcmVqZWN0PWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2J1dHRvbicpO3JlamVjdC5jbGFzc05hbWU9J3JlZCc7cmVqZWN0LnRleHRDb250ZW50PSdSZWplY3QnO3JlamVjdC5vbmNsaWNrPSgpPT57Y29uc3QgcmVhc29uPXByb21wdCgnUmVqZWN0aW9uIHJlYXNvbiBmb3IgdXNlcjonKTtpZihyZWFzb24mJnJlYXNvbi50cmltKCkpcmV2aWV3Q3VzdG9tU3VibWlzc2lvbih4LmlkLCdyZWplY3RlZCcscmVhc29uLnRyaW0oKSl9O2FjdGlvbnMuYXBwZW5kKGFwcHJvdmUscmVqZWN0KX10ci5hcHBlbmQodXNlcix0YXNrLGxpbmssc3RhdHVzLGFjdGlvbnMpO3Jvb3QuYXBwZW5kKHRyKX0pO2lmKCFkLnN1Ym1pc3Npb25zLmxlbmd0aClyb290LmlubmVySFRNTD0nPHRyPjx0ZCBjb2xzcGFuPSI1Ij5ObyBzdWJtaXNzaW9ucyB5ZXQuPC90ZD48L3RyPic7fWNhdGNoKGUpe2N1c3RvbVN1Ym1pc3Npb25Nc2cudGV4dENvbnRlbnQ9ZS5tZXNzYWdlfX0KYXN5bmMgZnVuY3Rpb24gcmV2aWV3Q3VzdG9tU3VibWlzc2lvbihpZCxzdGF0dXMscmVhc29uPScnKXt0cnl7YXdhaXQgcmVxKCcvY3VzdG9tLXRhc2stc3VibWlzc2lvbnMvJytpZCsnL3Jldmlldycse21ldGhvZDonUE9TVCcsaGVhZGVyczp7J0NvbnRlbnQtVHlwZSc6J2FwcGxpY2F0aW9uL2pzb24nfSxib2R5OkpTT04uc3RyaW5naWZ5KHtzdGF0dXMscmVhc29ufSl9KTtjdXN0b21TdWJtaXNzaW9uTXNnLnRleHRDb250ZW50PSdTdWJtaXNzaW9uICcrc3RhdHVzKycuJzthd2FpdCBsb2FkQ3VzdG9tU3VibWlzc2lvbnMoKX1jYXRjaChlKXtjdXN0b21TdWJtaXNzaW9uTXNnLnRleHRDb250ZW50PWUubWVzc2FnZX19CmFzeW5jIGZ1bmN0aW9uIGJhblVzZXIoYmFubmVkKXt0cnl7Y29uc3QgZD1hd2FpdCByZXEoJy91c2Vycy8nK2VuY29kZVVSSUNvbXBvbmVudCh1c2VyQ29kZS52YWx1ZSkrJy9iYW4nLHttZXRob2Q6J1BPU1QnLGhlYWRlcnM6eydDb250ZW50LVR5cGUnOidhcHBsaWNhdGlvbi9qc29uJ30sYm9keTpKU09OLnN0cmluZ2lmeSh7YmFubmVkfSl9KTt1c2VyTXNnLnRleHRDb250ZW50PWQudXNlci51c2VyX2NvZGUrJyDCtyAnKyhkLnVzZXIuaXNfYmFubmVkPydCYW5uZWQnOidVbmJhbm5lZCcpfWNhdGNoKGUpe3VzZXJNc2cudGV4dENvbnRlbnQ9ZS5tZXNzYWdlfX0KYXN5bmMgZnVuY3Rpb24gYnJvYWRjYXN0KCl7dHJ5e2NvbnN0IGY9bmV3IEZvcm1EYXRhKCk7Zi5hcHBlbmQoJ3RleHQnLGJyb2FkY2FzdFRleHQudmFsdWUpO2lmKGJyb2FkY2FzdFBob3RvLmZpbGVzWzBdKWYuYXBwZW5kKCdwaG90bycsYnJvYWRjYXN0UGhvdG8uZmlsZXNbMF0pO2NvbnN0IGQ9YXdhaXQgcmVxKCcvYnJvYWRjYXN0Jyx7bWV0aG9kOidQT1NUJyxib2R5OmZ9KTticm9hZGNhc3RNc2cudGV4dENvbnRlbnQ9YFNlbnQ6ICR7ZC5zZW50fSDCtyBGYWlsZWQ6ICR7ZC5mYWlsZWR9IMK3IFRvdGFsOiAke2QudG90YWx9YH1jYXRjaChlKXticm9hZGNhc3RNc2cudGV4dENvbnRlbnQ9ZS5tZXNzYWdlfX0KYXN5bmMgZnVuY3Rpb24gcmVzZXRXZWVrbHkoKXsKIGlmKCFjb25maXJtKCdSZXNldCB0aGlzIHdlZWvigJlzIGxlYWRlcmJvYXJkIGFuZCBhbGwgY29udGVzdCBwcm9ncmVzcyBmb3IgZXZlcnkgdXNlcj8nKSlyZXR1cm47CiBjb25zdCBvdXQ9ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3dlZWtseVJlc2V0TXNnJyk7b3V0LnRleHRDb250ZW50PSdSZXNldHRpbmcuLi4nOwogdHJ5e2NvbnN0IGQ9YXdhaXQgcmVxKCcvd2Vla2x5LWNvbnRlc3QvcmVzZXQnLHttZXRob2Q6J1BPU1QnLGhlYWRlcnM6eydDb250ZW50LVR5cGUnOidhcHBsaWNhdGlvbi9qc29uJ30sYm9keTone30nfSk7b3V0LnRleHRDb250ZW50PSdMZWFkZXJib2FyZCByZXNldC4gUmVtb3ZlZCAnK2QuZW50cmllc19yZW1vdmVkKycgdXNlciBlbnRyaWVzIGZvciB3ZWVrICcrZC53ZWVrX3N0YXJ0KycuJzt9CiBjYXRjaChlKXtvdXQudGV4dENvbnRlbnQ9ZS5tZXNzYWdlfQp9CmFzeW5jIGZ1bmN0aW9uIGNyZWRpdERvZ3MoKXsKIGNvbnN0IHRlbGVncmFtX2lkPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjcmVkaXRUZWxlZ3JhbUlkJykudmFsdWUudHJpbSgpLGFtb3VudD1OdW1iZXIoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NyZWRpdEFtb3VudCcpLnZhbHVlKSxvdXQ9ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NyZWRpdE1zZycpOwogaWYoIWNvbmZpcm0oJ0FkZCAnK2Ftb3VudCsnIERPR1MgdG8gVGVsZWdyYW0gdXNlciAnK3RlbGVncmFtX2lkKyc/JykpcmV0dXJuOwogb3V0LnRleHRDb250ZW50PSdQcm9jZXNzaW5nLi4uJzsKIHRyeXtjb25zdCBkPWF3YWl0IHJlcSgnL3VzZXJzL2NyZWRpdCcse21ldGhvZDonUE9TVCcsaGVhZGVyczp7J0NvbnRlbnQtVHlwZSc6J2FwcGxpY2F0aW9uL2pzb24nfSxib2R5OkpTT04uc3RyaW5naWZ5KHt0ZWxlZ3JhbV9pZCxhbW91bnR9KX0pO291dC50ZXh0Q29udGVudD0nU3VjY2VzczogJytkLmNyZWRpdGVkKycgRE9HUyBhZGRlZC4gTmV3IGJhbGFuY2U6ICcrZC51c2VyLmJhbGFuY2UrJyBET0dTIChVc2VyIElEOiAnK2QudXNlci50ZWxlZ3JhbV9pZCsnKS4nO2RvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjcmVkaXRBbW91bnQnKS52YWx1ZT0nJzt9CiBjYXRjaChlKXtvdXQudGV4dENvbnRlbnQ9ZS5tZXNzYWdlfQp9Cjwvc2NyaXB0PjwvYm9keT48L2h0bWw+','base64').toString('utf8')));
app.post('/api/admin/login',adminLimiter,async(req,res)=>{if(!ADMIN_PASSWORD||!safeEqual(req.body.password||'',ADMIN_PASSWORD))return res.status(401).json({error:'Incorrect admin password.'});const token=jwt.sign({role:'admin'},JWT_SECRET,{expiresIn:'8h'});res.json({token})});

function miningPayload(progress,miners){
 const now=Date.now(),rate=miners.reduce((a,m)=>a+Number(m.rate),0);
 const today=progress.miners_created_day&&new Date(progress.miners_created_day).toISOString().slice(0,10)===new Date().toISOString().slice(0,10)?Number(progress.miners_created_today||0):0;
 return {progress:Number(progress.ads_progress||0),balance:Number(progress.mining_balance||0),mining_rate:rate,miners:miners.map(m=>({rate:Number(m.rate),expires_at:m.expires_at})),daily_miners:today,daily_miner_limit:10,cooldown_until:progress.last_ad_claim_at&&now-new Date(progress.last_ad_claim_at).getTime()<60000?new Date(new Date(progress.last_ad_claim_at).getTime()+60000).toISOString():null};
}
async function settleMining(client,uid){
 const q=await client.query('SELECT * FROM mining_progress WHERE telegram_id=$1 FOR UPDATE',[uid]);
 let p=q.rows[0];
 if(!p){const n=await client.query('INSERT INTO mining_progress(telegram_id) VALUES($1) RETURNING *',[uid]);p=n.rows[0]}
 const miners=await client.query('SELECT * FROM mining_miners WHERE telegram_id=$1 ORDER BY id FOR UPDATE',[uid]);
 const now=Date.now();let earned=0;
 for(const m of miners.rows){const start=Math.max(new Date(m.started_at).getTime(),m.accrued_until?new Date(m.accrued_until).getTime():new Date(m.started_at).getTime()),end=Math.min(now,new Date(m.expires_at).getTime());if(end>start)earned+=(end-start)/1000*Number(m.rate);if(end>start)await client.query('UPDATE mining_miners SET accrued_until=$2 WHERE id=$1',[m.id,new Date(end).toISOString()])}
 if(earned>0){const upd=await client.query('UPDATE mining_progress SET mining_balance=mining_balance+$2 WHERE telegram_id=$1 RETURNING *',[uid,earned]);p=upd.rows[0]}
 await client.query('DELETE FROM mining_miners WHERE telegram_id=$1 AND expires_at<=NOW()',[uid]);
 const active=await client.query('SELECT rate,expires_at FROM mining_miners WHERE telegram_id=$1 ORDER BY id',[uid]);
 return miningPayload(p,active.rows);
}
app.get('/api/mining/status',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const u=await c.query('SELECT is_banned FROM users WHERE telegram_id=$1',[uid]);if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');const data=await settleMining(c,uid);await c.query('COMMIT');res.json(data)}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.post('/api/mining/start',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const u=await c.query('SELECT is_banned FROM users WHERE telegram_id=$1',[uid]);if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');await c.query('INSERT INTO mining_progress(telegram_id) VALUES($1) ON CONFLICT DO NOTHING',[uid]);const q=await c.query('SELECT * FROM mining_progress WHERE telegram_id=$1 FOR UPDATE',[uid]);const p=q.rows[0];if(p.miners_created_day&&new Date(p.miners_created_day).toISOString().slice(0,10)===new Date().toISOString().slice(0,10)&&Number(p.miners_created_today||0)>=10)throw new Error('Daily limit reached. You can activate a maximum of 10 miners per day. Come back tomorrow.');if(p.last_ad_claim_at&&Date.now()-new Date(p.last_ad_claim_at).getTime()<60000)throw new Error('Please wait '+Math.ceil((60000-(Date.now()-new Date(p.last_ad_claim_at).getTime()))/1000)+' seconds before the next mining ad.');if(p.active_session_id)throw new Error('A mining ad session is already active.');const id=crypto.randomUUID();await c.query('UPDATE mining_progress SET active_session_id=$2,active_started_at=NOW() WHERE telegram_id=$1',[uid,id]);await c.query('COMMIT');res.json({session_id:id})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.post('/api/mining/claim-ad',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const q=await c.query('SELECT * FROM mining_progress WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!q.rowCount)throw new Error('Mining session not found.');const p=q.rows[0];if(req.body.done!==true||!p.active_session_id||p.active_session_id!==req.body.session_id)throw new Error('Ad completion was not confirmed.');if(!p.active_started_at||(Date.now()-new Date(p.active_started_at).getTime())<1000)throw new Error('Please complete the Adsgram interstitial ad first.');if(p.last_ad_claim_at&&Date.now()-new Date(p.last_ad_claim_at).getTime()<60000)throw new Error('Please wait 1 minute between mining ads.');let count=Number(p.ads_progress)+1,activated=count>=10;if(activated){const daily=await c.query("SELECT CASE WHEN miners_created_day=CURRENT_DATE THEN miners_created_today ELSE 0 END AS created_today FROM mining_progress WHERE telegram_id=$1 FOR UPDATE",[uid]);if(Number(daily.rows[0].created_today)>=10)throw new Error('Daily limit reached. You can activate a maximum of 10 miners per day. Come back tomorrow.');await settleMining(c,uid);await c.query("INSERT INTO mining_miners(telegram_id,rate,started_at,expires_at,accrued_until) VALUES($1,0.3,NOW(),NOW()+INTERVAL '5 minutes',NOW())",[uid]);await c.query('UPDATE mining_progress SET miners_created_day=CURRENT_DATE,miners_created_today=CASE WHEN miners_created_day=CURRENT_DATE THEN miners_created_today+1 ELSE 1 END WHERE telegram_id=$1',[uid]);count=0}await c.query('UPDATE mining_progress SET ads_progress=$2,mining_ads_watched=mining_ads_watched+1,last_ad_claim_at=NOW(),active_session_id=NULL,active_started_at=NULL WHERE telegram_id=$1',[uid,count]);const data=await settleMining(c,uid);await c.query('COMMIT');res.json({...data,miner_activated:activated})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.post('/api/mining/claim',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const data=await settleMining(c,uid);const amount=Number(data.balance);if(amount<1)throw new Error('You need at least 1 DOGS in mining balance to claim.');const q=await c.query('UPDATE mining_progress SET mining_balance=mining_balance-$2 WHERE telegram_id=$1 RETURNING mining_balance',[uid,Math.floor(amount)]);await c.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1',[uid,Math.floor(amount)]);await c.query('COMMIT');res.json({claimed:Math.floor(amount)})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});

function milestonePayload(row){const now=Date.now();return {progress:Number(row.ads_progress||0),total_ads:Number(row.total_ads||0),cooldown_until:row.last_ad_claim_at&&now-new Date(row.last_ad_claim_at).getTime()<10000?new Date(new Date(row.last_ad_claim_at).getTime()+10000).toISOString():null}}
app.get('/api/milestone/status',requireUser,async(req,res)=>{try{const uid=String(req.tg.id);await pool.query('INSERT INTO milestone_progress(telegram_id) VALUES($1) ON CONFLICT DO NOTHING',[uid]);const q=await pool.query('SELECT * FROM milestone_progress WHERE telegram_id=$1',[uid]);res.json(milestonePayload(q.rows[0]))}catch(e){res.status(500).json({error:'Could not load milestone progress.'})}});
app.post('/api/milestone/start',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const u=await c.query('SELECT is_banned FROM users WHERE telegram_id=$1',[uid]);if(!u.rowCount||u.rows[0].is_banned)throw new Error('Account unavailable.');await c.query('INSERT INTO milestone_progress(telegram_id) VALUES($1) ON CONFLICT DO NOTHING',[uid]);const q=await c.query('SELECT * FROM milestone_progress WHERE telegram_id=$1 FOR UPDATE',[uid]);const p=q.rows[0];if(p.last_ad_claim_at&&Date.now()-new Date(p.last_ad_claim_at).getTime()<10000)throw new Error('Please wait '+Math.ceil((10000-(Date.now()-new Date(p.last_ad_claim_at).getTime()))/1000)+' seconds before the next milestone ad.');if(p.active_session_id)throw new Error('A milestone ad session is already active.');const id=crypto.randomUUID();await c.query('UPDATE milestone_progress SET active_session_id=$2,active_started_at=NOW() WHERE telegram_id=$1',[uid,id]);await c.query('COMMIT');res.json({session_id:id})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.post('/api/milestone/claim-ad',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const q=await c.query('SELECT * FROM milestone_progress WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!q.rowCount)throw new Error('Milestone session not found.');const p=q.rows[0];if(req.body.done!==true||!p.active_session_id||p.active_session_id!==req.body.session_id)throw new Error('Ad completion was not confirmed.');if(!p.active_started_at||(Date.now()-new Date(p.active_started_at).getTime())<1000)throw new Error('Please complete the Adsgram interstitial ad first.');if(p.last_ad_claim_at&&Date.now()-new Date(p.last_ad_claim_at).getTime()<10000)throw new Error('Please wait 10 seconds between milestone ads.');if(Number(p.ads_progress)>=100)throw new Error('Claim your completed milestone before watching more ads.');const upd=await c.query('UPDATE milestone_progress SET ads_progress=ads_progress+1,total_ads=total_ads+1,last_ad_claim_at=NOW(),active_session_id=NULL,active_started_at=NULL WHERE telegram_id=$1 RETURNING *',[uid]);await c.query('COMMIT');res.json(milestonePayload(upd.rows[0]))}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.post('/api/milestone/claim',requireUser,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const uid=String(req.tg.id);const q=await c.query('SELECT * FROM milestone_progress WHERE telegram_id=$1 FOR UPDATE',[uid]);if(!q.rowCount||Number(q.rows[0].ads_progress)<100)throw new Error('Complete 100 milestone ads before claiming.');const u=await c.query('UPDATE users SET balance=balance+500 WHERE telegram_id=$1 AND is_banned=FALSE RETURNING balance',[uid]);if(!u.rowCount)throw new Error('Account unavailable.');await c.query('UPDATE milestone_progress SET ads_progress=0 WHERE telegram_id=$1',[uid]);await c.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',['milestone_reward',JSON.stringify({telegram_id:uid,reward:500})]);await c.query('COMMIT');res.json({success:true,claimed:500,balance:Number(u.rows[0].balance)})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});

app.get('/api/admin/stats',requireAdmin,async(req,res)=>{try{const q=await pool.query(`SELECT (SELECT COUNT(*) FROM users) total_users,((SELECT COALESCE(SUM(ads_watched),0) FROM users)+(SELECT COUNT(*) FROM adsgram_sessions WHERE claimed=TRUE)+(SELECT COALESCE(SUM(mining_ads_watched),0) FROM mining_progress)) total_ads,(SELECT COUNT(*) FROM task_claims) total_tasks,(SELECT COALESCE(SUM(completed_count),0) FROM premium_task_daily) total_premium_tasks,((SELECT COALESCE(SUM(amount),0) FROM withdrawals WHERE status='completed')+(SELECT COALESCE(SUM(amount),0) FROM withdrawal_receipts)) total_paid,(SELECT COUNT(*) FROM withdrawals WHERE status='pending') pending_requests,(SELECT COALESCE(SUM(mining_ads_watched),0) FROM mining_progress) mining_ads_watched,(SELECT COALESCE(SUM(total_ads),0) FROM milestone_progress) milestone_ads_watched,(SELECT COUNT(*) FROM mining_miners WHERE expires_at>NOW()) active_miners`);res.json(q.rows[0])}catch(e){res.status(500).json({error:'Could not load statistics.'})}});
app.get('/api/admin/withdrawals',requireAdmin,async(req,res)=>{const q=await pool.query('SELECT w.id,w.telegram_id,w.user_code,w.wallet,w.amount,w.status,w.created_at,(u.ads_watched+(SELECT COUNT(*) FROM adsgram_sessions a WHERE a.telegram_id=w.telegram_id AND a.claimed=TRUE)+(SELECT COALESCE(mp.mining_ads_watched,0) FROM mining_progress mp WHERE mp.telegram_id=w.telegram_id)+(SELECT COUNT(*) FROM mining_miners mm WHERE mm.telegram_id=w.telegram_id)) AS total_ads,u.referral_count AS total_referrals FROM withdrawals w JOIN users u ON u.telegram_id=w.telegram_id ORDER BY CASE status WHEN $1 THEN 0 ELSE 1 END,id DESC LIMIT 500',['pending']);res.json({withdrawals:q.rows})});
app.post('/api/admin/withdrawals/:id/status',requireAdmin,async(req,res)=>{const status=req.body.status;if(!['pending','completed','rejected'].includes(status))return res.status(400).json({error:'Invalid status.'});const c=await pool.connect();try{await c.query('BEGIN');const q=await c.query('SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE',[req.params.id]);if(!q.rowCount)throw new Error('Request not found.');const w=q.rows[0],old=w.status;if(old==='rejected'&&status!=='rejected')throw new Error('Rejected request cannot be reopened.');if(old==='completed'&&status!=='completed')throw new Error('Completed request cannot be changed.');if(old!=='rejected'&&status==='rejected')await c.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1',[w.telegram_id,w.amount]);if(status==='completed'&&old!=='completed'){await c.query('INSERT INTO withdrawal_receipts(telegram_id,user_code,amount,paid_at,status) VALUES($1,$2,$3,NOW(),\'completed\')',[w.telegram_id,w.user_code,w.amount]);await c.query('DELETE FROM withdrawals WHERE id=$1',[w.id])}else{await c.query('UPDATE withdrawals SET status=$2,updated_at=NOW() WHERE id=$1',[w.id,status])}await c.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',['withdrawal_status',JSON.stringify({id:w.id,from:old,to:status,amount:String(w.amount),user_code:w.user_code})]);await c.query('COMMIT');res.json({success:true,receipt_created:status==='completed'&&old!=='completed'})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.post('/api/admin/weekly-contest/reset',requireAdmin,async(req,res)=>{
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const week=await c.query(`SELECT ${weeklyWeekSql()} AS week_start`);
  const weekStart=week.rows[0].week_start;
  const removedSessions=await c.query('DELETE FROM weekly_contest_sessions WHERE week_start=$1',[weekStart]);
  const removedEntries=await c.query('DELETE FROM weekly_contest_entries WHERE week_start=$1',[weekStart]);
  await c.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',['weekly_contest_reset',JSON.stringify({week_start:weekStart,entries_removed:removedEntries.rowCount,sessions_removed:removedSessions.rowCount})]);
  await c.query('COMMIT');
  res.json({success:true,week_start:weekStart,entries_removed:removedEntries.rowCount});
 }catch(e){await c.query('ROLLBACK');res.status(500).json({error:'Could not reset weekly leaderboard.'})}
 finally{c.release()}
});
app.post('/api/admin/users/credit',requireAdmin,async(req,res)=>{
 const telegramId=String(req.body.telegram_id||'').trim(),amount=Number(req.body.amount);
 if(!/^[A-Za-z0-9_-]{5,20}$/.test(telegramId)||!Number.isSafeInteger(amount)||amount<1||amount>1000000000)return res.status(400).json({error:'Enter a valid Telegram ID or app User ID and DOGS amount.'});
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const user=await c.query('SELECT telegram_id,user_code,balance FROM users WHERE telegram_id::text=$1 OR user_code=$1 FOR UPDATE',[telegramId]);
  if(!user.rowCount)throw new Error('Telegram user ID not found.');
  const updated=await c.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1 RETURNING telegram_id,user_code,balance',[user.rows[0].telegram_id,amount]);
  await c.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',['admin_balance_credit',JSON.stringify({telegram_id:telegramId,user_code:updated.rows[0].user_code,amount,balance_after:String(updated.rows[0].balance)})]);
  await c.query('COMMIT');
  res.json({success:true,user:{telegram_id:updated.rows[0].telegram_id,user_code:updated.rows[0].user_code,balance:Number(updated.rows[0].balance)},credited:amount});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Could not credit DOGS.'})}
 finally{c.release()}
});

app.post('/api/admin/tasks',requireAdmin,async(req,res)=>{const title=String(req.body.title||'').trim(),url=String(req.body.url||'').trim(),reward=Number(req.body.reward);if(!title||title.length>120||!/^https:\/\/(t\.me|telegram\.me)\//i.test(url)||!Number.isSafeInteger(reward)||reward<1)return res.status(400).json({error:'Enter a task title, Telegram link and positive whole-number reward.'});const q=await pool.query('INSERT INTO tasks(title,url,reward) VALUES($1,$2,$3) RETURNING *',[title,url,reward]);res.json({task:q.rows[0]})});

app.post('/api/admin/custom-tasks',requireAdmin,async(req,res)=>{
 const title=String(req.body.title||'').trim(),url=String(req.body.url||'').trim(),instructions=String(req.body.instructions||'').trim(),reward=Number(req.body.reward);
 if(!title||title.length>120||!/^https?:\/\//i.test(url)||!instructions||instructions.length>2000||!Number.isSafeInteger(reward)||reward<1)return res.status(400).json({error:'Enter task name, valid website URL, instructions and positive whole-number reward.'});
 const q=await pool.query('INSERT INTO custom_tasks(title,url,instructions,reward) VALUES($1,$2,$3,$4) RETURNING *',[title,url,instructions,reward]);
 res.json({task:q.rows[0]});
});
app.get('/api/admin/custom-task-submissions',requireAdmin,async(req,res)=>{
 const q=await pool.query(`SELECT s.id,s.task_id,s.telegram_id,u.user_code,s.refer_link,s.status,s.admin_reason,s.created_at,t.title,t.reward
 FROM custom_task_submissions s JOIN users u ON u.telegram_id=s.telegram_id JOIN custom_tasks t ON t.id=s.task_id
 ORDER BY CASE WHEN s.status='pending' THEN 0 ELSE 1 END,s.id DESC`);
 res.json({submissions:q.rows.map(x=>({...x,reward:Number(x.reward)}))});
});
app.post('/api/admin/custom-task-submissions/:id/review',requireAdmin,async(req,res)=>{
 const status=String(req.body.status||''),reason=String(req.body.reason||'').trim();
 if(!['approved','rejected'].includes(status))return res.status(400).json({error:'Choose approve or reject.'});
 if(status==='rejected'&&!reason)return res.status(400).json({error:'Enter a rejection reason for the user.'});
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const q=await c.query(`SELECT s.*,t.reward FROM custom_task_submissions s JOIN custom_tasks t ON t.id=s.task_id WHERE s.id=$1 FOR UPDATE OF s`,[req.params.id]);
  if(!q.rowCount)throw new Error('Submission not found.');
  const row=q.rows[0];if(row.status!=='pending')throw new Error('This submission has already been reviewed.');
  if(status==='approved')await c.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1',[String(row.telegram_id),Number(row.reward)]);
  await c.query(`UPDATE custom_task_submissions SET status=$2,admin_reason=$3,reviewed_at=NOW() WHERE id=$1`,[req.params.id,status,status==='rejected'?reason:null]);
  await c.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',['custom_task_review',JSON.stringify({submission_id:Number(req.params.id),telegram_id:String(row.telegram_id),status,reward:Number(row.reward),reason})]);
  await c.query('COMMIT');res.json({success:true,status,reward:Number(row.reward)});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}
});

app.post('/api/admin/users/:code/ban',requireAdmin,async(req,res)=>{const banned=!!req.body.banned;const q=await pool.query('UPDATE users SET is_banned=$2 WHERE user_code=$1 RETURNING user_code,is_banned',[req.params.code,banned]);if(!q.rowCount)return res.status(404).json({error:'User ID not found.'});res.json({user:q.rows[0]})});
app.post('/api/admin/broadcast',requireAdmin,upload.single('photo'),async(req,res)=>{const text=String(req.body.text||'').trim();if(!text&&!req.file)return res.status(400).json({error:'Add a message or image.'});const users=await pool.query('SELECT telegram_id FROM users WHERE is_banned=FALSE');let sent=0,failed=0,photoFileId=null;for(const u of users.rows){try{if(req.file){if(photoFileId){await botCall('sendPhoto',{chat_id:String(u.telegram_id),photo:photoFileId,caption:text.slice(0,1024)})}else{const form=new FormData();form.append('chat_id',String(u.telegram_id));form.append('caption',text.slice(0,1024));form.append('photo',new Blob([req.file.buffer],{type:req.file.mimetype}),req.file.originalname||'broadcast.jpg');const r=await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendPhoto`,{method:'POST',body:form});const d=await r.json();if(!d.ok)throw new Error('send failed');const photos=d.result&&d.result.photo||[];if(photos.length)photoFileId=photos[photos.length-1].file_id}}else await botCall('sendMessage',{chat_id:String(u.telegram_id),text,disable_web_page_preview:true});sent++}catch{failed++}}await pool.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',['broadcast',JSON.stringify({sent,failed,total:users.rowCount,photo_uploaded_once:!!photoFileId})]);res.json({sent,failed,total:users.rowCount,note:'Photo is uploaded once then reused by Telegram file_id. Only users who have started the bot can receive broadcasts.'})});
app.get('/assets/dogs-logo.webp',(_req,res)=>{res.set('Cache-Control','public, max-age=86400, stale-while-revalidate=604800');res.type('image/webp').sendFile(__dirname+'/assets/dogs-logo.webp')});
app.get('/',(_,res)=>{res.set('Cache-Control','public, max-age=300, stale-while-revalidate=600');res.sendFile(__dirname+'/index.html')});
app.get('/health',(_,res)=>res.json({ok:true}));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'Server error.'})});
needEnv();initDb().then(()=>app.listen(PORT,()=>console.log(`DOGS app listening on ${PORT}`))).catch(e=>{console.error('Startup failed:',e);process.exit(1)});
