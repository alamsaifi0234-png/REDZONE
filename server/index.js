import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

dotenv.config();
const app = express();
const PORT = process.env.PORT || 4000;
const SECRET = process.env.JWT_SECRET || 'development-only-change-this-secret';
const DB_FILE = path.join(process.cwd(), 'redzone-db.json');
app.use(cors({ origin: process.env.CLIENT_ORIGIN?.split(',') || true }));
app.use(express.json({ limit: '1mb' }));

const initial = { users: [], tournaments: [], registrations: [] };
function readDb() {
  if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}
function writeDb(db) {
  const temp = DB_FILE + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(db, null, 2));
  fs.renameSync(temp, DB_FILE);
}
function id() { return crypto.randomUUID(); }
function tokenFor(user) {
  return jwt.sign({ id: user.id, role: user.role, email: user.email }, SECRET, { expiresIn: '7d' });
}
function safeUser(u) { return { id:u.id, name:u.name, email:u.email, role:u.role }; }
function auth(req,res,next) {
  const header = req.headers.authorization || '';
  try {
    const token = header.startsWith('Bearer ') ? header.slice(7) : '';
    req.user = jwt.verify(token, SECRET);
    next();
  } catch { res.status(401).json({ error:'Please log in again.' }); }
}
function admin(req,res,next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error:'Admin access required.' });
  next();
}
function publicTournament(t, userId, db) {
  const joined = db.registrations.some(r => r.tournamentId===t.id && r.userId===userId);
  const count = db.registrations.filter(r => r.tournamentId===t.id).length;
  return { ...t, joined, registrations:count,
    roomId: joined ? t.roomId : '',
    roomPassword: joined ? t.roomPassword : '' };
}

app.get('/api/health', (_,res)=>res.json({ok:true,app:'REDZONE'}));
app.post('/api/auth/register', async (req,res)=>{
  const {name,email,password}=req.body || {};
  if (!name?.trim() || !email?.trim() || typeof password!=='string' || password.length<8)
    return res.status(400).json({error:'Enter a name, valid email, and password of at least 8 characters.'});
  const db=readDb(), normalized=email.trim().toLowerCase();
  if (db.users.some(u=>u.email===normalized)) return res.status(409).json({error:'Email already registered.'});
  const user={id:id(),name:name.trim(),email:normalized,passwordHash:await bcrypt.hash(password,12),role:'player',createdAt:new Date().toISOString()};
  db.users.push(user); writeDb(db);
  res.status(201).json({token:tokenFor(user),user:safeUser(user)});
});
app.post('/api/auth/login', async (req,res)=>{
  const {email,password}=req.body || {}, db=readDb();
  const user=db.users.find(u=>u.email===String(email||'').trim().toLowerCase());
  if (!user || !(await bcrypt.compare(String(password||''),user.passwordHash)))
    return res.status(401).json({error:'Email or password is incorrect.'});
  res.json({token:tokenFor(user),user:safeUser(user)});
});
app.get('/api/me',auth,(req,res)=>{
  const u=readDb().users.find(x=>x.id===req.user.id);
  if (!u) return res.status(404).json({error:'Account not found.'});
  res.json({user:safeUser(u)});
});
app.get('/api/tournaments',auth,(req,res)=>{
  const db=readDb();
  res.json(db.tournaments.slice().sort((a,b)=>a.date.localeCompare(b.date)).map(t=>publicTournament(t,req.user.id,db)));
});
app.post('/api/tournaments/:id/join',auth,(req,res)=>{
  if(req.user.role!=='player') return res.status(403).json({error:'Player account required.'});
  const {ign,uid}=req.body||{}, db=readDb(), t=db.tournaments.find(x=>x.id===req.params.id);
  if(!t) return res.status(404).json({error:'Tournament not found.'});
  if(t.status!=='Open') return res.status(400).json({error:'Registration is not open.'});
  if(!ign?.trim() || !uid?.trim()) return res.status(400).json({error:'Enter your in-game name and player UID.'});
  if(db.registrations.some(r=>r.tournamentId===t.id && r.userId===req.user.id)) return res.status(409).json({error:'You already joined this tournament.'});
  const count=db.registrations.filter(r=>r.tournamentId===t.id).length;
  if(count>=Number(t.slots)) return res.status(400).json({error:'Tournament is full.'});
  db.registrations.push({id:id(),tournamentId:t.id,userId:req.user.id,ign:ign.trim(),uid:uid.trim(),joinedAt:new Date().toISOString()});
  writeDb(db); res.status(201).json({message:'Joined tournament.'});
});
app.get('/api/my-registrations',auth,(req,res)=>{
  const db=readDb(), mine=db.registrations.filter(r=>r.userId===req.user.id);
  res.json(mine.map(r=>({...r,tournament:db.tournaments.find(t=>t.id===r.tournamentId)})).filter(x=>x.tournament).map(x=>({
    id:x.id,ign:x.ign,uid:x.uid,joinedAt:x.joinedAt,tournament:publicTournament(x.tournament,req.user.id,db)
  })));
});

// Admin API
app.get('/api/admin/registrations',auth,admin,(req,res)=>{
  const db=readDb();
  res.json(db.registrations.map(r=>({...r,user:(()=>{const u=db.users.find(x=>x.id===r.userId);return u?safeUser(u):null})(),tournament:db.tournaments.find(t=>t.id===r.tournamentId)})));
});
app.post('/api/admin/tournaments',auth,admin,(req,res)=>{
  const data=validateTournament(req.body);
  if(data.error) return res.status(400).json({error:data.error});
  const db=readDb(), t={id:id(),...data.value,roomId:'',roomPassword:'',winner:'',result:'',createdAt:new Date().toISOString()};
  db.tournaments.push(t); writeDb(db); res.status(201).json(t);
});
app.put('/api/admin/tournaments/:id',auth,admin,(req,res)=>{
  const data=validateTournament(req.body);
  if(data.error) return res.status(400).json({error:data.error});
  const db=readDb(), i=db.tournaments.findIndex(t=>t.id===req.params.id);
  if(i<0) return res.status(404).json({error:'Tournament not found.'});
  db.tournaments[i]={...db.tournaments[i],...data.value}; writeDb(db); res.json(db.tournaments[i]);
});
app.patch('/api/admin/tournaments/:id',auth,admin,(req,res)=>{
  const db=readDb(), t=db.tournaments.find(x=>x.id===req.params.id);
  if(!t) return res.status(404).json({error:'Tournament not found.'});
  const allowed=['status','roomId','roomPassword','winner','result'];
  for(const k of allowed) if(req.body[k]!==undefined) t[k]=String(req.body[k]).slice(0,300);
  if(!['Open','Full','Live','Completed','Cancelled'].includes(t.status)) return res.status(400).json({error:'Invalid status.'});
  writeDb(db); res.json(t);
});
app.delete('/api/admin/tournaments/:id',auth,admin,(req,res)=>{
  const db=readDb(); db.tournaments=db.tournaments.filter(t=>t.id!==req.params.id);
  db.registrations=db.registrations.filter(r=>r.tournamentId!==req.params.id);
  writeDb(db); res.json({message:'Tournament deleted.'});
});
function validateTournament(b={}) {
  const required=['title','mode','map','date','time'];
  if(required.some(k=>!String(b[k]||'').trim())) return {error:'Fill in title, mode, map, date, and time.'};
  const slots=Number(b.slots||48);
  if(!Number.isInteger(slots)||slots<2||slots>500) return {error:'Slots must be between 2 and 500.'};
  return {value:{title:String(b.title).trim().slice(0,80),mode:String(b.mode),map:String(b.map),date:String(b.date),time:String(b.time),slots,description:String(b.description||'').slice(0,500),status:['Open','Full','Live','Completed','Cancelled'].includes(b.status)?b.status:'Open'}};
}

async function bootstrap() {
  const db=readDb();
  const email=(process.env.ADMIN_EMAIL||'admin@redzone.local').toLowerCase();
  if(!db.users.some(u=>u.email===email)) {
    db.users.push({id:id(),name:'REDZONE Admin',email,passwordHash:await bcrypt.hash(process.env.ADMIN_PASSWORD||'ChangeMe123!',12),role:'admin',createdAt:new Date().toISOString()});
    writeDb(db);
    console.log(`Created admin: ${email}`);
  }
  app.listen(PORT,()=>console.log(`REDZONE API running on http://localhost:${PORT}`));
}
bootstrap();
