import { createClient } from "@libsql/client";
import bcrypt from "bcryptjs";
import { SignJWT, jwtVerify } from "jose";
import { randomUUID } from "node:crypto";

const schema = [
`CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, avatar_url TEXT, bio TEXT DEFAULT '',
 role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('admin','member')),
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`,
`CREATE TABLE IF NOT EXISTS posts (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
 body TEXT NOT NULL, image_url TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`,
`CREATE TABLE IF NOT EXISTS comments (
 id TEXT PRIMARY KEY, post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES users(id), body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`,
`CREATE TABLE IF NOT EXISTS likes (
 post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES users(id), created_at TEXT NOT NULL DEFAULT (datetime('now')),
 PRIMARY KEY(post_id,user_id)
)`,
`CREATE TABLE IF NOT EXISTS friendships (
 id TEXT PRIMARY KEY, requester_id TEXT NOT NULL REFERENCES users(id),
 addressee_id TEXT NOT NULL REFERENCES users(id),
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','rejected')),
 created_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(requester_id,addressee_id)
)`,
`CREATE TABLE IF NOT EXISTS conversations (
 id TEXT PRIMARY KEY, title TEXT DEFAULT '', is_group INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`,
`CREATE TABLE IF NOT EXISTS conversation_members (
 conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES users(id), PRIMARY KEY(conversation_id,user_id)
)`,
`CREATE TABLE IF NOT EXISTS messages (
 id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
 sender_id TEXT NOT NULL REFERENCES users(id), body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`,
`CREATE TABLE IF NOT EXISTS events (
 id TEXT PRIMARY KEY, created_by TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
 description TEXT DEFAULT '', starts_at TEXT NOT NULL, location TEXT DEFAULT '',
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`,
`CREATE TABLE IF NOT EXISTS notifications (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), actor_id TEXT REFERENCES users(id),
 type TEXT NOT NULL, message TEXT NOT NULL, link TEXT DEFAULT '', read_at TEXT,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`,
`CREATE INDEX IF NOT EXISTS idx_posts_created ON posts(created_at DESC)`,
`CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id,created_at)`
];

function dbClient() {
  const { TURSO_DATABASE_URL: url, TURSO_AUTH_TOKEN: authToken } = process.env;
  if (!url || !authToken) throw new Error("Turso environment variables are missing.");
  return createClient({ url, authToken });
}
const secret = () => {
  const value = process.env.JWT_SECRET;
  if (!value || value.length < 32) throw new Error("Set JWT_SECRET to a random value of at least 32 characters.");
  return new TextEncoder().encode(value);
};
const id = () => randomUUID();
const clean = (v, max=2000) => String(v ?? "").trim().slice(0,max);
const cookieOptions = `Path=/; HttpOnly; SameSite=Lax; Max-Age=${60*60*24*7}${process.env.COOKIE_SECURE === "true" ? "; Secure" : ""}`;

function send(res, status, data) { return res.status(status).json(data); }
function readCookie(req, name) {
  const raw = req.headers.cookie || "";
  const item = raw.split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));
  return item ? decodeURIComponent(item.slice(name.length+1)) : "";
}
async function currentUser(req, db) {
  const token = readCookie(req, "okk_session");
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, secret());
    const result = await db.execute({
      sql: "SELECT id,name,email,avatar_url,bio,role,status FROM users WHERE id=?",
      args: [payload.sub]
    });
    const user = result.rows[0];
    if (!user || user.status !== "approved") return null;
    return user;
  } catch { return null; }
}
async function requireUser(req, res, db) {
  const user = await currentUser(req, db);
  if (!user) { send(res, 401, {error:"Please sign in with an approved account."}); return null; }
  return user;
}
async function notify(db, userId, actorId, type, message, link="") {
  if (userId === actorId) return;
  await db.execute({
    sql:"INSERT INTO notifications(id,user_id,actor_id,type,message,link) VALUES(?,?,?,?,?,?)",
    args:[id(),userId,actorId,type,message,link]
  });
}
async function isMember(db, conversationId, userId) {
  const r = await db.execute({sql:"SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",args:[conversationId,userId]});
  return r.rows.length > 0;
}

export default async function handler(req,res) {
  res.setHeader("Cache-Control","no-store");
  if (req.method === "OPTIONS") return res.status(204).end();
  let db;
  try {
    db = dbClient();
    await db.execute("PRAGMA foreign_keys = ON");
    const action = clean(req.query.action,80);

    if (action === "health" && req.method === "GET") {
      await db.execute("SELECT 1");
      return send(res,200,{ok:true,database:"connected"});
    }

    if (action === "setup" && req.method === "POST") {
      const setupSecret = process.env.SETUP_SECRET;
      if (!setupSecret || req.headers["x-setup-secret"] !== setupSecret)
        return send(res,401,{error:"Setup not authorized. Configure SETUP_SECRET first."});
      for (const sql of schema) await db.execute(sql);
      return send(res,200,{ok:true,message:"Database tables are ready."});
    }

    if (action === "bootstrap" && req.method === "POST") {
      const count = await db.execute("SELECT COUNT(*) AS n FROM users");
      if (Number(count.rows[0].n) > 0) return send(res,409,{error:"An account already exists. Ask the existing admin to manage access."});
      const name=clean(process.env.ADMIN_NAME,80), email=clean(process.env.ADMIN_EMAIL,160).toLowerCase(), password=process.env.ADMIN_PASSWORD;
      if (!name || !email || !password || password.length < 12) return send(res,500,{error:"Configure ADMIN_NAME, ADMIN_EMAIL and ADMIN_PASSWORD (12+ characters) before bootstrap."});
      const hash=await bcrypt.hash(password,12);
      await db.execute({sql:"INSERT INTO users(id,name,email,password_hash,role,status) VALUES(?,?,?,?, 'admin','approved')",args:[id(),name,email,hash]});
      return send(res,201,{ok:true,message:"Admin account created. Sign in using the configured email and password."});
    }

    if (action === "register" && req.method === "POST") {
      const name=clean(req.body?.name,80), email=clean(req.body?.email,160).toLowerCase(), password=String(req.body?.password||"");
      if (name.length<2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length<10)
        return send(res,400,{error:"Enter a name, valid email, and password of at least 10 characters."});
      const hash=await bcrypt.hash(password,12);
      try {
        await db.execute({sql:"INSERT INTO users(id,name,email,password_hash,status) VALUES(?,?,?,?, 'pending')",args:[id(),name,email,hash]});
      } catch { return send(res,409,{error:"An account with that email may already exist."}); }
      const admins=await db.execute("SELECT id FROM users WHERE role='admin' AND status='approved'");
      for (const admin of admins.rows) await notify(db,admin.id,null,"approval",`${name} requested to join.`, "/?page=admin");
      return send(res,201,{ok:true,message:"Registration received. An admin must approve your account before you can sign in."});
    }

    if (action === "login" && req.method === "POST") {
      const email=clean(req.body?.email,160).toLowerCase(), password=String(req.body?.password||"");
      const result=await db.execute({sql:"SELECT * FROM users WHERE email=?",args:[email]});
      const user=result.rows[0];
      if (!user || !(await bcrypt.compare(password,user.password_hash))) return send(res,401,{error:"Email or password is incorrect."});
      if (user.status==="pending") return send(res,403,{error:"Your account is waiting for admin approval."});
      if (user.status!=="approved") return send(res,403,{error:"This account is not approved. Contact the family admin."});
      const token=await new SignJWT({role:user.role}).setProtectedHeader({alg:"HS256"}).setSubject(user.id).setIssuedAt().setExpirationTime("7d").sign(secret());
      res.setHeader("Set-Cookie",`okk_session=${encodeURIComponent(token)}; ${cookieOptions}`);
      return send(res,200,{ok:true,user:{id:user.id,name:user.name,email:user.email,role:user.role,avatar_url:user.avatar_url,bio:user.bio}});
    }

    if (action === "logout" && req.method === "POST") {
      res.setHeader("Set-Cookie","okk_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
      return send(res,200,{ok:true});
    }

    if (action === "me" && req.method === "GET") {
      const user=await currentUser(req,db);
      return send(res,200,{user});
    }

    const user=await requireUser(req,res,db);
    if (!user) return;

    if (action === "feed" && req.method === "GET") {
      const r=await db.execute(`SELECT p.id,p.body,p.image_url,p.created_at,u.id AS user_id,u.name,u.avatar_url,
        (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS like_count,
        (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS comment_count,
        EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=?) AS liked
        FROM posts p JOIN users u ON u.id=p.user_id WHERE u.status='approved'
        ORDER BY p.created_at DESC LIMIT 100`,[user.id]);
      const posts=[];
      for (const p of r.rows) {
        const comments=await db.execute({sql:`SELECT c.id,c.body,c.created_at,u.name,u.avatar_url FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.created_at ASC LIMIT 30`,args:[p.id]});
        posts.push({...p,liked:Boolean(p.liked),comments:comments.rows});
      }
      return send(res,200,{posts});
    }

    if (action === "post" && req.method === "POST") {
      const body=clean(req.body?.body,3000), image=clean(req.body?.image_url,1500);
      if (!body && !image) return send(res,400,{error:"Write something or add an image URL."});
      if (image && !/^https:\/\/.+/i.test(image)) return send(res,400,{error:"Image URL must start with https://"});
      await db.execute({sql:"INSERT INTO posts(id,user_id,body,image_url) VALUES(?,?,?,?)",args:[id(),user.id,body,image||null]});
      return send(res,201,{ok:true});
    }

    if (action === "comment" && req.method === "POST") {
      const postId=clean(req.body?.post_id,80), body=clean(req.body?.body,1000);
      if (!body) return send(res,400,{error:"Comment cannot be empty."});
      const post=await db.execute({sql:"SELECT user_id FROM posts WHERE id=?",args:[postId]});
      if (!post.rows[0]) return send(res,404,{error:"Post not found."});
      await db.execute({sql:"INSERT INTO comments(id,post_id,user_id,body) VALUES(?,?,?,?)",args:[id(),postId,user.id,body]});
      await notify(db,post.rows[0].user_id,user.id,"comment",`${user.name} commented on your post.`, "/");
      return send(res,201,{ok:true});
    }

    if (action === "like" && req.method === "POST") {
      const postId=clean(req.body?.post_id,80);
      const existing=await db.execute({sql:"SELECT 1 FROM likes WHERE post_id=? AND user_id=?",args:[postId,user.id]});
      if (existing.rows.length) await db.execute({sql:"DELETE FROM likes WHERE post_id=? AND user_id=?",args:[postId,user.id]});
      else {
        await db.execute({sql:"INSERT INTO likes(post_id,user_id) VALUES(?,?)",args:[postId,user.id]});
        const p=await db.execute({sql:"SELECT user_id FROM posts WHERE id=?",args:[postId]});
        if (p.rows[0]) await notify(db,p.rows[0].user_id,user.id,"like",`${user.name} liked your post.`, "/");
      }
      return send(res,200,{ok:true,liked:!existing.rows.length});
    }

    if (action === "members" && req.method === "GET") {
      const r=await db.execute({sql:"SELECT id,name,email,avatar_url,bio,created_at FROM users WHERE status='approved' ORDER BY name",args:[]});
      return send(res,200,{members:r.rows});
    }

    if (action === "profile" && req.method === "POST") {
      const name=clean(req.body?.name,80), bio=clean(req.body?.bio,240), avatar=clean(req.body?.avatar_url,1500);
      if(name.length<2) return send(res,400,{error:"Name must be at least 2 characters."});
      if(avatar && !/^https:\/\/.+/i.test(avatar)) return send(res,400,{error:"Avatar URL must start with https://"});
      await db.execute({sql:"UPDATE users SET name=?,bio=?,avatar_url=? WHERE id=?",args:[name,bio,avatar||null,user.id]});
      return send(res,200,{ok:true});
    }

    if (action === "friend-request" && req.method === "POST") {
      const target=clean(req.body?.user_id,80);
      if(target===user.id) return send(res,400,{error:"You cannot add yourself."});
      const exists=await db.execute({sql:"SELECT id FROM users WHERE id=? AND status='approved'",args:[target]});
      if(!exists.rows[0]) return send(res,404,{error:"Member not found."});
      try {
        await db.execute({sql:"INSERT INTO friendships(id,requester_id,addressee_id) VALUES(?,?,?)",args:[id(),user.id,target]});
      } catch { return send(res,409,{error:"A request already exists."}); }
      await notify(db,target,user.id,"friend",`${user.name} sent you a family connection request.`, "/?page=members");
      return send(res,201,{ok:true});
    }

    if (action === "friend-requests" && req.method === "GET") {
      const r=await db.execute({sql:`SELECT f.id,f.requester_id,u.name,u.avatar_url,f.created_at FROM friendships f JOIN users u ON u.id=f.requester_id WHERE f.addressee_id=? AND f.status='pending' ORDER BY f.created_at DESC`,args:[user.id]});
      return send(res,200,{requests:r.rows});
    }

    if (action === "friend-respond" && req.method === "POST") {
      const requestId=clean(req.body?.request_id,80), decision=req.body?.decision==="accepted"?"accepted":"rejected";
      const r=await db.execute({sql:"SELECT requester_id FROM friendships WHERE id=? AND addressee_id=? AND status='pending'",args:[requestId,user.id]});
      if(!r.rows[0]) return send(res,404,{error:"Request not found."});
      await db.execute({sql:"UPDATE friendships SET status=? WHERE id=?",args:[decision,requestId]});
      await notify(db,r.rows[0].requester_id,user.id,"friend",`${user.name} ${decision} your connection request.`, "/?page=members");
      return send(res,200,{ok:true});
    }

    if (action === "conversations" && req.method === "GET") {
      const r=await db.execute({sql:`SELECT c.id,c.title,c.is_group,
        (SELECT body FROM messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message,
        (SELECT created_at FROM messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC LIMIT 1) AS last_at
        FROM conversations c JOIN conversation_members cm ON cm.conversation_id=c.id WHERE cm.user_id=? ORDER BY COALESCE(last_at,c.created_at) DESC`,args:[user.id]});
      return send(res,200,{conversations:r.rows});
    }

    if (action === "conversation-create" && req.method === "POST") {
      const ids=Array.isArray(req.body?.user_ids)?[...new Set(req.body.user_ids.map(x=>clean(x,80)).filter(Boolean))]:[];
      const title=clean(req.body?.title,100);
      if(ids.length<1 || ids.length>20 || ids.includes(user.id)) return send(res,400,{error:"Choose 1–20 other family members."});
      const all=[user.id,...ids];
      for(const uid of ids) {
        const ok=await db.execute({sql:"SELECT 1 FROM users WHERE id=? AND status='approved'",args:[uid]});
        if(!ok.rows.length) return send(res,400,{error:"One selected member is unavailable."});
      }
      const convId=id();
      await db.execute({sql:"INSERT INTO conversations(id,title,is_group) VALUES(?,?,?)",args:[convId,title,ids.length>1?1:0]});
      for(const uid of all) await db.execute({sql:"INSERT INTO conversation_members(conversation_id,user_id) VALUES(?,?)",args:[convId,uid]});
      return send(res,201,{ok:true,id:convId});
    }

    if (action === "messages" && req.method === "GET") {
      const convId=clean(req.query.id,80);
      if(!(await isMember(db,convId,user.id))) return send(res,403,{error:"You are not part of this conversation."});
      const r=await db.execute({sql:`SELECT m.id,m.body,m.created_at,m.sender_id,u.name FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.conversation_id=? ORDER BY m.created_at ASC LIMIT 300`,args:[convId]});
      return send(res,200,{messages:r.rows});
    }

    if (action === "message" && req.method === "POST") {
      const convId=clean(req.body?.conversation_id,80), body=clean(req.body?.body,2000);
      if(!body) return send(res,400,{error:"Message cannot be empty."});
      if(!(await isMember(db,convId,user.id))) return send(res,403,{error:"You are not part of this conversation."});
      await db.execute({sql:"INSERT INTO messages(id,conversation_id,sender_id,body) VALUES(?,?,?,?)",args:[id(),convId,user.id,body]});
      const members=await db.execute({sql:"SELECT user_id FROM conversation_members WHERE conversation_id=?",args:[convId]});
      for(const m of members.rows) await notify(db,m.user_id,user.id,"message",`${user.name} sent a message.`, `/?page=messages&id=${convId}`);
      return send(res,201,{ok:true});
    }

    if (action === "events" && req.method === "GET") {
      const r=await db.execute({sql:"SELECT e.*,u.name AS creator FROM events e JOIN users u ON u.id=e.created_by ORDER BY e.starts_at ASC LIMIT 100",args:[]});
      return send(res,200,{events:r.rows});
    }

    if (action === "event" && req.method === "POST") {
      const title=clean(req.body?.title,120), description=clean(req.body?.description,1000), starts=clean(req.body?.starts_at,40), location=clean(req.body?.location,180);
      if(!title || !starts || Number.isNaN(Date.parse(starts))) return send(res,400,{error:"Enter an event title and valid date/time."});
      await db.execute({sql:"INSERT INTO events(id,created_by,title,description,starts_at,location) VALUES(?,?,?,?,?,?)",args:[id(),user.id,title,description,starts,location]});
      return send(res,201,{ok:true});
    }

    if (action === "notifications" && req.method === "GET") {
      const r=await db.execute({sql:"SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 60",args:[user.id]});
      return send(res,200,{notifications:r.rows});
    }

    if (action === "notifications-read" && req.method === "POST") {
      await db.execute({sql:"UPDATE notifications SET read_at=datetime('now') WHERE user_id=? AND read_at IS NULL",args:[user.id]});
      return send(res,200,{ok:true});
    }

    if (action === "admin-summary" && req.method === "GET") {
      if(user.role!=="admin") return send(res,403,{error:"Admin access required."});
      const pending=await db.execute("SELECT id,name,email,created_at FROM users WHERE status='pending' ORDER BY created_at");
      const members=await db.execute("SELECT id,name,email,status,role,created_at FROM users ORDER BY created_at DESC LIMIT 200");
      return send(res,200,{pending:pending.rows,members:members.rows});
    }

    if (action === "admin-approve" && req.method === "POST") {
      if(user.role!=="admin") return send(res,403,{error:"Admin access required."});
      const target=clean(req.body?.user_id,80), decision=req.body?.decision==="approved"?"approved":"rejected";
      if(target===user.id) return send(res,400,{error:"Cannot change your own status."});
      await db.execute({sql:"UPDATE users SET status=? WHERE id=? AND role='member'",args:[decision,target]});
      await notify(db,target,user.id,"approval",`Your family membership was ${decision}.`, "/");
      return send(res,200,{ok:true});
    }

    if (action === "admin-role" && req.method === "POST") {
      if(user.role!=="admin") return send(res,403,{error:"Admin access required."});
      const target=clean(req.body?.user_id,80), role=req.body?.role==="admin"?"admin":"member";
      if(target===user.id) return send(res,400,{error:"Cannot change your own role."});
      await db.execute({sql:"UPDATE users SET role=? WHERE id=?",args:[role,target]});
      return send(res,200,{ok:true});
    }

    return send(res,404,{error:"Unknown API action."});
  } catch(error) {
    console.error("API error:",error);
    return send(res,500,{error:error.message?.includes("JWT_SECRET") || error.message?.includes("TURSO_") ? error.message : "Something went wrong. Check server logs and configuration."});
  }
}